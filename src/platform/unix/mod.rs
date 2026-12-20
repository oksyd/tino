use crate::{
    Context, Error, Result, bail,
    cli::{Cli, WritePreset},
    diagnostic::escape_path,
    logging,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
    mem::DropGuard,
    num::NonZeroU16,
    os::unix::ffi::{OsStrExt, OsStringExt},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

mod child;
mod landlock;
#[cfg(test)]
mod policy_tests;
mod signals;
pub(crate) mod sys;

use child::{
    ChildSignals, ControllingTerminal, ExitRemap, TerminalJob, configure_parent_prctl,
    resolve_command_args, spawn_child,
};
use landlock::{LandlockConfig, PathRuleKind, PinnedPath};
use libc::{SIGCHLD, SIGINT, SIGKILL, SIGQUIT, SIGTERM, SIGTTIN, SIGTTOU};
pub(crate) use signals::{display_signal, parse_stop_signal};
use signals::{
    read_forwardable_signal, restore_on_drop, restore_signal_delivery, send_signal,
    setup_signal_delivery,
};
use sys::{
    Errno, Pid, PollTimeout, SigSet, SignalAction, SignalFd, WaitStatus, process_group_exists,
    process_group_of, send_process_group_signal, send_process_signal, waitpid_any_nohang,
    waitpid_child, waitpid_group_nohang,
};

type PinnedPaths = BTreeMap<Vec<u8>, PinnedPath>;

// Tests that fork or call waitpid(-1) share the libtest process under cargo test.
#[cfg(test)]
static CHILD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn run_impl(mut cli: Cli) -> Result<i32> {
    resolve_command_args(&mut cli.cmd, cli.expand_env).context("prepare child command")?;
    let (mask, signal_fd) = setup_signal_delivery()?;
    let mask = DropGuard::new(mask, |mask| {
        if let Err(err) = restore_signal_delivery(mask) {
            logging::warn(format_args!("{err:#}"));
        }
    });
    // Reset inherited SIG_IGN/SA_NOCLDWAIT before fork, and restore the caller's
    // disposition before unblocking signals when supervision ends.
    let sigchld = SignalAction::set_default(SIGCHLD)
        .map(restore_on_drop)
        .context("reset SIGCHLD disposition")?;
    let landlock_config = build_landlock_config(&cli)?;
    if let Some(config) = &landlock_config
        && logging::debug_enabled()
    {
        log_landlock_policy(config);
    }

    let remap = ExitRemap::prepare(std::mem::take(&mut cli.remap_exit))
        .context("track service exit status")?;
    let mut subreaper = configure_parent_prctl(&cli)?;
    let child_signals = ChildSignals {
        mask: &mask.previous,
        supervisor_fd: signal_fd,
        ignore_sigchld: sigchld.is_ignored(),
        pdeath: cli.pdeath.map(|signal| signal.number),
    };
    let effective_cmd = std::mem::take(&mut cli.cmd);
    // The pinned rules now own everything needed from the policy lists.
    let options = SupervisionOptions::from(cli);
    let terminal = ControllingTerminal::open();
    let (child_pid, mut signal_fd, launch_gate) = spawn_child(
        child_signals,
        landlock_config.as_ref(),
        options.pgroup_kill,
        terminal.as_ref(),
        effective_cmd,
        remap.as_ref(),
    )?;
    // The child has its own copies, all closed by exec. The supervisor need
    // not retain policy descriptors for the entire workload lifetime.
    drop(landlock_config);
    let mut terminal_job = terminal
        .map(|tty| TerminalJob::new(tty, options.pgroup_kill.then_some(child_pid), launch_gate));

    let mut report = ShutdownReport::default();
    let mut result = supervise_child(
        &options,
        child_pid,
        &mut signal_fd,
        &mut report,
        terminal_job.as_mut(),
    );
    // Free the poll descriptor before cleanup and final diagnostics need one.
    drop(signal_fd);
    if result.is_err() {
        if report.main_exit.is_none() {
            // Until reaped, the child reserves its PID and initial group ID.
            cleanup_failed_supervision(child_pid, options.pgroup_kill);
        }
        if options.pgroup_kill {
            cleanup_failed_process_group(child_pid);
        }
    }
    // Restore process and terminal state while supervision's signals remain
    // blocked. Attempt every restoration even after a failure, preserving the
    // supervision error when one already exists.
    drop(terminal_job);
    let restores = [
        subreaper.restore(),
        DropGuard::dismiss(sigchld)
            .restore()
            .context("restore SIGCHLD disposition"),
        restore_signal_delivery(DropGuard::dismiss(mask)),
    ];
    for restore in restores {
        if let Err(restore_err) = restore {
            if result.is_ok() {
                result = Err(restore_err);
            } else {
                logging::warn(format_args!(
                    "restore process state failed: {restore_err:#}"
                ));
            }
        }
    }
    let (status, cleanup) = result?;
    let code = remap.map_or(status, |remap| remap.apply(status));
    logging::info(format_args!(
        "exiting with {code}; cleanup={} ms, reaped_secondary={}, sigkill_sent={}",
        cleanup.as_millis(),
        report.reaped_secondary,
        report.sigkill.sent()
    ));
    Ok(code)
}

pub(super) fn validate_landlock_config(cli: &Cli) -> Result<()> {
    build_landlock_config(cli).map(drop)
}

pub(super) fn explain_config(
    mut cli: Cli,
    mut line: impl FnMut(std::fmt::Arguments<'_>),
) -> Result<()> {
    resolve_command_args(&mut cli.cmd, cli.expand_env)?;
    let policy = build_landlock_config(&cli)?.unwrap_or_default();
    line(format_args!("command.effective: {:?}", cli.cmd));
    let options = SupervisionOptions::from(cli);
    let stop_signals = std::fmt::from_fn(|f| {
        let mut list = f.debug_list();
        for signal in options.termination_signals() {
            list.entry(&format_args!("{}", display_signal(signal)));
        }
        list.finish()
    });
    line(format_args!("stop_signals: {stop_signals}"));

    if policy.write_requested {
        line(format_args!("write_restrict.enabled: true"));
        line(format_args!("write_restrict.backend: landlock"));
        line(format_args!(
            "write_restrict.presets: {:?}",
            policy.preset_names
        ));
        line(format_args!(
            "write_restrict.warn_only: {}",
            policy.warn_only
        ));
        line(format_args!(
            "write_restrict.auto_allow_dev: {}",
            policy.dev_dir.is_some()
        ));
        line(format_args!(
            "write_restrict.allow_dirs: {:?}",
            policy.writable_dirs
        ));
    } else {
        line(format_args!("write_restrict.enabled: false"));
    }

    let enabled = !policy.bind_tcp_ports.is_empty() || !policy.connect_tcp_ports.is_empty();
    line(format_args!("tcp_restrict.enabled: {enabled}"));
    if enabled {
        line(format_args!("tcp_restrict.backend: landlock"));
        line(format_args!("tcp_restrict.warn_only: {}", policy.warn_only));
    }
    for (direction, ports) in [
        ("bind", &policy.bind_tcp_ports),
        ("connect", &policy.connect_tcp_ports),
    ] {
        let mode = if ports.is_empty() {
            "unrestricted"
        } else {
            "allowlist"
        };
        line(format_args!("tcp_restrict.{direction}_mode: {mode}"));
        if enabled {
            line(format_args!(
                "tcp_restrict.{direction}_allow_ports: {ports:?}"
            ));
        }
    }

    if policy.scope_signals || policy.scope_abstract_unix {
        line(format_args!("ipc_scope.enabled: true"));
        line(format_args!("ipc_scope.backend: landlock"));
        line(format_args!("ipc_scope.warn_only: {}", policy.warn_only));
        line(format_args!("ipc_scope.signals: {}", policy.scope_signals));
        line(format_args!(
            "ipc_scope.abstract_unix: {}",
            policy.scope_abstract_unix
        ));
    } else {
        line(format_args!("ipc_scope.enabled: false"));
    }

    for (section, enabled, paths) in [
        (
            "exec_restrict",
            policy.exec_requested,
            &policy.exec_allow_paths,
        ),
        (
            "device_ioctl_restrict",
            !policy.device_ioctl_allow_paths.is_empty(),
            &policy.device_ioctl_allow_paths,
        ),
    ] {
        line(format_args!("{section}.enabled: {enabled}"));
        if enabled {
            line(format_args!("{section}.backend: landlock"));
            line(format_args!("{section}.warn_only: {}", policy.warn_only));
            line(format_args!("{section}.allow_paths: {paths:?}"));
        }
    }

    Ok(())
}

fn log_landlock_policy(config: &LandlockConfig) {
    logging::debug(format_args!(
        "landlock policy prepared: warn_only={}, auto_allow_dev={}, writable_dirs={}, bind_tcp_ports={}, connect_tcp_ports={}, scope_signals={}, scope_abstract_unix={}, exec_allow_paths={}, device_ioctl_allow_paths={}",
        config.warn_only,
        config.dev_dir.is_some(),
        config.writable_dirs.len(),
        config.bind_tcp_ports.len(),
        config.connect_tcp_ports.len(),
        config.scope_signals,
        config.scope_abstract_unix,
        config.exec_allow_paths.len(),
        config.device_ioctl_allow_paths.len()
    ));
    for (label, paths) in [
        ("write allow dir", &config.writable_dirs),
        ("exec allow path", &config.exec_allow_paths),
        ("device ioctl allow path", &config.device_ioctl_allow_paths),
    ] {
        for path in paths {
            logging::debug(format_args!("{label}: {}", escape_path(path.path())));
        }
    }
    for (direction, ports) in [
        ("bind", &config.bind_tcp_ports),
        ("connect", &config.connect_tcp_ports),
    ] {
        for port in ports {
            logging::debug(format_args!("{direction} TCP allow port: {port}"));
        }
    }
}

fn build_landlock_config(cli: &Cli) -> Result<Option<LandlockConfig>> {
    let write_requested =
        cli.write_restrict || !cli.write_allow.is_empty() || !cli.write_preset.is_empty();
    let tcp_requested = !cli.bind_tcp_allow.is_empty() || !cli.connect_tcp_allow.is_empty();
    let scope_requested = cli.scope_signals || cli.scope_abstract_unix;
    let exec_requested = !cli.exec_allow.is_empty();
    let device_ioctl_requested = !cli.device_ioctl_allow.is_empty();
    let enabled = write_requested
        || tcp_requested
        || scope_requested
        || exec_requested
        || device_ioctl_requested;
    if !enabled {
        return Ok(None);
    }

    let mut preset_names = Vec::new();
    let mut write_dirs = BTreeMap::new();
    for preset in &cli.write_preset {
        let name = preset.as_str();
        if !preset_names.contains(&name) {
            preset_names.push(name);
            for &dir in preset_paths(*preset) {
                write_dirs.insert(Path::new(dir), true);
            }
        }
    }
    for raw in &cli.write_allow {
        write_dirs.insert(Path::new(raw), false);
    }

    let mut writable_dirs = PinnedPaths::new();
    let dev = Path::new("/dev");
    let mut auto_allow_dev = write_requested && !cli.write_no_dev;
    for (path, allow_missing) in write_dirs {
        let kind = if allow_missing {
            "--write-preset directory"
        } else {
            "--write-allow directory"
        };
        if let Some(dir) = pin_writable_dir(path, allow_missing, kind)? {
            // A writable rule for /dev, including a symlink to it, already grants WRITE_FILE.
            if path == dev || dir.path() == dev {
                auto_allow_dev = false;
            }
            writable_dirs.insert(dir.as_bytes().to_vec(), dir);
        }
    }

    let mut exec_allow = PinnedPaths::new();
    if exec_requested {
        let mut context = ExecContext::from_env(std::env::vars_os());
        // Inspect the main command first, exactly once, even when listed explicitly.
        let main = cli.cmd.first();
        let explicit_main = main.filter(|program| cli.exec_allow.contains(program));
        if let Some(program) = main
            && explicit_main.is_none()
        {
            context.insert_exec_path(&mut exec_allow, ExecAllowMode::Auto, program)?;
        }
        // Explicit entries may be launched later by a different libc.
        context.shell_fallback = true;
        let explicit = explicit_main.into_iter().chain(&cli.exec_allow);
        for path in distinct_paths(explicit) {
            context.insert_exec_path(&mut exec_allow, ExecAllowMode::Strict, path)?;
        }
    }

    let mut device_ioctl_allow = PinnedPaths::new();
    for raw in distinct_paths(&cli.device_ioctl_allow) {
        insert_landlock_device_ioctl_path(&mut device_ioctl_allow, Path::new(raw))?;
    }

    let dev_dir = if auto_allow_dev {
        pin_writable_dir(dev, true, "default writable directory")?
    } else {
        None
    };

    Ok(Some(LandlockConfig {
        write_requested,
        warn_only: cli.restrict_warn_only,
        preset_names,
        writable_dirs: writable_dirs.into_values().collect(),
        dev_dir,
        bind_tcp_ports: unique_ports(&cli.bind_tcp_allow),
        connect_tcp_ports: unique_ports(&cli.connect_tcp_allow),
        scope_signals: cli.scope_signals,
        scope_abstract_unix: cli.scope_abstract_unix,
        exec_requested,
        exec_allow_paths: exec_allow.into_values().collect(),
        device_ioctl_allow_paths: device_ioctl_allow.into_values().collect(),
    }))
}

fn distinct_paths<T: Copy + Ord>(paths: impl IntoIterator<Item = T>) -> impl Iterator<Item = T> {
    let mut seen = BTreeSet::new();
    paths.into_iter().filter(move |path| seen.insert(*path))
}

fn unique_ports(raw_ports: &[NonZeroU16]) -> Vec<NonZeroU16> {
    let mut ports = raw_ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    ports
}

const fn preset_paths(preset: WritePreset) -> &'static [&'static str] {
    match preset {
        WritePreset::Tmp => &["/tmp", "/var/tmp"],
        WritePreset::Runtime => &["/tmp", "/var/tmp", "/run"],
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ExecContext {
    environment: Rc<BTreeMap<OsString, OsString>>,
    cwd: Option<PathBuf>,
    shell_fallback: bool,
}

impl ExecContext {
    fn from_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        let mut environment = BTreeMap::new();
        // Match getenv/execvp when the launcher supplied duplicate entries.
        for (name, value) in vars {
            environment.entry(name).or_insert(value);
        }
        Self {
            environment: Rc::new(environment),
            cwd: None,
            shell_fallback: !cfg!(target_env = "musl"),
        }
    }

    fn search_path(&self, default: impl FnOnce() -> OsString) -> Cow<'_, OsStr> {
        match self.environment.get(OsStr::new("PATH")) {
            Some(path) => Cow::Borrowed(path),
            None => Cow::Owned(default()),
        }
    }

    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.cwd.as_deref().unwrap_or(Path::new("")).join(path)
    }

    fn insert_exec_path(
        &self,
        unique: &mut PinnedPaths,
        mode: ExecAllowMode,
        raw: &str,
    ) -> Result<()> {
        let mut visited = ExecVisits::new();
        if !raw.contains('/') {
            return self
                .insert_from_path(unique, raw, &mut visited, mode, default_exec_search_path)
                .with_context(|| {
                    format!("resolve exec allow path '{}' from PATH", raw.escape_debug())
                });
        }
        let Some(resolved) = resolve_exec_allow_path(Path::new(raw), mode)? else {
            return Ok(());
        };
        insert_resolved_exec_path(unique, resolved, &mut visited, mode, self).map(|_| ())
    }

    fn search_candidates(
        &self,
        raw: &str,
        search_path: &OsStr,
    ) -> impl Iterator<Item = (PathBuf, Result<ResolvedExecAllowPath>)> {
        distinct_paths(search_path.as_bytes().split(|&b| b == b':')).filter_map(move |dir| {
            let mut path = self.path(OsStr::from_bytes(dir));
            path.push(raw);
            let candidate = resolve_exec_allow_path(&path, ExecAllowMode::Auto).transpose()?;
            Some((path, candidate))
        })
    }

    fn insert_from_path(
        &self,
        unique: &mut PinnedPaths,
        raw: &str,
        visited: &mut ExecVisits,
        mode: ExecAllowMode,
        default: impl FnOnce() -> OsString,
    ) -> Result<()> {
        // An explicit name needs one fully inspected match. Keep looking even
        // after success because execvp may fall back to another candidate.
        let mut found = false;
        let mut first_error = None;
        let search_path = self.search_path(default);
        for (path, candidate) in self.search_candidates(raw, &search_path) {
            match candidate.and_then(|resolved| {
                insert_resolved_exec_path(unique, resolved, visited, mode, self)
            }) {
                Ok(_) => found = true,
                Err(err) => {
                    logging::debug(format_args!(
                        "skip interpreter discovery for PATH candidate '{}': {err}",
                        escape_path(&path)
                    ));
                    first_error.get_or_insert(err);
                }
            }
        }
        if mode == ExecAllowMode::Strict && !found {
            return Err(first_error.unwrap_or_else(|| Error::msg("no executable PATH candidate")));
        }
        Ok(())
    }
}

enum ExecVisit {
    Unresolved,
    Resolved(Option<EnvLibc>),
}

type ExecVisits = BTreeMap<(PathBuf, ExecContext), ExecVisit>;

fn insert_resolved_exec_path(
    unique: &mut PinnedPaths,
    resolved: ResolvedExecAllowPath,
    visited: &mut ExecVisits,
    mode: ExecAllowMode,
    context: &ExecContext,
) -> Result<Option<EnvLibc>> {
    let visit = (resolved.pinned.path().to_owned(), context.clone());
    match visited.get(&visit) {
        Some(ExecVisit::Resolved(libc)) => return Ok(*libc),
        Some(ExecVisit::Unresolved) => bail!(
            "unresolved executable dependency '{}'",
            escape_path(&visit.0)
        ),
        None => {}
    }
    // env can re-exec a script with a different environment or directory. Bound
    // that graph as well as detecting cycles with identical execution contexts.
    if visited.len() >= 256 {
        bail!("exec interpreter discovery exceeds 256 file/context pairs");
    }
    // Release any previous descriptor for this path before opening the reader.
    // Each context still needs its own interpreter discovery on the new pin.
    let pinned = unique
        .entry(resolved.pinned.as_bytes().to_vec())
        .insert_entry(resolved.pinned);
    let interpreter = if is_executable_file(&resolved.metadata) {
        detect_pinned_exec_interpreter(pinned.get())
    } else {
        Ok(None)
    };
    let libc = match &interpreter {
        Ok(Some(ExecInterpreter::ElfLoader(loader))) => env_libc(loader),
        _ => None,
    };
    // A cycle or a repeated failed candidate is not a validated PATH match.
    visited.insert(visit.clone(), ExecVisit::Unresolved);
    let discovery = match interpreter {
        Ok(Some(interpreter)) => {
            insert_exec_interpreter(unique, interpreter, visited, mode, context)
        }
        Ok(None) => Ok(()),
        Err(err) => Err(err),
    };
    if let Err(err) = discovery {
        if mode == ExecAllowMode::Strict {
            return Err(err);
        }
        logging::debug(format_args!(
            "skip interpreter discovery for executable '{}': {err}",
            escape_path(&visit.0)
        ));
    }
    visited.insert(visit, ExecVisit::Resolved(libc));
    Ok(libc)
}

fn insert_exec_interpreter(
    unique: &mut PinnedPaths,
    interpreter: ExecInterpreter,
    visited: &mut ExecVisits,
    mode: ExecAllowMode,
    context: &ExecContext,
) -> Result<()> {
    let (path, argument) = match interpreter {
        ExecInterpreter::ShellFallback if !context.shell_fallback => return Ok(()),
        ExecInterpreter::ShellFallback => (EXECVP_FALLBACK_SHELL.into(), None),
        ExecInterpreter::ElfLoader(path) => (path, None),
        ExecInterpreter::Shebang(path, argument) => (path, argument),
    };
    insert_landlock_exec_path_candidate(unique, path, argument, visited, mode, context)
}

fn insert_landlock_exec_path_candidate(
    unique: &mut PinnedPaths,
    path: PathBuf,
    shebang_argument: Option<OsString>,
    visited: &mut ExecVisits,
    mode: ExecAllowMode,
    context: &ExecContext,
) -> Result<()> {
    let Some(resolved) = resolve_exec_allow_path(&context.path(&path), mode)? else {
        return Ok(());
    };
    if !is_executable_file(&resolved.metadata) {
        bail!(
            "exec interpreter path '{}' is not an executable file",
            escape_path(resolved.pinned.path())
        );
    }
    // Identify aliases from the same pinned object used for the rule, rather
    // than assuming an executable named "env" implements GNU env semantics.
    let env_argument = shebang_argument.filter(|_| {
        is_env_interpreter(path.as_os_str().as_bytes())
            || is_env_executable(&path, &resolved.metadata)
    });
    let libc = insert_resolved_exec_path(unique, resolved, visited, mode, context)?;
    if let Some(argument) = env_argument
        && let Some(EnvShebangCommand { command, context }) =
            parse_env_argument(&argument, context, libc).map_err(Error::msg)?
    {
        if command.contains('/') {
            return insert_landlock_exec_path_candidate(
                unique,
                command.into(),
                None,
                visited,
                mode,
                &context,
            );
        }
        context
            .insert_from_path(unique, &command, visited, mode, || {
                env_default_search_path(libc)
            })
            .with_context(|| {
                format!(
                    "resolve exec allow path '{}' from shebang PATH",
                    command.escape_debug()
                )
            })?;
    }
    Ok(())
}

fn parse_env_argument(
    argument: &OsStr,
    context: &ExecContext,
    libc: Option<EnvLibc>,
) -> std::result::Result<Option<EnvShebangCommand>, &'static str> {
    let argument = argument
        .to_str()
        .ok_or("env shebang argument is not valid UTF-8")?;
    env_shebang_command(argument, context, libc)
}

fn is_executable_file(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
}

fn insert_landlock_device_ioctl_path(unique: &mut PinnedPaths, raw: &Path) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let path = PinnedPath::open(raw, PathRuleKind::Any)
        .with_context(|| format!("open device ioctl allow path '{}'", escape_path(raw)))?;
    let metadata = path.metadata().with_context(|| {
        format!(
            "inspect device ioctl allow path '{}'",
            escape_path(path.path())
        )
    })?;
    let file_type = metadata.file_type();
    if !metadata.is_dir() && !file_type.is_char_device() && !file_type.is_block_device() {
        bail!(
            "device ioctl allow path '{}' is neither a directory nor a device node",
            escape_path(path.path())
        );
    }
    unique.insert(path.as_bytes().to_vec(), path);
    Ok(())
}

fn pin_writable_dir(raw: &Path, allow_missing: bool, kind: &str) -> Result<Option<PinnedPath>> {
    match PinnedPath::open(raw, PathRuleKind::Directory) {
        Ok(path) => Ok(Some(path)),
        Err(err) if allow_missing && err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("open {kind} '{}'", escape_path(raw))),
    }
}

struct ResolvedExecAllowPath {
    metadata: std::fs::Metadata,
    pinned: PinnedPath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecAllowMode {
    Strict,
    Auto,
}

fn resolve_exec_allow_path(
    path: &Path,
    mode: ExecAllowMode,
) -> Result<Option<ResolvedExecAllowPath>> {
    let pinned = match PinnedPath::open(path, PathRuleKind::Any) {
        Ok(pinned) => pinned,
        Err(err) if mode == ExecAllowMode::Auto && auto_exec_candidate_is_unavailable(&err) => {
            return Ok(None);
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("open exec allow path '{}'", escape_path(path)));
        }
    };
    let canonical = pinned.path();
    let metadata = pinned
        .metadata()
        .with_context(|| format!("inspect exec allow path '{}'", escape_path(canonical)))?;
    if mode == ExecAllowMode::Auto
        && (!is_executable_file(&metadata)
            || !pinned
                .may_execute()
                .with_context(|| format!("check exec access to '{}'", escape_path(canonical)))?)
    {
        return Ok(None);
    }
    if !metadata.is_dir() && !metadata.is_file() {
        bail!(
            "exec allow path '{}' is neither a regular file nor a directory",
            escape_path(canonical)
        );
    }
    Ok(Some(ResolvedExecAllowPath { metadata, pinned }))
}

fn auto_exec_candidate_is_unavailable(err: &io::Error) -> bool {
    // Automatic discovery must leave inaccessible main commands to execvp so
    // their native execution error and exit status are preserved. No grant is
    // added for these candidates; explicit allow paths still fail validation.
    matches!(
        err.raw_os_error(),
        Some(
            libc::ENOENT
                | libc::ENOTDIR
                | libc::EACCES
                | libc::EPERM
                | libc::ELOOP
                | libc::ENAMETOOLONG
        )
    )
}

const MUSL_EXEC_PATH: &str = "/usr/local/bin:/bin:/usr/bin";

fn default_exec_search_path() -> OsString {
    // musl's execvp searches /usr/local/bin even though confstr(_CS_PATH)
    // omits it. This fallback belongs to tino, not to a script's external env.
    if cfg!(target_env = "musl") {
        OsString::from(MUSL_EXEC_PATH)
    } else {
        standard_search_path()
    }
}

#[derive(Clone, Copy)]
enum EnvLibc {
    Musl,
    Glibc,
}

fn env_libc(loader: &Path) -> Option<EnvLibc> {
    // A static tino can run a dynamically linked env from another libc.
    let name = loader.file_name()?.as_bytes();
    if name.starts_with(b"ld-musl-") && name.ends_with(b".so.1") {
        Some(EnvLibc::Musl)
    } else if name.starts_with(b"ld-linux") {
        Some(EnvLibc::Glibc)
    } else {
        None
    }
}

fn env_default_search_path(libc: Option<EnvLibc>) -> OsString {
    match libc {
        Some(EnvLibc::Musl) => OsString::from(MUSL_EXEC_PATH),
        _ => standard_search_path(),
    }
}

fn standard_search_path() -> OsString {
    let fallback = || OsString::from("/bin:/usr/bin");
    // SAFETY: the first call queries the required buffer length for _CS_PATH.
    let len = unsafe { libc::confstr(libc::_CS_PATH, std::ptr::null_mut(), 0) };
    if len == 0 {
        return fallback();
    }

    let mut buf = vec![0u8; len];
    // SAFETY: buffer is valid for writes of `buf.len()` bytes.
    let written = unsafe { libc::confstr(libc::_CS_PATH, buf.as_mut_ptr().cast(), buf.len()) };
    if written == 0 || written > buf.len() {
        return fallback();
    }
    buf.truncate(written - 1); // confstr counts the terminating NUL.
    OsString::from_vec(buf)
}

fn detect_pinned_exec_interpreter(pinned: &PinnedPath) -> Result<Option<ExecInterpreter>> {
    let path = pinned.path();
    let mut file = pinned.open_read().with_context(|| {
        format!(
            "open exec allow file '{}' for interpreter discovery",
            escape_path(path)
        )
    })?;
    let prefix = read_file_prefix_from(&mut file, LINUX_BINPRM_BUF_SIZE)
        .with_context(|| format!("read exec allow file '{}'", escape_path(path)))?;
    if let Some((path, argument)) = parse_shebang(&prefix) {
        return Ok(Some(ExecInterpreter::Shebang(
            path,
            argument.map(OsStr::to_owned),
        )));
    }
    if prefix.starts_with(ELF_MAGIC) {
        return Ok(
            match read_elf_interpreter(ElfImage::File(&file), &prefix)
                .with_context(|| format!("inspect ELF file '{}'", escape_path(path)))?
            {
                // PT_INTERP is a filesystem path, even when it is a bare name.
                // Keep it out of the command-name PATH search, as with shebangs.
                ElfInterpreter::Interpreter(path) => Some(ExecInterpreter::ElfLoader(
                    filesystem_interpreter_path(path.into_os_string()),
                )),
                ElfInterpreter::NoInterpreter => None,
                ElfInterpreter::Invalid => Some(ExecInterpreter::ShellFallback),
            },
        );
    }
    Ok(Some(ExecInterpreter::ShellFallback))
}

const ELF_INTERPRETER_MAX_LEN: usize = 4096;
const ELF_PROGRAM_HEADER_TABLE_MAX_LEN: usize = 1024 * 1024;
const ELF_MAGIC: &[u8; 4] = b"\x7FELF";
const EXECVP_FALLBACK_SHELL: &str = "/bin/sh";
const LINUX_BINPRM_BUF_SIZE: usize = 256;

enum ElfInterpreter {
    Interpreter(PathBuf),
    NoInterpreter,
    Invalid,
}

fn read_file_prefix_from(file: &mut File, max_len: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(max_len);
    file.take(max_len as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[derive(Debug, Eq, PartialEq)]
enum ExecInterpreter {
    ShellFallback,
    ElfLoader(PathBuf),
    Shebang(PathBuf, Option<OsString>),
}

fn parse_shebang(bytes: &[u8]) -> Option<(PathBuf, Option<&OsStr>)> {
    let visible = &bytes[..bytes.len().min(LINUX_BINPRM_BUF_SIZE)];
    let body = visible.strip_prefix(b"#!")?;
    let (line, truncated) = match body.iter().position(|&byte| matches!(byte, b'\n' | 0)) {
        Some(end) => (&body[..end], false),
        None => (body, visible.len() == LINUX_BINPRM_BUF_SIZE),
    };
    let line = trim_shebang_space_start(line);
    if line.is_empty() {
        return None;
    }
    let split = line
        .iter()
        .position(|&byte| is_shebang_space(byte))
        .unwrap_or(line.len());
    let (interpreter, tail) = line.split_at(split);
    // A full buffer needs a visible separator after the interpreter.
    // Linux replaces the last byte with NUL, even if it is that separator.
    let tail = if truncated {
        tail.split_last()?.1
    } else {
        tail
    };
    let path = filesystem_interpreter_path(OsString::from_vec(interpreter.to_vec()));
    let argument = trim_shebang_space_start(trim_shebang_space_end(tail));
    Some((
        path,
        (!argument.is_empty()).then(|| OsStr::from_bytes(argument)),
    ))
}

fn filesystem_interpreter_path(path: OsString) -> PathBuf {
    if path.as_bytes().contains(&b'/') {
        PathBuf::from(path)
    } else {
        PathBuf::from(".").join(path)
    }
}

const ENV_INTERPRETER_PATHS: &[&str] = &["/usr/bin/env", "/bin/env"];

fn is_env_interpreter(path: &[u8]) -> bool {
    ENV_INTERPRETER_PATHS
        .iter()
        .any(|candidate| path == candidate.as_bytes())
}

fn is_env_executable(invoked: &Path, metadata: &std::fs::Metadata) -> bool {
    ENV_INTERPRETER_PATHS.iter().any(|path| {
        env_reference_matches(
            invoked,
            metadata,
            Path::new(path),
            Path::new(EXECVP_FALLBACK_SHELL),
        )
    })
}

fn env_reference_matches(
    invoked: &Path,
    metadata: &std::fs::Metadata,
    env: &Path,
    shell: &Path,
) -> bool {
    use std::os::unix::fs::MetadataExt;

    let same_file = |path: &Path| {
        std::fs::metadata(path)
            .is_ok_and(|known| known.dev() == metadata.dev() && known.ino() == metadata.ino())
    };
    if !same_file(env) {
        return false;
    }
    // A multicall executable selects its env applet by the invoked basename.
    // For an alias with another name, keep recognizing standalone env binaries.
    let name = Some(OsStr::new("env"));
    invoked.file_name() == name
        || (std::fs::canonicalize(env).is_ok_and(|path| path.file_name() == name)
            && !same_file(shell))
}

const fn is_shebang_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn trim_shebang_space_start(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(|byte| is_shebang_space(*byte)) {
        bytes = &bytes[1..];
    }
    bytes
}

fn trim_shebang_space_end(mut bytes: &[u8]) -> &[u8] {
    while bytes.last().is_some_and(|byte| is_shebang_space(*byte)) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EnvShebangCommand {
    command: String,
    context: ExecContext,
}

#[derive(Default)]
struct EnvShebangOptions {
    libc: Option<EnvLibc>,
    ignore_environment: bool,
    unset_names: Vec<String>,
    chdir: Option<String>,
    invalid_signal_disposition: bool,
}

enum EnvOptionAction {
    Continue,
    SplitString(String),
    NoCommand,
}

#[derive(Clone, Copy)]
enum EnvValueOption {
    Argv0,
    Chdir,
    SplitString,
    Unset,
}

#[derive(Clone, Copy)]
enum EnvLongOption {
    WithValue(EnvValueOption),
    BlockSignal,
    SignalDisposition,
    IgnoreEnvironment,
    Flag,
    NoCommand,
}

fn classify_env_long_option(name: &str) -> EnvLongOption {
    use EnvLongOption::{
        BlockSignal, Flag, IgnoreEnvironment, NoCommand, SignalDisposition, WithValue,
    };
    const OPTIONS: &[(&str, EnvLongOption)] = &[
        ("argv0", WithValue(EnvValueOption::Argv0)),
        ("block-signal", BlockSignal),
        ("chdir", WithValue(EnvValueOption::Chdir)),
        ("debug", Flag),
        ("default-signal", SignalDisposition),
        ("help", NoCommand),
        ("ignore-environment", IgnoreEnvironment),
        ("ignore-signal", SignalDisposition),
        ("list-signal-handling", Flag),
        ("null", NoCommand),
        ("split-string", WithValue(EnvValueOption::SplitString)),
        ("unset", WithValue(EnvValueOption::Unset)),
        ("version", NoCommand),
    ];

    // Abbreviations must match exactly one name.
    let mut matches = OPTIONS.iter().filter(|(key, _)| key.starts_with(name));
    match (matches.next(), matches.next()) {
        (Some(&(_, option)), None) => option,
        _ => NoCommand,
    }
}

fn is_env_space(ch: char) -> bool {
    // GNU env includes vertical tab in its ASCII whitespace.
    ch.is_ascii_whitespace() || ch == '\x0b'
}

fn split_env_split_string(raw: &str, context: &ExecContext) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    // An empty quoted field is an argument. An unset variable on its own is not.
    let mut field = None::<String>;
    let mut quote = None;
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        // Inside single quotes only backslash and single quote can be escaped.
        if ch == '\\' && (quote != Some('\'') || chars.as_str().starts_with(['\\', '\''])) {
            let literal = match chars.next()? {
                '_' if quote.is_none() => {
                    fields.extend(field.take());
                    continue;
                }
                'c' if quote.is_none() => break,
                '_' => ' ',
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                'f' => '\x0c',
                'v' => '\x0b',
                escaped @ ('\\' | '\'' | '"' | '$' | '#') => escaped,
                _ => return None,
            };
            field.get_or_insert_default().push(literal);
            continue;
        }
        if ch == '$' && quote != Some('\'') {
            // GNU env expands variables before processing -i, -u or assignments.
            let (name, rest) = chars.as_str().strip_prefix('{')?.split_once('}')?;
            if !is_env_variable_name(name) {
                return None;
            }
            if let Some(value) = context.environment.get(OsStr::new(name)) {
                field.get_or_insert_default().push_str(value.to_str()?);
            }
            chars = rest.chars();
            continue;
        }
        match quote {
            Some(active) if ch == active => quote = None,
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                field.get_or_insert_default();
            }
            None if ch == '#' && field.is_none() => break,
            None if is_env_space(ch) => fields.extend(field.take()),
            _ => field.get_or_insert_default().push(ch),
        }
    }
    if quote.is_some() {
        return None;
    }
    fields.extend(field);
    Some(fields)
}

fn is_env_variable_name(name: &str) -> bool {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    (first == b'_' || first.is_ascii_alphabetic())
        && rest
            .iter()
            .all(|&byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

fn env_shebang_command(
    argument: &str,
    inherited: &ExecContext,
    libc: Option<EnvLibc>,
) -> std::result::Result<Option<EnvShebangCommand>, &'static str> {
    // Linux supplies the entire optional shebang argument as one argv entry.
    let mut fields = VecDeque::from([argument.to_owned()]);
    let mut options = EnvShebangOptions {
        libc,
        ..EnvShebangOptions::default()
    };
    let mut split_steps = 0;

    while let Some(arg) = fields.pop_front_if(|arg| arg.starts_with('-') && arg != "-") {
        let action = match arg.strip_prefix("--") {
            Some("") => break,
            Some(body) => env_long_option_action(body, &mut fields, &mut options),
            None => env_short_option_action(&arg, &mut fields, &mut options),
        };
        match action {
            EnvOptionAction::Continue => {}
            EnvOptionAction::NoCommand => return Ok(None),
            EnvOptionAction::SplitString(split) => {
                // Variables can expand back to the same -S argument.
                split_steps += 1;
                if split_steps > 32 {
                    return Err("env split-string expansion exceeds 32 steps");
                }
                let Some(mut expanded) = split_env_split_string(&split, inherited) else {
                    return Ok(None);
                };
                expanded.extend(fields);
                fields = expanded.into();
            }
        }
    }
    Ok(env_shebang_command_operands(fields, options, inherited))
}

fn env_long_option_action(
    body: &str,
    fields: &mut VecDeque<String>,
    options: &mut EnvShebangOptions,
) -> EnvOptionAction {
    let (name, value) = body
        .split_once('=')
        .map_or((body, None), |(name, value)| (name, Some(value)));
    match classify_env_long_option(name) {
        EnvLongOption::WithValue(option) => env_value_option_action(option, value, fields, options),
        EnvLongOption::IgnoreEnvironment if value.is_none() => {
            options.ignore_environment = true;
            EnvOptionAction::Continue
        }
        EnvLongOption::Flag if value.is_none() => EnvOptionAction::Continue,
        EnvLongOption::BlockSignal => validate_env_signal_option(value, true, options),
        EnvLongOption::SignalDisposition => validate_env_signal_option(value, false, options),
        _ => EnvOptionAction::NoCommand,
    }
}

fn env_short_option_action(
    arg: &str,
    fields: &mut VecDeque<String>,
    options: &mut EnvShebangOptions,
) -> EnvOptionAction {
    let mut chars = arg[1..].chars();
    while let Some(opt) = chars.next() {
        let option = match opt {
            'i' => {
                options.ignore_environment = true;
                continue;
            }
            'v' => continue,
            'a' => EnvValueOption::Argv0,
            'C' => EnvValueOption::Chdir,
            'S' => EnvValueOption::SplitString,
            'u' => EnvValueOption::Unset,
            _ => return EnvOptionAction::NoCommand,
        };
        let tail = chars.as_str();
        let attached = (!tail.is_empty()).then_some(tail);
        return env_value_option_action(option, attached, fields, options);
    }
    EnvOptionAction::Continue
}

fn env_value_option_action(
    option: EnvValueOption,
    attached: Option<&str>,
    fields: &mut VecDeque<String>,
    options: &mut EnvShebangOptions,
) -> EnvOptionAction {
    let Some(value) = attached.map(str::to_owned).or_else(|| fields.pop_front()) else {
        return EnvOptionAction::NoCommand;
    };
    match option {
        EnvValueOption::Argv0 => {}
        EnvValueOption::Chdir => options.chdir = Some(value),
        EnvValueOption::SplitString => return EnvOptionAction::SplitString(value),
        EnvValueOption::Unset => options.unset_names.push(value),
    }
    EnvOptionAction::Continue
}

fn env_shebang_command_operands(
    mut fields: VecDeque<String>,
    options: EnvShebangOptions,
    inherited: &ExecContext,
) -> Option<EnvShebangCommand> {
    if fields.is_empty() || options.invalid_signal_disposition {
        return None;
    }
    let mut context = inherited.clone();
    context.shell_fallback = !matches!(options.libc, Some(EnvLibc::Musl));
    // A leading '-' operand clears the environment even after '--' or '-i'.
    let dash = fields.pop_front_if(|arg| arg == "-").is_some();
    if dash || options.ignore_environment {
        // GNU env skips unsets entirely when clearing the environment, even
        // names that would otherwise make unsetenv fail.
        context.environment = Rc::default();
    } else {
        for name in &options.unset_names {
            if !valid_env_unset_name(name) {
                return None;
            }
            Rc::make_mut(&mut context.environment).remove(OsStr::new(name));
        }
    }
    for command in fields {
        if let Some((name, value)) = command.split_once('=') {
            Rc::make_mut(&mut context.environment).insert(name.into(), value.into());
            continue;
        }
        // Only the final -C applies, relative to the inherited working directory.
        if let Some(dir) = options.chdir {
            context.cwd = Some(env_chdir(&dir, inherited)?);
        }
        return Some(EnvShebangCommand { command, context });
    }
    None
}

fn valid_env_unset_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('=')
}

fn env_chdir(dir: &str, inherited: &ExecContext) -> Option<PathBuf> {
    if dir.is_empty() {
        return None;
    }
    let dir = inherited.path(dir);
    // Looking up "." requires search permission on the directory, as chdir does.
    dir.join(".").metadata().ok()?;
    dir.canonicalize().ok()
}

fn validate_env_signal_option(
    value: Option<&str>,
    block_signal: bool,
    options: &mut EnvShebangOptions,
) -> EnvOptionAction {
    let Some(signals) = value else {
        if !block_signal {
            // Without a list, GNU env replaces all dispositions and ignores
            // errors for unchangeable signals, overriding earlier requests.
            options.invalid_signal_disposition = false;
        }
        return EnvOptionAction::Continue;
    };
    // libc reserves signals at the start of the Linux realtime range for
    // internal use. Validate against the interpreter that sets the disposition.
    let rtmin = match options.libc {
        Some(EnvLibc::Glibc) => 34,
        Some(EnvLibc::Musl) => 35,
        None => libc::SIGRTMIN(),
    };
    for signal in signals.split(',').filter(|signal| !signal.is_empty()) {
        let Some(number) = signals::env_signal_number(signal, rtmin) else {
            return EnvOptionAction::NoCommand;
        };
        let reserved = (32..rtmin).contains(&number);
        if block_signal {
            // Blocking KILL/STOP is tolerated, but libc's reserved signals
            // fail independently of later disposition options.
            if reserved {
                return EnvOptionAction::NoCommand;
            }
        } else if reserved || number == libc::SIGKILL || number == libc::SIGSTOP {
            options.invalid_signal_disposition = true;
        }
    }
    EnvOptionAction::Continue
}

const fn executable_elf_machines() -> &'static [u16] {
    #[cfg(target_arch = "x86")]
    {
        &[3]
    }
    #[cfg(target_arch = "x86_64")]
    {
        &[62, 3]
    }
    #[cfg(target_arch = "arm")]
    {
        &[40]
    }
    #[cfg(target_arch = "aarch64")]
    {
        &[183, 40]
    }
    #[cfg(target_arch = "riscv64")]
    {
        &[243]
    }
    #[cfg(target_arch = "loongarch64")]
    {
        &[258]
    }
    #[cfg(target_arch = "powerpc")]
    {
        &[20]
    }
    #[cfg(target_arch = "powerpc64")]
    {
        &[21, 20]
    }
    #[cfg(target_arch = "s390x")]
    {
        &[22]
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
    )))]
    {
        &[]
    }
}

fn elf_machine_may_execute(machine: u16) -> bool {
    let machines = executable_elf_machines();
    machines.is_empty() || machines.contains(&machine)
}

enum ElfImage<'a> {
    File(&'a File),
    Bytes(&'a [u8]),
}

impl ElfImage<'_> {
    fn read_exact_at(&self, buf: &mut [u8], offset: usize) -> io::Result<()> {
        match self {
            Self::File(file) => file.read_exact_at(buf, offset as u64),
            Self::Bytes(bytes) => bytes
                .get(offset..)
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .read_exact(buf),
        }
    }
}

fn read_elf_interpreter(image: ElfImage<'_>, header: &[u8]) -> Result<ElfInterpreter> {
    const EI_CLASS: usize = 4;
    const EI_DATA: usize = 5;
    const E_ENTRY: usize = 24;
    const E_TYPE: usize = 16;
    const E_MACHINE: usize = 18;
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const ELFCLASS32: u8 = 1;
    const ELFCLASS64: u8 = 2;
    const NATIVE_ELF_DATA: u8 = if cfg!(target_endian = "little") { 1 } else { 2 };
    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;

    if header.len() < 0x34 || &header[..4] != ELF_MAGIC {
        return Ok(ElfInterpreter::Invalid);
    }

    if header[EI_DATA] != NATIVE_ELF_DATA {
        return Ok(ElfInterpreter::Invalid);
    }

    let e_type = read_u16(header, E_TYPE)?;
    if !matches!(e_type, ET_EXEC | ET_DYN) {
        return Ok(ElfInterpreter::Invalid);
    }
    let e_machine = read_u16(header, E_MACHINE)?;
    if !elf_machine_may_execute(e_machine) {
        return Ok(ElfInterpreter::Invalid);
    }

    let class = header[EI_CLASS];
    let (phoff, phentsize, phnum, expected_phentsize, entry) = match class {
        ELFCLASS32 => (
            read_u32(header, 28)? as usize,
            usize::from(read_u16(header, 42)?),
            usize::from(read_u16(header, 44)?),
            32,
            u64::from(read_u32(header, E_ENTRY)?),
        ),
        ELFCLASS64 if header.len() >= 0x40 => {
            let Ok(phoff) = usize::try_from(read_u64(header, 32)?) else {
                return Ok(ElfInterpreter::Invalid);
            };
            (
                phoff,
                usize::from(read_u16(header, 54)?),
                usize::from(read_u16(header, 56)?),
                56,
                read_u64(header, E_ENTRY)?,
            )
        }
        _ => return Ok(ElfInterpreter::Invalid),
    };
    // Linux requires the native ELF program-header size, not an extensible
    // stride. Rejected files need execvp's shell fallback grant.
    if phentsize != expected_phentsize {
        return Ok(ElfInterpreter::Invalid);
    }

    // At most u16::MAX entries of 32 or 56 bytes each.
    let phdr_len = phentsize * phnum;
    if phdr_len > ELF_PROGRAM_HEADER_TABLE_MAX_LEN {
        return Ok(ElfInterpreter::Invalid);
    }
    let mut phdrs = vec![0u8; phdr_len];
    if let Err(err) = image.read_exact_at(&mut phdrs, phoff) {
        return if elf_read_error_is_invalid(&err) {
            Ok(ElfInterpreter::Invalid)
        } else {
            Err(err).context("read ELF program headers")
        };
    }

    let mut has_load_segment = false;
    let mut has_executable_entry_load_segment = false;
    let mut detected_interpreter = None;
    for phdr in phdrs.chunks_exact(phentsize) {
        let p_type = read_u32(phdr, 0)?;
        if p_type != PT_LOAD && p_type != PT_INTERP {
            continue;
        }
        // Linux uses the first PT_INTERP. Later entries are ignored, including
        // invalid ranges, and must not replace or broaden the loader grant.
        if p_type == PT_INTERP && detected_interpreter.is_some() {
            continue;
        }

        let (offset, filesz, vaddr, memsz, flags) = if class == ELFCLASS32 {
            (
                read_u32(phdr, 4)? as usize,
                read_u32(phdr, 16)? as usize,
                u64::from(read_u32(phdr, 8)?),
                u64::from(read_u32(phdr, 20)?),
                read_u32(phdr, 24)?,
            )
        } else {
            let offset = usize::try_from(read_u64(phdr, 8)?);
            let filesz = usize::try_from(read_u64(phdr, 32)?);
            let (Ok(offset), Ok(filesz)) = (offset, filesz) else {
                return Ok(ElfInterpreter::Invalid);
            };
            (
                offset,
                filesz,
                read_u64(phdr, 16)?,
                read_u64(phdr, 40)?,
                read_u32(phdr, 4)?,
            )
        };
        if p_type == PT_LOAD {
            // File-backed mappings may extend past EOF. The executable can
            // still run if it never accesses those pages; only PT_INTERP must
            // be fully readable here to discover the loader.
            has_load_segment = true;
            if !elf_load_segment_is_valid(filesz, vaddr, memsz) {
                return Ok(ElfInterpreter::Invalid);
            }
            if elf_entry_is_in_executable_load_segment(entry, vaddr, memsz, flags) {
                has_executable_entry_load_segment = true;
            }
            continue;
        }
        if filesz == 0 || filesz > ELF_INTERPRETER_MAX_LEN {
            return Ok(ElfInterpreter::Invalid);
        }
        let mut interp = vec![0u8; filesz];
        if let Err(err) = image.read_exact_at(&mut interp, offset) {
            return if elf_read_error_is_invalid(&err) {
                Ok(ElfInterpreter::Invalid)
            } else {
                Err(err).context("read ELF interpreter")
            };
        }
        let Some(interpreter_path) = elf_interpreter_path(&interp) else {
            return Ok(ElfInterpreter::Invalid);
        };
        if interpreter_path.is_empty() {
            return Ok(ElfInterpreter::Invalid);
        }
        detected_interpreter = Some(PathBuf::from(OsString::from_vec(interpreter_path.to_vec())));
    }

    if !has_load_segment || (detected_interpreter.is_none() && !has_executable_entry_load_segment) {
        return Ok(ElfInterpreter::Invalid);
    }
    Ok(detected_interpreter.map_or(ElfInterpreter::NoInterpreter, ElfInterpreter::Interpreter))
}

fn elf_load_segment_is_valid(filesz: usize, vaddr: u64, memsz: u64) -> bool {
    u64::try_from(filesz).is_ok_and(|filesz| filesz <= memsz) && vaddr.checked_add(memsz).is_some()
}

fn elf_entry_is_in_executable_load_segment(entry: u64, vaddr: u64, memsz: u64, flags: u32) -> bool {
    const PF_X: u32 = 1;

    flags & PF_X != 0
        && memsz > 0
        && vaddr
            .checked_add(memsz)
            .is_some_and(|end| (vaddr..end).contains(&entry))
}

fn elf_read_error_is_invalid(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof
    )
}

pub mod bench_support {
    use super::{ELF_MAGIC, ElfImage, ElfInterpreter, parse_shebang, read_elf_interpreter};
    use crate::{Context, Result, bail};

    pub fn resolve_command_args(cmd: &[String], expand_env: bool) -> Result<Vec<String>> {
        let mut args = cmd.to_vec();
        super::resolve_command_args(&mut args, expand_env)?;
        Ok(args)
    }

    pub fn parse_shebang_interpreter(bytes: &[u8]) -> Option<String> {
        parse_shebang(bytes).map(|(path, _)| path.to_string_lossy().into_owned())
    }

    pub fn parse_elf_interpreter(bytes: &[u8]) -> Result<Option<String>> {
        if !bytes.starts_with(ELF_MAGIC) {
            return Ok(None);
        }
        match read_elf_interpreter(ElfImage::Bytes(bytes), bytes)? {
            ElfInterpreter::Invalid => bail!("invalid ELF executable"),
            ElfInterpreter::NoInterpreter => Ok(None),
            ElfInterpreter::Interpreter(path) => path
                .into_os_string()
                .into_string()
                .ok()
                .map(Some)
                .context("ELF interpreter path is not valid UTF-8"),
        }
    }
}

fn elf_interpreter_path(interp: &[u8]) -> Option<&[u8]> {
    // Linux checks the segment's last byte before using it as a C pathname.
    interp.strip_suffix(b"\0")?.split(|&byte| byte == 0).next()
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    read_elf_bytes(bytes, offset).map(u16::from_ne_bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    read_elf_bytes(bytes, offset).map(u32::from_ne_bytes)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    read_elf_bytes(bytes, offset).map(u64::from_ne_bytes)
}

fn read_elf_bytes<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    bytes
        .get(offset..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .context("ELF header read out of bounds")
}

const DEFAULT_STOP_SIGNALS: [libc::c_int; 3] = [SIGTERM, SIGINT, SIGQUIT];

struct SupervisionOptions {
    pgroup_kill: bool,
    warn_on_reap: bool,
    grace_ms: Option<u64>,
    stop_signal: Option<libc::c_int>,
}

impl From<Cli> for SupervisionOptions {
    fn from(cli: Cli) -> Self {
        Self {
            pgroup_kill: cli.pgroup_kill,
            warn_on_reap: cli.warn_on_reap,
            grace_ms: cli.grace_ms,
            stop_signal: cli
                .stop_signal
                .map(crate::StopSignal::number)
                .filter(|sig| !DEFAULT_STOP_SIGNALS.contains(sig)),
        }
    }
}

impl SupervisionOptions {
    fn termination_signals(&self) -> impl Iterator<Item = libc::c_int> {
        DEFAULT_STOP_SIGNALS.into_iter().chain(self.stop_signal)
    }

    fn is_termination_signal(&self, sig: libc::c_int) -> bool {
        self.termination_signals().any(|candidate| candidate == sig)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShutdownDeadline {
    At(Instant),
    Never,
}

impl ShutdownDeadline {
    fn after(now: Instant, millis: u64) -> Self {
        now.checked_add(Duration::from_millis(millis))
            .map_or(Self::Never, Self::At)
    }

    fn remaining(self, now: Instant) -> Duration {
        match self {
            Self::At(deadline) => deadline.saturating_duration_since(now),
            Self::Never => Duration::MAX,
        }
    }

    fn poll_timeout(self) -> PollTimeout {
        PollTimeout::from_duration(self.remaining(Instant::now()))
    }

    fn expired(self) -> bool {
        self.remaining(Instant::now()).is_zero()
    }
}

const SIGNAL_BATCH_LIMIT: usize = 64;
const CLEANUP_TIMEOUT_MS: u64 = 500;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Shutdown {
    #[default]
    Running,
    External,
    Timed(ShutdownDeadline),
    SecondStop,
    Escalated,
}

impl Shutdown {
    fn escalation_reason(self) -> Option<&'static str> {
        match self {
            Self::SecondStop => Some("second stop signal"),
            Self::Timed(deadline) if deadline.expired() => Some("grace period expired"),
            _ => None,
        }
    }
}

#[derive(Default)]
struct SignalDelivery {
    group: bool,
    direct: bool,
}

impl SignalDelivery {
    fn sent(&self) -> bool {
        self.group || self.direct
    }
}

#[derive(Default)]
struct ShutdownReport {
    shutdown: Shutdown,
    first_stop: Option<Instant>,
    main_exit: Option<(i32, Instant)>,
    reaped_secondary: u64,
    sigkill: SignalDelivery,
}

impl ShutdownReport {
    // Forwarding and diagnostics count toward the same grace period as the service.
    fn record_stop(&mut self, grace_ms: Option<u64>) -> bool {
        match self.shutdown {
            Shutdown::Running => {
                let started = Instant::now();
                self.first_stop = Some(started);
                self.shutdown = match grace_ms {
                    Some(ms) => Shutdown::Timed(ShutdownDeadline::after(started, ms)),
                    None => Shutdown::External,
                };
                return true;
            }
            Shutdown::Timed(_) => self.shutdown = Shutdown::SecondStop,
            Shutdown::External | Shutdown::SecondStop | Shutdown::Escalated => {}
        }
        false
    }

    fn main_exited(&mut self, pid: Pid, status: i32, signal: Option<i32>) {
        let now = Instant::now();
        self.main_exit = Some((status, now));
        let cause = std::fmt::from_fn(|f| match signal {
            Some(sig) => write!(f, " ({})", display_signal(sig)),
            None => Ok(()),
        });
        let message = format_args!("main PID {pid} exited with status {status}{cause}");
        if let Some(started) = self.first_stop {
            let ms = (now - started).as_millis();
            logging::info(format_args!("{message} after {ms} ms"));
        } else {
            logging::info(message);
        }
    }
}

fn cleanup_failed_supervision(child_pid: Pid, use_pgroup: bool) {
    if use_pgroup {
        send_signal(true, child_pid, SIGKILL);
    }
    // The main child may have left its original group since startup.
    if let Err(err) = send_process_signal(child_pid, SIGKILL)
        && err != Errno::ESRCH
    {
        logging::warn(format_args!(
            "terminate child after supervision failure: {err}"
        ));
        return;
    }
    // Do not depend on the failed poll/signalfd path, or reap the caller's
    // unrelated children with waitpid(-1).
    loop {
        match waitpid_child(child_pid) {
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => break,
            Ok(_) => continue,
            Err(err) => {
                logging::warn(format_args!("reap child after supervision failure: {err}"));
                break;
            }
        }
    }
}

fn cleanup_failed_process_group(child_pgid: Pid) {
    let deadline = ShutdownDeadline::after(Instant::now(), CLEANUP_TIMEOUT_MS);
    let mut killed = false;
    loop {
        match waitpid_group_nohang(child_pgid) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(_) => continue,
            Err(Errno::ECHILD) => return,
            Err(err) => {
                logging::warn(format_args!(
                    "reap child group after supervision failure: {err}"
                ));
                return;
            }
        }
        if !killed {
            // A live, waitable child proves this group is still ours. Merely
            // retaining the reaped main child's numeric PGID would not: it may
            // have been reused by an unrelated process after the group exited.
            if let Err(err) = send_process_group_signal(child_pgid, SIGKILL) {
                logging::warn(format_args!(
                    "terminate child group after supervision failure: {err}"
                ));
                return;
            }
            killed = true;
            continue;
        }
        let remaining = deadline.remaining(Instant::now());
        if remaining.is_zero() {
            logging::warn(format_args!(
                "child group still waitable after supervision failure cleanup"
            ));
            return;
        }
        // The ordinary poll/signalfd path has failed. Keep this final reap
        // bounded, including when group signaling could reach only some members.
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn supervise_child(
    options: &SupervisionOptions,
    child_pid: Pid,
    signal_fd: &mut SignalFd,
    report: &mut ShutdownReport,
    mut terminal_job: Option<&mut TerminalJob>,
) -> Result<(i32, Duration)> {
    let use_pgroup = options.pgroup_kill;
    let grace_ms = options.grace_ms;
    let (status, exited_at) = loop {
        if let Some(tty) = terminal_job.as_deref_mut() {
            tty.release_child_when_ready(signal_fd)?;
        }
        let terminal_job = terminal_job.as_deref();
        let poll_timeout = match report.shutdown {
            Shutdown::Timed(deadline) => deadline.poll_timeout(),
            _ => PollTimeout::BLOCK,
        };
        signal_fd.poll(poll_timeout).context("poll")?;
        let mut job_status = None;
        let mut budget = SIGNAL_BATCH_LIMIT;
        while let Some(info) = next_batch_signal(options, signal_fd, &mut budget)? {
            let sig = info.ssi_signo.cast_signed();
            if sig == SIGCHLD {
                job_status =
                    handle_sigchld(child_pid, options.warn_on_reap, report)?.or(job_status);
            } else if matches!(sig, SIGTTIN | SIGTTOU) {
                logging::debug(format_args!("ignoring signal {}", sig));
            } else {
                if sig == libc::SIGCONT {
                    job_status = None;
                }
                let delivered_group =
                    terminal_job.and_then(|tty| tty.signaled_foreground_group(&info));
                let log_stop = options.is_termination_signal(sig) && report.record_stop(grace_ms);
                forward_to_main_child(use_pgroup, child_pid, sig, delivered_group, log_stop);
            }
            if report.main_exit.is_some() || report.shutdown.escalation_reason().is_some() {
                break;
            }
        }
        // A full batch or a stop can precede an already pending SIGCHLD.
        // Reap before escalating so only live workers need group cleanup.
        let escalation = report.shutdown.escalation_reason();
        if report.main_exit.is_none() && (budget == 0 || escalation.is_some()) {
            job_status = handle_sigchld(child_pid, options.warn_on_reap, report)?.or(job_status);
        }
        if let Some(exit) = report.main_exit {
            break exit;
        }
        if let Some(reason) = escalation {
            report.sigkill = forward_to_main_child(use_pgroup, child_pid, SIGKILL, None, false);
            report.shutdown = Shutdown::Escalated;
            if report.sigkill.sent() {
                logging::info(format_args!("{reason}; sending SIGKILL"));
            }
        }
        if let Some(WaitStatus::Stopped(_, signal)) = job_status
            && report.shutdown == Shutdown::Running
            && let Some(tty) = terminal_job
            && tty.handle_child_stop(child_pid, signal)
        {
            let owns_cont = signal_fd.accepts(libc::SIGCONT);
            if !use_pgroup && sys::child_has_waitable_transition(child_pid).unwrap_or(false) {
                // We reaped the original stop before stopping ourselves. A new
                // transition means the shared child already resumed. Relaying
                // this CONT again could undo a subsequent keyboard stop.
                let mut cont = SigSet::empty();
                cont.add_raw(libc::SIGCONT);
                if owns_cont
                    && matches!(cont.wait_nohang(), Ok(Some(_)))
                    && options.is_termination_signal(libc::SIGCONT)
                    && report.record_stop(grace_ms)
                {
                    logging::info(format_args!(
                        "received SIGCONT; main PID {child_pid} already resumed"
                    ));
                }
            } else if !owns_cont {
                // Resume the job without consuming the caller's pending CONT.
                forward_to_main_child(use_pgroup, child_pid, libc::SIGCONT, None, false);
            }
        }
    };
    // SIGCHLD can be dequeued before a stop that was already pending when the
    // main child exited. Honor that stop before starting natural-exit cleanup.
    if report.shutdown == Shutdown::Running
        && let Some(info) = take_pending_termination_signal(options, signal_fd)?
    {
        let sig = info.ssi_signo.cast_signed();
        forward_during_cleanup(use_pgroup, child_pid, sig, report.record_stop(grace_ms));
    }
    let cleanup_ms = grace_ms.unwrap_or(CLEANUP_TIMEOUT_MS);
    let cleanup_deadline = match report.shutdown {
        Shutdown::Timed(deadline) => deadline,
        Shutdown::SecondStop | Shutdown::Escalated => ShutdownDeadline::At(exited_at),
        // Exiting as PID 1 would kill adopted workers still draining in the namespace.
        Shutdown::External if use_pgroup || sys::current_process_id().as_raw() == 1 => {
            ShutdownDeadline::Never
        }
        Shutdown::Running | Shutdown::External => ShutdownDeadline::after(exited_at, cleanup_ms),
    };
    // On natural exit the group still needs its first stop signal.
    if use_pgroup && report.shutdown == Shutdown::Running && send_signal(true, child_pid, SIGTERM) {
        logging::info(format_args!("sent SIGTERM to PGID {child_pid}"));
    }
    let done = wait_for_cleanup(
        child_pid,
        options,
        signal_fd,
        cleanup_deadline,
        grace_ms.is_some(),
        report,
    )?;
    if use_pgroup && !done {
        let reap_deadline = ShutdownDeadline::after(Instant::now(), CLEANUP_TIMEOUT_MS);
        // A direct kill of the main child does not cover the original group.
        if !report.sigkill.group && send_signal(true, child_pid, SIGKILL) {
            report.sigkill.group = true;
            logging::info(format_args!("process group still alive; sending SIGKILL"));
        }
        // Sending SIGKILL and observing the worker's exit are separate events.
        // Even with zero grace, give the kernel time to make children waitable.
        if !wait_for_cleanup(child_pid, options, signal_fd, reap_deadline, false, report)? {
            logging::warn(format_args!(
                "process group still alive after waiting {CLEANUP_TIMEOUT_MS} ms for cleanup"
            ));
        }
    }

    Ok((status, exited_at.elapsed()))
}

fn forward_to_main_child(
    use_pgroup: bool,
    child_pid: Pid,
    sig: libc::c_int,
    delivered_group: Option<Pid>,
    log_stop: bool,
) -> SignalDelivery {
    if log_stop && let Some(group) = delivered_group {
        logging::info(format_args!(
            "terminal delivered {} to PGID {group}",
            display_signal(sig)
        ));
    }
    let mut sent = SignalDelivery {
        group: use_pgroup
            && delivered_group != Some(child_pid)
            && forward_signal(true, child_pid, sig, log_stop),
        direct: false,
    };
    // A main command may have moved groups since launch. Send directly
    // only if neither the terminal nor our group signal already targeted it.
    if sent.group || delivered_group.is_some() {
        match process_group_of(child_pid) {
            Ok(group) if Some(group) == delivered_group || (sent.group && group == child_pid) => {
                return sent;
            }
            Err(Errno::ESRCH) => return sent,
            Err(err) => logging::warn(format_args!(
                "query main child process group before direct forwarding: {err}"
            )),
            Ok(_) => {}
        }
    }
    sent.direct = forward_signal(false, child_pid, sig, log_stop);
    sent
}

fn forward_signal(group: bool, pid: Pid, sig: i32, log_stop: bool) -> bool {
    let sent = send_signal(group, pid, sig);
    if log_stop {
        let action = if sent {
            "forwarded"
        } else {
            "could not forward"
        };
        let target = if group { "PGID" } else { "PID" };
        logging::info(format_args!(
            "{action} {} to {target} {pid}",
            display_signal(sig)
        ));
    }
    sent
}

fn forward_during_cleanup(group: bool, pid: Pid, sig: i32, log_stop: bool) {
    if group {
        forward_signal(true, pid, sig, log_stop);
    } else if log_stop {
        logging::info(format_args!(
            "received {} after main PID {pid} exited",
            display_signal(sig)
        ));
    }
}

fn next_batch_signal(
    options: &SupervisionOptions,
    signal_fd: &mut SignalFd,
    budget: &mut usize,
) -> Result<Option<libc::signalfd_siginfo>> {
    // Linux delivers lower-numbered real-time signals first. Reserve the
    // last slot so continuous traffic cannot starve a queued stop signal.
    if *budget == 1
        && let Some(info) = take_pending_termination_signal(options, signal_fd)?
    {
        *budget = 0;
        return Ok(Some(info));
    }
    read_forwardable_signal(signal_fd, budget).context("read signalfd")
}

fn take_pending_termination_signal(
    options: &SupervisionOptions,
    signal_fd: &mut SignalFd,
) -> Result<Option<libc::signalfd_siginfo>> {
    let pending = SigSet::pending().context("query pending shutdown signals")?;
    let mut candidates = options
        .termination_signals()
        .filter(|&sig| signal_fd.accepts(sig) && pending.contains_raw(sig))
        .peekable();
    if candidates.peek().is_none() {
        return Ok(None);
    }
    let mut filter = SigSet::empty();
    for sig in candidates {
        filter.add_raw(sig);
    }
    // Select just the stop signals so a queue of unrelated lower-numbered
    // signals cannot hide shutdown. Leave that queue for ordinary cleanup.
    let mut budget = SIGNAL_BATCH_LIMIT;
    signal_fd
        .with_filter(&filter, |fd| read_forwardable_signal(fd, &mut budget))
        .context("read pending shutdown signal")
}

fn log_reaped_secondary(pid: Pid, warn_on_reap: bool) {
    if warn_on_reap {
        logging::warn(format_args!("reaped secondary PID {}", pid));
    } else {
        logging::debug(format_args!("reaped secondary PID {}", pid));
    }
}

fn handle_sigchld(
    child_pid: Pid,
    warn_on_reap: bool,
    report: &mut ShutdownReport,
) -> Result<Option<WaitStatus>> {
    let mut job_status = None;
    loop {
        match waitpid_any_nohang() {
            Ok(WaitStatus::StillAlive) => break,
            Ok(WaitStatus::Exited(pid, code)) if pid == child_pid => {
                report.main_exited(pid, code, None);
                break;
            }
            Ok(WaitStatus::Signaled(pid, sig)) if pid == child_pid => {
                report.main_exited(pid, 128 + sig, Some(sig));
                break;
            }
            Ok(status) => {
                if matches!(status, WaitStatus::Stopped(pid, _) | WaitStatus::Continued(pid) if pid == child_pid)
                {
                    job_status = Some(status);
                }
                record_wait_status(status, warn_on_reap, report);
            }
            Err(err @ Errno::ECHILD) => {
                return Err(err).context(
                    "main child is no longer waitable before its exit status was observed",
                );
            }
            Err(err) => return Err(err).context("waitpid"),
        }
    }
    Ok(job_status)
}

fn record_wait_status(status: WaitStatus, warn_on_reap: bool, report: &mut ShutdownReport) {
    match status {
        WaitStatus::Exited(pid, _) | WaitStatus::Signaled(pid, _) => {
            report.reaped_secondary += 1;
            log_reaped_secondary(pid, warn_on_reap);
        }
        WaitStatus::Stopped(pid, sig) => {
            logging::debug(format_args!("child PID {pid} stopped by signal {sig}"));
        }
        WaitStatus::Continued(_) | WaitStatus::StillAlive => {}
    }
}

fn wait_for_cleanup(
    child_pid: Pid,
    options: &SupervisionOptions,
    signal_fd: &mut SignalFd,
    deadline: ShutdownDeadline,
    interruptible: bool,
    report: &mut ShutdownReport,
) -> Result<bool> {
    let use_pgroup = options.pgroup_kill;
    loop {
        let mut interrupted = false;
        // Bound each batch so a continuous stream cannot postpone cleanup.
        let mut budget = SIGNAL_BATCH_LIMIT;
        while let Some(info) = next_batch_signal(options, signal_fd, &mut budget)? {
            let sig = info.ssi_signo.cast_signed();
            if matches!(sig, SIGCHLD | SIGTTIN | SIGTTOU) {
                continue;
            }
            let stop = options.is_termination_signal(sig);
            let first_stop = stop && report.record_stop(options.grace_ms);
            forward_during_cleanup(use_pgroup, child_pid, sig, first_stop);
            // Natural exit already signals the group. Without -g, the first
            // stop must still give adopted workers the remaining grace time.
            interrupted = interruptible && stop && (use_pgroup || !first_stop);
            if interrupted || deadline.expired() {
                break;
            }
        }
        let children_gone = reap_available_children(options.warn_on_reap, report)?;
        let done = if use_pgroup {
            !process_group_exists(child_pid)
                .with_context(|| format!("query process group {child_pid}"))?
        } else {
            children_gone
        };
        if done {
            return Ok(true);
        }
        let remaining = deadline.remaining(Instant::now());
        if interrupted || remaining.is_zero() {
            return Ok(false);
        }
        // Only a group can contain processes whose exit won't wake our signalfd.
        let wait = if use_pgroup {
            remaining.min(Duration::from_millis(10))
        } else {
            remaining
        };
        signal_fd
            .poll(PollTimeout::from_duration(wait))
            .context("poll during child cleanup")?;
    }
}

fn reap_available_children(warn_on_reap: bool, report: &mut ShutdownReport) -> Result<bool> {
    loop {
        match waitpid_any_nohang() {
            Ok(WaitStatus::StillAlive) => return Ok(false),
            Ok(status) => record_wait_status(status, warn_on_reap, report),
            Err(Errno::ECHILD) => return Ok(true),
            Err(err) => return Err(err).context("waitpid"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{test_dir, unique_test_name};
    use std::os::unix::fs::PermissionsExt;

    fn write_executable(path: &Path, content: impl AsRef<[u8]>) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn detect_exec_interpreter(bytes: impl AsRef<[u8]>) -> Option<ExecInterpreter> {
        let root = test_dir("interpreter");
        let path = root.join("program");
        write_executable(&path, bytes);
        let pinned = PinnedPath::open(&path, PathRuleKind::Any).unwrap();
        detect_pinned_exec_interpreter(&pinned).unwrap()
    }

    fn includes_path(allowed: &PinnedPaths, path: &Path) -> bool {
        allowed.contains_key(path.canonicalize().unwrap().as_os_str().as_bytes())
    }

    fn context_at(dir: &Path) -> ExecContext {
        ExecContext {
            cwd: Some(dir.to_owned()),
            ..ExecContext::from_env([])
        }
    }

    #[test]
    fn signal_lookup_accepts_variants_with_or_without_prefix() {
        use crate::signals::ParentDeathSignal;

        for (name, number) in [
            ("TERM", libc::SIGTERM),
            ("SIGTERM", libc::SIGTERM),
            ("TSTP", libc::SIGTSTP),
        ] {
            assert_eq!(name.parse::<ParentDeathSignal>().unwrap().number, number);
        }
    }

    #[test]
    fn reaping_without_children_succeeds() {
        let _lock = CHILD_TEST_LOCK.lock().unwrap();
        assert!(reap_available_children(false, &mut ShutdownReport::default()).unwrap());
    }

    #[test]
    fn sigchld_without_waitable_main_child_errors() {
        let _lock = CHILD_TEST_LOCK.lock().unwrap();
        let err = handle_sigchld(
            Pid::from_raw(i32::MAX),
            false,
            &mut ShutdownReport::default(),
        )
        .expect_err("missing main child status must be explicit");

        assert!(
            format!("{err:#}").contains("main child is no longer waitable"),
            "unexpected error: {err:#}"
        );
        let cause = std::error::Error::source(&err).expect("waitpid error");
        assert_eq!(
            cause.to_string(),
            io::Error::from_raw_os_error(libc::ECHILD).to_string()
        );
    }

    #[test]
    fn write_no_dev_alone_does_not_request_write_restriction() {
        let cli = Cli {
            write_no_dev: true,
            ..Cli::default()
        };

        assert!(build_landlock_config(&cli).unwrap().is_none());
    }

    #[test]
    fn write_no_dev_modifies_write_restriction_when_requested() {
        let cli = Cli {
            write_restrict: true,
            write_no_dev: true,
            ..Cli::default()
        };

        let config = build_landlock_config(&cli)
            .unwrap()
            .expect("write restriction config");
        assert!(config.write_requested);
        assert!(config.dev_dir.is_none());
    }

    #[test]
    fn exec_allow_symlink_stores_only_canonical_target() {
        use std::os::unix::fs::symlink;

        let root = test_dir("exec-allow-symlink");
        let target = root.join("target");
        let link = root.join("link");
        std::fs::write(&target, b"not-an-elf\n").expect("write target");
        symlink(&target, &link).expect("create symlink");

        let cli = Cli {
            exec_allow: vec![link.to_string_lossy().into_owned()],
            ..Cli::default()
        };
        let config = build_landlock_config(&cli)
            .expect("build config")
            .expect("exec allow config");
        assert_eq!(config.exec_allow_paths.len(), 1);
        assert_eq!(
            config.exec_allow_paths[0].path(),
            target.canonicalize().unwrap()
        );
    }

    #[test]
    fn exec_allow_non_executable_file_skips_interpreter_probe() {
        let root = test_dir("exec-allow-nonexec");
        let path = root.join("not-executable");
        let mut bytes = minimal_elf64();
        bytes[54..56].copy_from_slice(&1u16.to_le_bytes());
        std::fs::write(&path, bytes).expect("write invalid non-exec elf");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cli = Cli {
            exec_allow: vec![path.to_string_lossy().into_owned()],
            ..Cli::default()
        };
        let config = build_landlock_config(&cli)
            .expect("non-executable exec allow path should not be probed as ELF")
            .expect("exec allow config");
        assert_eq!(config.exec_allow_paths.len(), 1);
    }

    #[test]
    fn main_exec_auto_allow_skips_missing_program() {
        let mut unique = PinnedPaths::new();

        ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Auto,
                "/definitely/missing/tino-test-binary",
            )
            .expect("missing main program should be left to execvp");

        assert!(unique.is_empty());
    }

    #[test]
    fn main_exec_auto_allow_skips_non_executable_program_paths() {
        let root = test_dir("main-exec-nonexec");
        let directory = root.join("directory");
        let file = root.join("file");
        let fifo = root.join("fifo");
        std::fs::create_dir_all(&directory).expect("create main command directory");
        std::fs::write(&file, b"not executable\n").expect("write non-executable main file");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o700) }, 0);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        for path in [&directory, &file, &fifo] {
            let mut unique = PinnedPaths::new();
            ExecContext::from_env([])
                .insert_exec_path(&mut unique, ExecAllowMode::Auto, &path.to_string_lossy())
                .expect("non-executable main path should be left to execvp");

            assert!(
                unique.is_empty(),
                "auto main exec allowlist must not broaden for {path:?}: {unique:?}"
            );
        }
    }

    #[test]
    fn explicit_exec_allow_still_accepts_directory_paths() {
        let root = test_dir("explicit-exec-dir");

        let cli = Cli {
            exec_allow: vec![root.to_string_lossy().into_owned()],
            ..Cli::default()
        };
        let config = build_landlock_config(&cli)
            .expect("explicit directory exec allow should build")
            .expect("exec allow config");
        assert_eq!(config.exec_allow_paths.len(), 1);
        assert_eq!(
            config.exec_allow_paths[0].path(),
            root.canonicalize().unwrap()
        );
    }

    #[test]
    fn main_exec_auto_allow_skips_missing_env_shebang_command() {
        let missing = unique_test_name("missing-interpreter");
        let root = test_dir("main-exec-missing-env");
        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env {missing}\n"));

        let mut allowed = PinnedPaths::new();
        ExecContext::from_env([])
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("missing shebang command should be left to child execution");

        assert!(
            includes_path(&allowed, &script),
            "script itself must still be auto-allowed: {allowed:?}"
        );
        assert!(
            allowed
                .values()
                .all(|path| !path.path().ends_with(&missing)),
            "missing env shebang command must not be resolved from an unrelated path: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_skips_invalid_utf8_env_shebang_argument() {
        let root = test_dir("main-exec-invalid-env");
        let script = root.join("script");
        write_executable(&script, b"#!/usr/bin/env python\xff\n");

        let mut allowed = PinnedPaths::new();
        ExecContext::from_env([])
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("invalid env shebang argument should be left to child execution");

        assert!(
            includes_path(&allowed, &script),
            "script itself must still be auto-allowed: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_respects_env_shebang_path_assignment() {
        let root = test_dir("main-exec-env-path");
        let parent_path_dir = root.join("parent-path");
        let shebang_path_dir = root.join("shebang-path");
        std::fs::create_dir_all(&parent_path_dir).expect("create parent PATH dir");
        std::fs::create_dir_all(&shebang_path_dir).expect("create shebang PATH dir");
        let parent_tool = parent_path_dir.join("python3");
        write_executable(&parent_tool, b"parent python\n");

        let script = root.join("script");
        write_executable(&script, "#!/usr/bin/env -S -i PATH=shebang-path python3\n");

        let mut context =
            ExecContext::from_env([("PATH".into(), parent_path_dir.into_os_string())]);
        context.cwd = Some(root.to_path_buf());
        let mut allowed = PinnedPaths::new();
        context
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("missing shebang PATH command should not fall back to parent PATH");

        assert!(
            !includes_path(&allowed, &parent_tool),
            "shebang PATH must not fall back to parent PATH: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_respects_env_unset_path() {
        let root = test_dir("main-exec-env-unset-path");
        let parent_path_dir = root.join("parent-path");
        std::fs::create_dir_all(&parent_path_dir).expect("create parent PATH dir");
        let parent_tool = parent_path_dir.join("python3");
        write_executable(&parent_tool, b"parent python\n");

        let context = ExecContext::from_env([("PATH".into(), parent_path_dir.into_os_string())]);
        for (idx, shebang) in [
            "#!/usr/bin/env -S -u PATH python3\n",
            "#!/usr/bin/env -S -uPATH python3\n",
            "#!/usr/bin/env -S --unset PATH python3\n",
            "#!/usr/bin/env -S --unset=PATH python3\n",
        ]
        .into_iter()
        .enumerate()
        {
            let script = root.join(format!("script-{idx}"));
            write_executable(&script, shebang);

            let mut allowed = PinnedPaths::new();
            context
                .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
                .expect("unset PATH shebang should not use parent PATH");

            assert!(
                !includes_path(&allowed, &parent_tool),
                "env -u PATH must not fall back to parent PATH: {allowed:?}"
            );
        }
    }

    #[test]
    fn main_exec_auto_allow_respects_env_ignore_before_split() {
        let command = unique_test_name("parent-only-tool");
        let root = test_dir("main-exec-env-ignore-split");
        let parent_path_dir = root.join("parent-path");
        std::fs::create_dir_all(&parent_path_dir).expect("create parent PATH dir");
        let parent_tool = parent_path_dir.join(&command);
        write_executable(&parent_tool, b"parent-only tool\n");

        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env -iS {command}\n"));

        let context = ExecContext::from_env([("PATH".into(), parent_path_dir.into_os_string())]);
        let mut allowed = PinnedPaths::new();
        context
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("env -iS shebang should not use parent PATH");

        assert!(
            !includes_path(&allowed, &parent_tool),
            "env -i before -S must not fall back to parent PATH: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_respects_env_chdir_for_relative_path() {
        let root = test_dir("main-exec-env-chdir");
        let app_dir = root.join("app");
        let app_bin = app_dir.join("bin");
        let other_bin = root.join("bin");
        std::fs::create_dir_all(&app_bin).expect("create app bin dir");
        std::fs::create_dir_all(&other_bin).expect("create other bin dir");
        let expected_tool = app_bin.join("tool");
        let wrong_tool = other_bin.join("tool");
        for tool in [&expected_tool, &wrong_tool] {
            write_executable(tool, b"fake tool\n");
        }
        let script = root.join("script");
        write_executable(&script, "#!/usr/bin/env -S --chdir app PATH=bin tool\n");

        let mut allowed = PinnedPaths::new();
        context_at(&root)
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("relative shebang PATH should resolve after env --chdir");

        assert!(
            includes_path(&allowed, &expected_tool),
            "expected env --chdir target to be allowed: {allowed:?}"
        );
        assert!(
            !includes_path(&allowed, &wrong_tool),
            "relative shebang PATH must be resolved after chdir: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_skips_directory_shebang_interpreter() {
        let root = test_dir("main-exec-dir-shebang");
        let interpreter_dir = root.join("interpreter-dir");
        std::fs::create_dir_all(&interpreter_dir).expect("create interpreter directory");
        let script = root.join("script");
        write_executable(&script, "#!./interpreter-dir\necho should-not-run\n");

        let mut allowed = PinnedPaths::new();
        context_at(&root)
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, &script.to_string_lossy())
            .expect("directory shebang interpreter should be left to child execution");

        assert!(
            includes_path(&allowed, &script),
            "script itself must still be auto-allowed: {allowed:?}"
        );
        assert!(
            !includes_path(&allowed, &interpreter_dir),
            "directory shebang interpreter must not broaden exec allowlist: {allowed:?}"
        );
    }

    #[test]
    fn main_exec_auto_allow_prefers_executable_path_candidate() {
        let root = test_dir("main-exec-path");
        let first_dir = root.join("first");
        let second_dir = root.join("second");
        std::fs::create_dir_all(&first_dir).expect("create first PATH dir");
        std::fs::create_dir_all(&second_dir).expect("create second PATH dir");
        let first_tool = first_dir.join("tool");
        let second_tool = second_dir.join("tool");
        std::fs::write(&first_tool, b"not executable\n").expect("write first tool");
        std::fs::set_permissions(&first_tool, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_executable(&second_tool, b"executable\n");
        let path = std::env::join_paths([&first_dir, &second_dir]).expect("join PATH");

        let context = ExecContext::from_env([("PATH".into(), path)]);
        let mut allowed = PinnedPaths::new();
        context
            .insert_exec_path(&mut allowed, ExecAllowMode::Auto, "tool")
            .expect("resolve main exec candidate");

        assert!(!includes_path(&allowed, &first_tool));
        assert!(includes_path(&allowed, &second_tool));
    }

    #[test]
    fn env_path_assignments_are_local_and_last_assignment_wins() {
        let context = ExecContext::from_env([("PATH".into(), "/parent".into())]);
        let command = env_shebang_command("-S PATH=/first PATH=/last tool", &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            command.context.search_path(OsString::new),
            OsStr::new("/last")
        );
        assert_eq!(context.search_path(OsString::new), OsStr::new("/parent"));
    }

    #[test]
    fn exec_path_resolution_uses_first_inherited_path_like_execvp() {
        let context = ExecContext::from_env([
            ("PATH".into(), "/bin".into()),
            ("PATH".into(), "/dev/null".into()),
        ]);
        let mut paths = PinnedPaths::new();
        context
            .insert_exec_path(&mut paths, ExecAllowMode::Auto, "sh")
            .unwrap();
        let shell = Path::new("/bin/sh").canonicalize().unwrap();
        assert!(paths.contains_key(shell.as_os_str().as_bytes()));
    }

    #[test]
    fn exec_path_resolution_uses_default_path_when_path_unset() {
        let context = ExecContext::from_env([]);

        let shell = Path::new("/bin/sh").canonicalize().unwrap();
        let mut auto = PinnedPaths::new();
        context
            .insert_exec_path(&mut auto, ExecAllowMode::Auto, "sh")
            .expect("resolve main exec candidate");
        let mut explicit = PinnedPaths::new();
        context
            .insert_exec_path(&mut explicit, ExecAllowMode::Strict, "sh")
            .expect("resolve explicit exec allow");

        assert!(auto.contains_key(shell.as_os_str().as_bytes()));
        assert!(explicit.contains_key(shell.as_os_str().as_bytes()));
    }

    #[test]
    fn explicit_exec_allow_still_rejects_missing_program() {
        let mut unique = PinnedPaths::new();

        let err = ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                "/definitely/missing/tino-test-binary",
            )
            .expect_err("explicit missing exec allow path must fail");

        assert!(
            format!("{err:#}").contains("open exec allow path"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn explicit_exec_allow_missing_path_escapes_control_bytes() {
        let mut unique = PinnedPaths::new();

        let err = ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                "/definitely/missing/tino-\u{1b}[31m",
            )
            .expect_err("explicit missing exec allow path must fail");
        let message = format!("{err:#}");

        assert!(message.contains(r"\x1b"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn write_allow_missing_path_escapes_control_bytes() {
        let cli = Cli {
            write_allow: vec!["/definitely/missing/tino-\u{1b}[31m".into()],
            ..Cli::default()
        };

        let Err(err) = build_landlock_config(&cli) else {
            panic!("missing write allow path must fail");
        };
        let message = format!("{err:#}");

        assert!(message.contains(r"\x1b"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn device_ioctl_allow_missing_path_escapes_control_bytes() {
        let cli = Cli {
            device_ioctl_allow: vec!["/definitely/missing/tino-\u{1b}[31m".into()],
            ..Cli::default()
        };

        let Err(err) = build_landlock_config(&cli) else {
            panic!("missing device ioctl allow path must fail");
        };
        let message = format!("{err:#}");

        assert!(message.contains(r"\x1b"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn explicit_exec_allow_missing_path_command_escapes_control_bytes() {
        let mut unique = PinnedPaths::new();

        let err = ExecContext::from_env([])
            .insert_exec_path(&mut unique, ExecAllowMode::Strict, "missing-\u{1b}[31m")
            .expect_err("explicit missing exec allow command must fail");
        let message = format!("{err:#}");

        assert!(message.contains(r"\u{1b}"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn explicit_exec_allow_rejects_missing_env_shebang_command() {
        let missing = unique_test_name("missing-interpreter");
        let root = test_dir("explicit-exec-missing-env");
        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env {missing}\n"));

        let mut unique = PinnedPaths::new();
        let err = ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit exec allow should strictly validate shebang dependencies");

        assert!(
            format!("{err:#}").contains(&missing),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn explicit_exec_allow_rejects_invalid_utf8_env_shebang_argument() {
        let root = test_dir("explicit-exec-invalid-env");
        let script = root.join("script");
        write_executable(&script, b"#!/usr/bin/env python\xff\n");

        let mut unique = PinnedPaths::new();
        let err = ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit exec allow should reject unresolved shebang dependency");

        assert!(
            format!("{err:#}").contains("env shebang argument is not valid UTF-8"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn explicit_exec_allow_missing_env_shebang_command_escapes_control_bytes() {
        let missing = unique_test_name("missing-\u{1b}[31m");
        let root = test_dir("explicit-exec-missing-env-escape");
        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env {missing}\n"));

        let mut unique = PinnedPaths::new();
        let err = ExecContext::from_env([])
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit exec allow should reject missing shebang dependency");
        let message = format!("{err:#}");

        assert!(
            message.contains(r"\u{1b}"),
            "expected escaped control byte in error: {message}"
        );
        assert!(
            !message.contains('\u{1b}'),
            "error must not emit raw terminal control bytes: {message}"
        );
    }

    #[test]
    fn explicit_exec_allow_rejects_missing_env_path_assignment_command() {
        let root = test_dir("explicit-exec-env-path");
        let shebang_path_dir = root.join("shebang-path");
        std::fs::create_dir_all(&shebang_path_dir).expect("create explicit shebang PATH dir");
        let script = root.join("script");
        write_executable(&script, "#!/usr/bin/env -S -i PATH=shebang-path python3\n");

        let mut unique = PinnedPaths::new();
        let err = context_at(&root)
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit exec allow should reject missing shebang PATH command");

        assert!(
            format!("{err:#}").contains("from shebang PATH"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn explicit_exec_allow_respects_env_ignore_before_split() {
        let command = unique_test_name("parent-only-tool");
        let root = test_dir("explicit-exec-env-ignore-split");
        let parent_path_dir = root.join("parent-path");
        std::fs::create_dir_all(&parent_path_dir).expect("create parent PATH dir");
        let parent_tool = parent_path_dir.join(&command);
        write_executable(&parent_tool, b"parent-only tool\n");

        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env -iS {command}\n"));

        let context = ExecContext::from_env([("PATH".into(), parent_path_dir.into_os_string())]);
        let mut unique = PinnedPaths::new();
        let err = context
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit env -iS shebang must not use parent PATH");

        assert!(
            format!("{err:#}").contains("from shebang PATH"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn explicit_exec_allow_rejects_directory_shebang_interpreter() {
        let root = test_dir("explicit-dir-shebang");
        let interpreter_dir = root.join("interpreter-dir");
        std::fs::create_dir_all(&interpreter_dir).expect("create interpreter directory");
        let script = root.join("script");
        write_executable(&script, "#!./interpreter-dir\necho should-not-run\n");

        let mut unique = PinnedPaths::new();
        let err = context_at(&root)
            .insert_exec_path(
                &mut unique,
                ExecAllowMode::Strict,
                &script.to_string_lossy(),
            )
            .expect_err("explicit exec allow should reject directory shebang dependency");
        let message = format!("{err:#}");

        assert!(
            message.contains("not an executable file"),
            "unexpected directory shebang error: {message}"
        );
    }

    #[test]
    fn shutdown_grace_starts_at_the_first_recorded_stop() {
        let mut report = ShutdownReport::default();
        assert!(report.record_stop(Some(200)));
        let started = report.first_stop.unwrap();
        let Shutdown::Timed(deadline) = report.shutdown else {
            panic!("expected a timed shutdown");
        };
        assert_eq!(deadline.remaining(started), Duration::from_millis(200));
        assert!(!report.record_stop(Some(200)));
        assert_eq!(report.first_stop, Some(started));
        assert!(report.shutdown == Shutdown::SecondStop);
    }

    #[test]
    fn huge_grace_period_does_not_panic() {
        let _deadline = ShutdownDeadline::after(Instant::now(), u64::MAX);
    }

    #[test]
    fn never_shutdown_deadline_uses_max_poll_timeout() {
        assert_eq!(ShutdownDeadline::Never.poll_timeout(), PollTimeout::MAX);
    }

    #[test]
    fn elf_interpreter_field_requires_a_final_nul_and_accepts_padding() {
        let name = b"/lib/ld.so";
        assert_eq!(elf_interpreter_path(b"/lib/ld.so\0"), Some(&name[..]));
        assert_eq!(elf_interpreter_path(b"/lib/ld.so\0\0"), Some(&name[..]));
        assert_eq!(elf_interpreter_path(b"/lib/ld.so\0x"), None);
    }

    #[test]
    fn benchmark_elf_parser_rejects_an_interpreter_without_a_load_segment() {
        let mut bytes = minimal_elf64_with_interpreter(256, b"/lib/ld.so");
        bytes[64..68].fill(0);
        assert!(bench_support::parse_elf_interpreter(&bytes).is_err());
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn benchmark_elf_parser_checks_program_headers_and_interpreter_ranges() {
        let interpreter = b"/lib/ld.so";
        let original = minimal_elf64_with_interpreter(256, interpreter);
        assert_eq!(
            bench_support::parse_elf_interpreter(&original)
                .unwrap()
                .as_deref(),
            Some("/lib/ld.so")
        );
        let interp_ph = 64 + 56;
        for (offset, replacement) in [
            (32, &u64::MAX.to_le_bytes()[..]),
            (54, &1u16.to_le_bytes()[..]),
            (interp_ph + 8, &u64::MAX.to_le_bytes()[..]),
            (
                interp_ph + 32,
                &(interpreter.len() as u64).to_le_bytes()[..],
            ),
        ] {
            let mut bytes = original.clone();
            bytes[offset..offset + replacement.len()].copy_from_slice(replacement);
            assert!(
                bench_support::parse_elf_interpreter(&bytes).is_err(),
                "field at {offset}"
            );
        }
    }

    #[test]
    fn detect_exec_interpreters_reads_elf_interpreter_segment_directly() {
        let interpreter = "/lib64/ld-linux-x86-64.so.2";
        let bytes = minimal_elf64_with_interpreter(8192, interpreter.as_bytes());

        let detected = detect_exec_interpreter(bytes);

        assert_eq!(
            detected,
            Some(ExecInterpreter::ElfLoader(interpreter.into()))
        );
    }

    #[test]
    fn detect_exec_interpreters_preserves_non_utf8_elf_interpreter_path() {
        use std::os::unix::ffi::OsStringExt;
        let interpreter = b"/tmp/tino-ld-\xff";
        let bytes = minimal_elf64_with_interpreter(8192, interpreter);

        let detected = detect_exec_interpreter(bytes);

        assert_eq!(
            detected,
            Some(ExecInterpreter::ElfLoader(PathBuf::from(
                OsString::from_vec(interpreter.to_vec())
            )))
        );
    }

    #[test]
    fn detect_exec_interpreters_rejects_unterminated_elf_interpreter_path() {
        let interpreter = b"/lib64/ld-linux-x86-64.so.2";
        let mut bytes = minimal_elf64_with_interpreter(8192, interpreter);
        let interp_ph = 64 + 56;
        bytes[interp_ph + 32..interp_ph + 40]
            .copy_from_slice(&(interpreter.len() as u64).to_le_bytes());

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_malformed_elf() {
        let interpreter = detect_exec_interpreter(b"\x7FELFnot really elf\n");

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_accepts_load_mappings_past_eof() {
        let mut bytes = minimal_elf64_with_interpreter(256, b"/lib/ld-test.so");
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes());
        let ph = 64 + 2 * 56;
        bytes[ph..ph + 56].fill(0);
        bytes[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
        bytes[ph + 8..ph + 16].copy_from_slice(&0x10_0000u64.to_le_bytes());
        bytes[ph + 16..ph + 24].copy_from_slice(&0x50_0000u64.to_le_bytes());
        bytes[ph + 40..ph + 48].copy_from_slice(&4096u64.to_le_bytes());
        bytes[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());
        for filesz in [0u64, 1, 4096] {
            bytes[ph + 32..ph + 40].copy_from_slice(&filesz.to_le_bytes());
            assert_eq!(
                detect_exec_interpreter(&bytes),
                Some(ExecInterpreter::ElfLoader(PathBuf::from("/lib/ld-test.so"))),
                "filesz={filesz}"
            );
        }
    }

    #[test]
    fn detect_exec_interpreters_rejects_oversized_program_header_entries() {
        let mut bytes = minimal_elf64_with_interpreter(256, b"/lib/ld-test.so");
        // Keep all original segments valid, but move the program-header table
        // and pad each entry. Linux rejects this stride before using PT_INTERP.
        let table = bytes[64..64 + 2 * 56].to_vec();
        let phoff = bytes.len() as u64;
        for entry in table.as_chunks::<56>().0 {
            bytes.extend_from_slice(entry);
            bytes.extend_from_slice(&[0; 8]);
        }
        bytes[32..40].copy_from_slice(&phoff.to_le_bytes());
        bytes[54..56].copy_from_slice(&64u16.to_le_bytes());

        let interpreter = detect_exec_interpreter(bytes);
        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_elf_without_load_segment() {
        let interpreter = detect_exec_interpreter(minimal_elf64());

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_static_elf_without_executable_entry() {
        let mut bytes = minimal_elf64();
        set_minimal_elf64_load_segment(&mut bytes, 0x0040_0000, 1, 1, 0);

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_overflowing_load_segment() {
        let mut bytes = minimal_elf64();
        set_minimal_elf64_load_segment(&mut bytes, u64::MAX, 0, 1, 1);

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_keeps_valid_static_elf_without_shell_fallback() {
        let mut bytes = minimal_elf64();
        set_minimal_elf64_executable_load_segment(&mut bytes);

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, None);
    }

    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
    ))]
    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_non_native_elf_machine() {
        let mut bytes = minimal_elf64();
        bytes[18..20].copy_from_slice(&0u16.to_le_bytes());
        let load_ph = 64;
        bytes[load_ph..load_ph + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[load_ph + 32..load_ph + 40].copy_from_slice(&1u64.to_le_bytes());

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_elf_with_invalid_program_header_offset() {
        let mut bytes = minimal_elf64();
        bytes[32..40].copy_from_slice(&u64::MAX.to_le_bytes());

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_text_without_shebang() {
        let interpreter = detect_exec_interpreter(b"echo ok\n");

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_empty_shebang() {
        let interpreter = detect_exec_interpreter(b"#!\necho ok\n");

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_adds_execvp_shell_for_unterminated_long_shebang() {
        let mut bytes = b"#!/bin/sh".to_vec();
        bytes.extend(std::iter::repeat_n(b'x', LINUX_BINPRM_BUF_SIZE));
        bytes.extend_from_slice(b"\necho ok\n");

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(interpreter, Some(ExecInterpreter::ShellFallback));
    }

    #[test]
    fn detect_exec_interpreters_limits_shebang_argument_to_kernel_buffer() {
        let mut bytes = b"#!/bin/sh ".to_vec();
        bytes.extend(std::iter::repeat_n(b'x', LINUX_BINPRM_BUF_SIZE));
        bytes.extend_from_slice(b"\necho ok\n");

        let interpreter = detect_exec_interpreter(bytes);

        assert_eq!(
            interpreter,
            Some(ExecInterpreter::Shebang(
                "/bin/sh".into(),
                Some("x".repeat(245).into()),
            ))
        );
    }

    fn parse_shebang_exec_paths(bytes: &[u8]) -> Vec<String> {
        let Some((path, argument)) = parse_shebang(bytes) else {
            return Vec::new();
        };
        let mut paths = vec![path.to_string_lossy().into_owned()];
        if let Some(argument) = argument
            && is_env_interpreter(path.as_os_str().as_bytes())
        {
            match parse_env_argument(argument, &ExecContext::from_env([]), None) {
                Ok(Some(command)) => paths.push(command.command),
                Ok(None) => {}
                Err(reason) => paths.push(reason.to_owned()),
            }
        }
        paths
    }

    #[test]
    fn parse_shebang_exec_paths_uses_last_kernel_visible_terminator() {
        let path = format!("/{}", "x".repeat(252));
        let mut bytes = format!("#!{path} ").into_bytes();
        bytes.extend_from_slice(b"ignored\n");

        assert_eq!(bytes[LINUX_BINPRM_BUF_SIZE - 1], b' ');
        assert_eq!(parse_shebang_exec_paths(&bytes), vec![path]);
    }

    #[test]
    fn parse_shebang_exec_paths_rejects_a_truncated_interpreter() {
        let path = format!("/{}", "x".repeat(253));
        let mut bytes = format!("#!{path} ").into_bytes();
        bytes.extend_from_slice(b"ignored\n");

        assert_eq!(bytes[LINUX_BINPRM_BUF_SIZE], b' ');
        assert!(parse_shebang_exec_paths(&bytes).is_empty());
    }

    #[test]
    fn detect_exec_interpreters_keeps_relative_shebang_interpreter_without_shell_fallback() {
        let interpreter = detect_exec_interpreter(b"#!bad\necho should-not-run\n");

        assert_eq!(
            interpreter,
            Some(ExecInterpreter::Shebang("./bad".into(), None)),
            "relative shebang must not imply /bin/sh fallback"
        );
    }

    #[test]
    fn detect_exec_interpreters_does_not_trim_carriage_return_from_shebang() {
        let interpreter = detect_exec_interpreter(b"#!/bin/sh\r\necho should-not-run\n");

        assert_eq!(
            interpreter,
            Some(ExecInterpreter::Shebang("/bin/sh\r".into(), None)),
            "CR must remain part of the kernel interpreter path"
        );
    }

    #[test]
    fn parse_shebang_exec_paths_detects_direct_interpreter() {
        assert_eq!(
            parse_shebang_exec_paths(b"#!/bin/sh -e\necho ok\n"),
            vec!["/bin/sh"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!interp -e\necho ok\n"),
            vec!["./interp"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!./interp -e\necho ok\n"),
            vec!["./interp"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/bin/sh \xff\n"),
            vec!["/bin/sh"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/bin/sh\r\n"),
            vec!["/bin/sh\r"]
        );
        assert_eq!(parse_shebang_exec_paths(b"#! \t\r\n"), vec!["./\r"]);
    }

    #[test]
    fn shebang_preserves_argument_bytes_up_to_the_first_terminator() {
        for suffix in [b"".as_slice(), b"\nignored", b"\0ignored\n"] {
            let script = [b"#! \t/bin/sh\t  a\tb\r \t".as_slice(), suffix].concat();
            let (path, argument) = parse_shebang(&script).unwrap();
            assert_eq!(path, Path::new("/bin/sh"));
            assert_eq!(argument, Some(OsStr::new("a\tb\r")));
        }
    }

    #[test]
    fn parse_shebang_truncates_full_buffer_arguments_before_last_byte() {
        let prefix = b"#!/usr/bin/env -S ";
        let mut bytes = prefix.to_vec();
        bytes.resize(LINUX_BINPRM_BUF_SIZE - b"/bin/shX".len(), b' ');
        bytes.extend_from_slice(b"/bin/shX");
        bytes.push(b'\n');
        assert_eq!(
            parse_shebang_exec_paths(&bytes),
            vec!["/usr/bin/env", "/bin/sh"]
        );

        // A newline in the last buffer byte retains the preceding character.
        bytes[LINUX_BINPRM_BUF_SIZE - 1] = b'\n';
        assert_eq!(
            parse_shebang_exec_paths(&bytes),
            vec!["/usr/bin/env", "/bin/sh"]
        );
    }

    #[test]
    fn parse_shebang_exec_paths_detects_env_command() {
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env python3\nprint('ok')\n"),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env python\xff\nprint('ok')\n"),
            vec!["/usr/bin/env", "env shebang argument is not valid UTF-8"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/bin/env python3\nprint('ok')\n"),
            vec!["/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/opt/app/env python3\nprint('ok')\n"),
            vec!["/opt/app/env"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!env python3\nprint('ok')\n"),
            vec!["./env"]
        );
    }

    #[test]
    fn env_shebang_detection_is_conservative() {
        assert!(is_env_interpreter(b"/usr/bin/env"));
        assert!(is_env_interpreter(b"/bin/env"));
        assert!(!is_env_interpreter(b"/opt/app/env"));
        assert!(!is_env_interpreter(b"env"));
        assert!(!is_env_interpreter(b"./env"));
    }

    #[test]
    fn env_alias_discovery_respects_multicall_applet_names() {
        use std::os::unix::fs::symlink;

        let root = test_dir("env-multicall");
        for layout in ["standalone", "symlink", "hardlink"] {
            let dir = root.join(layout);
            std::fs::create_dir(&dir).unwrap();
            let env = dir.join("env");
            let shell = dir.join("sh");
            let alias = dir.join("alias");
            if layout == "standalone" {
                std::fs::copy("/usr/bin/env", &env).unwrap();
                std::fs::copy("/bin/sh", &shell).unwrap();
                symlink(&env, &alias).unwrap();
            } else {
                let multicall = dir.join("multicall");
                std::fs::copy("/bin/sh", &multicall).unwrap();
                if layout == "symlink" {
                    symlink(&multicall, &env).unwrap();
                    // A distinct shell ensures this case exercises the reference
                    // target check independently of the shared-inode check.
                    std::fs::copy("/bin/sh", &shell).unwrap();
                } else {
                    std::fs::hard_link(&multicall, &env).unwrap();
                    std::fs::hard_link(&multicall, &shell).unwrap();
                }
                symlink(&multicall, &alias).unwrap();
            }
            let bin = dir.join("bin");
            std::fs::create_dir(&bin).unwrap();
            let named_alias = bin.join("env");
            symlink(&env, &named_alias).unwrap();
            for (interpreter, expected) in [(&alias, layout == "standalone"), (&named_alias, true)]
            {
                let metadata = std::fs::metadata(interpreter).unwrap();
                assert_eq!(
                    env_reference_matches(interpreter, &metadata, &env, &shell),
                    expected,
                    "env layout {layout}, shebang {interpreter:?}"
                );
            }
        }
    }

    #[test]
    fn parse_shebang_exec_paths_detects_env_split_command() {
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -S python3\x0b-u\n"),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -S python3 -u\nprint('ok')\n"),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -vS python3 -u\nprint('ok')\n"),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -iS /bin/sh\nexit 0\n"),
            vec!["/usr/bin/env", "/bin/sh"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -viS /bin/sh\nexit 0\n"),
            vec!["/usr/bin/env", "/bin/sh"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -ivS /bin/sh\nexit 0\n"),
            vec!["/usr/bin/env", "/bin/sh"]
        );
    }

    #[test]
    fn env_shebang_dash_ends_options_and_clears_environment() {
        let context = ExecContext::from_env([("TINO_INHERITED".into(), "present".into())]);
        for (argument, expected, assigned) in [
            ("-S -- - NAME=value /bin/sh", "/bin/sh", true),
            ("-S - NAME=value /bin/sh", "/bin/sh", true),
            ("-S - -u PATH /bin/true", "-u", false),
            ("-S - -- /bin/true", "--", false),
            ("-S -- - - /bin/true", "-", false),
        ] {
            let command = env_shebang_command(argument, &context, None)
                .expect("parse env arguments")
                .expect("find command after env dash");
            assert_eq!(command.command, expected, "{argument}");
            let expected_environment = if assigned {
                BTreeMap::from([("NAME".into(), "value".into())])
            } else {
                BTreeMap::new()
            };
            assert_eq!(
                *command.context.environment, expected_environment,
                "{argument}"
            );
        }
    }

    #[test]
    fn parse_shebang_exec_paths_detects_env_options_and_assignments() {
        assert_eq!(
            parse_shebang_exec_paths(
                b"#!/usr/bin/env -S -u OLD SERVICE_ENV=test python3 -u\nprint('ok')\n"
            ),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                b"#!/usr/bin/env -S SERVICE_ENV=test -u OLD python3 -u\nprint('ok')\n"
            ),
            vec!["/usr/bin/env", "-u"]
        );
        for argument in [
            "--split-string=--chdir /tmp /bin/sh",
            "--spl=/bin/sh",
            "-S --spl=/bin/sh -c true",
            "-S --spl /bin/sh -c true",
            "-S --un PATH /bin/sh -c true",
            "-S --deb --lis /bin/sh -c true",
            "-S -iu OLD /bin/sh -c true",
            "-S -ia NAME /bin/sh -c true",
            "-S --block-signal=TERM,15,015,SIG15 /bin/sh -c true",
            "-S --block-signal=STOP --default-signal=TERM /bin/sh",
            "-S --block-signal=CHLD,XCPU,RTMIN+1,RTMAX-1 /bin/sh",
            "-S --default-signal=CHLD --ignore-signal=URG /bin/sh",
        ] {
            let script = format!("#!/usr/bin/env {argument}\n");
            assert_eq!(
                parse_shebang_exec_paths(script.as_bytes()),
                ["/usr/bin/env", "/bin/sh"],
                "{argument:?}"
            );
        }
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -S -- NAME=value -tool --flag\n"),
            ["/usr/bin/env", "-tool"]
        );
    }

    #[test]
    fn parse_shebang_exec_paths_ignores_invalid_env_options() {
        for option in [
            "--not-an-env-option",
            "--ignore",
            "--d",
            "--debug=value",
            "--list-signal-handling=value",
            "--ignore-environment=value",
            "--=value",
            "--ver",
            "-q",
            "--help",
            "--null",
            "-0",
            "--unset=",
            "--unset =",
            "-u=",
            "--chdir ''",
            "-C ''",
            "--chdir /definitely/missing/tino-env-chdir",
            "-C /definitely/missing/tino-env-chdir",
            "--block-signal=NOPE",
            "--default-signal=0",
            "--block-signal=+15",
            "--block-signal=SIG+15",
            "--block-signal=32",
            "--default-signal=33",
            "--ignore-signal=KILL",
            "--default-signal=STOP",
        ] {
            let script = format!("#!/usr/bin/env -S {option} /bin/sh\n");
            assert_eq!(
                parse_shebang_exec_paths(script.as_bytes()),
                ["/usr/bin/env"],
                "{option:?}"
            );
        }
        for signal in [
            "RTMIN+99",
            "RTMAX-99",
            "RTMIN+-1",
            "RTMIN++1",
            "RTMAX--1",
            "RTMAX-+1",
            "RTMIN ",
            "RTMIN + 1",
            "RTMAX -1 ",
            "RTMIN\u{a0}+1",
        ] {
            let script = format!("#!/usr/bin/env -S --block-signal='{signal}' /bin/sh\n");
            assert_eq!(
                parse_shebang_exec_paths(script.as_bytes()),
                ["/usr/bin/env"],
                "{signal:?}"
            );
        }
    }

    #[test]
    fn parse_shebang_exec_paths_keeps_env_argument_without_split() {
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env python3 -u\nprint('ok')\n"),
            vec!["/usr/bin/env", "python3 -u"]
        );
    }

    #[test]
    fn parse_shebang_exec_paths_handles_env_split_quotes() {
        assert_eq!(
            parse_shebang_exec_paths(
                br#"#!/usr/bin/env -S --argv0 "shell alias" /bin/sh -e
"#
            ),
            vec!["/usr/bin/env", "/bin/sh"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br"#!/usr/bin/env -S python3\_-u
"
            ),
            vec!["/usr/bin/env", "python3"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br#"#!/usr/bin/env -S "/bin/with\_space" -e
"#
            ),
            vec!["/usr/bin/env", "/bin/with space"]
        );
    }

    #[test]
    fn env_split_string_matches_gnu_quote_escapes() {
        let context = ExecContext::from_env([]);
        for (raw, expected) in [
            (r"'/bin/with\'quote'", "/bin/with'quote"),
            (r"'/bin/with\\slash'", r"/bin/with\slash"),
            (r"'/bin/with\_space'", r"/bin/with\_space"),
            (r"'/bin/with\cvalue'", r"/bin/with\cvalue"),
            (r#""/bin/with\\slash""#, r"/bin/with\slash"),
            (r"\n\t\r\f\v", "\n\t\r\x0c\x0b"),
        ] {
            assert_eq!(
                split_env_split_string(raw, &context),
                Some(vec![expected.to_owned()]),
                "{raw:?}"
            );
        }
        assert_eq!(
            split_env_split_string(r#"''\_工具"箱"\_\#tag\cignored"#, &context).unwrap(),
            ["", "工具箱", "#tag"]
        );
        for raw in [
            r"/bin/with\avalue",
            r"/bin/with\bvalue",
            r#""/bin/sh\c""#,
            "tail\\",
        ] {
            assert_eq!(split_env_split_string(raw, &context), None, "{raw:?}");
        }
    }

    #[test]
    fn env_split_variables_respect_single_quotes() {
        let context = ExecContext::from_env([("CMD".into(), "/bin/sh".into())]);
        for (input, expected) in [
            ("-S ${CMD} -c true", "/bin/sh"),
            ("-S '${CMD}' -c true", "${CMD}"),
        ] {
            let command = env_shebang_command(input, &context, None).unwrap().unwrap();
            assert_eq!(command.command, expected);
        }
    }

    #[test]
    fn env_split_variables_expand_before_environment_changes() {
        let context = ExecContext::from_env([("CMD".into(), "/bin/sh".into())]);
        for input in ["-iS ${CMD} /bin/echo", "-S -u CMD -S ${CMD} /bin/echo"] {
            let command = env_shebang_command(input, &context, None).unwrap().unwrap();
            assert_eq!(command.command, "/bin/sh");
            assert!(!command.context.environment.contains_key(OsStr::new("CMD")));
        }
    }

    #[test]
    fn env_split_omits_unset_variables() {
        let context = ExecContext::from_env([]);
        let command = env_shebang_command("-S ${CMD} /bin/sh", &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(command.command, "/bin/sh");
    }

    #[test]
    fn env_split_preserves_empty_variables() {
        let context = ExecContext::from_env([("CMD".into(), OsString::new())]);
        let command = env_shebang_command("-S ${CMD} /bin/sh", &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(command.command, "");
    }

    #[test]
    fn env_split_keeps_variable_values_atomic() {
        let context = ExecContext::from_env([("CMD".into(), "/bin/sh -c".into())]);
        let command = env_shebang_command("-S ${CMD} true", &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(command.command, "/bin/sh -c");
    }

    #[test]
    fn env_split_rejects_non_utf8_variables() {
        let context = ExecContext::from_env([("CMD".into(), OsString::from_vec(vec![0xff]))]);
        assert!(
            env_shebang_command("-S ${CMD} /bin/sh", &context, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn parse_shebang_exec_paths_ignores_invalid_env_split_string() {
        assert_eq!(
            parse_shebang_exec_paths(
                br"#!/usr/bin/env -S /bin/sh\ x
"
            ),
            vec!["/usr/bin/env"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br#"#!/usr/bin/env -S "/bin/sh -e
"#
            ),
            vec!["/usr/bin/env"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br"#!/usr/bin/env -S # /bin/sh
"
            ),
            vec!["/usr/bin/env"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br"#!/usr/bin/env -S $TINO_TEST_ENV_SHEBANG_COMMAND /bin/sh
"
            ),
            vec!["/usr/bin/env"]
        );
        assert_eq!(
            parse_shebang_exec_paths(
                br"#!/usr/bin/env -S ${TINO_TEST_ENV_SHEBANG_COMMAND:-/bin/sh}
"
            ),
            vec!["/usr/bin/env"]
        );
    }

    #[test]
    fn env_split_string_limit_counts_the_initial_split() {
        let context = ExecContext::from_env([]);
        let argument = |count| format!("{}/bin/sh", "-S ".repeat(count));
        assert_eq!(
            env_shebang_command(&argument(32), &context, None)
                .unwrap()
                .unwrap()
                .command,
            "/bin/sh"
        );
        assert_eq!(
            env_shebang_command(&argument(33), &context, None),
            Err("env split-string expansion exceeds 32 steps")
        );
    }

    #[test]
    fn env_split_string_cycles_are_bounded() {
        for value in ["-S ${TINO_SPLIT_LOOP}", "--split-string=${TINO_SPLIT_LOOP}"] {
            let context = ExecContext::from_env([("TINO_SPLIT_LOOP".into(), value.into())]);
            assert_eq!(
                env_shebang_command("-S ${TINO_SPLIT_LOOP}", &context, None),
                Err("env split-string expansion exceeds 32 steps")
            );
        }
    }

    #[test]
    fn nested_env_split_strings_keep_options_and_inherited_expansion_context() {
        let context = ExecContext::from_env([
            ("TINO_SPLIT_FIRST".into(), "-S ${TINO_SPLIT_SECOND}".into()),
            ("TINO_SPLIT_SECOND".into(), "/bin/sh".into()),
        ]);
        let command = env_shebang_command("-S -i -C /tmp ${TINO_SPLIT_FIRST} -e", &context, None)
            .expect("bounded split expansion")
            .expect("resolved command");
        assert_eq!(command.command, "/bin/sh");
        assert_eq!(command.context.cwd.as_deref(), Some(Path::new("/tmp")));
        assert!(command.context.environment.is_empty());
    }

    #[test]
    fn nested_env_split_can_take_option_values_from_the_remaining_arguments() {
        let context = ExecContext::from_env([("OLD".into(), "value".into())]);
        let command = env_shebang_command(r#"-S -S "-i -C" /tmp PATH=/bin sh"#, &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(command.command, "sh");
        assert_eq!(command.context.cwd.as_deref(), Some(Path::new("/tmp")));
        assert_eq!(
            *command.context.environment,
            BTreeMap::from([("PATH".into(), "/bin".into())])
        );
    }

    #[test]
    fn env_chdir_applies_final_option_relative_to_inherited_directory() {
        let context = ExecContext {
            cwd: Some(PathBuf::from("/")),
            ..ExecContext::from_env([])
        };
        let command = env_shebang_command("-S -C missing -C tmp /bin/sh", &context, None)
            .unwrap()
            .unwrap();
        assert_eq!(command.context.cwd, Some(PathBuf::from("/tmp")));
        assert!(
            env_shebang_command("-S -C tmp -C '' /bin/sh", &context, None)
                .unwrap()
                .is_none()
        );
    }

    fn assert_env_resolves_tool(root: &Path, argument: &str, tool: &Path) {
        let script = root.join("script");
        write_executable(&script, format!("#!/usr/bin/env {argument}\n"));
        let mut allowed = PinnedPaths::new();
        context_at(root)
            .insert_exec_path(
                &mut allowed,
                ExecAllowMode::Strict,
                script.to_str().unwrap(),
            )
            .unwrap();
        for path in [Path::new("/usr/bin/env"), tool] {
            assert!(includes_path(&allowed, path), "{argument}: {allowed:?}");
        }
    }

    #[test]
    fn parse_shebang_exec_paths_uses_env_path_assignment() {
        let root = test_dir("env-shebang-path");
        let bin = root.join("bin");
        std::fs::create_dir(&bin).unwrap();
        let tool = bin.join("python3");
        write_executable(&tool, "#!/bin/sh\n");
        for argument in ["-S -i PATH=bin python3 -u", "-S -- PATH=bin python3 -u"] {
            assert_env_resolves_tool(&root, argument, &tool);
        }
    }

    #[test]
    fn parse_shebang_exec_paths_stops_env_option_parsing_after_assignment() {
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -S FOO=bar -i tool\n"),
            vec!["/usr/bin/env", "-i"]
        );
        assert_eq!(
            parse_shebang_exec_paths(b"#!/usr/bin/env -S PATH=/tmp --chdir / tool\n"),
            vec!["/usr/bin/env", "--chdir"]
        );
    }

    #[test]
    fn parse_shebang_exec_paths_uses_env_chdir_for_relative_path() {
        let root = test_dir("env-shebang-chdir");
        let bin = root.join("app/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("tool");
        write_executable(&tool, "#!/bin/sh\n");
        for argument in [
            "-S --chdir app PATH=bin tool",
            "-S--chdir app PATH=bin tool",
            "--split-string=--chdir app PATH=bin tool",
            "-S --chd app PATH=bin tool",
        ] {
            assert_env_resolves_tool(&root, argument, &tool);
        }
    }

    fn minimal_elf64() -> Vec<u8> {
        let mut bytes = vec![0u8; 120];
        bytes[0..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        let machine = executable_elf_machines().first().copied().unwrap_or(62);
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes
    }

    fn minimal_elf64_with_interpreter(interpreter_offset: usize, interpreter: &[u8]) -> Vec<u8> {
        let filesz = interpreter.len() + 1;
        let mut bytes = minimal_elf64();
        let interp_ph = 64 + 56;
        bytes.resize((interp_ph + 56).max(interpreter_offset + filesz), 0);
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        set_minimal_elf64_executable_load_segment(&mut bytes);
        bytes[interp_ph..interp_ph + 4].copy_from_slice(&3u32.to_le_bytes());
        bytes[interp_ph + 8..interp_ph + 16]
            .copy_from_slice(&(interpreter_offset as u64).to_le_bytes());
        bytes[interp_ph + 32..interp_ph + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        bytes[interpreter_offset..interpreter_offset + interpreter.len()]
            .copy_from_slice(interpreter);
        bytes
    }

    fn set_minimal_elf64_executable_load_segment(bytes: &mut [u8]) {
        set_minimal_elf64_load_segment(bytes, 0x0040_0000, 1, 1, 1);
    }

    fn set_minimal_elf64_load_segment(
        bytes: &mut [u8],
        vaddr: u64,
        filesz: u64,
        memsz: u64,
        flags: u32,
    ) {
        let load_ph = 64;
        bytes[24..32].copy_from_slice(&vaddr.to_le_bytes());
        bytes[load_ph..load_ph + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[load_ph + 4..load_ph + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[load_ph + 16..load_ph + 24].copy_from_slice(&vaddr.to_le_bytes());
        bytes[load_ph + 32..load_ph + 40].copy_from_slice(&filesz.to_le_bytes());
        bytes[load_ph + 40..load_ph + 48].copy_from_slice(&memsz.to_le_bytes());
    }
}
