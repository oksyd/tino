use crate::{
    Context, Error, Result, bail,
    cli::{Cli, ControlMode, DEFAULT_CONFIG_PATH},
    diagnostic::escape_os,
    logging,
};
use std::ffi::OsStr;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Write};
use std::mem::DropGuard;
use std::path::{Path, PathBuf};

cfg_select! {
    target_os = "linux" => {
        pub(crate) mod unix;
        use unix as platform_impl;
    }
    _ => {
        mod stub;
        use stub as platform_impl;
    }
}

pub fn run(mut cli: Cli) -> Result<i32> {
    cli.validate_mode().map_err(Error::usage)?;
    match cli.mode {
        Some(ControlMode::CheckConfig) => {
            let config = Cli::load_required_config(Path::new(DEFAULT_CONFIG_PATH))?;
            platform_impl::validate_landlock_config(&config)?;
            write_stdout(format!("tino: config OK: {DEFAULT_CONFIG_PATH}\n").as_bytes())?;
            return Ok(0);
        }
        Some(ControlMode::WriteConfig) => {
            write_config(Path::new(DEFAULT_CONFIG_PATH), &cli)?;
            write_stdout(format!("tino: config written: {DEFAULT_CONFIG_PATH}\n").as_bytes())?;
            return Ok(0);
        }
        Some(ControlMode::PrintConfig) => {
            let config_text = validated_config_text(&cli)?;
            write_stdout(config_text.as_bytes())?;
            return Ok(0);
        }
        None if cli.cmd.is_empty() => return Err(Error::usage("missing CMD")),
        Some(ControlMode::Explain) | None => {}
    }

    cli.validate_allow_paths()?;
    // Only nonzero statuses can change the service's result.
    cli.remap_exit.retain(|&code| code != 0);
    cli.remap_exit.sort_unstable();
    cli.remap_exit.dedup();
    let warn_implies_subreaper = cli.warn_on_reap && !cli.subreaper;
    cli.subreaper |= cli.warn_on_reap;
    let env_defaults = apply_env_defaults(&mut cli);

    logging::with_verbosity(cli.resolved_verbosity(), || {
        if cli.mode == Some(ControlMode::Explain) {
            return explain(cli, &env_defaults, warn_implies_subreaper);
        }
        env_defaults.emit(&cli);
        if warn_implies_subreaper {
            logging::debug(format_args!("subreaper enabled via --warn-on-reap"));
        }

        platform_impl::run_impl(cli)
    })
}

#[derive(Default)]
struct EnvDefaultLog {
    subreaper_env: Option<&'static str>,
    pgroup_env: Option<&'static str>,
    verbosity_env: Option<&'static str>,
    warnings: Vec<String>,
}

impl EnvDefaultLog {
    fn emit(self, cli: &Cli) {
        for (setting, source, enabled) in [
            ("subreaper", self.subreaper_env, cli.subreaper),
            ("process group kill", self.pgroup_env, cli.pgroup_kill),
        ] {
            if let Some(name) = source {
                let state = if enabled { "enabled" } else { "disabled" };
                logging::debug(format_args!("{setting} {state} via {name}"));
            }
        }
        if let Some(name) = self.verbosity_env {
            logging::debug(format_args!(
                "verbosity sourced from {name}: {}",
                cli.verbosity
            ));
        }
        for warning in self.warnings {
            logging::warn(format_args!("{warning}"));
        }
    }
}

fn apply_env_defaults(cli: &mut Cli) -> EnvDefaultLog {
    let env_default = |native, tini| {
        [native, tini]
            .into_iter()
            .find_map(|name| std::env::var_os(name).map(|raw| (name, raw)))
    };
    let mut log = EnvDefaultLog::default();
    for (native, tini, flag, applied) in [
        (
            "TINO_SUBREAPER",
            "TINI_SUBREAPER",
            &mut cli.subreaper,
            &mut log.subreaper_env,
        ),
        (
            "TINO_KILL_PROCESS_GROUP",
            "TINI_KILL_PROCESS_GROUP",
            &mut cli.pgroup_kill,
            &mut log.pgroup_env,
        ),
    ] {
        if !*flag && let Some((name, raw)) = env_default(native, tini) {
            // Tini enables these switches whenever the variable exists.
            let parsed = if name == tini {
                Some(true)
            } else {
                interpret_env_flag(&raw)
            };
            match parsed {
                Some(enabled) => {
                    *flag = enabled;
                    *applied = Some(name);
                }
                None => log.warnings.push(format!(
                    "invalid boolean env default: {name}={}",
                    escape_os(&raw)
                )),
            }
        }
    }
    if cli.verbosity == 0
        && let Some((name, raw)) = env_default("TINO_VERBOSITY", "TINI_VERBOSITY")
    {
        match parse_env_verbosity(&raw) {
            Ok(parsed) => {
                cli.verbosity = parsed;
                log.verbosity_env = Some(name);
            }
            Err(error) => log
                .warnings
                .push(format!("invalid {name}={}: {error}", escape_os(&raw))),
        }
    }
    log
}

fn interpret_env_flag(raw: &OsStr) -> Option<bool> {
    let trimmed = raw.to_str()?.trim();
    if let Ok(number) = trimmed.parse::<u8>() {
        return bool::try_from(number).ok();
    }
    if trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
    {
        return Some(true);
    }
    if trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
        || trimmed.eq_ignore_ascii_case("off")
    {
        return Some(false);
    }
    None
}

fn parse_env_verbosity(raw: &OsStr) -> std::result::Result<u8, &'static str> {
    let raw = raw.to_str().ok_or("not valid UTF-8")?;
    crate::cli::parse_verbosity(raw.trim())
}

fn explain(cli: Cli, env_defaults: &EnvDefaultLog, warn_implies_subreaper: bool) -> Result<i32> {
    let pdeath = cli.pdeath.map_or("none", crate::ParentDeathSignal::as_str);
    let mut out = String::new();

    let mut line = |args: std::fmt::Arguments<'_>| {
        let _ = writeln!(out, "{args}");
    };

    line(format_args!("mode: explain"));
    line(format_args!("subreaper: {}", cli.subreaper));
    let subreaper_source = if warn_implies_subreaper {
        "--warn-on-reap".into()
    } else {
        setting_source(cli.subreaper, env_defaults.subreaper_env)
    };
    line(format_args!("subreaper.source: {subreaper_source}"));
    line(format_args!("parent_death_signal: {pdeath}"));
    line(format_args!("verbosity: {}", cli.resolved_verbosity()));
    line(format_args!(
        "verbosity.source: {}",
        setting_source(cli.verbosity > 0, env_defaults.verbosity_env)
    ));
    line(format_args!("warn_on_reap: {}", cli.warn_on_reap));
    line(format_args!("pgroup_kill: {}", cli.pgroup_kill));
    line(format_args!(
        "pgroup_kill.source: {}",
        setting_source(cli.pgroup_kill, env_defaults.pgroup_env)
    ));
    match cli.grace_ms {
        Some(ms) => line(format_args!("grace_ms: {ms}")),
        None => line(format_args!("grace_ms: external")),
    }
    line(format_args!("remap_exit: {:?}", cli.remap_exit));
    line(format_args!("expand_env: {}", cli.expand_env));
    line(format_args!("command.original: {:?}", cli.cmd));
    platform_impl::explain_config(cli, &mut line)?;

    if !env_defaults.warnings.is_empty() {
        line(format_args!("warnings:"));
        for warning in &env_defaults.warnings {
            line(format_args!("- {warning}"));
        }
    }

    write_stdout(out.as_bytes())?;
    Ok(0)
}

pub(crate) fn write_stdout(content: &[u8]) -> Result<()> {
    write_with_signal_protection(|| {
        let mut stdout = io::stdout().lock();
        // Flush any buffered output from a library caller before writing ours.
        stdout.flush()?;
        #[cfg(unix)]
        {
            // Rust's Stdout silently treats EBADF as a successful write.
            // Write to the original descriptor while holding the stdout lock.
            let mut remaining = content;
            while !remaining.is_empty() {
                // SAFETY: remaining is readable for the supplied length.
                let written = unsafe {
                    libc::write(
                        libc::STDOUT_FILENO,
                        remaining.as_ptr().cast(),
                        remaining.len(),
                    )
                };
                if written < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                remaining = &remaining[written.cast_unsigned()..];
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            stdout.write_all(content)?;
            stdout.flush()
        }
    })
    .context("write stdout")
}

fn write_with_signal_protection(write: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    // Preserve the caller's signal dispositions. If a write-generated signal
    // cannot be consumed, keep only that signal blocked while returning the
    // original I/O error rather than unexpectedly delivering it to the caller.
    #[cfg(target_os = "linux")]
    let mut signals = unix::sys::DiagnosticWriteGuard::new()
        .ok_or_else(|| io::Error::other("could not protect output signal state"))?;
    let result = write();
    #[cfg(target_os = "linux")]
    if let Err(error) = &result
        && let Some(errno) = error.raw_os_error()
    {
        signals.consume_failure(errno);
    }
    result
}

fn setting_source(non_default: bool, applied_env: Option<&str>) -> String {
    if let Some(name) = applied_env {
        format!("env:{name}")
    } else if non_default {
        "configured".into()
    } else {
        "default".into()
    }
}

fn validated_config_text(cli: &Cli) -> Result<String> {
    let text = cli.config_text().map_err(Error::usage)?;
    platform_impl::validate_landlock_config(cli)?;
    Ok(text)
}

fn write_config(path: &Path, cli: &Cli) -> Result<()> {
    write_file_atomically(path, validated_config_text(cli)?.as_bytes())
}

fn write_file_atomically(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("config path has no parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let original = existing_config_metadata(path)?;
    // Acquire the handle needed for the final sync before replacing the config.
    #[cfg(unix)]
    let parent_dir =
        fs::File::open(parent).with_context(|| format!("open {}", parent.display()))?;
    let (temp_path, mut file) = create_temp_file(path, original.is_some())?;
    let temp_path = DropGuard::new(temp_path, |path| {
        let _ = fs::remove_file(path);
    });
    write_with_signal_protection(|| file.write_all(content))
        .with_context(|| format!("write {}", temp_path.display()))?;
    if let Some(original) = original {
        preserve_config_permissions(path, &file, &original)
            .with_context(|| format!("set ownership and permissions on {}", temp_path.display()))?;
    }
    file.sync_all()
        .with_context(|| format!("sync {}", temp_path.display()))?;
    drop(file);
    fs::rename(&*temp_path, path)
        .with_context(|| format!("rename {} to {}", temp_path.display(), path.display()))?;
    DropGuard::dismiss(temp_path);
    #[cfg(unix)]
    parent_dir
        .sync_all()
        .with_context(|| format!("sync parent directory of {}", path.display()))?;
    Ok(())
}

fn existing_config_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing to replace symlink config path {}", path.display())
        }
        Ok(metadata) if !metadata.is_file() => {
            bail!("config path {} is not a regular file", path.display())
        }
        Ok(metadata) => Ok(Some(metadata)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("inspect {}", path.display())),
    }
}

#[cfg(target_family = "unix")]
fn preserve_config_permissions(
    _path: &Path,
    file: &fs::File,
    original: &fs::Metadata,
) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

    let created = file.metadata()?;
    let uid = (created.uid() != original.uid()).then(|| original.uid());
    let gid = (created.gid() != original.gid()).then(|| original.gid());
    if uid.is_some() || gid.is_some() {
        fchown(file, uid, gid)?;
    }
    #[cfg(target_os = "linux")]
    if copy_config_access_acl(_path, file)? {
        // Setting the ACL also sets the owner, group-mask and other mode bits.
        return Ok(());
    }
    file.set_permissions(fs::Permissions::from_mode(original.mode() & 0o777))
}

#[cfg(target_os = "linux")]
fn copy_config_access_acl(path: &Path, file: &fs::File) -> io::Result<bool> {
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};

    fn acl_len(len: libc::ssize_t) -> io::Result<Option<usize>> {
        if len >= 0 {
            return Ok(Some(len.cast_unsigned()));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(err),
        }
    }

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let name = c"system.posix_acl_access".as_ptr();
    // Linux limits one extended attribute to 64 KiB. Read it in one syscall.
    let mut acl = vec![0_u8; 64 * 1024];
    // SAFETY: the names are NUL-terminated and acl has the given writable length.
    let len = unsafe { libc::lgetxattr(path.as_ptr(), name, acl.as_mut_ptr().cast(), acl.len()) };
    let fd = file.as_raw_fd();
    if let Some(len) = acl_len(len)? {
        // SAFETY: the kernel initialized the first len bytes. file owns fd.
        if unsafe { libc::fsetxattr(fd, name, acl.as_ptr().cast(), len, 0) } == -1 {
            return Err(io::Error::last_os_error());
        }
        return Ok(true);
    }
    // A new inode may carry the directory's default ACL even if the old
    // config lacked one. Remove it before chmod can enable inherited entries.
    // SAFETY: file owns fd, name is NUL-terminated, and size zero only queries the length.
    let inherited = unsafe { libc::fgetxattr(fd, name, std::ptr::null_mut(), 0) };
    if acl_len(inherited)?.is_some()
        // SAFETY: file owns fd and name is NUL-terminated.
        && unsafe { libc::fremovexattr(fd, name) } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(false)
}

#[cfg(not(target_family = "unix"))]
fn preserve_config_permissions(
    _path: &Path,
    file: &fs::File,
    original: &fs::Metadata,
) -> io::Result<()> {
    file.set_permissions(original.permissions())
}

fn create_temp_file(path: &Path, _replacing: bool) -> Result<(PathBuf, fs::File)> {
    const MAX_TEMP_ATTEMPTS: u32 = 100;

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // Let the kernel apply the caller's umask when creating a new config.
        options.mode(if _replacing { 0o600 } else { 0o644 });
    }
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let temp_path = temp_path_for(path, attempt)?;
        match options.open(&temp_path) {
            Ok(file) => return Ok((temp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("create {}", temp_path.display()));
            }
        }
    }

    bail!(
        "create temporary config file for {} after {} attempts",
        path.display(),
        MAX_TEMP_ATTEMPTS
    )
}

fn temp_path_for(path: &Path, attempt: u32) -> Result<PathBuf> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("config path has no valid UTF-8 file name")?;
    Ok(path.with_file_name(format!(".{file_name}.tmp.{}.{attempt}", std::process::id())))
}

#[cfg(test)]
fn unique_test_name(name: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("tino-{name}-{}-{nanos}", std::process::id())
}

#[cfg(test)]
pub(crate) fn test_dir(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf)> {
    let dir = std::env::temp_dir().join(unique_test_name(name));
    fs::create_dir(&dir).expect("create unique test directory");
    DropGuard::new(dir, |dir| {
        fs::remove_dir_all(dir).expect("remove test directory")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_boolean_defaults_distinguish_false_from_invalid_values() {
        for (raw, expected) in [
            ("true", Some(true)),
            (" Yes ", Some(true)),
            ("ON", Some(true)),
            ("1", Some(true)),
            ("false", Some(false)),
            ("No", Some(false)),
            (" off ", Some(false)),
            ("0", Some(false)),
            ("   ", None),
            ("2", None),
            ("maybe", None),
        ] {
            assert_eq!(interpret_env_flag(OsStr::new(raw)), expected, "{raw:?}");
        }
    }

    fn base_cli() -> Cli {
        Cli {
            cmd: vec!["/bin/true".into()],
            ..Cli::default()
        }
    }

    #[test]
    fn no_config_cannot_check_config() {
        let mut cli = base_cli();
        cli.no_config = true;
        cli.mode = Some(ControlMode::CheckConfig);

        let err = run(cli).expect_err("contradictory config modes must fail");

        assert!(
            format!("{err}").contains("--no-config cannot be used with --check-config"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn check_config_rejects_inline_runtime_options() {
        let cli = Cli {
            mode: Some(ControlMode::CheckConfig),
            write_allow: vec!["/tmp".into()],
            ..Cli::default()
        };

        let err = run(cli).expect_err("inline config options must fail");

        assert!(
            format!("{err}").contains("--check-config does not accept --write-allow"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn invalid_allow_paths_are_usage_errors() {
        for option in ["--write-allow", "--exec-allow", "--device-ioctl-allow"] {
            for (value, reason) in [
                (" /tmp", "surrounding whitespace"),
                ("/tmp ", "surrounding whitespace"),
                ("./service", "absolute"),
                ("/tmp\0x", "NUL bytes"),
                ("", "cannot be empty"),
            ] {
                let cli = Cli::try_parse_from(["tino", "--explain", option, value]).unwrap();
                let err = run(cli).unwrap_err();
                let message = err.to_string();
                assert_eq!(err.exit_code(), 2, "{message}");
                assert!(
                    message.contains(option) && message.contains(reason),
                    "{message}"
                );
                assert!(!message.contains('\0'));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explain_rejects_manual_command_with_embedded_nul() {
        let cli = Cli {
            mode: Some(ControlMode::Explain),
            cmd: vec!["/bin/true".into(), "embedded\0argument".into()],
            ..Cli::default()
        };
        let err = run(cli).expect_err("explain must reject arguments that cannot be executed");

        assert_eq!(err.exit_code(), 2);
        assert!(
            err.to_string()
                .contains("argv[1] contains embedded NUL byte")
        );
    }

    #[test]
    fn atomic_write_replaces_existing_file() {
        let dir = test_dir("atomic-write-replace");
        let path = dir.join("tino.conf");
        fs::write(&path, b"old\n").expect("write old config");

        write_file_atomically(&path, b"new\n").expect("atomic write");

        assert_eq!(fs::read_to_string(&path).expect("read new config"), "new\n");
        assert!(
            !temp_path_for(&path, 0).expect("temp path").exists(),
            "temporary config file should be renamed away"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_write_cleans_temp_file_after_file_size_limit() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes to the supplied rlimit structure.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &raw mut limit) },
            0
        );
        if limit.rlim_cur == 1 {
            let dir = test_dir("atomic-write-file-size-limit");
            let path = dir.join("config");
            fs::write(&path, b"x").unwrap();
            let error =
                write_file_atomically(&path, b"new\n").expect_err("partial config write must fail");
            let source = std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap();
            assert_eq!(source.raw_os_error(), Some(libc::EFBIG));
            assert_eq!(fs::read(&path).unwrap(), b"x");
            assert_eq!(fs::read_dir(&*dir).unwrap().count(), 1);
            return;
        }

        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "platform::tests::atomic_write_cleans_temp_file_after_file_size_limit",
            "--nocapture",
        ]);
        // SAFETY: only the isolated test process receives this resource limit.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn atomic_write_preserves_existing_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};

        let dir = test_dir("atomic-write-permissions");
        let path = dir.join("tino.conf");
        fs::write(&path, b"old\n").expect("write old config");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
            .expect("set old config permissions");
        let initial = fs::metadata(&path).unwrap();
        // Root can exercise both IDs. Other runners can exercise group
        // preservation if they belong to a second group.
        let groups = std::process::Command::new("id").arg("-G").output().unwrap();
        assert!(groups.status.success());
        let alternate_group = std::str::from_utf8(&groups.stdout)
            .unwrap()
            .split_whitespace()
            .map(|group| group.parse::<u32>().unwrap())
            .find(|&group| group != initial.gid());
        let other_uid = (initial.uid() == 0).then_some(1);
        let other_gid = alternate_group.or(other_uid);
        // Single-ID user namespaces cannot assign the alternate owner.
        if let Err(err) = chown(&path, other_uid, other_gid) {
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
                ),
                "{err}"
            );
        }
        let original = fs::metadata(&path).unwrap();

        write_file_atomically(&path, b"new\n").expect("atomic write");

        let new = fs::metadata(&path).expect("stat new config");
        assert_eq!((new.uid(), new.gid()), (original.uid(), original.gid()));
        assert_eq!(new.mode() & 0o777, 0o640);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_write_preserves_the_files_access_acl() {
        use std::os::fd::AsRawFd;

        let dir = test_dir("config-acl");
        let path = dir.join("tino.conf");
        let original = fs::File::create(&path).unwrap();
        let access = c"system.posix_acl_access";
        // Linux ACL xattr v2: owner rw, named group r, owning group none, mask r, other none.
        let mut acl = 2_u32.to_le_bytes().to_vec();
        let gid = unsafe { libc::getgid() };
        for (tag, perms, id) in [
            (1_u16, 6_u16, u32::MAX),
            (4, 0, u32::MAX),
            (8, 4, gid),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perms.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let set_acl = |file: &fs::File, name: &std::ffi::CStr| unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        if set_acl(&original, access) == -1 {
            let err = io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP), "{err}");
            return;
        }

        write_file_atomically(&path, b"new\n").unwrap();
        let get_acl = |path: &Path| {
            let file = fs::File::open(path).unwrap();
            let mut buf = vec![0; acl.len()];
            let n = unsafe {
                libc::fgetxattr(
                    file.as_raw_fd(),
                    access.as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(n.cast_unsigned());
            Ok(buf)
        };
        assert_eq!(get_acl(&path).unwrap(), acl);

        let plain = dir.join("without-acl.conf");
        fs::write(&plain, b"old\n").unwrap();
        assert_eq!(
            set_acl(&fs::File::open(&*dir).unwrap(), c"system.posix_acl_default"),
            0
        );
        write_file_atomically(&plain, b"new\n").unwrap();
        assert_eq!(
            get_acl(&plain).unwrap_err().raw_os_error(),
            Some(libc::ENODATA)
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn atomic_write_respects_creation_permissions_for_new_config() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let dir = test_dir("atomic-write-new-permissions");
        let path = dir.join("tino.conf");
        let reference = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(dir.join("reference"))
            .unwrap();

        write_file_atomically(&path, b"new\n").expect("atomic write");

        assert_eq!(
            fs::metadata(&path).unwrap().mode() & 0o777,
            reference.metadata().unwrap().mode() & 0o777
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn atomic_write_does_not_follow_existing_temp_symlink() {
        use std::os::unix::fs::symlink;

        let dir = test_dir("atomic-write-symlink");
        let path = dir.join("tino.conf");
        let outside = dir.join("outside");
        fs::write(&path, b"old\n").expect("write old config");
        fs::write(&outside, b"outside\n").expect("write outside marker");
        symlink(&outside, temp_path_for(&path, 0).expect("temp path"))
            .expect("create temp symlink");

        write_file_atomically(&path, b"new\n").expect("atomic write");

        assert_eq!(fs::read_to_string(&path).expect("read new config"), "new\n");
        assert_eq!(
            fs::read_to_string(&outside).expect("read outside marker"),
            "outside\n"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn atomic_write_rejects_destination_symlink() {
        use std::os::unix::fs::symlink;

        let dir = test_dir("atomic-write-destination-symlink");
        let path = dir.join("tino.conf");
        let outside = dir.join("outside");
        fs::write(&outside, b"outside\n").expect("write outside marker");
        symlink(&outside, &path).expect("create destination symlink");

        let err = write_file_atomically(&path, b"new\n")
            .expect_err("destination symlink must be rejected");

        assert!(
            format!("{err:#}").contains("refusing to replace symlink config path"),
            "unexpected symlink error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&outside).expect("read outside marker"),
            "outside\n"
        );
        assert!(
            fs::symlink_metadata(&path)
                .expect("stat destination symlink")
                .file_type()
                .is_symlink(),
            "destination symlink should remain untouched"
        );
    }

    #[test]
    fn atomic_write_rejects_non_file_destination() {
        let dir = test_dir("atomic-write-destination-directory");
        let path = dir.join("tino.conf");
        fs::create_dir_all(&path).expect("create destination directory");

        let err = write_file_atomically(&path, b"new\n")
            .expect_err("directory destination must be rejected");

        assert!(
            format!("{err:#}").contains("is not a regular file"),
            "unexpected non-file error: {err:#}"
        );
        assert!(
            path.is_dir(),
            "destination directory should remain untouched"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_config_creates_missing_directories_and_round_trips() {
        let dir = test_dir("write-config-new");
        let path = dir.join("nested/tino.conf");
        let cli = Cli::try_parse_from(["tino", "--write-config", "-v", "-t0"]).unwrap();

        write_config(&path, &cli).unwrap();

        let config = Cli::load_required_config(&path).unwrap();
        assert_eq!(config.verbosity, 1);
        assert_eq!(config.grace_ms, Some(0));
    }

    #[test]
    fn write_config_does_not_create_parent_when_serialization_fails() {
        let dir = test_dir("write-config-invalid");
        let parent = dir.join("missing-parent");
        let path = parent.join("tino.conf");
        let cli = Cli {
            write_allow: vec!["relative/path".into()],
            ..Cli::default()
        };

        let err = write_config(&path, &cli).expect_err("invalid config must fail before writing");

        assert!(
            format!("{err:#}").contains("must be an absolute path"),
            "unexpected error: {err:#}"
        );
        assert!(
            !parent.exists(),
            "invalid config must not create parent directories"
        );
    }
}
