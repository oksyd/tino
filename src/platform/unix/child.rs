use crate::{Context, Error, Result, cli::Cli, diagnostic::escape_bytes, logging};
use libc::{_exit, PR_GET_CHILD_SUBREAPER, PR_SET_CHILD_SUBREAPER, PR_SET_PDEATHSIG};
use std::{
    env,
    ffi::CString,
    fs::OpenOptions,
    io,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    os::unix::fs::OpenOptionsExt,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};

use super::landlock;
use super::signals;
use super::sys::{
    DiagnosticTarget, Errno, ForkResult, Pid, SigSet, SignalAction, SignalFd, create_process_group,
    current_process_id, exec_program, fork_process, parent_process_id, process_group_of,
    send_process_group_signal, send_process_signal,
};

#[derive(Default)]
pub(super) struct SubreaperRestore {
    active: bool,
}

impl SubreaperRestore {
    pub(super) fn restore(&mut self) -> Result<()> {
        // SAFETY: this guard only undoes its own activation.
        if std::mem::take(&mut self.active)
            && unsafe { libc::prctl(PR_SET_CHILD_SUBREAPER, 0) } == -1
        {
            return Err(Errno::last()).context("restore child subreaper state");
        }
        Ok(())
    }
}

impl Drop for SubreaperRestore {
    fn drop(&mut self) {
        if let Err(err) = self.restore() {
            logging::warn(format_args!("{err:#}"));
        }
    }
}

pub(super) fn configure_parent_prctl(cli: &Cli) -> Result<SubreaperRestore> {
    // The namespace init already adopts orphans without the subreaper flag.
    if !cli.subreaper
        || current_process_id().as_raw() == 1
        || current_child_subreaper_state().context("capture child subreaper state")? != 0
    {
        return Ok(SubreaperRestore::default());
    }
    // SAFETY: enabling the child-subreaper flag affects only this process.
    if unsafe { libc::prctl(PR_SET_CHILD_SUBREAPER, 1) } == -1 {
        return Err(Errno::last()).context("enable child subreaper");
    }
    Ok(SubreaperRestore { active: true })
}

fn current_child_subreaper_state() -> std::result::Result<libc::c_int, Errno> {
    let mut value = 0;
    // SAFETY: value points to writable storage for PR_GET_CHILD_SUBREAPER.
    let ret = unsafe { libc::prctl(PR_GET_CHILD_SUBREAPER, &raw mut value) };
    if ret == -1 {
        Err(Errno::last())
    } else {
        Ok(value)
    }
}

fn set_child_pdeath_signal(sig: libc::c_int) -> std::result::Result<(), Errno> {
    // SAFETY: `sig` was resolved from the supported signal table before fork.
    let ret = unsafe { libc::prctl(PR_SET_PDEATHSIG, sig) };
    if ret == -1 {
        Err(Errno::last())
    } else {
        Ok(())
    }
}

const MAX_ENV_EXPANSION_DEPTH: usize = 32;

pub(super) fn resolve_command_args(args: &mut [String], expand_env: bool) -> Result<()> {
    for (index, arg) in args.iter_mut().enumerate() {
        if expand_env && arg.contains('$') {
            *arg = expand_command_arg(arg)
                .with_context(|| format!("expand environment references in argv[{index}]"))?;
        }
        if index == 0 && arg.is_empty() {
            return Err(Error::usage("command program cannot be empty"));
        }
        if arg.contains('\0') {
            return Err(Error::usage(format!(
                "argv[{index}] contains embedded NUL byte"
            )));
        }
    }
    Ok(())
}

fn expand_command_arg(arg: &str) -> Result<String> {
    let mut expanded = String::with_capacity(arg.len());
    expand_command_arg_into(arg, 0, &mut expanded)?;
    Ok(expanded)
}

fn expand_command_arg_into(mut arg: &str, depth: usize, expanded: &mut String) -> Result<()> {
    if depth > MAX_ENV_EXPANSION_DEPTH {
        return Err(Error::usage(format!(
            "environment expansion nesting exceeds {} levels",
            MAX_ENV_EXPANSION_DEPTH
        )));
    }

    while let Some((literal, tail)) = arg.split_once('$') {
        expanded.push_str(literal);
        if let Some(expression) = tail.strip_prefix('{') {
            let (body, rest) = split_braced_expression(expression)?;
            expand_braced_env(body, depth + 1, expanded)?;
            arg = rest;
        } else {
            expanded.push('$');
            arg = tail.strip_prefix('$').unwrap_or(tail);
        }
    }
    expanded.push_str(arg);
    Ok(())
}

fn expand_braced_env(body: &str, depth: usize, expanded: &mut String) -> Result<()> {
    let (name, default) = body
        .split_once(":-")
        .map_or((body, None), |(name, value)| (name, Some(value)));
    if !super::is_env_variable_name(name) {
        return Err(Error::usage(
            "unsupported braced environment expansion (expected ${VAR} or ${VAR:-default})",
        ));
    }
    match env::var(name) {
        Ok(value) if !value.is_empty() => expanded.push_str(&value),
        Ok(_) | Err(env::VarError::NotPresent) => {
            if let Some(fallback) = default {
                expand_command_arg_into(fallback, depth, expanded)?;
            }
        }
        Err(env::VarError::NotUnicode(_)) => {
            return Err(Error::usage(format!(
                "environment variable '{name}' is not valid UTF-8"
            )));
        }
    }
    Ok(())
}

// Literal braces in defaults (e.g. JSON) nest just like `${...}` and `$${...}`.
fn split_braced_expression(expression: &str) -> Result<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, byte) in expression.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => return Ok((&expression[..idx], &expression[idx + 1..])),
            b'}' => depth -= 1,
            _ => {}
        }
    }
    Err(Error::usage("missing closing '}'"))
}

fn report_setup_failure(action: &str, errno: Errno) -> ! {
    std::hint::cold_path();
    logging::stderr_line(format_args!(
        "tino: failed to {action} (errno {})",
        errno.raw()
    ));
    // SAFETY: terminate the forked child without running the parent's destructors.
    unsafe { _exit(1) }
}

fn report_exec_failure(program: &CString, errno: Errno, terminal: Option<DiagnosticTarget>) -> ! {
    std::hint::cold_path();
    let (code, hint) = exec_failure(errno);
    if let Some(stderr) = terminal.or_else(DiagnosticTarget::stderr) {
        stderr.write_line(format_args!(
            "tino: execvp failed for '{}'{} (errno {})",
            escape_bytes(program.as_bytes()),
            hint,
            errno.raw()
        ));
    }
    // SAFETY: terminate the forked child without unwinding or running destructors.
    unsafe { _exit(code) }
}

const fn exec_failure(errno: Errno) -> (libc::c_int, &'static str) {
    match errno {
        Errno::ENOENT => (127, ": command or interpreter not found"),
        Errno::ENOTDIR => (127, ": a path component is not a directory"),
        Errno::EACCES => (126, ": permission denied or file is not executable"),
        Errno::ELOOP => (126, ": too many symbolic links or nested interpreters"),
        Errno::ENAMETOOLONG => (126, ": path or file name too long"),
        Errno::ENOEXEC => (126, ": file is not a recognized executable format"),
        Errno::E2BIG => (126, ": argument list or environment is too large"),
        _ => (126, ""),
    }
}

pub(super) struct ControllingTerminal {
    fd: OwnedFd,
    job_group: Pid,
    foreground_on_launch: bool,
}

impl ControllingTerminal {
    pub(super) fn open() -> Option<Self> {
        let session = unsafe { libc::getsid(0) };
        if session == -1 {
            return None;
        }
        let in_session =
            |fd: &std::os::fd::BorrowedFd<'_>| unsafe { libc::tcgetsid(fd.as_raw_fd()) == session };
        let fd = [
            io::stdin().as_fd(),
            io::stdout().as_fd(),
            io::stderr().as_fd(),
        ]
        .into_iter()
        .find(in_session)
        .and_then(|fd| fd.try_clone_to_owned().ok())
        .or_else(|| {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
                .open("/dev/tty")
                .ok()?;
            in_session(&file.as_fd()).then(|| file.into())
        })?;
        let job_group = process_group_of(Pid::from_raw(0)).ok()?;
        let supervisor = current_process_id();
        // A shell pipeline shares its foreground group. Leave it there unless
        // the managed command actually needs the terminal (SIGTTIN/SIGTTOU).
        let foreground_on_launch = supervisor == job_group
            && (supervisor.as_raw() == session
                || ![libc::STDIN_FILENO, libc::STDOUT_FILENO]
                    .into_iter()
                    .any(is_pipe));
        Some(Self {
            fd,
            job_group,
            foreground_on_launch,
        })
    }

    // The shell may have assigned the terminal to another job since launch.
    fn transfer(&self, from: Pid, to: Pid) -> std::result::Result<bool, Errno> {
        let fd = self.fd.as_raw_fd();
        let foreground = unsafe { libc::tcgetpgrp(fd) };
        if foreground == -1 {
            return Err(Errno::last());
        }
        if foreground != from.as_raw() || from == to {
            return Ok(false);
        }
        if unsafe { libc::tcsetpgrp(fd, to.as_raw()) } == -1 {
            return Err(Errno::last());
        }
        Ok(true)
    }
}

fn is_pipe(fd: libc::c_int) -> bool {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fstat initializes stat on success.
    unsafe {
        libc::fstat(fd, stat.as_mut_ptr()) == 0
            && stat.assume_init().st_mode & libc::S_IFMT == libc::S_IFIFO
    }
}

pub(super) struct TerminalJob {
    tty: ControllingTerminal,
    child_group: Pid,
    launch_gate: Option<io::PipeWriter>,
}

impl TerminalJob {
    pub(super) fn new(
        tty: ControllingTerminal,
        separate_group: Option<Pid>,
        launch_gate: Option<io::PipeWriter>,
    ) -> Self {
        Self {
            child_group: separate_group.unwrap_or(tty.job_group),
            tty,
            launch_gate,
        }
    }

    pub(super) fn release_child_when_ready(
        &mut self,
        signal_fd: &super::sys::SignalFd,
    ) -> Result<()> {
        if self.launch_gate.is_some() {
            // A terminal event before fork only reached the supervisor. Let the
            // normal signal loop relay queued terminal signals while the child is
            // still blocking them, so any copy it already has coalesces.
            let pending = SigSet::pending().context("query pending terminal signals")?;
            if !Self::FOREGROUND_SIGNALS
                .iter()
                .any(|&sig| signal_fd.accepts(sig) && pending.contains_raw(sig))
            {
                drop(self.launch_gate.take());
            }
        }
        Ok(())
    }

    const FOREGROUND_SIGNALS: [i32; 4] =
        [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP, libc::SIGWINCH];

    pub(super) fn signaled_foreground_group(&self, info: &libc::signalfd_siginfo) -> Option<Pid> {
        // Linux broadcasts keyboard and window-size signals to the foreground group.
        // A userspace signal sent directly to the supervisor has a different code.
        (self.launch_gate.is_none()
            && info.ssi_code == libc::SI_KERNEL
            && Self::FOREGROUND_SIGNALS.contains(&info.ssi_signo.cast_signed()))
        .then(|| Pid::from_raw(unsafe { libc::getpgrp() }))
    }

    /// Returns true if the supervisor stopped and has since been continued.
    pub(super) fn handle_child_stop(&self, child_pid: Pid, signal: i32) -> bool {
        // A shell can foreground a running background job without sending CONT.
        // Its first terminal I/O then stops the separate child group.
        let terminal_io = matches!(signal, libc::SIGTTIN | libc::SIGTTOU);
        if terminal_io && self.give_terminal_to_child() {
            signals::send_signal(true, self.child_group, libc::SIGCONT);
            return false;
        }
        if process_group_of(child_pid).ok() != Some(self.child_group) {
            return false;
        }
        let supervisor = current_process_id();
        let parent = parent_process_id();
        let parent_group = process_group_of(parent).ok();
        // Only synchronize stops with a parent outside our group in the same
        // session. An orphan group or a caller sharing its parent's group has
        // no established job-control parent to resume a forced SIGSTOP.
        let session = unsafe { libc::getsid(0) };
        if process_group_of(supervisor).ok() != Some(self.tty.job_group)
            || parent_group.is_none_or(|group| group == self.tty.job_group)
            || session == -1
            || unsafe { libc::getsid(parent.as_raw()) } != session
        {
            return false;
        }
        // A background read also stops the shell job. Only return the terminal
        // when it was held by a separate child group.
        let had_terminal = match self.tty.transfer(self.child_group, self.tty.job_group) {
            Ok(transferred) => transferred,
            Err(err) => {
                logging::warn(format_args!(
                    "return foreground terminal before stopping: {err}"
                ));
                return false;
            }
        };
        // While the child held the terminal, Ctrl-Z missed the shell pipeline.
        // Suspend its peers as well, keeping the session leader's group alive.
        let suspended_pipeline =
            had_terminal && signal == libc::SIGTSTP && self.tty.job_group.as_raw() != session;
        let stopped = if supervisor == self.tty.job_group || suspended_pipeline {
            send_process_group_signal(self.tty.job_group, libc::SIGSTOP)
        } else {
            send_process_signal(supervisor, libc::SIGSTOP)
        };
        if let Err(err) = stopped {
            logging::warn(format_args!("stop foreground supervisor: {err}"));
            return false;
        }
        // Upon fg, restore the terminal only to a command that used or
        // requested it. A resumed pipeline otherwise keeps keyboard signals.
        if had_terminal || terminal_io {
            self.give_terminal_to_child();
        }
        true
    }

    fn give_terminal_to_child(&self) -> bool {
        // `fg` hands the terminal to the supervisor before sending CONT; `bg`
        // does not. Only the foreground case should hand it on to the child.
        if self.tty.job_group == self.child_group
            || process_group_of(self.child_group).ok() != Some(self.child_group)
        {
            return false;
        }
        self.tty
            .transfer(self.tty.job_group, self.child_group)
            .unwrap_or_else(|err| {
                logging::warn(format_args!("give foreground terminal to child: {err}"));
                false
            })
    }
}

impl Drop for TerminalJob {
    fn drop(&mut self) {
        // Restore only a terminal still owned by the group we handed it to.
        // Another job may have taken foreground ownership during supervision.
        // SIGTTOU remains blocked until the supervisor's signal guard is dropped.
        if self.tty.job_group != self.child_group {
            let _ = self.tty.transfer(self.child_group, self.tty.job_group);
        }
    }
}

pub(super) struct ExitRemap {
    codes: Vec<u8>,
    // Shared across fork and discarded in the child on exec. The parent reads
    // it after reaping to distinguish service exits from launch failures.
    started: NonNull<AtomicBool>,
}

impl ExitRemap {
    pub(super) fn prepare(codes: Vec<u8>) -> io::Result<Option<Self>> {
        if codes.is_empty() {
            return Ok(None);
        }
        let len = size_of::<AtomicBool>();
        // SAFETY: request a fresh, page-aligned mapping shared only across fork.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(flag) = NonNull::<AtomicBool>::new(addr.cast()) else {
            // SAFETY: release the mapping, which cannot hold a Rust reference at zero.
            unsafe { libc::munmap(addr, len) };
            return Err(io::Error::other("child launch flag mapped at address zero"));
        };
        // SAFETY: initialize the new mapping before sharing it with the child.
        unsafe { flag.write(AtomicBool::new(false)) };
        Ok(Some(Self {
            codes,
            started: flag,
        }))
    }

    fn flag(&self) -> &AtomicBool {
        // SAFETY: the initialized mapping lives for self's lifetime in each process.
        unsafe { self.started.as_ref() }
    }

    pub(super) fn apply(&self, code: i32) -> i32 {
        if self.flag().load(Ordering::Acquire)
            && u8::try_from(code).is_ok_and(|status| self.codes.contains(&status))
        {
            0
        } else {
            code
        }
    }
}

impl Drop for ExitRemap {
    fn drop(&mut self) {
        // SAFETY: unmap exactly the region owned by this process.
        unsafe { libc::munmap(self.started.as_ptr().cast(), size_of::<AtomicBool>()) };
    }
}

pub(super) struct ChildSignals<'a> {
    pub mask: &'a SigSet,
    pub supervisor_fd: SignalFd,
    pub ignore_sigchld: bool,
    pub pdeath: Option<libc::c_int>,
}

pub(super) fn spawn_child(
    child_signals: ChildSignals<'_>,
    landlock_config: Option<&landlock::LandlockConfig>,
    pgroup_kill: bool,
    terminal: Option<&ControllingTerminal>,
    args: Vec<String>,
    remap: Option<&ExitRemap>,
) -> Result<(Pid, SignalFd, Option<io::PipeWriter>)> {
    let argv = args
        .into_iter()
        .map(CString::new)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::usage("command argument contains embedded NUL byte"))?;
    let program = argv.first().ok_or_else(|| Error::usage("missing CMD"))?;
    let gate = terminal
        .map(|_| io::pipe())
        .transpose()
        .context("open terminal launch pipe")?;
    let argv_ptrs = argv
        .iter()
        .map(|arg| arg.as_ptr())
        .chain([std::ptr::null()])
        .collect::<Vec<_>>();
    let pdeath = child_signals.pdeath.map(|sig| (sig, current_process_id()));

    // SAFETY: the forked child only performs async-signal-safe operations before exec or exit.
    match unsafe { fork_process() }.context("fork child")? {
        ForkResult::Child => {
            // Only the parent reads signalfd. Free its slot before Landlock
            // needs a descriptor for the ruleset, even under a tight fd limit.
            drop(child_signals.supervisor_fd);
            // Establish the group before exec. Until it exists, the supervisor
            // can still deliver early signals directly to this blocked child.
            if pgroup_kill && let Err(errno) = create_process_group() {
                report_setup_failure("establish child process group", errno);
            }
            // Match exec's disposition reset before unblocking signals or
            // applying restrictions. A forwarded signal in that window must
            // not execute a library caller's inherited handler in the child.
            if let Err(errno) = SignalAction::reset_child_handlers(child_signals.ignore_sigchld) {
                report_setup_failure("reset child signal handlers", errno);
            }
            if let Some((sig, expected_parent)) = pdeath {
                if let Err(errno) = set_child_pdeath_signal(sig) {
                    report_setup_failure("set child parent-death signal", errno);
                }
                // The parent may have exited between fork and PR_SET_PDEATHSIG.
                if parent_process_id() != expected_parent {
                    let _ = send_process_signal(current_process_id(), sig);
                }
            }
            if pgroup_kill
                && let Some(tty) = terminal
                && tty.foreground_on_launch
            {
                let _ = tty.transfer(tty.job_group, current_process_id());
            }
            if let Some((reader, writer)) = gate {
                drop(writer);
                let mut byte = 0u8;
                // EOF releases the child once startup interrupts have been handled.
                while unsafe { libc::read(reader.as_raw_fd(), (&raw mut byte).cast(), 1) } == -1 {
                    let errno = Errno::last();
                    if errno != Errno::EINTR {
                        report_setup_failure("synchronize terminal launch", errno);
                    }
                }
            }
            if let Err(errno) = child_signals.mask.thread_set_mask() {
                report_setup_failure("restore signal mask in child", errno);
            }
            // Write restrictions may prevent reopening the terminal later.
            // Keep a separate nonblocking, close-on-exec diagnostic handle.
            let terminal_stderr = landlock_config
                .filter(|config| config.write_requested)
                .and_then(|_| DiagnosticTarget::prepare_terminal_stderr());
            if let Some(config) = landlock_config
                && let Err(err) = landlock::apply(config)
            {
                report_landlock_failure(config.warn_only, err);
                if !config.warn_only {
                    unsafe { _exit(1) }
                }
            }
            // A signal during exec counts as signal termination of the command.
            // If exec returns, restore startup-error handling before reporting it.
            let mark_exec = |started| {
                if let Some(remap) = remap {
                    remap.flag().store(started, Ordering::Release);
                }
            };
            mark_exec(true);
            // SAFETY: argv owns every string through exec, and argv_ptrs ends in null.
            let err = unsafe { exec_program(program, &argv_ptrs) };
            mark_exec(false);
            report_exec_failure(program, err, terminal_stderr)
        }
        ForkResult::Parent { child } => Ok((
            child,
            child_signals.supervisor_fd,
            gate.map(|(_, writer)| writer),
        )),
    }
}

fn report_landlock_failure(warn_only: bool, err: landlock::LandlockError<'_>) {
    std::hint::cold_path();
    let outcome = if warn_only {
        "unavailable; continuing"
    } else {
        "failed"
    };
    logging::stderr_line(format_args!(
        "tino: access restriction {outcome} (backend landlock: {err})"
    ));
}

#[cfg(test)]
mod tests {
    use super::super::CHILD_TEST_LOCK;
    use super::*;

    fn parent_death_signal() -> libc::c_int {
        let mut signal = 0;
        // SAFETY: the output points to a writable integer for PR_GET_PDEATHSIG.
        let ret = unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &raw mut signal) };
        assert_eq!(ret, 0, "PR_GET_PDEATHSIG: {}", io::Error::last_os_error());
        signal
    }

    #[test]
    fn configuring_parent_does_not_apply_the_child_death_signal() {
        let _lock = CHILD_TEST_LOCK.lock().unwrap();
        let initial = parent_death_signal();
        let cli = Cli::try_parse_from(["tino", "-s", "-p", "USR1"]).unwrap();
        let _restore = configure_parent_prctl(&cli).unwrap();
        assert_eq!(parent_death_signal(), initial);
    }

    #[test]
    fn configure_parent_prctl_restores_subreaper_state_on_drop() {
        let _lock = CHILD_TEST_LOCK.lock().unwrap();
        let initial = current_child_subreaper_state().unwrap();
        let cli = Cli::try_parse_from(["tino", "-s"]).unwrap();
        let restore = configure_parent_prctl(&cli).unwrap();
        let expected = if std::process::id() == 1 { initial } else { 1 };
        assert_eq!(current_child_subreaper_state().unwrap(), expected);
        drop(restore);
        assert_eq!(current_child_subreaper_state().unwrap(), initial);
    }

    #[test]
    fn expand_command_arg_supports_defaults_and_escapes() {
        let suffix = std::process::id();
        let missing_port = format!("__TINO_TEST_MISSING_PORT_{suffix}__");
        let missing_value = format!("__TINO_TEST_MISSING_VALUE_{suffix}__");
        let arg = format!(
            "port=${{{missing_port}:-8900}},literal=$${{HOME}},missing=${{{missing_value}}}"
        );

        let expanded = expand_command_arg(&arg).expect("expand env with defaults and escapes");

        assert_eq!(expanded, "port=8900,literal=${HOME},missing=");
    }

    #[test]
    fn expand_command_arg_supports_escaped_braces_inside_defaults() {
        let missing = format!(
            "__TINO_TEST_MISSING_LITERAL_DEFAULT_{}__",
            std::process::id()
        );
        let arg = format!("${{{missing}:-x$${{HOME}}y}}");

        let expanded = expand_command_arg(&arg).expect("expand escaped default literal");

        assert_eq!(expanded, "x${HOME}y");
    }

    #[test]
    fn expand_command_arg_ignores_default_operator_inside_escaped_literal() {
        let missing = format!(
            "__TINO_TEST_MISSING_LITERAL_OPERATOR_{}__",
            std::process::id()
        );
        let arg = format!("${{{missing}:-x$${{HOME:-fallback}}y}}");

        let expanded = expand_command_arg(&arg).expect("expand escaped operator literal");

        assert_eq!(expanded, "x${HOME:-fallback}y");
    }

    #[test]
    fn expand_command_arg_supports_nested_defaults() {
        let suffix = std::process::id();
        let primary = format!("__TINO_TEST_MISSING_PRIMARY_{suffix}__");
        let fallback = format!("__TINO_TEST_MISSING_FALLBACK_{suffix}__");
        let arg = ["${", &primary, ":-${", &fallback, ":-8900}}"].concat();

        let expanded = expand_command_arg(&arg).expect("expand nested default");

        assert_eq!(expanded, "8900");
    }

    #[test]
    fn expand_command_arg_rejects_invalid_syntax() {
        let err =
            expand_command_arg("${__TINO_TEST_MISSING_PORT_123456__").expect_err("missing brace");
        let message = format!("{err:#}");
        assert!(
            message.contains("missing closing '}'"),
            "unexpected error: {message}"
        );

        let err = expand_command_arg("${NAME:+value}").expect_err("unsupported operator");
        let message = format!("{err:#}");
        assert!(
            message.contains("unsupported braced environment expansion"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn expand_command_arg_leaves_unbraced_dollar_names_unchanged() {
        let missing = format!("__TINO_TEST_MISSING_SERVICE_PORT_{}__", std::process::id());
        let arg = format!("${missing} ${{{missing}:-8900}}");

        let expanded = expand_command_arg(&arg).expect("expand env with unbraced name");

        assert_eq!(expanded, format!("${missing} 8900"));
    }

    #[test]
    fn resolve_command_rejects_empty_program_after_expansion() {
        let missing = format!("__TINO_TEST_MISSING_PROGRAM_{}__", std::process::id());
        let err = resolve_command_args(&mut [format!("${{{missing}}}")], true)
            .expect_err("expanded empty command must fail");

        assert!(
            format!("{err:#}").contains("command program cannot be empty"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn resolve_command_rejects_nul_bytes_in_program_and_arguments() {
        for expand_env in [false, true] {
            for mut args in [
                vec!["/bin/tr\0ue".into()],
                vec!["/bin/true".into(), "embedded\0argument".into()],
            ] {
                let err = resolve_command_args(&mut args, expand_env)
                    .expect_err("NUL bytes must fail during shared command validation");
                assert_eq!(err.exit_code(), 2);
                assert!(err.to_string().contains("embedded NUL byte"));
            }
            resolve_command_args(&mut [], expand_env).expect("explain may omit a command");
        }
    }

    #[test]
    fn exec_failure_exit_codes_follow_shell_conventions() {
        for errno in [Errno::ENOENT, Errno::ENOTDIR] {
            assert_eq!(exec_failure(errno).0, 127);
        }
        for errno in [Errno::EACCES, Errno::ENOEXEC, Errno::E2BIG] {
            assert_eq!(exec_failure(errno).0, 126);
        }
        assert_eq!(exec_failure(Errno::EIO), (126, ""));
    }
}
