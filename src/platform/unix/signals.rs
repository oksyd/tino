use super::sys::{
    Errno, Pid, SigSet, SignalAction, SignalFd, current_process_id, send_process_group_signal,
    send_process_signal,
};
use crate::{Context, Result, bail, logging, signals::strip_sig_prefix};
use std::mem::DropGuard;

const SIGNALS_EXCLUDED_FROM_SIGNALFD: &[libc::c_int] = &[
    libc::SIGKILL,
    libc::SIGSTOP,
    libc::SIGFPE,
    libc::SIGILL,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGABRT,
    libc::SIGTRAP,
    libc::SIGSYS,
];

pub(super) fn restore_on_drop(
    action: SignalAction,
) -> DropGuard<SignalAction, impl FnOnce(SignalAction)> {
    DropGuard::new(action, |action| {
        let signal = action.signal;
        if let Err(err) = action.restore() {
            logging::warn(format_args!(
                "restore signal {signal} disposition failed: {err}"
            ));
        }
    })
}

pub(super) struct SignalMask {
    pub(super) previous: SigSet,
    blocked: SigSet,
}

pub(super) fn setup_signal_delivery() -> Result<(SignalMask, SignalFd)> {
    // Signal dispositions and child reaping belong to the whole process, while
    // pthread_sigmask only affects this thread. Reject an unsafe host before
    // changing either state or forking a child.
    let tasks = std::fs::read_dir("/proc/self/task")
        .context("inspect process threads (tino requires procfs mounted at /proc)")?;
    for (index, task) in tasks.enumerate() {
        task.context("inspect process thread")?;
        if index != 0 {
            bail!(
                "tino::run requires a single-threaded process; launch the tino binary from a multithreaded host"
            );
        }
    }
    let pending_before = SigSet::pending().context("sigpending")?;
    let mut blocked = SigSet::all();
    for &signal in SIGNALS_EXCLUDED_FROM_SIGNALFD {
        blocked.remove_raw(signal);
    }
    // Preserve signals already queued for the blocked caller. Later signals
    // with those numbers also remain with that backlog for this run. SIGCHLD
    // stays owned by supervision so inherited pending state cannot stop reaping.
    for signal in 1..=libc::SIGRTMAX() {
        if signal != libc::SIGCHLD && pending_before.contains_raw(signal) {
            blocked.remove_raw(signal);
        }
    }
    // Acquire the descriptor before changing the caller's mask. Both resources
    // are ready before the first read, and failure needs no signal rollback.
    let signal_fd = SignalFd::new(&blocked).context("signalfd")?;
    // SIG_BLOCK keeps every caller-owned mask bit, including excluded signals.
    let previous = blocked.block_on_thread().context("sigprocmask")?;
    Ok((SignalMask { previous, blocked }, signal_fd))
}

pub(crate) fn parse_stop_signal(raw: &str) -> Option<libc::c_int> {
    let value = raw.trim();
    // Real-time names depend on libc. Accept the runtime's numeric value.
    let number =
        named_signal_number(strip_sig_prefix(value)).or_else(|| decimal_signal_number(value))?;
    if (32..libc::SIGRTMIN()).contains(&number)
        || matches!(number, libc::SIGCHLD | libc::SIGTTIN | libc::SIGTTOU)
        || SIGNALS_EXCLUDED_FROM_SIGNALFD.contains(&number)
    {
        return None;
    }
    Some(number)
}

pub(super) fn env_signal_number(raw: &str, rtmin: libc::c_int) -> Option<libc::c_int> {
    let signal = strip_sig_prefix(raw);
    named_signal_number(signal)
        .or_else(|| decimal_signal_number(signal))
        .or_else(|| realtime_signal_number(signal, rtmin))
}

const NAMED_SIGNALS: &[(&str, libc::c_int)] = &[
    ("HUP", libc::SIGHUP),
    ("INT", libc::SIGINT),
    ("QUIT", libc::SIGQUIT),
    ("ILL", libc::SIGILL),
    ("TRAP", libc::SIGTRAP),
    ("ABRT", libc::SIGABRT),
    ("IOT", libc::SIGABRT),
    ("BUS", libc::SIGBUS),
    ("FPE", libc::SIGFPE),
    ("KILL", libc::SIGKILL),
    ("USR1", libc::SIGUSR1),
    ("SEGV", libc::SIGSEGV),
    ("USR2", libc::SIGUSR2),
    ("PIPE", libc::SIGPIPE),
    ("ALRM", libc::SIGALRM),
    ("TERM", libc::SIGTERM),
    ("STKFLT", libc::SIGSTKFLT),
    ("CHLD", libc::SIGCHLD),
    ("CLD", libc::SIGCHLD),
    ("CONT", libc::SIGCONT),
    ("STOP", libc::SIGSTOP),
    ("TSTP", libc::SIGTSTP),
    ("TTIN", libc::SIGTTIN),
    ("TTOU", libc::SIGTTOU),
    ("URG", libc::SIGURG),
    ("XCPU", libc::SIGXCPU),
    ("XFSZ", libc::SIGXFSZ),
    ("VTALRM", libc::SIGVTALRM),
    ("PROF", libc::SIGPROF),
    ("WINCH", libc::SIGWINCH),
    ("IO", libc::SIGPOLL),
    ("POLL", libc::SIGPOLL),
    ("PWR", libc::SIGPWR),
    ("SYS", libc::SIGSYS),
];

fn named_signal_number(signal: &str) -> Option<libc::c_int> {
    NAMED_SIGNALS
        .iter()
        .find_map(|&(name, number)| name.eq_ignore_ascii_case(signal).then_some(number))
}

pub(crate) fn display_signal(number: libc::c_int) -> impl std::fmt::Display {
    std::fmt::from_fn(
        move |f| match NAMED_SIGNALS.iter().find(|&&(_, value)| value == number) {
            Some((name, _)) => write!(f, "SIG{name}"),
            None => write!(f, "{number}"),
        },
    )
}

fn decimal_signal_number(raw: &str) -> Option<libc::c_int> {
    if raw.starts_with(['+', '-']) {
        return None;
    }
    let number = raw.parse().ok()?;
    (1..=libc::SIGRTMAX()).contains(&number).then_some(number)
}

fn realtime_signal_number(signal: &str, rtmin: libc::c_int) -> Option<libc::c_int> {
    let rtmax = libc::SIGRTMAX();
    let (name, offset) = signal.split_at_checked("RTMIN".len())?;
    let base = if name.eq_ignore_ascii_case("RTMIN") {
        rtmin
    } else if name.eq_ignore_ascii_case("RTMAX") {
        rtmax
    } else {
        return None;
    };
    // GNU env accepts whitespace before the offset and an optional sign.
    let offset = match offset {
        "" => 0,
        raw => raw.trim_start_matches(super::is_env_space).parse().ok()?,
    };
    base.checked_add(offset)
        .filter(|number| (rtmin..=rtmax).contains(number))
}

fn discard_pending_signal(signal: libc::c_int) -> Result<()> {
    let mut discard = SigSet::empty();
    discard.add_raw(signal);
    // Interrupted waits count too: a stream of signals or injected failures
    // must not turn restoration into an unbounded drain.
    for _ in 0..64 {
        match discard.wait_nohang() {
            Ok(None) => return Ok(()),
            Ok(Some(_)) | Err(Errno::EINTR) => {}
            Err(err) => return Err(err).context("discard pending signal"),
        }
    }
    if SigSet::pending()
        .context("query remaining pending signals")?
        .contains_raw(signal)
    {
        bail!("pending signal drain budget exhausted");
    }
    Ok(())
}

pub(super) fn restore_signal_delivery(mask: SignalMask) -> Result<()> {
    // A bounded final batch can leave queued signals behind. Temporarily
    // ignore signals that supervision blocked but the caller did not: the
    // kernel discards their backlog without another unbounded drain loop.
    // Keep them ignored while unblocking, then restore the caller's actions.
    // Signals the caller already blocked retain both their mask and backlog.
    let mut restore_mask = mask.previous;
    let mut restore = Vec::new();
    let mut failure = None;
    for signal in 1..=libc::SIGRTMAX() {
        // SIGCHLD is never forwarded. Ignoring it here could discard exit
        // status for children still owned by a library caller.
        if signal == libc::SIGCHLD
            || !mask.blocked.contains_raw(signal)
            || restore_mask.contains_raw(signal)
        {
            continue;
        }
        if let Ok(action) = SignalAction::set_ignored_raw(signal) {
            restore.push(restore_on_drop(action));
            continue;
        }
        // When changing the disposition is denied, try a bounded drain.
        // Never unblock an undrained signal into the caller.
        if let Err(err) = discard_pending_signal(signal).with_context(|| {
            format!("restore signal {signal}: pending signals could not be discarded; left blocked")
        }) {
            restore_mask.add_raw(signal);
            failure.get_or_insert(err);
        }
    }
    let result = restore_mask
        .thread_set_mask()
        .context("restore signal mask");
    for guard in restore {
        let action = DropGuard::dismiss(guard);
        let signal = action.signal;
        if let Err(err) = action
            .restore()
            .with_context(|| format!("restore signal {signal} disposition"))
        {
            failure.get_or_insert(err);
        }
    }
    result?;
    failure.map_or(Ok(()), Err)
}

pub(super) fn read_forwardable_signal(
    signal_fd: &mut SignalFd,
    budget: &mut usize,
) -> super::sys::Result<Option<libc::signalfd_siginfo>> {
    while *budget > 0 {
        let Some(info) = signal_fd.read_signal()? else {
            return Ok(None);
        };
        // Ignored signals also consume the budget so filtering cannot prevent
        // the supervisor from checking its shutdown deadline.
        *budget -= 1;
        // Linux attributes write-failure signals to the writing process. Failed
        // supervisor logging must not terminate a healthy managed command.
        // External signals still have their sender's PID and must be forwarded.
        if matches!(info.ssi_signo.cast_signed(), libc::SIGPIPE | libc::SIGXFSZ)
            && info.ssi_pid == current_process_id().as_raw().cast_unsigned()
        {
            continue;
        }
        return Ok(Some(info));
    }
    Ok(None)
}

pub(super) fn send_signal(pgid: bool, child: Pid, sig: libc::c_int) -> bool {
    let res = if pgid {
        send_process_group_signal(child, sig)
    } else {
        send_process_signal(child, sig)
    };
    if let Err(e) = res
        && e != Errno::ESRCH
    {
        let target = if pgid { "PGID" } else { "PID" };
        logging::warn(format_args!(
            "failed to send {} to {target} {child}: {e}",
            display_signal(sig)
        ));
    }
    res.is_ok()
}
