use crate::CliParseError;

/// A validated signal for the managed process to receive if tino dies.
///
/// ```
/// let cli = tino::Cli {
///     pdeath: Some("term".parse()?),
///     ..Default::default()
/// };
/// assert_eq!(cli.pdeath.unwrap().to_string(), "SIGTERM");
/// # Ok::<(), tino::CliParseError>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParentDeathSignal {
    name: &'static str,
    #[cfg(target_os = "linux")]
    pub(crate) number: libc::c_int,
}

macro_rules! parent_death_signals {
    ($($signal:ident),+ $(,)?) => {
        &[$(ParentDeathSignal {
            name: stringify!($signal),
            #[cfg(target_os = "linux")]
            number: libc::$signal,
        }),+]
    };
}

const PARENT_DEATH_SIGNALS: &[ParentDeathSignal] = parent_death_signals![
    SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGKILL, SIGUSR1, SIGSEGV,
    SIGUSR2, SIGPIPE, SIGALRM, SIGTERM, SIGCONT, SIGWINCH, SIGTSTP, SIGTTIN, SIGTTOU,
];

pub(crate) fn strip_sig_prefix(raw: &str) -> &str {
    match raw.split_at_checked(3) {
        Some((prefix, name)) if prefix.eq_ignore_ascii_case("SIG") => name,
        _ => raw,
    }
}

impl ParentDeathSignal {
    pub(crate) const fn as_str(self) -> &'static str {
        self.name
    }

    fn short_name(&self) -> &'static str {
        &self.name[3..]
    }
}

impl std::fmt::Display for ParentDeathSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

impl std::str::FromStr for ParentDeathSignal {
    type Err = CliParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliParseError::message("signal name cannot be empty".into()));
        }
        let name = strip_sig_prefix(trimmed);
        PARENT_DEATH_SIGNALS
            .iter()
            .find(|signal| signal.short_name().eq_ignore_ascii_case(name))
            .copied()
            .ok_or_else(|| {
                let supported = PARENT_DEATH_SIGNALS
                    .iter()
                    .map(Self::short_name)
                    .collect::<Vec<_>>()
                    .join(", ");
                CliParseError::message(format!(
                    "invalid signal '{}'; supported values: {supported}",
                    raw.escape_debug()
                ))
            })
    }
}
