use crate::{
    Error,
    diagnostic::{escape_bytes, escape_os, escape_path},
    signals::ParentDeathSignal,
};
use osarg::{Arg, Parser, count_flag, set_flag, standard};
use std::error::Error as StdError;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::num::NonZeroU16;
use std::path::Path;
use std::str::FromStr;

/// Default line-based configuration file read by the `tino` binary.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/tino/tino.conf";

const HELP_TEXT: &str = concat!(
    "usage: tino [OPTIONS] [--] CMD [ARGS...]\n",
    "       tino --explain [OPTIONS] [[--] CMD [ARGS...]]\n",
    "       tino (--print-config | --write-config) [OPTIONS]\n",
    "       tino --check-config\n\n",
    "Options:\n",
    "  -s, --subreaper                Reap orphaned descendants\n",
    "  -p, --parent-death-signal SIG  Signal child if tino dies\n",
    "  -g, --pgroup-kill              Forward signals to the child's process group\n",
    "  -w, --warn-on-reap             Warn on secondary reaps; enables subreaper\n",
    "  -t, --grace-ms MS              Local SIGKILL timer on stop (off by default)\n",
    "      --stop-signal SIG          Recognize an additional shutdown signal\n",
    "  -e, --remap-exit CODE          Treat a service exit of CODE as success\n",
    "  -v, --verbose                  Increase logging (-v: INFO, -vv: DEBUG)\n",
    "      --expand-env               Expand environment variables in CMD/ARGS\n",
    "  -h, --help                     Show help\n",
    "  -V, --version                  Show version\n\n",
    "Landlock (Linux):\n",
    "      --write-restrict           Restrict child filesystem writes\n",
    "      --write-allow DIR          Enable write restriction and allow an existing absolute dir\n",
    "      --write-preset PRESET      Allow tmp/runtime writes; enables restriction\n",
    "      --write-no-dev             Do not automatically allow /dev writes\n",
    "      --bind-tcp-allow PORT      Allow TCP binding only on selected ports\n",
    "      --connect-tcp-allow PORT   Allow TCP connections only to selected ports\n",
    "      --scope-signals            Limit signals to the same Landlock domain\n",
    "      --scope-abstract-unix      Limit abstract sockets to the same domain\n",
    "      --exec-allow PATH|CMD      Allow executing PATH or PATH-resolved CMD\n",
    "      --device-ioctl-allow PATH  Allow device ioctl beneath absolute PATH\n",
    "      --restrict-warn-only       Warn and continue if applying a valid policy fails\n\n",
    "Config (/etc/tino/tino.conf):\n",
    "      --explain                  Preview effective settings and command arguments\n",
    "      --print-config             Validate and print config from CLI options\n",
    "      --write-config             Validate and replace the config file\n",
    "      --check-config             Validate the config file\n",
    "      --no-config                Skip the config file\n\n",
    "Documentation: https://github.com/oksyd/tino#readme\n",
);

const VERSION_TEXT: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n");
const MAX_VERBOSITY: u8 = 3;

/// Named presets for conservative writable directory allowlists.
///
/// These presets are only meaningful on Linux when Landlock-based write
/// restriction is enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritePreset {
    /// Allow `/tmp` and `/var/tmp`.
    Tmp,
    /// Allow `/tmp`, `/var/tmp`, and `/run`.
    Runtime,
}

impl WritePreset {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Tmp => "tmp",
            Self::Runtime => "runtime",
        }
    }

    fn parse(option: &str, raw: &str) -> Result<Self, String> {
        match raw {
            "tmp" => Ok(Self::Tmp),
            "runtime" => Ok(Self::Runtime),
            _ => Err(invalid_value(option, raw, "tmp or runtime")),
        }
    }
}

/// An additional signal that starts graceful shutdown when tino receives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopSignal(i32);

impl StopSignal {
    #[cfg(target_os = "linux")]
    pub(crate) const fn number(self) -> libc::c_int {
        self.0
    }
}

impl FromStr for StopSignal {
    type Err = CliParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        cfg_select! {
            target_os = "linux" => {
                crate::platform::unix::parse_stop_signal(raw).map(Self).ok_or_else(|| {
                    CliParseError::message(format!(
                        "invalid signal '{}': expected a forwardable Linux signal name or number",
                        raw.escape_debug()
                    ))
                })
            }
            _ => {
                let _ = raw;
                Err(CliParseError::message("stop signals require Linux".into()))
            }
        }
    }
}

impl fmt::Display for StopSignal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        cfg_select! {
            target_os = "linux" => crate::platform::unix::display_signal(self.0).fmt(formatter),
            _ => self.0.fmt(formatter),
        }
    }
}

/// Kind of CLI parsing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CliParseErrorKind {
    /// Argument parsing failed.
    Message,
    /// Fixed configuration file parsing failed.
    Config,
    /// `--help` or `-h` was requested.
    Help,
    /// `--version` or `-V` was requested.
    Version,
}

/// Error returned by [`Cli::try_parse_from`].
#[derive(Debug)]
pub struct CliParseError {
    kind: CliParseErrorKind,
    error: Error,
}

impl CliParseError {
    pub(crate) fn message(message: String) -> Self {
        std::hint::cold_path();
        Self {
            kind: CliParseErrorKind::Message,
            error: Error::usage(message),
        }
    }

    fn config(error: Error) -> Self {
        std::hint::cold_path();
        Self {
            kind: CliParseErrorKind::Config,
            error,
        }
    }

    fn help() -> Self {
        Self {
            kind: CliParseErrorKind::Help,
            error: Error::msg(HELP_TEXT),
        }
    }

    fn version() -> Self {
        Self {
            kind: CliParseErrorKind::Version,
            error: Error::msg(VERSION_TEXT),
        }
    }

    /// Returns the parsing error category.
    #[must_use]
    pub const fn kind(&self) -> CliParseErrorKind {
        self.kind
    }

    pub(crate) fn failure_exit_code(&self) -> i32 {
        self.error.exit_code()
    }

    fn print_and_exit(&self) -> ! {
        let text = match self.kind {
            CliParseErrorKind::Message | CliParseErrorKind::Config => self.error.exit(),
            CliParseErrorKind::Help => HELP_TEXT,
            CliParseErrorKind::Version => VERSION_TEXT,
        };
        // This path always exits. Failed output must not replace the intended
        // status with SIGXFSZ when a redirected file reaches its size limit.
        #[cfg(all(unix, not(target_os = "linux")))]
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        crate::platform::write_stdout(text.as_bytes()).unwrap_or_else(|err| err.exit());
        std::process::exit(0);
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)?;
        if !f.alternate()
            && let Some(source) = self.source()
        {
            write!(f, ": {source}")?;
        }
        Ok(())
    }
}

impl StdError for CliParseError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.error.source()
    }
}

/// Parsed `tino` command-line configuration.
///
/// This struct mirrors the binary CLI and is the primary configuration type
/// accepted by [`crate::run`]. Most callers should construct it via
/// [`Cli::parse`], [`Cli::parse_from`], or [`Cli::try_parse_from`].
#[derive(Debug, Default)]
pub struct Cli {
    /// Enable `PR_SET_CHILD_SUBREAPER` so this init can reap orphaned grandchildren.
    pub subreaper: bool,
    /// Set a parent-death signal via `PR_SET_PDEATHSIG` (e.g. `TERM`, `SIGTERM`).
    pub pdeath: Option<ParentDeathSignal>,
    /// Increase log verbosity (-v/--verbose; repeatable).
    pub verbosity: u8,
    /// Emit a warning when reaping secondary child processes.
    pub warn_on_reap: bool,
    /// Forward signals to the child's process group (like `tini -g`).
    pub pgroup_kill: bool,
    /// Treat these service exit codes as success. Launch errors keep their original status.
    pub remap_exit: Vec<u8>,
    /// An additional shutdown signal alongside SIGTERM, SIGINT and SIGQUIT.
    pub stop_signal: Option<StopSignal>,
    /// Optional local grace period before escalating a shutdown signal to SIGKILL.
    /// When omitted, the container runtime controls the shutdown timeout.
    pub grace_ms: Option<u64>,
    /// Restrict child filesystem writes to explicitly allowed directories (Linux only).
    pub write_restrict: bool,
    /// Allow writes beneath an existing absolute directory and enable write restriction (repeatable).
    pub write_allow: Vec<String>,
    /// Add a conservative writable directory preset and enable write restriction.
    pub write_preset: Vec<WritePreset>,
    /// Warn and continue if applying a validated Landlock policy fails.
    pub restrict_warn_only: bool,
    /// Do not automatically allow `/dev` writes (may break TTY/stdout).
    pub write_no_dev: bool,
    /// Allow binding TCP listeners only on these local ports (repeatable; Linux only).
    pub bind_tcp_allow: Vec<NonZeroU16>,
    /// Allow outbound TCP connections only to these remote ports (repeatable; Linux only).
    pub connect_tcp_allow: Vec<NonZeroU16>,
    /// Restrict signal delivery to processes within the same Landlock domain (Linux only).
    pub scope_signals: bool,
    /// Restrict abstract UNIX socket connects to the same Landlock domain (Linux only).
    pub scope_abstract_unix: bool,
    /// Allow an absolute path or a command name with at least one validated PATH match.
    /// Discovered interpreters and loaders can also run other readable code.
    pub exec_allow: Vec<String>,
    /// Allow device ioctl operations beneath this path (directory or device node; repeatable).
    pub device_ioctl_allow: Vec<String>,
    /// Expand `${VAR}` and `${VAR:-default}` in child command arguments; `$$` becomes `$`.
    pub expand_env: bool,
    /// Perform one configuration operation, or supervise the command when unset.
    pub mode: Option<ControlMode>,
    /// Skip the fixed configuration file at [`DEFAULT_CONFIG_PATH`].
    pub no_config: bool,
    /// Child command and trailing arguments.
    pub cmd: Vec<String>,
}

/// A configuration operation that exits without starting the command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlMode {
    /// Validate the configuration file at [`DEFAULT_CONFIG_PATH`].
    CheckConfig,
    /// Write the supplied settings to [`DEFAULT_CONFIG_PATH`].
    WriteConfig,
    /// Print the supplied settings in configuration file format.
    PrintConfig,
    /// Preview the effective settings and command arguments.
    Explain,
}

impl ControlMode {
    const fn option(self) -> &'static str {
        match self {
            Self::CheckConfig => "--check-config",
            Self::WriteConfig => "--write-config",
            Self::PrintConfig => "--print-config",
            Self::Explain => "--explain",
        }
    }
}

impl Cli {
    fn select_mode(&mut self, mode: ControlMode) -> Result<(), CliParseError> {
        if let Some(first) = self.mode
            && first != mode
        {
            return Err(CliParseError::message(format!(
                "{} cannot be used with {}",
                first.option(),
                mode.option()
            )));
        }
        self.mode = Some(mode);
        Ok(())
    }

    pub(crate) fn validate_mode(&self) -> Result<(), String> {
        let Some(mode) = self.mode else {
            return Ok(());
        };
        if mode == ControlMode::CheckConfig {
            if self.no_config {
                return Err("--no-config cannot be used with --check-config".into());
            }
            if let Some(option) = self.check_config_inline_option() {
                return Err(format!("--check-config does not accept {option}"));
            }
        }
        if mode != ControlMode::Explain && !self.cmd.is_empty() {
            return Err(format!("{} does not accept CMD", mode.option()));
        }
        Ok(())
    }

    pub(crate) fn validate_allow_paths(&self) -> crate::Result<()> {
        for (key, kind, paths) in [
            ("write-allow", "DIR", &self.write_allow),
            ("exec-allow", "PATH", &self.exec_allow),
            ("device-ioctl-allow", "PATH", &self.device_ioctl_allow),
        ] {
            for path in paths {
                if let Err(reason) = validate_option_value(key, path) {
                    return Err(Error::usage(format!(
                        "--{key} {kind} {reason}: '{}'",
                        path.escape_debug()
                    )));
                }
            }
        }
        Ok(())
    }

    fn check_config_inline_option(&self) -> Option<&'static str> {
        [
            (self.subreaper, "--subreaper"),
            (self.pdeath.is_some(), "--parent-death-signal"),
            (self.verbosity > 0, "--verbose"),
            (self.warn_on_reap, "--warn-on-reap"),
            (self.pgroup_kill, "--pgroup-kill"),
            (!self.remap_exit.is_empty(), "--remap-exit"),
            (self.grace_ms.is_some(), "--grace-ms"),
            (self.stop_signal.is_some(), "--stop-signal"),
            (self.write_restrict, "--write-restrict"),
            (!self.write_allow.is_empty(), "--write-allow"),
            (!self.write_preset.is_empty(), "--write-preset"),
            (self.restrict_warn_only, "--restrict-warn-only"),
            (self.write_no_dev, "--write-no-dev"),
            (!self.bind_tcp_allow.is_empty(), "--bind-tcp-allow"),
            (!self.connect_tcp_allow.is_empty(), "--connect-tcp-allow"),
            (self.scope_signals, "--scope-signals"),
            (self.scope_abstract_unix, "--scope-abstract-unix"),
            (!self.exec_allow.is_empty(), "--exec-allow"),
            (!self.device_ioctl_allow.is_empty(), "--device-ioctl-allow"),
            (self.expand_env, "--expand-env"),
        ]
        .into_iter()
        .find_map(|(enabled, option)| enabled.then_some(option))
    }

    fn merge_config(base: Self, cli: Self) -> Self {
        fn merge_list<T>(mut configured: Vec<T>, command_line: Vec<T>) -> Vec<T> {
            if configured.is_empty() {
                return command_line;
            }
            configured.extend(command_line);
            configured
        }

        Cli {
            subreaper: base.subreaper || cli.subreaper,
            pdeath: cli.pdeath.or(base.pdeath),
            verbosity: base.verbosity.saturating_add(cli.verbosity),
            warn_on_reap: base.warn_on_reap || cli.warn_on_reap,
            pgroup_kill: base.pgroup_kill || cli.pgroup_kill,
            remap_exit: merge_list(base.remap_exit, cli.remap_exit),
            stop_signal: cli.stop_signal.or(base.stop_signal),
            grace_ms: cli.grace_ms.or(base.grace_ms),
            write_restrict: base.write_restrict || cli.write_restrict,
            write_allow: merge_list(base.write_allow, cli.write_allow),
            write_preset: merge_list(base.write_preset, cli.write_preset),
            restrict_warn_only: base.restrict_warn_only || cli.restrict_warn_only,
            write_no_dev: base.write_no_dev || cli.write_no_dev,
            bind_tcp_allow: merge_list(base.bind_tcp_allow, cli.bind_tcp_allow),
            connect_tcp_allow: merge_list(base.connect_tcp_allow, cli.connect_tcp_allow),
            scope_signals: base.scope_signals || cli.scope_signals,
            scope_abstract_unix: base.scope_abstract_unix || cli.scope_abstract_unix,
            exec_allow: merge_list(base.exec_allow, cli.exec_allow),
            device_ioctl_allow: merge_list(base.device_ioctl_allow, cli.device_ioctl_allow),
            expand_env: base.expand_env || cli.expand_env,
            mode: cli.mode,
            no_config: cli.no_config,
            cmd: cli.cmd,
        }
    }

    /// Parses command-line arguments from the process environment.
    ///
    /// The binary path reads [`DEFAULT_CONFIG_PATH`] when present. Use
    /// [`Cli::try_parse_from`] for argument-only parsing.
    #[must_use]
    pub fn parse() -> Self {
        match Self::try_parse_with_default_config_from(std::env::args_os()) {
            Ok(cli) => cli,
            Err(err) => err.print_and_exit(),
        }
    }

    /// Parses process-style command-line arguments.
    ///
    /// The first item must be `argv[0]` (the program name). This helper only
    /// parses the provided arguments and does not read [`DEFAULT_CONFIG_PATH`].
    #[must_use]
    pub fn parse_from<I, T>(args: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        match Self::try_parse_from(args) {
            Ok(cli) => cli,
            Err(err) => err.print_and_exit(),
        }
    }

    /// Tries to parse process-style command-line arguments.
    ///
    /// The first item must be `argv[0]` (the program name). This helper only
    /// parses the provided arguments and does not read [`DEFAULT_CONFIG_PATH`].
    ///
    /// Help and version requests return distinct error kinds without exiting:
    ///
    /// ```
    /// use tino::{Cli, CliParseError, CliParseErrorKind};
    ///
    /// let error: CliParseError = Cli::try_parse_from(["tino", "--help"]).unwrap_err();
    /// assert_eq!(error.kind(), CliParseErrorKind::Help);
    /// ```
    pub fn try_parse_from<I, T>(args: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        let mut cli = Self::default();
        let mut argv = args.into_iter().map(Into::into);
        if argv.next().is_none() {
            return Err(CliParseError::message("missing argv[0]".to_owned()));
        }
        let mut parser = Parser::new(argv);
        let mut request = None;
        while let Some(arg) = parser.next().map_err(from_osarg_error)? {
            if let Some(flag) = standard::classify(arg) {
                // Finish parsing tino's options, including the rest of a short cluster.
                request.get_or_insert(flag);
                continue;
            }

            match arg {
                Arg::Short('=') => {
                    return Err(CliParseError::message(
                        "short flag does not take a value".into(),
                    ));
                }
                Arg::Short('s') | Arg::Long("subreaper") => set_flag(&mut cli.subreaper),
                Arg::Short('w') | Arg::Long("warn-on-reap") => set_flag(&mut cli.warn_on_reap),
                Arg::Short('g') | Arg::Long("pgroup-kill") => set_flag(&mut cli.pgroup_kill),
                Arg::Long("write-restrict") => set_flag(&mut cli.write_restrict),
                Arg::Long("restrict-warn-only") => set_flag(&mut cli.restrict_warn_only),
                Arg::Long("write-no-dev") => set_flag(&mut cli.write_no_dev),
                Arg::Long("scope-signals") => set_flag(&mut cli.scope_signals),
                Arg::Long("scope-abstract-unix") => set_flag(&mut cli.scope_abstract_unix),
                Arg::Long("expand-env") => set_flag(&mut cli.expand_env),
                Arg::Long("explain") => cli.select_mode(ControlMode::Explain)?,
                Arg::Long("print-config") => cli.select_mode(ControlMode::PrintConfig)?,
                Arg::Long("write-config") => cli.select_mode(ControlMode::WriteConfig)?,
                Arg::Long("check-config") => cli.select_mode(ControlMode::CheckConfig)?,
                Arg::Long("no-config") => set_flag(&mut cli.no_config),
                Arg::Short('p') | Arg::Long("parent-death-signal") => {
                    cli.pdeath = Some(signal_arg(&mut parser, "--parent-death-signal")?);
                }
                Arg::Short('v') | Arg::Long("verbose") => count_flag(&mut cli.verbosity),
                Arg::Short('e') | Arg::Long("remap-exit") => {
                    cli.remap_exit
                        .push(number_arg(&mut parser, "--remap-exit", EXIT_RANGE)?);
                }
                Arg::Short('t') | Arg::Long("grace-ms") => {
                    cli.grace_ms = Some(number_arg(&mut parser, "--grace-ms", GRACE_FORMAT)?);
                }
                Arg::Long("stop-signal") => {
                    cli.stop_signal = Some(signal_arg(&mut parser, "--stop-signal")?);
                }
                Arg::Long("write-allow") => parser
                    .push_string(&mut cli.write_allow)
                    .map_err(|err| option_osarg_error("--write-allow", err))?,
                Arg::Long("write-preset") => {
                    let option = "--write-preset";
                    let raw = option_value(&mut parser, option)?;
                    cli.write_preset
                        .push(WritePreset::parse(option, raw).map_err(CliParseError::message)?);
                }
                Arg::Long("bind-tcp-allow") => {
                    cli.bind_tcp_allow.push(number_arg(
                        &mut parser,
                        "--bind-tcp-allow",
                        PORT_RANGE,
                    )?);
                }
                Arg::Long("connect-tcp-allow") => {
                    cli.connect_tcp_allow.push(number_arg(
                        &mut parser,
                        "--connect-tcp-allow",
                        PORT_RANGE,
                    )?);
                }
                Arg::Long("exec-allow") => parser
                    .push_string(&mut cli.exec_allow)
                    .map_err(|err| option_osarg_error("--exec-allow", err))?,
                Arg::Long("device-ioctl-allow") => parser
                    .push_string(&mut cli.device_ioctl_allow)
                    .map_err(|err| option_osarg_error("--device-ioctl-allow", err))?,
                Arg::Value(_) if request.is_some() => break,
                Arg::Value(_) => {
                    let (command, remaining) = parser
                        .current_value_and_remaining()
                        .map_err(from_osarg_error)?;
                    cli.cmd = std::iter::once(command)
                        .chain(remaining)
                        .enumerate()
                        .map(|(index, arg)| {
                            arg.into_string().map_err(|_| {
                                CliParseError::message(format!(
                                    "child argv[{index}] is not valid UTF-8"
                                ))
                            })
                        })
                        .collect::<Result<_, _>>()?;
                    break;
                }
                other => return Err(from_osarg_error(other.unexpected())),
            }
        }

        if let Some(flag) = request {
            return Err(match flag {
                standard::Flag::Help => CliParseError::help(),
                standard::Flag::Version => CliParseError::version(),
            });
        }
        cli.validate_mode().map_err(CliParseError::message)?;
        Ok(cli)
    }

    /// Tries to parse process-like arguments and merge the fixed config file.
    ///
    /// Arguments are parsed once, then merged over the config file.
    /// Passing `--no-config`, `--print-config`,
    /// `--write-config`, or `--check-config` skips config-file loading.
    /// Standard `--help` and `--version` requests return their corresponding
    /// [`CliParseErrorKind`] during CLI-only parsing, without exiting.
    pub fn try_parse_with_default_config_from<I, T>(args: I) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        Self::try_parse_with_config_from(args, load_default_config)
    }

    fn try_parse_with_config_from<I, T>(
        args: I,
        load: impl FnOnce() -> Result<Self, CliParseError>,
    ) -> Result<Self, CliParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        let cli = Self::try_parse_from(args)?;
        if !cli.no_config && matches!(cli.mode, None | Some(ControlMode::Explain)) {
            return Ok(Self::merge_config(load()?, cli));
        }
        Ok(cli)
    }

    pub(crate) fn resolved_verbosity(&self) -> u8 {
        self.verbosity.min(MAX_VERBOSITY)
    }

    pub(crate) fn load_required_config(path: &Path) -> crate::Result<Self> {
        load_config(path, true).map_err(|err| err.error)
    }

    pub(crate) fn config_text(&self) -> Result<String, String> {
        let mut out = String::new();
        push_config_flag(&mut out, self.subreaper, "subreaper");
        if let Some(signal) = self.pdeath {
            push_config_value(&mut out, "parent-death-signal", signal);
        }
        let verbosity = self.resolved_verbosity();
        if verbosity > 0 {
            push_config_value(&mut out, "verbosity", verbosity);
        }
        push_config_flag(&mut out, self.warn_on_reap, "warn-on-reap");
        push_config_flag(&mut out, self.pgroup_kill, "pgroup-kill");
        for code in &self.remap_exit {
            push_config_value(&mut out, "remap-exit", *code);
        }
        if let Some(millis) = self.grace_ms {
            push_config_value(&mut out, "grace-ms", millis);
        }
        if let Some(signal) = &self.stop_signal {
            push_config_value(&mut out, "stop-signal", signal);
        }
        push_config_flag(&mut out, self.write_restrict, "write-restrict");
        push_config_paths(&mut out, "write-allow", &self.write_allow)?;
        for preset in &self.write_preset {
            push_config_value(&mut out, "write-preset", preset.as_str());
        }
        push_config_flag(&mut out, self.restrict_warn_only, "restrict-warn-only");
        push_config_flag(&mut out, self.write_no_dev, "write-no-dev");
        for port in &self.bind_tcp_allow {
            push_config_value(&mut out, "bind-tcp-allow", port);
        }
        for port in &self.connect_tcp_allow {
            push_config_value(&mut out, "connect-tcp-allow", port);
        }
        push_config_flag(&mut out, self.scope_signals, "scope-signals");
        push_config_flag(&mut out, self.scope_abstract_unix, "scope-abstract-unix");
        push_config_paths(&mut out, "exec-allow", &self.exec_allow)?;
        push_config_paths(&mut out, "device-ioctl-allow", &self.device_ioctl_allow)?;
        push_config_flag(&mut out, self.expand_env, "expand-env");
        Ok(out)
    }
}

fn load_default_config() -> Result<Cli, CliParseError> {
    load_config(Path::new(DEFAULT_CONFIG_PATH), false)
}

fn open_config_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_family = "unix")]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // A mistaken FIFO must not stall startup before its type can be
        // checked. Opening a device must not acquire a controlling terminal.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    // Check the opened object, preserving normal configuration symlinks
    // without racing a separate path metadata check against the open.
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "config path is not a regular file",
        ));
    }
    Ok(file)
}

fn load_config(path: &Path, required: bool) -> Result<Cli, CliParseError> {
    match open_config_file(path) {
        Ok(file) => return parse_config(path, BufReader::new(file)),
        Err(err) if !required && err.kind() == io::ErrorKind::NotFound => {
            // A dangling config symlink is a broken configured entry, not an
            // absent optional file. Do not silently discard its policy.
            match fs::symlink_metadata(path) {
                Err(inspect_err) if inspect_err.kind() == io::ErrorKind::NotFound => {
                    Ok(Cli::default())
                }
                Err(inspect_err) => Err(Error::with_source(
                    format!("inspect {}", path.display()),
                    inspect_err,
                )),
                Ok(_) => Err(config_read_error(path, err)),
            }
        }
        Err(err) => Err(config_read_error(path, err)),
    }
    .map_err(CliParseError::config)
}

fn config_read_error(path: &Path, err: io::Error) -> Error {
    Error::with_source(format!("read {}", path.display()), err)
}

fn push_config_flag(out: &mut String, enabled: bool, key: &str) {
    if enabled {
        out.push_str(key);
        out.push('\n');
    }
}

fn push_config_value(out: &mut String, key: &str, value: impl fmt::Display) {
    let _ = fmt::write(out, format_args!("{key} {value}\n"));
}

fn push_config_paths(out: &mut String, key: &str, paths: &[String]) -> Result<(), String> {
    for path in paths {
        validate_config_value(key, path)?;
        push_config_value(out, key, path);
    }
    Ok(())
}

fn validate_config_value(key: &str, value: &str) -> Result<(), String> {
    // The line-based file format cannot represent an embedded newline.
    let result = if value.contains(['\n', '\r']) {
        Err("cannot contain newlines")
    } else {
        validate_option_value(key, value)
    };
    result.map_err(|reason| format!("config value for '{key}' {reason}"))
}

fn validate_option_value(key: &str, value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("cannot be empty");
    }
    if value != value.trim() {
        return Err("cannot have surrounding whitespace");
    }
    if value.contains('\0') {
        return Err("cannot contain NUL bytes");
    }
    match key {
        "write-allow" | "device-ioctl-allow" if !Path::new(value).is_absolute() => {
            Err("must be an absolute path")
        }
        "exec-allow" if value.contains('/') && !Path::new(value).is_absolute() => {
            Err("must be an absolute path when it contains '/'")
        }
        _ => Ok(()),
    }
}

fn parse_config(path: &Path, mut reader: impl BufRead) -> Result<Cli, CliParseError> {
    let mut cli = Cli::default();
    let mut buffer = Vec::new();
    for line_no in 1.. {
        if !read_config_line(&mut reader, &mut buffer)
            .map_err(|err| CliParseError::config(config_read_error(path, err)))?
        {
            break;
        }
        let line = str::from_utf8(&buffer)
            .map_err(|_| config_error(path, line_no, "config line is not valid UTF-8".into()))?
            .trim();
        if !line.is_empty() && !line.starts_with('#') {
            apply_config_line(&mut cli, line)
                .map_err(|message| config_error(path, line_no, message))?;
        }
    }
    Ok(cli)
}

fn read_config_line(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> io::Result<bool> {
    // Reserve before each bounded read so an oversized line returns an I/O error.
    const CHUNK: usize = 8192;
    buffer.clear();
    loop {
        buffer.try_reserve(CHUNK)?;
        let count = reader
            .by_ref()
            .take(CHUNK as u64)
            .read_until(b'\n', buffer)?;
        if count < CHUNK || buffer.ends_with(b"\n") {
            return Ok(!buffer.is_empty());
        }
    }
}

#[cfg(test)]
fn parse_config_content(path: &Path, content: &str) -> Result<Cli, CliParseError> {
    parse_config(path, content.as_bytes())
}

fn apply_config_line(cli: &mut Cli, line: &str) -> Result<(), String> {
    let end = line
        .find(|ch: char| ch.is_whitespace() || ch == '=')
        .unwrap_or(line.len());
    let (key, tail) = line.split_at(end);
    let key = key.strip_prefix("--").unwrap_or(key);
    if key.is_empty() {
        return Err("missing config key (expected KEY [VALUE])".into());
    }
    if tail.starts_with('=') {
        return Err("expected KEY [VALUE], use whitespace instead of '='".into());
    }
    let value = tail.trim_start();
    let flag = || match value {
        "" => Ok(true),
        _ => Err(format!("'{key}' does not take a value")),
    };
    let required = || -> Result<&str, String> {
        if value.is_empty() {
            return Err(format!("'{key}' requires a value"));
        }
        validate_config_value(key, value)?;
        Ok(value)
    };

    match key {
        "subreaper" => cli.subreaper = flag()?,
        "parent-death-signal" => cli.pdeath = Some(parse_signal(key, required()?)?),
        "verbosity" => {
            cli.verbosity = parse_verbosity(required()?)
                .map_err(|err| format!("invalid value for '{key}': {err}"))?;
        }
        "warn-on-reap" => cli.warn_on_reap = flag()?,
        "pgroup-kill" => cli.pgroup_kill = flag()?,
        "remap-exit" => cli
            .remap_exit
            .push(parse_number(key, required()?, EXIT_RANGE)?),
        "grace-ms" => cli.grace_ms = Some(parse_number(key, required()?, GRACE_FORMAT)?),
        "stop-signal" => cli.stop_signal = Some(parse_signal(key, required()?)?),
        "write-restrict" => cli.write_restrict = flag()?,
        "write-allow" => cli.write_allow.push(required()?.to_owned()),
        "write-preset" => cli.write_preset.push(WritePreset::parse(key, required()?)?),
        "restrict-warn-only" => cli.restrict_warn_only = flag()?,
        "write-no-dev" => cli.write_no_dev = flag()?,
        "bind-tcp-allow" => cli
            .bind_tcp_allow
            .push(parse_number(key, required()?, PORT_RANGE)?),
        "connect-tcp-allow" => {
            cli.connect_tcp_allow
                .push(parse_number(key, required()?, PORT_RANGE)?)
        }
        "scope-signals" => cli.scope_signals = flag()?,
        "scope-abstract-unix" => cli.scope_abstract_unix = flag()?,
        "exec-allow" => cli.exec_allow.push(required()?.to_owned()),
        "device-ioctl-allow" => cli.device_ioctl_allow.push(required()?.to_owned()),
        "expand-env" => cli.expand_env = flag()?,
        "explain" | "print-config" | "write-config" | "check-config" | "help" | "version"
        | "no-config" => return Err(format!("'{key}' is only allowed on the command line")),
        _ => return Err(format!("unknown config option '{}'", key.escape_debug())),
    }
    Ok(())
}

pub(crate) fn parse_verbosity(raw: &str) -> Result<u8, &'static str> {
    match raw.parse::<u8>() {
        Ok(level @ 0..=MAX_VERBOSITY) => Ok(level),
        _ => Err("expected 0-3"),
    }
}

fn config_error(path: &Path, line_no: usize, message: String) -> CliParseError {
    CliParseError::config(Error::usage(format!(
        "{}:{line_no}: {message}",
        escape_path(path)
    )))
}

const EXIT_RANGE: &str = "0-255";
const PORT_RANGE: &str = "1-65535";
const GRACE_FORMAT: &str = "an unsigned 64-bit integer in milliseconds";

fn option_value<'a>(
    parser: &'a mut Parser<impl Iterator<Item = OsString>>,
    option: &str,
) -> Result<&'a str, CliParseError> {
    parser
        .string()
        .map_err(|err| option_osarg_error(option, err))
}

fn signal_arg<T: FromStr<Err = CliParseError>>(
    parser: &mut Parser<impl Iterator<Item = OsString>>,
    option: &str,
) -> Result<T, CliParseError> {
    let raw = option_value(parser, option)?;
    parse_signal(option, raw).map_err(CliParseError::message)
}

fn parse_signal<T: FromStr<Err = CliParseError>>(option: &str, raw: &str) -> Result<T, String> {
    raw.parse().map_err(|err| format!("{option}: {err}"))
}

fn number_arg<T: FromStr>(
    parser: &mut Parser<impl Iterator<Item = OsString>>,
    option: &str,
    expected: &str,
) -> Result<T, CliParseError> {
    let raw = option_value(parser, option)?;
    parse_number(option, raw, expected).map_err(CliParseError::message)
}

fn parse_number<T: FromStr>(option: &str, raw: &str, expected: &str) -> Result<T, String> {
    raw.parse()
        .map_err(|_| invalid_value(option, raw, expected))
}

fn invalid_value(option: &str, raw: &str, expected: &str) -> String {
    format!(
        "invalid value for {option}: '{}' (expected {expected})",
        raw.escape_debug()
    )
}

fn from_osarg_error(err: osarg::Error) -> CliParseError {
    CliParseError::message(osarg_error_message(&err))
}

fn option_osarg_error(option: &str, err: osarg::Error) -> CliParseError {
    if err.kind() == osarg::ErrorKind::MissingValue {
        return from_osarg_error(err);
    }
    CliParseError::message(format!("{option}: {}", osarg_error_message(&err)))
}

fn osarg_error_message(err: &osarg::Error) -> String {
    use osarg::ErrorKind;

    match (err.kind(), err.argument()) {
        (ErrorKind::InvalidUtf8, Some(raw)) => {
            format!("argument is not valid UTF-8: {}", escape_os(raw))
        }
        (ErrorKind::UnexpectedValue | ErrorKind::InvalidOptionName, Some(raw)) => {
            // osarg attaches the whole token. Only the option name belongs in this diagnostic.
            let token = raw.as_encoded_bytes();
            let end = token.iter().position(|&b| b == b'=').unwrap_or(token.len());
            let name = escape_bytes(&token[..end]);
            if err.kind() == ErrorKind::UnexpectedValue {
                format!("{name} does not take a value")
            } else {
                format!("option name is invalid or not valid UTF-8: {name}")
            }
        }
        _ => err.to_string().escape_debug().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::test_dir;
    #[cfg(target_family = "unix")]
    use std::os::unix::ffi::OsStringExt;

    type FlagCase<'a> = (&'a [&'a str], fn(&Cli) -> bool);

    fn port(value: u16) -> NonZeroU16 {
        NonZeroU16::new(value).unwrap()
    }

    fn parse_ok<I, T>(args: I) -> Cli
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        Cli::try_parse_from(args).expect("parse cli")
    }

    #[test]
    fn parent_death_signal_round_trips_with_a_canonical_name() {
        for (input, expected) in [
            ("TERM", "SIGTERM"),
            (" term ", "SIGTERM"),
            ("sigterm", "SIGTERM"),
            ("SIGUSR1", "SIGUSR1"),
        ] {
            let signal = input.parse::<ParentDeathSignal>().unwrap();
            assert_eq!(signal.to_string(), expected);
            let cli = parse_ok(["tino", "-p", input]);
            assert_eq!(cli.pdeath, Some(signal));
            let text = cli.config_text().unwrap();
            assert_eq!(text, format!("parent-death-signal {expected}\n"));
            let parsed = parse_config_content(Path::new("tino.conf"), &text).unwrap();
            assert_eq!(parsed.pdeath, Some(signal));
        }
    }

    #[test]
    fn invalid_parent_death_signals_are_rejected_at_parse_time() {
        for raw in ["NOPE", "", "\u{1b}[31m"] {
            let err = raw.parse::<ParentDeathSignal>().unwrap_err();
            let cli_err = Cli::try_parse_from(["tino", "-p", raw]).unwrap_err();
            assert_eq!(cli_err.to_string(), format!("--parent-death-signal: {err}"));
            assert_eq!(cli_err.failure_exit_code(), 2);
            let line = format!("parent-death-signal {raw}\n");
            let config_err = parse_config_content(Path::new("tino.conf"), &line).unwrap_err();
            let message = config_err.to_string();
            assert!(
                message.starts_with("tino.conf:1:") && message.contains("parent-death-signal"),
                "{message}"
            );
            for error in [cli_err, config_err] {
                let message = error.to_string();
                assert!(!message.contains('\u{1b}'));
                if raw.contains('\u{1b}') {
                    assert!(message.contains(r"\u{1b}[31m"), "{message}");
                }
            }
        }
    }

    #[test]
    fn parse_counts_grouped_verbosity_and_collects_command_tail() {
        let cli =
            Cli::try_parse_from(["tino", "-vv", "--", "/bin/echo", "--value"]).expect("parse cli");
        assert_eq!(cli.verbosity, 2);
        assert_eq!(cli.cmd, vec!["/bin/echo", "--value"]);
    }

    #[test]
    fn parse_help_and_version_as_control_flow() {
        for (arg, kind) in [
            ("--help", CliParseErrorKind::Help),
            ("-h", CliParseErrorKind::Help),
            ("-ghv", CliParseErrorKind::Help),
            ("--version", CliParseErrorKind::Version),
            ("-V", CliParseErrorKind::Version),
            ("-vV", CliParseErrorKind::Version),
        ] {
            let request = Cli::try_parse_from(["tino", arg, "--", "echo", "-h=false"]).unwrap_err();
            assert_eq!(request.kind(), kind, "{arg}");

            let error = Cli::try_parse_from(["tino", arg, "--unknown"]).unwrap_err();
            assert_eq!(error.kind(), CliParseErrorKind::Message, "{arg}");
        }
    }

    #[test]
    fn parse_rejects_attached_values_for_long_flags() {
        for flag in [
            "subreaper",
            "warn-on-reap",
            "pgroup-kill",
            "write-restrict",
            "restrict-warn-only",
            "write-no-dev",
            "scope-signals",
            "scope-abstract-unix",
            "expand-env",
            "explain",
            "print-config",
            "write-config",
            "check-config",
            "no-config",
            "help",
            "version",
            "verbose",
        ] {
            for value in ["", "false", "\u{1b}[31m"] {
                let arg = format!("--{flag}={value}");
                let err = Cli::try_parse_from(["tino", &arg]).unwrap_err();
                assert_eq!(err.kind(), CliParseErrorKind::Message, "{arg:?}");
                assert_eq!(err.to_string(), format!("--{flag} does not take a value"));
            }
        }
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn parse_rejects_non_utf8_attached_flag_values() {
        let err = Cli::try_parse_from([
            OsString::from("tino"),
            OsString::from_vec(b"--restrict-warn-only=\xff".to_vec()),
        ])
        .unwrap_err();
        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert_eq!(
            err.to_string(),
            "--restrict-warn-only does not take a value"
        );
    }

    #[test]
    fn parse_preserves_flag_like_values_and_command_arguments() {
        for args in [
            vec![
                "tino",
                "--exec-allow",
                "--write-config=false",
                "--",
                "echo",
                "--no-config=false",
                "-h=false",
            ],
            vec![
                "tino",
                "--exec-allow=--write-config=false",
                "echo",
                "--no-config=false",
                "-h=false",
            ],
        ] {
            let cli = parse_ok(args);
            assert_eq!(cli.exec_allow, ["--write-config=false"]);
            assert_eq!(cli.cmd, ["echo", "--no-config=false", "-h=false"]);
            assert_eq!(cli.mode, None);
            assert!(!cli.no_config);
        }
    }

    #[test]
    fn parse_check_config_rejects_explicit_grace() {
        for args in [
            vec!["tino", "--check-config", "--grace-ms", "500"],
            vec!["tino", "--grace-ms=500", "--check-config"],
            vec!["tino", "--check-config", "-t500"],
            vec!["tino", "-t", "1", "-t", "500", "--check-config"],
        ] {
            let err = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(err.kind(), CliParseErrorKind::Message);
            assert_eq!(err.to_string(), "--check-config does not accept --grace-ms");
        }
        let cli = parse_ok(["tino", "echo", "--check-config", "--grace-ms=500"]);
        assert_eq!(cli.cmd, ["echo", "--check-config", "--grace-ms=500"]);
    }

    #[test]
    fn control_modes_allow_repeats_and_report_conflicts_in_argument_order() {
        let modes = [
            ("--explain", ControlMode::Explain),
            ("--check-config", ControlMode::CheckConfig),
            ("--write-config", ControlMode::WriteConfig),
            ("--print-config", ControlMode::PrintConfig),
        ];
        for (first, mode) in modes {
            for (second, _) in modes {
                let result = Cli::try_parse_from(["tino", first, second]);
                if first == second {
                    assert_eq!(result.unwrap().mode, Some(mode));
                } else {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        format!("{first} cannot be used with {second}")
                    );
                }
            }
        }
    }

    #[test]
    fn parse_rejects_conflicting_control_options() {
        for (args, expected) in [
            (
                ["--check-config", "--verbose"],
                "--check-config does not accept --verbose",
            ),
            (
                ["--write-config", "service"],
                "--write-config does not accept CMD",
            ),
        ] {
            let err = Cli::try_parse_from(["tino", args[0], args[1]]).unwrap_err();
            assert_eq!(err.kind(), CliParseErrorKind::Message);
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn parse_rejects_empty_argv() {
        let err = Cli::try_parse_from(Vec::<OsString>::new()).unwrap_err();

        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert_eq!(err.to_string(), "missing argv[0]");
    }

    #[test]
    fn parse_supports_short_and_long_flag_spellings() {
        let cases: &[FlagCase<'_>] = &[
            (&["tino", "-s"], |cli| cli.subreaper),
            (&["tino", "--subreaper"], |cli| cli.subreaper),
            (&["tino", "-w"], |cli| cli.warn_on_reap),
            (&["tino", "--warn-on-reap"], |cli| cli.warn_on_reap),
            (&["tino", "-g"], |cli| cli.pgroup_kill),
            (&["tino", "--pgroup-kill"], |cli| cli.pgroup_kill),
            (&["tino", "--write-restrict"], |cli| cli.write_restrict),
            (&["tino", "--restrict-warn-only"], |cli| {
                cli.restrict_warn_only
            }),
            (&["tino", "--write-no-dev"], |cli| cli.write_no_dev),
            (&["tino", "--scope-signals"], |cli| cli.scope_signals),
            (&["tino", "--scope-abstract-unix"], |cli| {
                cli.scope_abstract_unix
            }),
            (&["tino", "--expand-env"], |cli| cli.expand_env),
            (&["tino", "--no-config"], |cli| cli.no_config),
        ];

        for (args, predicate) in cases {
            let cli = parse_ok(*args);
            assert!(predicate(&cli), "flag did not parse as expected: {args:?}");
        }
    }

    #[test]
    fn parse_supports_value_option_spellings() {
        let term = |cli: &Cli| cli.pdeath == Some("TERM".parse().unwrap());
        let cases: &[FlagCase<'_>] = &[
            (&["tino", "-p", "TERM"], term),
            (&["tino", "-pTERM"], term),
            (&["tino", "--parent-death-signal", "TERM"], term),
            (&["tino", "--parent-death-signal=TERM"], term),
            (&["tino", "-e", "3"], |cli| cli.remap_exit == vec![3]),
            (&["tino", "--remap-exit", "3"], |cli| {
                cli.remap_exit == vec![3]
            }),
            (&["tino", "--remap-exit=3"], |cli| cli.remap_exit == vec![3]),
            (&["tino", "-t", "250"], |cli| cli.grace_ms == Some(250)),
            (&["tino", "-t250"], |cli| cli.grace_ms == Some(250)),
            (&["tino", "--grace-ms", "250"], |cli| {
                cli.grace_ms == Some(250)
            }),
            (&["tino", "--grace-ms=250"], |cli| cli.grace_ms == Some(250)),
            (&["tino", "--write-allow", "/tmp"], |cli| {
                cli.write_allow == vec!["/tmp"]
            }),
            (&["tino", "--write-allow=/tmp"], |cli| {
                cli.write_allow == vec!["/tmp"]
            }),
            (&["tino", "--write-preset", "tmp"], |cli| {
                cli.write_preset == vec![WritePreset::Tmp]
            }),
            (&["tino", "--write-preset=runtime"], |cli| {
                cli.write_preset == vec![WritePreset::Runtime]
            }),
            (&["tino", "--bind-tcp-allow", "80"], |cli| {
                cli.bind_tcp_allow == [port(80)]
            }),
            (&["tino", "--bind-tcp-allow=80"], |cli| {
                cli.bind_tcp_allow == [port(80)]
            }),
            (&["tino", "--connect-tcp-allow", "443"], |cli| {
                cli.connect_tcp_allow == [port(443)]
            }),
            (&["tino", "--connect-tcp-allow=443"], |cli| {
                cli.connect_tcp_allow == [port(443)]
            }),
            (&["tino", "--exec-allow", "/bin/sh"], |cli| {
                cli.exec_allow == vec!["/bin/sh"]
            }),
            (&["tino", "--exec-allow=/bin/sh"], |cli| {
                cli.exec_allow == vec!["/bin/sh"]
            }),
            (&["tino", "--device-ioctl-allow", "/dev/null"], |cli| {
                cli.device_ioctl_allow == vec!["/dev/null"]
            }),
            (&["tino", "--device-ioctl-allow=/dev/null"], |cli| {
                cli.device_ioctl_allow == vec!["/dev/null"]
            }),
        ];

        for (args, predicate) in cases {
            let cli = parse_ok(*args);
            assert!(
                predicate(&cli),
                "value option did not parse as expected: {args:?}"
            );
        }
    }

    #[test]
    fn parse_collects_repeatable_values_in_order() {
        let cli = parse_ok([
            "tino",
            "-e",
            "3",
            "--remap-exit=7",
            "--write-allow=/tmp",
            "--write-allow",
            "/run",
            "--bind-tcp-allow=80",
            "--bind-tcp-allow",
            "443",
            "--connect-tcp-allow=8080",
            "--connect-tcp-allow",
            "8443",
            "--exec-allow=/bin/sh",
            "--exec-allow",
            "/usr/bin/env",
            "--device-ioctl-allow=/dev/null",
            "--device-ioctl-allow",
            "/dev/pts",
        ]);

        assert_eq!(cli.remap_exit, vec![3, 7]);
        assert_eq!(cli.write_allow, vec!["/tmp", "/run"]);
        assert_eq!(cli.bind_tcp_allow, [port(80), port(443)]);
        assert_eq!(cli.connect_tcp_allow, [port(8080), port(8443)]);
        assert_eq!(cli.exec_allow, vec!["/bin/sh", "/usr/bin/env"]);
        assert_eq!(cli.device_ioctl_allow, vec!["/dev/null", "/dev/pts"]);
    }

    #[test]
    fn parse_accumulates_repeated_verbosity_flags() {
        let cases: &[(&[&str], u8)] = &[
            (&["tino", "-vvv"], 3),
            (&["tino", "-v", "-v"], 2),
            (&["tino", "--verbose"], 1),
            (&["tino", "--verbose", "--verbose"], 2),
            (&["tino", "--verbose", "-vv"], 3),
        ];

        for (args, expected) in cases {
            let cli = parse_ok(*args);
            assert_eq!(
                cli.verbosity, *expected,
                "unexpected verbosity for {args:?}"
            );
        }
    }

    #[test]
    fn parse_supports_short_long_attached_and_repeatable_options() {
        let args = [
            "tino",
            "-svgw",
            "-pTERM",
            "-e",
            "3",
            "--remap-exit=7",
            "-t250",
            "--write-restrict",
            "--write-allow",
            "/tmp",
            "--write-preset=runtime",
            "--restrict-warn-only",
            "--write-no-dev",
            "--bind-tcp-allow",
            "80",
            "--bind-tcp-allow=443",
            "--connect-tcp-allow",
            "8080",
            "--scope-signals",
            "--scope-abstract-unix",
            "--exec-allow",
            "/bin/sh",
            "--device-ioctl-allow",
            "/dev/null",
            "--expand-env",
            "--explain",
            "--",
            "/bin/echo",
            "hello",
        ];
        for cli in [
            parse_ok(args),
            Cli::try_parse_with_config_from(args, || Ok(Cli::default())).unwrap(),
        ] {
            assert!(cli.subreaper);
            assert_eq!(cli.pdeath, Some("SIGTERM".parse().unwrap()));
            assert_eq!(cli.verbosity, 1);
            assert!(cli.warn_on_reap);
            assert!(cli.pgroup_kill);
            assert_eq!(cli.remap_exit, vec![3, 7]);
            assert_eq!(cli.grace_ms, Some(250));
            assert!(cli.write_restrict);
            assert_eq!(cli.write_allow, vec!["/tmp"]);
            assert_eq!(cli.write_preset, vec![WritePreset::Runtime]);
            assert!(cli.restrict_warn_only);
            assert!(cli.write_no_dev);
            assert_eq!(cli.bind_tcp_allow, [port(80), port(443)]);
            assert_eq!(cli.connect_tcp_allow, [port(8080)]);
            assert!(cli.scope_signals);
            assert!(cli.scope_abstract_unix);
            assert_eq!(cli.exec_allow, vec!["/bin/sh"]);
            assert_eq!(cli.device_ioctl_allow, vec!["/dev/null"]);
            assert!(cli.expand_env);
            assert_eq!(cli.mode, Some(ControlMode::Explain));
            assert!(!cli.no_config);
            assert_eq!(cli.cmd, vec!["/bin/echo", "hello"]);
        }
    }

    #[test]
    fn config_reads_a_long_utf8_comment_before_an_unterminated_option() {
        let content = format!("#{}界\r\nsubreaper", "x".repeat(8190));
        let cli = parse_config_content(Path::new("tino.conf"), &content).unwrap();
        assert!(cli.subreaper);
    }

    #[test]
    fn parse_config_content_accepts_line_based_options() {
        let cli = parse_config_content(
            Path::new(DEFAULT_CONFIG_PATH),
            r#"
                # one tino option per line
                subreaper
                pgroup-kill
                parent-death-signal TERM
                verbosity 2
                remap-exit 3
                grace-ms 250
                write-restrict
                write-allow /data/logs
                write-preset runtime
                restrict-warn-only
                write-no-dev
                bind-tcp-allow 8900
                connect-tcp-allow 11800
                scope-signals
                scope-abstract-unix
                exec-allow /opt/app
                device-ioctl-allow /dev/null
                expand-env
            "#,
        )
        .expect("parse config content");

        assert!(cli.subreaper);
        assert!(cli.pgroup_kill);
        assert_eq!(cli.pdeath, Some("SIGTERM".parse().unwrap()));
        assert_eq!(cli.verbosity, 2);
        assert_eq!(cli.remap_exit, vec![3]);
        assert_eq!(cli.grace_ms, Some(250));
        assert!(cli.write_restrict);
        assert_eq!(cli.write_allow, vec!["/data/logs"]);
        assert_eq!(cli.write_preset, vec![WritePreset::Runtime]);
        assert!(cli.restrict_warn_only);
        assert!(cli.write_no_dev);
        assert_eq!(cli.bind_tcp_allow, [port(8900)]);
        assert_eq!(cli.connect_tcp_allow, [port(11800)]);
        assert!(cli.scope_signals);
        assert!(cli.scope_abstract_unix);
        assert_eq!(cli.exec_allow, vec!["/opt/app"]);
        assert_eq!(cli.device_ioctl_allow, vec!["/dev/null"]);
        assert!(cli.expand_env);
        assert!(cli.cmd.is_empty());
    }

    #[test]
    fn parse_config_content_accepts_optional_long_option_prefix() {
        let cli = parse_config_content(
            Path::new(DEFAULT_CONFIG_PATH),
            "--write-allow /data/logs\n--bind-tcp-allow 8900\n",
        )
        .expect("parse config with long option prefixes");

        assert_eq!(cli.write_allow, vec!["/data/logs"]);
        assert_eq!(cli.bind_tcp_allow, [port(8900)]);
    }

    #[test]
    fn config_rejects_the_old_pdeath_key() {
        let err = parse_config_content(Path::new("tino.conf"), "pdeath TERM")
            .expect_err("pdeath must be rejected");
        assert_eq!(err.kind(), CliParseErrorKind::Config);
        assert_eq!(
            err.to_string(),
            "tino.conf:1: unknown config option 'pdeath'"
        );
    }

    #[test]
    fn config_reports_missing_and_unexpected_values_at_the_source_line() {
        for (line, reason) in [
            ("warn-on-reap no", "'warn-on-reap' does not take a value"),
            ("--grace-ms", "'grace-ms' requires a value"),
            ("exec-allow", "'exec-allow' requires a value"),
        ] {
            let error = parse_config_content(Path::new("tino.conf"), &format!("# init\n{line}"))
                .unwrap_err();
            assert_eq!(error.to_string(), format!("tino.conf:2: {reason}"));
        }
    }

    #[test]
    fn config_reports_missing_keys_at_the_source_line() {
        for line in ["--", "-- subreaper", "--=foo", "=42"] {
            let error = parse_config_content(Path::new("tino.conf"), &format!("# init\n{line}"))
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "tino.conf:2: missing config key (expected KEY [VALUE])",
                "{line}"
            );
        }
    }

    #[test]
    fn config_assignment_error_shows_the_line_and_correct_syntax() {
        let path = Path::new("service.conf");
        for line in [
            "grace-ms=oops",
            "grace-ms=5000",
            "--grace-ms=",
            "subreaper=true",
            "--write-allow=/logs/file #1",
        ] {
            let err = parse_config_content(path, &format!("# settings\n\n{line}\n")).unwrap_err();
            assert_eq!(err.kind(), CliParseErrorKind::Config);
            assert_eq!(
                err.to_string(),
                "service.conf:3: expected KEY [VALUE], use whitespace instead of '='",
                "{line}"
            );
        }
    }

    #[test]
    fn config_path_values_preserve_hashes_and_equals_signs() {
        let cli = parse_config_content(
            Path::new("service.conf"),
            "# a comment\nwrite-allow /logs/a=b #1\nexec-allow =runner\n",
        )
        .unwrap();
        assert_eq!(cli.write_allow, ["/logs/a=b #1"]);
        assert_eq!(cli.exec_allow, ["=runner"]);
    }

    #[test]
    fn config_reports_the_source_line_for_relative_allow_paths() {
        let path = Path::new("service.conf");
        for key in ["write-allow", "device-ioctl-allow", "exec-allow"] {
            let err = parse_config_content(path, &format!("# policy\n{key} ./service\n"))
                .expect_err("relative path must fail during configuration parsing");
            assert_eq!(err.kind(), CliParseErrorKind::Config);
            assert!(err.to_string().contains(&format!(
                "service.conf:2: config value for '{key}' must be an absolute path"
            )));
        }
        let cli = parse_config_content(path, "exec-allow sh\n").unwrap();
        assert_eq!(cli.exec_allow, ["sh"]);
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn optional_config_rejects_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let dir = test_dir("dangling-config");
        let path = dir.join("tino.conf");
        let target = dir.join("policy.conf");
        fs::write(&target, "subreaper\n").expect("write config target");
        symlink(&target, &path).expect("create config link");

        let valid = load_config(&path, false);
        fs::remove_file(&target).expect("remove config target");
        let absent = load_config(&target, false);
        let dangling = load_config(&path, false);

        assert!(valid.expect("valid config link should load").subreaper);
        assert!(absent.is_ok(), "absent optional config should use defaults");
        let error = dangling.expect_err("existing broken config entry must not disable policy");
        assert_eq!(error.kind(), CliParseErrorKind::Config);
        assert_eq!(error.error.exit_code(), 1);
        let cause = std::error::Error::source(&error)
            .and_then(|cause| cause.downcast_ref::<io::Error>())
            .expect("config readers should be able to inspect the OS error");
        assert_eq!(cause.kind(), io::ErrorKind::NotFound);
        let reason = cause.to_string();
        assert_eq!(
            error.to_string(),
            format!("read {}: {reason}", path.display())
        );
        let wrapped = Error::with_source("load configuration", error);
        assert_eq!(wrapped.exit_code(), 1);
        assert_eq!(format!("{wrapped:#}").matches(&reason).count(), 1);
    }

    #[test]
    fn parse_config_content_rejects_commands_and_control_flow() {
        let command = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "/bin/echo hello")
            .expect_err("command must not be accepted");
        assert_eq!(command.kind(), CliParseErrorKind::Config);
        assert!(command.to_string().contains("unknown config option"));

        let control = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "explain")
            .expect_err("control-flow options must not be accepted");
        assert_eq!(control.kind(), CliParseErrorKind::Config);
        assert!(
            control
                .to_string()
                .contains("only allowed on the command line")
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn config_rejects_fifo_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::{Duration, Instant};

        let dir = test_dir("fifo-config");
        let path = dir.join("tino.conf");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the NUL-terminated path belongs to this test's fresh directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let reader_path = path.clone();
        let reader = std::thread::spawn(move || load_config(&reader_path, true));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut supplied = false;
        while !reader.is_finished() {
            assert!(Instant::now() < deadline, "config reader did not finish");
            if !supplied {
                match fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                {
                    Ok(mut writer) => {
                        // Bound the old blocking implementation: let it read a
                        // valid config and reach the rejecting assertion below.
                        // The fixed reader can close before this write occurs.
                        let _ = writer.write_all(b"subreaper\n");
                        supplied = true;
                    }
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {}
                    Err(error) => panic!("open FIFO writer: {error}"),
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let result = reader.join().unwrap();
        let error = result.expect_err("a FIFO must not be accepted as configuration");
        assert_eq!(error.kind(), CliParseErrorKind::Config);
        assert!(error.to_string().contains("not a regular file"));
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn config_rejects_character_devices() {
        let error = load_config(Path::new("/dev/null"), false)
            .expect_err("an empty character device is not an absent configuration");
        assert_eq!(error.kind(), CliParseErrorKind::Config);
        assert!(error.to_string().contains("not a regular file"));
    }

    #[test]
    fn config_reports_invalid_utf8_in_regular_files() {
        let dir = test_dir("nonutf8-config");
        let path = dir.join("服务.conf");
        fs::write(&path, b"subreaper\n\xff").expect("write invalid UTF-8 fixture");
        let error = load_config(&path, false).expect_err("non-UTF-8 configuration must fail");
        assert_eq!(error.kind(), CliParseErrorKind::Config);
        assert_eq!(error.error.exit_code(), 2);
        assert!(
            error.to_string().contains(&format!(
                "{}:2: config line is not valid UTF-8",
                path.to_str().unwrap().escape_debug()
            )),
            "{error}"
        );
    }

    #[test]
    fn required_config_distinguishes_invalid_content_from_read_failure() {
        let dir = test_dir("config-status");
        let path = dir.join("tino.conf");
        for content in [&b"verbosity 4\n"[..], b"typo\n", b"\xff"] {
            fs::write(&path, content).expect("write invalid config");
            let err = Cli::load_required_config(&path).expect_err("invalid config must fail");
            assert_eq!(err.exit_code(), 2, "{err}");
        }
        fs::write(&path, b"subreaper\ntypo\n\xff").unwrap();
        let err = Cli::load_required_config(&path).unwrap_err();
        assert!(
            err.to_string().contains(":2: unknown config option 'typo'"),
            "{err}"
        );
        fs::remove_file(&path).expect("remove config");
        let err = Cli::load_required_config(&path).expect_err("missing required config must fail");
        assert_eq!(err.exit_code(), 1, "{err}");
        assert_eq!(
            err.source()
                .and_then(|source| source.downcast_ref::<io::Error>())
                .map(io::Error::kind),
            Some(io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn parse_config_content_rejects_unknown_option_without_raw_control_bytes() {
        let err = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "\u{1b}[31m true")
            .expect_err("unknown config option must fail");
        let message = err.to_string();

        assert_eq!(err.kind(), CliParseErrorKind::Config);
        assert!(message.contains("unknown config option"));
        assert!(message.contains(r"\u{1b}"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn parse_config_content_rejects_unrepresentable_values_early() {
        for (config, expected) in [
            ("write-allow /tmp\0x\n", "cannot contain NUL bytes"),
            ("exec-allow /bin/sh\rx\n", "cannot contain newlines"),
        ] {
            let err = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), config)
                .expect_err("unrepresentable config value must fail");

            assert_eq!(err.kind(), CliParseErrorKind::Config);
            assert!(
                err.to_string().contains(expected),
                "unexpected config value error for {config:?}: {err}"
            );
        }
    }

    #[test]
    fn invalid_config_verbosity_reports_the_supported_range() {
        for value in ["4", "256", "-1", "noise"] {
            let config = format!("verbosity {value}\n");
            let err = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), &config)
                .expect_err("unsupported config verbosity must fail");

            assert_eq!(err.kind(), CliParseErrorKind::Config);
            assert!(err.to_string().contains("expected 0-3"), "{value}: {err}");
        }
    }

    #[test]
    fn grace_config_preserves_explicit_timeouts() {
        for (args, expected) in [
            (&["tino"][..], ""),
            (&["tino", "-t0"], "grace-ms 0\n"),
            (&["tino", "--grace-ms=500"], "grace-ms 500\n"),
        ] {
            let cli = parse_ok(args.iter().copied());
            let text = cli.config_text().unwrap();
            assert_eq!(text, expected);
            let config = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), &text).unwrap();
            assert_eq!(config.grace_ms, cli.grace_ms);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stop_signal_config_round_trips_and_cli_takes_precedence() {
        for (args, expected) in [
            (&["tino"][..], "stop-signal SIGUSR1\n"),
            (&["tino", "--stop-signal=hup"][..], "stop-signal SIGHUP\n"),
        ] {
            let cli = Cli::try_parse_with_config_from(args.iter().copied(), || {
                parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "stop-signal usr1\n")
            })
            .unwrap();
            assert_eq!(cli.config_text().unwrap(), expected);
            let parsed = parse_config_content(Path::new(DEFAULT_CONFIG_PATH), expected).unwrap();
            assert_eq!(parsed.config_text().unwrap(), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stop_signal_rejects_unforwardable_and_invalid_values() {
        for value in [
            "KILL", "STOP", "CHLD", "TTOU", "TTIN", "SEGV", "0", "999", "USR3",
        ] {
            let error = Cli::try_parse_from(["tino", "--stop-signal", value]).unwrap_err();
            assert!(
                error.to_string().starts_with("--stop-signal: "),
                "{value}: {error}"
            );
            let config = format!("stop-signal {value}\n");
            let err = parse_config_content(Path::new("tino.conf"), &config).unwrap_err();
            assert!(
                err.to_string().starts_with("tino.conf:1: stop-signal: "),
                "{err}"
            );
        }
    }

    #[test]
    fn config_text_serializes_active_options() {
        let cli = parse_ok([
            "tino",
            "-s",
            "-g",
            "-p",
            "TERM",
            "-v",
            "-e",
            "3",
            "--grace-ms",
            "250",
            "--write-restrict",
            "--write-allow",
            "/data/logs",
            "--write-preset",
            "runtime",
            "--restrict-warn-only",
            "--write-no-dev",
            "--bind-tcp-allow",
            "8900",
            "--connect-tcp-allow",
            "11800",
            "--scope-signals",
            "--scope-abstract-unix",
            "--exec-allow",
            "/opt/app/service",
            "--device-ioctl-allow",
            "/dev/null",
            "--expand-env",
        ]);

        assert_eq!(
            cli.config_text().expect("serialize config text"),
            concat!(
                "subreaper\n",
                "parent-death-signal SIGTERM\n",
                "verbosity 1\n",
                "pgroup-kill\n",
                "remap-exit 3\n",
                "grace-ms 250\n",
                "write-restrict\n",
                "write-allow /data/logs\n",
                "write-preset runtime\n",
                "restrict-warn-only\n",
                "write-no-dev\n",
                "bind-tcp-allow 8900\n",
                "connect-tcp-allow 11800\n",
                "scope-signals\n",
                "scope-abstract-unix\n",
                "exec-allow /opt/app/service\n",
                "device-ioctl-allow /dev/null\n",
                "expand-env\n",
            )
        );
    }

    #[test]
    fn config_text_serializes_effective_verbosity() {
        let cli = parse_ok(["tino", "-vvvv"]);

        assert_eq!(
            cli.config_text().expect("serialize capped verbosity"),
            "verbosity 3\n"
        );
    }

    #[test]
    fn config_text_rejects_multiline_values() {
        let cli = parse_ok(["tino", "--write-allow", "/tmp\nexec-allow /bin/sh"]);

        let err = cli.config_text().expect_err("multiline value must fail");
        assert!(
            err.contains("cannot contain newlines"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn config_text_rejects_non_roundtrippable_values() {
        for value in ["", "  ", " /tmp", "/tmp ", "/tmp\0x"] {
            let cli = parse_ok(["tino", "--write-allow", value]);
            let err = cli
                .config_text()
                .expect_err("non-roundtrippable config value must fail");
            assert!(
                err.contains("cannot"),
                "unexpected error for {value:?}: {err}"
            );
        }
    }

    #[test]
    fn config_text_rejects_relative_landlock_paths() {
        let cases = [
            Cli {
                write_allow: vec!["logs".into()],
                ..Cli::default()
            },
            Cli {
                exec_allow: vec!["./service".into()],
                ..Cli::default()
            },
            Cli {
                device_ioctl_allow: vec!["dev/null".into()],
                ..Cli::default()
            },
        ];

        for cli in cases {
            let err = cli
                .config_text()
                .expect_err("relative landlock path must not serialize");
            assert!(
                err.contains("absolute path"),
                "unexpected relative-path serialization error: {err}"
            );
        }
    }

    #[test]
    fn config_text_allows_exec_command_names() {
        let cli = Cli {
            exec_allow: vec!["sh".into()],
            ..Cli::default()
        };

        assert_eq!(
            cli.config_text().expect("serialize exec command name"),
            "exec-allow sh\n"
        );
    }

    #[test]
    fn cli_args_apply_on_top_of_config_content() {
        let base = parse_config_content(
            Path::new(DEFAULT_CONFIG_PATH),
            "expand-env\nwrite-allow /data/logs\nwrite-preset tmp\nremap-exit 7\n\
             bind-tcp-allow 8900\nconnect-tcp-allow 443\nexec-allow /bin/sh\n\
             device-ioctl-allow /dev/null\nparent-death-signal TERM\nverbosity 1\ngrace-ms 100\n",
        )
        .expect("parse config content");
        let cli = Cli::try_parse_with_config_from(
            [
                "tino",
                "--write-allow",
                "/tmp",
                "--write-preset=runtime",
                "--remap-exit=9",
                "--bind-tcp-allow",
                "9090",
                "--connect-tcp-allow=8443",
                "--exec-allow=/usr/bin/env",
                "--device-ioctl-allow=/dev/pts",
                "--parent-death-signal=USR1",
                "--verbose",
                "--grace-ms=250",
                "--",
                "/bin/echo",
                "${MESSAGE:-ok}",
            ],
            || Ok(base),
        )
        .expect("parse args over config");

        assert!(cli.expand_env);
        assert_eq!(cli.write_allow, vec!["/data/logs", "/tmp"]);
        assert_eq!(
            cli.write_preset,
            vec![WritePreset::Tmp, WritePreset::Runtime]
        );
        assert_eq!(cli.remap_exit, vec![7, 9]);
        assert_eq!(cli.bind_tcp_allow, [port(8900), port(9090)]);
        assert_eq!(cli.connect_tcp_allow, [port(443), port(8443)]);
        assert_eq!(cli.exec_allow, vec!["/bin/sh", "/usr/bin/env"]);
        assert_eq!(cli.device_ioctl_allow, vec!["/dev/null", "/dev/pts"]);
        assert_eq!(cli.pdeath, Some("SIGUSR1".parse().unwrap()));
        assert_eq!(cli.verbosity, 2);
        assert_eq!(cli.grace_ms, Some(250));
        assert_eq!(cli.cmd, vec!["/bin/echo", "${MESSAGE:-ok}"]);
    }

    #[test]
    fn cli_omitted_settings_inherit_config() {
        let base = parse_config_content(
            Path::new(DEFAULT_CONFIG_PATH),
            "subreaper\nparent-death-signal TERM\nverbosity 2\nwarn-on-reap\npgroup-kill\n\
             remap-exit 7\ngrace-ms 1250\nwrite-restrict\nwrite-allow /data\nwrite-preset runtime\n\
             restrict-warn-only\nwrite-no-dev\nbind-tcp-allow 8900\nconnect-tcp-allow 443\n\
             scope-signals\nscope-abstract-unix\nexec-allow /bin/sh\ndevice-ioctl-allow /dev/null\n\
             expand-env\n",
        )
        .unwrap();
        let expected = base.config_text().unwrap();
        let cli = Cli::try_parse_with_config_from(
            ["tino", "echo", "--no-config", "--help", "--grace-ms=500"],
            || Ok(base),
        )
        .unwrap();

        assert_eq!(cli.config_text().unwrap(), expected);
        assert_eq!(cli.cmd, ["echo", "--no-config", "--help", "--grace-ms=500"]);
    }

    #[test]
    fn cli_explicit_grace_overrides_config() {
        for (options, expected) in [
            (vec![], 1250),
            (vec!["--grace-ms", "500"], 500),
            (vec!["-t0"], 0),
            (vec!["-t", "0", "--grace-ms=500"], 500),
        ] {
            let args = ["tino"].into_iter().chain(options).chain(["echo"]);
            let cli = Cli::try_parse_with_config_from(args, || {
                parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "grace-ms 1250\n")
            })
            .unwrap();
            assert_eq!(cli.grace_ms, Some(expected));
        }
    }

    #[test]
    fn cli_control_requests_bypass_invalid_config() {
        let invalid_config =
            || parse_config_content(Path::new(DEFAULT_CONFIG_PATH), "unknown-option\n");
        for args in [
            vec!["tino", "--no-config", "echo"],
            vec!["tino", "--print-config"],
            vec!["tino", "--write-config"],
            vec!["tino", "--check-config"],
        ] {
            Cli::try_parse_with_config_from(args, invalid_config).unwrap();
        }
        for (option, kind) in [
            ("--help", CliParseErrorKind::Help),
            ("--version", CliParseErrorKind::Version),
            ("--unknown", CliParseErrorKind::Message),
        ] {
            let error =
                Cli::try_parse_with_config_from(["tino", option], invalid_config).unwrap_err();
            assert_eq!(error.kind(), kind);
        }
        for args in [
            vec!["tino", "echo", "--no-config"],
            vec!["tino", "--exec-allow", "--no-config", "echo"],
            vec!["tino", "--explain", "echo"],
        ] {
            let error = Cli::try_parse_with_config_from(args, invalid_config).unwrap_err();
            assert_eq!(error.kind(), CliParseErrorKind::Config);
        }
    }

    #[test]
    fn parse_first_positional_collects_remaining_command() {
        let cli = parse_ok(["tino", "--expand-env", "/bin/echo", "--literal-flag"]);

        assert!(cli.expand_env);
        assert_eq!(cli.cmd, vec!["/bin/echo", "--literal-flag"]);
    }

    #[test]
    fn parse_rejects_unknown_argument() {
        let err = Cli::try_parse_from(["tino", "--nope"]).unwrap_err();
        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert!(err.to_string().contains("unexpected argument"));
    }

    #[test]
    fn parse_rejects_unknown_argument_without_raw_control_bytes() {
        let err = Cli::try_parse_from(["tino", "--\u{1b}[31m"]).unwrap_err();
        let message = err.to_string();

        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert!(message.contains("unexpected argument"));
        assert!(message.contains(r"\u{1b}"));
        assert!(!message.contains('\u{1b}'));
    }

    #[test]
    fn parse_rejects_missing_option_value() {
        let cases = [
            ["tino", "-p"],
            ["tino", "--parent-death-signal"],
            ["tino", "-e"],
            ["tino", "-t"],
            ["tino", "--grace-ms"],
            ["tino", "--stop-signal"],
            ["tino", "--write-allow"],
            ["tino", "--write-preset"],
            ["tino", "--bind-tcp-allow"],
            ["tino", "--connect-tcp-allow"],
            ["tino", "--exec-allow"],
            ["tino", "--device-ioctl-allow"],
        ];

        for args in cases {
            let err = Cli::try_parse_from(args).unwrap_err();
            assert_eq!(err.kind(), CliParseErrorKind::Message);
            assert_eq!(
                err.to_string(),
                format!("missing value for argument: {}", args[1])
            );
        }
    }

    #[test]
    fn numeric_options_report_the_same_constraints_in_arguments_and_config() {
        for (key, expected, invalid) in [
            ("remap-exit", "0-255", ["-1", "256"]),
            (
                "grace-ms",
                "an unsigned 64-bit integer in milliseconds",
                ["10s", "18446744073709551616"],
            ),
            ("bind-tcp-allow", "1-65535", ["0", "65536"]),
            ("connect-tcp-allow", "1-65535", ["0", "65536"]),
        ] {
            let option = format!("--{key}");
            for raw in invalid.into_iter().chain(["abc", "\u{1b}[31m"]) {
                let cli = Cli::try_parse_from(["tino", &option, raw]).unwrap_err();
                assert_eq!(cli.kind(), CliParseErrorKind::Message);
                let line = format!("{key} {raw}\n");
                let config = parse_config_content(Path::new("tino.conf"), &line).unwrap_err();
                assert_eq!(config.kind(), CliParseErrorKind::Config);
                let detail = format!("'{}' (expected {expected})", raw.escape_debug());
                assert_eq!(
                    cli.to_string(),
                    format!("invalid value for {option}: {detail}")
                );
                assert_eq!(
                    config.to_string(),
                    format!("tino.conf:1: invalid value for {key}: {detail}")
                );
            }
        }
    }

    #[test]
    fn numeric_arguments_show_empty_values_and_identify_short_options() {
        for (short, long, invalid) in [("-e", "--remap-exit", "256"), ("-t", "--grace-ms", "-1")] {
            let error = |args| Cli::try_parse_from(args).unwrap_err().to_string();
            assert_eq!(
                error(["tino", short, invalid]),
                error(["tino", long, invalid])
            );
            let empty = Cli::try_parse_from(["tino", &format!("{long}=")]).unwrap_err();
            assert!(empty.to_string().contains("''"), "{empty}");
        }
    }

    #[test]
    fn tcp_port_boundaries_round_trip() {
        for key in ["bind-tcp-allow", "connect-tcp-allow"] {
            let option = format!("--{key}");
            let cli = parse_ok(["tino", &option, "1", &option, "65535"]);
            let text = cli.config_text().unwrap();
            assert_eq!(text, format!("{key} 1\n{key} 65535\n"));
            let parsed = parse_config_content(Path::new("tino.conf"), &text).unwrap();
            assert_eq!(parsed.bind_tcp_allow, cli.bind_tcp_allow);
            assert_eq!(parsed.connect_tcp_allow, cli.connect_tcp_allow);
        }
    }

    #[test]
    fn invalid_write_presets_show_the_exact_value_and_choices() {
        for (raw, shown) in [
            ("", "''"),
            ("tmp ", "'tmp '"),
            (" runtime", "' runtime'"),
            ("logs", "'logs'"),
            ("\u{1b}[31m", r"'\u{1b}[31m'"),
        ] {
            let err = Cli::try_parse_from(["tino", &format!("--write-preset={raw}")]).unwrap_err();
            assert_eq!(err.kind(), CliParseErrorKind::Message);
            assert_eq!(
                err.to_string(),
                format!("invalid value for --write-preset: {shown} (expected tmp or runtime)")
            );
        }

        let err = parse_config_content(Path::new("tino.conf"), "write-preset logs").unwrap_err();
        assert_eq!(
            err.to_string(),
            "tino.conf:1: invalid value for write-preset: 'logs' (expected tmp or runtime)"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn parse_preserves_invalid_option_bytes_in_diagnostics() {
        for option in [
            "--parent-death-signal",
            "--stop-signal",
            "--write-allow",
            "--grace-ms",
            "--remap-exit",
            "--bind-tcp-allow",
            "--write-preset",
        ] {
            let err = Cli::try_parse_from([
                OsString::from("tino"),
                OsString::from(option),
                OsString::from_vec(vec![0xff, 0x1b]),
            ])
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(r"{option}: argument is not valid UTF-8: \xff\x1b")
            );
        }

        let err = Cli::try_parse_from([
            OsString::from("tino"),
            OsString::from_vec(b"--bad\xff=value".to_vec()),
        ])
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            r"option name is invalid or not valid UTF-8: --bad\xff"
        );
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn parse_rejects_non_utf8_command_arguments() {
        let err = Cli::try_parse_from([
            OsString::from("tino"),
            OsString::from("--"),
            OsString::from_vec(vec![0xff, 0xfe]),
        ])
        .unwrap_err();

        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert_eq!(err.to_string(), "child argv[0] is not valid UTF-8");
    }

    #[cfg(target_family = "unix")]
    #[test]
    fn parse_reports_invalid_child_argument_by_position_without_echoing_its_value() {
        let err = Cli::try_parse_from([
            OsString::from("tino"),
            OsString::from("--"),
            OsString::from("/bin/echo"),
            OsString::from("--token"),
            OsString::from_vec(b"private-value\x1b\xff".to_vec()),
        ])
        .unwrap_err();

        assert_eq!(err.kind(), CliParseErrorKind::Message);
        assert_eq!(err.to_string(), "child argv[2] is not valid UTF-8");
    }
}
