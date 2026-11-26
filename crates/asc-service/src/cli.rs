use asc_core::{AscError, Result};

/// Parsed command line for `AegisService` hosting.
///
/// The rebuild accepts the long GNU form in addition to the shipped switches;
/// `--install`, `--uninstall` and `--console` map one-to-one to the operations
/// performed by the installer and the `aegis service` CLI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliArgs {
    pub install: bool,
    pub uninstall: bool,
    pub console: bool,
    pub max_ticks: Option<u64>,
    pub once: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliCommand {
    Install,
    Uninstall,
    Console,
    Run,
}

impl CliArgs {
    pub fn parse<I, S>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut parsed = Self::default();
        let mut iter = args.into_iter().map(Into::into);
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--install" | "/install" => parsed.install = true,
                "--uninstall" | "/uninstall" => parsed.uninstall = true,
                "--console" | "/console" => parsed.console = true,
                "--once" | "/once" => parsed.once = true,
                "--max-ticks" | "/max-ticks" => {
                    let value = iter
                        .next()
                        .ok_or_else(|| AscError::Config("--max-ticks requires a value".into()))?;
                    parsed.max_ticks = Some(parse_ticks(&value)?);
                }
                other if other.starts_with("--max-ticks=") => {
                    parsed.max_ticks = Some(parse_ticks(&other["--max-ticks=".len()..])?);
                }
                "--help" | "-h" | "/?" => {
                    return Err(AscError::Config(usage().to_string()));
                }
                other => {
                    return Err(AscError::Config(format!(
                        "unrecognised service argument {other:?}\n{}",
                        usage()
                    )))
                }
            }
        }
        if parsed.install && parsed.uninstall {
            return Err(AscError::Config(
                "--install and --uninstall are mutually exclusive".into(),
            ));
        }
        if parsed.once && parsed.max_ticks.is_some_and(|ticks| ticks == 0) {
            return Err(AscError::Config("--max-ticks must be at least 1".into()));
        }
        if parsed.max_ticks == Some(0) {
            return Err(AscError::Config("--max-ticks must be at least 1".into()));
        }
        Ok(parsed)
    }

    pub fn parse_env() -> Result<Self> {
        Self::parse(std::env::args().skip(1))
    }

    pub fn command(&self) -> CliCommand {
        if self.install {
            CliCommand::Install
        } else if self.uninstall {
            CliCommand::Uninstall
        } else if self.console || self.once || self.max_ticks.is_some() {
            CliCommand::Console
        } else {
            CliCommand::Run
        }
    }

    pub fn is_foreground(&self) -> bool {
        self.command() == CliCommand::Console
    }
}

fn parse_ticks(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| AscError::Config(format!("invalid --max-ticks value {value:?}")))
}

pub fn usage() -> &'static str {
    "AegisCare Service\n\
     usage: AegisService [--install] [--uninstall] [--console] [--once] [--max-ticks N]\n\
     \n\
     --install      install the Windows service (systemd unit on other platforms)\n\
     --uninstall    remove the service\n\
     --console      run the scheduler and IPC server in the foreground\n\
     --once         run one due maintenance tick and exit\n\
     --max-ticks N  stop after N scheduler evaluations (tests/CI)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_service_flags() {
        let args = CliArgs::parse(["--console", "--max-ticks", "7", "--once"]).unwrap();
        assert!(args.console);
        assert!(args.once);
        assert_eq!(args.max_ticks, Some(7));
        assert_eq!(args.command(), CliCommand::Console);
        assert!(args.is_foreground());

        let args = CliArgs::parse(["--max-ticks=3"]).unwrap();
        assert_eq!(args.max_ticks, Some(3));
        assert_eq!(args.command(), CliCommand::Console);

        let args = CliArgs::parse(["--install"]).unwrap();
        assert_eq!(args.command(), CliCommand::Install);
        let args = CliArgs::parse(["--uninstall"]).unwrap();
        assert_eq!(args.command(), CliCommand::Uninstall);
        let args = CliArgs::parse(std::iter::empty::<&str>()).unwrap();
        assert_eq!(args.command(), CliCommand::Run);
    }

    #[test]
    fn rejects_invalid_or_conflicting_flags() {
        assert!(CliArgs::parse(["--max-ticks"]).is_err());
        assert!(CliArgs::parse(["--max-ticks", "abc"]).is_err());
        assert!(CliArgs::parse(["--max-ticks", "0"]).is_err());
        assert!(CliArgs::parse(["--install", "--uninstall"]).is_err());
        assert!(CliArgs::parse(["--wat"]).is_err());
    }
}
