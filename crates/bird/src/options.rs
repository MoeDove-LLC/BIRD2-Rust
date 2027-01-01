//! Command line options.

use bird_core::lib::text;
use std::path::{Path, PathBuf};

/// Default configuration file, may be changed by the environment variable
/// `BIRD_CONFIG_FILE` when the program is built.
const CONFIG_FILE: &str = match option_env!("BIRD_CONFIG_FILE") {
    Some(v) => v,
    None => "/etc/bird.conf",
};
/// Default control socket, may be changed by `BIRD_CONTROL_SOCKET`.
const CONTROL_SOCKET: &str = match option_env!("BIRD_CONTROL_SOCKET") {
    Some(v) => v,
    None => "/var/run/bird.ctl",
};

/// Both package checks list inputs and check the debug file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Inputs,
    Start,
}

/// Number of output lists to read from a prior pass over the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitCheck {
    Starting(usize),
    Retained(usize),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub config: PathBuf,
    pub socket: PathBuf,
    pub parse_only: bool,
    pub check: Option<Check>,
    pub check_unit: Option<UnitCheck>,
    pub foreground: bool,
    /// File for debugging messages, empty for the terminal.
    pub debug: Option<String>,
    pub pid_file: Option<PathBuf>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub graceful_recovery: bool,
}

/// Reason to exit instead of running.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Help,
    Version,
    /// Invalid option with an optional explanation.
    Usage(Option<String>),
    /// Arguments which are not options.
    Extra,
}

/// Options, those with an argument are followed by a colon.
const OPTIONS: &str = "bc:dD:ps:P:u:g:flRh";

/// Parse arguments following the name of the program as `getopt()` does.
pub fn parse(args: &[String]) -> Result<Options, Exit> {
    if let [arg] = args {
        match arg.as_str() {
            "--version" => return Err(Exit::Version),
            "--help" => return Err(Exit::Help),
            _ => {}
        }
    }
    let (mut config, mut socket, mut local) = (None, None, false);
    let mut o = Options {
        config: PathBuf::new(),
        socket: PathBuf::new(),
        parse_only: false,
        check: None,
        check_unit: None,
        foreground: false,
        debug: None,
        pid_file: None,
        user: None,
        group: None,
        graceful_recovery: false,
    };
    let mut extra = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(n) = arg.strip_prefix("--check-unit=") {
            if o.check_unit.is_some() {
                return Err(Exit::Usage(None));
            }
            o.check_unit = Some(if let Some(n) = n.strip_prefix("retained:") {
                UnitCheck::Retained(n.parse().map_err(|_| Exit::Usage(None))?)
            } else {
                UnitCheck::Starting(n.parse().map_err(|_| Exit::Usage(None))?)
            });
            o.parse_only = true;
            continue;
        }
        if matches!(arg.as_str(), "--check-start" | "--check-inputs") {
            let check = if arg == "--check-start" { Check::Start } else { Check::Inputs };
            if o.check.is_some_and(|old| old != check) {
                return Err(Exit::Usage(Some("cannot combine --check-start and --check-inputs".into())));
            }
            o.check = Some(check);
            o.parse_only = true;
            continue;
        }
        let Some(mut cluster) = arg.strip_prefix('-').filter(|a| !a.is_empty()) else {
            extra = true;
            continue;
        };
        if cluster == "-" {
            extra |= args.next().is_some();
            break;
        }
        while let Some(c) = cluster.chars().next() {
            cluster = &cluster[c.len_utf8()..];
            let known = OPTIONS.find(c).filter(|_| c != ':');
            let Some(pos) = known else {
                return Err(Exit::Usage(Some(format!("invalid option -- '{c}'"))));
            };
            let mut value = String::new();
            if OPTIONS[pos + 1..].starts_with(':') {
                // The rest of this argument or the next one.
                let rest = std::mem::take(&mut cluster);
                value = match rest {
                    "" => args.next().cloned(),
                    v => Some(v.to_owned()),
                }
                .ok_or_else(|| Exit::Usage(Some(format!("option requires an argument -- '{c}'"))))?;
            }
            match c {
                'c' => config = Some(value),
                'd' => (o.debug, o.foreground) = (Some(String::new()), true),
                'D' => o.debug = Some(value),
                'p' => o.parse_only = true,
                's' => socket = Some(value),
                'P' => o.pid_file = Some(text::path(&value)),
                'u' => o.user = Some(value),
                'g' => o.group = Some(value),
                'f' => o.foreground = true,
                'l' => local = true,
                'R' => o.graceful_recovery = true,
                'h' => return Err(Exit::Help),
                _ => return Err(Exit::Usage(None)),
            }
        }
    }
    if extra {
        return Err(Exit::Extra);
    }
    if o.check_unit.is_some() && o.check.is_none() {
        return Err(Exit::Usage(Some("--check-unit requires --check-start or --check-inputs".into())));
    }
    if let Some(UnitCheck::Retained(n)) = o.check_unit {
        if n == 0 || o.check != Some(Check::Start) {
            return Err(Exit::Usage(None));
        }
    }
    let default = |path: &str| match Path::new(path).file_name() {
        Some(name) if local => name.into(),
        _ => PathBuf::from(path),
    };
    o.config = config.map_or_else(|| default(CONFIG_FILE), |p| text::path(&p));
    o.socket = socket.map_or_else(|| default(CONTROL_SOCKET), |p| text::path(&p));
    Ok(o)
}

pub fn usage(program: &str) -> String {
    format!("Usage: {program} [--version] [--help] [-c <config-file>] [OPTIONS]\n")
}

pub fn help(program: &str) -> String {
    usage(program)
        + &format!(
            "
Options: 
  -c <config-file>     Use given configuration file instead of
                       {CONFIG_FILE}
  -d                   Enable debug messages and run bird in foreground
  -D <debug-file>      Log debug messages to given file instead of stderr
  -f                   Run bird in foreground
  -g <group>           Use given group ID
  -h, --help           Display this information
  -l                   Look for a configuration file and a control socket
                       in the current working directory
  -p                   Test configuration file and exit without start
  --check-inputs       List configuration inputs for a parse-only command
  --check-start        Also check output paths and list inputs for a package switch
  --check-unit=N       Compare inputs with N output lists from the unit on stdin
  --check-unit=retained:N  Protect the inputs and primary socket of a retained instance
  -P <pid-file>        Create a PID file with given filename
  -R                   Apply graceful restart recovery after start
  -s <control-socket>  Use given filename for a control socket
  -u <user>            Drop privileges and use given user ID
  --version            Display version of BIRD
"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &str) -> Result<Options, Exit> {
        parse(&line.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
    }

    #[test]
    fn defaults() {
        let o = run("").unwrap();
        assert_eq!((o.config, o.socket), (CONFIG_FILE.into(), CONTROL_SOCKET.into()));
        assert!(!o.parse_only && !o.foreground && !o.graceful_recovery);
    }

    #[test]
    fn all_options() {
        let o = run("-c a.conf -sb.ctl -fpR -P pid -u user -ggroup -D log").unwrap();
        let want = Options {
            config: "a.conf".into(),
            socket: "b.ctl".into(),
            parse_only: true,
            check: None,
            check_unit: None,
            foreground: true,
            debug: Some("log".into()),
            pid_file: Some("pid".into()),
            user: Some("user".into()),
            group: Some("group".into()),
            graceful_recovery: true,
        };
        assert_eq!(o, want);
        let o = run("-d").unwrap();
        assert_eq!((o.debug.as_deref(), o.foreground), (Some(""), true));
        // Options after `--` are arguments, which are not accepted.
        assert_eq!(run("-f --"), run("-f"));
        assert_eq!(run("-f -- -d"), Err(Exit::Extra));
    }

    #[test]
    fn local_files() {
        let base = |s: &str| PathBuf::from(Path::new(s).file_name().unwrap());
        let o = run("-l").unwrap();
        assert_eq!((o.config, o.socket), (base(CONFIG_FILE), base(CONTROL_SOCKET)));
        for line in ["-l -c /x/y", "-c /x/y -l"] {
            let o = run(line).unwrap();
            assert_eq!((o.config, o.socket), ("/x/y".into(), base(CONTROL_SOCKET)));
        }
    }

    #[test]
    fn errors() {
        let usage = |s: &str| Err(Exit::Usage(Some(s.into())));
        assert_eq!(run("--version"), Err(Exit::Version));
        assert_eq!(run("--help"), Err(Exit::Help));
        assert_eq!(run("-f -h"), Err(Exit::Help));
        assert_eq!(run("-f --version"), usage("invalid option -- '-'"));
        assert_eq!(run("-x"), usage("invalid option -- 'x'"));
        assert_eq!(run("-:"), usage("invalid option -- ':'"));
        assert_eq!(run("-fc"), usage("option requires an argument -- 'c'"));
        assert_eq!(run("-b"), Err(Exit::Usage(None)));
        assert_eq!(run("file -f"), Err(Exit::Extra));
        assert!(run("--check-inputs --check-start").is_err());
        assert!(run("--check-start --check-inputs").is_err());
        assert!(run("--check-unit=0").is_err());
        assert!(run("-p --check-unit=1").is_err());
        assert!(run("--check-start --check-unit=1 --check-unit=0").is_err());
        assert!(run("--check-start --check-unit=retained:0").is_err());
        assert!(run("--check-inputs --check-unit=retained:1").is_err());
        assert!(run("--check-unit=0 --check-start").unwrap().parse_only);
        assert!(run("--check-inputs --check-unit=2").unwrap().parse_only);
    }
}
