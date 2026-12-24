//! Command line of the clients.

/// Where the daemon has its socket. `BIRD_CONTROL_SOCKET` in the environment of
/// the build sets another path.
pub const CONTROL_SOCKET: &str = match option_env!("BIRD_CONTROL_SOCKET") {
    Some(path) => path,
    None => "/var/run/bird.ctl",
};

#[derive(PartialEq, Eq, Debug)]
pub struct Options {
    pub socket: String,
    pub verbose: bool,
    pub restricted: bool,
    /// The only command to be executed.
    pub command: Option<String>,
}

impl Options {
    /// Options may be anywhere among the words of the command, as with
    /// `getopt`. The error is a text for the user.
    pub fn parse(name: &str, args: impl IntoIterator<Item = String>) -> Result<Options, String> {
        let wrong =
            |what: String| Err(format!("{name}: {what}\nUsage: {name} [-s <control-socket>] [-v] [-r] [-l]"));
        let mut socket = None;
        let (mut verbose, mut restricted, mut local) = (false, false, false);
        let mut words = vec![];
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let flags = match arg.strip_prefix('-') {
                Some("-") => {
                    words.extend(args.by_ref());
                    break;
                }
                Some(flags) if !flags.is_empty() => flags,
                _ => {
                    words.push(arg);
                    continue;
                }
            };
            for (i, flag) in flags.char_indices() {
                match flag {
                    'v' => verbose = true,
                    'r' => restricted = true,
                    'l' => local = true,
                    's' => {
                        let rest = &flags[i + 1..];
                        socket = if rest.is_empty() { args.next() } else { Some(rest.to_owned()) };
                        if socket.is_none() {
                            return wrong("option requires an argument -- 's'".into());
                        }
                        break;
                    }
                    _ => return wrong(format!("invalid option -- '{flag}'")),
                }
            }
        }
        let default = match CONTROL_SOCKET.rsplit_once('/') {
            Some((_, file)) if local => file,
            _ => CONTROL_SOCKET,
        };
        Ok(Options {
            socket: socket.unwrap_or_else(|| default.to_owned()),
            verbose,
            restricted,
            command: (!words.is_empty()).then(|| words.join(" ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &str) -> Result<Options, String> {
        Options::parse("birdc", args.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn arguments() {
        let o = parse("").unwrap();
        assert_eq!(
            (o.socket.as_str(), o.verbose, o.restricted, o.command),
            (CONTROL_SOCKET, false, false, None)
        );
        assert_eq!(parse("-l").unwrap().socket, "bird.ctl");
        assert_eq!(parse("-l -s dir/x").unwrap().socket, "dir/x");
        assert_eq!(parse("-s dir/x -l").unwrap().socket, "dir/x");
        let o = parse("-vrsx show route -v all").unwrap();
        assert_eq!((o.socket.as_str(), o.verbose, o.restricted), ("x", true, true));
        assert_eq!(o.command.as_deref(), Some("show route all"));
        assert_eq!(parse("-- eval -1").unwrap().command.as_deref(), Some("eval -1"));
        assert_eq!(parse("show -").unwrap().command.as_deref(), Some("show -"));
        assert_eq!(
            parse("-x"),
            Err("birdc: invalid option -- 'x'\nUsage: birdc [-s <control-socket>] [-v] [-r] [-l]".into())
        );
        assert!(parse("-v -s").unwrap_err().starts_with("birdc: option requires an argument -- 's'\n"));
    }
}
