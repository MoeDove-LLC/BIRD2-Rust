//! Expansion, help and completion of commands (`client/commands.c`).

use crate::table::{Command, Kind};
use std::borrow::Cow;

/// Keyword of commands with those before it.
#[derive(Clone, Copy)]
struct Node {
    word: &'static str,
    /// All of them, as at the beginning of commands
    path: &'static str,
}
const ROOT: Node = Node { word: "", path: "" };

/// What [`CommandTree::expand`] found.
#[derive(PartialEq, Eq, Debug)]
pub enum Expansion {
    Command(String),
    /// The text explains what is wrong with the command.
    Failure(String),
}

/// Possible continuation of an edited line.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Candidate {
    /// Text for the completed word.
    pub text: String,
    /// Description for a list of candidates.
    pub help: String,
}

/// Names which the daemon knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Names {
    Protocols,
    Tables,
    Filters,
}

#[derive(PartialEq, Eq, Debug)]
pub struct Completion {
    /// Position in the line where the completed text starts.
    pub start: usize,
    pub candidates: Vec<Candidate>,
    /// Names which are possible as well.
    pub names: Option<Names>,
}

/// Words with their positions.
fn words(line: &str) -> impl Iterator<Item = (usize, &str)> {
    line.split_ascii_whitespace().map(|w| (w.as_ptr() as usize - line.as_ptr() as usize, w))
}

fn help_line(c: &Command) -> String {
    format!("{:<45}  {}", format!("{} {}", c.words, c.args), c.help)
}

/// Keywords of all commands as a tree. A client usually needs just a few of them for one command,
/// so they are looked for in the table.
pub struct CommandTree {
    table: &'static [Command],
}

/// Outcome of the search for an abbreviated word.
enum Abbrev {
    None,
    Unique(Node),
    Ambiguous,
}

impl CommandTree {
    /// `cmd_build_tree`
    pub fn new(table: &'static [Command]) -> CommandTree {
        CommandTree { table }
    }
    /// Commands which start with the keywords, and the rest of their words
    fn below(&self, node: Node) -> impl Iterator<Item = (&'static Command, &'static str)> {
        self.table.iter().filter_map(move |c| {
            let rest = c.words.strip_prefix(node.path)?;
            let is_whole = node.path.is_empty() || rest.is_empty();
            if is_whole { Some((c, rest)) } else { rest.strip_prefix(' ').map(|rest| (c, rest)) }
        })
    }
    /// Keywords which may follow
    fn children(&self, node: Node) -> impl Iterator<Item = Node> {
        let mut known: Vec<&str> = vec![];
        self.below(node).filter_map(move |(c, rest)| {
            let len = rest.bytes().position(|b| b == b' ').unwrap_or(rest.len());
            let word = &rest[..len];
            // Most often it is the same as that of the previous command.
            if word.is_empty() || known.iter().rev().any(|w| *w == word) {
                return None;
            }
            known.push(word);
            Some(Node { word, path: &c.words[..c.words.len() - rest.len() + len] })
        })
    }
    /// The command which consists of the keywords
    fn command(&self, node: Node) -> Option<&'static Command> {
        self.below(node).filter(|(c, rest)| rest.is_empty() && c.kind != Kind::Group).last().map(|c| c.0)
    }
    /// Entry displayed instead of the commands below
    fn group(&self, node: Node) -> Option<&'static Command> {
        self.below(node).filter(|(c, rest)| rest.is_empty() && c.kind == Kind::Group).last().map(|c| c.0)
    }
    /// Only arguments follow, so words are not expanded any more.
    fn is_final(&self, node: Node) -> bool {
        self.below(node).any(|(c, rest)| c.kind == Kind::Argument && !rest.is_empty() && !rest.contains(' '))
    }
    /// Abbreviations prefer other commands to those with low priority. Added ones have it.
    fn has_low_priority(&self, node: Node) -> bool {
        matches!(node.word, "rip" | "radv") || self.below(node).all(|(c, _)| c.is_added)
    }

    /// Replace abbreviated words by full ones (`cmd_expand`). Arguments stay as
    /// they are.
    pub fn expand(&self, line: &str) -> Expansion {
        let mut node = ROOT;
        let mut args = line;
        for (pos, word) in words(line) {
            if self.is_final(node) {
                break;
            }
            match self.find_abbrev(node, word) {
                Abbrev::None => break,
                Abbrev::Unique(n) => node = n,
                Abbrev::Ambiguous => {
                    let mut text = "Ambiguous command, possible expansions are:\n".to_owned();
                    self.continuations(node, word).for_each(|n| self.describe(n, &mut text));
                    return Expansion::Failure(text);
                }
            }
            args = &line[pos + word.len()..];
        }
        match self.command(node) {
            Some(c) => Expansion::Command(format!("{}{args}", c.words)),
            None => Expansion::Failure("No such command. Press `?' for help.\n".into()),
        }
    }

    /// Text for the `?` key (`cmd_help`).
    pub fn help(&self, line: &str) -> String {
        let mut text = String::new();
        let mut node = ROOT;
        for (_, word) in words(line) {
            if self.is_final(node) {
                break;
            }
            match self.find_abbrev(node, word) {
                Abbrev::None => break,
                Abbrev::Unique(n) => node = n,
                Abbrev::Ambiguous => {
                    self.continuations(node, word).for_each(|n| self.describe(n, &mut text));
                    return text;
                }
            }
        }
        if let Some(c) = self.command(node) {
            push_line(&mut text, &help_line(c));
        }
        if !self.is_final(node) {
            self.children(node).for_each(|n| self.describe(n, &mut text));
        }
        text
    }

    /// Candidates for the last word of `line`, which ends at the cursor
    /// (`cmd_complete`).
    pub fn complete(&self, line: &str) -> Completion {
        let start = line.rfind(|c: char| c.is_ascii_whitespace()).map_or(0, |i| i + 1);
        let last = &line[start..];
        let mut node = ROOT;
        let mut previous = None;
        for (pos, word) in words(&line[..start]) {
            if self.is_final(node) || self.children(node).next().is_none() {
                previous = Some(word);
                continue;
            }
            match self.find_abbrev(node, word) {
                Abbrev::Unique(n) => node = n,
                // Show what the ambiguous word may be.
                Abbrev::Ambiguous => {
                    let rest = &line[pos + word.len()..];
                    let candidates = self
                        .continuations(node, word)
                        .map(|n| self.candidate(n, &format!("{}{rest}", n.word)))
                        .collect();
                    return Completion { start: pos, candidates, names: None };
                }
                Abbrev::None => previous = Some(word),
            }
        }

        let names = self.names_after(node, previous);
        let is_final = self.is_final(node);
        let argument = self.children(node).find(|n| is_final && Some(n.word) == previous);
        let mut matching: Vec<Node> = match argument {
            // The keyword needs its value first.
            Some(n) if self.command(n).is_some_and(|c| !c.args.is_empty()) => vec![],
            _ if previous.is_some() && !is_final => vec![],
            _ => self.children(node).filter(|n| n.word.starts_with(last)).collect(),
        };
        let mut preferred = matching.iter().filter(|n| !self.has_low_priority(**n));
        if let (Some(n), None, false) = (preferred.next(), preferred.next(), last.is_empty()) {
            matching = vec![*n];
        }
        let candidates = matching.into_iter().map(|n| self.candidate(n, n.word)).collect();
        Completion { start, candidates, names }
    }

    /// Children which are longer than the word and start with it.
    fn continuations<'a>(&self, node: Node, word: &'a str) -> impl Iterator<Item = Node> + use<'a, '_> {
        self.children(node).filter(move |n| n.word.len() > word.len() && n.word.starts_with(word))
    }

    /// `cmd_find_abbrev`
    fn find_abbrev(&self, node: Node, word: &str) -> Abbrev {
        if let Some(n) = self.children(node).find(|n| n.word == word) {
            return Abbrev::Unique(n);
        }
        for low_priority in [false, true] {
            let mut found = self.continuations(node, word).filter(|n| self.has_low_priority(*n) == low_priority);
            match (found.next(), found.next()) {
                (Some(n), None) => return Abbrev::Unique(n),
                (Some(_), Some(_)) => return Abbrev::Ambiguous,
                (None, _) => {}
            }
        }
        Abbrev::None
    }

    /// Help for a keyword, or for the commands below it (`cmd_display_help`).
    fn describe(&self, node: Node, text: &mut String) {
        match self.group(node).or_else(|| self.command(node)) {
            Some(c) => push_line(text, &help_line(c)),
            None => self.children(node).for_each(|n| self.describe(n, text)),
        }
    }

    fn candidate(&self, node: Node, text: &str) -> Candidate {
        let mut help = String::new();
        self.describe(node, &mut help);
        help.truncate(help.trim_end().len());
        Candidate { text: text.to_owned(), help }
    }

    /// Which names may follow, judged by placeholders in the table.
    fn names_after(&self, node: Node, previous: Option<&str>) -> Option<Names> {
        let keyword = previous.and_then(|w| self.command(self.children(node).find(|n| n.word == w)?));
        let (word, args) = match keyword {
            Some(c) if !c.args.is_empty() => (previous?, c.args),
            _ => ("", self.command(node)?.args),
        };
        let args: Cow<str> = args.split(' ').next()?.trim_start_matches(['(', '[']).into();
        match (word, &*args) {
            ("table", _) => Some(Names::Tables),
            (_, "<f>" | "<filter>") => Some(Names::Filters),
            (_, a) if a.starts_with("<p>") || a.starts_with("<protocol>") => Some(Names::Protocols),
            // Commands of protocols take their instance.
            ("", a) if a.starts_with("<name>") => Some(Names::Protocols),
            _ => None,
        }
    }
}

fn push_line(text: &mut String, line: &str) {
    text.push_str(line);
    text.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::COMMANDS;

    fn tree() -> CommandTree {
        CommandTree::new(COMMANDS)
    }
    fn expand(line: &str) -> String {
        match tree().expand(line) {
            Expansion::Command(c) => c,
            Expansion::Failure(t) => panic!("{line}: {t}"),
        }
    }
    fn failure(line: &str) -> String {
        match tree().expand(line) {
            Expansion::Command(c) => panic!("{line}: {c}"),
            Expansion::Failure(t) => t,
        }
    }

    #[test]
    fn expansion() {
        for (line, want) in [
            ("show status", "show status"),
            ("  sh   mem  ", "show memory  "),
            ("sh statu", "show status"),
            ("show r", "show route"),
            ("s ro t master4 all", "show route t master4 all"),
            ("sh ri i", "show rip interfaces"),
            ("show ra i", "show radv interfaces"),
            ("show pro \"b*\"", "show protocols \"b*\""),
            ("sh pro al b1", "show protocols all b1"),
            ("sh pro a l", "show protocols all l"),
            ("sho pro bgp1 all", "show protocols bgp1 all"),
            ("conf", "configure"),
            ("c", "configure"),
            ("c so", "configure soft"),
            ("cl d", "clear damping"),
            ("show bg s", "show bgp statistics"),
            ("sh te t", "show te topology"),
            ("sh te p from 192.0.2.1 to 192.0.2.2", "show te path from 192.0.2.1 to 192.0.2.2"),
            ("conf so t 5", "configure soft timeout 5"),
            ("conf \"file\"", "configure \"file\""),
            ("gr res", "graceful restart"),
            ("show ospf state all ospf1", "show ospf state all ospf1"),
            ("eval 1+2", "eval 1+2"),
            ("dis  p1 \"a  b\"", "disable  p1 \"a  b\""),
            ("q", "quit"),
        ] {
            assert_eq!(expand(line), want);
        }
    }

    #[test]
    fn wrong_commands() {
        let unknown = "No such command. Press `?' for help.\n";
        for line in ["", "foo", "show", "dump", "show foo", "gr", "route", "mrt", "show bfd"] {
            assert_eq!(failure(line), unknown, "{line}");
        }
        assert_eq!(
            failure("d"),
            "Ambiguous command, possible expansions are:\n\
             dump ...                                       Dump debugging information to the given file\n\
             disable (<protocol> | \"<pattern>\" | all) [message]  Disable protocol\n\
             debug ...                                      Control protocol debugging via BIRD logs\n\
             down                                           Shut the daemon down\n"
        );
        assert_eq!(failure("show st").lines().count(), 3);
    }

    #[test]
    fn help() {
        let t = tree();
        let first =
            |line: &str| t.help(line).lines().map(|l| l[..45].trim_end().to_owned()).collect::<Vec<_>>();
        assert_eq!(
            t.help("show rip"),
            "show rip interfaces [<name>] [\"<interface>\"]   Show information about RIP interfaces\n\
             show rip neighbors [<name>] [\"<interface>\"]    Show information about RIP neighbors\n"
        );
        assert_eq!(
            first("show ospf")[..3],
            [
                "show ospf [<name>]",
                "show ospf neighbors [<name>] [\"<interface>\"]",
                "show ospf interface [<name>] [\"<interface>\"]"
            ]
        );
        assert_eq!(first("dow"), ["down"]);
        assert_eq!(first("dump f"), ["dump filter all"]);
        // Arguments of a command are in its description.
        assert_eq!(first("show route table").len(), 1);
        assert!(t.help("show route").starts_with("show route [<prefix>|for <prefix>|"));
        assert_eq!(
            first("e"),
            ["exit", "eval <expr>", "echo ...", "enable (<protocol> | \"<pattern>\" | all) [mess"]
        );
        // The question mark itself is a word which matches nothing.
        assert_eq!(first("show r?"), first("show"));
        assert_eq!(first("show")[0], "show status");
        assert_eq!(first("")[0], "quit");
        assert!(first("").iter().any(|l| l.starts_with("mrt dump [table")));
    }

    #[test]
    fn completion() {
        let t = tree();
        let texts = |line: &str| {
            let c = t.complete(line);
            (c.start, c.candidates.iter().map(|c| c.text.as_str().to_owned()).collect::<Vec<_>>().join(" "))
        };
        assert_eq!(texts("sho"), (0, "show".into()));
        assert_eq!(texts("show st"), (5, "status static".into()));
        assert_eq!(texts("sh r"), (3, "route".into()));
        assert_eq!(texts("sh ra"), (3, "radv".into()));
        assert_eq!(texts("c"), (0, "configure".into()));
        assert_eq!(texts("cl"), (0, "clear".into()));
        assert_eq!(texts("show b"), (5, "bfd bgp babel".into()));
        assert_eq!(texts("show rip "), (9, "interfaces neighbors".into()));
        assert_eq!(texts("conf s"), (5, "soft status".into()));
        assert_eq!(texts("foo "), (4, "".into()));
        assert_eq!(texts("show foo "), (9, "".into()));
        // An ambiguous word before the last one
        assert_eq!(texts("show s x"), (5, "status x symbols x static x sr x".into()));
        // Keywords among arguments
        assert_eq!(texts("show route pr"), (11, "primary preexport protocol".into()));
        assert_eq!(texts("show route all f"), (15, "for filter filtered".into()));
        assert_eq!(texts("show route 10.0.0.0/8 fi"), (22, "filter filtered".into()));
        assert_eq!(texts("show route table m"), (17, "".into()));
        assert_eq!(t.complete("show st").candidates[0].help, help_line(&COMMANDS[4]));
        assert!(t.complete("").candidates.len() > 10);
    }

    #[test]
    fn completion_of_names() {
        let t = tree();
        for (line, names) in [
            ("show route table ", Some(Names::Tables)),
            ("show route table m", Some(Names::Tables)),
            ("sh ro all table m", Some(Names::Tables)),
            ("mrt dump table ", Some(Names::Tables)),
            ("show route filter ", Some(Names::Filters)),
            ("mrt dump filter ", Some(Names::Filters)),
            ("show route export ", Some(Names::Protocols)),
            ("show route protocol ", Some(Names::Protocols)),
            ("show protocols ", Some(Names::Protocols)),
            ("show protocols all b", Some(Names::Protocols)),
            ("disable ", Some(Names::Protocols)),
            ("reload in ", Some(Names::Protocols)),
            ("debug ", Some(Names::Protocols)),
            ("show ospf neighbors ", Some(Names::Protocols)),
            ("show static ", Some(Names::Protocols)),
            ("show route ", None),
            ("show route for ", None),
            ("show route table master4 ", None),
            ("show bfd sessions interface ", None),
            ("eval ", None),
            ("show ", None),
            ("", None),
        ] {
            assert_eq!(t.complete(line).names, names, "{line}");
        }
    }
}
