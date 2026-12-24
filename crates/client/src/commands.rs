//! Expansion, help and completion of commands (`client/commands.c`).

use crate::table::{Command, Kind};
use std::borrow::Cow;

/// Keyword of commands; the path from the root is a command.
#[derive(Default)]
struct Node {
    word: &'static str,
    children: Vec<Node>,
    cmd: Option<&'static Command>,
    /// Entry displayed instead of the commands below.
    group: Option<&'static Command>,
    /// Only arguments follow, so words are not expanded any more.
    is_final: bool,
    /// All commands with the word are added ones.
    is_added: bool,
}

impl Node {
    /// Abbreviations prefer other commands to those with low priority.
    fn has_low_priority(&self) -> bool {
        self.is_added || matches!(self.word, "rip" | "radv")
    }
}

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

pub struct CommandTree {
    root: Node,
}

/// Outcome of the search for an abbreviated word.
enum Abbrev<'a> {
    None,
    Unique(&'a Node),
    Ambiguous,
}

impl CommandTree {
    /// `cmd_build_tree`
    pub fn new(table: &'static [Command]) -> CommandTree {
        let mut root = Node::default();
        for c in table {
            insert(&mut root, c, c.words);
        }
        CommandTree { root }
    }

    /// Replace abbreviated words by full ones (`cmd_expand`). Arguments stay as
    /// they are.
    pub fn expand(&self, line: &str) -> Expansion {
        let mut node = &self.root;
        let mut args = line;
        for (pos, word) in words(line) {
            if node.is_final {
                break;
            }
            match find_abbrev(node, word) {
                Abbrev::None => break,
                Abbrev::Unique(n) => node = n,
                Abbrev::Ambiguous => {
                    let mut text = "Ambiguous command, possible expansions are:\n".to_owned();
                    continuations(node, word).for_each(|n| describe(n, &mut text));
                    return Expansion::Failure(text);
                }
            }
            args = &line[pos + word.len()..];
        }
        match node.cmd {
            Some(c) => Expansion::Command(format!("{}{args}", c.words)),
            None => Expansion::Failure("No such command. Press `?' for help.\n".into()),
        }
    }

    /// Text for the `?` key (`cmd_help`).
    pub fn help(&self, line: &str) -> String {
        let mut text = String::new();
        let mut node = &self.root;
        for (_, word) in words(line) {
            if node.is_final {
                break;
            }
            match find_abbrev(node, word) {
                Abbrev::None => break,
                Abbrev::Unique(n) => node = n,
                Abbrev::Ambiguous => {
                    continuations(node, word).for_each(|n| describe(n, &mut text));
                    return text;
                }
            }
        }
        if let Some(c) = node.cmd {
            push_line(&mut text, &help_line(c));
        }
        if !node.is_final {
            node.children.iter().for_each(|n| describe(n, &mut text));
        }
        text
    }

    /// Candidates for the last word of `line`, which ends at the cursor
    /// (`cmd_complete`).
    pub fn complete(&self, line: &str) -> Completion {
        let start = line.rfind(|c: char| c.is_ascii_whitespace()).map_or(0, |i| i + 1);
        let last = &line[start..];
        let mut node = &self.root;
        let mut previous = None;
        for (pos, word) in words(&line[..start]) {
            if node.is_final || node.children.is_empty() {
                previous = Some(word);
                continue;
            }
            match find_abbrev(node, word) {
                Abbrev::Unique(n) => node = n,
                // Show what the ambiguous word may be.
                Abbrev::Ambiguous => {
                    let rest = &line[pos + word.len()..];
                    let candidates = continuations(node, word)
                        .map(|n| candidate(n, &format!("{}{rest}", n.word)))
                        .collect();
                    return Completion { start: pos, candidates, names: None };
                }
                Abbrev::None => previous = Some(word),
            }
        }

        let names = names_after(node, previous);
        let argument = node.children.iter().find(|n| node.is_final && Some(n.word) == previous);
        let mut matching: Vec<&Node> = match argument {
            // The keyword needs its value first.
            Some(n) if n.cmd.is_some_and(|c| !c.args.is_empty()) => vec![],
            _ if previous.is_some() && !node.is_final => vec![],
            _ => node.children.iter().filter(|n| n.word.starts_with(last)).collect(),
        };
        let mut preferred = matching.iter().filter(|n| !n.has_low_priority());
        if let (Some(n), None, false) = (preferred.next(), preferred.next(), last.is_empty()) {
            matching = vec![n];
        }
        let candidates = matching.into_iter().map(|n| candidate(n, n.word)).collect();
        Completion { start, candidates, names }
    }
}

fn insert(node: &mut Node, c: &'static Command, words: &'static str) {
    let Some((word, rest)) = words.split_once(' ').or((!words.is_empty()).then_some((words, ""))) else {
        match c.kind {
            Kind::Group => node.group = Some(c),
            Kind::Real | Kind::Argument => node.cmd = Some(c),
        }
        return;
    };
    if c.kind == Kind::Argument && rest.is_empty() {
        node.is_final = true;
    }
    let i = node.children.iter().position(|n| n.word == word).unwrap_or_else(|| {
        node.children.push(Node { word, is_added: true, ..Node::default() });
        node.children.len() - 1
    });
    node.children[i].is_added &= c.is_added;
    insert(&mut node.children[i], c, rest);
}

/// Children which are longer than the word and start with it.
fn continuations<'a>(node: &'a Node, word: &'a str) -> impl Iterator<Item = &'a Node> {
    node.children.iter().filter(move |n| n.word.len() > word.len() && n.word.starts_with(word))
}

/// `cmd_find_abbrev`
fn find_abbrev<'a>(node: &'a Node, word: &'a str) -> Abbrev<'a> {
    if let Some(n) = node.children.iter().find(|n| n.word == word) {
        return Abbrev::Unique(n);
    }
    for low_priority in [false, true] {
        let mut found = continuations(node, word).filter(|n| n.has_low_priority() == low_priority);
        match (found.next(), found.next()) {
            (Some(n), None) => return Abbrev::Unique(n),
            (Some(_), Some(_)) => return Abbrev::Ambiguous,
            (None, _) => {}
        }
    }
    Abbrev::None
}

fn push_line(text: &mut String, line: &str) {
    text.push_str(line);
    text.push('\n');
}

/// Help for a keyword, or for the commands below it (`cmd_display_help`).
fn describe(node: &Node, text: &mut String) {
    match node.group.or(node.cmd) {
        Some(c) => push_line(text, &help_line(c)),
        None => node.children.iter().for_each(|n| describe(n, text)),
    }
}

fn candidate(node: &Node, text: &str) -> Candidate {
    let mut help = String::new();
    describe(node, &mut help);
    help.truncate(help.trim_end().len());
    Candidate { text: text.to_owned(), help }
}

/// Which names may follow, judged by placeholders in the table.
fn names_after(node: &Node, previous: Option<&str>) -> Option<Names> {
    let keyword = previous.and_then(|w| node.children.iter().find(|n| n.word == w)?.cmd);
    let (word, args) = match keyword {
        Some(c) if !c.args.is_empty() => (previous?, c.args),
        _ => ("", node.cmd?.args),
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
        assert_eq!(texts("show s x"), (5, "status x symbols x static x".into()));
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
