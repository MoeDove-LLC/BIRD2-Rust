//! Commands of the daemon. The clients use this table to expand abbreviated
//! commands, for help and for completion, so every command of the control socket
//! needs an entry here. The first match of a word in the order of the table is
//! listed first.

/// Entry of the table (`struct cmd_info`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Command {
    pub words: &'static str,
    pub args: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    /// The original does not have it.
    pub is_added: bool,
}
impl Command {
    /// Abbreviations keep their meaning, for example `c` is still `configure` when
    /// there is `clear` too.
    const fn added(self) -> Command {
        Command { is_added: true, ..self }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Can be executed.
    Real,
    /// Shown in help instead of the commands which start with the same words.
    Group,
    /// Keyword among arguments of the command in front of it.
    Argument,
}

const fn real(words: &'static str, args: &'static str, help: &'static str) -> Command {
    Command { words, args, help, kind: Kind::Real, is_added: false }
}
const fn group(words: &'static str, args: &'static str, help: &'static str) -> Command {
    Command { words, args, help, kind: Kind::Group, is_added: false }
}
const fn argument(words: &'static str, args: &'static str) -> Command {
    Command { words, args, help: "", kind: Kind::Argument, is_added: false }
}

#[rustfmt::skip]
pub const COMMANDS: &[Command] = &[
    real("quit", "", "Quit the client"),
    real("exit", "", "Exit the client"),
    real("help", "", "Description of the help system"),
    group("show", "...", "Show status information"),
    real("show status", "", "Show router status"),
    real("show memory", "", "Show memory usage"),
    real("show protocols", "[<protocol> | \"<pattern>\"]", "Show routing protocols"),
    real("show protocols all", "[<protocol> | \"<pattern>\"]", "Show routing protocol details"),
    real("show interfaces", "", "Show network interfaces"),
    real("show interfaces summary", "", "Show summary of network interfaces"),
    group("show route", "...", "Show routing table"),
    real("show route", "[<prefix>|for <prefix>|for <ip>|in <prefix>] [table <t>] [(import|export) table <p>.<c>] [filter <f>|where <cond>] [all] [primary] [filtered|damped] [(export|preexport|noexport) <p>] [protocol <p>] [stats|count]", "Show routing table"),
    argument("show route for", "<ip>|<prefix>"),
    argument("show route in", "<prefix>"),
    argument("show route table", "<t>"),
    argument("show route filter", "<f>"),
    argument("show route where", "<cond>"),
    argument("show route all", ""),
    argument("show route primary", ""),
    argument("show route filtered", ""),
    argument("show route damped", ""),
    argument("show route import", "<p>[.<c>]"),
    argument("show route export", "<p>[.<c>]"),
    argument("show route exported", "<p>[.<c>]"),
    argument("show route preexport", "<p>[.<c>]"),
    argument("show route noexport", "<p>[.<c>]"),
    argument("show route protocol", "<p>"),
    argument("show route stats", ""),
    argument("show route count", ""),
    real("show damping", "[<protocol>[.<channel>]] [<prefix>]", "Show routes with a history of flaps").added(),
    group("show symbols", "...", "Show all known symbolic names"),
    real("show symbols", "[table|filter|function|protocol|template|<symbol>]", "Show all known symbolic names"),
    argument("show symbols table", ""),
    argument("show symbols filter", ""),
    argument("show symbols function", ""),
    argument("show symbols protocol", ""),
    argument("show symbols template", ""),
    group("clear", "...", "Clear collected information").added(),
    real("clear damping", "[<protocol>[.<channel>]] [<prefix>]", "Forget flaps and release suppressed routes").added(),
    group("dump", "...", "Dump debugging information to the given file"),
    real("dump resources", "", "Dump all allocated resource"),
    real("dump sockets", "", "Dump open sockets"),
    real("dump ao keys", "", "Dump TCP-AO keys on sockets"),
    real("dump events", "", "Dump event log"),
    real("dump interfaces", "", "Dump interface information"),
    real("dump neighbors", "", "Dump neighbor cache"),
    real("dump attributes", "", "Dump attribute cache"),
    real("dump routes", "", "Dump routing table"),
    real("dump protocols", "", "Dump protocol information"),
    real("dump filter all", "", "Dump all filters in linearized form"),
    real("eval", "<expr>", "Evaluate an expression"),
    group("echo", "...", "Control echoing of log messages"),
    real("echo", "(all | off | { debug|trace|info|remote|warning|error|auth [, ...] }) [<buffer-size>]", "Control echoing of log messages"),
    real("disable", "(<protocol> | \"<pattern>\" | all) [message]", "Disable protocol"),
    real("enable", "(<protocol> | \"<pattern>\" | all) [message]", "Enable protocol"),
    real("restart", "(<protocol> | \"<pattern>\" | all) [message]", "Restart protocol"),
    real("reload", "<protocol> | \"<pattern>\" | all", "Reload protocol"),
    real("reload in", "<protocol> | \"<pattern>\" | all", "Reload protocol (just imported routes)"),
    real("reload out", "<protocol> | \"<pattern>\" | all", "Reload protocol (just exported routes)"),
    group("debug", "...", "Control protocol debugging via BIRD logs"),
    real("debug", "(<protocol> | <channel> | \"<pattern>\" | all) (all | off | { states|routes|filters|interfaces|events|packets [, ...] })", "Control protocol debugging via BIRD logs"),
    argument("debug all", ""),
    argument("debug off", ""),
    argument("debug states", ""),
    argument("debug routes", ""),
    argument("debug filters", ""),
    argument("debug interfaces", ""),
    argument("debug events", ""),
    argument("debug packets", ""),
    group("mrtdump", "...", "Control protocol debugging via MRTdump files"),
    real("mrtdump", "(<protocol> | \"<pattern>\" | all) (all | off | { states|messages [, ...] })", "Control protocol debugging via MRTdump format"),
    real("restrict", "", "Restrict current CLI session to safe commands"),
    group("timeformat", "...", "Set time format for this CLI session"),
    real("timeformat", "\"<format1>\" [limit \"format2\"] | iso (short | long) [ ms | us ]", "Set time format for this CLI session"),
    argument("timeformat iso", ""),
    argument("timeformat short", ""),
    argument("timeformat long", ""),
    argument("timeformat ms", ""),
    argument("timeformat us", ""),
    real("show mpls ranges", "[<MPLS domain> | <MPLS range>]", "Show MPLS ranges"),
    real("show mpls labels", "[<label>]", "Show MPLS labels, what they are for and where they lead").added(),
    group("show bfd", "...", "Show information about BFD protocol"),
    group("show bfd sessions", "...", "Show information about BFD sessions"),
    real("show bfd sessions", "[<name>] [address <ip|prefix>] [(interface|dev) \"<name>\"] [ipv4|ipv6] [direct|multihop] [all]", "Show information about BFD sessions"),
    argument("show bfd sessions address", "<ip>|<prefix>"),
    argument("show bfd sessions interface", "\"<name>\""),
    argument("show bfd sessions dev", "\"<name>\""),
    argument("show bfd sessions all", ""),
    argument("show bfd sessions ipv4", ""),
    argument("show bfd sessions ipv6", ""),
    argument("show bfd sessions direct", ""),
    argument("show bfd sessions multihop", ""),
    group("show bgp", "...", "Show information about BGP protocol").added(),
    real("show bgp statistics", "[<name>]", "Show numbers of messages of BGP protocols").added(),
    group("show babel", "...", "Show information about Babel protocol"),
    real("show babel interfaces", "[<name>] [\"<interface>\"]", "Show information about Babel interfaces"),
    real("show babel neighbors", "[<name>] [\"<interface>\"]", "Show information about Babel neighbors"),
    real("show babel entries", "[<name>]", "Show information about Babel prefix entries"),
    real("show babel routes", "[<name>]", "Show information about Babel route entries"),
    group("mrt dump", "[table <name>|\"<pattern>\"] [to \"<file>\"] [always add path] [multicast] [filter <filter>|where <where filter>] ", "Save MRT Table Dump into a file"),
    real("mrt dump", "[table <name>|\"<pattern>\"] [to \"<file>\"] [always add path] [multicast] [filter <filter>|where <where filter>]", "Save mrt table dump v2 of table name <t> right now"),
    argument("mrt dump table", "<name>|\"<pattern>\""),
    argument("mrt dump to", "\"<file>\""),
    argument("mrt dump always add path", ""),
    argument("mrt dump multicast", ""),
    argument("mrt dump filter", "<filter>"),
    argument("mrt dump where", "<where filter>"),
    group("show ospf", "...", "Show information about OSPF protocol"),
    real("show ospf", "[<name>]", "Show information about OSPF protocol"),
    real("show ospf neighbors", "[<name>] [\"<interface>\"]", "Show information about OSPF neighbors"),
    real("show ospf interface", "[<name>] [\"<interface>\"]", "Show information about interface"),
    group("show ospf topology", "[all] [<name>]", "Show information about OSPF network topology"),
    real("show ospf topology", "[<name>]", "Show information about reachable OSPF network topology"),
    real("show ospf topology all", "[<name>]", "Show information about all OSPF network topology"),
    group("show ospf state", "[all] [<name>]", "Show information about OSPF network state"),
    real("show ospf state", "[<name>]", "Show information about reachable OSPF network state"),
    real("show ospf state all", "[<name>]", "Show information about all OSPF network state"),
    group("show ospf lsadb", "...", "Show content of OSPF LSA database"),
    real("show ospf lsadb", "[global | area <id> | link] [type <num>] [lsid <id>] [self | router <id>] [<proto>]", "Show content of OSPF LSA database"),
    argument("show ospf lsadb global", ""),
    argument("show ospf lsadb area", "<id>"),
    argument("show ospf lsadb link", ""),
    argument("show ospf lsadb type", "<num>"),
    argument("show ospf lsadb lsid", "<id>"),
    argument("show ospf lsadb self", ""),
    argument("show ospf lsadb router", "<id>"),
    real("show radv interfaces", "[<name>] [\"<interfaces>\"]", "Show information about RA interfaces"),
    group("show rip", "...", "Show information about RIP protocol"),
    real("show rip interfaces", "[<name>] [\"<interface>\"]", "Show information about RIP interfaces"),
    real("show rip neighbors", "[<name>] [\"<interface>\"]", "Show information about RIP neighbors"),
    real("show static", "[<name>]", "Show details of static protocol"),
    group("configure", "...", "Reload configuration"),
    real("configure", "[\"<file>\"] [timeout [<sec>]]", "Reload configuration"),
    real("configure soft", "[\"<file>\"] [timeout [<sec>]]", "Reload configuration and ignore changes in filters"),
    real("configure timeout", "[<sec>]", "Reload configuration with undo timeout"),
    real("configure soft timeout", "[<sec>]", "Reload configuration with undo timeout"),
    real("configure confirm", "", "Confirm last configuration change - deactivate undo timeout"),
    real("configure undo", "", "Undo last configuration change"),
    real("configure status", "", "Show configuration status"),
    real("configure check", "[\"<file>\"]", "Parse configuration and check its validity"),
    real("down", "", "Shut the daemon down"),
    group("graceful", "restart", "Shut the daemon down for graceful restart"),
    real("graceful restart", "", "Shut the daemon down for graceful restart"),
];
