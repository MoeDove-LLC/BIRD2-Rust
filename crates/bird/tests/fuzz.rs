//! Damaged configurations and commands: whatever the text is, there is an answer in a
//! reasonable time and nothing panics.
//!
//! The amount of work is small and always the same. For long runs, `BIRD_FUZZ` is the
//! number of attempts and `BIRD_FUZZ_SEED` another beginning.

use bird_core::log::log_capture;
use bird_core::Core;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "../src/classes.rs"]
mod classes;

/// No text of this size may need more, even with a slow build on a busy computer.
const PATIENCE: Duration = Duration::from_secs(20);

/// Sequence of random numbers (xorshift).
struct Random(u64);
impl Random {
    fn new(seed: u64) -> Random {
        let other = std::env::var("BIRD_FUZZ_SEED").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        Random((seed ^ other.wrapping_mul(0x9e37_79b9_7f4a_7c15)).max(1))
    }
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n.max(1)
    }
    fn pick<'a, T>(&mut self, list: &'a [T]) -> &'a T {
        &list[self.below(list.len())]
    }
}

fn attempts(usual: usize) -> usize {
    std::env::var("BIRD_FUZZ").ok().and_then(|s| s.parse().ok()).unwrap_or(usual)
}

/// Split to words, numbers, strings and operators; blanks are parts of their own.
fn tokens(text: &str) -> Vec<&str> {
    let kind = |c: char| match c {
        _ if c.is_alphanumeric() || c == '_' => 0,
        _ if c.is_whitespace() => 1,
        _ => 2,
    };
    let mut list = vec![];
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let end = if first == '"' {
            rest[1..].find('"').map_or(rest.len(), |i| i + 2)
        } else {
            rest.char_indices().find(|(i, c)| *i > 0 && (kind(first) == 2 || kind(*c) != kind(first))).map_or(rest.len(), |x| x.0)
        };
        let (t, next) = rest.split_at(end);
        list.push(t);
        rest = next;
    }
    list
}

/// Values at limits, and texts which are special somewhere.
const SPECIAL: &[&str] = &[
    "0", "1", "-1", "32", "33", "64", "128", "129", "255", "256", "65535", "65536", "4294967295",
    "4294967296", "0xffffffff", "99999999999999999999", "0.0.0.0", "255.255.255.255/32", "0.0.0.0/0", "::/0",
    "::1/128", "fe80::1%eth0", "65535:65535", "0:0", "\"\"", "\"*\"", "\"-\"", "''", "{", "}", "(", ")", "[", "]",
    "[=", "=]", ";", ",", "..", "-", "!", "~", "*", "?", "/*", "*/", "#", "\n", "s", "ms", "us", "%", "empty", "+empty+",
    "\"\u{0}\"", "\u{fffd}", "all", "off", "none", "default", "define", "where", "include \"/dev/null\";",
];

fn mutate(random: &mut Random, text: &str, words: &[&str]) -> String {
    let mut list = tokens(text);
    for _ in 0..=random.below(4) {
        if list.is_empty() {
            break;
        }
        let i = random.below(list.len());
        match random.below(8) {
            0 => drop(list.remove(i)),
            1 => list.insert(i, SPECIAL[random.below(SPECIAL.len())]),
            2 => list[i] = SPECIAL[random.below(SPECIAL.len())],
            3 => list[i] = random.pick(words),
            4 => list.insert(i, random.pick(words)),
            5 => list.swap(i, i.saturating_sub(random.below(6))),
            6 => {
                let part = list[i..(i + random.below(20)).min(list.len())].to_vec();
                let to = random.below(list.len());
                list.splice(to..to, part);
            }
            _ => list.truncate(i + 1),
        }
    }
    list.concat()
}

/// Configurations of the other tests.
fn configurations() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config");
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    let mut list = vec![];
    for f in files {
        let text = std::fs::read_to_string(f).unwrap();
        for case in text.split("\n== ").skip(1) {
            let lines = case.lines().skip(1).take_while(|l| !l.starts_with("-- "));
            let conf = lines.filter(|l| !l.starts_with("<<") && !l.starts_with(">>"));
            list.push(conf.collect::<Vec<_>>().join("\n") + "\n");
        }
    }
    list
}

fn parse(text: &str) -> bool {
    let start = Instant::now();
    let run = || log_capture(|| Core::new(classes::CLASSES.to_vec()).config_parse_str("t.conf", text)).0.is_ok();
    let result = std::panic::catch_unwind(run);
    let ok = result.unwrap_or_else(|_| panic!("panic for the configuration\n{text}"));
    assert!(start.elapsed() < PATIENCE, "{:?} for the configuration\n{text}", start.elapsed());
    ok
}

/// Work in an empty directory, because the option `log` creates files. It is removed with them.
struct Dir(PathBuf);
impl Dir {
    fn enter() -> Dir {
        let dir = std::env::temp_dir().join(format!("bird-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_current_dir(&dir).unwrap();
        Dir(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn changed_configurations() {
    let _dir = Dir::enter();
    // Most of them test errors. Something valid is needed for those without a protocol.
    let all = configurations();
    let mut valid: Vec<_> = all.iter().map(|c| format!("protocol device {{}}\n{c}")).collect();
    valid.retain(|c| parse(c));
    assert!(valid.len() * 5 > all.len(), "{} of {}", valid.len(), all.len());
    let words: Vec<&str> = all.iter().flat_map(|c| tokens(c)).filter(|t| !t.trim().is_empty()).collect();
    let mut random = Random::new(0x1234_5678_9abc);
    let (mut good, mut bad) = (0, 0);
    for _ in 0..attempts(4000) {
        let mut text = {
            let corpus = if random.below(5) == 0 { &all } else { &valid };
            random.pick(corpus).clone()
        };
        if random.below(4) == 0 {
            text += random.pick(&valid);
        }
        if parse(&mutate(&mut random, &text, &words)) {
            good += 1
        } else {
            bad += 1
        }
    }
    assert!(good > 100 && bad > 100, "{good} good and {bad} bad ones");
}

/// Commands with arguments, most of them for objects of the configuration below.
const COMMANDS: &[&str] = &[
    "show status",
    "show memory",
    "show protocols all",
    "show protocols \"s*\"",
    "show interfaces summary",
    "show route all",
    "show route 10.1.0.0/16 all",
    "show route for 10.1.2.3 table master4",
    "show route in 10.0.0.0/8 primary count",
    "show route where net ~ [10.0.0.0/8+] && source = RTS_STATIC",
    "show route filter { if net.len > 8 then accept; bgp_path.prepend(5); reject; }",
    "show route export pipe1 stats",
    "show route noexport pipe1 count",
    "show route exported pipe1",
    "show route table all damped",
    "show damping bgp1.ipv4 10.0.0.0/8",
    "show symbols table",
    "show ospf state all ospf1",
    "show ospf topology ospf1",
    "show ospf lsadb area 0 link lsid 1.2.3.4 self router 1.1.1.1 type 5 ospf1",
    "show rip neighbors rip1 \"e*\"",
    "show babel entries babel1",
    "show static static1",
    "show mpls ranges md",
    "show mpls labels 1000",
    "eval 1 + 2 * 3 - (4 / 2)",
    "eval 10.1.0.0/16 ~ [10.0.0.0/8{16,24}]",
    "eval \"abc\" ~ \"a*\"",
    "eval +empty+.prepend(5).prepend(6).len",
    "eval [= 1 2 * 3 =]",
    "eval f(10, 1.2.3.0/24)",
    "eval delete(add(-empty-, (1,2)), [(1,*)])",
    "eval add(---empty---, (1,2,3)).filter([(1, 2, *)])",
    "eval from_hex(\"aabb\")",
    "eval aspa_check(aspas, +empty+, true)",
    "echo { debug, trace } 4096",
    "disable static1 \"text\"",
    "enable all",
    "restart \"r*\"",
    "reload in all",
    "debug \"*\" { states, routes }",
    "mrtdump all all",
    "timeformat \"%F %T.%6f\" 3600 \"%F\"",
    "timeformat iso long us",
    "configure status",
    "help",
];
const DAEMON: &str = "router id 1.1.1.1; ipv4 table t; aspa table aspas; roa4 table r4; mpls domain md; mpls table mt; vpn4 table v4;
    function f(int i; prefix p) -> int { if i > p.len then return f(i - 1, p); return i; }
    protocol static { ipv4; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 via 192.0.2.5 { bgp_path.prepend(3); bgp_community.add((1,2)); }; }
    protocol static { roa4 { table r4; }; route 10.0.0.0/8 max 16 as 5; }
    protocol pipe { table master4; peer table t; import all; export all; }
    protocol direct { ipv4; ipv6; } protocol rip { ipv4 { export all; }; interface \"e*\"; }
    protocol babel { ipv4 { export all; }; ipv6; interface \"e*\"; }
    protocol ospf { ipv4 { export all; }; router information; traffic engineering; area 0 { interface \"e*\" { srlg 5; }; }; area 2 { nssa; }; }
    protocol bgp { local 192.0.2.1 as 1; neighbor 192.0.2.7 as 2; passive; ipv4 { import all; export all; import table; import damping; }; }
    protocol aggregator { table master4; peer table t; export all; aggregate on net, bgp_path; merge by { accept; }; }";

#[test]
fn changed_commands() {
    let mut lab = bird_testkit::Lab::new(classes::CLASSES);
    lab.iface("e0", 1, &["192.0.2.1/24", "fe80::1/64"]);
    lab.configure(DAEMON);
    let words: Vec<&str> = COMMANDS.iter().chain(&[DAEMON]).flat_map(|c| tokens(c)).filter(|t| !t.trim().is_empty()).collect();
    let mut random = Random::new(0xfedc_ba98);
    let (mut good, mut bad) = (0, 0);
    for i in 0..attempts(4000) {
        let original = COMMANDS.get(i);
        let command = match original {
            Some(c) => c.to_string(),
            None => mutate(&mut random, COMMANDS[i % COMMANDS.len()], &words),
        };
        let start = Instant::now();
        let run = std::panic::AssertUnwindSafe(|| lab.command(&command.replace('\n', " ")));
        let reply = std::panic::catch_unwind(run).unwrap_or_else(|_| panic!("panic for the command {command}"));
        assert!(start.elapsed() < PATIENCE, "{:?} for the command {command}", start.elapsed());
        let last = reply.lines().last().unwrap_or_default();
        let (code, rest) = last.split_at_checked(4).unwrap_or_default();
        assert!(code.bytes().all(|c| c.is_ascii_digit()) && rest.starts_with(' '), "{command}: {last}");
        assert!(original.is_none() || !code.starts_with('9'), "{command}: {last}");
        if code.starts_with('9') {
            bad += 1
        } else {
            good += 1
        }
        lab.log();
    }
    assert!(good > 100 && bad > 100, "{good} good and {bad} bad ones");
}
