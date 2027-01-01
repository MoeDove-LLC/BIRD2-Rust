//! Table dumps and logs of messages, read back by a simple decoder.

use bird_core::bgpwatch::{BgpPeer, BgpState};
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_bgp::BGP;
use bird_proto_mrt::MRT;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("bird-mrt-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().into()
    }
    fn files(&self) -> Vec<String> {
        let names =
            std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }
    fn records(&self, name: &str) -> Vec<Record> {
        let data = std::fs::read(self.path(name)).unwrap();
        let mut rest = &data[..];
        let mut list = vec![];
        while !rest.is_empty() {
            let mut r = Reader(rest);
            let (time, ty, subtype, len) = (r.u32(), r.u16(), r.u16(), r.u32() as usize);
            list.push(Record { time, ty, subtype, body: r.take(len).to_vec() });
            rest = r.0;
        }
        list
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Record {
    time: u32,
    ty: u16,
    subtype: u16,
    body: Vec<u8>,
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().unwrap())
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
}
fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Text form of a record of a table dump.
fn text(r: &Record) -> String {
    assert_eq!(r.ty, 13);
    let mut b = Reader(&r.body);
    if r.subtype == 1 {
        let id = b.u32();
        let len = b.u16() as usize;
        let name = String::from_utf8(b.take(len).to_vec()).unwrap();
        let mut out = format!("peers {id:x} {name}");
        for _ in 0..b.u16() {
            let ty = b.u8();
            let (id, ip) = (b.u32(), hex(b.take(if ty & 1 != 0 { 16 } else { 4 })));
            out += &format!(" ({ty} {id} {ip} {})", b.u32());
        }
        assert!(b.0.is_empty());
        return out;
    }
    let mut out = format!("{} #{}", r.subtype, b.u32());
    let base = if r.subtype > 7 { r.subtype - 6 } else { r.subtype };
    if base == 6 {
        out += &format!(" {}/{}", b.u16(), b.u8());
    }
    if base == 6 && r.body[6] == 133 {
        let len = b.u8() as usize;
        out += &format!(" flow {}", hex(b.take(len)));
    } else {
        let len = b.u8();
        out += &format!(" {}/{len}", hex(b.take(len.div_ceil(8) as usize)));
    }
    for _ in 0..b.u16() {
        let (peer, time) = (b.u16(), b.u32());
        assert!(r.time.abs_diff(time) < 100, "wrong time of a route");
        let id = if r.subtype > 7 { format!(" id {}", b.u32()) } else { String::new() };
        let len = b.u16() as usize;
        out += &format!(" [peer {peer}{id} {}]", hex(b.take(len)));
    }
    assert!(b.0.is_empty(), "octets after the end");
    out
}
fn texts(d: &Dir, name: &str) -> Vec<String> {
    d.records(name).iter().map(text).collect()
}

fn lab() -> Lab {
    Lab::new(&[&MRT, &STATIC, &BGP])
}
const FAKE: &str = "(3 0 00000000000000000000000000000000 0)";
const NO_ATTRS: &str = "[peer 0 ]";
const ROUTES: &str = "router id 1.2.3.4;
    protocol static s4 { ipv4; route 10.0.0.0/9 blackhole; route 0.0.0.0/0 blackhole; }
    protocol static s6 { ipv6; route 2001:db8::/33 blackhole; }";

fn sorted(mut v: Vec<String>) -> Vec<String> {
    // Networks go in the order of a hash.
    v.iter_mut().for_each(|t| {
        *t = t.split_once(" #").map_or(t.clone(), |(a, b)| format!("{a} {}", b.split_once(' ').unwrap().1))
    });
    v[1..].sort();
    v
}

#[test]
fn command() {
    let d = Dir::new("command");
    let mut l = lab();
    l.configure(ROUTES);
    // Both default tables go to one file.
    let out = l.cli(&format!("mrt dump to \"{}\"", d.path("a")));
    assert_eq!(out, "0000 \n");
    let r = texts(&d, "a");
    assert_eq!(r.len(), 5);
    assert_eq!(r[0], format!("peers 1020304 master4 {FAKE}"));
    assert_eq!(r[3], format!("peers 1020304 master6 {FAKE}"));
    // Numbers of records go on, as they are in one file.
    assert_eq!(r[4], format!("4 #2 20010db800/33 {NO_ATTRS}"));
    let networks = sorted(r[..3].to_vec());
    assert_eq!(networks[1..], [format!("2 /0 {NO_ATTRS}"), format!("2 0a00/9 {NO_ATTRS}")]);

    let out = l.cli(&format!("mrt dump table \"m*4\" to \"{}\" where net.len = 9", d.path("%N-x")));
    assert_eq!(out, "0000 \n");
    assert_eq!(texts(&d, "master4-x")[1..], [format!("2 #0 0a00/9 {NO_ATTRS}")]);
    // Another dump is appended.
    l.cli(&format!("mrt dump to \"{}\" table master4", d.path("master4-x")));
    assert_eq!(texts(&d, "master4-x").len(), 5);
    assert_eq!(d.files(), ["a", "master4-x"]);
    l.cli(&format!("mrt dump table master4 always add path to \"{}\" filter {{ reject; }}", d.path("none")));
    assert_eq!(texts(&d, "none").len(), 1);
    l.cli(&format!("mrt dump table master6 always add path multicast to \"{}\"", d.path("mc")));
    assert_eq!(texts(&d, "mc")[1], "11 #0 20010db800/33 [peer 0 id 0 ]");
    // A name has precedence over a pattern, whatever the order is.
    for (i, tables) in ["table master6 table \"*4\"", "table \"*4\" table master6"].into_iter().enumerate() {
        l.cli(&format!("mrt dump {tables} to \"{}\"", d.path(&format!("both{i}"))));
        assert!(texts(&d, &format!("both{i}"))[0].contains("master6"), "{tables}");
    }
}

#[test]
fn errors_of_the_command() {
    let d = Dir::new("errors");
    let mut l = lab();
    l.configure(&format!("{ROUTES} roa4 table r4;"));
    assert_eq!(l.cli("mrt dump"), "9001 File not specified\n");
    let out = l.cli(&format!("mrt dump table r4 to \"{}\"", d.path("a")));
    assert_eq!(out, "9001 Table r4 cannot be dumped, MRT has no format for roa4 routes\n");
    let missing = d.path("no/such/%N");
    let out = l.cli(&format!("mrt dump to \"{missing}\""));
    let line = |t| {
        format!("Unable to open MRT file '{}': No such file or directory", d.path(&format!("no/such/{t}")))
    };
    assert_eq!(out, format!("8009-{}\n {}\n0000 \n", line("master4"), line("master6")));
    if std::path::Path::new("/dev/full").exists() {
        let out = l.cli("mrt dump to \"/dev/full\"");
        assert_eq!(out, "8009-Write to MRT file '/dev/full' failed: No space left on device\n0000 \n");
    }
    // Tables can be removed after a dump.
    l.configure("ipv4 table t; protocol static { ipv4 { table t; }; }");
    assert!(d.files().is_empty());
}

#[test]
fn attributes_and_identifiers() {
    let d = Dir::new("attributes");
    let mut l = lab();
    l.configure(
        "router id 1.2.3.4; ipv4 table a; ipv6 table b;
         protocol static s1 { ipv4 { table a; import filter {
            bgp_path = +empty+; bgp_path.prepend(65001); bgp_origin = ORIGIN_IGP; bgp_next_hop = 10.0.0.1; accept; }; };
            route 10.0.0.0/8 blackhole; }
         protocol static s2 { ipv4 { table a; import filter { bgp_next_hop = 2001:db8::1; accept; }; };
            route 11.0.0.0/8 blackhole; }
         protocol static s3 { ipv6 { table b; import filter { bgp_next_hop = 2001:db8::1; accept; }; };
            route 2001:db8::/32 blackhole; }",
    );
    l.cli(&format!("mrt dump table \"?\" to \"{}\"", d.path("%N")));
    let a = sorted(texts(&d, "a"));
    // ORIGIN, AS_PATH with a segment of one AS and NEXT_HOP
    assert_eq!(
        a[1],
        format!(
            "2 0a/8 [peer 0 {}]",
            ["400101", "00", "400206", "02010000fde9", "400304", "0a000001"].concat()
        )
    );
    let mp = "800e111020010db8000000000000000000000001";
    assert_eq!(a[2], format!("2 0b/8 [peer 0 {mp}]"));
    assert_eq!(texts(&d, "b")[1], format!("4 #2 20010db8/32 [peer 0 {mp}]"));
}

#[test]
fn generic_records() {
    let d = Dir::new("generic");
    let mut l = lab();
    l.configure(
        "vpn4 table v; flow4 table f; mpls domain m;
         protocol static s1 { vpn4 { table v; }; route 1:2 10.0.0.0/8 blackhole; }
         protocol static s2 { flow4 { table f; }; route flow4 { dst 10.0.0.0/8; proto = 6; }; }",
    );
    l.cli(&format!("mrt dump table v to \"{}\"", d.path("v")));
    l.cli(&format!("mrt dump table f to \"{}\"", d.path("f")));
    assert_eq!(texts(&d, "f")[1], format!("6 #0 1/133 flow 01080a038106 {NO_ATTRS}"));
    let v = texts(&d, "v");
    // A label is a part of these networks even if the route has none.
    assert_eq!(v[1], format!("6 #0 1/128 {}/96 {NO_ATTRS}", ["000001", "0000000100000002", "0a"].concat()));
}

#[test]
fn periodic_dump() {
    let d = Dir::new("periodic");
    let mut l = lab();
    let conf = |period, options: &str| {
        format!(
            "{ROUTES} protocol mrt m {{ table \"master*\"; filename \"{}\"; period {period}; {options} }}",
            d.path("%N")
        )
    };
    l.configure(&conf(100, ""));
    assert_eq!(l.state("m"), "up");
    assert!(d.files().is_empty());
    Lab::skip_time(Btime::secs(101));
    l.settle();
    assert_eq!(d.files(), ["master4", "master6"]);
    // Time which has passed counts for another period.
    l.configure(&conf(200, ""));
    let count = d.records("master4").len();
    Lab::skip_time(Btime::secs(50));
    l.settle();
    assert_eq!(d.records("master4").len(), count);
    l.configure(&conf(100, ""));
    Lab::skip_time(Btime::secs(60));
    l.settle();
    assert_eq!(d.records("master4").len(), 2 * count);

    l.configure(&conf(100, "dump on start;").replace(" m {", " n {"));
    assert_eq!(d.records("master4").len(), 3 * count);
}

fn routes(count: usize) -> String {
    (0..count).map(|i| format!("route 10.{}.{}.0/24 blackhole; ", i / 256, i % 256)).collect()
}

#[test]
fn large_table_and_shutdown() {
    let d = Dir::new("large");
    let mut l = lab();
    let conf = format!("router id 1.2.3.4; protocol static {{ ipv4; {} }}", routes(10000));
    let mrt = format!("protocol mrt m {{ filename \"{}\"; dump on start; }}", d.path("a"));
    l.configure(&(conf.clone() + "ipv6 table master6;"));
    l.configure(&(conf.clone() + &mrt));
    // The dump runs in parts and is finished even if the protocol is removed.
    l.configure(&conf);
    l.run_until("removal of the protocol", |core| core.find_proto("m").is_none());
    let r = d.records("a");
    assert_eq!(r.iter().filter(|r| r.subtype == 2).count(), 10000);
    assert_eq!(d.files(), ["a"]);
}

/// Two protocols write large tables to one file, which does not exist before.
#[test]
fn common_file() {
    let d = Dir::new("common");
    let mut l = lab();
    let list = routes(5000);
    let config = |t: &str| {
        let dump = format!("protocol mrt {{ table {t}; filename \"{}\"; dump on start; }}", d.path("a"));
        format!("ipv4 table {t}; protocol static {{ ipv4 {{ table {t}; }}; {list} }} {dump}\n")
    };
    l.configure(&(config("t1") + &config("t2")));
    let r = texts(&d, "a");
    let count = |name: &str| {
        let begin = r.iter().position(|t| t.starts_with("peers") && t.contains(name)).expect(name);
        r[begin + 1..].iter().take_while(|t| !t.starts_with("peers")).count()
    };
    assert_eq!((count("t1"), count("t2")), (5000, 5000), "{:?}", l.log_level(Level::Err));
    assert_eq!(d.files(), ["a"]);
}

#[test]
fn log_of_messages() {
    let d = Dir::new("log");
    let mut l = lab();
    let conf = |options: &str| {
        format!(
            "protocol static s4 {{ ipv4; }} protocol static x {{ ipv4; }}
             protocol mrt m {{ messages to \"{}\" {{ {options} }}; }}",
            d.path("log")
        )
    };
    l.configure(&conf("protocols \"s*\"; sent;"));
    let peer = BgpPeer {
        remote_ip: IpAddr::parse("10.0.0.2").unwrap(),
        local_ip: IpAddr::parse("10.0.0.1").unwrap(),
        remote_as: 65002,
        local_as: 65001,
        as4: true,
        ..BgpPeer::default()
    };
    let send = |l: &mut Lab, name| {
        let pid = l.core.find_proto(name).unwrap();
        l.core.bgp_message(pid, &peer, false, false, b"received");
        l.core.bgp_message(pid, &peer, true, true, b"sent");
        l.core.bgp_state_change(pid, &peer, BgpState::OpenConfirm, BgpState::Established);
        l.settle();
    };
    send(&mut l, "s4");
    send(&mut l, "x");
    let kinds = |d: &Dir| d.records("log").iter().map(|r| (r.ty, r.subtype)).collect::<Vec<_>>();
    assert_eq!(kinds(&d), [(17, 4), (17, 11), (17, 5)]);
    assert!(d.records("log")[0].body.ends_with(b"\x0a\0\0\x02\x0a\0\0\x01received"));
    // Only received messages by default, and the old form of time.
    l.configure(&conf("extended timestamp off; states off;"));
    std::fs::remove_file(d.path("log")).unwrap();
    send(&mut l, "x");
    assert_eq!(kinds(&d), [(16, 4)]);
    l.configure(&conf("received off; states;").replace("/log\"", "/log-%Y\""));
    send(&mut l, "x");
    assert_eq!(d.files().len(), 2);
    l.configure("protocol static x { ipv4; }");
    send(&mut l, "x");
    assert_eq!(kinds(&d).len(), 1);
}

#[test]
fn a_log_file_cannot_be_a_second_log_or_a_table_dump() {
    let d = Dir::new("streams");
    let mut l = lab();
    let global = format!("mrtdump \"{}\"; mrtdump protocols all; {ROUTES}", d.path("global"));
    l.configure(&global);
    std::fs::hard_link(d.path("global"), d.path("alias")).unwrap();
    let s4 = l.proto("s4").id;
    let send = |l: &mut Lab| {
        l.run(|core| core.bgp_message(s4, &BgpPeer::default(), false, false, b"received"));
        l.settle();
    };
    send(&mut l);
    assert_eq!(d.records("global").len(), 1);
    let cmd = format!("mrt dump table master4 to \"{}\"", d.path("alias"));
    assert!(l.cli(&cmd).contains("MRT writer already active"));
    let options = format!(
        "protocol mrt m {{ table master4; filename \"{}\"; dump on start;
        messages to \"{}\"; }}",
        d.path("alias"),
        d.path("alias")
    );
    l.configure(&format!("{global} {options}"));
    send(&mut l);
    let log = l.log_level(Level::Err);
    assert_eq!(log.iter().filter(|s| s.contains("MRT writer already active")).count(), 2, "{log:?}");
    assert_eq!(d.records("global").len(), 2);
    // Removing the global option must release the inode even with no further BGP messages.
    l.configure(ROUTES);
    assert_eq!(l.cli(&cmd), "0000 \n");
    assert_eq!(d.records("global").len(), 5);
}

fn start_dump(l: &mut Lab, d: &Dir, command: &str) -> UnixStream {
    use bird_core::conf::CliConfig;
    let path = d.path("ctl");
    let socket = CliConfig { name: path.clone(), restricted: false, uid: 0, gid: 0, mode: 0o660 };
    l.core.cli_init(socket).unwrap();
    let mut client = UnixStream::connect(path).unwrap();
    writeln!(client, "{command}").unwrap();
    client
}

#[test]
fn stalled_dump_releases_removed_tables_even_after_first_timeout() {
    use bird_core::conf::{CommitResult, Reconfig};

    for late in [false, true] {
        let d = Dir::new("stalled");
        let mut l = lab();
        let active =
            format!("ipv4 table stage2; protocol static {{ ipv4 {{ table stage2; }}; {} }}", routes(10000));
        let remaining = format!("{active} ipv4 table stage3;");
        l.configure(&format!("ipv4 table stage1; {remaining}"));
        let cmd = format!("mrt dump table \"stage*\" to \"{}\"", d.path("%N"));
        let _client = start_dump(&mut l, &d, &cmd);
        l.run_until("first table published", |_| std::path::Path::new(&d.path("stage1")).exists());
        let cli = l.core.cli.sessions[0].clone();
        let sock = cli.sock.get();
        assert_eq!(l.commit(&remaining, Reconfig::Hard), CommitResult::Done);
        assert_eq!(l.commit(&active, Reconfig::Hard), CommitResult::Progress);

        if late {
            Lab::skip_time(Btime::secs(11));
            l.core.run_once(Btime::ZERO);
            assert_eq!(cli.sock.get(), sock, "closed a connection with no pending replies");
            assert_eq!(l.core.config_status().0, CommitResult::Progress);
        }

        // Supply error replies on this session until the unread socket backs up.
        let errors =
            format!("Unable to open MRT file '{}': File name too long\n", "x".repeat(900)).repeat(128);
        let blocked = (0..64).any(|_| {
            cli.msg(-8009, format_args!("{errors}"));
            l.core.run_once(Btime::ZERO);
            !l.core.sk_tx_buffer_empty(sock)
        });
        assert!(blocked, "the reader never stalled");
        Lab::skip_time(Btime::secs(11));
        l.run_until("table released", |core| core.config_status().0 == CommitResult::Done);
        assert!(cli.sock.get().is_none());
        assert_eq!(d.files(), ["ctl", "stage1"]);
    }
}

fn add_large_entry(l: &mut Lab, id: u8, len: usize) {
    use bird_proto_bgp::attrs::{bgp_ea, BAF_OPTIONAL};

    let pid = l.proto("s4").id;
    let ch = l.proto("s4").channels[0];
    let net = NetAddr::ip4(Ip4::new(10, 0, 0, 0), 8);
    let src = l.core.rt_get_source(pid, id.into());
    let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole);
    a.eattrs.set_data(bgp_ea(200), BAF_OPTIONAL, EaType::Opaque, &vec![id; len - 4]);
    l.core.rte_update(ch, &net, Some(Rte::new(a, &src)), &src);
}

fn large_table() -> Lab {
    let mut l = lab();
    l.configure("protocol static s4 { ipv4; }");
    for id in 1..=20 {
        add_large_entry(&mut l, id, 65535);
    }
    l
}

#[test]
fn shutdown_finishes_a_cli_append_in_progress() {
    let d = Dir::new("shutdown");
    let mut l = large_table();
    let target = d.path("dump");
    let cmd = format!("mrt dump table master4 to \"{target}\"");
    assert_eq!(l.cli(&cmd), "0000 \n");
    let size = || std::fs::metadata(&target).unwrap().len();
    let initial = size();
    let count = d.records("dump").len();
    let _client = start_dump(&mut l, &d, &cmd);
    l.run_until("append started", |_| size() > initial);
    l.core.sysdep.shutdown_done = Some(Core::sysdep_shutdown_done);
    l.run(|core| core.order_shutdown(false));
    if !l.core.exit {
        l.run_until("shutdown", |core| core.exit);
    }
    l.run(Core::cli_shutdown);
    assert_eq!(size(), 2 * initial);
    assert_eq!(d.records("dump").len(), 2 * count);
    assert_eq!(d.files(), ["dump"]);
}

#[test]
fn long_rib_entries_split_and_oversized_attributes_abort_the_table() {
    let d = Dir::new("long-entries");
    let mut l = large_table();
    let cmd = format!("mrt dump table master4 always add path to \"{}\"", d.path("a"));
    assert_eq!(l.cli(&cmd), "0000 \n");
    let records = d.records("a");
    let mut ids = vec![];
    for (seq, record) in records[1..].iter().enumerate() {
        let mut b = Reader(&record.body);
        assert_eq!((record.subtype, b.u32(), b.u8(), b.u8()), (8, seq as u32, 8, 10));
        for _ in 0..b.u16() {
            b.take(10); // Peer, time, path identifier
            assert_eq!(b.u16(), 65535);
            ids.push(b.take(65535)[4]);
        }
        assert!(b.0.is_empty());
    }
    ids.sort_unstable();
    assert_eq!(ids, (1..=20).collect::<Vec<_>>());
    let before = std::fs::read(d.path("a")).unwrap();
    add_large_entry(&mut l, 21, 65536);
    assert!(l.cli(&cmd).contains("Attribute list too long"));
    assert!(std::fs::read(d.path("a")).unwrap() == before);
    assert!(records.len() > 2, "expected multiple RIB records");
}
