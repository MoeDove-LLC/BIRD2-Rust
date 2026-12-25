use crate::config::{Lifetime, Preference, PrefixFlags};
use crate::packet::*;
use crate::{Radv, RADV};
use bird_core::prelude::*;
use bird_core::sys::sock::{self, Endpoint, IfRef, SockKind, SockSpec};
use bird_core::sys::testns::cmd;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::os::fd::{AsFd, OwnedFd};

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn net(s: &str) -> NetAddr {
    let (a, len) = s.split_once('/').unwrap();
    NetAddr::Ip6 { prefix: ip(a).to_ip6(), pxlen: len.parse().unwrap() }
}

/// Text of a packet: the header and then options.
fn decode(p: &[u8]) -> Vec<String> {
    let (u16_at, u32_at) = (
        |p: &[u8], i: usize| u16::from_be_bytes([p[i], p[i + 1]]),
        |p: &[u8], i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]),
    );
    let addr = |p: &[u8]| {
        let mut b = [0; 16];
        b[..p.len()].copy_from_slice(p);
        IpAddr::from_octets(b)
    };
    assert_eq!((p[0], p[1]), (134, 0));
    let mut out = vec![format!(
        "hops {} flags {:02x} lifetime {} reachable {} retrans {}",
        p[4],
        p[5],
        u16_at(p, 6),
        u32_at(p, 8),
        u32_at(p, 12)
    )];
    let mut rest = &p[16..];
    while !rest.is_empty() {
        let (o, next) = rest.split_at(rest[1] as usize * 8);
        rest = next;
        out.push(match o[0] {
            3 => {
                assert_eq!(&o[12..16], [0; 4]);
                format!("prefix {}/{} {:02x} {} {}", addr(&o[16..]), o[2], o[3], u32_at(o, 4), u32_at(o, 8))
            }
            5 => format!("mtu {}", u32_at(o, 4)),
            24 => format!("route {}/{} {:02x} {}", addr(&o[8..]), o[2], o[3], u32_at(o, 4)),
            25 => {
                let list: Vec<_> = o[8..].chunks(16).map(|a| addr(a).to_string()).collect();
                format!("rdnss {} {}", u32_at(o, 4), list.join(" "))
            }
            31 => {
                let text = String::from_utf8_lossy(&o[8..]).escape_debug().to_string();
                format!("dnssl {} {text}", u32_at(o, 4))
            }
            ty => format!("option {ty} {:02x?}", &o[2..]),
        });
    }
    out
}

fn header(lifetime: u16) -> Header {
    Header {
        hop_limit: 64,
        managed: true,
        other_config: false,
        preference: Preference::High,
        lifetime,
        reachable_time: 0x01020304,
        retrans_timer: 5,
    }
}

#[test]
fn octets_of_options() {
    let mut a = Advertisement::new(&header(0x0708), 1500, 1);
    a.mtu(1400).unwrap();
    let flags = PrefixFlags { onlink: true, autonomous: false, pd_preferred: true };
    a.prefix(&net("2001:db8::/56"), flags, 0x100, 0x80).unwrap();
    a.route(&net("::/0"), Preference::Medium, 1).unwrap();
    a.route(&net("2001:db8:1::/48"), Preference::Low, 2).unwrap();
    a.route(&net("2001:db8::1/128"), Preference::High, u32::MAX).unwrap();
    a.rdnss(7, &[ip("2001:db8::53").to_ip6()]).unwrap();
    a.dnssl(8, &[&encode_domain("a.bc").unwrap()]).unwrap();
    a.custom(38, &[1, 2, 3, 4, 5, 6, 7]).unwrap();
    let mut expected = vec![134, 0, 0, 0, 64, 0x88, 7, 8, 1, 2, 3, 4, 0, 0, 0, 5];
    expected.extend([5, 1, 0, 0, 0, 0, 5, 0x78]);
    expected.extend([3, 4, 56, 0x90, 0, 0, 1, 0, 0, 0, 0, 0x80, 0, 0, 0, 0]);
    expected.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend([24, 1, 0, 0, 0, 0, 0, 1]);
    expected.extend([24, 2, 48, 0x18, 0, 0, 0, 2, 0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0]);
    expected
        .extend([24, 3, 128, 8, 255, 255, 255, 255, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend([25, 3, 0, 0, 0, 0, 0, 7, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
    expected.extend([31, 2, 0, 0, 0, 0, 0, 8, 1, b'a', 2, b'b', b'c', 0, 0, 0]);
    expected.extend([38, 2, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(a.into_packets(), [expected]);
    // There is no preference of a router which is not a default one.
    let p = Advertisement::new(&header(0), 1500, 1).into_packets();
    assert_eq!(p[0][5], 0x80);
}

#[test]
fn many_options() {
    let n = net("2001:db8:1::/64");
    let mut a = Advertisement::new(&header(9), 1500, 3);
    // 90 routes fit into a packet after the header.
    for _ in 0..270 {
        a.route(&n, Preference::Medium, 5).unwrap();
    }
    assert_eq!(a.route(&n, Preference::Medium, 5), Err(TooMuch));
    let p = a.into_packets();
    let lens: Vec<_> = p.iter().map(|p| p.len()).collect();
    assert_eq!(lens, [1456; 3]);
    assert!(p.iter().all(|x| x[..16] == p[0][..16] && decode(x).len() == 91));

    // The smallest MTU of a link holds also when the interface claims less.
    let mut a = Advertisement::new(&header(9), 100, 9);
    let servers: Vec<_> = (0..200).map(|i| Ip6::build(0x20010db8, 0, 0, i)).collect();
    a.rdnss(7, &servers).unwrap();
    let domains: Vec<_> =
        (0..100).map(|i| encode_domain(&format!("domain-{i:03}.example")).unwrap()).collect();
    a.dnssl(8, &domains.iter().map(|d| &d[..]).collect::<Vec<_>>()).unwrap();
    let p = a.into_packets();
    assert!(p.iter().all(|p| p.len() <= 1240), "{p:?}");
    let all: Vec<_> = p.iter().flat_map(|p| decode(p)).collect();
    let found =
        |what: &str| all.iter().filter(|o| o.starts_with(what)).cloned().collect::<Vec<_>>().join(" ");
    let rdnss = found("rdnss 7");
    assert!(servers.iter().all(|s| rdnss.contains(&IpAddr(*s).to_string())));
    let dnssl = found("dnssl 8");
    assert!((0..100).all(|i| dnssl.contains(&format!("domain-{i:03}"))));

    // Jumbo frames do not make options longer than possible.
    let mut a = Advertisement::new(&header(9), 65535, 1);
    a.rdnss(7, &servers).unwrap();
    a.custom(1, &[1; MAX_CUSTOM_LEN]).unwrap();
    assert_eq!(a.custom(1, &[1; MAX_CUSTOM_LEN + 1]), Err(TooMuch));
    let p = decode(&a.into_packets()[0]);
    assert_eq!(p[1..3].iter().map(|o| o.split(' ').count() - 2).collect::<Vec<_>>(), [127, 73]);
    // Some virtual interfaces have a higher MTU than a packet may use.
    let mut a = Advertisement::new(&header(9), 100_000, 2);
    (0..5000).for_each(|_| a.route(&n, Preference::Medium, 5).unwrap());
    let p = a.into_packets();
    assert!(p.len() == 2 && p.iter().all(|p| p.len() <= 65495));
}

#[test]
fn domains() {
    let good = |s: &str, out: &str| assert_eq!(encode_domain(s).as_deref(), Some(out.as_bytes()), "{s}");
    good("a", "\x01a\0");
    good("example.com", "\x07example\x03com\0");
    good("example.com.", "\x07example\x03com\0");
    let label = "x".repeat(63);
    assert!(encode_domain(&label).is_some());
    for bad in ["", ".", "..", "a..b", ".a", "a..", &"x".repeat(64), &format!("{label}.a.{}", "x".repeat(64))]
    {
        assert_eq!(encode_domain(bad), None, "{bad}");
    }
    // The longest name has 255 octets with lengths.
    let long = |last: usize| [&label[..], &label, &label, &"y".repeat(last)].join(".");
    assert_eq!(encode_domain(&long(61)).unwrap().len(), 255);
    assert_eq!(encode_domain(&long(62)), None);
}

#[test]
fn received_messages() {
    let (ll, global) = (ip("fe80::1"), ip("2001:db8::1"));
    let rs = |options: &[u8]| [&[133, 0, 0, 0, 0, 0, 0, 0][..], options].concat();
    let ra = |options: &[u8]| [&[134, 0, 0, 0, 64, 0, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0][..], options].concat();
    let source = [1, 1, 2, 0, 0, 0, 0, 1];
    let good = |p: &[u8], from, m| assert_eq!(parse(p, from, 255), Some(Ok(m)));
    good(&rs(&[]), ll, Message::Solicitation);
    good(&rs(&source), global, Message::Solicitation);
    good(&rs(&[]), IpAddr::NONE, Message::Solicitation);
    good(&ra(&[]), ll, Message::Advertisement { lifetime: 0x708 });
    good(&ra(&[&source[..], &[77, 2], &[0; 14]].concat()), ll, Message::Advertisement { lifetime: 0x708 });
    for p in [&[][..], &[135, 0, 0, 0, 0, 0, 0, 0], &[128]] {
        assert_eq!(parse(p, ll, 255), None);
    }

    let bad = |p: &[u8], from, ttl, what: &str, val: u32| {
        assert_eq!(parse(p, from, ttl), Some(Err((&*String::from(what).leak(), val))));
    };
    bad(&rs(&[]), ll, 254, "wrong hop limit", 254);
    bad(&ra(&[]), ll, -1, "wrong hop limit", 0);
    bad(&rs(&[])[..7], ll, 255, "too short", 7);
    bad(&ra(&[])[..15], ll, 255, "too short", 15);
    let mut p = ra(&[]);
    p[1] = 1;
    bad(&p, ll, 255, "wrong code", 1);
    bad(&ra(&[]), global, 255, "source is not a link-local address", 0);
    bad(&ra(&[]), IpAddr::NONE, 255, "source is not a link-local address", 0);
    bad(&rs(&source), IpAddr::NONE, 255, "source link-layer address without an address", 1);
    for options in [&[5, 0, 0, 0, 0, 0, 0, 0][..], &[5, 2, 0, 0, 0, 0, 0, 0], &[5], &[5, 1, 0]] {
        bad(&ra(options), ll, 255, "invalid length of an option", 5);
        bad(&rs(options), ll, 255, "invalid length of an option", 5);
    }
}

/// Damaged packets are refused or accepted, but never do any harm.
#[test]
fn random_messages() {
    let mut a = Advertisement::new(&header(9), 1500, 1);
    a.mtu(1500).unwrap();
    a.custom(38, &[1; 30]).unwrap();
    a.route(&net("2001:db8::/48"), Preference::Low, 3).unwrap();
    let good = a.into_packets().remove(0);
    let from = ip("fe80::1");
    assert_eq!(parse(&good, from, 255), Some(Ok(Message::Advertisement { lifetime: 9 })));
    let random = |n: usize| bird_core::sys::random::random_upto(n as u64 - 1) as usize;
    let mut accepted = 0;
    for _ in 0..20_000 {
        let mut p = good.clone();
        for _ in 0..=random(3) {
            let i = random(p.len());
            p[i] = random(256) as u8;
        }
        p.truncate(1 + random(p.len()));
        accepted += u32::from(matches!(parse(&p, from, 255), Some(Ok(_))));
    }
    assert!((10..19_000).contains(&accepted), "{accepted}");
}

// The whole protocol

/// Interfaces `v0` and `v1` connected by a wire. The first one belongs to the
/// tested router, a neighbor uses the other one.
fn wire() {
    // The kernel would send solicitations of its own.
    std::fs::write("/proc/sys/net/ipv6/conf/default/router_solicitations", "0").unwrap();
    cmd("ip link add v0 type veth peer v1");
    for (i, a) in [("v0", "fe80::1/64"), ("v1", "fe80::2/64"), ("v0", "2001:db8:1::1/64")] {
        cmd(&format!("ip addr add {a} dev {i} nodad"));
    }
    cmd("ip link set v0 up");
    cmd("ip link set v1 up");
}
fn index(iface: &str) -> u32 {
    cmd(&format!("ip -o link show {iface}")).split(':').next().unwrap().parse().unwrap()
}
fn router() -> Lab {
    let mut lab = Lab::new(&[&RADV, &STATIC]);
    lab.iface("v0", index("v0"), &["fe80::1/64", "2001:db8:1::1/64"]);
    lab
}
/// Contents of the advertisement which would be sent now.
fn contents(lab: &mut Lab) -> Vec<String> {
    let pid = lab.proto("radv1").id;
    let packets = lab.run(|core| {
        core.with_proto(pid, |p: &mut Radv, core| {
            let id = p.iface_order[0];
            p.current_ra(core, id)
        })
    });
    packets.unwrap().iter().flat_map(|p| decode(p)).collect()
}

struct Host {
    fd: OwnedFd,
}
/// Received packet.
struct Packet {
    to: IpAddr,
    text: Vec<String>,
}

impl Host {
    fn new() -> Host {
        let mut s = SockSpec::new(SockKind::Ip(58), Af::Ip6);
        s.iface = Some(IfRef { name: "v1".into(), index: index("v1") });
        s.saddr = ip("fe80::2");
        s.ttl = Some(255);
        s.flags = SkFlags::LADDR_RX;
        let fd = sock::open(&mut s).unwrap().fd;
        sock::set_icmp6_filter(fd.as_fd(), &[134]).unwrap();
        sock::setup_multicast(fd.as_fd(), Af::Ip6, index("v1"), 255).unwrap();
        // Several hosts may be simulated, so a socket has no address of its own.
        Host { fd }
    }
    fn send(&self, from: &str, to: &str, data: &[u8]) {
        let i = index("v1");
        let from = Endpoint { addr: ip(from), port: 0, scope: i };
        sock::send_datagram(
            self.fd.as_fd(),
            Af::Ip6,
            data,
            &Endpoint { addr: ip(to), port: 58, scope: i },
            Some(from),
        )
        .unwrap();
    }
    fn solicit(&self, from: &str) {
        self.send(from, "ff02::2", &[133, 0, 0, 0, 0, 0, 0, 0]);
    }
    /// Wait for an advertisement.
    fn receive(&self, lab: &mut Lab) -> Packet {
        let mut buf = [0; 2000];
        for _ in 0..2000 {
            if let Ok((n, info)) = sock::recv_datagram(self.fd.as_fd(), &mut buf) {
                assert_eq!(info.faddr, ip("fe80::1"));
                return Packet { to: info.laddr, text: decode(&buf[..n]) };
            }
            lab.wait(Btime::millis(5));
        }
        panic!("no advertisement: {}", lab.cli("show radv interfaces"));
    }
    fn expect_nothing(&self) {
        assert!(sock::recv_datagram(self.fd.as_fd(), &mut [0; 2000]).is_err());
    }
}

/// Header with default values and the prefix of the interface.
const HEADER: &str = "hops 64 flags 00 lifetime 1800 reachable 0 retrans 0";
const PREFIX: &str = "prefix 2001:db8:1::/64 c0 86400 14400";

const ROUTES: &str = "protocol static s { ipv6; route ::/0 unreachable; route 2001:db8:5::/48 unreachable;
    route 2001:db8:6::/48 unreachable { ra_preference = RA_PREF_HIGH; ra_lifetime = 77; }; }";

fn routes(lab: &mut Lab) -> Vec<String> {
    lab.settle();
    contents(lab).into_iter().filter(|l| l.starts_with("route")).collect()
}

bird_core::sys::netns_tests! {
    fn packets_on_the_wire() {
        wire();
        let (mut lab, host) = (router(), Host::new());
        lab.configure("protocol radv { interface \"v*\" {
              min ra interval 3; max ra interval 4; min delay 1;
              managed; other config; link mtu 1400; reachable time 300; retrans timer 400; current hop limit 7;
              default lifetime 9000; default preference low;
              prefix 2001:db8:1::/48 { onlink off; pd preferred; valid lifetime 50; preferred lifetime 40; };
              rdnss { ns 2001:db8::53; ns 2001:db8::54; lifetime mult 10; }; rdnss 2001:db8::55;
              dnssl \"example.com.\"; dnssl \"a.b\"; custom option type 38 value hex:01:02:03; };
            rdnss { lifetime 5; ns 2001:db8::1; }; custom option type 39 value hex:; }");
        let p = host.receive(&mut lab);
        assert_eq!(p.to, ip("ff02::1"));
        assert_eq!(p.text, [
            "hops 7 flags d8 lifetime 9000 reachable 300 retrans 400",
            "mtu 1400",
            "prefix 2001:db8:1::/64 50 50 40",
            "rdnss 5 2001:db8::1",
            "rdnss 40 2001:db8::53 2001:db8::54",
            "rdnss 12 2001:db8::55",
            "dnssl 12 \\u{7}example\\u{3}com\\0\\u{1}a\\u{1}b\\0\\0\\0\\0\\0\\0\\0",
            "option 39 [00, 00, 00, 00, 00, 00]",
            "option 38 [01, 02, 03, 00, 00, 00]",
        ]);
        let out = lab.cli("show radv interfaces");
        let row = out.lines().find(|l| l.contains("v0")).unwrap();
        assert!(row.starts_with(" v0             9000  "), "{out}");
        assert_eq!(lab.cli("show radv interfaces \"x*\"").lines().count(), 3);

        // The last one is sent before the socket is closed.
        lab.configure("protocol radv { interface \"x*\"; }");
        assert_eq!(host.receive(&mut lab).text[0], "hops 7 flags c0 lifetime 0 reachable 300 retrans 400");
        lab.configure("protocol radv { interface \"v*\"; }");
        assert_eq!(host.receive(&mut lab).text, [HEADER, PREFIX]);
        lab.command("disable radv1");
        assert_eq!(host.receive(&mut lab).text[0], HEADER.replace("1800", "0"));
        host.expect_nothing();
        assert_eq!(lab.state("radv1"), "down");
    }

    fn answers_for_all() {
        wire();
        let (mut lab, host) = (router(), Host::new());
        lab.configure("protocol radv { debug { packets }; interface \"v0\" { min delay 1; }; }");
        host.receive(&mut lab);
        let pid = lab.proto("radv1").id;
        let iface = |lab: &Lab| {
            let i = lab.core.proto_ref::<Radv>(pid).unwrap().ifaces.iter().next().unwrap().1;
            (i.last.unwrap(), i.timer)
        };
        let first = iface(&lab).0;
        lab.log();
        // Many hosts get a common answer, not sooner than in a second.
        (0..20).for_each(|_| host.solicit("fe80::2"));
        assert_eq!(host.receive(&mut lab).to, ip("ff02::1"));
        let time = iface(&lab).0 - first;
        assert!((Btime::secs(1)..Btime::secs(8)).contains(&time), "{time}");
        let log = lab.log();
        let count = |what: &str| log.iter().filter(|l| l.contains(what)).count();
        assert_eq!((count("Received RS from fe80::2"), count("Sending RA via v0")), (20, 1));
        // The first three of them are not more than 16 s apart.
        let next = |lab: &mut Lab| lab.core.timer_remains(iface(lab).1);
        assert!((Btime::secs(8)..=Btime::secs(16)).contains(&next(&mut lab)));
        host.solicit("fe80::2");
        host.receive(&mut lab);
        assert!((Btime::secs(8)..=Btime::secs(16)).contains(&next(&mut lab)));
        host.solicit("fe80::2");
        host.receive(&mut lab);
        assert!((Btime::secs(190)..=Btime::secs(600)).contains(&next(&mut lab)));
    }

    fn answers_by_unicast() {
        wire();
        cmd("ip addr add fe80::3/64 dev v1 nodad");
        let (mut lab, host) = (router(), Host::new());
        lab.configure("protocol radv { interface \"v0\" { solicited ra unicast; min delay 1000; }; }");
        assert_eq!(host.receive(&mut lab).to, ip("ff02::1"));
        for from in ["fe80::2", "fe80::3", "fe80::2"] {
            host.solicit(from);
        }
        let mut hosts = [host.receive(&mut lab), host.receive(&mut lab)].map(|p| p.to);
        hosts.sort();
        assert_eq!(hosts, [ip("fe80::2"), ip("fe80::3")]);
        lab.wait(Btime::millis(600));
        host.expect_nothing();
        // A flood is not answered, not even one from many addresses.
        lab.log();
        lab.command("debug radv1 { packets }");
        for i in 0x100..0x140 {
            cmd(&format!("ip addr add fe80::{i:x}/64 dev v1 nodad"));
        }
        (0x100..0x140).for_each(|i| host.solicit(&format!("fe80::{i:x}")));
        lab.wait(Btime::millis(600));
        let log = lab.log();
        let count = |what: &str| log.iter().filter(|l| l.contains(what)).count();
        assert_eq!(count("Received RS from"), 64);
        let sent = count("Sending RA to fe80::");
        assert!((5..=20).contains(&sent), "{sent}");
    }

    fn bad_packets() {
        wire();
        let (mut lab, host) = (router(), Host::new());
        lab.configure("neighbor table nt;
            protocol radv { neighbors { table nt; }; interface \"v0\" { router discovery; }; }");
        host.receive(&mut lab);
        lab.log();
        host.send("fe80::2", "ff02::2", &[133, 1, 0, 0, 0, 0, 0, 0]);
        host.send("fe80::2", "ff02::1", &[134, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        cmd("ip addr add 2001:db8:1::2/64 dev v1 nodad");
        host.send("2001:db8:1::2", "ff02::1", &[134, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
        lab.wait(Btime::millis(100));
        assert_eq!(lab.log_level(bird_core::log::Level::Remote), [
            "radv1: Bad RS packet from fe80::2 via v0 - wrong code (1)",
            "radv1: Bad RA packet from fe80::2 via v0 - invalid length of an option (1)",
            "radv1: Bad RA packet from 2001:db8:1::2 via v0 - source is not a link-local address (0)",
        ]);
        assert_eq!(lab.routes("nt"), Vec::<String>::new());
    }

    fn router_discovery() {
        wire();
        let (mut lab, host) = (router(), Host::new());
        let conf = |discovery: &str, import: &str| format!("neighbor table nt;
            protocol radv {{ neighbors {{ table nt; import {import}; }};
              interface \"v0\" {{ router discovery {discovery}; }}; }}");
        lab.configure(&conf("on", "all"));
        host.receive(&mut lab);
        let advertise = |lab: &mut Lab, from: &str, lifetime: u8| {
            host.send(from, "ff02::1", &[134, 0, 0, 0, 0, 0, 0, lifetime, 0, 0, 0, 0, 0, 0, 0, 0]);
            lab.wait(Btime::millis(30));
        };
        let names = |lab: &Lab| {
            lab.routes("nt").iter().map(|r| r.split('%').next().unwrap().to_string()).collect::<Vec<_>>()
        };
        cmd("ip addr add fe80::3/64 dev v1 nodad");
        advertise(&mut lab, "fe80::2", 200);
        advertise(&mut lab, "fe80::3", 2);
        assert_eq!(names(&lab), ["fe80::2", "fe80::3"]);
        let out = lab.cli("show route table nt all");
        assert!(out.contains("RAdv.lifetime: 200") && out.contains("RAdv.lifetime: 2\n"), "{out}");
        // The same advertisement again is no change.
        let changes = |lab: &Lab| lab.core.channels[lab.proto("radv1").channels[1]].stats.imp_updates_accepted;
        let before = changes(&lab);
        advertise(&mut lab, "fe80::2", 200);
        assert_eq!(changes(&lab), before);
        cmd("ip addr add fe80::4/64 dev v1 nodad");
        advertise(&mut lab, "fe80::4", 3);
        lab.run_until("expirations", |core| {
            core.tables.iter().any(|(_, t)| &*t.name == "nt" && t.fib.len() == 1)
        });
        assert_eq!(names(&lab), ["fe80::2"]);
        lab.configure(&conf("on", "none"));
        assert_eq!(names(&lab), Vec::<String>::new());
        lab.configure(&conf("on", "all"));
        assert_eq!(names(&lab), ["fe80::2"]);

        // Its own decision, loss of the link, and the end of discovery.
        advertise(&mut lab, "fe80::2", 0);
        assert_eq!(names(&lab), Vec::<String>::new());
        advertise(&mut lab, "fe80::2", 200);
        assert_eq!(names(&lab), ["fe80::2"]);
        let addrs = ["fe80::1/64", "2001:db8:1::1/64"];
        lab.iface_flags("v0", index("v0"), IfFlags::ADMIN_UP | IfFlags::MULTICAST, &addrs);
        assert_eq!(names(&lab), Vec::<String>::new());
        lab.iface("v0", index("v0"), &addrs);
        advertise(&mut lab, "fe80::2", 200);
        assert_eq!(names(&lab), ["fe80::2"]);
        lab.configure(&conf("off", "all"));
        assert_eq!(names(&lab), Vec::<String>::new());
        advertise(&mut lab, "fe80::2", 200);
        assert_eq!(names(&lab), Vec::<String>::new());
    }

    fn prefixes_of_the_interface() {
        wire();
        let mut lab = router();
        lab.configure(
            "protocol radv { debug { events };
               interface \"v0\" { max ra interval 4; prefix linger time 4;
                 prefix 2001:db8:2::/48 { autonomous off; }; prefix 2001:db8:3::/64 { skip; }; };
               prefix 2001:db8::/32 { onlink off; valid lifetime 9 sensitive; preferred lifetime 8 sensitive; };
               trigger ::/0; }",
        );
        let head = "hops 64 flags 00 lifetime 0 reachable 0 retrans 0";
        let other = "prefix 2001:db8:1::/64 40 0 0";
        assert_eq!(contents(&mut lab), [head, other]);
        let set = |lab: &mut Lab, addrs: &[&str]| {
            lab.iface("v0", index("v0"), &[&["fe80::1/64", "10.0.0.1/24", "2001:db8:1::1/64"], addrs].concat());
            contents(lab)[2..].to_vec()
        };
        let second = "prefix 2001:db8:2:5::/64 80 86400 14400";
        assert_eq!(set(&mut lab, &["2001:db8:2:5::1/64", "2001:db8:2:5::2/64", "2001:db8:3::1/64"]), [second]);
        // It is advertised for some time after it disappears, with its flags.
        assert_eq!(set(&mut lab, &[]), ["prefix 2001:db8:2:5::/64 80 0 0"]);
        assert_eq!(set(&mut lab, &["2001:db8:2:5::1/64"]), [second]);
        let log = lab.log();
        let texts: Vec<_> = log.iter().filter(|l| l.contains("prefix")).collect();
        let line = |what: &str| format!("radv1: {what} prefix 2001:db8:2:5::/64 on v0");
        let first = "radv1: Adding new prefix 2001:db8:1::/64 on v0".to_string();
        assert_eq!(texts, [&first, &line("Adding new"), &line("Invalidating")]);
        set(&mut lab, &[]);
        lab.wait(Btime::millis(4100));
        assert_eq!(contents(&mut lab), [head, other]);
        let pid = lab.proto("radv1").id;
        lab.run_until("removal of the prefix", |core| {
            core.proto_ref::<Radv>(pid).is_some_and(|p| p.ifaces.iter().all(|(_, i)| i.prefixes.len() == 1))
        });
    }

    fn propagated_routes() {
        wire();
        let mut lab = router();
        let conf = |proto: &str, iface: &str| {
            format!(
                "{ROUTES} protocol radv {{ ipv6 {{ export all; }}; {proto}
                   interface \"v0\" {{ max ra interval 100; {iface} }}; }}"
            )
        };
        let on = "propagate routes;";
        lab.configure(&conf(on, ""));
        let (default, five, six) = ("route ::/0 00 300", "route 2001:db8:5::/48 00 300", "route 2001:db8:6::/48 08 77");
        assert_eq!(routes(&mut lab), [default, five, six]);
        lab.configure(&conf(on, "route lifetime 200; route preference low;"));
        let changed = ["route ::/0 18 200", "route 2001:db8:5::/48 18 200", six];
        assert_eq!(routes(&mut lab), changed);

        // A trigger is not advertised, also when it was before.
        lab.configure(&conf("propagate routes; trigger ::/0;", ""));
        assert_eq!(routes(&mut lab), ["route ::/0 00 0", five, six]);
        // The old one is advertised after a change.
        lab.configure(&conf("propagate routes; trigger 2001:db8:5::/48;", ""));
        assert_eq!(routes(&mut lab), [default, "route 2001:db8:5::/48 00 0", six]);
        lab.configure(&conf(on, ""));
        assert_eq!(routes(&mut lab), [default, five, six]);

        lab.command("disable s");
        assert_eq!(routes(&mut lab), ["route ::/0 00 0", "route 2001:db8:5::/48 00 0", "route 2001:db8:6::/48 08 0"]);
        lab.command("enable s");
        assert_eq!(routes(&mut lab), [default, five, six]);
        // Hosts are told when the option is turned off.
        lab.configure(&conf("", ""));
        assert_eq!(routes(&mut lab), ["route ::/0 00 0", "route 2001:db8:5::/48 00 0", "route 2001:db8:6::/48 08 0"]);
        lab.command("restart s");
        assert_eq!(routes(&mut lab).len(), 3);
        lab.configure(&conf("", "route linger time 0;"));
        assert_eq!(routes(&mut lab), Vec::<String>::new());
        lab.configure(&conf(on, ""));
        assert_eq!(routes(&mut lab), [default, five, six]);
    }

    fn invalid_preference() {
        wire();
        let mut lab = router();
        lab.configure(&format!(
            "{ROUTES} filter f {{ if net != ::/0 then reject; ra_lifetime = 5; accept; }}
             protocol radv {{ ipv6 {{ export filter f; }}; propagate routes; interface \"v0\"; }}"
        ));
        assert_eq!(routes(&mut lab), ["route ::/0 00 5"]);
        let pid = lab.proto("radv1").id;
        let n = net("2001:db8:9::/48");
        lab.log();
        lab.run(|core| {
            let src = core.protos[pid].main_source.clone().unwrap();
            let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unreachable);
            a.eattrs.set_int(crate::EA_PREFERENCE, 0, EaType::Int, 0x10);
            core.with_proto(pid, |p: &mut Radv, core| p.update_route(core, &n, &Rte::new(a, &src)));
        });
        assert_eq!(lab.log(), ["radv1: Invalid ra_preference value 16 on route 2001:db8:9::/48"]);
        assert_eq!(routes(&mut lab)[1], "route 2001:db8:9::/48 00 0");
    }

    fn trigger() {
        wire();
        let mut lab = router();
        let conf = |routes: &str, trigger: &str| {
            format!(
                "protocol static s {{ ipv6; {routes} }}
                 protocol radv {{ ipv6 {{ export all; }}; trigger {trigger}; propagate routes; debug {{ events }};
                   interface \"v0\" {{ route lifetime 1800 sensitive; }}; }}"
            )
        };
        let first = "route 2001:db8:5::/48 unreachable;";
        let status = |lab: &mut Lab| lab.cli("show protocols radv1").contains("Suppressed");
        lab.configure(&conf("route ::/0 unreachable;", "2001:db8:5::/48"));
        assert!(status(&mut lab));
        assert_eq!(contents(&mut lab), [&HEADER.replace("1800", "0"), PREFIX, "route ::/0 00 0"]);
        lab.log();
        let both = format!("route ::/0 unreachable; {first}");
        lab.configure(&conf(&both, "2001:db8:5::/48"));
        assert!(lab.log().contains(&"radv1: Triggered".to_string()));
        assert!(!status(&mut lab));
        assert_eq!(contents(&mut lab), [HEADER, PREFIX, "route ::/0 00 1800"]);

        // A new trigger which exists already, and then disappears.
        lab.configure(&conf(&both, "::/0"));
        assert!(!status(&mut lab));
        lab.log();
        lab.configure(&conf(first, "::/0"));
        assert!(lab.log().contains(&"radv1: Suppressed".to_string()));
        assert!(status(&mut lab));
        lab.configure(&conf(first, "2001:db8:7::/48"));
        assert!(status(&mut lab));
        // A protocol which is down is not suppressed.
        lab.command("disable radv1");
        assert!(!status(&mut lab));
    }

    /// The table of neighbors contains no routes which could be advertised.
    fn exports_to_neighbor_channel() {
        wire();
        let mut lab = router();
        lab.configure(&format!(
            "neighbor table nt; {ROUTES}
             protocol radv r2 {{ ipv6 {{ export none; }}; neighbors {{ table nt; export all; }}; propagate routes;
               interface \"none\"; }}
             protocol radv {{ ipv6 {{ export none; }}; neighbors {{ table nt; export all; }}; propagate routes;
               interface \"v0\"; }}"
        ));
        let (id, ch) = (lab.proto("r2").id, lab.proto("r2").channels[1]);
        lab.run(|core| {
            let src = core.protos[id].main_source.clone().unwrap();
            let n = NetAddr::Neighbor { addr: ip("fe80::9"), ifindex: 7 };
            let a = Rta::new(Rts::Radv, Scope::Universe, Rtd::None);
            core.rte_update(ch, &n, Some(Rte::new(a, &src)), &src);
        });
        lab.settle();
        assert_eq!(lab.routes("nt").len(), 1);
        assert_eq!(contents(&mut lab), [HEADER, PREFIX]);
    }

    fn templates() {
        wire();
        let mut lab = router();
        lab.configure(
            "template radv t { interface \"v0\" { managed; }; rdnss 2001:db8::1; prefix 2001:db8:1::/64 { skip; }; }
             protocol radv from t { interface \"v0\" { min ra interval 3; }; rdnss 2001:db8::2; }",
        );
        assert_eq!(contents(&mut lab), [HEADER, "rdnss 1800 2001:db8::1 2001:db8::2"]);
    }

    fn too_many_routes() {
        wire();
        let mut lab = router();
        lab.configure(&format!("{ROUTES} protocol radv {{ ipv6 {{ export none; }}; propagate routes; interface \"v0\"; }}"));
        let pid = lab.proto("radv1").id;
        let count = 6000;
        lab.run(|core| {
            let src = core.protos[pid].main_source.clone().unwrap();
            let r = Rte::new(Rta::new(Rts::Static, Scope::Universe, Rtd::Unreachable), &src);
            core.with_proto(pid, |p: &mut Radv, core| {
                for i in 0..count {
                    let prefix = Ip6::build(0x20010db8, i << 16, 0, 0);
                    p.update_route(core, &NetAddr::Ip6 { prefix, pxlen: 48 }, &r);
                }
            });
        });
        lab.log();
        let n = routes(&mut lab).len();
        assert!((5000..6000).contains(&n), "{n}");
        assert_eq!(lab.log(), ["radv1: Too many RA options on interface v0"]);
    }
}

#[test]
fn lifetimes_of_a_trigger() {
    let l = |sensitive| Lifetime { secs: 9, sensitive };
    assert_eq!(
        [(true, true), (true, false), (false, true), (false, false)].map(|(s, a)| advertised(l(s), a)),
        [9, 0, 9, 9]
    );
}
