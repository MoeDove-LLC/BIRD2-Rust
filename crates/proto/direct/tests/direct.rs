//! Protocol `direct` in a running daemon with simulated interfaces.

use bird_core::prelude::*;
use bird_proto_direct::DIRECT;
use bird_testkit::Lab;

const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP);

/// Two interfaces and protocol `d` with channels of both families.
fn lab(options: &str) -> Lab {
    let mut l = Lab::new(&[&DIRECT]);
    l.iface("eth0", 1, &["10.0.0.1/24", "2001:db8::1/64", "fe80::1/64"]);
    l.iface("eth1", 2, &["10.0.1.1/24"]);
    configure(&mut l, options);
    l
}
fn configure(l: &mut Lab, options: &str) {
    l.configure(&format!("protocol direct d {{ ipv4; ipv6; {options} }}"));
}
fn nets(l: &Lab) -> Vec<String> {
    let all = [l.routes("master4"), l.routes("master6")].concat();
    all.iter().map(|r| r.replace(" unicast ", " ").replace(" [d]", "")).collect()
}

const PREFIXES: [&str; 3] = ["10.0.0.0/24 %eth0", "10.0.1.0/24 %eth1", "2001:db8::/64 %eth0"];

#[test]
fn prefix_routes() {
    let mut l = lab("");
    assert_eq!(nets(&l), PREFIXES, "without that of the link-local address");
    let text = l.cli("show route 10.0.0.0/24 all");
    assert!(text.contains("] * (240)") && text.contains("Type: device univ"), "{text}");
    l.iface("eth2", 3, &["10.0.2.1/24"]);
    assert!(nets(&l).contains(&"10.0.2.0/24 %eth2".to_string()));
    l.iface_delete("eth2");
    assert_eq!(nets(&l), PREFIXES);
    l.command("disable d");
    assert_eq!(nets(&l), [""; 0]);
    l.command("enable d");
    assert_eq!(nets(&l), PREFIXES);
}

#[test]
fn choice_of_interfaces() {
    assert_eq!(nets(&lab("interface \"eth1\";")), PREFIXES[1..2]);
    assert_eq!(nets(&lab("interface -\"eth1\", \"*\";")), [PREFIXES[0], PREFIXES[2]]);
    // The items add up.
    assert_eq!(nets(&lab("interface \"eth0\"; interface \"eth1\";")), PREFIXES);
    // Addresses are chosen too.
    assert_eq!(nets(&lab("interface 10.0.0.0/24;")), PREFIXES[..1]);
}

#[test]
fn check_link() {
    // RFC 1812 5.3.12.3: this is the default.
    for option in ["check link;", ""] {
        let mut l = lab(option);
        assert_eq!(nets(&l), PREFIXES);
        l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["10.0.1.1/24"]);
        assert_eq!(nets(&l), [PREFIXES[0], PREFIXES[2]]);
        l.iface_flags("eth1", 2, UP, &["10.0.1.1/24"]);
        assert_eq!(nets(&l), PREFIXES);
        // Otherwise the state of the link does not matter.
        configure(&mut l, "check link off;");
        l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["10.0.1.1/24"]);
        assert_eq!(nets(&l), PREFIXES);
        configure(&mut l, option);
        assert_eq!(nets(&l), [PREFIXES[0], PREFIXES[2]]);
    }
}

/// A bridge has no carrier when it has no ports, but nothing has failed.
#[test]
fn link_of_a_bridge() {
    let mut l = lab("");
    let device = |l: &mut Lab, name: &str, index: u32, flags: IfFlags, master_index: u32| {
        l.run(|core| {
            let mut attrs = Rta::new(Rts::None, Scope::Host, Rtd::None);
            if master_index == 0 {
                attrs.eattrs.set_int(EA_IFACE_TYPE, 0, EaType::Int, IF_TYPE_BRIDGE);
            }
            let lladdr = MacAddr::default();
            let name = name.into();
            let new = IfaceUpdate { name, index, flags, mtu: 1500, master_index, lladdr, attrs: Some(attrs) };
            let i = core.if_update(new);
            if master_index == 0 {
                let prefix = NetAddr::ip4(Ip4::new(10, 0, 9, 0), 24);
                let (ip, brd) = (Ip4::new(10, 0, 9, 1).into(), Ip4::new(10, 0, 9, 255).into());
                let (opposite, scope) = (IpAddr::NONE, Scope::Universe);
                core.ifa_update(&i, IfaUpdate { prefix, ip, brd, opposite, scope, flags: IfFlags::empty() });
            }
            core.if_end_partial_update(&i);
        });
        l.settle();
    };
    let has_route = |l: &Lab| nets(l).contains(&"10.0.9.0/24 %br0".to_string());
    device(&mut l, "br0", 9, IfFlags::ADMIN_UP, 0);
    assert!(has_route(&l));
    // The only port has no carrier.
    device(&mut l, "tap0", 10, IfFlags::ADMIN_UP, 9);
    assert!(!has_route(&l));
    device(&mut l, "tap0", 10, UP, 9);
    device(&mut l, "br0", 9, UP, 0);
    assert!(has_route(&l));
    // It fails and disappears then, in the order in which the kernel reports it.
    device(&mut l, "br0", 9, IfFlags::ADMIN_UP, 0);
    assert!(!has_route(&l));
    l.iface_delete("tap0");
    assert!(has_route(&l));
    device(&mut l, "tap0", 11, IfFlags::ADMIN_UP, 9);
    assert!(!has_route(&l));
    device(&mut l, "tap0", 11, IfFlags::ADMIN_UP, 0);
    assert!(has_route(&l));
}

#[test]
fn options_apply_without_restart() {
    let mut l = lab("");
    let since = l.proto("d").last_state_change;
    let hosts = ["10.0.0.1/32 %eth0", "10.0.1.1/32 %eth1", "2001:db8::1/128 %eth0"];
    configure(&mut l, "host; prefix no;");
    assert_eq!(nets(&l), hosts);
    configure(&mut l, "host;");
    assert_eq!(nets(&l).len(), 6);
    configure(&mut l, "host no;");
    assert_eq!(nets(&l), PREFIXES);
    assert_eq!(l.proto("d").last_state_change, since);
    // A change of interfaces needs a restart.
    configure(&mut l, "interface \"eth1\";");
    assert_eq!(nets(&l), PREFIXES[1..2]);
}

#[test]
fn addresses_sharing_a_network() {
    let mut l = lab("");
    let both = ["10.0.0.1/24", "10.0.0.2/24", "2001:db8::1/64"];
    l.iface("eth0", 1, &both);
    assert_eq!(nets(&l), PREFIXES);
    l.iface("eth0", 1, &both[1..]);
    assert_eq!(nets(&l), PREFIXES, "the network is still connected");
    l.iface("eth0", 1, &both[2..]);
    assert_eq!(nets(&l), PREFIXES[1..]);
    // The same network on another interface is another route.
    l.iface("eth0", 1, &["10.0.1.2/24"]);
    assert_eq!(nets(&l).len(), 2);
}

#[test]
fn address_of_a_host() {
    // A prefix route and a host route of the same network are one route.
    let mut l = Lab::new(&[&DIRECT]);
    l.iface("lo1", 1, &["10.9.9.9/32"]);
    configure(&mut l, "host;");
    assert_eq!(nets(&l), ["10.9.9.9/32 %lo1"]);
    configure(&mut l, "host; prefix no;");
    assert_eq!(nets(&l), ["10.9.9.9/32 %lo1"]);
    l.iface("lo1", 1, &[]);
    assert_eq!(nets(&l), [""; 0]);
}

#[test]
fn sadr_channel() {
    let mut l = lab("");
    l.configure("ipv6 sadr table s; protocol direct d { ipv6 sadr { table s; }; host; }");
    assert_eq!(
        l.routes("s"),
        ["2001:db8::/64 from ::/0 unicast %eth0 [d]", "2001:db8::1/128 from ::/0 unicast %eth0 [d]"]
    );
    let e = l.config_error("ipv6 sadr table s; protocol direct { ipv6; ipv6 sadr { table s; }; }");
    assert_eq!(e, "Both ipv6 and ipv6-sadr channels");
}

#[test]
fn revalidate_limited_prefixes() {
    let mut l = Lab::new(&[&DIRECT]);
    let config = |opts: &str| format!("protocol direct d {{ ipv4 {{ {opts} }}; }}");
    // A filtered B occupies a receive slot. Insert it before A, which
    // comes first in a reload of the same two connected networks.
    l.configure(&config("receive limit 1 action block; import keep filtered; import none;"));
    l.iface("b", 2, &["10.0.2.1/24"]);
    l.iface("a", 1, &["10.0.1.1/24"]);
    assert_eq!(l.routes("master4"), ["10.0.2.0/24 unicast %b [d] filtered"]);
    for (limit, octet, name) in [("receive", 1, "a"), ("import", 2, "b"), ("import", 1, "a")] {
        l.configure(&config(&format!(
            "{limit} limit 1 action disable; import where net = 10.0.{octet}.0/24;"
        )));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(nets(&l), [format!("10.0.{octet}.0/24 %{name}")], "{limit}");
    }
    l.configure(&config("import limit 1 action disable; import all;"));
    Lab::skip_time(Btime::secs(1));
    l.settle();
    assert_eq!(l.state("d"), "down");
}

#[test]
fn limited_host_and_prefix_routes() {
    let mut l = Lab::new(&[&DIRECT]);
    l.iface("a", 1, &["10.0.1.1/24"]);
    l.iface("b", 2, &["10.0.2.1/24"]);
    for (options, accepted, dev) in [
        ("", "10.0.2.0/24", "b"),
        ("host; prefix no;", "10.0.1.1/32", "a"),
        ("", "10.0.2.0/24", "b"),
        ("host;", "10.0.1.1/32", "a"),
    ] {
        l.configure(&format!(
            "protocol direct d {{ {options} ipv4 {{
                import limit 1 action disable; import where net = {accepted}; }}; }}"
        ));
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert_eq!(nets(&l), [format!("{accepted} %{dev}")]);
    }
}

#[test]
fn prefix_withdrawal_frees_a_refused_host() {
    let mut l = Lab::new(&[&DIRECT]);
    let config =
        |options| format!("protocol direct d {{ host; {options} ipv4 {{ import limit 1 action block; }}; }}");
    l.configure(&config(""));
    l.iface("a", 1, &["10.0.1.1/24"]);
    assert_eq!(nets(&l), ["10.0.1.0/24 %a"]);
    l.configure(&config("prefix no;"));
    assert_eq!(nets(&l), ["10.0.1.1/32 %a"]);
}

#[test]
fn templates_and_reload() {
    let mut l = Lab::new(&[&DIRECT]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.configure(
        "template direct t { ipv4 { import filter { preference = 5; accept; }; }; host; prefix no; }
        protocol direct d from t { }",
    );
    assert_eq!(nets(&l), ["10.0.0.1/32 %eth0"]);
    assert!(l.cli("show route").contains("(5)"));
    let received = l.channel("d").stats.imp_updates_received;
    l.command("reload in d");
    assert_eq!(l.channel("d").stats.imp_updates_received, received + 1);
}
