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
    let mut l = lab("check link;");
    assert_eq!(nets(&l), PREFIXES);
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["10.0.1.1/24"]);
    assert_eq!(nets(&l), [PREFIXES[0], PREFIXES[2]]);
    l.iface_flags("eth1", 2, UP, &["10.0.1.1/24"]);
    assert_eq!(nets(&l), PREFIXES);
    // Otherwise the state of the link does not matter.
    configure(&mut l, "");
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &["10.0.1.1/24"]);
    assert_eq!(nets(&l), PREFIXES);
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
