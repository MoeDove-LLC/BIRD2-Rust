//! Next hops which are looked for in several tables, one of which has label switched paths, and rules
//! which keep paths away from protocols that must not have them. The paths are made by a test protocol.

use bird_core::log::Level;
use bird_testkit::path::PATHS;
use bird_testkit::Lab;

#[path = "../src/classes.rs"]
mod classes;

fn lab() -> Lab {
    let mut all = classes::CLASSES.to_vec();
    all.push(&PATHS);
    let mut l = Lab::new(&all);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface("eth1", 2, &["10.0.1.1/24"]);
    l
}
fn show(l: &mut Lab, command: &str) -> String {
    let text = l.cli(command);
    let without_code = |s: &str| s.strip_prefix(' ').or(s.get(5..)).unwrap_or("").to_string();
    text.lines().map(|s| without_code(s) + "\n").collect()
}

const TABLES: &str = "ipv4 table lsp4; ipv4 table lu4; ipv4 table services; mpls domain d; mpls table mt;";

/// Services of the router 192.0.2.9 behind 192.0.2.5, whose labels are carried by a protocol such as BGP
/// (option C of RFC 4364 10), and a plain route to it
fn config(paths: &str, igp: &str) -> String {
    format!(
        "{TABLES}
         protocol paths ldp1 {{ ipv4 {{ table lsp4; }}; {paths} }}
         protocol static igp1 {{ ipv4; {igp} }}
         protocol static lu1 {{ ipv4 {{ table lu4; }}; igp table lsp4; route 192.0.2.9/32 recursive 192.0.2.5 mpls 300; }}
         protocol pipe {{ table lu4; peer table lsp4; import none; export where dest = RTD_UNICAST; }}
         protocol static s1 {{ ipv4 {{ table services; }}; mpls {{ table mt; label policy prefix; }};
            igp table lsp4, master4;
            route 172.16.0.0/16 recursive 192.0.2.9 mpls 400; route 172.17.0.0/16 recursive 192.0.2.5; }}"
    )
}
const PATH: &str = "path 192.0.2.5/32 via 10.0.0.2 mpls 100;";
const IGP: &str = "route 192.0.2.0/24 via 10.0.1.2;";

/// Routes and their label routes use a path as long as there is one, then the plain route.
#[test]
fn several_tables() {
    let mut l = lab();
    l.configure(&config(PATH, IGP));
    let with = |nh: [&str; 2]| [format!("172.16.0.0/16 {}", nh[0]), format!("172.17.0.0/16 {}", nh[1])];
    let label_routes = |l: &Lab| -> Vec<String> {
        l.routes("mt").iter().map(|r| r.split_once(' ').unwrap().1.to_string()).collect()
    };
    let path = ["unicast 10.0.0.2%eth0 mpls 100/300/400 [s1]", "unicast 10.0.0.2%eth0 mpls 100 [s1]"];
    assert_eq!(l.routes("services"), with(path));
    assert_eq!(label_routes(&l), path);
    // Another label, then no path, then no route
    l.configure(&config(&PATH.replace("100", "101"), IGP));
    assert_eq!(l.routes("services"), with(path.map(|p| p.replace("100", "101")).each_ref().map(|p| &**p)));
    let plain = ["unicast 10.0.1.2%eth1 mpls 400 [s1]", "unicast 10.0.1.2%eth1 [s1]"];
    l.configure(&config("", IGP));
    assert_eq!(
        (l.routes("services"), label_routes(&l)),
        (with(plain).to_vec(), plain.map(String::from).to_vec())
    );
    l.configure(&config("", ""));
    assert_eq!(l.routes("services"), with(["unreachable [s1]"; 2]));
    assert_eq!(label_routes(&l), ["unreachable [s1]"; 2]);
    l.configure(&config(PATH, ""));
    assert_eq!(
        (l.routes("services"), label_routes(&l)),
        (with(path).to_vec(), path.map(String::from).to_vec())
    );

    // Another order, or another list, needs a restart.
    l.log();
    l.configure(&config(PATH, IGP).replace("lsp4, master4", "master4, lsp4"));
    assert_eq!(l.routes("services"), with(plain));
    assert!(l.log().iter().any(|m| m.contains("Restarting protocol s1")));
    let bgp = "protocol bgp b1 { disabled; local 10.0.0.1 as 65000; neighbor 10.0.0.2 as 65000; multihop;
        ipv4 { table services; igp table lsp4, master4; }; ipv4 mpls { table lu4; igp table lsp4; }; mpls { table mt; }; }";
    l.configure(&(config(PATH, IGP) + bgp));
    let info = show(&mut l, "show protocols all b1");
    let tables: Vec<&str> = info.lines().filter_map(|s| s.trim().strip_prefix("IGP IPv4 table: ")).collect();
    assert_eq!(tables, ["lsp4, master4", "lsp4"], "{info}");

    // Tables go although unused entries of others have led to them.
    l.configure("protocol static x { ipv4; }");
    assert_eq!(l.core.tables.iter().count(), 2);
    assert_eq!(l.log_level(Level::Err), [""; 0]);
}

/// With `export all`, an IGP announces other routes but no paths, also when these are in the main table.
#[test]
fn igps_refuse_paths() {
    let mut l = lab();
    l.configure(
        "ipv4 table lsp4;
         protocol paths ldp1 { ipv4 { table master4; }; path 192.0.2.5/32 via 10.0.0.2 mpls 100; }
         protocol static s1 { ipv4; route 172.16.0.0/16 via 10.0.1.2; route 192.0.2.5/32 via 10.0.1.2 { preference = 150; }; }
         protocol pipe p1 { table master4; peer table lsp4; import none; export all; }
         protocol ospf v2 o1 { ipv4 { import all; export all; }; area 0 { interface \"eth0\"; }; }
         protocol rip r1 { ipv4 { import all; export all; }; interface \"eth0\"; }
         protocol babel b1 { ipv4 { import all; export all; }; interface \"eth0\"; }",
    );
    let nets = |l: &mut Lab, command: &str| -> Vec<String> {
        let text = show(l, command);
        let first = |s: &str| s.split_whitespace().next().unwrap_or("").to_string();
        text.lines().map(first).filter(|n| n.contains('/')).collect()
    };
    let mut exported = |p: &str| nets(&mut l, &format!("show route export {p}"));
    for p in ["o1", "r1", "b1"] {
        assert_eq!(exported(p), ["172.16.0.0/16"], "{p}");
    }
    // Others get them.
    assert_eq!(exported("p1").len(), 2);
    let text = l.cli("show protocols all o1");
    assert!(text.contains("Export updates:              2          1          0"), "{text}");
}

/// A VPN without paths would send packets to routers which do not know its labels, RFC 4364 5.
#[test]
fn labelled_channels_without_paths() {
    let mut l = lab();
    let mut warnings = |paths: &str, channels: &str, options: &str| -> Vec<String> {
        l.configure(&format!(
            "{TABLES} vpn4 table v4; vpn6 table v6; ipv6 table lsp6;
             protocol bgp b1 {{ local 10.0.0.1 as 65000; neighbor 10.0.0.2 as 65000; {options} {channels} mpls {{ table mt; }}; }}
             {paths}"
        ));
        l.log_level(Level::Warn).into_iter().filter(|m| m.contains("igp table")).collect()
    };
    let paths = "protocol paths ldp1 { ipv4 { table lsp4; }; }";
    let vpn = "vpn4 mpls { table v4; };";
    let warning = |channel: &str| {
        format!("b1.{channel}: Next hops are not looked for in table lsp4, which has the paths of ldp1, see option igp table")
    };
    assert_eq!(warnings(paths, vpn, "multihop;"), [warning("vpn4-mpls")]);
    let all = "vpn4 mpls { table v4; }; vpn6 mpls { table v6; }; ipv4 mpls; ipv4 { table lu4; };";
    assert_eq!(warnings(paths, all, "multihop;"), ["vpn4-mpls", "vpn6-mpls", "ipv4-mpls"].map(warning));

    let none = [""; 0];
    // No protocol makes paths, or the channel uses them.
    assert_eq!(warnings("protocol static { ipv4 { table lsp4; }; }", vpn, "multihop;"), none);
    assert_eq!(warnings(paths, "vpn4 mpls { table v4; igp table lsp4; };", "multihop;"), none);
    assert_eq!(warnings(paths, "vpn6 mpls { table v6; igp table master4, lsp4; };", "multihop;"), none);
    // The table of paths is the usual one, or nothing is looked for.
    assert_eq!(warnings("protocol paths ldp1 { ipv4; }", vpn, "multihop;"), none);
    assert_eq!(warnings(paths, "vpn4 mpls { table v4; gateway direct; };", "direct;"), none);
    // One table of several is sufficient.
    let two = "protocol paths ldp1 { ipv4 { table lsp4; }; } protocol paths ldp2 { ipv6 { table lsp6; }; }";
    assert_eq!(warnings(two, "vpn6 mpls { table v6; igp table lsp6; };", "multihop;"), none);
}
