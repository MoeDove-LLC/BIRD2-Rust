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

    // Tables go although unused entries of others, which stay, have led to them.
    let recursive = |igp: &str| {
        format!("protocol static x {{ ipv4; igp table {igp}; route 10.9.0.0/16 recursive 192.0.2.5; }}")
    };
    l.configure(&("ipv4 table lsp4; ipv4 table lu4;".to_string() + &recursive("master4, lu4, lsp4")));
    l.configure("protocol static x { ipv4; }");
    assert_eq!(l.core.tables.iter().count(), 2);
    assert_eq!(l.log_level(Level::Err), [""; 0]);
}

#[test]
fn command() {
    let mut l = lab();
    l.configure(&config(PATH, IGP));
    let full = "\
192.0.2.9 for routes in services, mt: path in table lsp4
  lsp4: 192.0.2.9/32 [lu1], next hop 192.0.2.5
\tvia 10.0.0.2 on eth0 mpls 100/300
    192.0.2.5: path in table lsp4
      lsp4: 192.0.2.5/32 [ldp1], metric 10
\tvia 10.0.0.2 on eth0 mpls 100
      ldp1: announced
  ldp1: nobody has a label for 192.0.2.9

";
    assert_eq!(show(&mut l, "show mpls path 192.0.2.9"), full);
    let given = full.replace(" for routes in services, mt", "");
    assert_eq!(show(&mut l, "show mpls path 192.0.2.9 table lsp4, master4"), given);
    // Two lists: `lu1` has no other table.
    let both = show(&mut l, "show mpls path 192.0.2.5");
    let heads: Vec<&str> = both.lines().filter(|s| s.starts_with("192")).collect();
    assert_eq!(
        heads,
        [
            "192.0.2.5 for routes in lu4: path in table lsp4",
            "192.0.2.5 for routes in services, mt: path in table lsp4"
        ]
    );

    l.configure(&config("", IGP));
    let plain = "\
192.0.2.9 for routes in services, mt: path without labels in table master4
  lsp4: no route
  master4: 192.0.2.0/24 [igp1]
\tvia 10.0.1.2 on eth1
  ldp1: nobody has a label for 192.0.2.9

";
    assert_eq!(show(&mut l, "show mpls path 192.0.2.9"), plain);
    let nothing = "\
192.0.2.9: no path
  lsp4: no route
  ldp1: nobody has a label for 192.0.2.9

";
    assert_eq!(show(&mut l, "show mpls path 192.0.2.9 table lsp4"), nothing);
    // An address which nobody uses is looked for in the usual table.
    let step = |l: &mut Lab, a: &str| {
        let text = show(l, &format!("show mpls path {a}"));
        text.lines().take(2).collect::<Vec<_>>().join("|")
    };
    assert_eq!(step(&mut l, "198.51.100.1"), "198.51.100.1: no path|  master4: no route");
    let igp = "route 192.0.2.0/24 unreachable; route 198.51.100.0/24 blackhole;
        route 10.9.0.0/16 recursive 198.51.100.1; route 10.0.0.0/24 via \"eth0\";";
    l.configure(&config("", igp));
    assert_eq!(step(&mut l, "192.0.2.77"), "192.0.2.77: no path|  master4: 192.0.2.0/24 unreachable [igp1]");
    assert_eq!(
        step(&mut l, "198.51.100.1"),
        "198.51.100.1 for routes in master4: blackhole in table master4|  master4: 198.51.100.0/24 blackhole [igp1]"
    );
    assert_eq!(
        step(&mut l, "10.9.0.1"),
        "10.9.0.1: no path|  master4: route to 10.9.0.0/16 needs another next hop and is not followed"
    );
    assert_eq!(
        step(&mut l, "10.0.0.1"),
        "10.0.0.1: own address of this router|  master4: own address on eth0"
    );
    assert_eq!(step(&mut l, "2001:db8::1"), "2001:db8::1: no path|  master6: no route");

    let mut error = |args: &str| l.cli(&format!("show mpls path {args}"));
    assert_eq!(error("10.0.0.1 table master6"), "9001 Address and table of different types\n");
    assert!(error("10.0.0.1 table mt").starts_with("9001 Next hops are looked for in tables of the types"));
    assert_eq!(error("10.0.0.1 table lsp4, lsp4"), "9001 IGP table lsp4 is given twice\n");
}

/// The command follows a next hop without a way as well, so it ends with the reason.
#[test]
fn command_about_lost_ways() {
    let mut l = lab();
    let mut path = |labelled: &str, igp: &str| {
        l.configure(&format!(
            "{TABLES}
             protocol static igp1 {{ ipv4; {igp} }}
             protocol static lu1 {{ ipv4 {{ table lu4; }}; igp table lsp4; {labelled} }}
             protocol pipe {{ table lu4; peer table lsp4; import none; export all; }}
             protocol static s1 {{ ipv4 {{ table services; }}; igp table lsp4, master4; route 172.16.0.0/16 recursive 192.0.2.9; }}"
        ));
        show(&mut l, "show mpls path 192.0.2.9 table lsp4, master4")
    };
    let next = "route 192.0.2.9/32 recursive 192.0.2.5 mpls 300;";
    let nothing = "\
192.0.2.9: no path
  lsp4: 192.0.2.9/32 unreachable [lu1], next hop 192.0.2.5
    192.0.2.5: no path
      lsp4: no route
  master4: no route

";
    assert_eq!(path(next, ""), nothing);
    // The route covers its own next hop.
    let own = "\
192.0.2.9: path without labels in table master4
  lsp4: 192.0.2.0/24 unreachable [lu1], next hop 192.0.2.9, not used as it leads back to 192.0.2.9
  master4: 192.0.2.0/24 [igp1]
\tvia 10.0.1.2 on eth1

";
    assert_eq!(path("route 192.0.2.0/24 recursive 192.0.2.9;", IGP), own);
    // Two routes which need each other
    let circle = "\
192.0.2.9: no path
  lsp4: 192.0.2.9/32 unreachable [lu1], next hop 192.0.2.5
    192.0.2.5: no path
      lsp4: 192.0.2.5/32 unreachable [lu1], next hop 192.0.2.9
        192.0.2.9: no path
          lsp4: 192.0.2.9/32 unreachable [lu1], next hop 192.0.2.5
  master4: no route

";
    assert_eq!(path(&format!("{next} route 192.0.2.5/32 recursive 192.0.2.9;"), ""), circle);
}

/// With `export all`, an IGP announces other routes but no paths, also when these are in the main table or
/// get there through a pipe.
#[test]
fn igps_refuse_paths() {
    let table_of_paths = |main: &str, other: &str| {
        format!(
            "ipv4 table lsp4;
             protocol paths ldp1 {{ ipv4 {{ table {main}; }}; path 192.0.2.5/32 via 10.0.0.2 mpls 100; }}
             protocol pipe p1 {{ table {main}; peer table {other}; import none; export all; }}
             protocol static s1 {{ ipv4; route 172.16.0.0/16 via 10.0.1.2; route 192.0.2.5/32 via 10.0.1.2 {{ preference = 150; }}; }}
             protocol ospf v2 o1 {{ ipv4 {{ import all; export all; }}; area 0 {{ interface \"eth0\"; }}; }}
             protocol rip r1 {{ ipv4 {{ import all; export all; }}; interface \"eth0\"; }}
             protocol babel b1 {{ ipv4 {{ import all; export all; }}; interface \"eth0\"; }}"
        )
    };
    let nets = |l: &mut Lab, command: &str| -> Vec<String> {
        let text = show(l, command);
        let first = |s: &str| s.split_whitespace().next().unwrap_or("").to_string();
        text.lines().map(first).filter(|n| n.contains('/')).collect()
    };
    for (paths, other) in [("master4", "lsp4"), ("lsp4", "master4")] {
        let mut l = lab();
        l.configure(&table_of_paths(paths, other));
        // The path is the best route there.
        assert!(l.routes("master4").iter().any(|r| r.contains("mpls 100")));
        let mut exported = |p: &str| nets(&mut l, &format!("show route export {p}"));
        for p in ["o1", "r1", "b1"] {
            assert_eq!(exported(p), ["172.16.0.0/16"], "{p}");
        }
        // Others get it.
        assert!(exported("p1").contains(&"192.0.2.5/32".into()));
        // They are refused before the filter.
        let text = l.cli("show protocols all o1");
        let updates = text.lines().find_map(|s| s.trim().strip_prefix("Export updates:")).unwrap();
        let counts: Vec<&str> = updates.split_whitespace().skip(1).collect();
        assert!(counts[0] != "0" && counts[1..] == ["0", "---", "1"], "{updates}");
    }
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

/// A failed VPN next hop installs local protection. Policy can reject it,
/// but rewriting a gateway on import or through a pipe cannot make it a path.
#[test]
fn vpn_protection_is_local() {
    let mut l = lab();
    l.configure(&format!(
        "{TABLES} ipv4 table mirror; vpn4 table vpn_in; vpn4 table onward;
         protocol static pe1 {{ vpn4 {{ table vpn_in; }}; igp table lsp4;
            route 7:1 10.1.0.0/16 recursive 192.0.2.9 mpls 100 {{ bgp_ext_community.add((rt,1,1)); }};
            route 7:2 10.2.0.0/16 unreachable {{ bgp_ext_community.add((rt,1,1)); }};
            route 7:3 10.3.0.0/16 recursive 192.0.2.9 mpls 100 {{ bgp_ext_community.add((rt,1,2)); }};
            route 7:4 10.4.0.0/16 recursive 192.0.2.9 mpls 100 {{ bgp_ext_community.add((rt,1,1)); }}; }}
         protocol l3vpn site {{ ipv4 {{ table lu4; import filter {{
              if net = 10.4.0.0/16 then reject;
              if net = 10.1.0.0/16 then gw = 10.0.0.3;
              accept;
         }}; }}; vpn4 {{ table vpn_in; }}; mpls {{ table mt; }};
            rd 5:6; import target (rt,1,1); export target none; }}
         protocol pipe copy1 {{ table lu4; peer table mirror; import none;
            export filter {{ if net = 10.1.0.0/16 then gw = 10.0.0.4; accept; }}; }}
         protocol l3vpn relay {{ ipv4 {{ table mirror; }}; vpn4 {{ table onward; }}; mpls {{ table mt; }};
            rd 5:7; import target none; export target (rt,1,2); }}
         protocol static service {{ ipv4 {{ table services; }}; igp table mirror;
            route 172.16.0.0/16 recursive 10.1.0.1; }}"
    ));
    let expected = ["10.1.0.0/16 unreachable [site]", "10.2.0.0/16 unreachable [site]"];
    assert_eq!(l.routes("lu4"), expected);
    assert_eq!(l.routes("mirror"), expected);
    assert_eq!(l.routes("services"), ["172.16.0.0/16 unreachable [service]"]);
    assert_eq!(l.routes("onward"), ["5:7 10.2.0.0/16 unreachable [relay]"]);
}

/// A path protocol ranks the routes it accepted, including cases where the
/// route suppressing a lower-cost peer on MED did not pass its filter.
#[test]
fn best_exported_vpn_path() {
    let mut l = lab();
    let route = |rd, asn, med, cost| {
        format!(
            "route 7:{rd} 10.1.0.0/16 via 10.0.0.{rd} {{
                 bgp_ext_community.add((rt,1,1)); bgp_path.prepend({asn});
                 bgp_med = {med}; igp_metric = {cost};
             }};"
        )
    };
    l.configure(&format!(
        "{TABLES} vpn4 table vpn_in;
         protocol static pe {{ vpn4 {{ table vpn_in; }}; {} {} {} }}
         protocol l3vpn site {{ ipv4 {{ table lu4; }}; vpn4 {{ table vpn_in; }}; mpls {{ table mt; }};
            rd 5:6; import target (rt,1,1); export target none; }}
         protocol pipe follow {{ table lu4; peer table lsp4; import none; export where igp_metric != 30; }}",
        route(2, 65001, 1, 30),
        route(3, 65001, 2, 10),
        route(4, 65002, 0, 20),
    ));
    let live = l.table("lu4").fib.iter().next().unwrap();
    let follow = l.proto("follow").channels[0];
    let best = l.core.rt_best_exported(follow, &live.addr).unwrap();
    assert_eq!(live.best().unwrap().attrs.nh[0].gw.to_string(), "10.0.0.4");
    assert_eq!(best.attrs.nh[0].gw.to_string(), "10.0.0.3");
}
