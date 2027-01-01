//! What protocols of label switched paths have in common, with a protocol which makes a path of each route
//! it follows.

use bird_core::paths::*;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};

/// Copies the best route of the IGP and adds a label.
static TUNNEL: ProtoClass = ProtoClass {
    name: "Tunnel",
    template: "tunnel",
    id: ProtoClassId::Ldp,
    preference: DEF_PREF_LDP,
    start_keywords: &["tunnel"],
    parse_item: |p, cf| path_channel(p, cf, NetType::Ip4),
    init: |core, id, cf| {
        let channels = core.path_channels_add(id, cf, NetType::Ip4).unwrap();
        Box::new(Tunnel { id, channels, changes: 0 })
    },
    ..DUMMY
};
struct Tunnel {
    id: ProtoId,
    channels: PathChannels,
    changes: u32,
}
impl Proto for Tunnel {
    proto_common!();
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let channels = self.channels;
        core.path_channels_configure(self, channels, new, NetType::Ip4)
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        match path_preexport(r) {
            PreExport::Process if matches!(core.channels[ch].out_filter, FilterRef::Undef) => {
                PreExport::Accept
            }
            verdict => verdict,
        }
    }
    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, _: Option<&Rte>, _: Option<&Rte>) {
        assert_eq!(ch, self.channels.igp);
        self.changes += 1;
        let path = core.rt_best_exported(ch, n).map(|r| {
            let mut a = Rta::new(Rts::Ldp, Scope::Universe, Rtd::Unicast);
            a.pref = core.channels[self.channels.paths].preference;
            a.nh.push(Nexthop { labels: [100].as_slice().into(), ..r.attrs.nh[0].clone() });
            a
        });
        let src = core.protos[self.id].main_source.clone().unwrap();
        core.rte_update(self.channels.paths, n, path.map(|a| Rte::new(a, &src)), &src);
    }
}

/// Routes of the test
static IGP: ProtoClass = ProtoClass {
    name: "Igp",
    template: "igp",
    id: ProtoClassId::Ospf,
    preference: DEF_PREF_OSPF,
    start_keywords: &["igp"],
    parse_start: |_, cf, _| {
        cf.net_type = Some(NetType::Ip4);
        Ok(())
    },
    init: |core, id, cf| {
        core.proto_add_channel(id, cf.main_channel().unwrap());
        Box::new(Igp { id })
    },
    ..DUMMY
};
struct Igp {
    id: ProtoId,
}
impl Proto for Igp {
    proto_common!();
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        core.proto_configure_channels(self, id, new)
    }
}

const NET: &str = "192.0.2.9/32";
fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&TUNNEL, &IGP]);
    l.configure(text);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l
}
/// Announce or withdraw a route of a protocol.
fn announce(l: &mut Lab, proto: &str, gateway: Option<u8>, change: impl Fn(&mut Rta)) {
    let slot = l.proto(proto);
    let (ch, src, pref) =
        (slot.main_channel.unwrap(), slot.main_source.clone().unwrap(), l.channel(proto).preference);
    l.run(|core| {
        let new = gateway.map(|gw| {
            let mut a = Rta::new(Rts::Ospf, Scope::Universe, Rtd::Unicast);
            a.pref = pref;
            let gw = Ip4::new(10, 0, 0, gw).into();
            a.nh.push(Nexthop { gw, iface: core.if_find_by_name("eth0"), ..Nexthop::default() });
            change(&mut a);
            Rte::new(a, &src)
        });
        core.rte_update(ch, &NetAddr::host(Ip4::new(192, 0, 2, 9).into()), new, &src);
    });
    l.settle();
}
fn changes(l: &Lab, name: &str) -> u32 {
    l.core.proto_ref::<Tunnel>(l.proto(name).id).unwrap().changes
}

#[test]
fn options() {
    let mut l = lab("ipv4 table lsp4; ipv6 table lsp6; ipv4 table igp4;
        template tunnel t { ipv4 { table lsp4; igp table igp4; export none; debug { states }; }; }
        protocol tunnel a { ipv4 { table lsp4; }; }
        protocol tunnel b from t { ipv4 { preference 7; import none; export all; import limit 5; export limit 6; }; }
        protocol tunnel c from t { }");
    let ch = |l: &Lab, name: &str, i: usize| l.proto(name).channels[i];
    let show = |l: &Lab, name: &str, i: usize| {
        let c = &l.core.channels[ch(l, name, i)];
        let filters = format!("{} {}", c.in_filter.name(), c.out_filter.name());
        format!("{} {} {filters} {}", c.name, l.core.tables[c.table].name, c.preference)
    };
    assert_eq!(show(&l, "a", 0), "ipv4 lsp4 ACCEPT REJECT 160");
    assert_eq!(show(&l, "a", 1), "ipv4-igp master4 REJECT UNDEF 160");
    assert_eq!(show(&l, "b", 0), "ipv4 lsp4 REJECT REJECT 7");
    assert_eq!(show(&l, "b", 1), "ipv4-igp igp4 REJECT ACCEPT 160");
    assert_eq!(show(&l, "c", 1), "ipv4-igp igp4 REJECT REJECT 160");
    let limits = |i: usize| {
        let c = &l.core.channels[ch(&l, "b", i)];
        (c.in_limit.limit, c.out_limit.limit, c.debug)
    };
    assert_eq!((limits(0), limits(1)), ((5, 0, 1), (0, 6, 1)));
    let modes = [0, 1].map(|i| l.core.channels[ch(&l, "a", i)].ra_mode);
    assert_eq!(modes, [RaMode::Optimal, RaMode::Any]);

    let mut error = |text: &str| {
        l.config_error(&format!("ipv4 table lsp4; ipv6 table lsp6; protocol tunnel {{ {text} }}"))
    };
    assert!(error("ipv4;").contains("define `ipv4 table <name>;`"));
    assert_eq!(error("ipv4 { table lsp6; };"), "Incompatible table type");
    assert_eq!(error("ipv4 { table lsp4; igp table lsp6; };"), "Incompatible type of the IGP table");
    assert_eq!(error("ipv4 { table lsp4; }; ipv4 { table lsp4; };"), "Multiple ipv4 channels");
    assert!(error("ipv4 { table lsp4; merge paths; };").starts_with("syntax error"));
}

/// The path is better than the route on which it depends, but it does not hide that one from its protocol.
#[test]
fn path_in_the_table_of_the_igp() {
    let mut l = lab("protocol igp i { ipv4; } protocol tunnel a { ipv4 { table master4; }; }");
    announce(&mut l, "i", Some(2), |_| {});
    let path = format!("{NET} unicast 10.0.0.2%eth0 mpls 100 [a]");
    assert_eq!(l.routes("master4"), [path.clone(), format!("{NET} unicast 10.0.0.2%eth0 [i]")]);
    announce(&mut l, "i", Some(3), |_| {});
    assert_eq!(l.routes("master4")[0], path.replace("0.2%", "0.3%"));
    announce(&mut l, "i", None, |_| {});
    assert!(l.routes("master4").is_empty());
    // It was not told about its own routes, and it did not go round in circles.
    assert_eq!(changes(&l, "a"), 3);
}

#[test]
fn paths_do_not_follow_each_other() {
    let mut l = lab("protocol igp i { ipv4; } ipv4 table lsp4;
        protocol tunnel a { ipv4 { table master4; preference 180; }; }
        protocol tunnel b { ipv4 { table master4; }; }
        protocol tunnel c { ipv4 { table lsp4; igp table master4; }; }");
    announce(&mut l, "i", Some(2), |_| {});
    assert_eq!((l.routes("master4").len(), l.routes("lsp4").len()), (3, 1));
    announce(&mut l, "i", None, |_| {});
    assert_eq!((l.routes("master4").len(), l.routes("lsp4").len()), (0, 0));
}

#[test]
fn the_best_exported_route() {
    let text = |export: &str| {
        format!(
            "protocol igp i {{ ipv4 {{ preference 150; }}; }} protocol igp j {{ ipv4 {{ preference 200; }}; }}
             protocol igp k {{ ipv4 {{ preference 220; }}; }} ipv4 table lsp4;
             protocol tunnel a {{ ipv4 {{ table lsp4; export {export}; }}; }}"
        )
    };
    let mut l = lab(&text("all"));
    let gateway = |l: &Lab| l.routes("lsp4").first().map(|r| r.split([' ', '%']).nth(2).unwrap().to_string());
    announce(&mut l, "i", Some(2), |_| {});
    announce(&mut l, "k", Some(4), |_| {});
    announce(&mut l, "j", Some(3), |_| {});
    assert_eq!(gateway(&l).as_deref(), Some("10.0.0.4"));
    // Another filter, which refuses the best one
    l.configure(&text("where proto != \"k\""));
    assert_eq!(gateway(&l).as_deref(), Some("10.0.0.3"));
    announce(&mut l, "k", None, |_| {});
    assert_eq!(gateway(&l).as_deref(), Some("10.0.0.3"));
    announce(&mut l, "j", None, |_| {});
    assert_eq!(gateway(&l).as_deref(), Some("10.0.0.2"));
    // Routes which nobody can follow. The last one came from BGP by way of another protocol, such as `l3vpn`.
    l.configure(&text("all"));
    let unwanted: [fn(&mut Rta); 5] = [
        |a| a.source = Rts::Sr,
        |a| a.source = Rts::Bgp,
        |a| a.nh[0].labels.push(16),
        |a| a.eattrs.set_int(EA_BGP_ORIGIN, 0, EaType::Int, 0),
        |a| a.eattrs.set_data(EA_BGP_COMMUNITY, 0, EaType::IntSet, &[0; 4]),
    ];
    for change in unwanted {
        announce(&mut l, "k", Some(4), |_| {});
        assert_eq!(gateway(&l).as_deref(), Some("10.0.0.4"));
        announce(&mut l, "k", Some(4), change);
        assert_eq!(gateway(&l).as_deref(), Some("10.0.0.2"));
    }
    announce(&mut l, "i", None, |_| {});
    assert_eq!(gateway(&l), None);
    l.configure(&text("none"));
    announce(&mut l, "i", Some(2), |_| {});
    assert_eq!(gateway(&l), None);
}
