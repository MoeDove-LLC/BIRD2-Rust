//! Monitoring of the best routes, RFC 9069.
//!
//! All default tables used by BGP form the instance `global`. Tables used in a VRF
//! with a known route distinguisher are joined too, any other table is an instance
//! of its own.

use crate::message::{self, *};
use crate::monitor::{local_distinguisher, update_format, Source, Stream, Sync};
use crate::Bmp;
use bird_core::lib::bytes::PutBytes;
use bird_core::prelude::*;
use bird_proto_bgp::af::Afi;
use bird_proto_bgp::config::{bgp_channels, BgpConfig};

/// Number used instead of AS numbers longer than 2 octets, RFC 6793.
const AS_TRANS: u16 = 23456;

/// A table of an instance.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Family {
    pub afi: Afi,
    pub table: TableId,
}

/// Tables reported as one peer.
#[derive(Clone, Debug)]
pub struct Instance {
    pub name: Rc<str>,
    pub peer: Rc<PeerId>,
    pub families: Vec<Family>,
    pub monitors: Vec<ChannelId>,
}
impl Instance {
    fn is_same(&self, o: &Instance) -> bool {
        self.name == o.name && self.peer == o.peer && self.families == o.families
    }
}

impl Bmp {
    /// Adapt monitored instances to tables used by BGP in the current configuration.
    pub(crate) fn update_instances(&mut self, core: &mut Core) {
        if !self.config().views.local || !self.conn.is_established() {
            return;
        }
        let wanted = self.find_instances(core);
        let is_wanted = |i: &Instance| wanted.iter().any(|w| w.is_same(i));
        let (kept, gone) = std::mem::take(&mut self.instances).into_iter().partition(is_wanted);
        self.instances = kept;
        for i in gone {
            trace!(core, self.id, D_STATES, "Peer down for Loc-RIB {}", i.name);
            message::peer_down(&mut self.message, &i.peer, DownReason::LocRib(&i.name));
            self.send(core);
            for ch in i.monitors {
                self.remove_stream(core, ch, ChannelId::NONE);
            }
        }
        for mut i in wanted {
            if self.instances.iter().any(|o| o.is_same(&i)) {
                continue;
            }
            trace!(core, self.id, D_STATES, "Peer up for Loc-RIB {}", i.name);
            let open = open_message(&i);
            message::peer_up(&mut self.message, &i.peer, &Ends::default(), &open, &open, Some(&i.name));
            self.send(core);
            for f in &i.families {
                let Some(format) = update_format(f.afi, false, false) else { continue };
                let stream = Stream {
                    peer: i.peer.clone(),
                    flags: 0,
                    format,
                    sync: Sync::Waiting,
                    name: format!("table {}", core.tables[f.table].name),
                    proto: self.id,
                };
                let (table, key) = (f.table, ChannelId::NONE);
                let ch = self.add_stream(core, Source::Best, table, RaMode::Optimal, key, stream);
                i.monitors.push(ch);
            }
            self.instances.push(i);
        }
    }

    fn find_instances(&self, core: &Core) -> Vec<Instance> {
        let router_id = core.proto_router_id(&self.cf);
        let mut list: Vec<Instance> = vec![];
        let mut used = vec![];
        // Instances of protocols may still have the previous configuration.
        let Some(config) = &core.config else { return list };
        let protos = config.protos.iter().filter(|cf| cf.class.id == ProtoClassId::Bgp);
        for (cf, (channel, spec)) in protos.flat_map(|cf| bgp_channels(cf).map(move |c| (cf, c))) {
            let Some(table) = channel.table.as_ref().map(|t| t.table.get()) else { continue };
            let Some(t) = core.tables.get(table).filter(|_| !used.contains(&table)) else { continue };
            used.push(table);
            let default = config.def_tables[t.addr_type as usize].as_ref();
            let vrf = cf.vrf.as_ref().map(|i| &i.name);
            let rd = vrf.and_then(|v| Some((v, self.config().distinguisher(v)?)));
            let (mut name, mut distinguisher) = match rd {
                Some((vrf, rd)) => (&**vrf, rd.0),
                None if default.is_some_and(|d| d.table.get() == table) => ("global", 0),
                None => (&*t.name, local_distinguisher(&t.name)),
            };
            let same = |i: &&mut Instance| i.peer.distinguisher == distinguisher;
            let family = Family { afi: spec.afi, table };
            if let Some(i) = list.iter_mut().find(same) {
                if i.families.iter().all(|f| f.afi != spec.afi) {
                    i.families.push(family);
                    continue;
                }
                // Another table of the same family.
                (name, distinguisher) = (&t.name, local_distinguisher(&t.name));
            }
            let peer = Rc::new(PeerId {
                ty: PEER_LOC_RIB,
                distinguisher,
                address: IpAddr::NONE,
                asn: cf.spec::<Rc<BgpConfig>>().local_as,
                id: router_id,
            });
            list.push(Instance { name: name.into(), peer, families: vec![family], monitors: vec![] });
        }
        list.iter_mut().for_each(|i| i.families.sort_by_key(|f| f.afi.0));
        list
    }
}

/// The message OPEN which would be sent by a session with these routes.
fn open_message(i: &Instance) -> Vec<u8> {
    let mut caps = vec![];
    for f in &i.families {
        // Multiprotocol extensions
        caps.put(&[1, 4]);
        caps.put(&f.afi.to_bytes4(0));
    }
    // AS numbers of 4 octets
    caps.put(&[65, 4]);
    caps.p32(i.peer.asn);

    let mut b = vec![];
    write_bgp(&mut b, BGP_OPEN, |b| {
        b.p8(4);
        b.p16(u16::try_from(i.peer.asn).unwrap_or(AS_TRANS));
        // Hold time
        b.p16(0);
        b.p32(i.peer.id);
        b.p8(caps.len() as u8 + 2);
        b.p8(2);
        b.p8(caps.len() as u8);
        b.put(&caps);
    });
    b
}
