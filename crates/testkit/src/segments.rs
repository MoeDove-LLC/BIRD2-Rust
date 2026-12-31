//! A protocol which reads the database of link states ([`bird_core::linkstate`]) and asks an IGP to
//! announce segments and bandwidth, as segment routing and RSVP-TE do. It is for tests of the IGP.
//!
//! ```
//! # use bird_testkit::{segments::SEGMENTS, Lab};
//! let mut lab = Lab::new(&[&SEGMENTS]);
//! lab.configure(
//!     "protocol segments s {
//!         igp \"ospf1\";
//!         global labels 16000 size 8000;
//!         prefix 192.0.2.1/32 index 1;
//!         mapping 10.9.0.0/24 index 200 size 50;
//!         adjacency labels 15000;
//!         bandwidth 125000000;            # octets per second, all of it is free
//!     }",
//! );
//! ```

use crate::DUMMY;
use bird_core::linkstate::*;
use bird_core::prelude::*;
use std::collections::BTreeMap;

pub static SEGMENTS: ProtoClass = ProtoClass {
    name: "Segments",
    template: "segments",
    id: ProtoClassId::Sr,
    start_keywords: &["segments"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(Options::default());
        Ok(())
    },
    parse_item,
    init: |_, id, cf| Box::new(Segments { id, cf: cf.clone(), records: BTreeMap::new() }),
    ..DUMMY
};

#[derive(Clone, Default, Debug)]
struct Options {
    igp: String,
    wish: SrWish,
    /// Added to a number made of the interface and the address of the neighbor.
    adjacencies: Option<u32>,
    bandwidth: Option<u32>,
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<Options>();
    let block = |p: &mut Parser<'_>| -> CfResult<LabelBlocks> {
        let start = p.expr()?;
        let length = if p.eat_kw("size")? { p.expr()? } else { return p.expected("SIZE") };
        Ok(LabelBlocks::new([LabelBlock { start, length }]))
    };
    if p.eat_kw("igp")? {
        c.igp = p.text()?.to_string();
    } else if p.eat_kws(&["global", "labels"])? {
        c.wish.caps.global = block(p)?;
        c.wish.caps.algorithms = [0].into_iter().collect();
    } else if p.eat_kws(&["local", "labels"])? {
        c.wish.caps.local = block(p)?;
    } else if p.eat_kws(&["stack", "limit"])? {
        c.wish.caps.max_depth = Some(p.expr()? as u8);
    } else if p.eat_kws(&["adjacency", "labels"])? {
        c.adjacencies = Some(p.expr()?);
    } else if p.eat_kw("prefix")? {
        let prefix = prefix(p, PrefixFlags::NODE)?;
        c.wish.prefixes.push(prefix);
    } else if p.eat_kw("mapping")? {
        let prefix = prefix(p, PrefixFlags::MAPPED)?;
        c.wish.mappings.push(prefix);
    } else if p.eat_kw("bandwidth")? {
        c.bandwidth = Some(p.expr()?);
    } else {
        return Ok(false);
    }
    Ok(true)
}
fn prefix(p: &mut Parser<'_>, flags: PrefixFlags) -> CfResult<LsPrefix> {
    let net = p.net_ip()?;
    let (mut index, mut count, mut sid_flags) = (0, 1, SidFlags::empty());
    loop {
        if p.eat_kw("index")? {
            index = p.expr()?;
        } else if p.eat_kw("size")? {
            count = p.expr()?;
        } else if p.eat_kws(&["explicit", "null"])? {
            sid_flags = SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL;
        } else {
            break;
        }
    }
    let sid = PrefixSid { algorithm: 0, flags: sid_flags, sid: SidValue::Index(index), count };
    Ok(LsPrefix { net, flags, sids: [sid].into_iter().collect() })
}

/// Running protocol.
pub struct Segments {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    /// What messages about changes have said. It has to be the same as the database.
    pub records: BTreeMap<(u32, LsKey), Rc<LsNode>>,
}

impl Proto for Segments {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        self.records.clear();
        let (id, igp) = (self.id, self.options().igp.as_str().into());
        let hook = move |core: &mut Core, c: &LsChanges| {
            core.with_proto::<Segments, _>(id, |s, core| s.changed(core, c));
        };
        core.ls_subscribe(id, &igp, Rc::new(hook));
        self.announce(core);
        PState::Up
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        if new.spec::<Options>().igp != self.options().igp {
            return false;
        }
        self.cf = new.clone();
        self.announce(core);
        true
    }
    fn if_notify(&mut self, core: &mut Core, _: IfChange, _: &Rc<Iface>) {
        self.announce_bandwidth(core);
    }
}

impl Segments {
    fn options(&self) -> &Options {
        self.cf.spec()
    }
    fn changed(&mut self, core: &mut Core, c: &LsChanges) {
        for key in &c.nodes {
            let place = (c.area.area, *key);
            match core.ls_area(c.area).and_then(|a| a.node(*key)) {
                Some(n) => drop(self.records.insert(place, n.clone())),
                None => drop(self.records.remove(&place)),
            }
        }
        if c.neighbors {
            self.announce(core);
        }
    }
    fn announce(&mut self, core: &mut Core) {
        let o = self.options().clone();
        let mut wish = o.wish;
        let is_of_igp = |a: &LsArea| core.protos.get(a.proto).is_some_and(|p| *p.name == *o.igp);
        let areas = core.ls_areas().filter(|(a, _)| is_of_igp(a));
        for (i, addr, neighbor) in areas.flat_map(|(_, t)| t.neighbors()) {
            let Some(first) = o.adjacencies else { break };
            // The same one for the same neighbor every time
            let label = first + (i.index.get() << 8 | addr.to_ip4().0 & 0xff);
            wish.adjacencies.push((
                i.clone(),
                addr,
                AdjSid { neighbor, flags: SidFlags::empty(), weight: 0, label },
            ));
        }
        core.ls_set_wish(self.id, &o.igp.as_str().into(), Some(Rc::new(wish)));
        self.announce_bandwidth(core);
    }
    fn announce_bandwidth(&self, core: &mut Core) {
        let all = |x: u32| Bandwidth { maximum: x as f32, reservable: x as f32, unreserved: [x as f32; 8] };
        let state = IfaceState { ldp_ready: false, bandwidth: self.options().bandwidth.map(all) };
        for i in core.ifaces.list.clone() {
            core.ls_set_iface(self.id, &i, state);
        }
    }
}
