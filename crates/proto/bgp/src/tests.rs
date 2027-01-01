//! Tests of UPDATE messages without connections: messages made by one instance are
//! handed over to another one, or written by hand.

mod codec;
mod exchange;
mod fuzz;
mod indirect;
mod origin;
mod paths;
mod prefix_sid;
mod received;
mod rfc;
mod selection;
mod sessions;

use crate::caps::Caps;
use crate::proto::{BgpProto, LabelStacks, SessionInfo, Side, HEADER_LENGTH, MAX_MESSAGE_LENGTH};
use crate::BGP;
use bird_core::prelude::*;
use bird_core::table::RaMode;
use bird_testkit::Lab;
use std::any::Any;

/// The stand-ins skip both incoming connection lookup (local port) and
/// the object lock for static neighbors (remote port).
pub(crate) fn assert_distinct_ports(lab: &Lab, names: impl IntoIterator<Item = impl AsRef<str>>) {
    use std::collections::BTreeSet;

    let mut addresses = BTreeSet::new();
    let mut local = BTreeSet::new();
    let mut remote = BTreeSet::new();
    for name in names {
        let cf = lab.proto(name.as_ref()).cf.spec::<Rc<crate::config::BgpConfig>>();
        addresses.insert((cf.local_ip, cf.remote_ip));
        assert!(local.insert(cf.local_port), "duplicate local port {}", cf.local_port);
        assert!(remote.insert(cf.remote_port), "duplicate remote port {}", cf.remote_port);
    }
    assert_eq!(addresses.len(), 1);
}

/// The protocol with an open session from its start.
struct Offline(BgpProto);

impl Proto for Offline {
    fn as_any(&self) -> &dyn Any {
        &self.0
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        &mut self.0
    }
    fn id(&self) -> ProtoId {
        self.0.id
    }
    fn start(&mut self, core: &mut Core) -> PState {
        let p = &mut self.0;
        let conf = p.conf.clone();
        p.local_id = core.proto_router_id(&p.cf);
        p.hostname = core.proto_hostname(&p.cf);
        if conf.confederation != 0 && !p.is_interior {
            p.public_as = conf.confederation;
        }
        if conf.rr_client {
            p.rr_cluster_id = if conf.rr_cluster_id != 0 { conf.rr_cluster_id } else { p.local_id };
        }
        p.as4_session = conf.enable_as4;
        p.conn = Some(Side::Out);
        if conf.multihop.is_none() {
            p.neigh = core.neigh_find(p.id, p.remote_ip, None, NeighFlags::STICKY);
        }
        for c in &mut p.channels {
            c.active = true;
            let addr = c.conf.next_hop_addr;
            c.next_hop_addr = if addr.is_zero() { p.local_ip } else { addr };
            c.ext_next_hop = c.conf.ext_next_hop;
            (c.add_path_rx, c.add_path_tx) = (c.conf.add_path.rx, c.conf.add_path.tx);
            // The neighbor has the same capability.
            let labels = c.conf.multiple_labels.count();
            c.labels = LabelStacks::new(c.conf.multiple_labels, labels, labels);
            core.channels[c.id].ra_mode = match () {
                _ if c.add_path_tx => RaMode::Any,
                _ if c.conf.secondary => RaMode::Accepted,
                _ => RaMode::Optimal,
            };
        }
        for i in 0..p.channels.len() {
            p.begin_validation(core, i);
            if p.channels[i].conf.export_table {
                core.channel_setup_out_table(p.channels[i].id);
            }
            if p.channels[i].conf.import_table {
                core.channel_setup_in_table(p.channels[i].id);
                core.channels[p.channels[i].id].reloadable = true;
            }
        }
        core.proto_setup_mpls_map(p.id, Rts::Bgp);
        p.publish_info(core);
        PState::Up
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        self.0.rt_notify(core, ch, n, new, old)
    }
    fn preexport(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        self.0.preexport(core, ch, n, r)
    }
    fn preexport_update(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        self.0.preexport_update(core, ch, n, r)
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.0.reconfigure(core, new)
    }
    fn postexport(&mut self, core: &Core, ch: ChannelId, n: &NetAddr, r: &Rte, silent: bool) -> bool {
        self.0.postexport(core, ch, n, r, silent)
    }
    fn export_table_attr(&self, ch: ChannelId, r: &Rte) -> Option<Eattr> {
        self.0.export_table_attr(ch, r)
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        self.0.reload_routes(core, ch)
    }
    fn refill_routes(&mut self, core: &mut Core, ch: ChannelId) {
        self.0.refill_routes(core, ch)
    }
    fn channel_reconfigure(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        new: &Rc<ChannelConfig>,
        import_changed: &mut bool,
        export_changed: &mut bool,
    ) -> bool {
        self.0.channel_reconfigure(core, ch, new, import_changed, export_changed)
    }
}

/// One daemon with several sessions.
struct Wire {
    lab: Lab,
}

impl Wire {
    /// Interfaces `eth0` with 10.0.0.1/24 and 2001:db8::1/64, `eth1` with
    /// 10.0.1.1/24.
    fn new(others: &[&'static ProtoClass], config: &str) -> Wire {
        static OFFLINE: ProtoClass = ProtoClass {
            init: |core, pid, cf| {
                let mut p = BgpProto::new(core, pid, cf);
                p.remote_id = p.remote_ip.to_ip4().0;
                Box::new(Offline(p))
            },
            ..BGP
        };
        let mut classes = vec![&OFFLINE];
        classes.extend(others);
        let mut lab = Lab::new(&classes);
        lab.iface("eth0", 1, &["10.0.0.1/24", "2001:db8::1/64", "fe80::1/64"]);
        lab.iface("eth1", 2, &["10.0.1.1/24"]);
        lab.configure(config);
        Wire { lab }
    }

    fn with<R>(&mut self, name: &str, f: impl FnOnce(&mut BgpProto, &mut Core) -> R) -> R {
        let pid = self.lab.core.protos.iter().find(|(_, p)| &*p.name == name).map(|(id, _)| id);
        let pid = pid.expect("no such protocol");
        let r = self.lab.run(|core| core.with_proto(pid, f));
        self.lab.settle();
        r.expect("not a BGP protocol")
    }
    fn info(&mut self, name: &str) -> Rc<SessionInfo> {
        self.with(name, |p, _| p.info.clone())
    }

    /// Declare the peer's OPEN before injecting routes.
    fn peer_caps(&mut self, name: &str, mut caps: Caps) {
        caps.finish();
        self.with(name, |p, _| {
            let conn = &mut p.conns[Side::Out];
            conn.ext_messages = p.conf.enable_extended_messages && caps.ext_messages;
            conn.remote_caps = caps;
        });
    }

    /// Whole UPDATE with the given body
    fn packet(body: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0xff; 16];
        pkt.extend(((HEADER_LENGTH + body.len()) as u16).to_be_bytes());
        pkt.push(2);
        pkt.extend(body);
        pkt
    }
    /// Hand a body of UPDATE over. Returns the subcode of an error.
    fn receive(&mut self, name: &str, body: &[u8]) -> Result<(), u8> {
        let pkt = Wire::packet(body);
        let update = |p: &mut BgpProto, core: &mut Core| {
            let result = p.rx_update(core, &pkt);
            core.rte_updates_done();
            result
        };
        self.with(name, update).map_err(|e| e.subcode)
    }
    /// Bodies of all messages which wait for transmission.
    fn sent(&mut self, name: &str) -> Vec<Vec<u8>> {
        self.sent_limited(name, MAX_MESSAGE_LENGTH)
    }
    fn sent_limited(&mut self, name: &str, max_length: usize) -> Vec<Vec<u8>> {
        self.with(name, |p, core| {
            let mut out = vec![];
            for i in 0..p.channels.len() {
                let mut buf = vec![];
                while p.create_update(core, i, &mut buf, max_length - HEADER_LENGTH) {
                    assert!(buf.len() <= max_length - HEADER_LENGTH);
                    out.push(std::mem::take(&mut buf));
                    assert!(out.len() < 100_000, "endless transmission");
                }
                assert!(buf.is_empty());
                assert!(p.channels[i].tx.is_empty());
            }
            out
        })
    }
    /// Hand everything sent by one instance over to another one. Returns the number
    /// of messages.
    fn pass(&mut self, from: &str, to: &str) -> usize {
        let msgs = self.sent(from);
        for m in &msgs {
            assert_eq!(self.receive(to, m), Ok(()), "{m:02x?}");
        }
        msgs.len()
    }
    /// Output of `show route` without the time and the header.
    fn show(&mut self, args: &str) -> Vec<String> {
        let out = self.lab.cli(&format!("show route {args}"));
        // Without codes of the protocol of clients
        let text = |l: &str| l.get(if l.starts_with(' ') { 1 } else { 5 }..).unwrap_or("").to_string();
        let lines = out.lines().map(text).filter(|l| !l.is_empty() && !l.starts_with("Table"));
        lines.map(|l| strip_time(&l)).collect()
    }
}

/// Remove the column with the time of the last change.
fn strip_time(line: &str) -> String {
    let mut s = line.to_string();
    if let (Some(a), Some(b)) = (s.find('['), s.find(']')) {
        let words: Vec<_> = s[a + 1..b].split(' ').collect();
        let keep: Vec<_> = words.iter().filter(|w| !w.contains(':')).copied().collect();
        s = format!("{}[{}]{}", &s[..a], keep.join(" "), &s[b + 1..]);
    }
    s.trim_end().into()
}

/// Octets written in the hexadecimal form with spaces.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap()).collect()
}

/// Body of UPDATE.
fn update(withdrawn: &str, attrs: &str, announced: &str) -> Vec<u8> {
    let (w, a, n) = (hex(withdrawn), hex(attrs), hex(announced));
    [&(w.len() as u16).to_be_bytes()[..], &w, &(a.len() as u16).to_be_bytes(), &a, &n].concat()
}

/// Split the three sections independently of the production decoder.
fn update_sections(body: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (withdrawn, rest) = body[2..].split_at(field_length(body));
    let (attrs, announced) = rest[2..].split_at(field_length(rest));
    (withdrawn, attrs, announced)
}

fn field_length(buf: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([buf[0], buf[1]]))
}

/// Read a whole path attribute, including its short or extended header.
fn find_attr(body: &[u8], code: u8) -> Option<Vec<u8>> {
    let (_, mut attrs, _) = update_sections(body);
    while !attrs.is_empty() {
        let len =
            if attrs[0] & 0x10 != 0 { 4 + field_length(&attrs[2..]) } else { 3 + usize::from(attrs[2]) };
        let (attr, rest) = attrs.split_at(len);
        if attr[1] == code {
            return Some(attr.to_vec());
        }
        attrs = rest;
    }
    None
}
