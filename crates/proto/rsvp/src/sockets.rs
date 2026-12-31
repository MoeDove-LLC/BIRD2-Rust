//! Interfaces and sockets. Each interface has a socket of its own. So a flood from one link does not fill the queue
//! of others, and packets for neighbors which do not answer the kernel do not hold up those for others. Messages
//! which come from interfaces without RSVP go on as any other packet. We write the IP headers of what we send.

use crate::config::IfaceConfig;
use crate::options::InterfaceOptions;
use crate::packet::{ip_packets, IP_PROTOCOL};
use crate::proto::Rsvp;
use crate::speaker::{Arrival, Datagram, Packet};
use crate::trace;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sys::strerror;
use bird_core::sys::sysctl::router_alert_obstacles;
use std::collections::BTreeMap;

/// Pause between attempts to open a socket.
const RETRY: Btime = Btime::secs(10);
/// So many packets are sent before the clock is looked at.
const PACKETS_TOGETHER: usize = 64;

/// An interface where RSVP is spoken now.
pub(crate) struct Link {
    pub iface: Rc<Iface>,
    pub cf: Rc<IfaceConfig>,
    /// Our address there
    pub local: Ip4,
    pub mtu: u32,
    pub sk: Option<SockId>,
    /// Packets of one message which the socket has not taken yet, with its next hop
    unsent: (Ip4, Vec<Vec<u8>>),
    /// The hook `tx` will tell when there is space again.
    is_blocked: bool,
}
impl Link {
    fn options(&self) -> InterfaceOptions {
        InterfaceOptions {
            mtu: self.mtu as usize,
            refresh: self.cf.refresh,
            hello: self.cf.hello,
            ..InterfaceOptions::new(self.local)
        }
    }
    /// Is the address on this link, without a router between?
    pub fn has_neighbor(&self, a: Ip4) -> bool {
        self.iface.addrs.borrow().iter().any(|x| x.prefix.contains(a.into()))
    }
}

impl Rsvp {
    fn wanted_links(&self, core: &Core) -> BTreeMap<u32, Link> {
        let link = |(i, local): (&Rc<Iface>, Ip4)| {
            let cf = iface_patt_find(&self.conf().ifaces, i, None)?.clone();
            let (iface, mtu, unsent) = (i.clone(), i.mtu.get(), (local, vec![]));
            Some((i.index.get(), Link { iface, cf, local, mtu, sk: None, unsent, is_blocked: false }))
        };
        core.path_links().filter_map(link).collect()
    }
    pub(crate) fn update_links(&mut self, core: &mut Core) {
        let wanted = self.wanted_links(core);
        let mut old = std::mem::replace(&mut self.links, wanted);
        let mut changed = vec![];
        for (index, link) in &mut self.links {
            match old.remove(index) {
                Some(mut before) if Rc::ptr_eq(&before.iface, &link.iface) => {
                    link.unsent = std::mem::take(&mut before.unsent);
                    (link.sk, link.is_blocked) = (before.sk, before.is_blocked);
                    if before.options() != link.options() {
                        changed.push((*index, Some(link.options())));
                    }
                }
                before => {
                    if let Some(b) = before {
                        changed.push((*index, None));
                        close_link(core, self.id, b);
                        self.writers.push(*index);
                    }
                    core.mpls_use_iface(self.id, &link.iface, true);
                    changed.push((*index, Some(link.options())));
                }
            }
        }
        for (index, link) in old {
            close_link(core, self.id, link);
            self.writers.push(index);
            changed.push((index, None));
        }
        for (index, options) in changed {
            self.tell(core, |s, now, routes| s.set_interface(now, routes, index, options));
        }
        self.open_sockets(core);
        self.check_settings(core);
    }
    /// Commands for settings of the kernel which keep messages for other routers away from us, and what is wrong
    pub(crate) fn wrong_settings(&self) -> BTreeMap<String, &'static str> {
        let found = |l: &Link| router_alert_obstacles(&l.iface.name);
        self.links.values().flat_map(found).map(|(why, command)| (command, why)).collect()
    }
    /// Tell the administrator once.
    fn check_settings(&mut self, core: &Core) {
        let wrong = self.wrong_settings();
        for (command, why) in wrong.iter().filter(|(c, _)| !self.logged_commands.contains(*c)) {
            log_warn!(
                "{}: {why}, so LSPs of others cannot go through this router, run: {command}",
                self.name(core)
            );
        }
        self.logged_commands = wrong.into_keys().collect();
    }

    /// Open sockets which are missing. What does not work is tried again after a while.
    pub(crate) fn open_sockets(&mut self, core: &mut Core) {
        let pid = self.id;
        let mut failed = false;
        let mut note = |core: &Core, r: SkResult<SockId>, what: &str| {
            r.inspect_err(|e| {
                failed = true;
                log_err!("{}: Cannot open socket for {what}: {e}", core.protos[pid].name);
            })
            .ok()
        };
        for link in self.links.values_mut().filter(|l| l.sk.is_none()) {
            let opened = open_socket(core, pid, &link.iface);
            link.sk = note(core, opened, &link.iface.name);
        }
        if failed {
            self.sockets_retry = Some(core.now() + RETRY);
        }
    }
    pub(crate) fn close_sockets(&mut self, core: &mut Core) {
        std::mem::take(&mut self.links).into_values().for_each(|l| close_link(core, self.id, l));
        self.writers.clear();
    }
    /// The kernel has refused a packet, for example as the interface was just turned off.
    fn socket_error(&mut self, core: &Core, iface: u32, errno: i32) {
        let name = self.links.get(&iface).map_or_else(String::new, |l| l.iface.name.to_string());
        self.log_limited(core, Level::Warn, format_args!("Error on socket for {name}: {}", strerror(errno)));
    }

    fn receive(&mut self, core: &mut Core, data: &[u8], info: &RxInfo) {
        if core.protos[self.id].state != PState::Up || info.truncated || !info.faddr.is_ip4() {
            return;
        }
        let at = Arrival {
            iface: info.lifindex,
            from: info.faddr.to_ip4(),
            to: info.laddr.to_ip4(),
            ttl: info.ttl as u8,
        };
        trace::message(core, self.id, "Received from", at.from, data);
        self.tell(core, |s, now, routes| s.receive(now, routes, &at, data));
        self.wake(core);
    }
    /// Is there something from a neighbor which we have not seen yet?
    pub(crate) fn has_unread(&self, core: &Core) -> bool {
        self.links.values().filter_map(|l| l.sk).any(|sk| core.sk_rx_ready(sk))
    }

    /// Send what the speaker has for neighbors, as long as sockets take it. `false` when others should have
    /// their turn before the rest.
    pub(crate) fn transmit(&mut self, core: &mut Core) -> bool {
        self.tables.finish(core);
        while let Some(iface) = self.writers.pop() {
            for i in 1.. {
                if !self.transmit_one(core, iface) {
                    break;
                }
                if i % PACKETS_TOGETHER == 0 && core.is_turn_over() {
                    self.writers.push(iface);
                    return false;
                }
            }
        }
        true
    }
    /// Is there a socket which has not taken everything?
    pub(crate) fn has_unsent(&self) -> bool {
        self.links.values().any(|l| l.is_blocked)
    }
    /// Send one packet. `false` when there is none, or no space.
    fn transmit_one(&mut self, core: &mut Core, iface: u32) -> bool {
        let link = self.links.get(&iface);
        if link.is_some_and(|l| l.is_blocked) {
            return false;
        }
        if link.is_none_or(|l| l.unsent.1.is_empty()) {
            let Some(d) = self.speaker.transmit(core.now(), iface) else { return false };
            self.divide(core, iface, d);
        }
        // What the kernel refuses is lost. Neighbors get everything which matters again.
        let Some(l) = self.links.get_mut(&iface) else { return true };
        if let (Some(packet), Some(sk)) = (l.unsent.1.pop(), l.sk) {
            l.is_blocked = core.sk_send_to(sk, &packet, l.unsent.0.into(), 0) == SkSend::Sleep;
        }
        true
    }
    /// Make the packets of a message.
    fn divide(&mut self, core: &Core, iface: u32, d: Datagram) {
        let Some(link) = self.links.get_mut(&iface) else { return };
        let to = d.to.address;
        let mut packets = match d.packet {
            Packet::Message(m) => {
                trace::message(core, self.id, "Sending to", to, &m);
                self.packet_id = self.packet_id.checked_add(1).unwrap_or(1);
                ip_packets(d.source, to, d.ttl, self.packet_id, &m, link.mtu as usize, false)
            }
            Packet::Whole(packets) => {
                if let Some(first) = packets.first() {
                    trace::packet(core, self.id, to, first);
                }
                packets
            }
        };
        // They are taken from the end.
        packets.reverse();
        link.unsent = (to, packets);
    }
    fn has_space(&mut self, core: &mut Core, iface: u32) {
        if let Some(l) = self.links.get_mut(&iface) {
            l.is_blocked = false;
            self.writers.push(iface);
            self.wake(core);
        }
    }
}

fn close_link(core: &mut Core, pid: ProtoId, l: Link) {
    core.mpls_use_iface(pid, &l.iface, false);
    if let Some(sk) = l.sk {
        core.sk_close(sk);
    }
}
fn open_socket(core: &mut Core, pid: ProtoId, i: &Rc<Iface>) -> SkResult<SockId> {
    let index = i.index.get();
    let mut par = SockParams::new(SkType::Ip);
    (par.af, par.dport) = (Some(Af::Ip4), IP_PROTOCOL.into());
    par.iface = Some(i.clone());
    par.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX | SkFlags::ROUTER_ALERT | SkFlags::HDRINCL;
    par.priority = Some(SK_PRIORITY_CONTROL);
    par.rx_queue = RX_QUEUE;
    par.hooks = SockHooks {
        rx: proto_rx(pid, |p: &mut Rsvp, core, _, data, info| {
            p.receive(core, data, info);
            data.len()
        }),
        tx: proto_tx(pid, move |p: &mut Rsvp, core, _| p.has_space(core, index)),
        err: proto_err(pid, move |p: &mut Rsvp, core, _, errno| p.socket_error(core, index, errno)),
        accept: None,
    };
    core.sk_open(Owner::Proto(pid), par)
}
