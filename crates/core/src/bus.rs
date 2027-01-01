//! Asynchronous messages between protocols (`lib/pubsub.c`), also used for
//! events watched by BMP and MRT.

use crate::evloop::{Owned, Owner};
use crate::proto::ProtoId;
use crate::Core;
use std::any::Any;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

pub type BusHook = Rc<dyn Fn(&mut Core, &dyn Any)>;
pub type SubscribeHook = Rc<dyn Fn(&mut Core)>;

struct Subscriber {
    pid: ProtoId,
    topic: Rc<str>,
    hook: BusHook,
}
struct Publisher {
    pid: ProtoId,
    topic: Rc<str>,
    hook: SubscribeHook,
    /// The hook is already in the deferred queue.
    asked: Cell<bool>,
}

/// Number of a subscriber or a publisher
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Registration(u64);

/// Registrations in the order in which they were made. Queued calls refer to them weakly,
/// so nothing is delivered after [`Core::bus_leave`].
#[derive(Default)]
pub struct Bus {
    subscribers: BTreeMap<u64, Rc<Subscriber>>,
    publishers: BTreeMap<u64, Rc<Publisher>>,
    last: u64,
}
impl Bus {
    fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }
    fn topic(&self, r: Registration) -> Option<&str> {
        let topic = self.subscribers.get(&r.0).map(|s| &s.topic);
        topic.or_else(|| self.publishers.get(&r.0).map(|p| &p.topic)).map(|t| &**t)
    }
    pub(crate) fn contains(&self, r: Registration) -> bool {
        self.topic(r).is_some()
    }
    pub(crate) fn remove(&mut self, r: Registration) {
        self.subscribers.remove(&r.0);
        self.publishers.remove(&r.0);
    }
}

/// Topic of events of BGP sessions, see [`crate::bgpwatch`].
pub const TOPIC_BGP: &str = "bgp";
/// Topic of BGP messages and changes of states of connections.
pub const TOPIC_BGP_MESSAGES: &str = "bgp-messages";

/// Request for VLANs and tunnels on a bridge port, sent by EVPN to the topic
/// `vlan:<bridge>` (`struct vlan_request`).
#[derive(Clone, Debug)]
pub struct VlanRequest {
    pub iface: Rc<crate::iface::Iface>,
    index: u32,
    master: u32,
    generation: u64,
    pub owner: ProtoId,
    /// Update or withdraw.
    pub update: bool,
    /// VLAN ID and VNI.
    pub vlans: Vec<(u32, u32)>,
}

impl VlanRequest {
    /// Capture the attachment before the bus defers delivery. Even the same
    /// interface object may have become a different port by then.
    pub fn new(iface: Rc<crate::iface::Iface>, owner: ProtoId, update: bool, vlans: Vec<(u32, u32)>) -> Self {
        let index = iface.index.get();
        let master = iface.master_index.get();
        let generation = iface.attachment_generation();
        Self { iface, index, master, generation, owner, update, vlans }
    }

    pub fn port(&self, core: &Core, bridge: u32) -> Option<(u32, u64)> {
        let i = core.if_find_by_index(self.index)?;
        let master = core.if_find_by_index(bridge)?;
        (self.master == bridge
            && i.master_index.get() == bridge
            && i.master.borrow().as_ref().is_some_and(|m| Rc::ptr_eq(m, &master))
            && Rc::ptr_eq(&i, &self.iface)
            && i.attachment_generation() == self.generation)
            .then_some((self.index, self.generation))
    }
}

impl Core {
    /// Receive messages of a topic. All its publishers are asked by their hook
    /// to send the current state. They are asked once for all subscribers which
    /// come at the same time.
    pub fn bus_subscribe(&mut self, pid: ProtoId, topic: &str, hook: BusHook) {
        let number = self.bus.next();
        self.bus.subscribers.insert(number, Rc::new(Subscriber { pid, topic: topic.into(), hook }));
        self.note_owned(Owner::Proto(pid), Owned::Bus(Registration(number)));
        let publishers = self.bus.publishers.values().filter(|p| &*p.topic == topic && !p.asked.replace(true));
        for p in publishers.cloned().collect::<Vec<_>>() {
            let publisher = Rc::downgrade(&p);
            let ask = move |core: &mut Core| {
                if let Some(p) = publisher.upgrade() {
                    p.asked.set(false);
                    (p.hook)(core);
                }
            };
            self.defer_for(p.pid, ask);
        }
    }
    /// Register a publisher, whose hook is called for new subscribers. Those
    /// which are already there get only later messages, so the publisher should
    /// send its state after this call.
    pub fn bus_attach(&mut self, pid: ProtoId, topic: &str, hook: SubscribeHook) {
        let number = self.bus.next();
        self.bus.publishers.insert(number, Rc::new(Publisher { pid, topic: topic.into(), hook, asked: Cell::new(false) }));
        self.note_owned(Owner::Proto(pid), Owned::Bus(Registration(number)));
    }
    /// Cheap test whether anybody listens.
    pub fn bus_has_subscribers(&self, topic: &str) -> bool {
        self.bus.subscribers.values().any(|s| &*s.topic == topic)
    }
    /// Send a message to all present subscribers through the deferred queue.
    pub fn bus_publish(&mut self, topic: &str, msg: Rc<dyn Any>) {
        let subscribers = self.bus.subscribers.values().filter(|s| &*s.topic == topic);
        for s in subscribers.cloned().collect::<Vec<_>>() {
            let (subscriber, msg) = (Rc::downgrade(&s), msg.clone());
            let deliver = move |core: &mut Core| {
                if let Some(s) = subscriber.upgrade() {
                    (s.hook)(core, &*msg)
                }
            };
            self.defer_for(s.pid, deliver);
        }
    }
    /// Remove all registrations of a protocol, optionally of one topic only.
    pub fn bus_leave(&mut self, pid: ProtoId, topic: Option<&str>) {
        for r in self.owned_registrations(pid) {
            if topic.is_none() || self.bus.topic(r) == topic {
                self.bus.remove(r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Deferred;
    use std::cell::RefCell;

    type Log = Rc<RefCell<Vec<String>>>;

    /// Deliver queued calls as `Core::run_deferred` does, which needs instances
    /// of protocols.
    fn deliver(core: &mut Core) {
        while let Some(d) = core.deferred.pop_front() {
            match d.work {
                Deferred::Call(_, f) => f(core),
                _ => unreachable!("the bus uses calls only"),
            }
        }
    }
    fn subscribe(core: &mut Core, log: &Log, topic: &str, name: &'static str) {
        let log = log.clone();
        let hook = move |_: &mut Core, msg: &dyn Any| {
            let msg = msg.downcast_ref::<u32>().expect("unexpected type of message");
            log.borrow_mut().push(format!("{name} {msg}"));
        };
        core.bus_subscribe(ProtoId::NONE, topic, Rc::new(hook));
    }
    fn attach(core: &mut Core, log: &Log, topic: &'static str) {
        let log = log.clone();
        let hook = move |core: &mut Core| {
            log.borrow_mut().push("asked".into());
            core.bus_publish(topic, Rc::new(0u32));
        };
        core.bus_attach(ProtoId::NONE, topic, Rc::new(hook));
    }

    #[test]
    fn messages_go_to_subscribers_of_the_topic() {
        let (mut core, log) = (Core::new(vec![]), Log::default());
        subscribe(&mut core, &log, "a", "first");
        subscribe(&mut core, &log, "b", "other");
        subscribe(&mut core, &log, "a", "second");
        assert!(core.bus_has_subscribers("b") && !core.bus_has_subscribers("c"));
        core.bus_publish("a", Rc::new(1u32));
        core.bus_publish("a", Rc::new(2u32));
        core.bus_publish("c", Rc::new(3u32));
        assert!(log.borrow().is_empty(), "nothing is called synchronously");
        deliver(&mut core);
        assert_eq!(*log.borrow(), ["first 1", "second 1", "first 2", "second 2"]);
    }

    #[test]
    fn publishers_are_asked_once_for_new_subscribers() {
        let (mut core, log) = (Core::new(vec![]), Log::default());
        attach(&mut core, &log, "a");
        deliver(&mut core);
        assert!(log.borrow().is_empty());
        subscribe(&mut core, &log, "a", "first");
        subscribe(&mut core, &log, "a", "second");
        deliver(&mut core);
        assert_eq!(*log.borrow(), ["asked", "first 0", "second 0"]);
        // Later subscribers cause another question.
        log.borrow_mut().clear();
        subscribe(&mut core, &log, "a", "third");
        deliver(&mut core);
        assert_eq!(*log.borrow(), ["asked", "first 0", "second 0", "third 0"]);
    }

    #[test]
    fn nothing_is_delivered_after_leaving() {
        let (mut core, log) = (Core::new(vec![]), Log::default());
        attach(&mut core, &log, "a");
        subscribe(&mut core, &log, "a", "first");
        subscribe(&mut core, &log, "b", "other");
        core.bus_publish("a", Rc::new(1u32));
        core.bus_publish("b", Rc::new(2u32));
        core.bus_leave(ProtoId::NONE, Some("a"));
        deliver(&mut core);
        assert_eq!(*log.borrow(), ["other 2"]);
        core.bus_publish("b", Rc::new(3u32));
        core.bus_leave(ProtoId::NONE, None);
        deliver(&mut core);
        assert_eq!(*log.borrow(), ["other 2"]);
        assert!(!core.bus_has_subscribers("b"));
    }
}
