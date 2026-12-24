//! Asynchronous messages between protocols (`lib/pubsub.c`), also used for
//! events watched by BMP and MRT.

use crate::proto::ProtoId;
use crate::Core;
use std::any::Any;
use std::rc::Rc;

pub type BusHook = Rc<dyn Fn(&mut Core, &dyn Any)>;
pub type SubscribeHook = Rc<dyn Fn(&mut Core)>;

pub(crate) struct Subscriber {
    pub pid: ProtoId,
    pub topic: Rc<str>,
    pub hook: BusHook,
}
pub(crate) struct Publisher {
    pub pid: ProtoId,
    pub topic: Rc<str>,
    pub hook: SubscribeHook,
}

#[derive(Default)]
pub struct Bus {
    pub(crate) subscribers: Vec<Subscriber>,
    pub(crate) publishers: Vec<Publisher>,
}

/// Topic of events of BGP sessions, with messages of a type defined by the BGP
/// crate.
pub const TOPIC_BGP: &str = "bgp";

/// Request for VLANs and tunnels on a bridge port, sent by EVPN to the topic
/// `vlan:<bridge>` (`struct vlan_request`).
#[derive(Clone, Debug)]
pub struct VlanRequest {
    pub iface: Rc<crate::iface::Iface>,
    pub owner: ProtoId,
    /// Update or withdraw.
    pub update: bool,
    /// VLAN ID and VNI.
    pub vlans: Vec<(u32, u32)>,
}

impl Core {
    /// Receive messages of a topic. All its publishers are asked by their hook
    /// to send the current state.
    pub fn bus_subscribe(&mut self, pid: ProtoId, topic: &str, hook: BusHook) {
        self.bus.subscribers.push(Subscriber { pid, topic: topic.into(), hook });
        for p in &self.bus.publishers {
            if &*p.topic == topic {
                let hook = p.hook.clone();
                self.deferred.push_back(crate::Deferred::Call(p.pid, Box::new(move |c| hook(c))));
            }
        }
    }
    /// Register a publisher, whose hook is called for every new subscriber.
    pub fn bus_attach(&mut self, pid: ProtoId, topic: &str, hook: SubscribeHook) {
        self.bus.publishers.push(Publisher { pid, topic: topic.into(), hook });
    }
    /// Cheap test whether anybody listens.
    pub fn bus_has_subscribers(&self, topic: &str) -> bool {
        self.bus.subscribers.iter().any(|s| &*s.topic == topic)
    }
    /// Send a message to all subscribers through the deferred queue.
    pub fn bus_publish(&mut self, topic: &str, msg: Rc<dyn Any>) {
        for s in self.bus.subscribers.iter().filter(|s| &*s.topic == topic) {
            let (hook, msg) = (s.hook.clone(), msg.clone());
            self.deferred.push_back(crate::Deferred::Call(s.pid, Box::new(move |c| hook(c, &*msg))));
        }
    }
    /// Remove all registrations of a protocol, optionally of one topic only.
    pub fn bus_leave(&mut self, pid: ProtoId, topic: Option<&str>) {
        let keep = |p: ProtoId, t: &str| p != pid || topic.is_some_and(|x| x != t);
        self.bus.subscribers.retain(|s| keep(s.pid, &s.topic));
        self.bus.publishers.retain(|s| keep(s.pid, &s.topic));
    }
}
