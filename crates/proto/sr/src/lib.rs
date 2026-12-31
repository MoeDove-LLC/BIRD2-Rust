//! Protocol `sr`: segment routing over MPLS (RFC 8660) in one area of an IGP.
//!
//! There are two layers. The lower one is everything about SIDs which needs no timers, tables or link states: SIDs
//! of others with their conflicts, our own ones, and entries and paths made of them. The upper one connects it
//! to the daemon. The design is in `docs/LABELS.md`, options and commands are in `docs/MPLS.md`. Several areas, mapping
//! servers, policies (RFC 9256) and repair paths are not written yet.
//!
//! # The interface between the layers
//!
//! One [`Speaker`] is the whole of segment routing on a router. It is told what happens, and says what
//! has to be done. While it makes entries, it asks its [`Outside`] for labels.
//!
//! | Event | Who knows it |
//! |---|---|
//! | [`Speaker::set_record`] | [`bird_core::linkstate`]: the record of each key in a message about changes |
//! | [`Speaker::set_neighbor`] | the same: interface, address and router ID of all neighbors |
//! | [`Speaker::set_route`] | the best route of the IGP for each network, those without a SID included |
//! | [`Speaker::label_changed`] | LDP, for each network whose labels from neighbors have changed |
//! | [`Speaker::set_interface`], [`Speaker::reconfigure`], [`Speaker::shutdown`] | configuration |
//! | [`Speaker::timeout`] at [`Speaker::next_time`] | one timer |
//!
//! After every event, or after several of them, [`Speaker::next_action`] is called until it returns
//! nothing. Changes are collected until then: when many records and routes come at once, each network is
//! looked at once. Nothing depends on the order of events, and what is the same as before is not
//! repeated.
//!
//! ```
//! use bird_core::lib::{Btime, Ip4, NetAddr};
//! use bird_core::linkstate::*;
//! use bird_proto_sr::*;
//! use std::rc::Rc;
//!
//! struct Labels(u32);
//! impl Outside for Labels {
//!     fn new_label(&mut self) -> Option<u32> {
//!         self.0 += 1;
//!         Some(self.0)
//!     }
//! }
//!
//! let (now, ours, other) = (Btime::now_mono(), Ip4::new(192, 0, 2, 1), Ip4::new(192, 0, 2, 2));
//! let block = |start, length| LabelBlocks::new([LabelBlock { start, length }]);
//! let mut speaker = Speaker::new(now, Options::new(ours.0, block(16000, 8000), block(15000, 1000)));
//!
//! // A neighbor with other labels than ours announces the index 7 for a network, and wants its label.
//! let network = NetAddr::ip4(Ip4::new(198, 51, 100, 1), 32);
//! let sid = PrefixSid { algorithm: 0, flags: SidFlags::NO_PHP, sid: SidValue::Index(7), count: 1 };
//! let prefix =
//!     LsPrefix { net: network.clone(), flags: PrefixFlags::NODE, sids: [sid].into_iter().collect() };
//! let caps =
//!     SrCaps { algorithms: [0].into_iter().collect(), global: block(20000, 1000), ..SrCaps::default() };
//! let key = LsKey::Router(other.0);
//! let record = LsNode { prefixes: vec![prefix], sr: Some(Box::new(caps)), ..LsNode::new(key) };
//! speaker.set_record(key, Some(&Rc::new(record)));
//! let gateway = Ip4::new(10, 0, 0, 2).into();
//! speaker.set_neighbor(2, gateway, Some(other.0));
//! let to = RouteHop { gateway, iface: 2, weight: 0, onlink: false };
//! speaker.set_route(&network, Some(&Route::Via { hops: [to].into_iter().collect(), metric: 10, origin: None }));
//!
//! let mut labels = Labels(999);
//! let mut next = || speaker.next_action(now, &mut labels);
//! // Packets which come with our label for the index 7, and those of our own users
//! let hops = vec![Hop { to, label: Some(20007) }];
//! assert_eq!(next(), Some(Action::Entry { label: 16007, entry: Some(Entry::Forward(hops.clone())) }));
//! assert_eq!(next(), Some(Action::Path { net: network, metric: 10, label: Some(16007), hops }));
//! // The adjacency with the neighbor
//! let hops = vec![Hop { to, label: None }];
//! assert_eq!(next(), Some(Action::Entry { label: 1000, entry: Some(Entry::Forward(hops)) }));
//! let Some(Action::Announce(Some(announcement))) = next() else { panic!() };
//! assert_eq!(announcement.adjacencies[0].1.label, 1000);
//! assert_eq!(next(), None);
//! ```
//!
//! The order of actions matters. New entries come first, and before a path which tells others our label.
//! Then comes [`Action::Announce`], since neighbors use labels as soon as they know them: requests to the
//! kernel have to be finished there. Old entries are removed after that, and at last their labels are free.
//!
//! Left to the outside:
//! - The first call of [`Speaker::next_action`] comes when all routes are told which exist already. It announces our
//!   block, and others would send labels before we know what to do with them.
//! - One area. Records of several areas belong to several routers with the same ID, which is not written yet.
//! - Routes come from the IGP only, never from a protocol of paths. A network of an interface of ours is
//!   [`Route::Local`]. The origin of others is the attribute `ospf_router_id` of routes inside of the area.
//! - Labels of both blocks have to be ours. They are leased when they get an entry and returned with it. While
//!   [`Speaker::block_change`] tells a time, there are labels of two global blocks.
//! - [`Announcement::into_wish`] makes a wish for the IGP. SIDs of networks which are not on this router are not
//!   in it, as there is no entry for them.
//! - Entries and paths have no MTU and no TTL. An entry never makes a packet larger, and a path adds one label,
//!   which the kernel subtracts from the MTU of the interface. What happens to TTL and traffic class (RFC
//!   3443, RFC 3270) is one setting of the kernel for all protocols.
//! - Mistakes in the configuration are found by [`Options::check`] and [`Options::check_label`]. With wrong
//!   options the speaker works nevertheless, but not as the user wants.
//! - Commands use [`Speaker::sids`], [`Speaker::conflicts`], [`Speaker::class`] and
//!   [`Speaker::adjacencies`], and `label_describe` uses [`Speaker::label`].
//!
//! # Rules which the RFCs leave open
//!
//! - Several routers may announce different SIDs for one prefix. That of the lowest router ID is used, as all
//!   routers must choose the same one. This comes before the choice between prefixes with one index
//!   (RFC 8660 2.5.1), and a prefix which loses there does not get another of its indexes.
//! - SIDs with algorithms which we do not have take part in this, since they do at our neighbors. When one of them
//!   gets the index, there is no entry for it. So do SIDs of networks without a route: a lost route must not
//!   give a label to somebody else.
//! - There is an entry for each of our own SIDs, also when neighbors should remove the label before.
//! - A next router which has a label for a SID may have no way for it itself, when all routers behind it do no
//!   segment routing. Packets are lost there, as with LDP. We cannot see that without its tables.
//! - Labels of a changed global block stay beside the new ones for [`Options::label_rest`], also those of indexes
//!   for which the new one is too small. When some of them get another meaning, no global block is announced
//!   and no new label is used for this time. Configured labels of adjacencies stay if they are not concerned,
//!   and rest in the same way before they lead to another router.
//!
//! # Limits
//!
//! Everything which is stored belongs to a SID in a record of the IGP, to a route or to a neighbor. A SID takes
//! about 550 octets here, and at least 24 in an LSA. From one router, 65536 SIDs are used. Ranges
//! of prefixes are not expanded. A changed record costs n log n for its own SIDs, however many others claim the same
//! indexes. All routers with the same prefix are in one short list, which is searched when one of them changes:
//! 60000 of them, one after the other, take 0.3 s. A changed neighbor costs one walk through all networks.
//!
//! # Inside
//!
//! | Module | Content |
//! |---|---|
//! | `sids` | SIDs in a record, and which of them cannot be used |
//! | `conflicts` | who gets an index or a label |
//! | `blocks` | indexes to labels and back, changes of our blocks |
//! | `adjacencies` | labels for neighbors |
//! | `database` | classes, their SIDs and routes, next hops and the routers behind them |
//! | `speaker` | connects them |
//! | `proto` | the instance: hooks, the timer, what follows from actions, waiting for the kernel, restarts |
//! | `igp` | records and neighbors from the IGP, and what it shall announce |
//! | `routes` | from routes to networks with SIDs, from paths and entries to the tables, labels of LDP |
//! | `labels` | reservation of blocks, leases |
//! | `config` | options |
//! | `show` | commands |
//!
//! `tests/network.rs` runs networks of daemons.
//!
//! `cargo run --release -p bird-proto-sr --example sr_load` measures time and memory.

mod adjacencies;
mod blocks;
mod config;
mod conflicts;
mod database;
mod igp;
mod labels;
mod options;
mod proto;
mod routes;
mod show;
mod sids;
mod speaker;
#[cfg(test)]
mod tests;

pub use options::*;
pub use proto::SR;
pub use sids::Unused;
pub use speaker::*;
