//! Protocol `ldp`: distribution of labels for routes of an IGP (RFC 5036).
//!
//! There are two layers. The lower one is LDP for IPv4 without sockets, timers and tables: messages
//! ([`packet`]), the discovery of neighbors, their sessions, and the database of labels. The upper one connects
//! it to the daemon. The design is in `docs/LABELS.md`, options and commands are in `docs/MPLS.md`.
//!
//! Labels are distributed without requests (downstream unsolicited) and without waiting for
//! others (independent control), and all of them are kept (liberal retention). There is one label
//! space for all interfaces.
//!
//! # The interface between the layers
//!
//! One [`Speaker`] is the whole of LDP on a router. It is told what happens, together with the present
//! time, and says what has to be done. It never calls anything outside.
//!
//! | Event | Who knows it |
//! |---|---|
//! | [`Speaker::set_interface`], [`Speaker::interface_down`], [`Speaker::set_target`] | configuration and state of interfaces |
//! | [`Speaker::set_address`] | IPv4 addresses of all interfaces of the router |
//! | [`Speaker::set_route`] | the best route of the IGP for each network which shall have a label |
//! | [`Speaker::label_changed`] | labels of segment routing, when it runs beside LDP |
//! | [`Speaker::receive_hello`] | UDP sockets |
//! | [`Speaker::accept`], [`Speaker::connected`], [`Speaker::closed`], [`Speaker::receive`] | TCP sockets |
//! | [`Speaker::timeout`] at [`Speaker::next_time`] | one timer |
//! | [`Speaker::adjacency_failed`] | BFD, whose sessions follow [`Action::Adjacency`] |
//! | [`Speaker::reconfigure`], [`Speaker::restart_session`], [`Speaker::shutdown`] | configuration |
//!
//! After every event, or after several of them, [`Speaker::next_action`] is called until it returns
//! nothing. Changes are collected until then: when many routes come at once, each class is
//! looked at once.
//!
//! ```
//! use bird_lib::{Btime, Ip4, NetAddr};
//! use bird_proto_ldp::*;
//!
//! let (now, address) = (Btime::now_mono(), Ip4::new(192, 0, 2, 1));
//! let mut speaker = Speaker::new(now, Options::new(address.0, address.into()));
//! speaker.set_address(address, true);
//! speaker.set_interface(now, 2, Some(HelloTimes::LINK));
//! let hop = RouteHop { gateway: Ip4::new(10, 0, 0, 2).into(), iface: 2, weight: 0, onlink: false };
//! let route = Route::Via { hops: [hop].into_iter().collect(), metric: 10 };
//! speaker.set_route(&NetAddr::ip4(Ip4::new(192, 0, 2, 9), 32), Some(&route));
//!
//! let mut last_label = 99;
//! let mut new_label = || {
//!     last_label += 1;
//!     Some(last_label)
//! };
//! // The first Hello is sent now.
//! assert_eq!(speaker.next_time(), now);
//! speaker.timeout(now + Btime::secs(15));
//! while let Some(action) = speaker.next_action(now, &mut new_label) {
//!     match action {
//!         Action::SendHello { to, .. } => assert_eq!(to, Place::Link(2)),
//!         // The next hop has sent no Hello for the time of `HelloTimes::LINK`, so it does not speak LDP, and packets leave
//!         // without our label.
//!         Action::Entry { label, entry: Some(Entry::Forward(hops)), .. } => {
//!             assert_eq!((label, hops[0].to, hops[0].label), (100, hop, None));
//!         }
//!         other => panic!("{other:?}"),
//!     }
//! }
//! ```
//!
//! The order of actions matters. Changes of entries always come before [`Action::Write`], since a
//! neighbor may use a label as soon as it knows it. So requests to the kernel have to be finished there.
//! Messages are made by [`Speaker::transmit`] when the socket can take them, from the state at that
//! time. Therefore a route which has changed ten times is announced once, and a neighbor which
//! reads slowly costs no memory. Received data are handled in the opposite way: a neighbor which
//! does not read our answers is not read until it does ([`Action::Read`]). The last words of
//! [`Action::Close`] come after everything which the socket has taken before.
//!
//! Left to the outside:
//! - Which networks have labels: just those get a class for which there is a call of `set_route`. A
//!   route of a network without a gateway, and one to an address of ours, is [`Route::Local`].
//! - Keys of connections. [`Action::Neighbor`] tells the address of a neighbor before it connects.
//!   Whether a neighbor has a key is told to the speaker by [`NeighborOptions`].
//! - Datagrams on links are sent with TTL 1, segments always with TTL 255.
//! - [`Speaker::timeout`] should not be called before received data were processed, as others
//!   would be blamed for our own delay.
//! - How much is received at once. A message with a wildcard and a label is a search through all labels, so a
//!   call of [`Speaker::receive`] with a few PDUs is better than one with a large buffer.
//! - Reports are not limited. A neighbor can cause many of them.
//! - Commands use [`Speaker::neighbors`], [`Speaker::adjacencies`], [`Speaker::classes`] and
//!   [`Speaker::class`], where [`HopState`] says why a next hop has no label.
//!
//! # Inside
//!
//! | Module | Content |
//! |---|---|
//! | `packet` | octets to messages and back, PDUs, status codes |
//! | `discovery` | who sends Hellos where, and adjacencies |
//! | `session` | states of one connection, negotiation, KeepAlives |
//! | `database` | classes, their routes, next hops and the way to their neighbors |
//! | `exchange` | labels of one neighbor, and what it knows of ours |
//! | `speaker` | connects them |
//! | `proto` | the instance: hooks, the timer, what follows from actions, messages in the log |
//! | `sockets` | UDP and TCP sockets, the port shared by instances |
//! | `keys` | TCP-MD5 and TCP-AO |
//! | `routes` | from routes to classes, and from paths and entries to the tables |
//! | `config` | options |
//! | `show`, `trace` | commands, and messages for `debug { packets }` |
//!
//! `tests/network.rs` runs networks of daemons.
//!
//! `cargo run --release -p bird-proto-ldp --example ldp_load` measures time and memory.

mod config;
mod database;
mod discovery;
mod exchange;
mod keys;
mod options;
pub mod packet;
mod proto;
mod routes;
mod session;
mod show;
mod sockets;
mod speaker;
#[cfg(test)]
mod tests;
mod trace;

pub use database::Route;
pub use discovery::{Adjacency, Arrival, HelloTimes, Place};
pub use options::{Action, ConnId, Entry, Hop, NeighborOptions, Options, Outside, Report, RouteHop};
pub use proto::LDP;
pub use session::{Cause, State};
pub use speaker::{ClassView, HopState, NeighborView, Speaker};
