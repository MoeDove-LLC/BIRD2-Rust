//! Protocol `rsvp`: tunnels with explicit routes and bandwidth (RFC 3209).
//!
//! Here is everything about the signalling for IPv4 which needs no sockets, timers or tables: messages
//! ([`packet`]), the states of LSPs at the ingress, on the way and at the egress, and Hellos. The parts
//! which connect it to the daemon are not written yet, see `docs/LABELS.md`.
//!
//! # The interface
//!
//! One [`Speaker`] is the whole of RSVP on a router. It is told what happens, together with the present
//! time, and says what has to be done. While it processes an event, it asks its [`Outside`] three things.
//!
//! | Event | Who knows it |
//! |---|---|
//! | [`Speaker::set_interface`] | configuration and state of interfaces: just those with a carrier |
//! | [`Speaker::set_address`] | IPv4 addresses of all interfaces of the router, also of loopbacks |
//! | [`Speaker::receive`] | the socket for protocol 46: contents of packets, addresses, TTL and interface |
//! | [`Speaker::timeout`] at [`Speaker::next_time`] | one timer |
//! | [`Speaker::routes_changed`] | the IGP channel, for each network whose best route has changed |
//! | [`Speaker::set_neighbor_usable`] | BFD, whose sessions follow [`Action::Neighbor`] |
//! | [`Speaker::set_tunnel`], [`Speaker::reconfigure`], [`Speaker::shutdown`] | configuration |
//!
//! | Question | Answer |
//! |---|---|
//! | [`Outside::new_label`] | a label of the range of the MPLS channel |
//! | [`Outside::way`], [`Outside::neighbor`] | next hops by routes of the IGP, never those of tunnels |
//! | [`Outside::admit`], [`Outside::release`] | is there bandwidth? Without limits, they need not be written |
//!
//! After every event, or after several of them, [`Speaker::next_action`] is called until it returns nothing.
//!
//! ```
//! use bird_lib::{Btime, Ip4};
//! use bird_proto_rsvp::packet::*;
//! use bird_proto_rsvp::*;
//!
//! /// The other router of the link, which is the way to everything.
//! const OTHER: NextHop = NextHop { iface: 2, address: Ip4::new(10, 0, 0, 2) };
//! struct Routes;
//! impl Outside for Routes {
//!     fn new_label(&mut self) -> Option<u32> {
//!         Some(100)
//!     }
//!     fn way(&mut self, _: Prefix) -> Option<NextHop> {
//!         Some(OTHER)
//!     }
//!     fn neighbor(&mut self, to: Prefix) -> Option<NextHop> {
//!         Some(OTHER).filter(|o| to.contains(o.address))
//!     }
//! }
//!
//! let (now, ours) = (Btime::now_mono(), Ip4::new(10, 0, 0, 1));
//! let mut speaker = Speaker::new(Options::new(ours), 1);
//! speaker.set_address(now, ours, true);
//! speaker.set_interface(now, &mut Routes, 2, Some(InterfaceOptions::new(ours)));
//! speaker.set_tunnel(now, &mut Routes, 1, Some(TunnelOptions::new("one", Ip4::new(192, 0, 2, 9))));
//! // Attempts always begin with the timer.
//! assert_eq!(speaker.next_time(), now);
//! speaker.timeout(now, &mut Routes);
//!
//! assert_eq!(speaker.next_action(), Some(Action::Neighbor { address: OTHER, is_present: true }));
//! assert_eq!(speaker.next_action(), Some(Action::Write));
//! let path = speaker.transmit(now).unwrap();
//! assert_eq!(path.to, OTHER);
//! // It goes to the egress, so its IP header is ours, and the neighbor takes it because of its option.
//! let Packet::Whole(packets) = path.packet else { panic!() };
//! let Ok(Message::Path(path)) = decode(&packets[0][24..]) else { panic!() };
//! assert_eq!((path.session.endpoint, path.session.tunnel), (Ip4::new(192, 0, 2, 9), 1));
//! assert_eq!(speaker.transmit(now), None);
//! ```
//!
//! The order of actions matters. Changes of entries always come before [`Action::Write`], since a
//! neighbor may use a label as soon as it knows it. So requests to the kernel have to be finished there,
//! once for all LSPs which have changed together. Messages about states are made by [`Speaker::transmit`]
//! when the socket can take them, from the state at that time. Therefore a state which has changed ten
//! times is sent once.
//!
//! Left to the outside:
//! - One socket without an interface for protocol 46 with the options router alert, packet info and TTL.
//!   The IP header is removed before [`Speaker::receive`].
//! - A second socket for [`Packet::Whole`] with `IP_HDRINCL`: the address for `sendto` is that of the next
//!   hop, and the interface comes from the packet info. The kernel would otherwise look for a route to the
//!   egress. [`Packet::Message`] is an ordinary datagram from [`Datagram::source`] with [`Datagram::ttl`].
//! - The metric of a path, and `mpls_label`. [`Action::Path`] has all tunnels to one egress router.
//! - Names of tunnels. Their numbers should stay the same when a configuration changes.
//! - Reports are not limited. A neighbor can cause many of them ([`Report::Malformed`], [`Report::TooMany`]).
//! - Requests to the kernel have to be finished before each call of [`Speaker::transmit`], not just at
//!   [`Action::Write`], which is not repeated while messages still wait.
//! - [`Speaker::timeout`] should not be called before received data were processed, as states would expire
//!   because of our own delay.
//! - Commands use [`Speaker::neighbors`], [`Speaker::lsps`] and [`Speaker::tunnels`].
//!
//! # Rules for LSPs which move
//!
//! The RFCs leave open what happens to a working LSP while routes change. Here it goes on as long as
//! something works:
//! - A router on the way follows a changed route after [`Options::reroute_delay`]. The old way is used until
//!   the new one has a label. When the new one fails, the LSP returns to the old one, and nobody else hears
//!   about it. Without any route it stays where it is.
//! - When the next router or the link to it fails, the LSP ends at once with PathErr and ResvTear. The
//!   ingress has other paths and hears it sooner than the IGP knows a new way.
//! - An LSP may come from another previous hop. Both get the same label until one of them ends.
//! - An explicit route may lead through us twice, with a label for each visit. Both visits can have the same
//!   next router only when the rest of the route is the same, as that router has one state for the LSP.
//!   Otherwise the second one is refused as a loop.
//! - Tunnels get a new LSP beside the old one, whatever has changed.
//!
//! # Inside
//!
//! | Module | Content |
//! |---|---|
//! | `packet` | octets to messages and back, error codes, traffic parameters, IP headers |
//! | `follow` | the next router of an explicit route, and what is left of it |
//! | `state` | what is known of an LSP: inputs, outputs, reservations, labels |
//! | `neighbor`, `hello` | one ordered queue of times for each neighbor, and whether it is alive |
//! | `speaker` | connects them |
//!
//! `cargo run --release -p bird-proto-rsvp --example load` measures time and memory.

mod follow;
mod hello;
mod neighbor;
mod options;
pub mod packet;
mod random;
mod slab;
mod speaker;
mod state;
#[cfg(test)]
mod tests;

pub use follow::NextHop;
pub use options::*;
pub use speaker::{Arrival, Datagram, LspView, NeighborView, Packet, Speaker, TunnelView};
