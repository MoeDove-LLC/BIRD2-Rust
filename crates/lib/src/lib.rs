//! Base library: addresses, networks, checksums, authentication codes, time.
//!
//! Counterpart of `lib/` in the C sources. Nothing here knows about routing
//! tables, protocols or the event loop.

pub mod bits;
pub mod bytes;
pub mod checksum;
pub mod digits;
pub mod evpn;
pub mod flowspec;
pub mod ip;
pub mod list;
pub mod mac;
pub mod net;
pub mod patmatch;
pub mod prefetch;
pub mod text;
pub mod time;

pub use evpn::{EvpnEsi, EvpnNet, MacAddr};
pub use ip::{Ip4, Ip6, IpAddr, Rd, Scope};
pub use net::{NetAddr, NetMask, NetType, MAX_LABEL_STACK};
pub use time::Btime;
