//! OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) (`proto/ospf`).
//!
//! An instance ([`OspfProto`]) owns areas, interfaces, neighbors and LSAs in
//! arenas, which refer to each other by identifiers. All state machines are
//! methods of the instance and run synchronously; only calls to the core have
//! deferred consequences.
//!
//! Division of the code:
//! - [`proto`]: instance, areas, dispatcher, reconfiguration,
//! - [`iface`], [`neighbor`]: state machines, DR election,
//! - [`packet`], [`hello`], [`dbdes`], [`lsreq`], [`lsupd`], [`lsack`]: packets,
//!   authentication and flooding, [`requests`]: LSAs to be requested,
//! - [`flap`]: damping of links and adjacencies,
//! - [`gr`]: graceful restart in both roles,
//! - [`lsa`], [`body`], [`lsdb`], [`topology`]: LSAs, their database, origination and aging,
//! - [`ls`]: link states for traffic engineering and segment routing,
//! - [`rt`]: calculation of routes, [`spf_delay`]: its delays,
//! - [`show`]: commands working with the database.

mod body;
mod config;
mod dbdes;
mod flap;
mod gr;
mod hello;
mod iface;
mod lsa;
mod ls;
mod lsack;
mod lsdb;
mod lsreq;
mod lsupd;
mod neighbor;
mod packet;
mod proto;
mod requests;
#[cfg(test)]
mod rfc_tests;
mod rt;
mod show;
mod spf_delay;
#[cfg(test)]
mod testnet;
#[cfg(test)]
mod tests;
mod topology;

use bird_core::lib::ip::RouterId;
use bird_core::log_rl;
use bird_core::prelude::*;

pub use proto::OSPF;

/// Protocol number in IP headers.
pub const OSPF_PROTO: u16 = 89;

/// Option bits of packets and LSAs of both versions.
pub const OPT_V6: u32 = 0x0001;
pub const OPT_E: u32 = 0x0002;
pub const OPT_N: u32 = 0x0008;
/// OSPFv2: flags P and N share a position.
pub const OPT_P: u32 = 0x0008;
/// Link-local signaling of OSPFv2.
pub const OPT_L_V2: u32 = 0x0010;
/// OSPFv3: the originator is an active router.
pub const OPT_R: u32 = 0x0010;
/// Opaque LSAs of OSPFv2 (RFC 5250).
pub const OPT_O: u32 = 0x0040;
/// Loop prevention for VPN (RFC 4576).
pub const OPT_DN: u32 = 0x0080;
/// Address families of OSPFv3 (RFC 5838).
pub const OPT_AF: u32 = 0x0100;
/// Link-local signaling of OSPFv3.
pub const OPT_L_V3: u32 = 0x0200;
/// Authentication trailer of OSPFv3.
pub const OPT_AT: u32 = 0x0400;

/// Flags of router-LSAs, stored with the number of links or with options.
pub const OPT_RT_B: u32 = 0x01 << 24;
pub const OPT_RT_E: u32 = 0x02 << 24;
pub const OPT_RT_V: u32 = 0x04 << 24;
pub const OPT_RT_NT: u32 = 0x10 << 24;

/// Flags of prefixes in OSPFv3.
pub const OPT_PX_NU: u8 = 0x01;
pub const OPT_PX_LA: u8 = 0x02;
pub const OPT_PX_P: u8 = 0x08;
pub const OPT_PX_DN: u8 = 0x10;

/// Seconds between refreshes of own LSAs.
pub const LSREFRESHTIME: u16 = 1800;
pub const MINLSINTERVAL: Btime = Btime::millis(if cfg!(test) { 50 } else { 5000 });
pub const MINLSARRIVAL: Btime = Btime::millis(if cfg!(test) { 10 } else { 1000 });

/// Trace message of an instance: `ptrace!(p, core, D_EVENTS, "...", ...)`.
macro_rules! ptrace {
    ($p:expr, $core:expr, $flag:expr, $($a:tt)*) => { bird_core::trace!($core, $p.id, $flag, $($a)*) };
}
pub(crate) use ptrace;
