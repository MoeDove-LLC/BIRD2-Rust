//! Synchronization with the operating system: protocol `device`, which reads
//! interfaces and their addresses, and protocol `kernel`, which exports routes
//! to kernel routing tables and learns routes of others (`sysdep/unix/krt.c`,
//! `sysdep/linux/netlink.c`).
//!
//! Exchange of messages is in `bird_core::krt`, their format in
//! `bird_sys::netlink`.

mod attrs;
mod convert;
mod device;
mod indirect;
mod kernel;
mod learn;
mod mpls;
mod show;

pub use attrs::*;
pub use device::DEVICE;
pub use kernel::KERNEL;
