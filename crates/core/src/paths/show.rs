//! Words of commands which several path protocols have.

use crate::Core;
use bird_lib::ip::MPLS_NULL;
use bird_lib::Btime;

/// Labels which mean that there is none, for IPv4 and for IPv6 below them (RFC 3032 2.1)
const EXPLICIT_NULL: [u32; 2] = [0, 2];

/// What a router wants to see on packets.
pub fn label_text(label: u32) -> String {
    match label {
        MPLS_NULL => "implicit null".into(),
        l if EXPLICIT_NULL.contains(&l) => "explicit null".into(),
        l => format!("label {l}"),
    }
}

impl Core {
    /// Hours, minutes and seconds
    pub fn time_since(&self, t: Btime) -> String {
        let s = (self.now() - t).to_s().max(0);
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }
}
