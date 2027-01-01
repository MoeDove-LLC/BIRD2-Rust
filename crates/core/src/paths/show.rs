//! Words of commands which several path protocols have.

use crate::mpls::{EXPLICIT_NULL, EXPLICIT_NULL6, IMPLICIT_NULL};
use crate::Core;
use bird_lib::Btime;

/// What a router wants to see on packets.
pub fn label_text(label: u32) -> String {
    match label {
        IMPLICIT_NULL => "implicit null".into(),
        EXPLICIT_NULL | EXPLICIT_NULL6 => "explicit null".into(),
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
