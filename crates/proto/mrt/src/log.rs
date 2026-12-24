//! BGP messages and changes of states in files, records BGP4MP and BGP4MP_ET.
//!
//! The global option `mrtdump` does the same for received messages without an
//! instance of this protocol, see [`bird_core::bgpwatch`].

use bird_core::bgpwatch::{mrt_message, mrt_state_change, BgpMessage, BgpStateChange, MrtLog};
use bird_core::lib::patmatch::patmatch;
use bird_core::lib::time::format_real_time;
use bird_core::prelude::*;
use std::any::Any;

/// Option `messages to`.
#[derive(Clone, PartialEq)]
pub struct LogConfig {
    /// Name with items of `strftime`. A new file is made whenever the name changes.
    pub filename: Rc<str>,
    /// Pattern for names of protocols.
    pub protocols: Rc<str>,
    pub received: bool,
    pub sent: bool,
    pub states: bool,
    /// Times are written in microseconds.
    pub extended_time: bool,
}
impl LogConfig {
    pub fn new(filename: Rc<str>) -> LogConfig {
        LogConfig {
            filename,
            protocols: "*".into(),
            received: true,
            sent: false,
            states: true,
            extended_time: true,
        }
    }
}

/// Open file of a running protocol.
pub struct Log {
    pub config: LogConfig,
    file: Option<MrtLog>,
    /// Second for which the name was found.
    second: i64,
}
impl Log {
    pub fn new(config: LogConfig) -> Log {
        Log { config, file: None, second: 0 }
    }
    /// Process an item of the topic [`bird_core::bus::TOPIC_BGP_MESSAGES`].
    pub fn receive(&mut self, core: &Core, item: &dyn Any) {
        let c = &self.config;
        let (time, record) = if let Some(m) = item.downcast_ref::<BgpMessage>() {
            if !(if m.is_sent { c.sent } else { c.received }) || !patmatch(&c.protocols, &m.name) {
                return;
            }
            (m.time, mrt_message(&m.peer, m.is_sent, m.add_path, &m.data, m.time, c.extended_time))
        } else if let Some(s) = item.downcast_ref::<BgpStateChange>() {
            if !c.states || !patmatch(&c.protocols, &s.name) {
                return;
            }
            (s.time, mrt_state_change(&s.peer, s.old, s.new, s.time, c.extended_time))
        } else {
            return;
        };
        let second = time.0.div_euclid(1_000_000);
        if self.file.is_none() || second != self.second {
            self.second = second;
            // A name which cannot be formatted is refused in the configuration.
            let name = format_real_time(&c.filename, time).unwrap_or_else(|| c.filename.to_string());
            if self.file.as_ref().is_none_or(|f| f.name() != name) {
                self.file = Some(MrtLog::new(&name));
            }
        }
        if let Some(f) = &mut self.file {
            f.write(&record, core.now());
        }
    }
}
