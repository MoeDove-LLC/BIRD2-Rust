//! Temporary replacements of functions which are not published yet. When yours
//! is, delete it here.

use crate::cli::{Cli, CliRef};
use crate::Core;
use bird_lib::time::TimeFormat;

impl Cli {
    pub fn time_format(&self) -> Option<TimeFormat> {
        self.time_format.borrow().clone()
    }
    pub fn set_time_format(&self, tf: TimeFormat) {
        *self.time_format.borrow_mut() = Some(tf);
    }
}
impl Core {
    pub fn cli_set_log_echo(&mut self, _: &CliRef, _: u32, _: usize) {}
    pub fn cli_async(&mut self, cli: &CliRef, text: std::fmt::Arguments<'_>) {
        cli.msg(10000, text)
    }
    pub fn sk_dump_all(&self, _: &mut String) {}
    pub fn sk_dump_ao_all(&self, _: &mut String) {}
    pub fn events_dump(&self, _: &mut String) {}
    pub fn filters_dump_all(&self, _: &mut String) {}
}
