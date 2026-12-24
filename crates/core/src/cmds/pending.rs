//! Temporary replacements of functions which are not published yet. When yours
//! is, delete it here.

use crate::channel::ChannelId;
use crate::cli::{Cli, CliRef};
use crate::proto::ProtoPatt;
use crate::Core;
use bird_lib::time::TimeFormat;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReloadDir {
    In,
    Out,
    Both,
}
#[derive(Clone, Debug)]
pub enum ProtoCmd {
    Show { verbose: bool },
    Disable(Option<String>),
    Enable(Option<String>),
    Restart(Option<String>),
    Reload(ReloadDir),
    Debug(u32),
    Mrtdump(u32),
}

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
    pub fn proto_apply_cmd(&mut self, cli: &CliRef, patt: &ProtoPatt, cmd: &ProtoCmd) {
        crate::cli_msg!(cli, 9001, "{patt:?} {cmd:?}");
    }
    pub fn channel_cmd_debug(&mut self, cli: &CliRef, _: ChannelId, _: u32) {
        cli.end();
    }
    pub fn protos_dump_all(&self, _: &mut String) {}
    pub fn sk_dump_all(&self, _: &mut String) {}
    pub fn sk_dump_ao_all(&self, _: &mut String) {}
    pub fn events_dump(&self, _: &mut String) {}
    pub fn filters_dump_all(&self, _: &mut String) {}
    pub fn graceful_restart_show_status(&self, _: &CliRef) {}
}
