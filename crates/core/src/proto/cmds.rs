//! Commands of the CLI for protocols.

use super::*;
use crate::dump::Dump;
use crate::channel::ChState;
use crate::{cli_msg, log_info};
use std::fmt::Write;

/// Selection of protocols by a CLI command: by name, by pattern or all.
#[derive(Clone, Debug)]
pub enum ProtoPatt {
    /// Name of a protocol. Spawned protocols have no symbol, so the parser has to
    /// accept any name.
    Name(Rc<str>),
    Pattern(String),
    All,
}

/// Direction of the command `reload`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReloadDir {
    In,
    Out,
    Both,
}

/// Command applied to all selected protocols by [`Core::proto_apply_cmd`].
#[derive(Clone, Debug)]
pub enum ProtoCmd {
    /// `show protocols [all]`
    Show { verbose: bool },
    /// The optional message is shown by `show protocols all`.
    Disable(Option<String>),
    Enable(Option<String>),
    Restart(Option<String>),
    Reload(ReloadDir),
    Debug(u32),
    Mrtdump(u32),
}

impl Core {
    pub fn find_proto(&self, name: &str) -> Option<ProtoId> {
        // The configuration finds most of them, but not those which are spawned or removed.
        let sym = self.config.as_ref().and_then(|c| c.root_scope.find(name));
        let configured = sym.and_then(|s| s.proto()).map(|cf| cf.proto.get());
        let has_name = |p: &ProtoId| self.protos.get(*p).is_some_and(|p| &*p.name == name);
        configured.filter(has_name).or_else(|| self.protos_iter().find(|p| &*p.name == name).map(|p| p.id))
    }
    pub fn proto_select(&self, patt: &ProtoPatt) -> Vec<ProtoId> {
        let is_chosen = |p: &&ProtoSlot| match patt {
            ProtoPatt::Pattern(s) => bird_lib::patmatch::patmatch(s, &p.name),
            _ => true,
        };
        match patt {
            ProtoPatt::Name(n) => self.find_proto(n).into_iter().collect(),
            _ => self.protos_iter().filter(is_chosen).map(|p| p.id).collect(),
        }
    }
    /// Is the name used for something else than a protocol?
    fn is_other_symbol(&self, name: &str) -> bool {
        let sym = self.config.as_ref().and_then(|c| c.root_scope.find(name));
        sym.is_some_and(|s| !s.is_void() && s.proto().is_none())
    }

    /// Run a command and report results, final reply included
    /// (`proto_apply_cmd`).
    pub fn proto_apply_cmd(&mut self, cli: &CliRef, patt: &ProtoPatt, cmd: &ProtoCmd) {
        if !matches!(cmd, ProtoCmd::Show { .. }) && cli.access_restricted() {
            return;
        }
        let list = self.proto_select(patt);
        if list.is_empty() {
            match patt {
                ProtoPatt::Name(n) if self.is_other_symbol(n) => cli_msg!(cli, 9002, "{n} is not a protocol"),
                ProtoPatt::Name(n) => cli_msg!(cli, 9002, "{n} does not exist"),
                _ => cli_msg!(cli, 8003, "No protocols match"),
            }
            return;
        }
        for (i, pid) in list.into_iter().enumerate() {
            // Commands may remove other protocols.
            if self.protos.contains(pid) {
                self.proto_run_cmd(cli, pid, cmd, i == 0);
            }
        }
        cli.end();
    }
    fn proto_run_cmd(&mut self, cli: &CliRef, pid: ProtoId, cmd: &ProtoCmd, first: bool) {
        match cmd {
            ProtoCmd::Show { verbose } => self.proto_cmd_show(cli, pid, *verbose, first),
            ProtoCmd::Disable(msg) => self.proto_cmd_disable(cli, pid, msg),
            ProtoCmd::Enable(msg) => self.proto_cmd_enable(cli, pid, msg),
            ProtoCmd::Restart(msg) => self.proto_cmd_restart(cli, pid, msg),
            ProtoCmd::Reload(dir) => self.proto_cmd_reload(cli, pid, *dir),
            ProtoCmd::Debug(mask) => {
                self.note_debug(*mask);
                let p = &mut self.protos[pid];
                p.debug = *mask;
                // Channels of a pipe have no options of their own.
                if p.class.id == ProtoClassId::Pipe {
                    p.channels.iter().for_each(|c| self.channels[*c].debug = *mask);
                }
                self.with_inst(pid, |p, core| p.debug_changed(core));
            }
            ProtoCmd::Mrtdump(mask) => self.protos[pid].mrtdump = *mask,
        }
    }

    fn proto_cmd_show(&self, cli: &CliRef, pid: ProtoId, verbose: bool, first: bool) {
        if first {
            cli_msg!(
                cli,
                -2002,
                "{:<10} {:<10} {:<10} {:<6} {:<12}  {}",
                "Name",
                "Proto",
                "Table",
                "State",
                "Since",
                "Info"
            );
        }
        let p = &self.protos[pid];
        let since = self.cli_time(cli, |c| &c.tf_proto, p.last_state_change);
        // This is often used to watch thousands of protocols.
        cli.msg_with(-1002, |out| {
            let table = p.main_channel.map_or("---", |c| &self.tables[self.channels[c].table].name);
            let columns =
                [(&*p.name, 10), (p.class.name, 10), (table, 10), (p.state_name(), 6), (&*since, 12)];
            for (text, width) in columns {
                let start = out.len();
                out.push_str(text);
                bird_lib::digits::pad(out, start, width);
                out.push(' ');
            }
            out.push(' ');
            if let Some(i) = &p.inst {
                out.push_str(&i.get_status(self));
            }
            true
        });
        if !verbose {
            return;
        }
        if let Some(d) = &p.cf.dsc {
            cli_msg!(cli, -1006, "  Description:    {d}");
        }
        if let Some(m) = &p.message {
            cli_msg!(cli, -1006, "  Message:        {m}");
        }
        if p.cf.router_id != 0 {
            cli_msg!(cli, -1006, "  Router ID:      {}", RouterId(p.cf.router_id));
        }
        if p.vrf_set {
            cli_msg!(cli, -1006, "  VRF:            {}", p.vrf.as_ref().map_or("default", |i| &i.name));
        }
        if let Some(inst) = &p.inst {
            inst.show_proto_info(self, cli);
        }
        cli_msg!(cli, -1006, "");
    }
    fn proto_cmd_disable(&mut self, cli: &CliRef, pid: ProtoId, msg: &Option<String>) {
        let p = &mut self.protos[pid];
        if p.disabled {
            cli_msg!(cli, -8, "{}: already disabled", p.name);
            return;
        }
        log_info!("Disabling protocol {}", p.name);
        p.disabled = true;
        p.down_code = DownCode::CmdDisable;
        cli_msg!(cli, -9, "{}: disabled", p.name);
        self.proto_set_message(pid, msg.clone());
        self.proto_rethink_goal(pid);
    }
    fn proto_cmd_enable(&mut self, cli: &CliRef, pid: ProtoId, msg: &Option<String>) {
        let p = &mut self.protos[pid];
        if !p.disabled {
            cli_msg!(cli, -10, "{}: already enabled", p.name);
            return;
        }
        log_info!("Enabling protocol {}", p.name);
        p.disabled = false;
        cli_msg!(cli, -11, "{}: enabled", p.name);
        self.proto_set_message(pid, msg.clone());
        self.proto_rethink_goal(pid);
    }
    fn proto_cmd_restart(&mut self, cli: &CliRef, pid: ProtoId, msg: &Option<String>) {
        let p = &mut self.protos[pid];
        if p.disabled {
            cli_msg!(cli, -8, "{}: already disabled", p.name);
            return;
        }
        log_info!("Restarting protocol {}", p.name);
        p.disabled = true;
        p.down_code = DownCode::CmdRestart;
        cli_msg!(cli, -12, "{}: restarted", p.name);
        self.proto_set_message(pid, msg.clone());
        self.proto_rethink_goal(pid);
        // The start follows after all channels are flushed.
        if let Some(p) = self.protos.get_mut(pid) {
            p.disabled = false;
            self.proto_rethink_goal(pid);
        }
    }
    fn proto_cmd_reload(&mut self, cli: &CliRef, pid: ProtoId, dir: ReloadDir) {
        let p = &self.protos[pid];
        if p.disabled {
            cli_msg!(cli, -8, "{}: already disabled", p.name);
            return;
        }
        let paused = p.state == PState::Start && dir == ReloadDir::In;
        let state = if paused { ChState::Start } else { ChState::Up };
        let running = |ch: &ChannelId| self.channels[*ch].state == state && !self.channels[*ch].disabled;
        let channels: Vec<_> = p.channels.iter().copied().filter(running).collect();
        if p.state != PState::Up && (!paused || channels.is_empty()) {
            cli_msg!(cli, -8, "{}: is not UP", p.name);
            return;
        }
        let incomplete = |ch: &ChannelId| {
            let c = &self.channels[*ch];
            c.in_table.is_none() || c.in_table_is_late || c.in_table_lacks
        };
        if paused && channels.iter().any(incomplete) {
            cli_msg!(cli, -8006, "{}: reload failed (no complete import table)", p.name);
            return;
        }
        if dir != ReloadDir::Out && channels.iter().any(|c| !self.channels[*c].reloadable) {
            cli_msg!(cli, -8006, "{}: reload failed", p.name);
            return;
        }
        log_info!("Reloading protocol {}", p.name);
        cli_msg!(cli, -15, "{}: reloading", p.name);
        if dir != ReloadDir::Out {
            channels.iter().for_each(|c| self.channel_request_reload(*c));
        }
        if dir != ReloadDir::In {
            channels.iter().for_each(|c| self.channel_request_feeding(*c));
        }
    }
    /// `debug <channel> <mask>` (`channel_cmd_debug`)
    pub fn channel_cmd_debug(&mut self, cli: &CliRef, ch: ChannelId, mask: u32) {
        if cli.access_restricted() {
            return;
        }
        if let Some(c) = self.channels.get_mut(ch) {
            c.debug = mask;
            self.note_debug(mask);
        }
        cli.end();
    }

    /// Instance for a command with an optional name; an error is reported to
    /// the CLI (`proto_get_named`).
    pub fn proto_get_named(&self, cli: &CliRef, name: Option<&str>, class: ProtoClassId) -> Option<ProtoId> {
        let list = self.proto_walk_named(cli, name, class);
        if list.len() > 1 {
            cli_msg!(cli, 9001, "There are multiple {} protocols running", self.class_name(class));
            return None;
        }
        list.first().copied()
    }
    /// All matching instances (first part of `PROTO_WALK_CMD`). An empty list
    /// means that an error was reported and the command is over.
    pub fn proto_walk_named(&self, cli: &CliRef, name: Option<&str>, class: ProtoClassId) -> Vec<ProtoId> {
        let class_name = self.class_name(class);
        let Some(name) = name else {
            let running = self.protos_iter().filter(|p| p.class.id == class && p.state != PState::Down);
            let list: Vec<_> = running.map(|p| p.id).collect();
            if list.is_empty() {
                cli_msg!(cli, 9001, "There is no {class_name} protocol running");
            }
            return list;
        };
        match self.find_proto(name) {
            Some(pid) if self.protos[pid].class.id == class => return vec![pid],
            None if self.is_other_symbol(name) => cli_msg!(cli, 9001, "{name}: Not a protocol"),
            _ => cli_msg!(cli, 9001, "{name}: Not a {class_name} protocol"),
        }
        vec![]
    }
    /// Print something about every matching instance, separated by empty lines and
    /// with the final reply (`PROTO_WALK_CMD`).
    pub fn proto_walk_cmd(
        &mut self,
        cli: &CliRef,
        name: Option<&str>,
        class: ProtoClassId,
        mut show: impl FnMut(&mut Core, ProtoId),
    ) {
        let list = self.proto_walk_named(cli, name, class);
        for pid in &list {
            if name.is_none() {
                cli.separator();
            }
            show(self, *pid);
        }
        if !list.is_empty() {
            cli.end();
        }
    }
    fn class_name(&self, class: ProtoClassId) -> &'static str {
        self.classes.iter().find(|c| c.id == class).map_or("such", |c| c.name)
    }

    /// Channel part of `show protocols all`.
    pub fn show_channels(&self, cli: &CliRef, pid: ProtoId) {
        self.protos[pid].channels.iter().for_each(|c| self.channel_show_info(cli, *c));
    }
    /// `dump protocols` (`protos_dump_all`)
    pub fn protos_dump_all(&self, out: &mut Dump<'_>) {
        out.push_str("Protocols:\n");
        for p in self.protos_iter() {
            let _ = writeln!(out, "  protocol {} state {}", p.name, p.state.name());
            for c in p.channels.iter().map(|c| &self.channels[*c]) {
                let _ = writeln!(out, "\tTABLE {}", self.tables[c.table].name);
                for (dir, f) in [("Input", &c.in_filter), ("Output", &c.out_filter)] {
                    if !matches!(f, FilterRef::Accept) {
                        let _ = writeln!(out, "\t{dir} filter: {}", f.name());
                    }
                }
            }
            if let Some(inst) = p.inst.as_ref().filter(|_| p.state != PState::Down) {
                inst.dump(self, out);
            }
        }
    }
}
