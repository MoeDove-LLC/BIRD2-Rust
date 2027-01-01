//! Memory usage and dumps of internal state for debugging.

use crate::dump::Dump;
use crate::cli::CliRef;
use crate::conf::Config;
use crate::table::{Routes, TableId};
use crate::{cli_msg, Core};
use std::fmt::Write;
use std::mem::{size_of, size_of_val};

/// Size with a binary unit in a column of fixed width (`SIZE_FORMAT`).
fn size_text(bytes: usize) -> String {
    let mut v = bytes as u64 * 10;
    let mut unit = 0;
    while v >= 100_000 && unit < 4 {
        v = (v + 512) / 1024;
        unit += 1;
    }
    format!("{:4}.{} {}B", v / 10, v % 10, [' ', 'k', 'M', 'G', 'T'][unit])
}

/// Memory of the process and its part shared with others, in octets.
fn process_memory() -> Option<(usize, usize)> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let mut sizes = text.split(' ').skip(1).map(|n| Some(n.parse::<usize>().ok()? * crate::sys::proc::page_size()));
    Some((sizes.next()??, sizes.next()??))
}

impl Config {
    /// Estimate of memory taken by the configuration.
    fn mem_size(&self) -> usize {
        let symbols = self.root_scope.order.borrow().len();
        let lists = size_of_val(&self.protos[..]) + size_of_val(&self.tables[..]);
        size_of::<Config>()
            + symbols * size_of::<crate::conf::Symbol>()
            + self.protos.len() * size_of::<crate::conf::ProtoConfig>()
            + self.tables.len() * size_of::<crate::table::TableConfig>()
            + lists
    }
}

impl Core {
    fn table_mem_size(&self) -> usize {
        let table = |t: &crate::table::Table| {
            // The first route of each network is in the table itself.
            let routes = (t.rt_count as usize).saturating_sub(t.fib.len()) * Routes::SIZE_OF_OTHERS;
            size_of_val(t) + t.fib.mem_size() + t.trie.as_ref().map_or(0, |t| t.mem_size()) + routes
        };
        self.tables.iter().map(|(_, t)| table(t)).sum()
    }
    fn proto_mem_size(&self) -> usize {
        let protos: usize = self
            .protos
            .iter()
            .map(|(_, p)| size_of_val(p) + p.inst.as_ref().map_or(0, |i| size_of_val(&**i)))
            .sum();
        let damping = self.channels.iter().filter_map(|(_, c)| Some(c.damping.as_deref()?.mem_size()));
        protos + self.channels.len() * size_of::<crate::channel::Channel>() + damping.sum::<usize>()
    }

    /// `show memory`. The parts are computed from sizes of data structures, the
    /// total is what the kernel says (`cmd_show_memory`).
    pub(super) fn cmd_show_memory(&mut self, cli: &CliRef) {
        let line = |name, size, shared| {
            cli_msg!(cli, -1018, "{name:<17} {}   {}", size_text(size), size_text(shared))
        };
        cli_msg!(cli, -1018, "BIRD memory usage");
        cli_msg!(cli, -1018, "{:<17} Effective    Overhead", "");
        line("Routing tables:", self.table_mem_size(), 0);
        line("Route attributes:", self.rtas.mem_size(), 0);
        line("Protocols:", self.proto_mem_size(), 0);
        line("Current config:", self.config.as_ref().map_or(0, |c| c.mem_size()), 0);
        if let Some((all, shared)) = process_memory() {
            line("Total:", all.saturating_sub(shared), shared);
        }
        cli.end();
    }

    /// `dump resources`: numbers of objects of every kind.
    pub(super) fn dump_resources(&self, out: &mut Dump<'_>) {
        out.push_str("Resources:\n");
        let counts = [
            ("protocols", self.protos.len()),
            ("channels", self.channels.len()),
            ("routing tables", self.tables.len()),
            ("sockets", self.socks.len()),
            ("MPLS domains", self.mpls_domains.len()),
            ("CLI sessions", self.cli.sessions.len()),
            ("deferred calls", self.deferred.len()),
        ];
        for (what, n) in counts {
            let _ = writeln!(out, "  {n:6} {what}");
        }
        for (_, t) in self.tables.iter() {
            let _ = writeln!(out, "  table {}: {} networks, {} routes", t.name, t.fib.len(), t.rt_count);
        }
        out.push('\n');
        self.olock_dump_all(out);
    }

    /// `dump routes` (`rt_dump_all`)
    pub(crate) fn rt_dump_all(&self, out: &mut Dump<'_>) {
        self.table_order.iter().for_each(|t| self.rt_dump(*t, out));
    }
    fn rt_dump(&self, t: TableId, out: &mut Dump<'_>) {
        let Some(t) = self.tables.get(t) else { return };
        let _ = writeln!(out, "Dump of routing table <{}>", t.name);
        for n in t.fib.iter() {
            for r in n.routes.iter() {
                let _ = write!(out, "{} PF={:02x} ", n.addr, r.pflags);
                crate::attrs::rta_dump(&r.attrs, out);
                out.push('\n');
            }
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        // Compared with the original.
        for (n, text) in [
            (0, "   0.0  B"),
            (952, " 952.0  B"),
            (9999, "9999.0  B"),
            (10000, "   9.8 kB"),
            (19763, "  19.3 kB"),
            (10_240_000, "   9.8 MB"),
        ] {
            assert_eq!(size_text(n), text);
        }
    }

    /// Pages have another size on some computers.
    #[test]
    fn memory_of_the_process() {
        let (all, _) = process_memory().unwrap();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:")?.strip_suffix("kB")).unwrap();
        let expected = line.trim().parse::<usize>().unwrap() * 1024;
        // Other tests run at the same time.
        assert!((expected / 2..expected * 2).contains(&all), "{all} {expected}");
    }
}
