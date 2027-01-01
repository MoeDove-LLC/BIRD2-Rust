//! Non-mutating startup checks. Permissions can rule out a restart, never
//! guarantee it. The package switcher also verifies the running daemon.

use crate::options::{Check, Options, UnitCheck};
use bird_core::conf::{Config, ConfigFiles, OutputTarget};
use bird_core::lib::bytes::{parse_hex, Hex};
use bird_core::lib::text;
use bird_core::log::{check_fixed_log, LogTarget};
use bird_core::sys::proc::{
    check_access, check_output, effective_uid, entry_key, entry_name, entry_parent, symlink_entries, Access,
    EntryKey,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

#[derive(Clone, PartialEq, Eq, Hash)]
enum Entry {
    // Sockets and new files need an exclusive name in the directory.
    Name(EntryKey),
    // Existing files can alias a configuration input via a hard link.
    File(u64, u64),
}

fn links(path: &Path) -> Result<impl Iterator<Item = Entry>, String> {
    let entries = symlink_entries(path).map_err(|e| format!("Cannot resolve {path:?}: {e}"))?;
    Ok(entries.into_iter().map(Entry::Name))
}

fn location(path: &Path) -> Result<(Entry, &Path), String> {
    let err = |e| format!("Cannot prepare {path:?}: {e}");
    let name = entry_name(path).ok_or_else(|| format!("Invalid output path {path:?}"))?;
    let dir = entry_parent(path);
    let parent = fs::metadata(dir).map_err(err)?;
    if !parent.is_dir() {
        return Err(format!("Cannot prepare {path:?}: no directory {dir:?}"));
    }
    Ok((Entry::Name(entry_key(&parent, name)), dir))
}

fn existing(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Cannot prepare {path:?}: {e}")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileUse {
    Append,
    Rotate,
    Fixed,
    Pid,
    Mrt,
    Backup,
    SupersededMrt,
}

#[derive(Default)]
pub struct Outputs {
    sockets: HashSet<Entry>,
    files: HashSet<Entry>,
    // Shared path components are not writers, but rotation must not replace them.
    links: HashSet<Entry>,
    // Local writers reserve both the directory entry and the opened file.
    writers: HashMap<Entry, FileUse>,
    // Rotation claims a backup name even when it cannot replace the entry.
    backups: HashSet<EntryKey>,
    // Debug files opened by the service user before switching to another UID.
    before_drop: Option<HashSet<Entry>>,
}

impl Outputs {
    // Each command runs under its own credentials. Exchange resolved entries
    // so that a command never has to reopen another command's paths.
    fn write_list(&self) -> Result<(), String> {
        let mut entries = Vec::new();
        for (kind, set) in [("s", &self.sockets), ("f", &self.files)] {
            for entry in set {
                entries.push(match entry {
                    Entry::Name(((d, i), n)) => format!("{kind}:{d}:{i}:{}", Hex(n.as_bytes())),
                    Entry::File(d, i) => format!("f:{d}:{i}"),
                });
            }
        }
        entries.sort_unstable();
        writeln!(io::stdout().lock(), "@{} {}", entries.len(), entries.join(" ")).map_err(|e| e.to_string())
    }

    fn check_links(&self, files: &HashSet<Entry>) -> Result<(), String> {
        // Only new files and backups are listed by name. A link already
        // exists, so a matching name is a backup.
        if let Some(Entry::Name((_, name))) = self.links.intersection(files).next() {
            return Err(format!("Symbolic link {name:?} used by an output is also a log backup"));
        }
        Ok(())
    }

    fn merge(&mut self, other: Self) {
        self.files.extend(other.files);
        self.sockets.extend(other.sockets);
    }

    fn read_unit(expected: usize, start: Option<&mut Self>) -> Result<Self, String> {
        let mut main = Self::default();
        let mut pre = Self::default();
        let mut lines = io::stdin().lines();
        let bad = "Incomplete or invalid unit output list";
        if io::stdin().is_terminal() {
            return Err(bad.into());
        }
        for i in 0..expected {
            let line = lines.next().ok_or(bad)?.map_err(|e| e.to_string())?;
            let outputs = if i == 0 { &mut main } else { &mut pre };
            outputs.read_list(&line).ok_or(bad)?;
        }
        if lines.next().is_some() {
            return Err(bad.into());
        }
        // Only -D can have written to a file before the main command opens
        // its configured outputs. Keep each command's own report unchanged.
        if let Some(start) = start {
            start.writers.extend(pre.files.iter().cloned().map(|entry| (entry, FileUse::Append)));
            if let Some(debug) = &mut start.before_drop {
                debug.extend(pre.files.iter().cloned());
            }
        }
        main.merge(pre);
        if !main.sockets.is_disjoint(&main.files) {
            return Err("Control socket conflicts with a unit output file".into());
        }
        Ok(main)
    }

    fn read_list(&mut self, line: &str) -> Option<()> {
        let mut entries = line.strip_prefix('@')?.split_ascii_whitespace();
        if entries.next()?.parse::<usize>().ok()? != entries.clone().count() {
            return None;
        }
        for entry in entries {
            let mut fields = entry.splitn(4, ':');
            let kind = fields.next()?;
            let dev = fields.next()?.parse().ok()?;
            let ino = fields.next()?.parse().ok()?;
            match (kind, fields.next()) {
                ("f", None) => self.files.insert(Entry::File(dev, ino)),
                ("s" | "f", Some(hex)) => {
                    let name = parse_hex(hex)?;
                    if name.is_empty()
                        || name.contains(&0)
                        || name.contains(&b'/')
                        || Hex(&name).to_string() != hex
                    {
                        return None;
                    }
                    let set = if kind == "s" { &mut self.sockets } else { &mut self.files };
                    set.insert(Entry::Name(((dev, ino), OsString::from_vec(name))))
                }
                _ => return None,
            };
        }
        Some(())
    }

    fn socket(&mut self, path: &Path) -> Result<(), String> {
        let (entry, dir) = location(path)?;
        bird_core::cli::check_listener_path(path)?;
        self.links.extend(links(dir)?);
        // An alias of -s reuses the listener created before dropping privileges.
        if self.sockets.contains(&entry) {
            return Ok(());
        }
        if self.files.contains(&entry) {
            return Err(format!("Control socket {path:?} conflicts with an output file"));
        }
        check_access(dir, Access::CreateEntry).map_err(|e| format!("Cannot prepare {path:?}: {e}"))?;
        self.sockets.insert(entry);
        Ok(())
    }

    fn file(&mut self, path: &Path, usage: FileUse) -> Result<(), String> {
        let (entry, _) = location(path)?;
        if self.sockets.contains(&entry) {
            return Err(format!("Output {path:?} conflicts with the main control socket"));
        }
        let access = if usage == FileUse::Fixed { Access::ReadWrite } else { Access::Write };
        let meta = check_output(path, access).map_err(|e| format!("Cannot prepare {path:?}: {e}"))?;
        if usage != FileUse::SupersededMrt {
            self.links.extend(links(path)?);
        }
        if meta.is_none() && self.before_drop.as_ref().is_some_and(|d| d.contains(&entry)) {
            return Err(format!("New output {path:?} would be created by another user before -u"));
        }
        self.reserve(path, &entry, usage)?;
        let entry = if let Some(m) = meta {
            // PidFile::write truncates the opened file before writing the PID.
            if usage == FileUse::Pid && !m.is_file() {
                return Err(format!("PID file {path:?} is not a regular file"));
            }
            if usage == FileUse::Fixed {
                check_fixed_log(&m).map_err(|e| format!("Invalid fixed-size log {path:?}: {e}"))?;
            }
            let file = Entry::File(m.dev(), m.ino());
            self.reserve(path, &file, usage)?;
            file
        } else {
            entry
        };
        self.files.insert(entry);
        Ok(())
    }

    fn reserve(&mut self, path: &Path, entry: &Entry, usage: FileUse) -> Result<(), String> {
        if usage == FileUse::SupersededMrt {
            return Ok(());
        }
        if let Some(other) = self.writers.insert(entry.clone(), usage) {
            // Backup names are exclusive, but two renames may replace
            // distinct hard links to an old backup.
            if other != usage || !matches!(usage, FileUse::Append | FileUse::Backup) {
                return Err(format!("Conflicting outputs at {path:?}"));
            }
        }
        Ok(())
    }

    // Rotation replaces the backup entry itself, even if it is a symlink.
    fn backup(&mut self, path: &Path) -> Result<(), String> {
        let dir = entry_parent(path);
        self.links.extend(links(dir)?);
        let meta = existing(path)?;
        // Match log_slot even for a trailing slash or dot. Only replaceable
        // names can conflict with other outputs or become new includes.
        let (Some(name), Ok(parent)) = (path.file_name(), dir.metadata()) else { return Ok(()) };
        let slot = entry_key(&parent, name);
        if !self.backups.insert(slot.clone()) {
            return Err(format!("Conflicting outputs at {path:?}"));
        }
        if entry_name(path).is_none() || meta.as_ref().is_some_and(fs::Metadata::is_dir) {
            return Ok(());
        }
        if let Some(m) = meta {
            if m.file_type().is_socket() {
                return Err(format!("Log backup {path:?} conflicts with a socket"));
            }
            let file = Entry::File(m.dev(), m.ino());
            self.reserve(path, &file, FileUse::Backup)?;
            self.files.insert(file);
        }
        let entry = Entry::Name(slot);
        if self.sockets.contains(&entry) {
            return Err(format!("Backup {path:?} conflicts with the main control socket"));
        }
        self.reserve(path, &entry, FileUse::Backup)?;
        self.files.insert(entry);
        Ok(())
    }
}

/// Even -p opens the debug stream as the service user.
pub fn before_drop(opts: &Options, uid: u32) -> Result<Outputs, String> {
    let mut outputs = Outputs::default();
    if opts.check == Some(Check::Start) {
        outputs.socket(&opts.socket)?;
    }
    if let Some(file) = opts.debug.as_ref().filter(|s| !s.is_empty()) {
        outputs.file(&text::path(file), FileUse::Append)?;
    }
    if opts.check == Some(Check::Start) && uid != 0 && uid != effective_uid() {
        outputs.before_drop = Some(outputs.files.clone());
    }
    Ok(outputs)
}

/// Configured outputs are opened after -u and -g take effect. In particular,
/// never use the regular open path for checking a fixed-size log.
fn startup(outputs: &mut Outputs, opts: &Options, cf: &Config) -> Result<(), String> {
    // The first commit looks up the main listener again after the UID and
    // group change. Its directory only needs search access for this lookup.
    outputs.socket(&opts.socket)?;
    if let Some(file) = &opts.pid_file {
        outputs.file(file, FileUse::Pid)?;
    }
    for log in &cf.logs {
        match &log.target {
            LogTarget::File { name, .. } => {
                if let Some(backup) = log.target.rotation_backup() {
                    outputs.file(&text::path(name), FileUse::Rotate)?;
                    outputs.backup(&text::path(backup))?;
                } else {
                    outputs.file(&text::path(name), FileUse::Append)?;
                }
            }
            LogTarget::FixedSize { name, .. } => outputs.file(&text::path(name), FileUse::Fixed)?,
            _ => (),
        }
    }
    // Older binaries may create every declared MRT file while parsing.
    // Protect inputs and socket names from all of them, but only the last
    // one remains open when logging starts.
    let last = cf.outputs.iter().rposition(|out| matches!(out.target, OutputTarget::Mrt(_)));
    for (i, output) in cf.outputs.iter().enumerate() {
        if let OutputTarget::Mrt(name) = &output.target {
            let usage = if Some(i) == last { FileUse::Mrt } else { FileUse::SupersededMrt };
            outputs.file(&text::path(name), usage)?;
        }
    }
    for cli in &cf.cli {
        outputs.socket(&text::path(&cli.name))?;
    }
    Ok(())
}

pub fn report(mut outputs: Outputs, opts: &Options, cf: &Config, files: &ConfigFiles) -> Result<(), String> {
    let unit = match opts.check_unit {
        None | Some(UnitCheck::Starting(0)) => None,
        Some(UnitCheck::Starting(n)) => {
            let start = (opts.check == Some(Check::Start)).then_some(&mut outputs);
            Some(Outputs::read_unit(n, start)?)
        }
        Some(UnitCheck::Retained(n)) => {
            // Only the primary listener is known to belong to the retained process.
            let unit = Outputs::read_unit(n, None)?;
            if !outputs.sockets.is_disjoint(&unit.sockets)
                || !outputs.sockets.is_disjoint(&unit.files)
                || links(&opts.socket)?.any(|e| unit.files.contains(&e))
            {
                return Err(format!("Unit output conflicts with retained control socket {:?}", opts.socket));
            }
            Some(unit)
        }
    };
    if opts.check == Some(Check::Start) {
        startup(&mut outputs, opts, cf)?;
    }
    outputs.check_links(&outputs.files)?;
    if matches!(opts.check_unit, Some(UnitCheck::Starting(_))) {
        if let Some(unit) = &unit {
            outputs.check_links(&unit.files)?;
        }
        outputs.write_list()?;
    }
    if let Some(unit) = unit {
        outputs.merge(unit);
    }
    for entry in outputs.sockets.iter().chain(&outputs.files) {
        if let Entry::Name(((dev, ino), name)) = entry {
            if files.matches_include(*dev, *ino, name) {
                return Err(format!("File {name:?} matching an include pattern is also an output"));
            }
        }
    }
    report_inputs(files, &outputs.files)
}

// Compare the entire report, never split paths on whitespace. A wildcard
// gaining or losing a match changes the list even if the parent is unchanged.
fn report_inputs(files: &ConfigFiles, outputs: &HashSet<Entry>) -> Result<(), String> {
    let mut out = io::stdout().lock();
    for name in &files.inputs {
        let path = text::path(name);
        let m = fs::metadata(&path).map_err(|e| format!("Cannot stat {path:?}: {e}"))?;
        if !m.is_file() {
            return Err(format!("Configuration input {path:?} is not a regular file"));
        }
        if outputs.contains(&Entry::File(m.dev(), m.ino())) || links(&path)?.any(|e| outputs.contains(&e)) {
            return Err(format!("Configuration input {path:?} is also an output"));
        }
        writeln!(out, "{path:?} {} {} {} {} {}", m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_entry_matches_a_bare_relative_name() {
        let dir = fs::metadata(".").unwrap();
        let mut outputs = Outputs::default();
        outputs.read_list(&format!("@1 f:{}:{}:61:ff", dir.dev(), dir.ino())).unwrap();
        let name = std::ffi::OsStr::from_bytes(b"a\xff");
        let (entry, parent) = location(Path::new(name)).unwrap();
        assert_eq!(parent, Path::new("."));
        assert!(outputs.files.contains(&entry));
    }

    #[test]
    fn primary_socket_alias_after_drop() {
        use bird_core::{conf::symbols::Scope, lib::Btime, sys::unix};
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bird-ctl-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut opts = crate::options::parse(&["--check-start".into()]).unwrap();
        opts.socket = dir.join("ctl");
        let cf = Config::new("initial", Btime::ZERO, Scope::root());
        let mut outputs = before_drop(&opts, 0).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        startup(&mut outputs, &opts, &cf).unwrap();
        outputs.socket(&dir.join("./ctl")).unwrap();
        assert_eq!(outputs.sockets.len(), 1);
        assert!(outputs.socket(&dir.join("ctl/.")).is_err());
        assert!(outputs.socket(&dir.join("./".repeat(unix::MAX_PATH) + "ctl")).is_err());
        // Even without an explicit cli declaration the daemon rechecks -s.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::File::create_new(&opts.socket).unwrap();
        let result = startup(&mut outputs, &opts, &cf);
        fs::remove_file(&opts.socket).unwrap();
        fs::remove_dir(dir).unwrap();
        assert!(result.is_err());
    }

    #[test]
    fn debug_file_owner() {
        let path = std::env::temp_dir().join(format!("bird-debug-{}", std::process::id()));
        let mut opts = crate::options::parse(&["--check-start".into()]).unwrap();
        opts.debug = Some(text::decode(path.as_os_str().as_bytes()).into_owned());
        opts.socket = path.with_extension("ctl");
        // Simulate a target UID without changing the test process's credentials.
        let uid = effective_uid();
        let other = if uid == 1 { 2 } else { 1 };
        let reopen = |target| before_drop(&opts, target).unwrap().file(&path, FileUse::Append);
        assert!(reopen(0).is_ok());
        assert!(reopen(uid).is_ok());
        assert!(reopen(other).is_err());
        fs::File::create_new(&path).unwrap();
        assert!(reopen(other).is_ok());
        fs::remove_file(&path).unwrap();
    }
}
