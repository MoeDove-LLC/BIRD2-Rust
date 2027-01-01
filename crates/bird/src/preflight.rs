//! Non-mutating startup checks. Permissions can rule out a restart, never
//! guarantee it. The package switcher also verifies the running daemon.

use crate::options::{Check, Options, UnitCheck};
use bird_core::conf::{Config, ConfigFiles, OutputTarget};
use bird_core::lib::bytes::{parse_hex, Hex};
use bird_core::lib::text;
use bird_core::log::LogTarget;
use bird_core::sys::proc::{check_access, check_output, Access};
use bird_core::sys::unix;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

#[derive(PartialEq, Eq, Hash)]
enum Entry {
    // Sockets and new files need an exclusive name in the directory.
    Name(u64, u64, OsString),
    // Existing files can alias a configuration input via a hard link.
    File(u64, u64),
}

fn location(path: &Path) -> Result<(Entry, &Path), String> {
    let err = |e| format!("Cannot prepare {path:?}: {e}");
    let bytes = path.as_os_str().as_encoded_bytes();
    let Some(name) = path.file_name().filter(|_| !bytes.ends_with(b"/") && !bytes.ends_with(b"/.")) else {
        return Err(format!("Invalid output path {path:?}"));
    };
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = fs::metadata(dir).map_err(err)?;
    if !parent.is_dir() {
        return Err(format!("Cannot prepare {path:?}: no directory {dir:?}"));
    }
    Ok((Entry::Name(parent.dev(), parent.ino(), name.to_owned()), dir))
}

fn check(path: &Path, access: Access) -> Result<Entry, String> {
    let err = |e| format!("Cannot prepare {path:?}: {e}");
    let (entry, dir) = location(path)?;
    if matches!(access, Access::CreateEntry) {
        if path.as_os_str().len() > unix::MAX_PATH {
            return Err(format!("Invalid control socket path {path:?}"));
        }
        if fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_socket()) {
            return Err(format!("Refusing to replace {path:?} with a control socket"));
        }
        check_access(dir, Access::CreateEntry).map_err(err)?;
    } else if let Some(meta) = check_output(path, access).map_err(err)? {
        return Ok(Entry::File(meta.dev(), meta.ino()));
    }
    Ok(entry)
}

#[derive(Default)]
pub struct Outputs {
    sockets: HashSet<Entry>,
    files: HashSet<Entry>,
}

impl Outputs {
    // Each command runs under its own credentials. Exchange resolved entries
    // so that a command never has to reopen another command's paths.
    fn write_list(&self) -> Result<(), String> {
        let mut entries = Vec::new();
        for (kind, set) in [("s", &self.sockets), ("f", &self.files)] {
            for entry in set {
                entries.push(match entry {
                    Entry::Name(d, i, n) => format!("{kind}:{d}:{i}:{}", Hex(n.as_bytes())),
                    Entry::File(d, i) => format!("f:{d}:{i}"),
                });
            }
        }
        entries.sort_unstable();
        writeln!(io::stdout().lock(), "@{} {}", entries.len(), entries.join(" ")).map_err(|e| e.to_string())
    }

    fn merge(&mut self, other: Self) {
        self.files.extend(other.files);
        self.sockets.extend(other.sockets);
    }

    fn read_unit(expected: usize) -> Result<Self, String> {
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
        // A debug file created by -p can become unwritable after -u/-g.
        // Existing files have already passed both writers' access checks.
        for entry in main.files.intersection(&pre.files) {
            if let Entry::Name(_, _, name) = entry {
                return Err(format!("New output {name:?} would be created by a pre-start command"));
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
                    set.insert(Entry::Name(dev, ino, OsString::from_vec(name)))
                }
                _ => return None,
            };
        }
        Some(())
    }

    fn file(&mut self, path: &Path, access: Access) -> Result<(), String> {
        self.record(path, check(path, access)?)
    }

    fn record(&mut self, path: &Path, entry: Entry) -> Result<(), String> {
        if self.sockets.contains(&entry) {
            return Err(format!("Output {path:?} conflicts with the main control socket"));
        }
        self.files.insert(entry);
        Ok(())
    }
}

/// Even -p opens the debug stream as the service user.
pub fn before_drop(opts: &Options) -> Result<Outputs, String> {
    let mut outputs = Outputs::default();
    if opts.check == Some(Check::Start) {
        outputs.sockets.insert(check(&opts.socket, Access::CreateEntry)?);
    }
    if let Some(file) = opts.debug.as_ref().filter(|s| !s.is_empty()) {
        outputs.file(&text::path(file), Access::Write)?;
    }
    Ok(outputs)
}

/// Configured outputs are opened after -u and -g take effect. In particular,
/// never use the regular open path for checking a fixed-size log.
fn startup(outputs: &mut Outputs, opts: &Options, cf: &Config) -> Result<(), String> {
    if let Some(file) = &opts.pid_file {
        outputs.file(file, Access::Write)?;
    }
    for log in &cf.logs {
        match &log.target {
            LogTarget::File { name, limit, backup } => {
                outputs.file(&text::path(name), Access::Write)?;
                // The first message can rotate a full log. rename replaces
                // the directory entry, without opening the backup for write.
                if *limit != 0 {
                    let path = text::path(backup);
                    if let Ok(m) = fs::symlink_metadata(&path) {
                        // A rename can replace a symlink to a directory, but not the directory itself.
                        if m.is_dir() {
                            continue;
                        }
                        outputs.files.insert(Entry::File(m.dev(), m.ino()));
                    }
                    if let Ok((entry, _)) = location(&path) {
                        outputs.record(&path, entry)?;
                    }
                }
            }
            LogTarget::FixedSize { name, .. } => outputs.file(&text::path(name), Access::ReadWrite)?,
            _ => (),
        }
    }
    for output in &cf.outputs {
        if let OutputTarget::Mrt(name) = &output.target {
            outputs.file(&text::path(name), Access::Write)?;
        }
    }
    for cli in &cf.cli {
        let path = text::path(&cli.name);
        if path.as_os_str() == opts.socket.as_os_str() {
            continue;
        }
        let entry = check(&path, Access::CreateEntry)?;
        if outputs.files.contains(&entry) {
            return Err(format!("Control socket {path:?} conflicts with an output file"));
        }
        outputs.sockets.insert(entry);
    }
    Ok(())
}

pub fn report(mut outputs: Outputs, opts: &Options, cf: &Config, files: &ConfigFiles) -> Result<(), String> {
    // Only the primary listener is known to belong to the retained process.
    // Check its other configured outputs locally, without reserving them.
    let retained = if let Some(UnitCheck::Retained(n)) = opts.check_unit {
        let unit = Outputs::read_unit(n)?;
        if !outputs.sockets.is_disjoint(&unit.sockets) || !outputs.sockets.is_disjoint(&unit.files) {
            return Err(format!("Unit output conflicts with retained control socket {:?}", opts.socket));
        }
        Some(unit)
    } else {
        None
    };
    if opts.check == Some(Check::Start) {
        startup(&mut outputs, opts, cf)?;
    }
    if let Some(unit) = retained {
        outputs.merge(unit);
    } else if let Some(UnitCheck::Starting(n)) = opts.check_unit {
        outputs.write_list()?;
        if n != 0 {
            outputs.merge(Outputs::read_unit(n)?);
        }
    }
    for entry in outputs.sockets.iter().chain(&outputs.files) {
        if let Entry::Name(dev, ino, name) = entry {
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
    let output = |m: &fs::Metadata| outputs.contains(&Entry::File(m.dev(), m.ino()));
    let mut out = io::stdout().lock();
    for name in &files.inputs {
        let path = text::path(name);
        let err = |e| format!("Cannot stat {path:?}: {e}");
        let entry = fs::symlink_metadata(&path).map_err(err)?;
        let m = if entry.is_symlink() { &fs::metadata(&path).map_err(err)? } else { &entry };
        if !m.is_file() {
            return Err(format!("Configuration input {path:?} is not a regular file"));
        }
        if output(&entry) || output(m) {
            return Err(format!("Configuration input {path:?} is also an output"));
        }
        writeln!(out, "{path:?} {} {} {} {} {}", m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
