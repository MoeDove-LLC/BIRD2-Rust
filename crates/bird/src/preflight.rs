//! Non-mutating startup checks. Permissions can rule out a restart, never
//! guarantee it. The package switcher also verifies the running daemon.

use crate::options::Options;
use bird_core::conf::{Config, ConfigFiles};
use bird_core::lib::text;
use bird_core::log::LogTarget;
use bird_core::sys::proc::{check_access, Access};
use bird_core::sys::unix;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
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
    } else {
        match fs::metadata(path) {
            Ok(meta) if meta.is_dir() => return Err(err(io::Error::from(io::ErrorKind::IsADirectory))),
            Ok(meta) if meta.file_type().is_socket() => {
                return Err(format!("Cannot open socket {path:?} for output"));
            }
            Ok(meta) => {
                check_access(path, access).map_err(err)?;
                return Ok(Entry::File(meta.dev(), meta.ino()));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => (),
            Err(e) => return Err(err(e)),
        }
    }
    check_access(dir, Access::CreateEntry).map_err(err)?;
    Ok(entry)
}

pub struct Outputs {
    main: Entry,
    files: HashSet<Entry>,
}

impl Outputs {
    fn file(&mut self, path: &Path, access: Access) -> Result<(), String> {
        self.record(path, check(path, access)?)
    }

    fn record(&mut self, path: &Path, entry: Entry) -> Result<(), String> {
        if entry == self.main {
            return Err(format!("Output {path:?} conflicts with the main control socket"));
        }
        self.files.insert(entry);
        Ok(())
    }
}

/// The main control socket and the debug stream are opened as the service user.
pub fn before_drop(opts: &Options) -> Result<Outputs, String> {
    let main = check(&opts.socket, Access::CreateEntry)?;
    let mut outputs = Outputs { main, files: HashSet::new() };
    if let Some(file) = opts.debug.as_ref().filter(|s| !s.is_empty()) {
        outputs.file(&text::path(file), Access::Write)?;
    }
    Ok(outputs)
}

/// Configured outputs are opened after -u and -g take effect. In particular,
/// never use the regular open path for checking a fixed-size log.
pub fn report(mut outputs: Outputs, opts: &Options, cf: &Config, files: &ConfigFiles) -> Result<(), String> {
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
    for name in files.earlier_mrtdumps.iter().chain(&cf.mrtdump_file) {
        outputs.file(&text::path(name), Access::Write)?;
    }
    let check_include = |entry: &Entry| {
        if let Entry::Name(dev, ino, name) = entry {
            if files.matches_include(*dev, *ino, name) {
                return Err(format!("File {name:?} matching an include pattern is also an output"));
            }
        }
        Ok(())
    };
    check_include(&outputs.main)?;
    for entry in &outputs.files {
        check_include(entry)?;
    }
    for cli in &cf.cli {
        let path = text::path(&cli.name);
        if path.as_os_str() == opts.socket.as_os_str() {
            continue;
        }
        let entry = check(&path, Access::CreateEntry)?;
        check_include(&entry)?;
        if outputs.files.contains(&entry) {
            return Err(format!("Control socket {path:?} conflicts with an output file"));
        }
    }

    // Compare the entire report, never split paths on whitespace. A wildcard
    // gaining or losing a match changes the list even if the parent is unchanged.
    let output = |m: &fs::Metadata| outputs.files.contains(&Entry::File(m.dev(), m.ino()));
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
