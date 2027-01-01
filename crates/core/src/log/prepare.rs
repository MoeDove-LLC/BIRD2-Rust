//! Stage a switch without taking a writer away from the active logger.

use super::*;
use crate::conf::OutputTarget;
use crate::output::{file_id, open_output, CreatedFile, FileId};
use bird_sys::proc::{check_output, entry_key, entry_parent, symlink_entries, Access, EntryKey};
use std::cell::LazyCell;
use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

type Error = (usize, String);

/// Pin the inodes of the previous configuration's fixed-size files until
/// undo is consumed or replaced. An unlinked inode number can be recycled.
pub(crate) type FixedFiles = HashMap<String, Arc<File>>;

// Writers follow links. Rotation replaces one name of a link, so compare
// the links themselves by directory entry, not by inode.
fn destination(name: &str) -> Option<FileId> {
    text::path(name).metadata().ok().as_ref().map(file_id)
}

// Rotation replaces a directory entry, which may not exist yet. Distinct
// hard links to an old backup are independent destinations for rename.
fn log_slot(name: &str) -> Option<EntryKey> {
    let path = text::path(name);
    let parent = entry_parent(&path).metadata().ok()?;
    Some(entry_key(&parent, path.file_name()?))
}

fn log_paths(target: &LogTarget) -> Option<(&str, Option<&str>)> {
    match target {
        LogTarget::File { name, .. } | LogTarget::FixedSize { name, .. } => {
            Some((name, target.rotation_backup()))
        }
        _ => None,
    }
}

// Copy names only when a backup exists. Resolve them outside the logger lock.
fn active_paths() -> Vec<(String, Option<String>)> {
    let logger = lock(&LOGGER);
    let mut paths = vec![];
    if let DebugOut::File { name, .. } = &logger.debug {
        paths.push((name.clone(), None));
    }
    for t in logger.targets.iter().flatten() {
        if let Some((name, backup)) = t.cf.as_ref().and_then(log_paths) {
            paths.push((name.to_owned(), backup.map(str::to_owned)));
        }
    }
    paths
}

fn open_error(name: &str, e: io::Error) -> String {
    let reason = e.raw_os_error().map_or_else(|| e.to_string(), bird_sys::strerror);
    format!("Unable to open log file '{name}': {reason}")
}

fn probe(name: &str, fixed: bool) -> Result<Option<Metadata>, String> {
    let access = if fixed { Access::ReadWrite } else { Access::Write };
    let meta = check_output(&text::path(name), access).map_err(|e| open_error(name, e))?;
    if let Some(m) = meta.as_ref().filter(|_| fixed) {
        check_fixed_log(m).map_err(|e| open_error(name, e))?;
    }
    Ok(meta)
}

/// Check access without creating a file or starting a resolver.
pub fn test_open(target: &LogTarget) -> Result<(), String> {
    match target {
        LogTarget::File { name, .. } => probe(name, false).map(drop),
        LogTarget::FixedSize { name, .. } => probe(name, true).map(drop),
        _ => Ok(()),
    }
}

impl Output {
    fn file(&self) -> Option<&File> {
        match self {
            Output::File(f) => Some(&f.file),
            Output::Ring(f) => Some(&f.file),
            _ => None,
        }
    }
}

/// The writer, including its current position and any queued messages,
/// stays live until handover. Only the file identity can outlive it.
#[derive(Default)]
struct Active {
    files: HashMap<FileId, (bool, Vec<usize>)>,
    debug: Option<FileId>,
    rings: FixedFiles,
    ring_slots: Option<HashMap<EntryKey, Option<Arc<File>>>>,
    udp: HashMap<LogTarget, Vec<usize>>,
}

impl Active {
    fn snapshot() -> Self {
        let mut active = Active::default();
        let logger = lock(&LOGGER);
        if let DebugOut::File { file, .. } = &logger.debug {
            if let Ok(m) = file.metadata() {
                // The debug stream keeps its own descriptor across switches.
                let key = file_id(&m);
                active.debug = Some(key);
                active.files.insert(key, (false, vec![]));
            }
        }
        for (i, t) in logger.targets.as_deref().unwrap_or_default().iter().enumerate() {
            if let Some(file) = t.out.file() {
                let key = file.metadata().ok().as_ref().map(file_id);
                if let (Some(LogTarget::FixedSize { name, .. }), Output::Ring(ring)) = (&t.cf, &t.out) {
                    active.rings.insert(name.clone(), ring.file.clone());
                }
                if let Some(key) = key {
                    let fixed = matches!(t.out, Output::Ring(_));
                    active.files.entry(key).or_insert_with(|| (fixed, vec![])).1.push(i);
                }
            } else if let Some(cf @ LogTarget::Udp { .. }) = &t.cf {
                active.udp.entry(cf.clone()).or_default().push(i);
            }
        }
        active
    }

    fn live_ring(&mut self, name: &str) -> Result<Option<&Arc<File>>, String> {
        if self.rings.is_empty() {
            return Ok(None);
        }
        if let Some(file) = self.rings.get(name) {
            return Ok(Some(file));
        }
        // Resolve parent directories only on a name miss, outside the logger lock.
        let slot = log_slot(name).ok_or_else(|| format!("Cannot verify fixed-size log '{name}'"))?;
        let slots = self.ring_slots.get_or_insert_with(|| {
            let mut slots = HashMap::new();
            for (path, file) in &self.rings {
                let Some(slot) = log_slot(path) else { continue };
                // A directory symlink may now point to another writer's directory.
                slots.entry(slot).and_modify(|f| *f = None).or_insert_with(|| Some(file.clone()));
            }
            slots
        });
        match slots.get(&slot) {
            Some(None) => Err(format!("Fixed-size log '{name}' matches multiple active logs")),
            Some(file) => Ok(file.as_ref()),
            None => Ok(None),
        }
    }

    /// Reuse or prepare the destination (`log_open`).
    fn file(
        &mut self,
        cf: &LogTarget,
        name: &str,
        created: &mut Vec<CreatedFile>,
        undo: Option<&FixedFiles>,
    ) -> Result<(Source, FileId), String> {
        let fixed = matches!(cf, LogTarget::FixedSize { .. });
        let expected = probe(name, fixed)?.as_ref().map(file_id);
        if let Some(key) = expected {
            if fixed {
                // A live writer may have followed a rotation under another
                // spelling of the same directory entry. Undo retains the original name.
                if let Some(file) = self.live_ring(name)?.or_else(|| undo?.get(name)) {
                    if file_id(&file.metadata().map_err(|e| open_error(name, e))?) != key {
                        return Err(format!("Fixed-size log '{name}' has been replaced"));
                    }
                } else if undo.is_some() {
                    return Err(format!("Cannot verify previous fixed-size log '{name}'"));
                }
            }
            if let Some((old_fixed, slots)) = self.files.get_mut(&key) {
                if *old_fixed != fixed {
                    return Err(format!("Log file '{name}' conflicts with an active log of another type"));
                }
                if let Some(i) = slots.pop() {
                    return Ok((Source::Reuse(i), key));
                }
            }
        }

        let mut options = File::options();
        if fixed {
            options.read(true).write(true);
        } else {
            options.append(true);
        }
        let err = |e| open_error(name, e);
        let (file, key, mut guard) = open_output(&text::path(name), &mut options, expected).map_err(err)?;
        let out = match cf {
            LogTarget::File { limit, backup, .. } => Output::File(FileLog::new(file, name, *limit, backup)),
            LogTarget::FixedSize { limit, .. } => {
                // Only a preexisting file without a known writer can be a legacy ring.
                let legacy_size = (guard.is_none() && undo.is_none()).then_some(*limit);
                let mut ring = RingLog::new(file, legacy_size).map_err(err)?;
                if let Some(created) = &mut guard {
                    let result = ring.resize(*limit);
                    created.record().map_err(err)?;
                    result.map_err(err)?;
                }
                Output::Ring(ring)
            }
            _ => unreachable!(),
        };
        created.extend(guard);
        Ok((Source::New(out), key))
    }
}

enum Source {
    Reuse(usize),
    New(Output),
}

struct Pending {
    config: LogConfig,
    source: Source,
    file: Option<FileId>,
}

impl Pending {
    fn backup(&self) -> Option<(&str, Metadata)> {
        let backup = self.config.target.rotation_backup()?;
        // rename replaces the directory entry itself, including a symlink.
        text::path(backup).symlink_metadata().ok().map(|m| (backup, m))
    }

    fn validate(&mut self, old: &mut [Target]) -> Result<(), String> {
        let Some(key) = self.file else { return Ok(()) };
        // New control sockets have only just been acquired.
        if let Some((name, _)) = self.backup().filter(|(_, m)| m.file_type().is_socket()) {
            return Err(format!("Log backup '{name}' conflicts with a socket"));
        }
        let out = match &mut self.source {
            Source::Reuse(i) => &mut old[*i].out,
            Source::New(out) => out,
        };
        let (name, fixed) = match &self.config.target {
            LogTarget::File { name, .. } => (name, false),
            LogTarget::FixedSize { name, .. } => (name, true),
            _ => unreachable!(),
        };
        // An active file may also have rotated internally since the snapshot.
        let meta = probe(name, fixed)?;
        let opened = out.file().unwrap().metadata().map_err(|e| open_error(name, e))?;
        let valid = match out {
            Output::Ring(ring) => ring.recheck(opened.len()),
            _ => true,
        };
        if meta.as_ref().map(file_id) != Some(key) || file_id(&opened) != key || !valid {
            return Err(format!("Log file '{name}' changed during preparation"));
        }
        Ok(())
    }

    fn install(self, old: &mut [Target], problems: &mut Vec<String>) -> Target {
        let mut out = match self.source {
            Source::Reuse(i) => std::mem::replace(&mut old[i].out, Output::Stderr),
            Source::New(out) => out,
        };
        let LogConfig { target, mask, terminal } = self.config;
        match (&mut out, &target) {
            (Output::File(f), LogTarget::File { name, limit, backup }) => f.configure(name, *limit, backup),
            (Output::Ring(ring), LogTarget::FixedSize { name, limit }) => {
                if let Err(e) = ring.resize(*limit) {
                    problems.push(format!("Unable to resize log file '{name}': {e}. Logging to stderr"));
                    out = Output::Stderr;
                }
            }
            (Output::Udp(u), _) => u.start(),
            _ => {}
        }
        Target { mask, terminal, cf: Some(target), out }
    }
}

/// Serialize switches, never normal writes. A later preparation must not
/// adopt a file still subject to cleanup by an earlier preparation.
static SWITCH: Mutex<()> = Mutex::new(());

pub(crate) struct Prepared {
    targets: Vec<Pending>,
    active_files: HashSet<FileId>,
    backups: HashMap<EntryKey, usize>,
    first_link: Option<usize>,
    created: Vec<CreatedFile>,
    previous: FixedFiles,
    syslog_name: Option<String>,
    settings: Option<(Option<String>, Cow<'static, str>)>,
    initial: bool,
    _switch: MutexGuard<'static, ()>,
}

impl Prepared {
    fn new(
        initial: bool,
        targets: &[LogConfig],
        syslog_name: Option<&str>,
        undo: Option<&FixedFiles>,
    ) -> Result<Self, Error> {
        let guard = match SWITCH.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return Err((0, "Log switch already in progress".into())),
        };
        let mut prepared = Self {
            targets: Vec::with_capacity(targets.len()),
            active_files: HashSet::new(),
            backups: HashMap::new(),
            first_link: None,
            created: vec![],
            previous: FixedFiles::new(),
            syslog_name: syslog_name.map(str::to_owned),
            settings: None,
            initial,
            _switch: guard,
        };
        let mut active = Active::snapshot();
        // A rotation strands any other writer on the old inode. Only plain
        // appenders may share, including the debug stream kept across switches.
        let mut files = HashMap::new();
        if let Some(key) = active.debug {
            files.insert(key, false);
        }
        let backups = &mut prepared.backups;
        for (i, cf) in targets.iter().enumerate() {
            let mut file = None;
            let source = match &cf.target {
                LogTarget::File { name, .. } | LogTarget::FixedSize { name, .. } => {
                    let (source, key) =
                        active.file(&cf.target, name, &mut prepared.created, undo).map_err(|e| (i, e))?;
                    let backup = cf.target.rotation_backup();
                    let exclusive = backup.is_some() || matches!(cf.target, LogTarget::FixedSize { .. });
                    if files.insert(key, exclusive).is_some_and(|other| other || exclusive) {
                        return Err((i, format!("Conflicting writers to log file '{name}'")));
                    }
                    if let Some(backup) = backup {
                        if log_slot(backup).is_some_and(|slot| backups.insert(slot, i).is_some()) {
                            return Err((i, format!("Conflicting writers to log backup '{backup}'")));
                        }
                    }
                    file = Some(key);
                    source
                }
                LogTarget::Udp { host, addr, port } => {
                    match active.udp.get_mut(&cf.target).and_then(Vec::pop) {
                        Some(i) => Source::Reuse(i),
                        None => {
                            Source::New(Output::Udp(UdpLog::new(host, *addr, *port).map_err(|e| (i, e))?))
                        }
                    }
                }
                LogTarget::Syslog => Source::New(Output::Syslog),
                LogTarget::Stderr => Source::New(Output::Stderr),
            };
            prepared.targets.push(Pending { config: cf.clone(), source, file });
        }
        // Protect both open files and their configured names. Replacing an
        // unrelated symlink to a writer leaves the writer untouched.
        let current = LazyCell::new(active_paths);
        let paths = || {
            targets
                .iter()
                .filter_map(|t| log_paths(&t.target))
                .chain(current.iter().map(|(name, backup)| (name.as_str(), backup.as_deref())))
        };
        let destinations =
            LazyCell::new(|| paths().filter_map(|(name, _)| destination(name)).collect::<HashSet<_>>());
        for (i, target) in prepared.targets.iter().enumerate() {
            let Some((name, meta)) = target.backup() else { continue };
            if meta.is_symlink() {
                prepared.first_link.get_or_insert(i);
            }
            let key = file_id(&meta);
            if files.contains_key(&key) || active.files.contains_key(&key) || destinations.contains(&key) {
                return Err((i, format!("Log backup '{name}' conflicts with an output file")));
            }
        }
        if prepared.first_link.is_some() {
            for (name, backup) in paths() {
                prepared.check_links(&text::path(name), "an output file")?;
                if let Some(backup) = backup {
                    prepared.check_parent(backup, "another log backup")?;
                }
            }
        }
        prepared.active_files.extend(active.files.into_keys());
        prepared.previous = active.rings;
        Ok(prepared)
    }

    pub(crate) fn active_log(&self, key: FileId) -> bool {
        self.active_files.contains(&key)
    }

    fn check_links(&self, path: &Path, output: &str) -> Result<(), Error> {
        let links = match symlink_entries(path) {
            Ok(links) => links,
            // An old output may no longer be reachable under its configured name.
            Err(_) if path.metadata().is_err() => return Ok(()),
            Err(e) => {
                let i = self.first_link.unwrap();
                let name = self.targets[i].config.target.rotation_backup().unwrap();
                return Err((i, format!("Unable to verify log backup '{name}' against {path:?}: {e}")));
            }
        };
        for link in links {
            if let Some(&i) = self.backups.get(&link) {
                let name = self.targets[i].config.target.rotation_backup().unwrap();
                return Err((i, format!("Log backup '{name}' conflicts with {output}")));
            }
        }
        Ok(())
    }

    // Neither rename nor a socket bind follows a link at the final component.
    fn check_parent(&self, name: &str, output: &str) -> Result<(), Error> {
        if let Some(parent) = text::path(name).parent() {
            self.check_links(parent, output)?;
        }
        Ok(())
    }

    pub(crate) fn check_cli(&self, name: &str) -> Result<(), Error> {
        if self.first_link.is_some() {
            self.check_parent(name, "a control socket")?;
        }
        Ok(())
    }

    pub(crate) fn check_mrt(&self, name: &str, key: Option<FileId>) -> Result<(), Error> {
        if self.first_link.is_some() {
            self.check_links(&text::path(name), "MRTDump file")?;
        }
        let path = LazyCell::new(|| destination(name));
        let backup_conflicts = |(_, m)| {
            let backup = Some(file_id(&m));
            backup == key || backup == *path
        };
        for (i, target) in self.targets.iter().enumerate() {
            if (key.is_some() && target.file == key) || target.backup().is_some_and(backup_conflicts) {
                return Err((i, "Log file or backup conflicts with MRTDump file".into()));
            }
        }
        Ok(())
    }

    /// The last rejectable step of configuration. Validate every destination
    /// before taking a writer or changing the contents of a ring file.
    /// Retire unclaimed writers after installing the new list (`log_close`).
    pub(crate) fn apply(
        mut self,
        mrt: Option<(&str, FileId)>,
    ) -> Result<(FixedFiles, Vec<String>), (OutputTarget, String)> {
        let mut logger = lock(&LOGGER);
        // An outgoing log may have rotated onto the new MRT name. Hold the
        // lock from this check until that writer has been retired.
        if let Some((name, id)) = mrt {
            if destination(name) != Some(id) {
                return Err((
                    OutputTarget::Mrt(name.into()),
                    format!("MRTDump file '{name}' changed during preparation"),
                ));
            }
        }
        for (i, t) in self.targets.iter_mut().enumerate() {
            t.validate(logger.targets.as_deref_mut().unwrap_or_default())
                .map_err(|e| (OutputTarget::Log(i), e))?;
        }

        let mut problems = vec![];
        let mut old = logger.targets.take().unwrap_or_default();
        let new = if self.targets.is_empty() {
            logger.default_targets(self.initial)
        } else {
            self.targets.into_iter().map(|t| t.install(&mut old, &mut problems)).collect()
        };
        for created in self.created {
            created.keep();
        }
        let syslog = new.iter().any(|t| matches!(t.out, Output::Syslog));
        let name = syslog.then(|| self.syslog_name.unwrap_or_else(|| logger.name.to_string()));
        logger.set_syslog_name(name);
        if let Some((hostname, format)) = self.settings {
            logger.hostname = hostname;
            logger.time_format = format;
        }
        logger.targets = Some(new);
        drop(logger);
        Ok((self.previous, problems))
    }
}

/// A resize may fail after handover is irrevocable. Wait until the new
/// configuration is visible before reporting its degraded destinations.
pub(crate) fn report_switch_errors(problems: Vec<String>, generation: Option<u64>) {
    for problem in problems {
        let msg = match generation {
            Some(n) => format!("Configuration generation {n}: {problem}"),
            None => problem,
        };
        log_text(Level::Err, &msg, true);
    }
}

/// Use the effective hostname of this publication, including an explicit
/// absence when the system name could not be obtained.
pub(crate) fn prepare(
    targets: &[LogConfig],
    syslog_name: Option<&str>,
    hostname: Option<&str>,
    tf: &TimeFormat,
    undo: Option<&FixedFiles>,
) -> Result<Prepared, Error> {
    let mut prepared = Prepared::new(false, targets, syslog_name, undo)?;
    prepared.settings = Some((hostname.map(str::to_owned), tf.fmt1.clone()));
    Ok(prepared)
}

/// Initial setup and callers changing destinations only retain the current
/// host and time format. A rejected switch leaves all old targets active.
pub fn log_switch(initial: bool, targets: &[LogConfig], syslog_name: Option<&str>) -> Result<(), String> {
    let prepared = Prepared::new(initial, targets, syslog_name, None).map_err(|(_, e)| e)?;
    let (_, problems) = prepared.apply(None).map_err(|(_, e)| e)?;
    report_switch_errors(problems, None);
    Ok(())
}
