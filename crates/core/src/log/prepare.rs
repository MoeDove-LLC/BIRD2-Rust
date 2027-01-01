//! Stage a switch without taking a writer away from the active logger.

use super::*;
use crate::output::{file_id, open_output, CreatedFile, FileId};
use bird_sys::proc::{check_output, Access};
use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::os::unix::fs::FileTypeExt;

type Error = (usize, String);

/// Pin the inodes of the previous configuration's fixed-size files until
/// undo is consumed or replaced. An unlinked inode number can be recycled.
pub(crate) type FixedFiles = HashMap<String, Arc<File>>;

fn entry(name: &str) -> Option<FileId> {
    text::path(name).symlink_metadata().ok().as_ref().map(file_id)
}

fn log_entry(target: &LogTarget) -> Option<FileId> {
    match target {
        LogTarget::File { name, .. } | LogTarget::FixedSize { name, .. } => entry(name),
        _ => None,
    }
}

fn open_error(name: &str, e: io::Error) -> String {
    let reason = e.raw_os_error().map_or_else(|| e.to_string(), bird_sys::strerror);
    format!("Unable to open log file '{name}': {reason}")
}

fn probe(name: &str, fixed: bool) -> Result<Option<Metadata>, String> {
    let access = if fixed { Access::ReadWrite } else { Access::Write };
    let meta = check_output(&text::path(name), access).map_err(|e| open_error(name, e))?;
    if fixed && meta.as_ref().is_some_and(|m| !m.is_file()) {
        return Err(format!("Fixed-size log '{name}' is not a regular file"));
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
    rings: FixedFiles,
    udp: HashMap<LogTarget, Vec<usize>>,
}

impl Active {
    fn snapshot() -> Self {
        let mut active = Active::default();
        let logger = lock(&LOGGER);
        if let DebugOut::File { file, .. } = &logger.debug {
            if let Ok(m) = file.metadata() {
                // The debug stream keeps its own descriptor across switches.
                active.files.insert(file_id(&m), (false, vec![]));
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
                // A live writer may already have followed a rotation. When
                // reopening a retired log, even an exact copy is a different file.
                if let Some(file) = self.rings.get(name).or_else(|| undo?.get(name)) {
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
        let (file, mut guard) = open_output(&text::path(name), &mut options).map_err(err)?;
        let key = file_id(&file.metadata().map_err(err)?);
        if expected != guard.is_none().then_some(key) {
            return Err(format!("Log file '{name}' changed while opening"));
        }
        let out = match cf {
            LogTarget::File { limit, backup, .. } => Output::File(FileLog::new(file, name, *limit, backup)),
            LogTarget::FixedSize { limit, .. } => {
                let mut ring = RingLog::new(file).map_err(err)?;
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
        let LogTarget::File { limit, backup, .. } = &self.config.target else { return None };
        if *limit == 0 {
            return None;
        }
        // rename replaces the directory entry itself, including a symlink.
        text::path(backup).symlink_metadata().ok().map(|m| (backup.as_str(), m))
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
            created: vec![],
            previous: FixedFiles::new(),
            syslog_name: syslog_name.map(str::to_owned),
            settings: None,
            initial,
            _switch: guard,
        };
        let mut active = Active::snapshot();
        let mut files = HashMap::new();
        for (i, cf) in targets.iter().enumerate() {
            let mut file = None;
            let source = match &cf.target {
                LogTarget::File { name, .. } | LogTarget::FixedSize { name, .. } => {
                    let (source, key) =
                        active.file(&cf.target, name, &mut prepared.created, undo).map_err(|e| (i, e))?;
                    let fixed = matches!(cf.target, LogTarget::FixedSize { .. });
                    if files.insert(key, fixed).is_some_and(|other| other || fixed) {
                        return Err((i, format!("Conflicting writers to fixed-size log '{name}'")));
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
        let entries = std::cell::LazyCell::new(|| {
            let mut entries: HashSet<_> = targets.iter().filter_map(|t| log_entry(&t.target)).collect();
            let logger = lock(&LOGGER);
            if let DebugOut::File { name, .. } = &logger.debug {
                entries.extend(entry(name));
            }
            for t in logger.targets.iter().flatten() {
                entries.extend(t.cf.as_ref().and_then(log_entry));
            }
            entries
        });
        for (i, target) in prepared.targets.iter().enumerate() {
            let Some((name, meta)) = target.backup() else { continue };
            let key = file_id(&meta);
            if files.contains_key(&key) || active.files.contains_key(&key) || entries.contains(&key) {
                return Err((i, format!("Log backup '{name}' conflicts with an output file")));
            }
        }
        prepared.active_files.extend(active.files.into_keys());
        prepared.previous = active.rings;
        Ok(prepared)
    }

    pub(crate) fn active_log(&self, key: FileId) -> bool {
        self.active_files.contains(&key)
    }

    pub(crate) fn check_mrt(&self, name: &str, key: Option<FileId>) -> Result<(), Error> {
        let path = std::cell::LazyCell::new(|| entry(name));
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
    pub(crate) fn apply(mut self) -> Result<(FixedFiles, Vec<String>), Error> {
        let mut logger = lock(&LOGGER);
        for (i, t) in self.targets.iter_mut().enumerate() {
            t.validate(logger.targets.as_deref_mut().unwrap_or_default()).map_err(|e| (i, e))?;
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
    if problems.is_empty() {
        return;
    }
    let stderr = lock(&LOGGER)
        .targets
        .iter()
        .flatten()
        .any(|t| matches!(t.out, Output::Stderr) && t.mask & Level::Err.mask() != 0);
    for problem in problems {
        let msg = match generation {
            Some(n) => format!("Configuration generation {n}: {problem}"),
            None => problem,
        };
        if !stderr {
            let _ = writeln!(io::stderr(), "bird: {msg}");
        }
        log_msg(Level::Err, format_args!("{msg}"));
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
    let (_, problems) =
        Prepared::new(initial, targets, syslog_name, None).and_then(Prepared::apply).map_err(|(_, e)| e)?;
    report_switch_errors(problems, None);
    Ok(())
}
