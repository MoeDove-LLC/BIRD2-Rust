//! Stage a switch without taking a writer away from the active logger.

use super::*;
use crate::output::{open_output, CreatedFile};
use bird_sys::proc::{check_output, Access};
use std::collections::HashMap;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;

type FileId = (u64, u64);
type Error = (usize, String);

fn id(m: &Metadata) -> FileId {
    (m.dev(), m.ino())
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

/// Only indices are borrowed from the current list. The writer, including
/// its current position and any queued messages, stays live until handover.
#[derive(Default)]
struct Active {
    files: HashMap<FileId, (bool, Vec<usize>)>,
    rings: HashMap<String, Option<FileId>>,
    udp: HashMap<LogTarget, Vec<usize>>,
}

impl Active {
    fn snapshot() -> Self {
        let mut active = Active::default();
        let logger = lock(&LOGGER);
        for (i, t) in logger.targets.as_deref().unwrap_or_default().iter().enumerate() {
            if let Some(file) = t.out.file() {
                let key = file.metadata().ok().as_ref().map(id);
                if let Some(LogTarget::FixedSize { name, .. }) = &t.cf {
                    active.rings.insert(name.clone(), key);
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
    ) -> Result<(Source, FileId), String> {
        let fixed = matches!(cf, LogTarget::FixedSize { .. });
        let expected = probe(name, fixed)?.as_ref().map(id);
        if let Some(key) = expected {
            if fixed && self.rings.get(name).is_some_and(|old| *old != Some(key)) {
                return Err(format!("Fixed-size log '{name}' has been replaced"));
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
        let key = id(&file.metadata().map_err(err)?);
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
    fn backup(&self) -> Option<(&str, FileId)> {
        let LogTarget::File { limit, backup, .. } = &self.config.target else { return None };
        if *limit == 0 {
            return None;
        }
        // rename replaces the directory entry itself, including a symlink.
        text::path(backup).symlink_metadata().ok().map(|m| (backup.as_str(), id(&m)))
    }

    fn validate(&mut self, old: &mut [Target]) -> Result<(), String> {
        let Some(key) = self.file else { return Ok(()) };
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
        if meta.as_ref().map(id) != Some(key) || id(&opened) != key || !valid {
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
    created: Vec<CreatedFile>,
    syslog_name: Option<String>,
    settings: Option<(Option<String>, Cow<'static, str>)>,
    initial: bool,
    _switch: MutexGuard<'static, ()>,
}

impl Prepared {
    fn new(initial: bool, targets: &[LogConfig], syslog_name: Option<&str>) -> Result<Self, Error> {
        let guard = match SWITCH.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return Err((0, "Log switch already in progress".into())),
        };
        let mut prepared = Self {
            targets: Vec::with_capacity(targets.len()),
            created: vec![],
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
                        active.file(&cf.target, name, &mut prepared.created).map_err(|e| (i, e))?;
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
        for (i, target) in prepared.targets.iter().enumerate() {
            if let Some((name, _)) = target.backup().filter(|(_, key)| files.contains_key(key)) {
                return Err((i, format!("Log backup '{name}' conflicts with an output file")));
            }
        }
        Ok(prepared)
    }

    pub(crate) fn check_mrt(&self, key: FileId) -> Result<(), Error> {
        for (i, target) in self.targets.iter().enumerate() {
            if target.file == Some(key) || target.backup().is_some_and(|(_, id)| id == key) {
                return Err((i, "Log file or backup conflicts with MRTDump file".into()));
            }
        }
        Ok(())
    }

    /// The last rejectable step of configuration. Validate every destination
    /// before taking a writer or changing the contents of a ring file.
    /// Retire unclaimed writers after installing the new list (`log_close`).
    pub(crate) fn apply(mut self) -> Result<(), Error> {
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
        let report_stderr = !problems.is_empty()
            && !new.iter().any(|t| matches!(t.out, Output::Stderr) && t.mask & Level::Err.mask() != 0);
        logger.targets = Some(new);
        drop(logger);
        // A resize can fail after the switch is irrevocable. Keep a fallback
        // and report this separately from configuration rejection.
        for e in problems {
            if report_stderr {
                let _ = writeln!(io::stderr(), "bird: {e}");
            }
            log_msg(Level::Err, format_args!("{e}"));
        }
        Ok(())
    }
}

/// Use the effective hostname of this publication, including an explicit
/// absence when the system name could not be obtained.
pub(crate) fn prepare(
    targets: &[LogConfig],
    syslog_name: Option<&str>,
    hostname: Option<&str>,
    tf: &TimeFormat,
) -> Result<Prepared, Error> {
    let mut prepared = Prepared::new(false, targets, syslog_name)?;
    prepared.settings = Some((hostname.map(str::to_owned), tf.fmt1.clone()));
    Ok(prepared)
}

/// Initial setup and callers changing destinations only retain the current
/// host and time format. A rejected switch leaves all old targets active.
pub fn log_switch(initial: bool, targets: &[LogConfig], syslog_name: Option<&str>) -> Result<(), String> {
    Prepared::new(initial, targets, syslog_name).and_then(Prepared::apply).map_err(|(_, e)| e)
}
