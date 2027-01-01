//! Table dumps and message logs must never interleave on one file. Even with
//! a single writer here, another process may append data. Never truncate it.

use super::MrtLog;
use crate::output::{file_id, open_output, CreatedFile, FileId};
use bird_sys::proc::{check_output, Access};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

enum State {
    Writing,
    Incomplete(Option<SystemTime>),
}

static FILES: LazyLock<Mutex<HashMap<FileId, State>>> = LazyLock::new(Mutex::default);

impl MrtLog {
    pub(crate) fn identity(&self) -> Option<FileId> {
        self.file.as_ref().map(|file| file.id)
    }
}

/// Only the effective global mrtdump declaration reserves a writer. A hard
/// link may change the name to watch for rotation without changing the writer.
pub(crate) enum PreparedMrt {
    Disabled,
    Reuse { name: Box<str>, id: FileId },
    Open { log: MrtLog, created: Option<CreatedFile> },
}

impl PreparedMrt {
    pub(crate) fn prepare(current: Option<&MrtLog>, name: Option<&str>) -> io::Result<Self> {
        let Some(name) = name else { return Ok(Self::Disabled) };
        let path = bird_lib::text::path(name);
        let metadata = check_output(&path, Access::Write)?;
        if let (Some(file), Some(m)) = (current.and_then(|log| log.file.as_ref()), metadata) {
            if file.matches(&m) {
                return Ok(Self::Reuse { name: name.into(), id: file.id });
            }
        }
        let (file, created) = open_output(&path, File::options().append(true))?;
        let mut log = MrtLog::new(name);
        log.file = Some(MrtFile::register(file)?);
        Ok(Self::Open { log, created })
    }

    pub(crate) fn identity(&self) -> Option<FileId> {
        match self {
            Self::Disabled => None,
            Self::Reuse { id, .. } => Some(*id),
            Self::Open { log, .. } => log.identity(),
        }
    }

    pub(crate) fn apply(self, current: &mut Option<MrtLog>) {
        match self {
            Self::Disabled => *current = None,
            Self::Reuse { name, .. } => current.as_mut().unwrap().name = name,
            Self::Open { log, created } => {
                if let Some(created) = created {
                    created.keep();
                }
                *current = Some(log);
            }
        }
    }
}

/// An exclusive MRT writer, including via aliases and after a rename.
pub struct MrtFile {
    file: File,
    id: FileId,
    /// Bytes actually written since the last complete record or batch.
    pending: u64,
}

impl MrtFile {
    pub fn open(path: &Path, create: bool) -> io::Result<Self> {
        let file = File::options().append(true).create(create).custom_flags(libc::O_NONBLOCK).open(path)?;
        Self::register(file)
    }

    pub fn register(file: File) -> io::Result<Self> {
        let m = file.metadata()?;
        let id = file_id(&m);
        let mut files = FILES.lock().unwrap();
        match files.get(&id) {
            Some(State::Writing) => {
                return Err(io::Error::new(io::ErrorKind::ResourceBusy, "MRT writer already active"));
            }
            Some(State::Incomplete(created)) => {
                // A writer may have failed since the first stat. Only an empty
                // regular file or demonstrable inode reuse clears this mark.
                let m = file.metadata()?;
                let reused = created.zip(m.created().ok()).is_some_and(|(a, b)| a != b);
                if !reused && (!m.is_file() || m.len() != 0) {
                    return Err(io::Error::other("Incomplete MRT output, rotate or empty the file"));
                }
            }
            None => {}
        }
        files.insert(id, State::Writing);
        Ok(Self { file, id, pending: 0 })
    }

    pub fn matches(&self, metadata: &Metadata) -> bool {
        file_id(metadata) == self.id
    }

    /// Access the completed temporary file using the same descriptor.
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_exact_at(buf, offset)
    }

    pub fn pending(&self) -> u64 {
        self.pending
    }

    pub fn complete(&mut self) {
        self.pending = 0;
    }

    pub fn append_error(&self, e: io::Error) -> io::Error {
        if self.pending == 0 {
            return e;
        }
        let msg = format!("{} after {} bytes, incomplete MRT output retained", mrt_error(&e), self.pending);
        io::Error::new(e.kind(), msg)
    }

    pub(super) fn write_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.write_all(record).map_err(|e| self.append_error(e))?;
        self.complete();
        Ok(())
    }
}

impl Write for MrtFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.file.write(data)?;
        self.pending += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for MrtFile {
    fn drop(&mut self) {
        let mut files = FILES.lock().unwrap();
        files.remove(&self.id);
        if self.pending != 0 {
            let m = self.file.metadata().ok();
            if m.as_ref().is_some_and(|m| m.nlink() == 0) {
                return;
            }
            let created = m.and_then(|m| m.created().ok());
            files.insert(self.id, State::Incomplete(created));
        }
    }
}

/// Preserve both the usual system error text and information about partial writes.
pub fn mrt_error(e: &io::Error) -> String {
    e.raw_os_error().map_or_else(|| e.to_string(), bird_sys::strerror)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::temp_dir;
    use bird_lib::Btime;
    use std::fs;
    use std::io::Read;
    use std::os::fd::{AsFd, OwnedFd};

    #[test]
    fn prepared_mrtdump_follows_the_published_alias() {
        let dir = temp_dir("mrt-alias");
        let (path, alias) = (dir.join("out"), dir.join("alias"));
        let mut current = None;
        let prepared = PreparedMrt::prepare(None, path.to_str()).unwrap();
        let id = prepared.identity().unwrap();
        prepared.apply(&mut current);
        fs::hard_link(&path, &alias).unwrap();
        let prepared = PreparedMrt::prepare(current.as_ref(), alias.to_str()).unwrap();
        assert_eq!(prepared.identity(), Some(id));
        assert_eq!(current.as_ref().unwrap().name(), path.to_str().unwrap());
        prepared.apply(&mut current);
        current.as_mut().unwrap().write(b"old", Btime::secs(10));
        fs::remove_file(&alias).unwrap();
        current.as_mut().unwrap().write(b"new", Btime::secs(12));
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read(&alias).unwrap(), b"new");
        PreparedMrt::prepare(current.as_ref(), None).unwrap().apply(&mut current);
        assert!(current.is_none());
        MrtFile::open(&alias, false).unwrap();
    }

    #[test]
    fn prepared_mrtdump_switches_rotated_files_only_on_apply() {
        let dir = temp_dir("mrt-rotate");
        let (path, moved) = (dir.join("out"), dir.join("out.1"));
        let prepare = |current| PreparedMrt::prepare(current, path.to_str()).unwrap();
        let mut current = None;
        prepare(None).apply(&mut current);
        current.as_mut().unwrap().write(b"old", Btime::secs(10));
        fs::rename(&path, &moved).unwrap();
        let prepared = prepare(current.as_ref());
        assert!(path.is_file());
        drop(prepared);
        assert!(!path.exists());
        assert!(MrtFile::open(&moved, false).is_err());

        fs::write(&path, b"new").unwrap();
        prepare(current.as_ref()).apply(&mut current);
        current.as_mut().unwrap().write(b"!", Btime::secs(10));
        assert_eq!(fs::read(&moved).unwrap(), b"old");
        assert_eq!(fs::read(&path).unwrap(), b"new!");
        MrtFile::open(&moved, false).unwrap();
    }

    #[test]
    fn prepared_mrtdump_respects_other_writers_and_incomplete_files() {
        let dir = temp_dir("mrt-reserve");
        let (path, alias) = (dir.join("out"), dir.join("alias"));
        let mut other = MrtFile::open(&path, true).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        let prepare = || PreparedMrt::prepare(None, alias.to_str());
        assert_eq!(prepare().err().unwrap().kind(), io::ErrorKind::ResourceBusy);
        other.write_all(b"partial").unwrap();
        drop(other);
        assert!(prepare().err().unwrap().to_string().contains("Incomplete MRT output"));
        assert_eq!(fs::read(&path).unwrap(), b"partial");
        fs::write(&path, []).unwrap();
        drop(prepare().unwrap());
        MrtFile::open(&path, false).unwrap();
    }

    #[test]
    fn short_write_counts_only_accepted_bytes_of_failed_record() {
        let (mut rx, mut tx) = io::pipe().unwrap();
        bird_sys::sock::set_nonblocking(tx.as_fd()).unwrap();
        // Measure the real capacity. Even pipes from different processes on
        // the same host may have different limits.
        let mut capacity = 0;
        while let Ok(n) = tx.write(&[0; 4096]) {
            capacity += n;
        }
        let mut data = vec![1; capacity * 2];
        rx.read_exact(&mut data[..capacity]).unwrap();
        let mut f = MrtFile::register(File::from(OwnedFd::from(tx))).unwrap();
        f.write_record(b"old").unwrap();
        rx.read_exact(&mut [0; 3]).unwrap();
        let e = f.write_record(&data).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        drop(f);
        let mut accepted = vec![];
        rx.read_to_end(&mut accepted).unwrap();
        let n = accepted.len();
        assert!(0 < n && n < data.len());
        assert!(e.to_string().contains(&format!("after {n} bytes")), "{e}");
    }
}
