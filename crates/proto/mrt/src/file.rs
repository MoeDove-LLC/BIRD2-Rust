//! Table dumps are staged until all records of one table have been encoded.
//! Publish a new file by linking it, or append to an existing file in steps.

use bird_core::bgpwatch::{mrt_error, MrtFile};
use bird_core::lib::text;
use bird_core::log_warn;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const BUFFER_SIZE: usize = 1 << 16;
const MAX_ATTEMPT: u32 = 100;

pub struct DumpFile {
    name: String,
    path: PathBuf,
    unique: u32,
    /// Pin an existing output for the duration of the dump.
    target: Option<MrtFile>,
    /// Small appends need only the buffer.
    stage: Option<Stage>,
    buf: Vec<u8>,
}

struct Stage {
    path: PathBuf,
    file: MrtFile,
    len: u64,
}

/// Name used until the file is complete. A long one is cut to the limit of file systems.
fn temporary(path: &Path, unique: u32, attempt: u32) -> PathBuf {
    const NAME_MAX: usize = 255;
    let suffix = match attempt {
        0 => format!(".{}-{unique}.tmp", std::process::id()),
        _ => format!(".{}-{unique}-{attempt}.tmp", std::process::id()),
    };
    let mut name = path.file_name().unwrap_or_default().as_bytes().to_vec();
    name.truncate(NAME_MAX - suffix.len());
    name.extend(suffix.bytes());
    path.with_file_name(OsString::from_vec(name))
}

impl Stage {
    fn create(path: &Path, unique: u32, private: bool) -> io::Result<Self> {
        let mut options = File::options();
        options.read(true).append(true).create_new(true);
        if private {
            options.mode(0o600);
        }
        for attempt in 0..=MAX_ATTEMPT {
            let temp = temporary(path, unique, attempt);
            // With a full length name the generated suffix can match the original.
            if path == temp {
                continue;
            }
            match options.open(&temp) {
                Ok(file) => return Ok(Self { path: temp, file: MrtFile::register(file)?, len: 0 }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ErrorKind::AlreadyExists.into())
    }

    fn metadata(&self) -> io::Result<fs::Metadata> {
        let m = fs::symlink_metadata(&self.path)?;
        if !self.file.matches(&m) {
            return Err(io::Error::other("MRT temporary file has been replaced"));
        }
        Ok(m)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // Never remove a replacement. A cleanup error after publication must
        // not turn success into an invitation to append the table a second time.
        if let Err(e) = self.metadata().and_then(|_| fs::remove_file(&self.path)) {
            if e.kind() != ErrorKind::NotFound {
                log_warn!("Cannot remove MRT temporary file '{}': {}", self.path.display(), mrt_error(&e));
            }
        }
        // An alias may outlive the temporary name. Leave any short write
        // outstanding so MrtFile also protects that alias.
    }
}

impl DumpFile {
    pub fn open(name: &str, unique: u32) -> io::Result<DumpFile> {
        let path = text::path(name);
        let (target, stage) = match MrtFile::open(&path, false) {
            Ok(file) => (Some(file), None),
            Err(e) if e.kind() == ErrorKind::NotFound => (None, Some(Stage::create(&path, unique, false)?)),
            Err(e) => return Err(e),
        };
        Ok(Self { name: name.into(), path, unique, target, stage, buf: Vec::with_capacity(BUFFER_SIZE) })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn buf(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
    pub fn write_some(&mut self) -> io::Result<()> {
        if self.buf.len() >= BUFFER_SIZE {
            self.write()?;
        }
        Ok(())
    }
    fn write(&mut self) -> io::Result<()> {
        let stage = match &mut self.stage {
            Some(s) => s,
            slot @ None => slot.insert(Stage::create(&self.path, self.unique, true)?),
        };
        stage.file.write_all(&self.buf)?;
        stage.len += self.buf.len() as u64;
        stage.file.complete();
        self.buf.clear();
        Ok(())
    }

    /// Publish or copy one chunk. A late target may be a hard link to a
    /// different output, so it needs its own reservation before any append.
    pub(super) fn publish(&mut self) -> io::Result<bool> {
        if self.stage.is_some() && self.target.as_ref().is_none_or(|t| t.pending() == 0) {
            self.write()?;
            let stage = self.stage.as_ref().unwrap();
            if stage.metadata()?.len() != stage.len {
                return Err(io::Error::other("MRT temporary file changed size"));
            }
            if self.target.is_none() {
                match fs::hard_link(&stage.path, &self.path) {
                    Ok(()) => return Ok(true),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        self.target = Some(MrtFile::open(&self.path, true)?);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let target = self.target.as_mut().unwrap();
        let result = append(target, self.stage.as_ref(), &mut self.buf);
        if result.is_err() {
            self.target = None; // The returned error already reports any partial output.
        }
        result
    }
    pub fn finish(mut self) -> io::Result<()> {
        while !self.publish()? {}
        Ok(())
    }
}

fn append(target: &mut MrtFile, stage: Option<&Stage>, buf: &mut Vec<u8>) -> io::Result<bool> {
    if let Some(s) = stage {
        let size = (s.len - target.pending()).min(BUFFER_SIZE as u64);
        buf.resize(size as usize, 0);
        s.file.read_exact_at(buf, target.pending()).map_err(|e| target.append_error(e))?;
    }
    target.write_all(buf).map_err(|e| target.append_error(e))?;
    if stage.is_some_and(|s| target.pending() != s.len) {
        return Ok(false);
    }
    target.complete();
    Ok(true)
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        if let Some(file) = &self.target {
            if file.pending() != 0 {
                log_warn!(
                    "MRT dump to '{}' cancelled after {} bytes, incomplete output retained",
                    self.name,
                    file.pending()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("bird-mrt-file-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().into()
        }
        fn count(&self) -> usize {
            fs::read_dir(&self.0).unwrap().count()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn open(name: &str, data: &[u8]) -> DumpFile {
        let mut f = DumpFile::open(name, 1).unwrap();
        f.buf().extend_from_slice(data);
        f
    }

    #[test]
    fn new_file_appears_when_complete() {
        let d = Dir::new("new");
        let name = d.path("a");
        let mut f = open(&name, b"abc");
        f.write().unwrap();
        assert!(!fs::exists(&name).unwrap());
        f.finish().unwrap();
        assert_eq!(fs::read(&name).unwrap(), b"abc");
        assert_eq!(d.count(), 1);
        open(&name, b"def").finish().unwrap();
        assert_eq!(fs::read(&name).unwrap(), b"abcdef");
    }

    #[test]
    fn long_name() {
        let d = Dir::new("long");
        let name = d.path(&"é".repeat(127));
        let mut f = open(&name, b"abc");
        f.write().unwrap();
        assert!(!fs::exists(&name).unwrap());
        f.finish().unwrap();
        assert_eq!((fs::read(&name).unwrap(), d.count()), (b"abc".into(), 1));
        assert!(DumpFile::open(&d.path(&"x".repeat(256)), 1).is_err());
    }

    #[test]
    fn temporary_name_which_is_taken() {
        let d = Dir::new("taken");
        let name = d.path("a");
        fs::write(d.path("other"), "precious").unwrap();
        let taken = temporary(Path::new(&name), 1, 0);
        std::os::unix::fs::symlink(d.path("other"), &taken).unwrap();
        let second = temporary(Path::new(&name), 1, 1);
        fs::write(&second, "old").unwrap();
        open(&name, b"abc").finish().unwrap();
        assert_eq!(fs::read(&name).unwrap(), b"abc");
        assert_eq!(fs::read(d.path("other")).unwrap(), b"precious");
        assert!(fs::symlink_metadata(&taken).unwrap().is_symlink());
        assert_eq!(fs::read(&second).unwrap(), b"old");
        assert_eq!(d.count(), 4);
    }

    #[test]
    fn all_temporary_names_are_taken() {
        let d = Dir::new("all-taken");
        let name = d.path("a");
        let names: Vec<_> = (0..=MAX_ATTEMPT).map(|i| temporary(Path::new(&name), 1, i)).collect();
        names.iter().for_each(|n| fs::write(n, "old").unwrap());
        assert_eq!(DumpFile::open(&name, 1).err().unwrap().kind(), ErrorKind::AlreadyExists);
        assert!(!fs::exists(&name).unwrap());
        assert!(names.iter().all(|n| fs::read(n).unwrap() == b"old"));
        assert_eq!(d.count(), names.len());
    }

    #[test]
    fn unfinished_dump_is_removed() {
        let d = Dir::new("unfinished");
        let name = d.path("a");
        let mut f = open(&name, b"abc");
        f.write().unwrap();
        drop(f);
        assert_eq!(d.count(), 0);
        fs::write(&name, "old").unwrap();
        let mut f = open(&name, b"abc");
        f.write().unwrap();
        assert_eq!(fs::read(&name).unwrap(), b"old");
        drop(f);
        assert_eq!(fs::read(&name).unwrap(), b"old");
    }

    #[test]
    fn cancellation_keeps_external_appends() {
        let d = Dir::new("cancel");
        let name = d.path("dump");
        fs::write(&name, b"old").unwrap();
        let f = open(&name, b"pending");
        File::options().append(true).open(&name).unwrap().write_all(b"done").unwrap();
        drop(f);
        assert_eq!(fs::read(name).unwrap(), b"olddone");
    }

    #[test]
    fn incomplete_copy_blocks_aliases_until_rotation_or_repair() {
        let d = Dir::new("partial");
        let name = d.path("dump");
        let alias = d.path("alias");
        fs::write(&name, b"old").unwrap();
        fs::hard_link(&name, &alias).unwrap();
        let mut f = open(&name, &vec![1; 2 * BUFFER_SIZE]);
        f.write_some().unwrap();
        assert!(!f.publish().unwrap());
        File::options().append(true).open(&alias).unwrap().write_all(b"external").unwrap();
        let before = fs::read(&alias).unwrap();
        let (_, errors) = bird_core::log::log_capture(|| drop(f));
        let n = before.len() - b"oldexternal".len();
        assert!(n > 0 && errors.iter().any(|(_, s)| s.contains(&format!("after {n} bytes"))));
        fs::remove_file(&name).unwrap();
        open(&name, b"new").finish().unwrap();
        assert!(DumpFile::open(&alias, 1).is_err());
        assert_eq!(fs::read(&alias).unwrap(), before);
        fs::write(&alias, b"").unwrap();
        open(&alias, b"fixed").finish().unwrap();
        assert_eq!(fs::read(&alias).unwrap(), b"fixed");
    }

    #[test]
    fn a_late_target_obeys_the_same_alias_exclusion() {
        let d = Dir::new("late");
        let name = d.path("dump");
        let pending = open(&name, b"pending");
        let alias = d.path("alias");
        fs::write(&alias, b"old").unwrap();
        let other = open(&alias, b"other");
        fs::hard_link(&alias, &name).unwrap();
        assert_eq!(pending.finish().unwrap_err().kind(), ErrorKind::ResourceBusy);
        other.finish().unwrap();
        assert_eq!(fs::read(name).unwrap(), b"oldother");
    }

    #[test]
    fn file_of_another_dump_is_not_replaced() {
        let d = Dir::new("another");
        let name = d.path("a");
        let f = open(&name, b"abc");
        let mut g = DumpFile::open(&name, 2).unwrap();
        g.buf().extend_from_slice(b"def");
        g.finish().unwrap();
        f.finish().unwrap();
        assert_eq!(fs::read(&name).unwrap(), b"defabc");
        assert_eq!(d.count(), 1);
        std::os::unix::fs::symlink(d.path("target"), d.path("link")).unwrap();
        open(&d.path("link"), b"ghi").finish().unwrap();
        assert_eq!(fs::read(d.path("target")).unwrap(), b"ghi");
        assert_eq!(d.count(), 3);
    }
}
