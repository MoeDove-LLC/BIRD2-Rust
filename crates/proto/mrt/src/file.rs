//! Files with table dumps.
//!
//! A new file gets its name when it is complete, so nobody reads a part of it. A
//! dump into an existing file is appended to it as in C.

use bird_core::lib::text;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// Data are written when there are more of them.
const BUFFER_SIZE: usize = 1 << 16;
const MAX_ATTEMPT: u32 = 100;

pub struct DumpFile {
    name: String,
    path: PathBuf,
    /// Name of the file until it is finished.
    temp: Option<PathBuf>,
    file: File,
    /// Length of the file before the dump, unless it is something else as a pipe.
    old_len: Option<u64>,
    written: u64,
    buf: Vec<u8>,
    is_finished: bool,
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

/// An existing file may be a link of another user.
fn create_temporary(path: &Path, unique: u32) -> io::Result<(File, PathBuf)> {
    let mut attempt = 0;
    loop {
        let temp = temporary(path, unique, attempt);
        match File::create_new(&temp) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt < MAX_ATTEMPT => attempt += 1,
            result => return result.map(|file| (file, temp)),
        }
    }
}

impl DumpFile {
    /// The number distinguishes temporary files of this process.
    pub fn open(name: &str, unique: u32) -> io::Result<DumpFile> {
        let mut options = File::options();
        let path = text::path(name);
        let (file, temp) = match options.append(true).open(&path) {
            Ok(f) => (f, None),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let (file, temp) = create_temporary(&path, unique)?;
                (file, Some(temp))
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        Ok(DumpFile {
            name: name.into(),
            path,
            temp,
            file,
            old_len: meta.is_file().then_some(meta.len()),
            written: 0,
            buf: Vec::with_capacity(BUFFER_SIZE + (1 << 12)),
            is_finished: false,
        })
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Buffer for complete records.
    pub fn buf(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
    /// Write the buffer when it is long enough.
    pub fn write_some(&mut self) -> io::Result<()> {
        if self.buf.len() >= BUFFER_SIZE {
            self.write()?;
        }
        Ok(())
    }
    fn write(&mut self) -> io::Result<()> {
        self.file.write_all(&self.buf)?;
        self.written += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }
    /// Write the rest and give the file its name.
    pub fn finish(mut self) -> io::Result<()> {
        self.write()?;
        if let Some(temp) = &self.temp {
            // Another dump may have finished meanwhile, a link does not replace it.
            match fs::hard_link(temp, &self.path) {
                Ok(()) => fs::remove_file(temp)?,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => return self.append(),
                // Not supported by all file systems.
                Err(_) => fs::rename(temp, &self.path)?,
            }
        }
        self.is_finished = true;
        Ok(())
    }
    /// Add the contents of the temporary file to the one which has the name now.
    fn append(self) -> io::Result<()> {
        let Some(temp) = &self.temp else { return Ok(()) };
        // The name may be a link to a file which does not exist.
        let mut to = File::options().append(true).create(true).open(&self.path)?;
        let len = to.metadata()?.len();
        let result = io::copy(&mut File::open(temp)?, &mut to);
        if result.is_err() {
            to.set_len(len)?;
        }
        result.map(|_| ())
    }
}

/// An unfinished dump leaves nothing behind.
impl Drop for DumpFile {
    fn drop(&mut self) {
        if self.is_finished {
            return;
        }
        if let Some(temp) = &self.temp {
            let _ = fs::remove_file(temp);
        } else if let Some(len) = self.old_len {
            // Unless somebody else writes there, too.
            let ours = len + self.written..=len + self.written + self.buf.len() as u64;
            if self.file.metadata().is_ok_and(|m| ours.contains(&m.len())) {
                let _ = self.file.set_len(len);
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
        assert_eq!(fs::read(&name).unwrap(), b"oldabc");
        drop(f);
        assert_eq!(fs::read(&name).unwrap(), b"old");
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
