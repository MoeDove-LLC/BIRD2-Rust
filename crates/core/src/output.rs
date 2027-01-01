//! File identity and exclusive creation for local outputs.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(crate) type FileId = (u64, u64);

/// Callers choose whether to identify a directory entry or its symlink target.
pub(crate) fn file_id(m: &Metadata) -> FileId {
    (m.dev(), m.ino())
}

/// A file created by this preparation. Pin the inode until cleanup, even if
/// the writer is dropped first or fails to register.
pub(crate) struct CreatedFile {
    path: Option<PathBuf>,
    file: File,
    expected: Box<Metadata>,
}

/// Never truncate during preparation. Only exclusive creation gives us the
/// right to remove a file if another output fails.
pub(crate) fn open_output(path: &Path, options: &mut OpenOptions) -> io::Result<(File, Option<CreatedFile>)> {
    options.custom_flags(libc::O_NONBLOCK).truncate(false).create(false).create_new(false);
    match options.open(path) {
        Ok(file) => return Ok((file, None)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let file = options.create_new(true).open(path)?;
    let expected = file.metadata()?;
    if expected.len() != 0 || expected.nlink() != 1 {
        return Err(io::Error::other("New output file changed during preparation"));
    }
    let created = CreatedFile { path: Some(path.into()), file, expected: Box::new(expected) };
    Ok((created.file.try_clone()?, Some(created)))
}

impl CreatedFile {
    /// Account for bytes written while initializing a fixed-size log.
    pub(crate) fn record(&mut self) -> io::Result<()> {
        *self.expected = self.file.metadata()?;
        Ok(())
    }

    pub(crate) fn keep(mut self) {
        self.path = None;
    }
}

impl Drop for CreatedFile {
    fn drop(&mut self) {
        let Some(path) = &self.path else { return };
        let Ok(m) = path.symlink_metadata() else { return };
        let old = &self.expected;
        if file_id(&m) == file_id(old)
            && m.nlink() == 1
            && m.len() == old.len()
            && (m.ctime(), m.ctime_nsec()) == (old.ctime(), old.ctime_nsec())
            && (m.mtime(), m.mtime_nsec()) == (old.mtime(), old.mtime_nsec())
        {
            drop(fs::remove_file(path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    #[test]
    fn cleanup_only_removes_our_unchanged_output() {
        let dir = crate::testutil::temp_dir("output-cleanup");
        let path = dir.join("out");
        let moved = dir.join("moved");
        let create = || open_output(&path, File::options().append(true)).unwrap();
        let (mut file, mut created) = create();
        file.write_all(b"initial").unwrap();
        created.as_mut().unwrap().record().unwrap();
        drop(created);
        assert!(!path.exists());

        let (_, created) = create();
        fs::write(&path, b"external").unwrap();
        drop(created);
        assert_eq!(fs::read(&path).unwrap(), b"external");
        assert!(create().1.is_none());
        fs::remove_file(&path).unwrap();

        let (_, created) = create();
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        drop(created);
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        let (_, created) = create();
        fs::rename(&moved, &path).unwrap();
        drop(created);
        assert!(path.is_file());
    }
}
