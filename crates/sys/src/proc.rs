//! Process: users, privileges, background operation (`sysdep/unix/main.c`,
//! `sysdep/linux/syspriv.h`).

use crate::check;
use std::ffi::{CStr, CString, OsStr};
use std::fs::Metadata;
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

/// Name of a failed system call with its error, printed as `setgid: %m`.
#[derive(Debug)]
pub struct CallError {
    pub call: &'static str,
    pub err: io::Error,
}
impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.call, crate::strerror(crate::errno_of(&self.err)))
    }
}
impl std::error::Error for CallError {}

fn call(name: &'static str, r: libc::c_int) -> Result<(), CallError> {
    check(r).map(drop).map_err(|err| CallError { call: name, err })
}

pub enum Access {
    Write,
    ReadWrite,
    CreateEntry,
}

/// Check permissions with the effective credentials without opening the file.
pub fn check_access(path: &Path, access: Access) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mode = match access {
        Access::Write => libc::W_OK,
        Access::ReadWrite => libc::R_OK | libc::W_OK,
        Access::CreateEntry => libc::W_OK | libc::X_OK,
    };
    // SAFETY: path is a live, nul-terminated string.
    check(unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) }).map(drop)
}

/// Directory containing an entry, including `.` for a bare relative name.
pub fn entry_parent(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// A final component suitable for creation. `Path::file_name` alone ignores
/// a trailing slash or `/.`, which require a directory.
pub fn entry_name(path: &Path) -> Option<&OsStr> {
    let bytes = path.as_os_str().as_bytes();
    path.file_name().filter(|_| !bytes.ends_with(b"/") && !bytes.ends_with(b"/."))
}

/// A name in a particular directory, as replaced by rename.
pub type EntryKey = ((u64, u64), std::ffi::OsString);

/// The caller may have already pinned the directory with an open descriptor.
pub fn entry_key(parent: &Metadata, name: &OsStr) -> EntryKey {
    ((parent.dev(), parent.ino()), name.to_owned())
}

/// Check an output without opening it. For an existing file the caller may
/// also need its identity to check for aliases of a configuration input.
pub fn check_output(path: &Path, access: Access) -> io::Result<Option<Metadata>> {
    match path.metadata() {
        Ok(m) if m.is_dir() => Err(io::Error::from_raw_os_error(libc::EISDIR)),
        Ok(m) if m.file_type().is_socket() => Err(io::Error::from_raw_os_error(libc::ENXIO)),
        Ok(m) => {
            check_access(path, access)?;
            Ok(Some(m))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => {
            if entry_name(path).is_none() {
                return Err(e);
            }
            check_access(entry_parent(path), Access::CreateEntry)?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Links used to look up a path, including links in other links' targets.
/// Callers check the file separately. A missing suffix needs no further lookups.
pub fn symlink_entries(path: &Path) -> io::Result<Vec<EntryKey>> {
    fn collect(mut prefix: std::path::PathBuf, path: &Path, links: &mut Vec<EntryKey>) -> io::Result<()> {
        for part in path.components() {
            prefix.push(part);
            let std::path::Component::Normal(name) = part else { continue };
            let target = match prefix.read_link() {
                Ok(target) => target,
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => continue,
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            };
            // Linux allows 40 links in one lookup, including nested targets.
            if links.len() == 40 {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            let dir = entry_parent(&prefix);
            links.push(entry_key(&dir.metadata()?, name));
            // Retain the original prefix so the kernel resolves any following
            // ".." and paths through /proc/self/fd. An absolute target resets it.
            collect(dir.to_owned(), &target, links)?;
        }
        Ok(())
    }
    let mut links = Vec::new();
    collect(std::path::PathBuf::new(), path, &mut links)?;
    Ok(links)
}

/// Disable transparent huge pages (`resource_sys_init`). Call it before memory is allocated.
pub fn disable_huge_pages() -> Result<(), CallError> {
    let (on, unused): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: the call accesses no memory.
    let r = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, on, unused, unused, unused) };
    call("prctl(PR_SET_THP_DISABLE) failed", r)
}

/// Effective user of this process.
pub fn effective_uid() -> u32 {
    // SAFETY: the call accesses no memory.
    unsafe { libc::geteuid() }
}

/// Identity of a user.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct User {
    pub uid: u32,
    /// Primary group, unknown for a number without an account.
    pub gid: Option<u32>,
}

/// Number of a user or a group. An empty text is zero as for `strtol()`: scripts with an
/// unset variable (`-u "$BIRD_USER"`) rely on it.
fn id_number(s: &str) -> Option<u32> {
    if s.is_empty() {
        return Some(0);
    }
    s.trim_start().parse().ok()
}

/// Find a user by name or number (`get_uid`).
pub fn find_user(s: &str) -> Option<User> {
    // SAFETY: arguments are valid C strings and the result, which points to
    // static data, is copied before any other call.
    unsafe {
        if let Some(uid) = id_number(s) {
            let pw = libc::getpwuid(uid);
            return Some(User { uid, gid: (!pw.is_null()).then(|| (*pw).pw_gid) });
        }
        let name = CString::new(s).ok()?;
        let pw = libc::getpwnam(name.as_ptr());
        (!pw.is_null()).then(|| User { uid: (*pw).pw_uid, gid: Some((*pw).pw_gid) })
    }
}

/// Find a group by name or number (`get_gid`).
pub fn find_group(s: &str) -> Option<u32> {
    if let Some(gid) = id_number(s) {
        return Some(gid);
    }
    let name = CString::new(s).ok()?;
    // SAFETY: as in `find_user`.
    unsafe {
        let gr = libc::getgrnam(name.as_ptr());
        (!gr.is_null()).then(|| (*gr).gr_gid)
    }
}

/// Switch to a group and leave all supplementary groups.
pub fn drop_gid(gid: u32) -> Result<(), CallError> {
    // SAFETY: no memory is accessed, the list of groups is empty.
    unsafe {
        call("setgid", libc::setgid(gid))?;
        call("setgroups", libc::setgroups(0, std::ptr::null()))
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// `_LINUX_CAPABILITY_VERSION_3`
const CAP_VERSION: u32 = 0x2008_0522;
const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_NET_BROADCAST: u32 = 11;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
/// Capabilities a routing daemon needs all the time.
const KEPT_CAPS: u32 =
    1 << CAP_NET_BIND_SERVICE | 1 << CAP_NET_BROADCAST | 1 << CAP_NET_ADMIN | 1 << CAP_NET_RAW;

fn set_capabilities(caps: u32) -> libc::c_int {
    let header = CapHeader { version: CAP_VERSION, pid: 0 };
    let data = [CapData { effective: caps, permitted: caps, inheritable: 0 }, CapData::default()];
    // SAFETY: version 3 of the interface reads two items of data.
    unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) as libc::c_int }
}

/// Switch to a user and keep only capabilities for networking (`drop_uid`).
pub fn drop_uid(uid: u32) -> Result<(), CallError> {
    // The order is important. The effective user is changed first, while there
    // is the capability for it. The capabilities are then kept over the change
    // of the real and saved user.
    // SAFETY: these calls access no memory.
    unsafe {
        call("seteuid", libc::seteuid(uid))?;
        call("capset", set_capabilities(KEPT_CAPS))?;
        call("prctl", libc::prctl(libc::PR_SET_KEEPCAPS, 1 as libc::c_ulong, 0, 0, 0))?;
        call("setresuid", libc::setresuid(uid, uid, uid))
    }
}

/// The child keeps stderr until it has reported any startup errors.
pub struct Startup(io::PipeWriter);

impl Startup {
    fn report(mut self, started: bool) -> io::Result<()> {
        self.0.write_all(&[u8::from(started)])
    }

    pub fn ready(self) -> Result<(), CallError> {
        // SAFETY: daemonize redirected stdin to /dev/null; stderr has no owner.
        call("dup2", unsafe { libc::dup2(0, 2) })?;
        self.report(true).map_err(|err| CallError { call: "Report daemon startup", err })
    }

    /// Call after reporting the error and cleaning up the child's files.
    pub fn failed(self) {
        let _ = self.report(false);
    }
}

fn startup_result(mut reader: io::PipeReader) -> io::Result<bool> {
    let mut status = [0];
    reader.read_exact(&mut status)?;
    Ok(status == [1])
}

/// Continue in a child process detached from the terminal. Must be called
/// before any thread is created. The service manager sets the startup deadline.
pub fn daemonize() -> Result<Startup, CallError> {
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|err| CallError { call: "Cannot open /dev/null", err })?;
    let (reader, writer) = io::pipe().map_err(|err| CallError { call: "pipe", err })?;
    // SAFETY: there is one thread only, so the child is in a consistent state.
    let pid = unsafe { libc::fork() };
    call("fork", pid)?;
    if pid > 0 {
        // If the child exits without reporting, EOF also triggers cleanup here.
        drop(writer);
        let started = startup_result(reader).map_err(|err| CallError { call: "Daemon startup", err })?;
        exit_now(i32::from(!started));
    }
    drop(reader);
    // SAFETY: setsid accesses no memory. Standard descriptors are open and
    // not owned by any object (see start::prepare).
    unsafe {
        call("setsid", libc::setsid())?;
        for fd in 0..2 {
            call("dup2", libc::dup2(null.as_raw_fd(), fd))?;
        }
    }
    Ok(Startup(writer))
}

/// Name of the machine (`get_hostname`).
pub fn hostname() -> Option<String> {
    // SAFETY: the structure is filled by the call, strings in it are
    // terminated.
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        check(libc::uname(&mut uts)).ok()?;
        Some(bird_lib::text::decode(CStr::from_ptr(uts.nodename.as_ptr()).to_bytes()).into_owned())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PidState {
    Existing,
    Created,
    Written,
}

/// File with the process number. It is opened early, so that a problem is still
/// reported to the terminal, and written when the final number is known.
#[derive(Debug)]
pub struct PidFile {
    path: std::path::PathBuf,
    dir: std::fs::File,
    link: Option<std::fs::File>,
    /// The writer until the number is written, then an O_PATH descriptor.
    file: std::fs::File,
    state: PidState,
}

impl PidFile {
    // Pin each inode until cleanup so an unlinked inode cannot be recycled.
    fn pin(path: &Path, flags: i32) -> io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::File::options().read(true).custom_flags(libc::O_PATH | flags).open(path)
    }

    pub fn open(path: &Path) -> io::Result<PidFile> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = Self::pin(entry_parent(path), libc::O_DIRECTORY)?;
        let mut link = None;
        let mut opts = std::fs::OpenOptions::new();
        // An old number stays there until the new one is written.
        let (file, state) = match opts.write(true).create_new(true).mode(0o664).open(path) {
            Ok(file) => (file, PidState::Created),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let entry = Self::pin(path, libc::O_NOFOLLOW)?;
                link = entry.metadata()?.is_symlink().then_some(entry);
                (opts.create_new(false).open(path)?, PidState::Existing)
            }
            Err(e) => return Err(e),
        };
        Ok(PidFile { path: path.to_owned(), dir, link, file, state })
    }

    // Writing follows the final link, while unlink removes the name itself.
    // Both must still be in place, even if another name leads to the same file.
    fn unchanged(&self, target: std::fs::Metadata) -> io::Result<bool> {
        let id = |m: std::fs::Metadata| (m.dev(), m.ino());
        let file = id(self.file.metadata()?);
        let entry = if let Some(link) = &self.link { id(link.metadata()?) } else { file };
        Ok(file == id(target)
            && id(self.dir.metadata()?) == id(entry_parent(&self.path).metadata()?)
            && entry == id(self.path.symlink_metadata()?))
    }

    pub fn write(&mut self) -> Result<(), CallError> {
        if self.state == PidState::Written {
            return Ok(());
        }
        let err = |call| move |err| CallError { call, err };
        let pin = Self::pin(&self.path, 0).map_err(err("open PID file"))?;
        if !pin.metadata().and_then(|m| self.unchanged(m)).map_err(err("stat PID file"))? {
            return Err(err("PID file changed")(io::Error::from_raw_os_error(libc::ESTALE)));
        }
        self.file.set_len(0).map_err(err("ftruncate"))?;
        self.state = PidState::Written;
        let mut file = std::mem::replace(&mut self.file, pin);
        file.write_all(format!("{}\n", std::process::id()).as_bytes()).map_err(err("write"))
    }

    pub fn unlink(&self) {
        // On unexpected EOF the parent still has the original descriptor.
        // Its offset advances only if the child wrote a PID before exiting.
        let owned = self.state != PidState::Existing || (&self.file).stream_position().is_ok_and(|n| n > 0);
        if owned && self.path.metadata().and_then(|m| self.unchanged(m)).unwrap_or(false) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Set a function which is called when there is no memory, to log a message before the
/// end. The standard library prints one only to the terminal.
pub fn on_out_of_memory(f: fn() -> !) {
    #[cfg(feature = "mimalloc")]
    crate::alloc::on_failure(f);
    #[cfg(not(feature = "mimalloc"))]
    let _ = f;
}

/// Exit at once, without calling anything registered for the exit.
pub fn exit_now(status: i32) -> ! {
    // SAFETY: it has no conditions.
    unsafe { libc::_exit(status) }
}

/// Return freed memory to the system. The allocator keeps it otherwise, although
/// it may be most of the memory after a large table is gone.
pub fn release_memory() {
    #[cfg(feature = "mimalloc")]
    crate::alloc::collect();
    #[cfg(all(not(feature = "mimalloc"), target_env = "gnu"))]
    // SAFETY: it has no conditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

fn files_limit() -> Option<libc::rlimit> {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `l` is a valid place for the result.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) } == 0).then_some(l)
}
/// How many files the process may have open.
pub fn max_files() -> usize {
    files_limit().map_or(usize::MAX, |l| l.rlim_cur as usize)
}
/// Allow as many open files as the administrator permits. The usual limit of 1024 is meant
/// for programs using `select()`, and too low for thousands of neighbors.
pub fn raise_max_files() {
    if let Some(mut l) = files_limit().filter(|l| l.rlim_cur < l.rlim_max) {
        l.rlim_cur = l.rlim_max;
        // SAFETY: `l` is initialized. A failure means that the old limit stays.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &l) };
    }
}

/// Size of the stack of the current thread. For the main thread it is the limit
/// up to which the stack may grow, 8 MB when there is none.
pub fn stack_size() -> usize {
    const DEFAULT: usize = 8 << 20;
    // SAFETY: both have no arguments and never fail.
    if unsafe { libc::getpid() == libc::gettid() } {
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `l` is a valid place for the result.
        let ok = unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut l) } == 0;
        return if ok && l.rlim_cur != libc::RLIM_INFINITY { l.rlim_cur as usize } else { DEFAULT };
    }
    let mut attr = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    let mut size = 0;
    // SAFETY: `attr` is initialized by the first call, used only when that
    // succeeded, and destroyed once.
    unsafe {
        if libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()) == 0 {
            libc::pthread_attr_getstacksize(attr.as_ptr(), &mut size);
            libc::pthread_attr_destroy(attr.as_mut_ptr());
        }
    }
    // Threads of Rust have 2 MB
    if size > 0 { size } else { 2 << 20 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_file_name_can_be_created() {
        let dir = std::env::temp_dir().join(format!("bird-output-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let check = |path: &Path| check_output(path, Access::Write);
        assert!(check(&dir.join("new")).unwrap().is_none());
        assert_eq!(check(&dir).unwrap_err().raw_os_error(), Some(libc::EISDIR));
        std::os::unix::fs::symlink("new", dir.join("link")).unwrap();
        for name in ["new/", "new/.", "new/..", "link"] {
            assert_eq!(check(&dir.join(name)).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn symlink_entries_follow_targets_and_stop_at_missing_names() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let tmp = std::env::temp_dir().canonicalize().unwrap();
        let root = tmp.join(format!("bird-links-{}", std::process::id()));
        let logs = root.join("logs");
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(logs.join("sub")).unwrap();
        let name = std::ffi::OsStr::from_bytes(b"log-\xff");
        symlink("via/../link", root.join("start")).unwrap();
        symlink("logs/sub", root.join("via")).unwrap();
        symlink(logs.join(name), logs.join("link")).unwrap();
        symlink("out", logs.join(name)).unwrap();
        fs::write(logs.join("out"), []).unwrap();

        let id = |dir: &Path| {
            let m = dir.metadata().unwrap();
            (m.dev(), m.ino())
        };
        let via: EntryKey = (id(&root), "via".into());
        assert_eq!(symlink_entries(&root.join("via/new")).unwrap(), std::slice::from_ref(&via));
        assert_eq!(
            symlink_entries(&root.join("start")).unwrap(),
            [(id(&root), "start".into()), via, (id(&logs), "link".into()), (id(&logs), name.to_owned())]
        );
        let cycle = root.join("cycle");
        symlink("cycle", &cycle).unwrap();
        assert_eq!(symlink_entries(&cycle).unwrap_err().raw_os_error(), Some(libc::ELOOP));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn size_of_stack() {
        let size = |n| std::thread::Builder::new().stack_size(n).spawn(stack_size).unwrap().join().unwrap();
        // It may be larger, as glibc reuses stacks of finished threads
        let (small, large) = (size(1 << 20), size(32 << 20));
        assert!((1 << 20..32 << 20).contains(&small), "{small}");
        assert!((32 << 20..64 << 20).contains(&large), "{large}");
    }

    #[test]
    fn users_and_groups() {
        assert_eq!(find_user("root"), Some(User { uid: 0, gid: Some(0) }));
        assert_eq!(find_user("0"), Some(User { uid: 0, gid: Some(0) }));
        assert_eq!(find_user("4294000001").map(|u| (u.uid, u.gid)), Some((4_294_000_001, None)));
        assert_eq!((find_user(""), find_user(" 0")), (find_user("0"), find_user("0")));
        assert_eq!([" ", "-1", "0x10", "4294967296", "no such user"].map(find_user), [None; 5]);
        assert_eq!(find_group("root"), Some(0));
        assert_eq!((find_group("123"), find_group("")), (Some(123), Some(0)));
        assert_eq!(find_group("no such group"), None);
    }

    #[test]
    fn startup_reports_success_or_failure() {
        let (reader, writer) = io::pipe().unwrap();
        Startup(writer).report(true).unwrap();
        assert!(startup_result(reader).unwrap());

        let (reader, writer) = io::pipe().unwrap();
        Startup(writer).failed();
        assert!(!startup_result(reader).unwrap());
    }

    #[test]
    fn startup_requires_both_ends() {
        let (reader, writer) = io::pipe().unwrap();
        drop(Startup(writer));
        assert_eq!(startup_result(reader).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        assert_eq!(Startup(writer).report(true).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    fn pid_dir(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bird-pid-{test}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn pid_file_cleanup_only_removes_our_entry() {
        let dir = pid_dir("cleanup");
        let path = dir.join("pid");
        PidFile::open(&path).unwrap().unlink();
        assert!(!path.exists());

        std::fs::write(&path, "previous\n").unwrap();
        let mut f = PidFile::open(&path).unwrap();
        f.unlink();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous\n");

        f.write().unwrap();
        std::fs::rename(&path, dir.join("old")).unwrap();
        std::fs::write(&path, "replacement\n").unwrap();
        f.unlink();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "replacement\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pid_file_cleanup_unlinks_only_the_configured_name() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let dir = pid_dir("links");
        let path = dir.join("pid");
        let target = dir.join("target");
        symlink("target", &path).unwrap();
        assert_eq!(PidFile::open(&path).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!target.exists());
        fs::write(&target, "previous\n").unwrap();
        let mut f = PidFile::open(&path).unwrap();
        f.unlink();
        assert_eq!(fs::read_to_string(&path).unwrap(), "previous\n");
        f.write().unwrap();
        f.unlink();
        assert!(!path.is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), format!("{}\n", std::process::id()));

        fs::hard_link(&target, &path).unwrap();
        let mut f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        f.unlink();
        assert!(!path.exists());
        assert!(target.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pid_file_replaced_link_or_target() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let dir = pid_dir("relink");
        let path = dir.join("pid");
        let target = dir.join("target");
        symlink("target", &path).unwrap();
        for replace_link in [true, false] {
            for before_write in [true, false] {
                fs::write(&target, "previous\n").unwrap();
                let mut f = PidFile::open(&path).unwrap();
                if !before_write {
                    f.write().unwrap();
                }
                if replace_link {
                    fs::remove_file(&path).unwrap();
                    symlink("target", &path).unwrap();
                } else {
                    fs::remove_file(&target).unwrap();
                    fs::write(&target, "new\n").unwrap();
                }
                let expected = fs::read(&path).unwrap();
                if before_write {
                    assert!(f.write().is_err());
                }
                f.unlink();
                assert!(path.is_symlink());
                assert_eq!(fs::read(&path).unwrap(), expected);
            }
        }
        let mut f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        fs::remove_file(&target).unwrap();
        f.unlink();
        assert!(path.is_symlink());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pid_file_in_a_replaced_parent_directory() {
        use std::fs;

        let dir = pid_dir("parent");
        let parent = dir.join("run");
        let old = dir.join("old");
        fs::create_dir(&parent).unwrap();
        let path = parent.join("pid");
        let mut f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        let mut pending = PidFile::open(&path).unwrap();
        fs::rename(&parent, &old).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::hard_link(old.join("pid"), &path).unwrap();
        assert!(pending.write().is_err());
        f.unlink();
        assert!(path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pid_file_cleanup_after_an_unreported_write() {
        use std::fs;

        let dir = pid_dir("shared");
        let path = dir.join("pid");
        let target = dir.join("target");
        fs::write(&target, "old\n").unwrap();
        std::os::unix::fs::symlink("target", &path).unwrap();
        for name in [&path, &target] {
            assert!(name.is_file());
            let f = PidFile::open(name).unwrap();
            // A duplicate shares the file offset, just as it would after fork.
            let mut writer = f.file.try_clone().unwrap();
            writer.write_all(b"123\n").unwrap();
            drop(writer);
            f.unlink();
            assert_eq!(name.symlink_metadata().unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn pid_file_replaced_before_write() {
        let dir = pid_dir("replaced");
        let path = dir.join("pid");
        let old = dir.join("old");
        std::fs::write(&path, "previous\n").unwrap();
        let mut f = PidFile::open(&path).unwrap();
        std::fs::rename(&path, &old).unwrap();
        std::fs::write(&path, "new\n").unwrap();
        assert!(f.write().is_err());
        f.unlink();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "previous\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pid_file_replaces_a_longer_old_one() {
        let path = std::env::temp_dir().join(format!("bird-pid-test-{}", std::process::id()));
        std::fs::write(&path, "123456789012345\n").unwrap();
        let mut f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", std::process::id()));
        assert!(f.file.write_all(b"stale").is_err(), "the writer is closed");
        f.unlink();
        assert!(!path.exists());
    }
}
