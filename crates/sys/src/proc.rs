//! Process: users, privileges, background operation (`sysdep/unix/main.c`,
//! `sysdep/linux/syspriv.h`).

use crate::check;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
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

/// Disable transparent huge pages (`resource_sys_init`). Call it before memory is allocated.
pub fn disable_huge_pages() -> Result<(), CallError> {
    let (on, unused): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: the call accesses no memory.
    let r = unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, on, unused, unused, unused) };
    call("prctl(PR_SET_THP_DISABLE) failed", r)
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

/// The process which was started by the user and waits for the result.
pub struct Launcher(io::PipeWriter);

/// What the launcher hears about a success.
const STARTED: &[u8] = b"\0";

impl Launcher {
    /// The daemon works. The launcher may be gone, which does not matter.
    pub fn started(mut self) {
        let _ = self.0.write_all(STARTED);
    }
    pub fn failed(mut self, reason: &str) {
        let _ = self.0.write_all(reason.as_bytes());
    }
}

/// Continue in a child process detached from the terminal. The parent exits
/// here, when it hears that the child works, or with an error, which is passed to
/// `report`. Signals which ask the parent to end are passed on to the child, which has to
/// handle them already. Must be called before any thread is created.
pub fn daemonize(report: impl FnOnce(&str)) -> Result<Launcher, CallError> {
    let (mut reader, writer) = io::pipe().map_err(|err| CallError { call: "pipe", err })?;
    // SAFETY: there is one thread only, so the child is in a consistent state.
    let pid = unsafe { libc::fork() };
    call("fork", pid)?;
    if pid > 0 {
        drop(writer);
        crate::signal::pass_to(pid);
        let mut result = vec![];
        let _ = reader.read_to_end(&mut result);
        crate::signal::end_if_passed();
        if result == STARTED {
            exit_now(0);
        }
        // Nothing when it was killed.
        let reason = String::from_utf8_lossy(&result);
        report(if reason.is_empty() { "The daemon ended during its start" } else { &reason });
        exit_now(1);
    }
    // SAFETY: descriptors 0 to 2 are not owned by any object.
    unsafe {
        libc::setsid();
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        call("Cannot open /dev/null", null)?;
        for fd in 0..3 {
            call("dup2", libc::dup2(null, fd))?;
        }
        if null > 2 {
            libc::close(null);
        }
    }
    Ok(Launcher(writer))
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

/// File with the process number. It is opened early, so that a problem is still
/// reported to the terminal, and written when the final number is known.
#[derive(Debug)]
pub struct PidFile {
    path: std::path::PathBuf,
    /// Open until the number is written.
    file: Option<std::fs::File>,
}

impl PidFile {
    pub fn open(path: &Path) -> io::Result<PidFile> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        // An old number stays there until the new one is written.
        let file = opts.write(true).create(true).truncate(false).mode(0o664).open(path)?;
        Ok(PidFile { path: path.to_owned(), file: Some(file) })
    }
    pub fn write(&mut self) -> Result<(), CallError> {
        let err = |call| move |err| CallError { call, err };
        let Some(mut file) = self.file.take() else { return Ok(()) };
        file.set_len(0).map_err(err("ftruncate"))?;
        file.write_all(format!("{}\n", std::process::id()).as_bytes()).map_err(err("write"))
    }
    /// Remove the file, unless there is the number of somebody else: that of another daemon, or an
    /// old one when ours was not written.
    pub fn unlink(&self) {
        let own = format!("{}\n", std::process::id());
        if std::fs::read(&self.path).is_ok_and(|n| n.is_empty() || n == own.as_bytes()) {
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

/// Time since the start of the computer.
pub fn uptime() -> std::time::Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `t` is a valid place for the result.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    std::time::Duration::from_secs(t.tv_sec as u64)
}

/// Size of a page of memory. It depends on the kernel: 4 kB on x86, but also 16 or 64 kB on ARM.
pub fn page_size() -> usize {
    // SAFETY: the call accesses no memory.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap_or(4096)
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
    fn pid_file_replaces_a_longer_old_one() {
        let path = std::env::temp_dir().join(format!("bird-pid-test-{}", std::process::id()));
        std::fs::write(&path, "123456789012345\n").unwrap();
        let mut f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", std::process::id()));
        assert!(f.file.is_none(), "the file is not needed any more");
        f.unlink();
        assert!(!path.exists());
    }

    /// Another daemon may have the same file, by mistake or while this one ends.
    #[test]
    fn pid_file_of_somebody_else() {
        let path = std::env::temp_dir().join(format!("bird-pid-other-{}", std::process::id()));
        let content = || std::fs::read_to_string(&path).ok();
        let mut f = PidFile::open(&path).unwrap();
        f.unlink();
        assert_eq!(content(), None, "nothing was written");
        f = PidFile::open(&path).unwrap();
        f.write().unwrap();
        std::fs::write(&path, "1\n").unwrap();
        f.unlink();
        assert_eq!(content().as_deref(), Some("1\n"), "another number");
        std::fs::remove_file(&path).unwrap();
        f.unlink();
        assert_eq!(content(), None);
        // The old one of a daemon which has crashed, before the new one is written
        std::fs::write(&path, "1\n").unwrap();
        PidFile::open(&path).unwrap().unlink();
        assert_eq!(content().as_deref(), Some("1\n"));
        std::fs::remove_file(&path).unwrap();
    }
}
