//! Files and remote servers messages are written to.

use super::{check_fixed_log, lock, log_msg, real_time, Level, MIN_FIXED_LOG_SIZE};
use crate::output::file_id;
use bird_lib::{text, IpAddr};
use bird_sys::{errno_of, strerror};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::UdpSocket;
use std::os::unix::fs::FileExt;
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::thread::Builder;
use std::time::Duration;

/// Is the file still the one found under the name?
fn same_file(f: &File, name: &str) -> bool {
    match (f.metadata(), std::fs::metadata(text::path(name))) {
        (Ok(a), Ok(b)) => file_id(&a) == file_id(&b),
        _ => false,
    }
}

/// Log file with an optional limit of size.
pub(super) struct FileLog {
    name: String,
    pub(super) file: File,
    /// Zero for unlimited size.
    limit: u64,
    backup: String,
    pos: u64,
    /// The last rotation failed and it was reported.
    failed: bool,
}

/// Size of a regular file, zero for devices and pipes.
fn file_size(f: &File) -> u64 {
    f.metadata().ok().filter(|m| m.is_file()).map_or(0, |m| m.len())
}

impl FileLog {
    fn open_append(name: &str) -> io::Result<File> {
        File::options().append(true).create(true).open(text::path(name))
    }
    pub fn new(file: File, name: &str, limit: u64, backup: &str) -> FileLog {
        let pos = file_size(&file);
        FileLog { name: name.into(), file, limit, backup: backup.into(), pos, failed: false }
    }
    pub fn configure(&mut self, name: &str, limit: u64, backup: &str) {
        if self.name != name || self.limit != limit || self.backup != backup {
            name.clone_into(&mut self.name);
            self.limit = limit;
            backup.clone_into(&mut self.backup);
            self.failed = false;
        }
        self.pos = file_size(&self.file);
    }
    pub fn in_place(&self) -> bool {
        same_file(&self.file, &self.name)
    }
    pub fn write(&mut self, line: &str, time_format: &str) {
        if self.limit != 0 && self.pos + line.len() as u64 > self.limit {
            match self.rotate() {
                Ok(()) => self.failed = false,
                Err(e) if !self.failed => {
                    self.failed = true;
                    let e = strerror(errno_of(&e));
                    self.append(&format!(
                        "{} <ERR> Unable to rotate log file '{}': {e}\n",
                        real_time(time_format),
                        self.name
                    ));
                }
                Err(_) => {}
            }
        }
        self.append(line);
    }
    fn append(&mut self, line: &str) {
        let data = text::encode(line);
        if self.file.write_all(&data).is_ok() {
            self.pos += data.len() as u64;
        }
    }
    /// Move the file away and begin a new one (`log_rotate`). When that is not
    /// possible, old messages are discarded to respect the limit. Logging goes
    /// on to the old file in the worst case.
    fn rotate(&mut self) -> io::Result<()> {
        let name = text::path(&self.name);
        // An external rotation may have put another file at this path.
        if !self.in_place() && name.symlink_metadata().is_ok() {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        let moved = std::fs::rename(&name, text::path(&self.backup)).or_else(|_| std::fs::remove_file(&name));
        match moved.and_then(|()| Self::open_append(&self.name)) {
            Ok(f) => {
                self.pos = file_size(&f);
                self.file = f;
                Ok(())
            }
            Err(e) => {
                // Truncation needs no permission for the directory.
                self.file.set_len(0)?;
                self.pos = 0;
                Err(e)
            }
        }
    }
}

/// Marks the position between the newest and the oldest message.
const RING_MARK: &str = "------ end of log, older messages follow ------\n";

/// Log file of a constant size. The whole space is allocated at the beginning
/// and lines are never split, the rest of the file is filled by empty lines.
pub(super) struct RingLog {
    pub(super) file: Arc<File>,
    size: u64,
    pos: u64,
    /// Empty files and untouched legacy rings need their first position marker.
    blank: bool,
    /// Another writer invalidated this file in place. Preserve its contents.
    lost: bool,
}

impl RingLog {
    /// Opening an existing file must not modify even a single byte. A
    /// pre-created empty file can be initialized once the switch is committed.
    pub fn new(file: File, legacy_size: Option<u64>) -> io::Result<RingLog> {
        let meta = file.metadata()?;
        check_fixed_log(&meta)?;
        let mut ring = RingLog { file: Arc::new(file), size: meta.len(), pos: 0, blank: true, lost: false };
        if ring.size != 0 {
            if let Some(pos) = ring.find_mark()? {
                ring.pos = pos;
                ring.blank = false;
            } else if legacy_size.map(|n| n.max(MIN_FIXED_LOG_SIZE)) != Some(ring.size) {
                return Err(io::Error::other("Unrecognized fixed-size log"));
            }
        }
        Ok(ring)
    }

    /// An active writer may have advanced the mark since preparation.
    pub fn recheck(&mut self, len: u64) -> bool {
        let mut mark = [0; RING_MARK.len()];
        self.lost = if self.size != len {
            true
        } else if self.blank {
            len != 0 && !matches!(self.find_mark(), Ok(None))
        } else {
            self.file.read_exact_at(&mut mark, self.pos).is_err() || mark != RING_MARK.as_bytes()
        };
        !self.lost
    }

    /// Called only on our own new file or after all rejectable checks. Keep
    /// messages and the current write position whenever they still fit.
    pub fn resize(&mut self, limit: u64) -> io::Result<()> {
        let size = limit.max(MIN_FIXED_LOG_SIZE);
        if self.size < size {
            self.fill(self.size, size)?;
        } else if self.size > size {
            self.file.set_len(size)?;
        }
        if self.blank || self.pos + RING_MARK.len() as u64 > size {
            self.file.write_all_at(RING_MARK.as_bytes(), 0)?;
            self.pos = 0;
            self.blank = false;
        }
        self.size = size;
        Ok(())
    }

    /// Older writers filled a new file with newlines and left it unmarked
    /// until the first message. Only that exact content may lack a marker.
    fn find_mark(&self) -> io::Result<Option<u64>> {
        let mark = RING_MARK.as_bytes();
        let mut file = self.file.as_ref();
        file.seek(SeekFrom::Start(0))?;
        let mut buf = Vec::new();
        let mut start = 0;
        let mut blank = true;
        loop {
            if file.take(1 << 20).read_to_end(&mut buf)? == 0 {
                return if blank && start + buf.len() as u64 == self.size {
                    Ok(None)
                } else {
                    Err(io::Error::other("Unrecognized fixed-size log"))
                };
            }
            if buf.iter().any(|&b| b != b'\n') {
                blank = false;
                if let Some(i) = buf
                    .windows(mark.len())
                    .enumerate()
                    .position(|(i, w)| w == mark && (if i == 0 { start == 0 } else { buf[i - 1] == b'\n' }))
                {
                    return Ok(Some(start + i as u64));
                }
            }
            // Keep the byte before a possible mark split between chunks.
            let done = buf.len().saturating_sub(mark.len());
            buf.drain(..done);
            start += done as u64;
        }
    }
    /// Overwrite a range by empty lines.
    fn fill(&self, from: u64, to: u64) -> io::Result<()> {
        let blank = [b'\n'; 8192];
        let mut pos = from;
        while pos < to {
            let n = (to - pos).min(blank.len() as u64);
            self.file.write_all_at(&blank[..n as usize], pos)?;
            pos += n;
        }
        Ok(())
    }
    pub fn write(&mut self, line: &str) {
        let line = text::encode(line);
        if self.lost {
            let _ = io::stderr().write_all(&line);
            return;
        }
        let need = (line.len() + RING_MARK.len()) as u64;
        if need > self.size {
            return;
        }
        if self.pos + need > self.size {
            let _ = self.fill(self.pos, self.size);
            self.pos = 0;
        }
        // One write, so there is a mark all the time.
        let data = [&line, RING_MARK.as_bytes()].concat();
        if self.file.write_all_at(&data, self.pos).is_ok() {
            self.pos += line.len() as u64;
        }
    }
}

/// Messages kept until the address of the server is known.
const UDP_QUEUE: usize = 200;
/// Longest datagram.
const UDP_MAX: usize = 8192;
const RESOLVE_RETRY: Duration = Duration::from_secs(60);

enum UdpState {
    Waiting(Vec<String>),
    Ready(UdpSocket),
}

/// Remote syslog server.
pub(super) struct UdpLog {
    /// Shared with the thread resolving the name, which ends when this object
    /// is dropped.
    state: Arc<Mutex<UdpState>>,
    /// The resolver must not run or emit diagnostics for an abandoned switch.
    start: Option<mpsc::Sender<()>>,
}

fn udp_connect(addr: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let any: std::net::IpAddr = if addr.is_ip4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let sk = UdpSocket::bind((any, 0))?;
    sk.set_nonblocking(true)?;
    sk.connect((addr.to_std(), port))?;
    Ok(sk)
}

impl UdpLog {
    pub fn new(host: &str, addr: IpAddr, port: u16) -> Result<UdpLog, String> {
        Self::with_thread(host, addr, port, |run| Builder::new().spawn(run).map(drop))
    }
    fn with_thread(
        host: &str,
        addr: IpAddr,
        port: u16,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> Result<UdpLog, String> {
        let state = Arc::new(Mutex::new(UdpState::Waiting(vec![])));
        let weak = Arc::downgrade(&state);
        let host = host.to_owned();
        let find = move || match host.is_empty() {
            true => Ok(vec![addr]),
            false => bird_sys::resolve::resolve_hostname(&host, true)
                .map_err(|e| format!("Cannot resolve hostname '{host}': {e}")),
        };
        // Numeric addresses usually succeed at once and need no thread.
        let mut start = None;
        if addr.is_zero2() || !Self::attempt(&weak, &find, port, false) {
            let (tx, rx) = mpsc::channel();
            spawn(Box::new(move || {
                if rx.recv().is_err() {
                    return;
                }
                let mut first = true;
                while !Self::attempt(&weak, &find, port, first) && weak.strong_count() > 0 {
                    first = false;
                    std::thread::sleep(RESOLVE_RETRY);
                }
            }))
            .map_err(|e| format!("Cannot create thread for remote logging: {}", strerror(errno_of(&e))))?;
            start = Some(tx);
        }
        Ok(UdpLog { state, start })
    }
    pub fn start(&mut self) {
        if let Some(tx) = self.start.take() {
            let _ = tx.send(());
        }
    }
    /// Try to open the socket and return whether there is nothing more to do.
    fn attempt(
        state: &Weak<Mutex<UdpState>>,
        find: &impl Fn() -> Result<Vec<IpAddr>, String>,
        port: u16,
        report: bool,
    ) -> bool {
        let r = find().and_then(|addrs| {
            let mut err = String::new();
            for a in addrs {
                match udp_connect(a, port) {
                    Ok(sk) => return Ok(sk),
                    Err(e) => err = format!("Cannot open UDP log socket: {}", strerror(errno_of(&e))),
                }
            }
            Err(err)
        });
        match (r, state.upgrade()) {
            (Ok(sk), Some(state)) => {
                let mut s = lock(&state);
                if let UdpState::Waiting(queue) = &mut *s {
                    std::mem::take(queue).iter().for_each(|l| udp_send(&sk, l));
                }
                *s = UdpState::Ready(sk);
                true
            }
            (Err(e), Some(_)) => {
                if report {
                    log_msg(Level::Warn, format_args!("{e}"));
                }
                false
            }
            (_, None) => true,
        }
    }
    pub fn write(&mut self, line: &str) {
        match &mut *lock(&self.state) {
            UdpState::Ready(sk) => udp_send(sk, line),
            UdpState::Waiting(queue) if queue.len() < UDP_QUEUE => queue.push(line.to_owned()),
            UdpState::Waiting(_) => {}
        }
    }
}

fn udp_send(sk: &UdpSocket, line: &str) {
    let line = text::encode(line);
    let data = &line[..line.len().min(UDP_MAX)];
    // An error may belong to the previous datagram, whose receiver was not
    // listening.
    if sk.send(data).is_err() {
        let _ = sk.send(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        crate::testutil::temp_dir(&format!("log-{name}")).join("log").to_str().unwrap().to_owned()
    }

    #[test]
    fn rotation_by_size() {
        let name = tmp("rotate");
        let backup = format!("{name}.old");
        std::fs::write(&name, "x".repeat(90) + "\n").unwrap();
        let mut f = FileLog::new(FileLog::open_append(&name).unwrap(), &name, 100, &backup);
        f.write("nine char\n", "%T");
        assert!(!std::path::Path::new(&backup).exists() || std::fs::metadata(&backup).unwrap().len() == 91);
        f.write("second line\n", "%T");
        assert_eq!(std::fs::read_to_string(&backup).unwrap().len(), 91);
        assert_eq!(std::fs::read_to_string(&name).unwrap(), "nine char\nsecond line\n");
        assert!(f.in_place());
        std::fs::remove_file(&name).unwrap();
        assert!(!f.in_place());
    }

    #[test]
    fn failed_rotation_does_not_stop_logging() {
        let name = tmp("norotate");
        let mut f = FileLog::new(FileLog::open_append(&name).unwrap(), &name, 100, "/nonexistent/backup");
        // The directory disappears from under the open file, so neither rename
        // nor a new file is possible.
        let dir = std::path::Path::new(&name).parent().unwrap().to_owned();
        let kept = f.file.try_clone().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        for i in 0..5 {
            f.write(&format!("line {i} {}\n", "y".repeat(40)), "%T");
        }
        let mut text = vec![0; 1000];
        let r = File::open(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&kept))).unwrap();
        let n = r.read_at(&mut text, 0).unwrap();
        let text = String::from_utf8_lossy(&text[..n]);
        assert!(text.contains("line 4"), "{text}");
        assert!(!text.contains("line 0"), "{text}");
    }

    #[test]
    fn ring_file() {
        let name = tmp("ring");
        let open =
            || File::options().read(true).write(true).create(true).truncate(false).open(&name).unwrap();
        let mut f = RingLog::new(open(), None).unwrap();
        f.resize(4096).unwrap();
        let line = |i: usize| format!("message {i} {}\n", "z".repeat(40));
        for i in 0..30 {
            f.write(&line(i));
        }
        // Reopening finds the position.
        let pos = f.pos;
        drop(f);
        let mut f = RingLog::new(open(), None).unwrap();
        assert_eq!(f.pos, pos);
        for i in 30..100 {
            f.write(&line(i));
        }
        let text = std::fs::read_to_string(&name).unwrap();
        assert_eq!(text.len(), 4096);
        assert_eq!(text.matches(RING_MARK).count(), 1);
        let (new, old) = text.split_once(RING_MARK).unwrap();
        assert!(new.ends_with(&line(99)));
        assert!(old.contains("message 40 "), "{old}");
        assert!(!text.contains("message 10 "));
    }

    #[test]
    fn udp() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = server.local_addr().unwrap().port();
        let recv = || {
            let mut buf = [0; 100];
            let n = server.recv(&mut buf).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        };
        let mut u = UdpLog::new("", IpAddr::parse("127.0.0.1").unwrap(), port).unwrap();
        u.start();
        u.write("one\n");
        assert_eq!(recv(), "one\n");
        // A host is resolved by a thread, messages wait for it.
        let mut u = UdpLog::new("127.0.0.1", IpAddr::NONE, port).unwrap();
        u.start();
        u.write("two\n");
        assert_eq!(recv(), "two\n");
    }

    #[test]
    fn resolver_spawn_failure() {
        let result = UdpLog::with_thread("unused", IpAddr::NONE, 0, |_| {
            Err(io::Error::from_raw_os_error(libc::EAGAIN))
        });
        assert!(result.err().unwrap().contains("Cannot create thread for remote logging"));
    }
}
