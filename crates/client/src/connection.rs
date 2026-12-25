//! Connection to the daemon (`client/client.c`).
//!
//! Lines which come between commands go to an [`IdleHandler`]. As the main thread waits for the
//! user then, another thread reads the socket since the handler is set. While a command is
//! processed, it passes the lines to the main thread, many of them at once when they come
//! quickly. A client with just one command does not need the thread.

use crate::reply::Reply;
use bird_lib::text;
use bird_sys::poll::readable;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, RecvError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

/// Limit for one line of a reply.
const MAX_REPLY: u64 = 4096;
/// Size of lines passed at once, and of the buffer of the socket. A client needs less than two
/// megabytes, so larger ones would be noticed.
const PART_SIZE: usize = 1 << 13;
/// Longest command which the daemon reads; the C daemon hangs on longer ones.
pub const MAX_COMMAND: usize = 4093;

/// Takes care of events which happen while the user edits a command.
pub trait IdleHandler: Send {
    fn message(&mut self, reply: Reply<'_>);
    fn closed(&mut self, reason: &str);
}

/// Why no more lines come, as a message for the user.
type Closed = String;
type SharedHandler = Arc<Mutex<Option<Box<dyn IdleHandler>>>>;

/// Some lines with their ends. The last line of an answer is always at the end.
type Part = Vec<u8>;

/// Where parts come from.
enum Source {
    Socket(PartReader<UnixStream>),
    Thread(Receiver<Result<Part, Closed>>),
}

pub struct Connection {
    socket: UnixStream,
    source: Source,
    /// Lines of the current part from this position on were not returned yet.
    part: Part,
    position: usize,
    is_busy: Arc<AtomicBool>,
    idle_handler: SharedHandler,
}

/// Progress of the current command, see [`Connection::next_line`].
pub enum Next<'a> {
    Line(&'a [u8]),
    /// No line is ready, so it is time to flush the output.
    Wait,
}

impl Connection {
    /// Connect to the daemon; its greeting is handled as an answer.
    pub fn open(path: &str) -> Result<Connection, String> {
        // Longer paths do not fit to a socket address.
        let file = text::path(path);
        if file.as_os_str().len() >= 108 {
            return Err("server_connect: path too long".into());
        }
        let socket = UnixStream::connect(file).map_err(|e| {
            format!("Unable to connect to server control socket ({path}): {}", error_text(&e))
        })?;
        Connection::new(socket).map_err(|e| format!("Cannot create socket: {}", error_text(&e)))
    }

    fn new(socket: UnixStream) -> io::Result<Connection> {
        let source = Source::Socket(PartReader::new(socket.try_clone()?));
        let is_busy = Arc::new(AtomicBool::new(true));
        Ok(Connection { socket, source, part: vec![], position: 0, is_busy, idle_handler: SharedHandler::default() })
    }

    /// Set what takes care of lines which come between commands. The answer to the last command
    /// must be complete.
    pub fn set_idle_handler(&mut self, handler: Box<dyn IdleHandler>) {
        *self.idle_handler.lock().unwrap_or_else(PoisonError::into_inner) = Some(handler);
        self.is_busy.store(false, SeqCst);
        let (sender, parts) = sync_channel(16);
        if let Source::Socket(input) = std::mem::replace(&mut self.source, Source::Thread(parts)) {
            let (is_busy, idle_handler) = (self.is_busy.clone(), self.idle_handler.clone());
            let reader = SocketReader { sender, is_busy, idle_handler };
            thread::spawn(move || reader.run(input));
        }
    }

    pub fn send(&mut self, command: &str) -> Result<(), Closed> {
        self.is_busy.store(true, SeqCst);
        let line = format!("{command}\n");
        self.socket.write_all(&text::encode(&line)).map_err(|e| format!("Server write error: {}", error_text(&e)))
    }

    /// Next line of the answer. Do not call it after the last one.
    pub fn next_line(&mut self, can_wait: bool) -> Result<Next<'_>, Closed> {
        if self.position == self.part.len() {
            let part = match &mut self.source {
                Source::Socket(input) if can_wait || input.has_line() || readable(self.socket.as_raw_fd()) => {
                    Ok(input.next().map(|(part, _)| part))
                }
                Source::Socket(_) => Err(TryRecvError::Empty),
                Source::Thread(parts) if can_wait => parts.recv().map_err(|RecvError| TryRecvError::Disconnected),
                Source::Thread(parts) => parts.try_recv(),
            };
            match part {
                Ok(part) => (self.part, self.position) = (part?, 0),
                Err(TryRecvError::Empty) => return Ok(Next::Wait),
                Err(TryRecvError::Disconnected) => return Err("Connection closed by server".into()),
            }
        }
        let rest = &self.part[self.position..];
        let len = rest.iter().position(|c| *c == b'\n').unwrap_or(rest.len());
        self.position = self.part.len().min(self.position + len + 1);
        Ok(Next::Line(&rest[..len]))
    }

    /// Run a command on background of the edited line. Returns texts of the
    /// answer, or nothing when the command fails.
    pub fn query(&mut self, command: &str) -> Vec<String> {
        let mut answer = vec![];
        if self.send(command).is_err() {
            return answer;
        }
        let idle_handler = self.idle_handler.clone();
        while let Ok(Next::Line(line)) = self.next_line(true) {
            let reply = Reply::parse(line);
            match reply {
                Reply::Async(_) | Reply::Unknown(_) => {
                    let mut handler = idle_handler.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(h) = &mut *handler {
                        h.message(reply);
                    }
                }
                Reply::Coded { code: 8000.., .. } => return vec![],
                Reply::Continuation(t) | Reply::Coded { text: t, .. } => {
                    answer.push(text::decode(t).into_owned())
                }
            }
            if reply.is_last() {
                break;
            }
        }
        answer
    }
}

/// Text of a system error without the number which Rust adds.
pub fn error_text(e: &io::Error) -> String {
    e.raw_os_error().map_or_else(|| e.to_string(), bird_sys::strerror)
}

struct SocketReader {
    sender: SyncSender<Result<Part, Closed>>,
    is_busy: Arc<AtomicBool>,
    idle_handler: SharedHandler,
}

impl SocketReader {
    fn run(self, mut input: PartReader<impl Read>) {
        loop {
            let (part, is_last) = match input.next() {
                Ok((part, is_last)) => (Ok(part), is_last),
                Err(reason) => (Err(reason), false),
            };
            let is_end = part.is_err();
            if self.deliver(part, is_last).is_err() || is_end {
                return;
            }
        }
    }

    fn deliver(&self, part: Result<Part, Closed>, is_last: bool) -> Result<(), ()> {
        // The main thread may send a command as soon as it gets the last line.
        let was_busy = if is_last { self.is_busy.swap(false, SeqCst) } else { self.is_busy.load(SeqCst) };
        if !was_busy {
            let mut handler = self.idle_handler.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(h) = &mut *handler {
                match &part {
                    Ok(p) => {
                        let lines = p.strip_suffix(b"\n").unwrap_or(p).split(|c| *c == b'\n');
                        lines.for_each(|l| h.message(Reply::parse(l)));
                    }
                    Err(reason) => h.closed(reason),
                }
                return Ok(());
            }
        }
        self.sender.send(part).map_err(drop)
    }
}

struct PartReader<R> {
    input: BufReader<R>,
    /// How the connection ended after the last part
    end: Option<Closed>,
}

impl<R: Read> PartReader<R> {
    fn new(input: R) -> PartReader<R> {
        PartReader { input: BufReader::with_capacity(PART_SIZE, input), end: None }
    }
    /// Is there a line which was read already?
    fn has_line(&self) -> bool {
        self.end.is_some() || self.input.buffer().contains(&b'\n')
    }
    /// Read lines as long as they are ready, up to the last one of an answer. Returns also
    /// whether there was the last one.
    fn next(&mut self) -> Result<(Part, bool), Closed> {
        let mut part = Vec::with_capacity(PART_SIZE + MAX_REPLY as usize);
        while self.end.is_none() {
            let start = part.len();
            self.end = match read_line(&mut self.input, &mut part) {
                Ok(true) => None,
                Ok(false) => Some("Connection closed by server".to_owned()),
                Err(e) => Some(format!("Server read error: {}", error_text(&e))),
            };
            if self.end.is_some() {
                part.truncate(start);
                break;
            }
            let is_last = Reply::parse(&part[start..part.len() - 1]).is_last();
            if is_last || part.len() >= PART_SIZE || !self.has_line() {
                return Ok((part, is_last));
            }
        }
        self.end.clone().filter(|_| part.is_empty()).map_or(Ok((part, false)), Err)
    }
}
/// Append a line with its end; `false` when the connection is closed. The beginning of a
/// line which is too long is dropped.
fn read_line(input: &mut impl BufRead, part: &mut Part) -> io::Result<bool> {
    let start = part.len();
    loop {
        let room = MAX_REPLY - (part.len() - start) as u64;
        input.by_ref().take(room).read_until(b'\n', part)?;
        if part[start..].ends_with(b"\n") {
            return Ok(true);
        }
        if ((part.len() - start) as u64) < MAX_REPLY {
            return Ok(false);
        }
        part.truncate(start);
        part.extend_from_slice(b"?<too-long>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting_to_lines() {
        let long = "x".repeat(4095);
        let too_long = "x".repeat(5000);
        let text = format!("0001 BIRD\n\n{long}\n{too_long}\nlast\npartial");
        let mut input = BufReader::with_capacity(100, text.as_bytes());
        let mut next = || {
            let mut part = vec![];
            let is_line = read_line(&mut input, &mut part).unwrap();
            is_line.then(|| String::from_utf8(part).unwrap().strip_suffix('\n').unwrap().to_owned())
        };
        assert_eq!(next().as_deref(), Some("0001 BIRD"));
        assert_eq!(next().as_deref(), Some(""));
        assert_eq!(next(), Some(long));
        assert_eq!(next(), Some(format!("?<too-long>{}", "x".repeat(5000 - 4096))));
        assert_eq!(next().as_deref(), Some("last"));
        assert_eq!(next(), None);
    }

    /// Daemon which answers every command by the next text.
    fn daemon(answers: &'static [&'static str]) -> Connection {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        thread::spawn(move || {
            let mut commands = BufReader::new(theirs.try_clone().unwrap()).lines();
            for a in answers {
                theirs.write_all(a.as_bytes()).unwrap();
                commands.next();
            }
        });
        Connection::new(ours).unwrap()
    }

    #[test]
    fn queries() {
        let mut c = daemon(&[
            "0001 ready\n",
            "1010-a\n+message\n b\n0000 \n",
            "1002-x\n8001 failed\n",
            "9001 syntax error\n+one\n+two\n",
        ]);
        assert!(matches!(c.next_line(true), Ok(Next::Line(l)) if l == b"0001 ready"));
        let (tx, log) = std::sync::mpsc::channel();
        c.set_idle_handler(Box::new(Log(tx)));
        assert_eq!(c.query("show symbols"), ["a", "b", ""]);
        assert_eq!(c.query("show foo"), Vec::<String>::new());
        assert_eq!(c.query("foo"), Vec::<String>::new());
        let messages: Vec<String> = log.iter().take(3).collect();
        assert_eq!(messages, [">>> message", ">>> one", ">>> two"]);

        // The daemon closes the connection after the next command.
        c.send("down").unwrap();
        assert_eq!(c.next_line(true).err().as_deref(), Some("Connection closed by server"));
        assert_eq!(c.query("show status"), Vec::<String>::new());
    }

    struct Log(std::sync::mpsc::Sender<String>);
    impl IdleHandler for Log {
        fn message(&mut self, reply: Reply<'_>) {
            self.0.send(String::from_utf8(reply.text().unwrap()).unwrap()).unwrap();
        }
        fn closed(&mut self, reason: &str) {
            self.0.send(reason.into()).unwrap();
        }
    }

    #[test]
    fn closing_when_idle() {
        let mut c = daemon(&[]);
        let (tx, log) = std::sync::mpsc::channel();
        c.set_idle_handler(Box::new(Log(tx)));
        let reason = log.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(reason.as_deref(), Ok("Connection closed by server"));
    }

    /// Without a handler, the main thread reads the socket. It must not wait when there is
    /// something to be printed.
    #[test]
    fn single_command() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut c = Connection::new(ours).unwrap();
        assert!(matches!(c.next_line(false), Ok(Next::Wait)));
        theirs.write_all(b"1010-a\n b\n0000 \n+async\npart").unwrap();
        for want in ["1010-a", " b", "0000 ", "+async"] {
            assert!(matches!(c.next_line(false), Ok(Next::Line(l)) if l == want.as_bytes()), "{want}");
        }
        assert!(matches!(c.next_line(false), Ok(Next::Wait)));
        theirs.write_all(b"ial\nrest").unwrap();
        assert!(matches!(c.next_line(true), Ok(Next::Line(b"partial"))));
        drop(theirs);
        for _ in 0..2 {
            assert_eq!(c.next_line(false).err().as_deref(), Some("Connection closed by server"));
        }
    }
}
