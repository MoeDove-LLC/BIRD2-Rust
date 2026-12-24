//! Connection to the daemon (`client/client.c`).
//!
//! A thread reads the socket. While a command is processed, it passes the lines
//! to the main thread. Lines which come at other times go to an [`IdleHandler`],
//! as the main thread waits for the user then.

use crate::reply::Reply;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, RecvError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

/// Limit for one line of a reply.
const MAX_REPLY: u64 = 4096;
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

pub struct Connection {
    socket: UnixStream,
    lines: Receiver<Result<Vec<u8>, Closed>>,
    is_busy: Arc<AtomicBool>,
    idle_handler: SharedHandler,
}

/// Progress of the current command, see [`Connection::next_line`].
pub enum Next {
    Line(Vec<u8>),
    /// No line is ready, so it is time to flush the output.
    Wait,
}

impl Connection {
    /// Connect to the daemon; its greeting is handled as an answer.
    pub fn open(path: &str) -> Result<Connection, String> {
        // Longer paths do not fit to a socket address.
        if path.len() >= 108 {
            return Err("server_connect: path too long".into());
        }
        let socket = UnixStream::connect(path).map_err(|e| {
            format!("Unable to connect to server control socket ({path}): {}", error_text(&e))
        })?;
        Connection::new(socket).map_err(|e| format!("Cannot create socket: {}", error_text(&e)))
    }

    fn new(socket: UnixStream) -> io::Result<Connection> {
        let input = socket.try_clone()?;
        let (sender, lines) = sync_channel(1024);
        let is_busy = Arc::new(AtomicBool::new(true));
        let idle_handler = SharedHandler::default();
        let reader = SocketReader { sender, is_busy: is_busy.clone(), idle_handler: idle_handler.clone() };
        thread::spawn(move || reader.run(BufReader::new(input)));
        Ok(Connection { socket, lines, is_busy, idle_handler })
    }

    pub fn set_idle_handler(&self, handler: Box<dyn IdleHandler>) {
        *self.idle_handler.lock().unwrap_or_else(PoisonError::into_inner) = Some(handler);
    }

    pub fn send(&mut self, command: &str) -> Result<(), Closed> {
        self.is_busy.store(true, SeqCst);
        let line = format!("{command}\n");
        self.socket.write_all(line.as_bytes()).map_err(|e| format!("Server write error: {}", error_text(&e)))
    }

    /// Next line of the answer. Do not call it after the last one.
    pub fn next_line(&mut self, can_wait: bool) -> Result<Next, Closed> {
        let line = if can_wait {
            self.lines.recv().map_err(|RecvError| TryRecvError::Disconnected)
        } else {
            self.lines.try_recv()
        };
        match line {
            Ok(line) => line.map(Next::Line),
            Err(TryRecvError::Empty) => Ok(Next::Wait),
            Err(TryRecvError::Disconnected) => Err("Connection closed by server".into()),
        }
    }

    /// Run a command on background of the edited line. Returns texts of the
    /// answer, or nothing when the command fails.
    pub fn query(&mut self, command: &str) -> Vec<String> {
        let mut answer = vec![];
        if self.send(command).is_err() {
            return answer;
        }
        while let Ok(Next::Line(line)) = self.next_line(true) {
            let reply = Reply::parse(&line);
            match reply {
                Reply::Async(_) | Reply::Unknown(_) => {
                    let mut handler = self.idle_handler.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(h) = &mut *handler {
                        h.message(reply);
                    }
                }
                Reply::Coded { code: 8000.., .. } => return vec![],
                Reply::Continuation(t) | Reply::Coded { text: t, .. } => {
                    answer.push(String::from_utf8_lossy(t).into_owned())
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
    sender: SyncSender<Result<Vec<u8>, Closed>>,
    is_busy: Arc<AtomicBool>,
    idle_handler: SharedHandler,
}

impl SocketReader {
    fn run(self, mut input: impl BufRead) {
        loop {
            let line = match read_line(&mut input) {
                Ok(Some(line)) => Ok(line),
                Ok(None) => Err("Connection closed by server".to_owned()),
                Err(e) => Err(format!("Server read error: {}", error_text(&e))),
            };
            let is_end = line.is_err();
            if self.deliver(line).is_err() || is_end {
                return;
            }
        }
    }

    fn deliver(&self, line: Result<Vec<u8>, Closed>) -> Result<(), ()> {
        let is_last = line.as_ref().is_ok_and(|l| Reply::parse(l).is_last());
        // The main thread may send a command as soon as it gets the last line.
        let was_busy = if is_last { self.is_busy.swap(false, SeqCst) } else { self.is_busy.load(SeqCst) };
        if !was_busy {
            let mut handler = self.idle_handler.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(h) = &mut *handler {
                match &line {
                    Ok(l) => h.message(Reply::parse(l)),
                    Err(reason) => h.closed(reason),
                }
                return Ok(());
            }
        }
        self.sender.send(line).map_err(drop)
    }
}

/// Read a line without its end; `None` when the connection is closed. The
/// beginning of a line which is too long is dropped.
fn read_line(input: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = vec![];
    loop {
        let room = MAX_REPLY - line.len() as u64;
        input.by_ref().take(room).read_until(b'\n', &mut line)?;
        if line.last() == Some(&b'\n') {
            line.pop();
            return Ok(Some(line));
        }
        if (line.len() as u64) < MAX_REPLY {
            return Ok(None);
        }
        line = b"?<too-long>".to_vec();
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
        let mut next = || read_line(&mut input).unwrap().map(|l| String::from_utf8(l).unwrap());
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
            self.0.send(String::from_utf8(reply.render(false).unwrap()).unwrap()).unwrap();
        }
        fn closed(&mut self, reason: &str) {
            self.0.send(reason.into()).unwrap();
        }
    }

    #[test]
    fn closing_when_idle() {
        let c = daemon(&[]);
        let (tx, log) = std::sync::mpsc::channel();
        c.is_busy.store(false, SeqCst);
        c.set_idle_handler(Box::new(Log(tx)));
        // The reader may have been faster than the handler.
        let reason = log.recv_timeout(std::time::Duration::from_millis(200));
        assert!(reason.is_ok() || c.lines.recv().unwrap().is_err());
    }
}
