//! Both clients against a small imitation of the daemon.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const BIRDC: &str = env!("CARGO_BIN_EXE_birdc");
const BIRDCL: &str = env!("CARGO_BIN_EXE_birdcl");

/// Directory with the socket and the history, removed at the end.
struct Setup {
    dir: PathBuf,
}

impl Setup {
    /// Start the daemon for one client.
    fn new() -> Setup {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("bird_client_test_{}_{n}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("ctl")).unwrap();
        thread::spawn(move || serve(listener.accept().unwrap().0));
        Setup { dir }
    }
    fn command(&self, program: &str, args: &[&str]) -> Command {
        let mut c = Command::new(program);
        c.arg("-s").arg(self.dir.join("ctl")).args(args).env("HOME", &self.dir).env("TERM", "xterm");
        c
    }
    fn history(&self) -> String {
        std::fs::read_to_string(self.dir.join(".birdc_history")).unwrap_or_default()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn serve(mut s: UnixStream) {
    let commands = BufReader::new(s.try_clone().unwrap()).split(b'\n');
    s.write_all(b"0001 BIRD test ready.\n").unwrap();
    for c in commands.map_while(Result::ok) {
        let Ok(c) = String::from_utf8(c.clone()) else {
            s.write_all(&[b"0023 ", &c[..], b"\n"].concat()).unwrap();
            continue;
        };
        let answer = match c.as_str() {
            "restrict" => "0016 Access restricted\n".to_owned(),
            "show status" => {
                "1000-BIRD test\n1011-Router ID is 1.2.3.4\n Hostname is x\n0013 Up\n".to_owned()
            }
            "show symbols protocol" => {
                "1010-bgp1    \tprotocol\n bgp2    \tprotocol\n static1 \tprotocol\n0000 \n".to_owned()
            }
            "show symbols table" => "1010-master4 \trouting table\n0000 \n".to_owned(),
            "show memory" => (1..=9).map(|i| format!("1018-line {i}\n")).collect::<String>() + "0000 \n",
            "echo all" => {
                // Messages come after a while.
                let mut s = s.try_clone().unwrap();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(200));
                    let _ = s.write_all(b"+bgp1: Started\n");
                });
                "0000 \n".to_owned()
            }
            "down" => {
                s.write_all(b"7000 Shutdown requested\n").unwrap();
                thread::sleep(Duration::from_millis(200));
                return;
            }
            "eval split" => {
                s.write_all(b"0023-a").unwrap();
                thread::sleep(Duration::from_millis(50));
                "b\n0000 \n".to_owned()
            }
            c => format!("9001 unknown: {c}\n"),
        };
        if s.write_all(answer.as_bytes()).is_err() {
            return;
        }
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}

/// Run a command with the given input.
fn run(program: &str, args: &[&str], input: &str) -> Output {
    run_octets(program, &args.iter().map(OsStr::new).collect::<Vec<_>>(), input.as_bytes())
}
fn run_octets(program: &str, args: &[&OsStr], input: &[u8]) -> Output {
    let setup = Setup::new();
    let mut c = setup.command(program, &[]);
    c.args(args);
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn single_commands() {
    for program in [BIRDC, BIRDCL] {
        for (args, out, code) in [
            (&["show", "status"][..], "BIRD test\nRouter ID is 1.2.3.4\nHostname is x\nUp\n", 0),
            (
                &["-v", "sh", "statu"],
                "1000-BIRD test\n1011-Router ID is 1.2.3.4\n     Hostname is x\n0013 Up\n",
                0,
            ),
            (&["show route  x"], "unknown: show route  x\n", 1),
            (&["-r", "eval", "split"], "Access restricted\nab\n", 0),
            (&["foo"], "No such command. Press `?' for help.\n", 1),
            (&["help"], "Press `?' for context sensitive help.\n", 0),
            (&["quit"], "", 0),
            (&["dow ?"], "down                                           Shut the daemon down\n", 0),
            // Not two commands
            (&["eval 1\nshow status"], "unknown: eval 1 show status\n", 1),
        ] {
            let o = run(program, args, "");
            let greeting = if args[0] == "-v" { "0001 " } else { "" };
            assert_eq!(text(&o.stdout), format!("{greeting}BIRD test ready.\n{out}"), "{args:?}");
            assert_eq!(text(&o.stderr), "");
            assert_eq!(o.status.code(), Some(code), "{args:?}");
        }
        let o = run(program, &["eval", &"1".repeat(5000)], "");
        assert_eq!(
            (text(&o.stdout), o.status.code()),
            ("BIRD test ready.\nInput too long.\n".into(), Some(1))
        );
    }
}

/// Texts which are not in UTF-8 are passed as they are.
#[test]
fn other_encodings() {
    for program in [BIRDC, BIRDCL] {
        let o = run_octets(program, &[OsStr::from_bytes(b"eval \"\xe9\"")], b"");
        assert_eq!(o.stdout, b"BIRD test ready.\neval \"\xe9\"\n");
        let o = run_octets(program, &[], b"eval \"\xe9\xff\"\n");
        assert_eq!(o.stdout, b"BIRD test ready.\nbird> eval \"\xe9\xff\"\neval \"\xe9\xff\"\nbird> \n");
        let o = Command::new(program).arg("-s").arg(OsStr::from_bytes(b"/none/\xe9")).output().unwrap();
        assert!(o.stderr.windows(8).any(|w| w == b"/none/\xe9)"), "{o:?}");
    }
    let mut t = Terminal::new(BIRDC);
    t.type_in("show st", "show st");
    t.keyboard.write_all(b"\xe9a").unwrap();
    // The octet begins a character of three octets, so the next one is lost, too.
    t.expect("bird> show st");
    t.type_in("atus\r", "Up\nbird> ");
}

#[test]
fn failures() {
    let run = |args: &[&str]| {
        let o = Command::new(BIRDCL).args(args).output().unwrap();
        assert_eq!((text(&o.stdout).as_str(), o.status.code()), ("", Some(1)));
        text(&o.stderr)
    };
    let missing = "/nonexistent/bird.ctl";
    assert_eq!(
        run(&["-s", missing]),
        format!("Unable to connect to server control socket ({missing}): No such file or directory\n")
    );
    assert_eq!(run(&["-s", &"x".repeat(200)]), "server_connect: path too long\n");
    assert!(run(&["-z"]).ends_with(" [-s <control-socket>] [-v] [-r] [-l]\n"));
}

/// As in `birdc show route | head`: the program ends by itself, not by a signal.
#[test]
fn closed_output() {
    for program in [BIRDC, BIRDCL] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = Setup::new().command(program, &["show", "status"]).stdout(writer).status().unwrap();
        assert_eq!(status.code(), Some(1), "{program}");
    }
}

#[test]
fn commands_from_a_pipe() {
    for program in [BIRDC, BIRDCL] {
        let o = run(program, &[], "show status\n\nd\nshow bfd ?\nshow memory\nquit\nshow status\n");
        let out = text(&o.stdout);
        let blocks: Vec<&str> = out.split("bird> ").collect();
        assert_eq!(blocks.len(), 7);
        assert_eq!(blocks[1], "show status\nBIRD test\nRouter ID is 1.2.3.4\nHostname is x\nUp\n");
        assert_eq!(blocks[2], "\n");
        assert!(blocks[3].starts_with("d\nAmbiguous command, possible expansions are:\ndump ..."));
        assert!(blocks[4].starts_with("show bfd ?\nshow bfd sessions ..."));
        assert_eq!(blocks[5].lines().count(), 10);
        assert_eq!((blocks[6], o.status.code()), ("quit\n", Some(0)));

        let o = run(program, &[], "show status");
        assert!(text(&o.stdout).ends_with("\nUp\nbird> \n"));
        // The daemon closes the connection.
        let setup = Setup::new();
        let mut child = setup.command(program, &[]);
        let mut child =
            child.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(b"down\n").unwrap();
        let mut message = String::new();
        child.stderr.take().unwrap().read_to_string(&mut message).unwrap();
        assert_eq!(
            (message.as_str(), child.wait().unwrap().code()),
            ("Connection closed by server\n", Some(1))
        );
        drop(input);
    }
}

/// Client on a terminal with 6 rows and 60 columns.
struct Terminal {
    setup: Setup,
    child: Child,
    keyboard: File,
    screen: Receiver<Vec<u8>>,
    slave: OwnedFd,
}

impl Terminal {
    fn new(program: &str) -> Terminal {
        Terminal::with_type(program, "xterm")
    }
    fn with_type(program: &str, term: &str) -> Terminal {
        let setup = Setup::new();
        let size = nix::pty::Winsize { ws_row: 6, ws_col: 60, ws_xpixel: 0, ws_ypixel: 0 };
        let pty = nix::pty::openpty(Some(&size), None).unwrap();
        let fd = || Stdio::from(pty.slave.try_clone().unwrap());
        let child = setup.command(program, &[]).env("TERM", term).stdin(fd()).stdout(fd()).stderr(fd()).spawn().unwrap();
        let mut output = File::from(pty.master.try_clone().unwrap());
        let (sender, screen) = channel();
        thread::spawn(move || {
            let mut buf = [0; 4096];
            while let Ok(n) = output.read(&mut buf) {
                if n == 0 || sender.send(buf[..n].to_vec()).is_err() {
                    return;
                }
            }
        });
        let mut t = Terminal { setup, child, keyboard: pty.master.into(), screen, slave: pty.slave };
        t.expect("bird> ");
        t
    }

    /// Wait for a text and return the output up to it, without control
    /// sequences.
    fn expect(&mut self, want: &str) -> String {
        let end = Instant::now() + Duration::from_secs(10);
        let mut raw = vec![];
        loop {
            match self.screen.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(d) => raw.extend(d),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!("no {want:?} in {:?}", without_escapes(&raw))
                }
            }
            let out = without_escapes(&raw);
            if out.ends_with(want) {
                return out;
            }
        }
    }
    fn type_in(&mut self, keys: &str, want: &str) -> String {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
        self.expect(want)
    }
    /// Whether typed characters are displayed, as before the start.
    fn has_echo(&self) -> bool {
        let settings = nix::sys::termios::tcgetattr(self.slave.as_fd()).unwrap();
        settings.local_flags.contains(nix::sys::termios::LocalFlags::ECHO)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn without_escapes(raw: &[u8]) -> String {
    let mut out = String::new();
    let raw = String::from_utf8_lossy(raw);
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => {
                it.next();
                it.by_ref().find(|c| c.is_ascii_alphabetic());
            }
            '\r' | '\x07' => {}
            c => out.push(c),
        }
    }
    out
}

#[test]
fn pager() {
    for program in [BIRDC, BIRDCL] {
        let mut t = Terminal::new(program);
        let out = t.type_in("sh mem\r", "--More--");
        assert!(out.ends_with("line 1\nline 2\nline 3\nline 4\n--More--"), "{out:?}");
        // Other keys do nothing.
        assert_eq!(t.type_in("x\r", "--More--"), "        line 5\n--More--");
        let out = t.type_in(" ", "--More--");
        assert_eq!(out, "        line 6\nline 7\nline 8\nline 9\n--More--");
        t.type_in("q", "bird> ");
        assert_eq!(t.has_echo(), program == BIRDCL);

        t.type_in("sh mem\r", "--More--");
        assert_eq!(t.type_in("q", "bird> "), "        bird> ");
        // A short answer fits to the page.
        let out = t.type_in("sh statu\r", "bird> ");
        assert!(out.ends_with("Up\nbird> ") && !out.contains("More"), "{out:?}");
        t.keyboard.write_all(b"\x04").unwrap();
        assert_eq!(t.child.wait().unwrap().code(), Some(0));
        assert!(t.has_echo());
    }
}

#[test]
fn terminal_after_a_signal() {
    for program in [BIRDC, BIRDCL] {
        let mut t = Terminal::new(program);
        t.type_in("sh mem\r", "--More--");
        assert!(!t.has_echo());
        let pid = t.child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
        assert_eq!(t.child.wait().unwrap().signal(), Some(15));
        assert!(t.has_echo());
    }
}

#[test]
fn line_editing() {
    let mut t = Terminal::new(BIRDC);
    assert!(t.type_in("sh ri?", "bird> sh ri").contains("Show information about RIP protocol\n"));
    // The first Tab completes the common part, the second one shows a list.
    t.type_in("\x15sho\t", "bird> show ");
    t.type_in("st\t", "bird> show stat");
    let out = t.type_in("\t", "bird> show stat");
    assert!(out.contains("Show router status\nshow static [<name>]"), "{out:?}");
    t.type_in("us\r", "Up\nbird> ");
    // Names come from the daemon.
    t.type_in("show protocols s\t", "show protocols static1 ");
    t.type_in("\x15show route table \t", "show route table master4 ");
    t.type_in("\x15dis b\t", "dis bgp");
    assert!(t.type_in("\t", "bird> dis bgp").contains("bgp1  bgp2"));
    // A question mark in a mask
    t.type_in("\x15show route where bgp_path ~ [= ?", "[= ?");
    assert!(t.type_in(" =]\r", "bird> ").contains("unknown: show route where bgp_path ~ [= ? =]"));
    // History
    t.type_in("\x1b[A\x1b[A", "bird> show status");
    t.type_in("\r", "Up\nbird> ");
    t.type_in("show status\r", "Up\nbird> ");
    t.keyboard.write_all(b"quit\r").unwrap();
    assert_eq!(t.child.wait().unwrap().code(), Some(0));
    assert_eq!(t.setup.history(), "show status\nshow route where bgp_path ~ [= ? =]\nshow status\nquit\n");
    assert!(t.has_echo());
}

/// Terminals without control sequences have no editing, but they have help.
#[test]
fn simple_terminal() {
    let mut t = Terminal::with_type(BIRDC, "dumb");
    let out = t.type_in("show ri ?\n", "bird> ");
    assert!(out.contains("Show information about RIP interfaces\n"), "{out:?}");
    t.type_in("show status\n", "Up\nbird> ");
}

#[test]
fn events_during_editing() {
    let mut t = Terminal::new(BIRDC);
    t.type_in("echo all\r", "bird> ");
    let out = t.type_in("show st", ">>> bgp1: Started\nbird> show st");
    assert!(!out.contains("???"));
    t.type_in("atus\r", "Up\nbird> ");
    t.type_in("down\r", "Connection closed by server\n");
    assert_eq!(t.child.wait().unwrap().code(), Some(1));
    assert!(t.has_echo());
    assert_eq!(t.setup.history(), "echo all\nshow status\ndown\n");

    let mut t = Terminal::new(BIRDCL);
    t.type_in("echo all\r", ">>> bgp1: Started\nbird> ");
    t.type_in("down\r", "Connection closed by server\n");
    assert_eq!(t.child.wait().unwrap().code(), Some(1));
}
