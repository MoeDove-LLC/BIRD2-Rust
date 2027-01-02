use super::*;
use crate::conf::{CommitResult, Reconfig};
use crate::log::{log_capture, Level};
use bird_lib::Btime;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn dir(name: &str) -> String {
    crate::testutil::temp_dir(&format!("cli-{name}")).to_str().unwrap().to_owned()
}
fn socket(name: String) -> CliConfig {
    CliConfig { name, restricted: false, uid: 0, gid: 0, mode: 0o660 }
}

struct Client(UnixStream);

impl Client {
    fn connect(path: &str) -> Client {
        let c = UnixStream::connect(path).unwrap();
        c.set_nonblocking(true).unwrap();
        Client(c)
    }
    fn send(&mut self, s: &str) {
        self.0.write_all(s.as_bytes()).unwrap()
    }
    /// Run the daemon until the output satisfies the condition or ends.
    fn read_until(&mut self, core: &mut Core, cond: impl Fn(&str) -> bool) -> String {
        let start = Instant::now();
        let mut got = String::new();
        while !cond(&got) {
            assert!(start.elapsed() < Duration::from_secs(10), "timed out: {got:?}");
            core.run_once(Btime::millis(5));
            let mut buf = vec![0; 100_000];
            match self.0.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got += std::str::from_utf8(&buf[..n]).unwrap(),
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
            }
        }
        got
    }
    fn read_line(&mut self, core: &mut Core) -> String {
        self.read_until(core, |s| s.ends_with('\n'))
    }
}

/// Daemon with a control socket and a connected client.
fn setup(name: &str) -> (Core, String, Client) {
    let mut core = Core::new(vec![]);
    let path = dir(name) + "/ctl";
    core.cli_init(socket(path.clone())).unwrap();
    let mut c = Client::connect(&path);
    let hello = c.read_line(&mut core);
    assert_eq!(hello, format!("0001 BIRD {} ready, Rust {}.\n", crate::BASE_VERSION, crate::VERSION));
    (core, path, c)
}

#[test]
fn encoding_of_replies() {
    let c = Cli::detached();
    cli_msg!(c, -1002, "one");
    cli_msg!(c, -1002, "two\nthree");
    cli_msg!(c, -13, "short code");
    c.separator();
    cli_msg!(c, 13, "");
    cli_msg!(c, -13, "again");
    cli_msg!(c, CLI_ASYNC_CODE, "a\nb");
    cli_msg!(c, 9001, "x\ny\n");
    c.separator();
    c.end();
    let want = "1002-one\n two\n three\n0013-short code\n \n0013 \n0013-again\n+a\n+b\n9001-x\n9001 y\n0000 \n";
    assert_eq!(c.take_output(), want);
}

#[test]
fn long_lines_are_replaced() {
    let c = Cli::detached();
    // The limit includes the prefix.
    cli_msg!(c, -1002, "{}", "a".repeat(LINE_SIZE - 7));
    cli_msg!(c, -1002, "{}", "b".repeat(LINE_SIZE - 3));
    cli_msg!(c, -1002, "{}", "c".repeat(LINE_SIZE - 2));
    cli_msg!(c, 0, "{}", "d".repeat(LINE_SIZE - 6));
    let out = c.take_output();
    let lines: Vec<_> = out.lines().collect();
    assert_eq!((lines[0].len(), lines[1].len()), (LINE_SIZE - 2, LINE_SIZE - 2));
    assert_eq!(lines[2..], ["8000-<line overflow>", "8000 <line overflow>"]);
}

/// Octets count, as in the original, not their representation in the daemon.
#[test]
fn length_of_lines_in_other_encodings() {
    let c = Cli::detached();
    for (octet, count) in [(&b"\xe9"[..], LINE_SIZE - 7), ("\u{e9}".as_bytes(), (LINE_SIZE - 7) / 2)] {
        let text = text::decode(&octet.repeat(count)).into_owned();
        cli_msg!(c, -1002, "{text}");
        c.end();
        let out = text::encode(&c.take_output()).into_owned();
        assert_eq!(out, [b"1002-", &octet.repeat(count)[..], b"\n0000 \n"].concat());
        cli_msg!(c, -1002, "{text}{}", text::decode(octet));
        assert_eq!(c.take_output(), "8000-<line overflow>\n");
    }
}

/// Programs look at the code of an error.
#[test]
fn long_errors_are_shortened() {
    let mut core = Core::new(vec![]);
    let file = dir("errors") + "/bird.conf";
    for word in ["x".to_owned(), "x".repeat(4050), "x".repeat(20_000)] {
        std::fs::write(&file, &word).unwrap();
        let out = core.cli_run(&format!("configure check \"{file}\""));
        let last = out.lines().last().unwrap();
        assert!(last.starts_with(&format!("8002 {file}:1:1 syntax error, unknown symbol x")), "{last}");
        assert!(last.ends_with(if word.len() == 1 { "x" } else { "..." }) && last.len() < LINE_SIZE - 1, "{last}");
    }
    let out = core.cli_run(&format!("show {}", "x".repeat(4080)));
    assert!(out.starts_with("9001 ") && out.ends_with("xxx...\n"), "{out}");
}

#[test]
fn input_lines() {
    let mut i = Input { buf: b"show\r status\r\n\nhalf".to_vec(), ..Input::default() };
    assert_eq!(i.next(), Some(Ok("show status".into())));
    assert_eq!(i.next(), Some(Ok("".into())));
    assert_eq!(i.next(), None);
    i.buf.extend_from_slice(b"\nx");
    assert_eq!(i.next(), Some(Ok("half".into())));
    i.buf = [vec![b'a'; 4093], b"\n".to_vec(), vec![b'a'; 4094], b"\nok\n".to_vec()].concat();
    assert_eq!(i.next().unwrap().unwrap().len(), 4093);
    assert_eq!(i.next(), Some(Err(())));
    assert_eq!(i.next(), Some(Ok("ok".into())));
    // The end of a long line comes later.
    i.buf = vec![b'a'; 5000];
    assert_eq!(i.next(), None);
    assert!(i.buf.is_empty());
    i.buf = b"aaa\nok\n".to_vec();
    assert_eq!(i.next(), Some(Err(())));
    assert_eq!(i.next(), Some(Ok("ok".into())));
}

#[test]
fn continuations_wait_for_the_client() {
    let (mut core, _, mut client) = setup("cont");
    let cli = core.cli.sessions[0].clone();
    let steps = Rc::new(Cell::new(0));
    let s = steps.clone();
    cli.set_cont(Box::new(move |_, cli| {
        s.set(s.get() + 1);
        let done = s.get() == 3000;
        cli_msg!(cli, if done { 13 } else { -13 }, "{:04} {}", s.get(), "z".repeat(400));
        done
    }));
    // The next command waits too.
    client.send("\n");
    core.event_schedule(cli.event.get());
    (0..3000).for_each(|_| core.run_once(Btime(0)));
    // Buffers of the kernel are full and nothing more is generated.
    let stopped = steps.get();
    assert!(stopped > 10 && stopped < 2900, "{stopped}");
    let out = client.read_until(&mut core, |s| s.contains("0013 3000"));
    assert_eq!(out.lines().filter(|l| l.contains("zzz")).count(), 3000);
}

#[test]
fn closed_session_runs_cleanup() {
    let (mut core, _, client) = setup("cleanup");
    let cli = core.cli.sessions[0].clone();
    let count = Rc::new(Cell::new(0));
    let c = count.clone();
    cli.set_cont_cleanup(
        Box::new(|_, cli| {
            cli_msg!(cli, -13, "endless");
            false
        }),
        Box::new(move |_| c.set(c.get() + 1)),
    );
    core.event_schedule(cli.event.get());
    core.run_once(Btime(0));
    drop(client);
    let start = Instant::now();
    while !core.cli.sessions.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5));
        core.run_once(Btime::millis(10));
    }
    assert_eq!(count.get(), 1);
    assert_eq!((core.socks.len(), core.evloop.events.len()), (1, 0));
    // Messages for a closed session are ignored.
    core.cli_async(&cli, format_args!("lost"));
    assert_eq!(cli.take_output(), "");
}

/// A client which does not read must not stop a reconfiguration, but only when it reads
/// from a removed table.
#[test]
fn removed_table_shown_to_a_slow_client() {
    use crate::proto::{ProtoClass, ProtoId};
    struct Idle {
        id: ProtoId,
    }
    impl crate::proto::Proto for Idle {
        crate::proto_common!();
    }
    static IDLE: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Idle { id }), ..crate::testutil::DUMMY_CLASS };
    let mut core = Core::new(vec![&IDLE]);
    let path = dir("removed") + "/ctl";
    core.cli_init(socket(path.clone())).unwrap();
    let commit = |core: &mut Core, tables: &str| {
        let text = format!("router id 1; {tables} protocol dummy {{}}");
        let cf = core.config_parse_str("test", &text).unwrap();
        core.config_commit(cf, Reconfig::Hard, Btime::ZERO)
    };
    let run = |core: &mut Core| (0..3000).for_each(|_| core.run_once(Btime(0)));
    commit(&mut core, "ipv4 table a; ipv4 table b;");
    let show = |core: &mut Core, name: &str| {
        let mut client = Client::connect(&path);
        client.read_line(core);
        let cli = core.cli.sessions.last().unwrap().clone();
        let t = *core.table_order.iter().find(|t| core.tables[**t].name == name).unwrap();
        core.rt_lock_table(t);
        cli.set_locked_tables(vec![t]);
        let endless = |_: &mut Core, cli: &CliRef| {
            cli_msg!(cli, -13, "{}", "z".repeat(1000));
            false
        };
        cli.set_cont_cleanup(Box::new(endless), Box::new(move |core| core.rt_unlock_table(t)));
        core.event_schedule(cli.event.get());
        client
    };
    let _clients = [show(&mut core, "a"), show(&mut core, "b")];
    run(&mut core);
    assert_eq!(commit(&mut core, "ipv4 table a;"), CommitResult::Progress);
    run(&mut core);
    assert_eq!(core.config_status().0, CommitResult::Progress);
    core.cli_end_blocking();
    run(&mut core);
    assert_eq!(core.config_status().0, CommitResult::Done);
    assert_eq!(core.cli.sessions.len(), 1);
    let names: Vec<_> = core.table_order.iter().map(|t| &*core.tables[*t].name).collect();
    assert!(names.contains(&"a") && !names.contains(&"b"), "{names:?}");
}

/// A command without output is not finished for a client which is gone, but it is for one
/// which has closed only its own direction.
#[test]
fn silent_command_of_a_closed_session() {
    let (mut core, _, mut client) = setup("silent");
    let cli = core.cli.sessions[0].clone();
    let steps = Rc::new(Cell::new(0));
    let start = |core: &mut Core| {
        let s = steps.clone();
        cli.set_cont(Box::new(move |_, cli| {
            s.set(s.get() + 1);
            if s.get() == 50 {
                cli.end();
            }
            s.get() >= 50
        }));
        core.event_schedule(cli.event.get());
    };
    start(&mut core);
    client.0.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(client.read_line(&mut core), "0000 \n");
    assert_eq!(client.read_until(&mut core, |_| false), "");

    let (mut core, _, client) = setup("silent2");
    let cli = core.cli.sessions[0].clone();
    let count = Rc::new(Cell::new(0));
    let c = count.clone();
    cli.set_cont(Box::new(move |_, _| {
        c.set(c.get() + 1);
        false
    }));
    core.event_schedule(cli.event.get());
    core.run_once(Btime(0));
    drop(client);
    for _ in 0..20 {
        core.run_once(Btime::millis(1));
    }
    assert!(core.cli.sessions.is_empty() && count.get() < 20);
}

/// The same while more input is waiting than what is read at once.
#[test]
fn silent_command_of_a_closed_session_with_much_input() {
    let (mut core, _, mut client) = setup("silent3");
    let cli = core.cli.sessions[0].clone();
    let count = Rc::new(Cell::new(0));
    let c = count.clone();
    cli.set_cont(Box::new(move |_, _| {
        c.set(c.get() + 1);
        false
    }));
    client.send(&"\n".repeat(3 * INPUT_MAX));
    core.event_schedule(cli.event.get());
    let start = Instant::now();
    while cli.input.borrow().buf.len() <= INPUT_MAX {
        core.run_once(Btime(0));
        assert!(start.elapsed() < Duration::from_secs(10));
    }
    assert_eq!(core.cli.sessions.len(), 1);
    drop(client);
    let before = count.get();
    (0..10_000).for_each(|_| core.run_once(Btime(0)));
    assert!(core.cli.sessions.is_empty(), "{} steps", count.get() - before);
}

#[test]
fn log_echo() {
    let (mut core, _, mut client) = setup("echo");
    // Messages of all threads come here, but no other test uses this level.
    macro_rules! bug_msg {
        ($s:literal) => { crate::log::log_msg(Level::Bug, format_args!($s)) };
    }
    let cli = core.cli.sessions[0].clone();
    core.cli_set_log_echo(&cli, Level::Bug.mask(), 4096);
    let (_, msgs) = log_capture(|| {
        bug_msg!("problem\nin two lines");
        crate::log_info!("not shown");
    });
    assert_eq!(msgs.len(), 2);
    let two = |s: &str| s.lines().count() == 2;
    assert_eq!(client.read_until(&mut core, two), "+problem\n+in two lines\n");
    // The other thread wakes up the loop.
    std::thread::spawn(|| log_capture(|| bug_msg!("from a thread"))).join().unwrap();
    assert_eq!(client.read_line(&mut core), "+from a thread\n");
    core.cli_async(&cli, format_args!("notice"));
    assert_eq!(client.read_line(&mut core), "+notice\n");
    // Clients cannot read longer lines than 4096 octets with the end.
    core.cli_set_log_echo(&cli, Level::Bug.mask(), 65536);
    let long = "é".repeat(3000);
    log_capture(|| crate::log::log_msg(Level::Bug, format_args!("{long}\n\nend")));
    let text = client.read_until(&mut core, |s| s.ends_with("+end\n"));
    assert_eq!(text.lines().map(str::len).collect::<Vec<_>>(), [4095, 1907, 1, 4]);
    assert_eq!(text.replace(['+', '\n'], ""), format!("{long}end"));
    core.cli_set_log_echo(&cli, 0, 0);
    log_capture(|| bug_msg!("problem"));
    core.cli_async(&cli, format_args!("last"));
    assert_eq!(client.read_line(&mut core), "+last\n");
}

#[test]
fn too_long_command() {
    let (mut core, _, mut client) = setup("long");
    client.send(&"x".repeat(20_000));
    client.send("\n");
    assert_eq!(client.read_line(&mut core), "9000 Command too long\n");
}

/// The beginning of a line longer than the buffer comes while a command is running.
#[test]
fn too_long_command_after_another_one() {
    let (mut core, _, mut client) = setup("long2");
    let cli = core.cli.sessions[0].clone();
    let is_running = Rc::new(Cell::new(true));
    let running = is_running.clone();
    cli.set_cont(Box::new(move |_, cli| {
        if !running.get() {
            cli.end();
        }
        !running.get()
    }));
    core.event_schedule(cli.event.get());
    client.send(&"x".repeat(3 * INPUT_MAX));
    (0..50).for_each(|_| core.run_once(Btime(0)));
    assert!(cli.input.borrow().buf.len() > INPUT_MAX);
    is_running.set(false);
    assert_eq!(client.read_line(&mut core), "0000 \n");
    client.send("\n");
    assert_eq!(client.read_line(&mut core), "9000 Command too long\n");
    drop(client);
    (0..50).for_each(|_| core.run_once(Btime::millis(1)));
    assert!(core.cli.sessions.is_empty());
}

#[test]
fn many_sessions_and_sockets() {
    let mut core = Core::new(vec![]);
    let d = dir("sockets");
    let path = |n: &str| format!("{d}/{n}");
    let mode = |n: &str| std::fs::metadata(path(n)).unwrap().permissions().mode() & 0o777;
    core.cli_init(socket(path("main"))).unwrap();
    assert_eq!(mode("main"), 0o660);

    let mut cf = Config::new("test", Btime::ZERO, crate::conf::symbols::Scope::root());
    let mut second = socket(path("second"));
    (second.restricted, second.mode) = (true, 0o600);
    cf.cli = vec![second.clone(), socket("/nonexistent/ctl".into())];
    let ((), msgs) = log_capture(|| core.cli_commit(&cf));
    let e = "Cannot create control socket /nonexistent/ctl: No such file or directory";
    assert_eq!(msgs, [(Level::Err, e.to_owned())]);
    assert_eq!(mode("second"), 0o600);
    let mut a = Client::connect(&path("main"));
    let mut b = Client::connect(&path("second"));
    a.read_line(&mut core);
    b.read_line(&mut core);
    let restricted: Vec<_> = core.cli.sessions.iter().map(|s| s.restricted.get()).collect();
    assert_eq!(restricted, [false, true]);
    assert!(core.cli.sessions[1].access_restricted());
    assert_eq!(core.cli.sessions[1].take_output(), "8007 Access denied\n");

    // Options change without a new socket, also of the main one.
    let ino = |n: &str| std::fs::metadata(path(n)).unwrap().ino();
    let before = (ino("main"), ino("second"));
    second.restricted = false;
    let mut main = socket(path("main"));
    (main.restricted, main.mode) = (true, 0o666);
    cf.cli = vec![second.clone(), second, main];
    core.cli_commit(&cf);
    assert_eq!((ino("main"), ino("second")), before);
    assert_eq!(mode("main"), 0o666);
    assert_eq!(core.cli.listeners.len(), 2);
    assert!(core.cli.listeners.iter().all(|l| l.cf.restricted == l.cf.name.ends_with("main")));

    // Other names of the same places, as `/var/run` and `/run`
    std::os::unix::fs::symlink(&d, path("link")).unwrap();
    cf.cli = vec![socket(path("link/main")), socket(path("./second"))];
    core.cli_commit(&cf);
    assert_eq!((ino("main"), ino("second"), core.cli.listeners.len()), (before.0, before.1, 2));

    // Only the main one stays without configuration, sessions are not closed.
    cf.cli = vec![];
    core.cli_commit(&cf);
    assert_eq!((mode("main"), ino("main")), (0o660, before.0));
    assert!(!std::path::Path::new(&path("second")).exists());
    assert_eq!(core.cli.sessions.len(), 2);
    core.cli_shutdown();
    assert!(!std::path::Path::new(&path("main")).exists());
}
