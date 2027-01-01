use super::*;
use crate::conf::{CommitResult, Config, Reconfig};
use crate::log::{log_capture, Level};
use crate::proto::{ProtoClass, ProtoId};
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
    assert_eq!(hello, format!("0001 BIRD Rust {} ready.\n", crate::VERSION));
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
fn reply_limits_count_original_octets() {
    for tail in [b"x".as_slice(), "é".as_bytes(), "\u{10ff80}".as_bytes(), b"\xff"] {
        let c = Cli::detached();
        let first = format!("{}{}", "x".repeat(4089 - tail.len()), text::decode(tail));
        let next = format!("abcd{first}");
        cli_msg!(c, -1002, "{first}");
        cli_msg!(c, -1002, "{next}");
        cli_msg!(c, -1002, "{next}!");
        cli_msg!(c, 0, "{first}!");
        let reply = c.take_output();
        let sizes: Vec<_> = reply.lines().take(2).map(|s| text::encode(s).len()).collect();
        assert_eq!(sizes, [4094, 4094], "{tail:?}");
        assert_eq!(reply, format!("1002-{first}\n {next}\n8000-<line overflow>\n8000 <line overflow>\n"));

        cli_msg!(c, -1002, "{first}!");
        c.end();
        assert_eq!(c.take_output(), "8000-<line overflow>\n0000 \n");

        cli_msg!(c, 1002, "{first}\n{next}\n{first}!\n");
        assert_eq!(c.take_output(), format!("1002-{first}\n {next}\n8000 <line overflow>\n"));
    }
}

#[test]
fn eval_keeps_original_octets() {
    let mut core = Core::new(vec![]);
    for bytes in [b"x".as_slice(), "é".as_bytes(), b"\xff", "\u{10ff80}".as_bytes()] {
        let value = text::decode(bytes).repeat(1024 / bytes.len());
        let command = format!("eval \"{value}\"");
        assert!(text::encode(&command).len() <= COMMAND_SIZE);
        let reply = core.cli_run(&command);
        assert_eq!(reply, format!("0023 {value}\n"), "{bytes:?}");
    }
}

#[test]
fn long_syntax_errors_keep_the_reply_code() {
    let mut core = Core::new(vec![]);
    let start = "9001 syntax error, unknown symbol ";
    assert_eq!(core.cli_run("configure x"), format!("{start}x\n"));
    let line = format!("configure {}", "x".repeat(4080));
    assert!(line.len() <= COMMAND_SIZE);
    let reply = core.cli_run(&line);
    assert!(reply.starts_with(start) && reply.ends_with(" [truncated]\n"), "{reply}");
    assert_eq!(reply.len(), LINE_SIZE - 1);
}

#[test]
fn long_echo_lines_keep_original_characters() {
    let prefix = "x".repeat(LINE_SIZE - 6);
    assert_eq!(short_lines(&format!("{prefix}\u{10ff7f}")).count(), 1);
    let character = "\u{10ffff}".as_bytes();
    let msg = format!("{prefix}{}", text::decode(character));
    let mut parts = short_lines(&msg);
    assert_eq!(parts.next().unwrap().len(), prefix.len());
    assert_eq!(&*text::encode(parts.next().unwrap()), character);
    assert_eq!(parts.next(), None);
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

struct Idle {
    id: ProtoId,
}
impl crate::proto::Proto for Idle {
    crate::proto_common!();
}
static IDLE: ProtoClass =
    ProtoClass { init: |_, id, _| Box::new(Idle { id }), ..crate::testutil::DUMMY_CLASS };

/// Each command word is also a valid file name constant. Loading that file
/// instead of the default gives a different router ID.
fn configured(case: &str) -> (Core, String, String) {
    let mut core = Core::new(vec![&IDLE]);
    let dir = dir(case);
    let (default, other) = (format!("{dir}/bird.conf"), format!("{dir}/other.conf"));
    core.params.config_name = default.clone().into();
    let mut text = String::from("protocol dummy out { disabled; }");
    for word in ["status", "check", "confirm", "undo", "soft", "timeout", "sta"] {
        text.push_str(&format!("define {word} = \"{other}\";"));
    }
    text.push_str(
        r#"function filename() -> string { print "evaluated name"; return status; }
                     function seconds() -> int { print "evaluated timeout"; return 90; }"#,
    );
    let cf = core.config_parse_str("initial", &format!("router id 10; {text}")).unwrap();
    assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
    std::fs::write(&default, format!("router id 20; {text}")).unwrap();
    std::fs::write(&other, "router id 30; protocol dummy out { disabled; }").unwrap();
    (core, default, other)
}

fn checked(reply: &str, file: &str) {
    assert!(reply.starts_with(&format!("0002-Reading configuration from {file}\n")), "{reply}");
    assert!(reply.ends_with("0020 Configuration OK\n"), "{reply}");
}

#[test]
fn configure_actions_with_matching_constants() {
    let (mut core, default, other) = configured("actions");
    let original = core.config.clone().unwrap();
    assert_eq!(core.cli_run("configure status"), "0003-Daemon is up and running\n0000 \n");
    checked(&core.cli_run("configure check"), &default);
    assert_eq!(core.cli_run("configure confirm"), "0019 Nothing to do\n");
    assert_eq!(core.cli_run("configure undo"), "0021-Undo requested\n0019 Nothing to do\n");
    for verb in ["status", "confirm", "undo", "check"] {
        let reply = core.cli_run(&format!("configure {verb} timeout 90"));
        assert!(reply.starts_with("9001 ") && reply.lines().count() == 1, "{reply}");
    }
    assert_eq!(core.config_generation(), 1);
    assert_eq!(
        core.cli_run("configure soft timeout 90"),
        format!(
            "0002-Reading configuration from {default}\n0022-Undo scheduled in 90 s\n0003 Reconfigured\n"
        )
    );
    assert_eq!(core.config.as_ref().unwrap().router_id.get(), 20);
    assert_eq!(core.cli_run("configure confirm"), "0018 Reconfiguration confirmed\n");
    assert_eq!(core.config_generation(), 2);
    assert_eq!(core.cli_run("configure undo"), "0021-Undo requested\n0003 Reconfigured\n");
    assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &original));

    // The ordinary name rule still applies to unrelated commands and to
    // partial words. Quoted names and parenthesized terms remain available.
    assert_eq!(core.cli_run("reload out"), "0008-out: already disabled\n0000 \n");
    for arg in ["sta", "(status)", "'status'", "(timeout)", &format!("\"{other}\"")] {
        assert_eq!(
            core.cli_run(&format!("configure {arg}")),
            format!("0002-Reading configuration from {other}\n0003 Reconfigured\n")
        );
        assert_eq!(core.config.as_ref().unwrap().router_id.get(), 30);
        assert_eq!(core.cli_run("configure undo"), "0021-Undo requested\n0003 Reconfigured\n");
        assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &original));
    }
}

#[test]
fn configure_restrict_before_arguments() {
    let (mut core, _, other) = configured("restricted");
    let cli = Cli::detached();
    core.cli_command(&cli, "restrict");
    assert_eq!(cli.take_output(), "0016 Access restricted\n");
    core.cli_command(&cli, "configure status");
    assert_eq!(cli.take_output(), "0003-Daemon is up and running\n0000 \n");
    for line in [
        "configure (filename())",
        "configure soft timeout (seconds())",
        "configure check (filename())",
        "configure check (1 / 0)",
        "configure confirm",
        "configure undo",
    ] {
        let (_, log) = log_capture(|| core.cli_command(&cli, line));
        assert_eq!(cli.take_output(), "8007 Access denied\n", "{line}");
        assert!(log.is_empty(), "{line}: {log:?}");
    }
    assert_eq!(core.config_generation(), 1);
    let (reply, log) = log_capture(|| core.cli_run("configure (filename()) timeout (seconds())"));
    assert!(log.iter().any(|(_, s)| s == "evaluated name"));
    assert!(log.iter().any(|(_, s)| s == "evaluated timeout"));
    assert_eq!(
        reply,
        format!("0002-Reading configuration from {other}\n0022-Undo scheduled in 90 s\n0003 Reconfigured\n")
    );
}

#[test]
fn configure_protects_confirmation_and_queued_undo() {
    let (mut core, default, other) = configured("pending");
    let original = core.config.clone().unwrap();
    core.config_add_obstacle(&original);
    let owner = Cli::detached();
    let restricted = Cli::detached();
    core.cli_command(&restricted, "restrict");
    assert_eq!(restricted.take_output(), "0016 Access restricted\n");
    let earlier = core.cli_parse(&owner, "configure").unwrap();
    core.cli_command(&owner, "configure timeout 90");
    assert_eq!(
        owner.take_output(),
        format!(
            "0002-Reading configuration from {default}\n0022-Undo scheduled in 90 s\n\
                 0004 Reconfiguration in progress\n"
        )
    );
    earlier(&mut core, &owner);
    assert_eq!(owner.take_output(), "8010 Configuration pending confirmation\n");
    core.cli_command(&restricted, "configure status");
    let status = restricted.take_output();
    assert!(status.starts_with("0004-Reconfiguration in progress\n0022-Configuration unconfirmed"));
    assert!(status.ends_with(" s\n0000 \n"));

    let blocked = |core: &mut Core, reason: &str| {
        for line in [
            "configure",
            "configure soft",
            "configure timeout",
            "configure soft (filename()) timeout (seconds())",
            "configure (1 / 0)",
        ] {
            core.cli_command(&restricted, line);
            assert_eq!(restricted.take_output(), "8007 Access denied\n", "{line}");
            let (reply, log) = log_capture(|| core.cli_run(line));
            assert_eq!(reply, format!("8010 Configuration {reason}\n"), "{line}");
            assert!(log.is_empty(), "{line}: {log:?}");
        }
        checked(&core.cli_run("configure check (status)"), &other);
        assert_eq!(core.config_generation(), 2);
        assert!(Rc::ptr_eq(core.conf.old.as_ref().unwrap(), &original));
    };
    blocked(&mut core, "pending confirmation");
    core.async_config();
    assert!(Rc::ptr_eq(&core.conf.undo_session.upgrade().unwrap(), &owner));
    assert!(core.config_status().1.is_some());
    assert_eq!(
        core.cli_run("configure undo"),
        "0021-Undo requested\n0005 Reconfiguration already in progress, queueing new config\n"
    );
    blocked(&mut core, "undo pending");
    assert_eq!(core.config_status(), (CommitResult::Queued, None));
    assert_eq!(core.cli_run("configure confirm"), "0019 Nothing to do\n");
    assert_eq!(core.cli_run("configure undo"), "0021-Undo requested\n0019 Nothing to do\n");
    core.config_del_obstacle(&original);
    core.run_once(Btime::ZERO);
    assert_eq!(core.config_generation(), 3);
    assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &original));
}

#[test]
fn pending_reload_does_not_follow_undo() {
    use bird_sys::signal::{self, Request};

    let schedule_reload = |core: &mut Core| {
        let event = core.event_new(Owner::Core, Rc::new(|_| signal::inject(Request::Configure)));
        core.event_schedule(event);
    };
    for (queued, during_event) in [(true, true), (false, true), (true, false), (false, false)] {
        let (mut core, _, _) = configured("sighup");
        core.params.signals = true;
        let original = core.config.clone().unwrap();
        if queued {
            core.config_add_obstacle(&original);
        }
        assert!(core.cli_run("configure timeout 90").contains("0022-Undo scheduled"));
        if queued {
            assert_eq!(core.config_undo(), CommitResult::Queued);
        }
        if during_event {
            schedule_reload(&mut core);
        } else {
            signal::inject(Request::Configure);
        }
        if queued {
            core.config_del_obstacle(&original);
            if !during_event {
                // A second signal after the undo belongs to the restored configuration.
                schedule_reload(&mut core);
            }
        } else {
            if !during_event {
                // Repeated HUPs before the timeout coalesce into one rejection.
                schedule_reload(&mut core);
            }
            bird_lib::time::test_clock::advance(Btime::secs(90));
        }

        let (_, log) = log_capture(|| core.run_once(Btime::ZERO));
        assert_eq!(core.config_generation(), 3, "queued={queued} during_event={during_event}");
        assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &original));
        assert_eq!(core.config_status(), (CommitResult::Done, None));
        let reason = if queued { "undo pending" } else { "pending confirmation" };
        let reloads: Vec<_> = log.into_iter().filter(|(_, s)| s.contains("SIGHUP")).collect();
        assert_eq!(
            reloads,
            [(Level::Warn, format!("SIGHUP ignored for configuration generation 2: Configuration {reason}"))]
        );
        if !queued || during_event {
            assert!(!signal::take(Request::Configure));
            signal::inject(Request::Configure);
        }
        core.defer(|core| assert_eq!(core.config_generation(), 3));
        core.run_once(Btime::ZERO);
        assert_eq!(core.config_generation(), 4);
        assert_eq!(core.config.as_ref().unwrap().router_id.get(), 20);
    }

    // An embedded core leaves process signals to its host.
    let (mut core, _, _) = configured("sighup-embedded");
    assert!(core.cli_run("configure timeout 90").contains("0022-Undo scheduled"));
    signal::inject(Request::Configure);
    assert_eq!(core.config_confirm(), CommitResult::Confirm);
    assert!(signal::take(Request::Configure));
}

#[test]
fn candidate_messages_follow_the_request() {
    let (mut core, _, other) = configured("diagnostics");
    std::fs::write(
        &other,
        r#"function marker() -> int { print "reading file"; return 9; }
        define status = marker(); wrong;"#,
    )
    .unwrap();
    for command in ["configure", "configure soft", "configure check"] {
        let cli = Cli::detached();
        let line = format!("{command} (filename())");
        let bad = format!("{line} garbage");
        let (e, log) = log_capture(|| core.cli_parse(&cli, &bad).err().unwrap());
        let info = "1000-<INFO> evaluated name\n";
        assert_eq!(cli.take_output(), info);
        assert!(log.is_empty());
        assert_eq!(core.cli_run(&bad), format!("{info}9001 {}\n", e.msg));
        let (reply, log) = log_capture(|| core.cli_run(&line));
        assert!(log.is_empty(), "{log:?}");
        assert!(reply.contains("evaluated name") && reply.contains("reading file"), "{reply}");
        assert!(reply.contains("Symbol 'status' overrides existing keyword"), "{reply}");
        assert!(reply.lines().last().unwrap().starts_with("8002 "), "{reply}");
    }
}

#[test]
fn candidate_early_exit_reports_to_the_caller() {
    let mut core = Core::new(vec![&IDLE]);
    let functions = r#"function stopped() -> int { error "stop"; return 1; }
                       function quiet() -> int { reject; return 1; }"#;
    let active = format!("{functions} protocol dummy {{}}");
    core.config = Some(Rc::new(core.config_parse_str("active", &active).unwrap()));
    let invalid = format!("{functions} define bad_result = stopped();");
    core.params.config_name = crate::testutil::temp_dir("early-exit").join("bird.conf");
    std::fs::write(&core.params.config_name, &invalid).unwrap();

    let reason = "Runtime error while evaluating expression";
    let (parsed, log) = log_capture(|| core.config_parse_str("direct", &invalid));
    assert_eq!(parsed.unwrap_err().msg, format!("{reason}; see log for details"));
    assert_eq!(log, [(Level::Info, "stop".to_owned())]);
    for (command, code, message) in [
        ("configure check", "8002 ", true),
        ("configure (stopped())", "9001 ", true),
        ("configure timeout (quiet())", "9001 ", false),
    ] {
        let (reply, log) = log_capture(|| core.cli_run(command));
        assert!(log.is_empty(), "{log:?}");
        assert_eq!(reply.contains("1000-<INFO> stop\n"), message, "{reply}");
        assert_eq!(reply.lines().filter(|s| s.as_bytes().get(4) == Some(&b' ')).count(), 1);
        assert!(reply.lines().last().unwrap().starts_with(code), "{reply}");
        assert!(reply.ends_with(&format!("{reason}\n")), "{reply}");
    }
}

#[test]
fn candidate_final_line_keeps_original_characters() {
    let character = text::decode("\u{10ff80}".as_bytes());
    let prefix = "x".repeat(LINE_SIZE - 7 - character.len());
    let exact = config_line(format_args!("{prefix}{character}"));
    assert_eq!(text::encode(&exact)[prefix.len()..], *"\u{10ff80}".as_bytes());
    let invalid = text::decode(b"\xf4\x8f\xbe\xff!");
    let raw = config_line(format_args!("{prefix}{invalid}"));
    assert_eq!(text::encode(&raw)[prefix.len()..], *b"\xf4 [truncated]");
    let cut = config_line(format_args!("{prefix}{character}!"));
    assert_eq!(text::encode(&cut)[prefix.len()..], *b" [truncated]");
}

#[test]
fn candidate_messages_keep_original_characters() {
    let character = text::decode("\u{10ffff}".as_bytes());
    let prefix = "x".repeat(LINE_SIZE - 16 - 8);
    let mut report = ConfigMessages::default();
    report.push(Level::Info, format_args!("{prefix}{character}"));
    let cli = Cli::detached();
    report.finish(Some(&cli));
    let output = cli.take_output();
    let rest = output.strip_prefix("1000-<INFO> ").unwrap().strip_prefix(&prefix).unwrap();
    assert_eq!(&*text::encode(rest), b"\n <WARN> Configuration diagnostics truncated\n");
}

#[test]
fn candidate_messages_fit_the_reply() {
    let (mut core, default, _) = configured("diagnostic-limits");
    let text = "𐐷界".repeat(700);
    let prints = format!(r#"print "{text}";"#).repeat(24);
    let start = format!("function marker() -> int {{ {prints} return 9; }} define status = marker();");
    std::fs::write(&default, format!("{start} protocol dummy {{ disabled; }}")).unwrap();
    let reply = core.cli_run("configure check");
    checked(&reply, &default);
    assert!(reply.len() <= OUTPUT_KEPT && reply.contains("𐐷界"));
    assert_eq!(reply.matches("Configuration diagnostics truncated").count(), 1);
    assert!(reply.lines().all(|line| line.len() < LINE_SIZE - 1 && !line.starts_with("8000")));
    assert_eq!(reply.lines().filter(|s| s.as_bytes().get(4) == Some(&b' ')).count(), 1);
    std::fs::write(&default, format!("{start} define a = net;")).unwrap();
    let error = core.cli_run("configure");
    assert!(error.contains("No route to access") && error.contains("8002 "));
    assert!(!error.contains("see log for details") && error.len() <= OUTPUT_KEPT);
    core.params.config_name = format!("{default}/{text}").into();
    let error = core.cli_run("configure check");
    assert!(error.starts_with("0002-") && error.lines().last().unwrap().starts_with("8002 "));
    assert_eq!(error.matches("[truncated]").count(), 2);
}

/// A client which does not read must not stop a reconfiguration, but only when it reads
/// from a removed table.
#[test]
fn removed_table_shown_to_a_slow_client() {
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

#[test]
fn silent_command_is_cancelled_while_input_is_paused() {
    use crate::sock::{Af, SkType, SockParams};

    // A pipe provides a hangup independently of the paused receive hook.
    let mut core = Core::new(vec![]);
    let (reader, writer) = std::io::pipe().unwrap();
    let sock = core.sk_insert(Owner::Core, SockParams::new(SkType::Unix), Af::Ip6, reader.into());
    let cli = core.cli_new(sock, false);
    let cleaned = Rc::new(Cell::new(false));
    let done = cleaned.clone();
    cli.set_cont_cleanup(Box::new(|_, _| false), Box::new(move |_| done.set(true)));
    core.cli_receive(&cli, &[b'\n'; INPUT_MAX + 1]);
    core.cli_step(&cli);
    assert!(!cleaned.get());

    drop(writer);
    core.cli_step(&cli);
    assert!(cleaned.get());
    assert!(core.cli.sessions.is_empty());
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
    let err = core.cli_prepare(&cf).err().unwrap();
    let e = "Cannot create control socket /nonexistent/ctl: No such file or directory";
    assert_eq!(err, (Some(1), e.to_owned()));
    assert_eq!(core.cli.listeners.len(), 1);
    assert!(!std::path::Path::new(&path("second")).exists());
    cf.cli.pop();
    let plan = core.cli_prepare(&cf).unwrap();
    assert_eq!(core.cli.listeners.len(), 1);
    let mut problems = Vec::new();
    core.cli_publish(plan, &mut problems);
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
    // A late collision must leave the old set, modes and sessions intact.
    std::fs::write(path("busy"), b"keep").unwrap();
    cf.cli = vec![main.clone(), socket(path("third")), socket(path("busy")), socket(path("./busy"))];
    assert_eq!(core.cli_prepare(&cf).err().unwrap().0, Some(3));
    assert_eq!(std::fs::read(path("busy")).unwrap(), b"keep");
    assert!(!std::path::Path::new(&path("third")).exists());
    assert_eq!((ino("main"), ino("second")), before);
    assert_eq!((mode("main"), mode("second")), (0o660, 0o600));
    assert_eq!((core.cli.listeners.len(), core.cli.sessions.len()), (2, 2));
    assert!(core.cli.listeners.iter().all(|l| l.cf.restricted == l.cf.name.ends_with("second")));

    cf.cli = vec![socket(path("second")), second, main];
    let plan = core.cli_prepare(&cf).unwrap();
    assert_eq!((mode("main"), mode("second")), (0o660, 0o600));
    core.cli_publish(plan, &mut problems);
    assert_eq!((ino("main"), ino("second")), before);
    assert_eq!((mode("main"), mode("second")), (0o666, 0o600));
    assert_eq!(core.cli.listeners.len(), 2);
    assert!(!core.cli.sessions[0].restricted.get());
    assert!(core.cli.sessions[1].restricted.get());
    assert!(core.cli.listeners.iter().all(|l| l.cf.restricted == l.cf.name.ends_with("main")));

    // Other names of the same places, as `/var/run` and `/run`
    std::os::unix::fs::symlink(&d, path("link")).unwrap();
    cf.cli = vec![socket(path("link/main")), socket(path("./second"))];
    let plan = core.cli_prepare(&cf).unwrap();
    core.cli_publish(plan, &mut problems);
    assert_eq!((ino("main"), ino("second"), core.cli.listeners.len()), (before.0, before.1, 2));

    // Only the main one stays without configuration, sessions are not closed.
    cf.cli = vec![];
    let plan = core.cli_prepare(&cf).unwrap();
    core.cli_publish(plan, &mut problems);
    assert_eq!((mode("main"), ino("main")), (0o660, before.0));
    assert!(!std::path::Path::new(&path("second")).exists());
    assert_eq!(core.cli.sessions.len(), 2);
    assert!(problems.is_empty(), "{problems:?}");
    core.cli_shutdown();
    assert!(!std::path::Path::new(&path("main")).exists());
}
