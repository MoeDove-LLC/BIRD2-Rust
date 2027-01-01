//! Tests of the whole program: start, control sockets, signals, shutdown.
//! Every test has its own network namespace and directory.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONFIG: &str = "
    log \"log\" all;
    debug protocols all;
    router id 10.0.0.1;
    protocol device { }
    protocol direct { ipv4; }
";

struct Daemon {
    dir: PathBuf,
    child: Option<Child>,
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Daemon {
    /// Directory with a configuration.
    fn new(name: &str) -> Daemon {
        // Each namespace starts at PID 1. Keep failed runs for inspection.
        let mut id = std::process::id();
        let dir = loop {
            let dir = std::env::temp_dir().join(format!("bird-daemon-{id}-{name}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => id += 1,
                Err(e) => panic!("{}: {e}", dir.display()),
            }
        };
        std::fs::write(dir.join("bird.conf"), CONFIG).unwrap();
        Daemon { dir, child: None }
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bird"));
        c.current_dir(&self.dir).args(["-l", "-P", "pid"]).args(args).stdin(Stdio::null());
        c
    }
    /// Run a program which ends soon; returns success and errors.
    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = self.command(args).output().unwrap();
        (out.status.success(), String::from_utf8(out.stderr).unwrap())
    }
    /// Start in the foreground and wait until it is ready.
    fn start(&mut self, args: &[&str]) {
        self.child = Some(self.command(&["-f"]).args(args).stderr(Stdio::piped()).spawn().unwrap());
        wait_for("start", || self.log().contains("<INFO> Started\n"));
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }
    fn log(&self) -> String {
        self.read("log")
    }
    fn configure(&self, text: &str) {
        std::fs::write(self.dir.join("bird.conf"), text).unwrap()
    }
    fn signal(&self, name: &str) {
        let pid = self.read("pid");
        assert!(Command::new("kill").args([name, pid.trim()]).status().unwrap().success());
    }
    fn connect(&self) -> Client {
        Client::new(&self.dir.join("bird.ctl"))
    }
    /// Wait for the end; returns the exit status.
    fn wait(&mut self) -> Option<i32> {
        let mut child = self.child.take().unwrap();
        let mut status = None;
        wait_for("exit", || {
            status = child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap().code()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
        // The rest is useful for looking for the reason of a failure.
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

struct Client(BufReader<UnixStream>);

impl Client {
    fn new(path: &Path) -> Client {
        let s = UnixStream::connect(path).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut c = Client(BufReader::new(s));
        assert_eq!(c.line(), format!("0001 BIRD Rust {} ready.\n", bird_core::VERSION));
        c
    }
    fn line(&mut self) -> String {
        let mut l = String::new();
        self.0.read_line(&mut l).unwrap();
        l
    }
    /// Run a command and return the reply.
    fn cmd(&mut self, line: &str) -> String {
        self.0.get_mut().write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut reply = String::new();
        loop {
            let l = self.line();
            reply += &l;
            let last = l.as_bytes().get(4) == Some(&b' ') && l.starts_with(|c: char| c.is_ascii_digit());
            if last || l.is_empty() {
                return reply;
            }
        }
    }
}

#[test]
fn configure_check_does_not_change_includes() {
    use bird_core::proto::ProtoClass;

    static DEVICE: ProtoClass = ProtoClass { start_keywords: &["device"], ..bird_testkit::DUMMY };
    let d = Daemon::new("check-includes");
    std::fs::set_permissions(&d.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut core = bird_core::Core::new(vec![&DEVICE]);
    let candidate = d.dir.join("candidate");
    core.params.config_name = candidate.clone();
    let missing = d.dir.join("missing.part");
    let last = d.dir.join("last.part");
    let include = r#"include "missing.part";"#;
    let proto = "protocol device { disabled; }";
    let check = |core: &mut bird_core::Core, contents: &str, expected: &str| {
        std::fs::write(&candidate, contents).unwrap();
        let reply = core.cli_run("configure check");
        assert!(reply.contains(expected), "{contents}: {reply}");
        assert_eq!(core.config_generation(), 0);
        assert!(!missing.exists() && !last.exists(), "{contents}");
    };

    // A rejected check of another candidate must not repair this missing include.
    d.configure(&format!("{include}\n{proto}"));
    let missing_input = || {
        let (ok, err) = d.run(&["-p"]);
        assert!(!ok && err.contains("Unable to open included file"), "{err}");
    };
    missing_input();
    let name = missing.display();
    for output in [
        format!(r#"log "{name}" all;"#),
        format!(r#"log fixed "{name}" 16384 all;"#),
        format!(r#"mrtdump "{name}"; mrtdump "{}";"#, last.display()),
    ] {
        check(&mut core, &format!("{output}\nwrong;"), "8002 ");
        missing_input();
        for content in [format!("{output}\n{include}"), format!("{include}\n{output}")] {
            check(&mut core, &format!("{content}\n{proto}"), "Unable to open included file");
        }
        let valid = format!("{output}\ninclude \"*.part\";\n{proto}");
        check(&mut core, &valid, "0020 Configuration OK");
        assert!(d.run(&["-p", "-c", "candidate"]).0);
        assert!(!last.exists());
        missing_input();
    }
}

#[test]
fn check_start() {
    let d = Daemon::new("check-start");
    d.configure("router id 192.0.2.1; protocol device {}\ninclude \"*.part\";\n");
    std::fs::write(d.dir.join("a b.part"), "log \"log\" all; log fixed \"ring\" 16384 all;\n").unwrap();
    let check = || d.command(&["-p", "--check-start", "-D", "debug"]).output().unwrap();
    // Empty files can be initialized. Checking the mark in an existing ring
    // requires opening the file, so only startup checks its contents.
    for len in [0, 4, 4095, 4096] {
        let contents = "x".repeat(len);
        std::fs::write(d.dir.join("ring"), &contents).unwrap();
        assert_eq!(check().status.success(), len == 0 || len >= 4096, "{len}");
        assert_eq!(d.read("ring"), contents);
    }
    let first = check();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    assert!(!first.stdout.is_empty());
    for file in ["debug", "log", "pid", "bird.ctl"] {
        assert!(!d.dir.join(file).exists(), "{file}");
    }

    // Even a new include with no directives changes the checked inputs.
    let second = d.dir.join("extra.part");
    std::fs::write(&second, "\n").unwrap();
    let next = check();
    assert!(next.status.success());
    assert_ne!(next.stdout, first.stdout);

    std::fs::create_dir(d.dir.join("dir")).unwrap();
    for name in ["", "missing/", "missing/.", "bird.ctl", "./bird.ctl", "dir/../bird.ctl"] {
        std::fs::write(&second, format!("mrtdump \"{name}\";\n")).unwrap();
        assert!(d.run(&["-p"]).0);
        assert!(!check().status.success(), "{name:?}");
    }

    for name in ["./debug", "pid", "log", "ring", "dir/../early.mrt", "last.mrt"] {
        std::fs::write(&second, format!("cli \"{name}\"; mrtdump \"early.mrt\"; mrtdump \"last.mrt\";\n"))
            .unwrap();
        assert!(d.run(&["-p"]).0);
        assert!(!check().status.success(), "{name:?}");
    }
    std::fs::write(&second, "cli \"other\"; mrtdump \"dir/bird.ctl\";\n").unwrap();
    assert!(check().status.success());
    assert!(!d.run(&["--check-start", "-D", "./bird.ctl"]).0);
    let absolute = d.dir.join("bird.ctl");
    assert!(!d.run(&["--check-start", "-P", absolute.to_str().unwrap()]).0);

    std::fs::write(&second, "mrtdump \"missing/dump\";\n").unwrap();
    assert!(d.run(&["-p"]).0);
    assert!(!check().status.success());

    // Startup checks access even for a superseded MRT destination.
    std::fs::write(&second, "mrtdump \"missing/dump\"; mrtdump \"last.mrt\";\n").unwrap();
    assert!(d.run(&["-p"]).0);
    let err = check();
    assert!(!err.status.success());
    assert!(String::from_utf8_lossy(&err.stderr).contains("missing/dump"));
    std::fs::create_dir(d.dir.join("missing")).unwrap();
    assert!(check().status.success());
    for file in
        ["missing/dump", "last.mrt", "early.mrt", "debug", "log", "pid", "bird.ctl", "dir/bird.ctl", "other"]
    {
        assert!(!d.dir.join(file).exists(), "{file}");
    }
    assert_eq!(d.read("ring"), "x".repeat(4096));
}

#[test]
fn check_start_writers() {
    let d = Daemon::new("writers");
    let check = |config: &str, expected: bool| {
        d.configure(&format!("router id 192.0.2.1; protocol device {{}} {config}"));
        assert!(d.run(&["-p"]).0, "{config}");
        let (ok, err) = d.run(&["-p", "--check-start", "-D", "debug"]);
        assert_eq!(ok, expected, "{config}: {err}");
    };
    std::os::unix::fs::symlink(".", d.dir.join("via")).unwrap();
    for config in [
        r#"log fixed "/dev/null" 16384 all;"#,
        r#"log fixed "ring" 16384 all; log fixed "via/ring" 16384 all;"#,
        r#"log fixed "ring" 16384 all; log "./ring" all;"#,
        r#"log "ring" all; log fixed "ring" 16384 all;"#,
        r#"log fixed "ring" 16384 all; mrtdump "ring";"#,
        r#"log "log" all; mrtdump "./log";"#,
        r#"log "log" 16384 "via/ring" all; log fixed "ring" 16384 all;"#,
        r#"log "log" 16384 "./log" all;"#,
        r#"log "log" 16384 "old" { info }; log "via/log" { error };"#,
        r#"log "log" all; log "log" 16384 "old" all;"#,
        r#"log "log" 16384 "old" all; log "dump" 16384 "via/old" all;"#,
        r#"log "log" 16384 "via/old" all; log "dump" 16384 "via" all;"#,
        r#"log "log" 16384 "via" all; log "via/dump" all;"#,
        r#"log "log" 16384 "via" all; mrtdump "via/dump";"#,
        r#"log "log" 16384 "via" all; cli "via/other";"#,
        r#"log "via/debug" 16384 "old" all;"#,
        r#"log "log" 16384 "old" all; mrtdump "via/old";"#,
        r#"log fixed "./debug" 16384 all;"#,
        r#"log fixed "pid" 16384 all;"#,
        r#"mrtdump "via/debug";"#,
        r#"log "./pid" all;"#,
    ] {
        check(config, false);
    }
    check(r#"log "log" 16384 "via" all;"#, true);
    assert!(!d.run(&["-p", "--check-start", "-s", "via/bird.ctl"]).0);
    check(r#"log "debug" all; log "via/debug" all;"#, true);
    check(r#"log fixed "ring" 16384 all; mrtdump "ring"; mrtdump "dump"; mrtdump "dump";"#, true);
    for name in ["log", "ring", "pid", "debug", "dump", "old"] {
        assert!(!d.dir.join(name).exists(), "{name}");
    }
    // A directory-only spelling competes with another backup, even before
    // it exists, but cannot replace a file or create a new include.
    check("log \"log\" 16384 \"archive/\" all;\ninclude \"arch*\";\n", true);
    check(r#"log "log" 16384 "archive/." all; log "archive" all;"#, true);
    let backups = || {
        check(r#"log "log" 16384 "archive" all;"#, true);
        for alias in ["./archive", "via/archive/", "archive/."] {
            check(&format!(r#"log "log" 16384 "archive" all; log "dump" 16384 "{alias}" all;"#), false);
        }
    };
    backups();
    std::fs::create_dir(d.dir.join("archive")).unwrap();
    backups();
    assert!(d.dir.join("archive").is_dir());
    let ring = d.dir.join("ring");
    std::fs::write(&ring, []).unwrap();
    std::fs::hard_link(&ring, d.dir.join("alias")).unwrap();
    std::os::unix::fs::symlink("ring", d.dir.join("link")).unwrap();
    std::os::unix::fs::symlink("link", d.dir.join("outer")).unwrap();
    check(r#"log "alias" all; log fixed "link" 16384 all;"#, false);
    check(r#"log "alias" 16384 "old" all; log "link" 16384 "dump" all;"#, false);
    check(r#"log "log" 16384 "alias" all; log "dump" 16384 "ring" all;"#, true);
    check(r#"log "log" 16384 "alias" all; mrtdump "link";"#, false);
    check(r#"log "log" 16384 "link" all; mrtdump "outer"; mrtdump "dump";"#, true);
    check(r#"log "log" 16384 "link" all; mrtdump "dump"; mrtdump "outer";"#, false);
    std::fs::hard_link(d.dir.join("link"), d.dir.join("separate")).unwrap();
    check(r#"log "log" 16384 "separate" all; mrtdump "link";"#, true);
    check(r#"log "log" 16384 "link" all; log fixed "via/link" 16384 all;"#, false);
    check(r#"log "log" 16384 "link" all; log fixed "ring" 16384 all;"#, true);
    assert!(!d.run(&["-p", "--check-start", "-P", "/dev/null"]).0);
    std::fs::hard_link(&ring, d.dir.join("debug")).unwrap();
    check(r#"log fixed "alias" 16384 all;"#, false);
    check(r#"log "alias" all;"#, true);
    std::fs::hard_link(&ring, d.dir.join("pid")).unwrap();
    check("", false);
    assert!(d.run(&["-p", "--check-start", "-P", "link"]).0);
    assert!(d.dir.join("link").is_symlink());
    assert_eq!(ring.metadata().unwrap().len(), 0);
}

#[test]
fn check_inputs_for_parse_only() {
    let d = Daemon::new("parse-only");
    d.configure("router id 192.0.2.1; protocol device {}\ninclude \"*.part\";\n");
    std::fs::write(d.dir.join("a b.part"), "log \"missing/log\" all;\n").unwrap();
    std::fs::write(d.dir.join("debug"), "keep").unwrap();
    std::fs::hard_link(d.dir.join("a b.part"), d.dir.join("alias")).unwrap();
    let check = || {
        d.command(&["-p", "--check-inputs", "-D", "debug", "-s", "missing/ctl", "-P", "missing/pid"])
            .output()
            .unwrap()
    };
    let first = check();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    assert!(String::from_utf8_lossy(&first.stdout).contains("a b.part"));
    assert!(!d.run(&["-p", "--check-start"]).0);
    for debug in ["missing/debug", "bird.conf", "alias", "would-match.part"] {
        assert!(!d.run(&["-p", "--check-inputs", "-D", debug]).0, "{debug}");
    }
    assert!(!d.dir.join("would-match.part").exists());
    assert_eq!(d.read("alias"), "log \"missing/log\" all;\n");
    let extra = d.dir.join("extra.part");
    std::fs::write(&extra, "# more input\n").unwrap();
    let next = check();
    assert!(next.status.success());
    assert_ne!(next.stdout, first.stdout);
    std::fs::write(extra, "nonsense;\n").unwrap();
    assert!(!check().status.success());
    assert_eq!(d.read("debug"), "keep");
    assert!(!d.dir.join("missing").exists());
}

#[test]
fn check_unit_inputs() {
    let d = Daemon::new("unit");
    d.configure("router id 192.0.2.1; protocol device {}\ninclude \"*.part\";\n");
    std::fs::write(d.dir.join("a b.part"), "# keep\n").unwrap();
    std::fs::hard_link(d.dir.join("a b.part"), d.dir.join("alias")).unwrap();
    std::fs::write(d.dir.join("main.conf"), CONFIG).unwrap();
    let collect = |args: &[&str], file: &OsStr| {
        let out = d.command(&["-p", "--check-unit=0"]).args(args).arg(file).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().lines().next().unwrap().to_owned()
    };
    let run = |mode: &str, list: &str, args: &[&str]| {
        let input = d.dir.join("outputs");
        std::fs::write(&input, list).unwrap();
        d.command(&["-p", mode]).args(args).stdin(std::fs::File::open(input).unwrap()).output().unwrap()
    };
    let check = |mode: &str, list: &str, args: &[&str]| run(mode, list, args).status.success();
    let accepts = |list: &str, args: &[&str]| check("--check-unit=1", list, args);
    let pre = ["--check-inputs"];
    let main = ["--check-start", "-c", "main.conf", "-P"];
    let valid = collect(&main, OsStr::new("main.pid"));
    assert!(accepts(&valid, &pre));
    for file in ["bird.conf", "alias", "future.part"] {
        assert!(!accepts(&collect(&main, OsStr::new(file)), &pre), "{file}");
    }
    assert!(!accepts(&collect(&main, OsStr::from_bytes(b"\xff.part")), &pre));
    let debug = collect(&["--check-inputs", "-D"], OsStr::new("main.conf"));
    assert!(!accepts(&debug, &main[..3]));
    for bad in ["", "@2 f:1:2", "@1 f:bad", "@1 s:1:2:xx", "@1 f:1:2:00", "@0\n@0"] {
        assert!(!accepts(bad, &pre), "{bad:?}");
    }
    let retained = |list: &str| {
        let mode = format!("--check-unit=retained:{}", list.lines().count());
        check(&mode, list, &["--check-start", "-s", "live.ctl", "-P", "unused"])
    };
    assert!(retained(&valid));
    for file in ["bird.conf", "alias", "future.part"] {
        assert!(!retained(&collect(&main, OsStr::new(file))), "{file}");
    }
    // The retained listener is occupied. Its hypothetical PID file isn't.
    std::fs::write(d.dir.join("main.conf"), format!("{CONFIG}cli \"./live.ctl\";")).unwrap();
    assert!(!retained(&collect(&main, OsStr::new("main.pid"))));
    std::fs::write(d.dir.join("main.conf"), format!("{CONFIG}cli \"unused\";")).unwrap();
    assert!(retained(&collect(&main, OsStr::new("main.pid"))));
    let debug = collect(&["--check-inputs", "-D"], OsStr::new("unused"));
    assert!(retained(&format!("{valid}\n{debug}")));
    let shared = |file: &str| {
        let args = ["--check-start", "-c", "main.conf", "-u", "0", "-g", "0", "-D", file];
        let start = collect(&args[..8], OsStr::new(file));
        let debug = collect(&["--check-inputs", "-D"], OsStr::new("./debug"));
        check("--check-unit=2", &format!("{start}\n{debug}"), &args)
    };
    // Two -D options use the same service user, as does the log with -u 0.
    assert!(shared("debug"));
    assert!(shared("log"));
    assert!(!d.dir.join("debug").exists());
    assert!(!d.dir.join("log").exists());
    std::fs::write(d.dir.join("log"), "keep").unwrap();
    assert!(shared("log"));

    // Only the main command opens configured outputs. Each ExecStartPre can
    // already have appended debug messages, even with no change of UID.
    let first = collect(&["--check-inputs", "-D"], OsStr::new("independent"));
    let with_debug = |config: &str, file: &str| {
        std::fs::write(d.dir.join("main.conf"), format!("{CONFIG}{config}")).unwrap();
        let start = collect(&main, OsStr::new("pid"));
        let debug = collect(&["--check-inputs", "-D"], OsStr::new(file));
        let out = run("--check-unit=3", &format!("{start}\n{first}\n{debug}"), &main[..3]);
        if out.status.success() {
            assert_eq!(String::from_utf8(out.stdout).unwrap().lines().next().unwrap(), start);
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("Conflicting outputs"), "{err}");
        }
        out.status.success()
    };
    let fixed = r#"log fixed "ring" 16384 all;"#;
    assert!(with_debug(fixed, "independent"));
    assert!(with_debug(fixed, "log"));
    assert!(with_debug(r#"mrtdump "ring"; mrtdump "last";"#, "ring"));
    assert!(!with_debug(fixed, "./ring"));
    assert!(!with_debug(r#"mrtdump "ring";"#, "ring"));
    assert!(!d.dir.join("ring").exists());
    std::fs::write(d.dir.join("ring"), []).unwrap();
    std::fs::hard_link(d.dir.join("ring"), d.dir.join("debug")).unwrap();
    assert!(!with_debug(fixed, "debug"));
    assert!(with_debug(r#"log "ring" all;"#, "debug"));
    assert_eq!(d.dir.join("ring").metadata().unwrap().len(), 0);

    std::os::unix::fs::symlink(".", d.dir.join("via")).unwrap();
    std::os::unix::fs::symlink(".", d.dir.join("other")).unwrap();
    d.configure("router id 192.0.2.1; protocol device {}\ninclude \"via/*.part\";\n");
    let rotating = |backup: &str| {
        let config = format!("{CONFIG}log \"rotating\" 16384 \"{backup}\" all;");
        std::fs::write(d.dir.join("main.conf"), config).unwrap();
        collect(&main, OsStr::new("main.pid"))
    };
    let list = rotating("via");
    let unrelated = rotating("other");
    assert!(!accepts(&list, &pre) && !retained(&list));
    assert!(accepts(&unrelated, &pre) && retained(&unrelated));

    // The retained primary listener still depends on its directory. Its hypothetical PID does not.
    d.configure(CONFIG);
    let via = |socket: &str, pid: &str| {
        check("--check-unit=retained:1", &list, &["--check-start", "-s", socket, "-P", pid])
    };
    assert!(!via("via/live.ctl", "unused"));
    assert!(via("live.ctl", "via/unused"));
    assert_eq!(d.read("log"), "keep");
    assert_eq!(d.read("alias"), "# keep\n");
    assert!(!d.dir.join("future.part").exists());
}

#[test]
fn check_start_protects_configuration_inputs() {
    let d = Daemon::new("check-inputs");
    let base = "router id 192.0.2.1; protocol device {}\ninclude \"*.part\";\n";
    d.configure(base);
    let include = d.dir.join("one.part");
    let original = "# original\n".repeat(400);
    std::fs::write(&include, &original).unwrap();
    std::fs::hard_link(&include, d.dir.join("alias")).unwrap();
    std::os::unix::fs::symlink("one.part", d.dir.join("link")).unwrap();
    let reject = |args: &[&str]| {
        let (ok, err) = d.run(args);
        assert!(!ok && err.contains("also an output"), "{args:?} {err}");
        assert_eq!(d.read("one.part"), original);
    };
    reject(&["--check-start", "-P", "bird.conf"]);
    reject(&["--check-start", "-P", "alias"]);
    reject(&["--check-start", "-D", "link"]);
    assert_eq!(d.read("bird.conf"), base);

    for output in [
        "log \"one.part\" all;",
        "log fixed \"alias\" 16384 all;",
        "mrtdump \"link\";",
        "log \"out\" 16384 \"./one.part\" all;",
    ] {
        d.configure(&format!("{base}{output}\n"));
        assert!(d.run(&["-p"]).0);
        reject(&["--check-start"]);
    }
    d.configure(&format!("{base}include \"link\";\nlog \"out\" 16384 \"link\" all;"));
    reject(&["--check-start"]);
    for backup in ["./bird.ctl", "other"] {
        d.configure(&format!("{base}cli \"other\"; log \"out\" 16384 \"{backup}\" all;"));
        assert!(!d.run(&["--check-start"]).0);
    }
    for backup in ["out.old", "link"] {
        d.configure(&format!("{base}log \"out\" 16384 \"{backup}\" all;"));
        assert!(d.run(&["--check-start"]).0);
    }
    d.configure(&format!("{base}cli \"./bird.ctl\"; cli \"other\"; cli \"./other\";\n"));
    assert!(d.run(&["--check-start"]).0);
}

#[test]
fn check_start_rejects_outputs_that_would_become_inputs() {
    let d = Daemon::new("check-new-input");
    let base = "router id 192.0.2.1; protocol device {}\ninclude \"parts/*.part\";\n";
    d.configure(base);
    let parts = d.dir.join("parts");
    std::fs::create_dir(&parts).unwrap();
    std::fs::write(parts.join("first.part"), "# existing\n").unwrap();
    std::fs::create_dir(d.dir.join("other")).unwrap();
    std::os::unix::fs::symlink("parts", d.dir.join("via")).unwrap();
    let reject = |args: &[&str]| {
        let (ok, err) = d.run(args);
        assert!(!ok && err.contains("include pattern"), "{args:?} {err}");
        assert_eq!(std::fs::read_dir(&parts).unwrap().count(), 1);
    };
    reject(&["--check-start", "-s", "parts/control.part"]);
    reject(&["--check-start", "-P", "via/pid.part"]);
    reject(&["--check-start", "-D", "parts/debug.part"]);
    for output in [
        "cli \"via/second.part\";",
        "log \"parts/log.part\" all;",
        "log fixed \"via/ring.part\" 16384 all;",
        "log \"full\" 16384 \"via/backup.part\" all;",
        "mrtdump \"parts/dump.part\"; mrtdump \"final\";",
    ] {
        d.configure(&format!("{base}{output}\n"));
        assert!(d.run(&["-p"]).0);
        reject(&["--check-start"]);
    }
    d.configure(base);
    for name in ["parts/.hidden.part", "parts/other.log", "other/control.part"] {
        assert!(d.run(&["--check-start", "-s", name]).0);
    }

    // The first include can match no files. Directory components also accept wildcards.
    d.configure("include \"p[ab]rts/ctl?\";\nrouter id 192.0.2.1; protocol device {}\n");
    reject(&["--check-start", "-s", "via/ctl1"]);
    assert!(d.run(&["--check-start", "-s", "via/ctl11"]).0);
    d.configure("include \"p*/named\";\nrouter id 192.0.2.1; protocol device {}\n");
    reject(&["--check-start", "-D", "parts/named"]);

    std::fs::create_dir(parts.join("old.part")).unwrap();
    std::os::unix::fs::symlink("old.part", parts.join("link.part")).unwrap();
    d.configure(&format!("{base}log \"full\" 16384 \"parts/old.part\" all;"));
    assert!(d.run(&["--check-start"]).0);
    d.configure(&format!("{base}log \"full\" 16384 \"parts/link.part\" all;"));
    let (ok, err) = d.run(&["--check-start"]);
    assert!(!ok && err.contains("include pattern"), "{err}");
    assert!(!d.dir.join("full").exists());
}

bird_core::sys::netns_tests! {
    fn session_and_shutdown() {
        let mut d = Daemon::new("session");
        d.start(&[]);
        let mode = std::fs::metadata(d.dir.join("bird.ctl")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
        assert_eq!(d.read("pid"), format!("{}\n", d.child.as_ref().unwrap().id()));
        let (ok, err) = d.run(&["-f"]);
        assert_eq!((ok, &*err), (false, "bird: I found another BIRD running.\n"));

        let mut c = d.connect();
        let status = c.cmd("show status");
        assert!(status.contains("1011-Router ID is 10.0.0.1\n"), "{status}");
        assert!(status.ends_with("0013 Daemon is up and running\n"), "{status}");
        let mut other = d.connect();
        assert_eq!(other.cmd("restrict"), "0016 Access restricted\n");
        assert_eq!(other.cmd("down"), "8007 Access denied\n");

        // All commands are executed also when the client closes its side.
        let mut raw = UnixStream::connect(d.dir.join("bird.ctl")).unwrap();
        raw.write_all(b"show protocols\nshow status\n").unwrap();
        raw.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = String::new();
        raw.read_to_string(&mut out).unwrap();
        assert!(out.contains("direct1") && out.ends_with("0013 Daemon is up and running\n"), "{out}");

        assert_eq!(c.cmd("down"), "0007 Shutdown requested\n");
        assert_eq!(c.line(), "", "end of file");
        assert_eq!(d.wait(), Some(0));
        assert!(d.log().ends_with("<FATAL> Shutdown completed\n"), "{}", d.log());
        for f in ["pid", "bird.ctl"] {
            assert!(!d.dir.join(f).exists(), "{f}");
        }
    }

    fn signals() {
        let mut d = Daemon::new("signals");
        d.start(&[]);
        d.configure(&CONFIG.replace("10.0.0.1", "10.0.0.2"));
        d.signal("-HUP");
        wait_for("reconfiguration", || d.log().contains("<INFO> Reconfigured\n"));
        assert!(d.log().contains("<INFO> Reconfiguration requested by SIGHUP\n"));
        assert!(d.connect().cmd("show status").contains("Router ID is 10.0.0.2\n"));

        // An error changes nothing.
        d.configure("router id 10.0.0.3; nonsense;");
        d.signal("-HUP");
        wait_for("error", || d.log().contains("<ERR> bird.conf:1:"));
        assert!(d.connect().cmd("show status").contains("Router ID is 10.0.0.2\n"));

        d.signal("-USR1");
        wait_for("dump", || d.log().contains("<INFO> Dumped "));
        let dump = d.read("bird.dump");
        assert!(dump.starts_with("ASYNC STATE DUMP\nOpen sockets:\n"), "{dump}");
        assert_eq!(std::fs::metadata(d.dir.join("bird.dump")).unwrap().permissions().mode() & 0o777, 0o400);
        // The next one has another name.
        d.signal("-USR1");
        wait_for("dump", || d.log().matches("<INFO> Dumped ").count() == 2);
        assert_eq!(d.read("bird.dump"), dump);
        let mut names = std::fs::read_dir(&d.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap());
        assert!(names.any(|n| n.starts_with("bird.dump.2")));

        d.signal("-TERM");
        assert_eq!(d.wait(), Some(0));
        assert!(!d.dir.join("pid").exists());
    }

    fn logs_can_be_rotated_by_others() {
        let mut d = Daemon::new("logs");
        d.start(&[]);
        std::fs::rename(d.dir.join("log"), d.dir.join("log.1")).unwrap();
        d.signal("-HUP");
        wait_for("new log", || d.log().contains("<INFO> Reconfigured\n"));
        assert!(!d.log().contains("Started") && d.read("log.1").contains("Started"));

        d.configure(&CONFIG.replace("log \"log\"", "log fixed \"ring\" 16384"));
        for _ in 0..200 {
            d.connect().cmd("configure");
        }
        let ring = d.read("ring");
        assert_eq!(ring.len(), 16384);
        assert_eq!(ring.matches("end of log, older messages follow").count(), 1);
    }

    fn configured_sockets_and_undo() {
        let mut d = Daemon::new("sockets");
        d.start(&[]);
        let extra = d.dir.join("extra");
        d.configure(&format!("{CONFIG} cli \"extra\" {{ restrict; }};"));
        let mut c = d.connect();
        let reply = c.cmd("configure timeout 1");
        assert!(reply.contains("0022-Undo scheduled in 1 s\n"), "{reply}");
        let mut e = Client::new(&extra);
        assert_eq!(e.cmd("configure"), "8007 Access denied\n");
        // Nobody confirms it.
        assert_eq!(c.line(), "+Config timeout expired, starting undo\n");
        wait_for("undo", || !extra.exists());
        // A session outlives its socket.
        assert!(e.cmd("show status").ends_with("Daemon is up and running\n"));
    }

    fn remote_log_has_the_configured_name() {
        assert!(Command::new("ip").args(["link", "set", "lo", "up"]).status().unwrap().success());
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let port = server.local_addr().unwrap().port();
        let mut d = Daemon::new("remote");
        let config = |name| CONFIG.replace("router id", &format!("log udp 127.0.0.1 port {port} all; hostname \"{name}\"; router id"));
        d.configure(&config("first"));
        d.start(&[]);
        d.configure(&config("second"));
        assert!(d.connect().cmd("configure").ends_with("Reconfigured\n"));
        for text in [" first bird: Started\n", " second bird: Reconfigured\n"] {
            let mut buf = [0; 1000];
            let mut line = String::new();
            while !line.ends_with(text) {
                let n = server.recv(&mut buf).unwrap_or_else(|_| panic!("no {text} after {line}"));
                line = String::from_utf8_lossy(&buf[..n]).into_owned();
            }
        }
    }

    /// Texts and names of files are octets, whatever encoding they have.
    fn configuration_in_another_encoding() {
        let mut d = Daemon::new("encoding");
        let latin1 = |s: &str| s.chars().map(|c| c as u8).collect::<Vec<u8>>();
        let text = "log \"log\" all; log \"jour\u{e9}\" all; router id 1.1.1.1;
            protocol device { description \"caf\u{e9}\"; }";
        std::fs::write(d.dir.join("bird.conf"), latin1(text)).unwrap();
        d.start(&[]);
        assert!(d.dir.join(OsStr::from_bytes(b"jour\xe9")).exists());
        let mut c = d.connect();
        c.0.get_mut().write_all(&latin1("disable device1 \"\u{e9}t\u{e9}\"\nshow protocols all\ndump protocols \"\u{e9}\"\ndown\n")).unwrap();
        let mut reply = vec![];
        c.0.read_to_end(&mut reply).unwrap();
        for part in ["  Description:    caf\u{e9}\n", "  Message:        \u{e9}t\u{e9}\n"] {
            let part = latin1(part);
            assert!(reply.windows(part.len()).any(|w| w == part), "{}", String::from_utf8_lossy(&reply));
        }
        assert_eq!(d.wait(), Some(0));
        let dump = std::fs::read(d.dir.join(OsStr::from_bytes(b"\xe9"))).unwrap();
        assert!(dump.windows(7).any(|w| w == b"device1"), "{}", String::from_utf8_lossy(&dump));
    }

    fn background() {
        let d = Daemon::new("background");
        let (ok, err) = d.run(&[]);
        assert_eq!((ok, &*err), (true, ""));
        wait_for("start", || d.log().contains("<INFO> Started\n"));
        let pid = d.read("pid").trim().to_owned();
        for fd in 0..3 {
            let target = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).unwrap();
            assert_eq!(target, Path::new("/dev/null"));
        }
        d.signal("-TERM");
        wait_for("end", || !d.dir.join("pid").exists() && d.log().ends_with("Shutdown completed\n"));
    }

    fn huge_pages_are_disabled() {
        let mut d = Daemon::new("huge-pages");
        d.start(&[]);
        let status = std::fs::read_to_string(format!("/proc/{}/status", d.read("pid").trim())).unwrap();
        // Older kernels do not have the line.
        if let Some(value) = status.lines().find_map(|l| l.strip_prefix("THP_enabled:")) {
            assert_eq!(value.trim(), "0");
        }
    }

    fn lack_of_memory_is_logged() {
        let mut d = Daemon::new("memory");
        let mut c = Command::new("sh");
        c.args(["-c", "ulimit -d 40000; exec \"$0\" -f -l", env!("CARGO_BIN_EXE_bird")]).current_dir(&d.dir);
        d.child = Some(c.stderr(Stdio::null()).spawn().unwrap());
        wait_for("start", || d.log().contains("<INFO> Started\n"));
        let routes: String = (0..200_000).map(|i| format!("route {}/32 blackhole;\n", Ipv4Addr::from(i + (10 << 24)))).collect();
        d.configure(&format!("{CONFIG} protocol static {{ ipv4; {routes} }}"));
        // The reply does not come.
        d.connect().0.get_mut().write_all(b"configure\n").unwrap();
        assert_eq!(d.wait(), Some(1));
        assert!(d.log().ends_with("<FATAL> Unable to allocate memory\n"), "{}", d.log());
    }

    /// Everything which the parser of the original accepts, with its 10000 places on the
    /// stack. An optimized build needs less of the native stack than this one, where the
    /// deepest cases are omitted.
    fn deep_nesting() {
        let d = Daemon::new("nesting");
        let cases = [
            ("define x = ", "(", "1", ")", ";", 8000),
            ("define x = ", "(1 + ", "1", ")", ";", 3331),
            ("define x = ", "add(", "-empty-", ", (1,1))", ";", 4993),
            ("define x = ", "!(", "true", ")", ";", 4996),
            ("function f(int a) -> int { return ", "a * (", "a", ")", "; }", 3331),
            ("function f(int a) -> int { ", "{", "a = 1;", "}", " return a; }", 4992),
            ("function f(int a) -> int { ", "if a = 1 then ", "a = 2;", "", " return a; }", 3328),
            ("function f(int a) -> int { ", "case a { 1: ", "a = 2;", "}", " return a; }", 1426),
        ];
        for (start, open, middle, close, end, depth) in cases {
            let text = [start, &open.repeat(depth), middle, &close.repeat(depth), end].concat();
            d.configure(&format!("{text}\nprotocol device {{}}"));
            assert_eq!(d.run(&["-p"]), (true, String::new()), "{open} {depth}");
        }
        // Too much is an error, not a crash.
        d.configure(&format!("define x = {};", "(".repeat(1_000_000)));
        let (ok, err) = d.run(&["-p"]);
        assert!(!ok && err.contains("nested too deep"), "{err}");
    }

    /// Names from `/etc/iproute2` are constants, wrong ones are an error at the beginning.
    fn names_of_iproute2() {
        let d = Daemon::new("iproute2");
        let run = |tables: &str, config: &str| {
            d.configure(&format!("{config}\nprotocol device {{}}"));
            let script = "mount -t tmpfs tmpfs /etc && mkdir /etc/iproute2 && printf \"$1\" > /etc/iproute2/rt_tables && exec \"$0\" -p -c bird.conf";
            let mut c = Command::new("unshare");
            c.current_dir(&d.dir).args(["-m", "sh", "-c", script, env!("CARGO_BIN_EXE_bird"), tables]);
            String::from_utf8(c.output().unwrap().stderr).unwrap()
        };
        let tables = "# comment\\n254 main # the main one\\n0x10 my-table more\\n4294967295 max";
        assert_eq!(run(tables, "define a = ipt_main + ipt_my_table; define b = [ipt_max];"), "");
        assert_eq!(
            run("7 a\\n8 a", "define a = 1;"),
            "bird: bird.conf:1:1 Error reading value for ipt_a from /etc/iproute2/rt_tables:2: already defined\n"
        );
    }

    fn startup_errors() {
        let d = Daemon::new("errors");
        assert_eq!(d.run(&["-p"]), (true, String::new()));
        // Testing of the configuration leaves nothing behind.
        assert!(!d.dir.join("pid").exists() && !d.dir.join("log").exists());
        let fails = |args: &[&str], text: &str| assert_eq!(d.run(args), (false, text.to_owned()));
        fails(
            &["-c", "missing"],
            "bird: Unable to open configuration file missing: No such file or directory\n",
        );
        fails(&["-u", "nosuchuser"], "bird: Cannot find user 'nosuchuser'\n");
        fails(&["-g", "nosuchgroup"], "bird: Cannot find group 'nosuchgroup'\n");
        let e = "bird: Cannot create control socket none/ctl: No such file or directory\n";
        fails(&["-s", "none/ctl"], &format!("{e}bird: Won't run without control socket\n"));
        fails(&["-P", "none/pid"], "bird: Cannot create PID file none/pid: No such file or directory\n");
        d.configure("router id 1.1.1.1;\nprotocol nothing {}");
        let (ok, err) = d.run(&["-p"]);
        assert!(!ok && err.starts_with("bird: bird.conf:2:10 "), "{err}");
    }
}

/// Files and sockets must not get numbers of standard descriptors, to which messages are written.
#[test]
fn closed_descriptors() {
    let mut d = Daemon::new("descriptors");
    let mut c = Command::new("sh");
    c.current_dir(&d.dir).args(["-c", "exec \"$0\" -l -P pid -f 0<&- 1>&- 2>&-", env!("CARGO_BIN_EXE_bird")]);
    d.child = Some(c.spawn().unwrap());
    wait_for("start", || d.log().contains("<INFO> Started\n"));
    let pid = d.read("pid");
    for fd in 0..3 {
        let file = std::fs::read_link(format!("/proc/{}/fd/{fd}", pid.trim())).unwrap();
        assert_eq!(file, Path::new("/dev/null"), "{fd}");
    }
    d.signal("-TERM");
    assert_eq!(d.wait(), Some(0));
}
