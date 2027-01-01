//! Tests of values which the parser stores. Accepted and rejected texts are
//! compared with the original in `crates/bird/tests/config`.

use super::*;
use crate::bfd::BfdOptions;
use crate::channel::{Limit, LimitAction};
use crate::damping::DampingConfig;
use crate::filter::{FilterRef, Val};
use crate::password::Password;
use crate::proto::{D_EVENTS, D_ROUTES, D_STATES};
use crate::table::RaMode;
use crate::testutil::DUMMY;
use bird_lib::mac::MacAlg;
use bird_lib::{IpAddr, NetAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

/// Options shared by more protocols.
#[derive(Clone, Default, Debug)]
struct Options {
    ifaces: Vec<IfacePatt>,
    passwords: Vec<Password>,
    bfd: BfdOptions,
    tos: Option<u8>,
}
static OPTIONS: ProtoClass = ProtoClass {
    template: "opts",
    start_keywords: &["opts"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(Options::default());
        Ok(())
    },
    parse_item: |p, cf| {
        // Options of a template replace those made by `parse_start`.
        let start = p.replaced_spec.as_ref().map(|s| (**s).as_any().downcast_ref::<Options>());
        assert!(start.is_none_or(|s| s.is_some_and(|s| s.ifaces.is_empty())));
        let o = cf.spec_mut::<Options>();
        if p.eat_kw("interface")? {
            o.ifaces.push(p.iface_patt(true)?);
        } else if p.eat_kw("bfd")? {
            p.bfd_options(&mut o.bfd)?;
        } else if p.eat_kw("tx")? {
            o.tos = p.tos()?;
        } else if p.at_password_list() {
            p.password_list(&mut o.passwords)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    },
    ..DUMMY
};

fn core() -> Core {
    Core::new(vec![&DUMMY, &OPTIONS])
}

/// Configuration given as text.
fn parse(text: &str) -> Result<Config, String> {
    core().config_parse_str("t.conf", text).map_err(|e| e.to_string())
}
/// The same with a protocol, so that it is complete.
fn parse_with_proto(text: &str) -> Config {
    parse(&format!("{text}\nprotocol dummy {{ }}")).unwrap()
}
fn constant(cf: &Config, name: &str) -> Val {
    cf.root_scope.find(name).and_then(|s| s.constant()).unwrap()
}

/// Directory which is removed at the end of a test.
struct Dir(PathBuf);
impl Dir {
    fn new() -> Dir {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let n = NUMBER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("bird-conf-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn superseded_interface_names_leave_no_slots() {
    let options: String = (0..256).map(|n| format!(r#"vrf "unused{n}";"#)).collect();
    let cf = parse(&format!(r#"protocol dummy {{ {options} vrf "red"; }}"#)).unwrap();
    assert_eq!(cf.iface_refs.len(), 1);
    assert_eq!(&*cf.iface_refs[0].upgrade().unwrap().name, "red");
}

#[test]
fn global_options() {
    let cf = parse_with_proto(
        "router id 1.2.3.4; hostname \"abc\"; define a = 5; watchdog timeout 1500 ms; watchdog warning 7 ms;
        graceful restart wait 60; debug latency on; debug latency limit 3 ms; debug commands 2;
        debug protocols { states, events }; debug channels { routes }; mrtdump protocols all;
        ipv4 table t4 { trie yes; gc threshold 5; gc period 7 s; };",
    );
    assert_eq!(cf.router_id.get(), 0x0102_0304);
    assert_eq!(cf.hostname.borrow().as_deref(), Some("abc"));
    // Alarms have a resolution of seconds.
    assert_eq!((cf.watchdog_timeout, cf.watchdog_warning), (Btime::secs(2), Btime::millis(7)));
    assert_eq!((cf.gr_wait, cf.cli_debug), (60, 2));
    assert_eq!((cf.latency_debug, cf.latency_limit), (true, Btime::millis(3)));
    let p = &cf.protos[0];
    assert_eq!((p.debug, p.mrtdump, &*p.name), (D_STATES | D_EVENTS, !0, "dummy1"));
    assert_eq!(cf.tables.iter().map(|t| &t.name[..]).collect::<Vec<_>>(), ["master4", "master6", "t4"]);
    let o = cf.tables[2].opts.borrow();
    assert_eq!((o.trie, o.gc_threshold, o.gc_period), (Some(true), 5, Btime::secs(7)));
    // The period depends on the number of tables, but it is at least 10 s.
    assert_eq!(cf.tables[0].opts.borrow().gc_period, Btime::secs(10));
}

/// The option holds for tables which are always there, too.
#[test]
fn debug_of_tables() {
    let cf = parse_with_proto("ipv4 table a; debug tables { routes, events }; ipv4 table b; ipv6 table master6 { debug off; };");
    let debug: Vec<_> = cf.tables.iter().map(|t| (&*t.name, t.opts.borrow().debug)).collect();
    let on = crate::proto::D_ROUTES | crate::proto::D_EVENTS;
    assert_eq!(debug, [("master4", on), ("master6", 0), ("a", 0), ("b", on)]);
}

#[test]
fn gc_period_of_many_tables() {
    let tables: String = (0..98).map(|i| format!("ipv4 table x{i};")).collect();
    let cf = parse_with_proto(&tables);
    assert_eq!(cf.tables[0].opts.borrow().gc_period, Btime::secs(40));
}

#[test]
fn time_formats() {
    let cf = parse_with_proto(
        "timeformat route iso long; timeformat protocol \"%T\" 3600 \"%F\"; timeformat log \"%F\";",
    );
    assert_eq!(cf.tf_route, TimeFormat::iso_long_s());
    assert_eq!(
        cf.tf_proto,
        TimeFormat { fmt1: "%T".into(), fmt2: Some("%F".into()), limit: Btime::secs(3600) }
    );
    assert_eq!((&cf.tf_log.fmt1[..], &cf.tf_log.fmt2), ("%F", &None));
    assert_eq!(cf.tf_base, TimeFormat::iso_long_ms());
}

#[test]
fn log_targets() {
    use crate::log::LogTarget;
    let dir = Dir::new();
    let file = dir.file("a");
    let target = |line: &str| {
        let text = format!("{line} all; protocol dummy {{}}").replace("FILE", &file);
        parse(&text).map(|c| c.logs[0].target.clone())
    };
    let plain =
        |limit, backup: &str| Ok(LogTarget::File { name: file.clone(), limit, backup: backup.to_owned() });
    assert_eq!(target("log \"FILE\""), plain(0, ""));
    assert_eq!(target("log \"FILE\" 16384 \"old\""), plain(16384, "old"));
    assert_eq!(
        target("log fixed \"FILE\" 20000"),
        Ok(LogTarget::FixedSize { name: file.clone(), limit: 20000 })
    );
    // It is not reserved, configurations may have such a constant.
    assert_eq!(target("define fixed = \"FILE\"; log fixed"), plain(0, ""));
    let low = "Log file size limit too low, must be at least 16384.";
    assert!(target("log fixed \"FILE\" 100").unwrap_err().contains(low));
    assert!(target("log \"FILE\" 100 \"old\"").unwrap_err().contains(low));
    let udp = |host: &str, addr: IpAddr, port| Ok(LogTarget::Udp { host: host.into(), addr, port });
    let addr = IpAddr::parse("127.0.0.1").unwrap();
    assert_eq!(target("log udp 127.0.0.1"), udp("", addr, 514));
    assert_eq!(target("log udp \"localhost\" port 5"), udp("localhost", IpAddr::NONE, 5));
}

#[test]
fn check_output_paths() {
    let dir = Dir::new();
    let mut core = core();
    let conf = dir.0.join("main.conf");
    let part = dir.0.join("part.conf");
    let ring = dir.0.join("ring");
    let first = dir.file("first.mrt");
    let last = dir.file("last.mrt");
    std::fs::write(&conf, "include \"part.conf\";\nprotocol dummy { disabled; }").unwrap();
    std::fs::write(&ring, "keep").unwrap();
    core.params.config_name = conf.clone();

    for path in [dir.file(""), dir.file("missing/log"), dir.file("ring/child")] {
        for output in [
            format!(r#"log "{path}" all;"#),
            format!(r#"log fixed "{path}" 16384 all;"#),
            format!(r#"mrtdump "{path}"; mrtdump "{last}";"#),
        ] {
            std::fs::write(&part, format!("\n{output}")).unwrap();
            let reply = core.cli_run("configure check");
            let err = core.config_parse_file(&conf).unwrap_err();
            assert!(reply.contains(&format!("8002 {err}")), "{reply} {err}");
            let (candidate, _) = core.config_parse_sources(&conf).unwrap();
            assert_eq!(candidate.check_output_files().unwrap_err(), err);
            assert_eq!(err.file, dir.file("part.conf"));
            assert_eq!(err.line, 2);
            assert!(err.msg.contains(&path), "{err}");
            assert!(!Path::new(&last).exists());
        }
    }

    let outputs =
        format!(r#"log fixed "{}" 16384 all; mrtdump "{first}"; mrtdump "{last}";"#, ring.display());
    std::fs::write(&part, &outputs).unwrap();
    // A short nonempty file cannot hold a ring. Checking it must leave its bytes alone.
    assert!(core.cli_run("configure check").contains("8002"));
    assert_eq!(std::fs::read(&ring).unwrap(), b"keep");
    std::fs::write(&ring, []).unwrap();
    assert!(core.cli_run("configure check").contains("0020 Configuration OK"));
    let contents = [b'x'; 4096];
    std::fs::write(&ring, contents).unwrap();
    let (cf, _) = core.config_parse_sources(&conf).unwrap();
    assert_eq!(cf.outputs[1].target, OutputTarget::Mrt(first.as_str().into()));
    assert_eq!(cf.mrtdump_file.as_deref(), Some(last.as_str()));
    cf.check_output_files().unwrap();
    assert_eq!(std::fs::read(&ring).unwrap(), contents);
    assert!(!Path::new(&first).exists() && !Path::new(&last).exists());
    // Reading a candidate also checks every declaration without opening it.
    let cf = core.config_read_file(&conf).unwrap();
    assert_eq!(cf.mrtdump_file.as_deref(), Some(last.as_str()));
    assert!(!Path::new(&first).exists() && !Path::new(&last).exists());

    // A device is usable for append, but cannot store a fixed-size log.
    std::fs::write(&part, r#"log "/dev/null" all;"#).unwrap();
    assert!(core.cli_run("configure check").contains("0020 Configuration OK"));
    std::fs::write(&part, r#"log fixed "/dev/null" 16384 all;"#).unwrap();
    let reply = core.cli_run("configure check");
    let err = core.config_parse_file(&conf).unwrap_err();
    assert!(reply.contains(&format!("8002 {err}")), "{reply} {err}");
    assert_eq!(err.file, dir.file("part.conf"));
    core.params.parse_only = true;
    core.config_parse_file(&conf).unwrap();
    let (candidate, _) = core.config_parse_sources(&conf).unwrap();
    assert_eq!(candidate.check_output_files().unwrap_err(), err);
}

#[test]
fn output_declarations() {
    use std::os::fd::AsRawFd;
    use OutputTarget::{Cli, Log, Mrt};
    let dir = Dir::new();
    let main = dir.file("main.conf");
    let part = dir.file("part.conf");
    let plain = dir.file("plain");
    let ring = dir.file("ring");
    let first = dir.file("first");
    let last = dir.file("last");
    // Keep the control path short even with a long TMPDIR.
    let directory = std::fs::File::open(&dir.0).unwrap();
    let ctl = format!("/proc/self/fd/{}/ctl", directory.as_raw_fd());
    let text = format!(
        "define dump_path = \"{last}\";\nlog stderr all;\ninclude \"part.conf\";\n\
         mrtdump dump_path;\nprotocol dummy {{}}"
    );
    let include = format!(
        "log \"{plain}\" all;\nmrtdump dump_path;\ncli \"{ctl}\" {{\n restrict;\n}};\n\
         mrtdump \"{first}\";\nlog fixed \"{ring}\" 16384 all;"
    );
    std::fs::write(&part, include).unwrap();
    let mut core = core();
    core.params.parse_only = true;
    let cf = core.config_parse_str(&main, &text).unwrap();
    let mrt = || Mrt(last.as_str().into());
    let expected = [
        (Log(0), &main, 2),
        (Log(1), &part, 1),
        (mrt(), &part, 2),
        (Cli(0), &part, 3),
        (Mrt(first.as_str().into()), &part, 6),
        (Log(2), &part, 7),
        (mrt(), &main, 4),
    ];
    assert_eq!(cf.outputs.len(), expected.len());
    for (output, (target, file, line)) in cf.outputs.iter().zip(expected) {
        assert_eq!(output.target, target);
        let e = output.error("failed");
        assert_eq!((&e.file, e.line), (file, line));
    }
    assert!(cf.cli[0].restricted);
    assert_eq!(cf.output_error(&mrt(), "failed").line, 4);
    assert_eq!(cf.output_error(&Cli(0), "failed").line, 3);
    cf.check_output_files().unwrap();
    for path in [&plain, &ring, &first, &last, &ctl] {
        assert!(!Path::new(path).exists());
    }
    // An occupied name can be rejected without opening a listener. Keep
    // the location of the name in the include, even with a multiline block.
    std::fs::write(&main, &text).unwrap();
    core.params.config_name = PathBuf::from(&main);
    std::fs::write(&ctl, "keep").unwrap();
    core.config_parse_file(Path::new(&main)).unwrap(); // -p
    core.params.parse_only = false;
    let conflict = cf.check_output_files().unwrap_err();
    assert_eq!((&conflict.file, conflict.line), (&part, 3));
    assert!(conflict.msg.contains(&ctl));
    let reply = core.cli_run("configure check");
    assert!(reply.contains(&format!("8002 {conflict}")), "{reply}");
    assert_eq!(std::fs::read(&ctl).unwrap(), b"keep");
    std::fs::remove_file(&ctl).unwrap();
    assert!(core.cli_run("configure check").contains("0020 Configuration OK"));

    // While waiting for commit the source changes and a superseded output becomes invalid.
    std::fs::write(&part, "").unwrap();
    std::fs::create_dir(&first).unwrap();
    let error = cf.check_output_files().unwrap_err();
    assert_eq!((error.file, error.line), (part, 6));
    assert!(error.msg.contains(&first));

    // Shutdown keeps the active targets without requesting any files again.
    let shutdown = cf.for_shutdown(false);
    shutdown.check_output_files().unwrap();
    assert_eq!(shutdown.output_error(&Log(1), "failed").to_string(), "failed");
}

#[test]
fn output_declarations_require_their_targets() {
    for (statement, error) in [
        ("log stderr all;", "test.conf:2:5 Missing log target"),
        (r#"cli "ctl";"#, "test.conf:2:9 Missing CLI target"),
    ] {
        let mut core = core();
        core.params.parse_only = true;
        let text = format!("router id 1;\n{statement}\nprotocol dummy {{ disabled; }}");
        let mut cf = core.config_parse_str("test.conf", &text).unwrap();
        cf.logs.clear();
        cf.cli.clear();
        assert_eq!(cf.check_output_files().unwrap_err().to_string(), error);
        assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Rejected);
        assert_eq!(core.config_generation(), 0);
    }
}

#[test]
fn output_declarations_optional_for_manual_config() {
    let mut core = Core::new(vec![]);
    let mut cf = Config::new("manual", core.now(), Scope::root());
    cf.router_id.set(1);
    cf.logs.push(LogConfig { target: crate::log::LogTarget::Stderr, mask: !0, terminal: false });
    cf.cli.push(CliConfig { name: "ctl".into(), restricted: false, uid: 0, gid: 0, mode: 0o660 });
    assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
}

#[test]
fn literals() {
    let cf = parse_with_proto(
        "define i = 0x1F; define t = \"a\\b\"; define q = 1.2.3.4; define b = 01:23:45:67:89:ab:cd:ef:01:02:03:04:05:06:07:08;
        define h = hex:01:02:03; define 'an-odd.name' = 7;",
    );
    assert!(matches!(constant(&cf, "i"), Val::Int(31)));
    // There are no escape sequences.
    assert!(matches!(constant(&cf, "t"), Val::String(s) if &*s == "a\\b"));
    assert!(matches!(constant(&cf, "q"), Val::Ip(a) if a.to_string() == "1.2.3.4"));
    assert!(
        matches!(constant(&cf, "b"), Val::Bytestring(b) if b[..] == [1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 1, 2, 3, 4, 5, 6, 7, 8])
    );
    assert!(matches!(constant(&cf, "h"), Val::Bytestring(b) if b[..] == [1, 2, 3]));
    assert!(matches!(constant(&cf, "an-odd.name"), Val::Int(7)));
}

#[test]
fn igp_tables_before_publication() {
    let mut c = core();
    let cf = c.config_parse_str("test", "ipv4 table alpha; ipv4 table beta; protocol dummy {}").unwrap();
    let lists = "beta, master6, alpha; alpha, beta, alpha;";
    let mut p = Parser::new(&mut c, cf, Lexer::new("test", lists.as_bytes().into(), false)).unwrap();
    let mut igp = IgpTables::default();
    igp.parse(&mut p, "wrong family").unwrap();
    assert_eq!(igp.ip4.iter().map(|t| &*t.name).collect::<Vec<_>>(), ["beta", "alpha"]);
    assert_eq!(igp.ip6[0].name, "master6");
    assert!(igp.ip4.iter().all(|t| t.table.get().is_none()));
    p.expect(";").unwrap();
    assert_eq!(igp.parse(&mut p, "wrong family").unwrap_err().msg, "IGP table alpha is given twice");
}

#[test]
fn channels() {
    let cf = parse(
        "ipv4 table t; filter f { accept; }
        protocol dummy { ipv4 { table t; preference 7; import filter f; export where true; import limit 5;
          receive limit 6 action warn; export limit 7 action block; import keep filtered; rpki reload no;
          debug { routes }; }; ipv6; }",
    )
    .unwrap();
    let [c4, c6] = &cf.protos[0].channels[..] else { panic!("two channels") };
    assert_eq!((&c4.name[..], &c4.table.as_ref().unwrap().name[..], c4.preference), ("ipv4", "t", 7));
    assert_eq!((&c4.in_filter.name()[..], &c4.out_filter.name()[..]), ("f", "(unnamed)"));
    let limit = |l: &Limit| (l.limit, l.action);
    assert_eq!(limit(&c4.in_limit), (5, LimitAction::Disable));
    assert_eq!(limit(&c4.rx_limit), (6, LimitAction::Warn));
    assert_eq!(limit(&c4.out_limit), (7, LimitAction::Block));
    assert_eq!((c4.in_keep_filtered, c4.rpki_reload, c4.debug), (true, false, D_ROUTES));
    assert_eq!((&c6.name[..], &c6.table.as_ref().unwrap().name[..], c6.preference), ("ipv6", "master6", 100));
    assert!(matches!((&c6.in_filter, &c6.out_filter), (FilterRef::Accept, FilterRef::Reject)));
    assert_eq!((c6.in_limit.action, c6.rpki_reload, c6.ra_mode), (LimitAction::None, true, RaMode::Optimal));
}

#[test]
fn templates() {
    let cf = parse(
        "template dummy base { description \"text\"; debug all; ipv4 { preference 7; import limit 5; }; ipv6 { preference 8; }; }
        template dummy middle from base { ipv4 { export all; }; }
        protocol dummy a from middle { debug off; ipv4 { preference 9; }; }
        protocol dummy from base { }",
    )
    .unwrap();
    let [a, b] = &cf.protos[..] else { panic!("templates are not protocols") };
    assert_eq!((&*a.name, a.dsc.as_deref(), a.debug, a.is_template), ("a", Some("text"), 0, false));
    assert_eq!((&*b.name, b.dsc.as_deref(), b.debug), ("dummy1", Some("text"), !0));
    let [c4, c6] = &a.channels[..] else { panic!("two channels") };
    assert_eq!((c4.preference, c4.in_limit.limit, c6.preference), (9, 5, 8));
    assert!(matches!(c4.out_filter, FilterRef::Accept));
    // The template is not changed by its users.
    assert_eq!(b.channels[0].preference, 7);
    assert!(matches!(b.channels[0].out_filter, FilterRef::Reject));

    let cf = parse_with_proto("template opts t { interface \"a\"; } protocol opts from t { interface \"b\"; }");
    assert_eq!(cf.protos[0].spec::<Options>().ifaces.len(), 2);
}

#[test]
fn damping() {
    let channel = |options: &str| {
        let cf = parse(&format!("protocol dummy {{ ipv4 {{ {options} }}; }}"))?;
        Ok::<_, String>(cf.protos[0].channels[0].damping.as_deref().cloned())
    };
    let default = DampingConfig::default();
    assert_eq!(channel(""), Ok(None));
    assert_eq!(channel("import damping;"), Ok(Some(default.clone())));
    assert_eq!(channel("import damping on;"), Ok(Some(default.clone())));
    assert_eq!(channel("import damping; import damping off;"), Ok(None));
    assert_eq!(
        channel("import damping { half life 60; reuse 500; suppress 1500; max suppress time 120000 ms; };"),
        Ok(Some(DampingConfig {
            half_life: Btime::secs(60),
            reuse: 500,
            suppress: 1500,
            max_suppress_time: Btime::secs(120),
            ..default
        }))
    );
    assert!(channel("import damping { reuse 5000; suppress 2000; };").is_err());
    assert!(channel("import damping { foo; };").is_err());
    let cf = parse(
        "template dummy t { ipv4 { import damping; }; } protocol dummy from t { }
        protocol dummy from t { ipv4 { import damping no; }; }",
    )
    .unwrap();
    let damped: Vec<_> = cf.protos.iter().map(|p| p.channels[0].damping.is_some()).collect();
    assert_eq!(damped, [true, false]);
}

#[test]
fn damping_words_are_free() {
    // Words of the new syntax may be names in existing configurations.
    let cf = parse(
        "define damping = 5; define half = 6; define reuse = 7; define damped = 8;
        protocol dummy { ipv4 { preference half; }; }",
    )
    .unwrap();
    assert_eq!(cf.protos[0].channels[0].preference, 6);
}

fn options(text: &str) -> Options {
    let cf = parse(&format!("protocol opts {{ {text} }}")).unwrap();
    cf.protos[0].spec::<Options>().clone()
}

#[test]
fn passwords() {
    let time = |s: &str| bird_lib::time::parse_time(s).unwrap();
    let l = options(
        "password \"a\"; password \"b\" { id 7; }; passwords { password \"c\"; key \"d\" { algorithm hmac sha256; }; };
        password \"e\" { from \"2020-01-01\"; to \"2021-01-01\"; generate to \"2020-07-01\"; };",
    )
    .passwords;
    let key = |p: &Password| String::from_utf8(p.key.to_vec()).unwrap();
    let ids: Vec<_> = l.iter().map(|p| (key(p), p.id)).collect();
    assert_eq!(ids, [("a", 1), ("b", 7), ("c", 3), ("d", 4), ("e", 5)].map(|(k, i)| (k.to_string(), i)));
    assert_eq!((l[2].alg, l[3].alg), (None, Some(MacAlg::HmacSha256)));
    let e = &l[4];
    assert_eq!((e.accept_from, e.accept_to), (time("2020-01-01"), time("2021-01-01")));
    assert_eq!(e.generate_from, time("2020-01-01"));
}

#[test]
fn password_ids_over_the_range() {
    let list = |n: usize, last: &str| {
        let items = "password \"a\"; ".repeat(n - 1);
        let text = format!("protocol opts {{ {items} password \"a\" {last}; }}");
        let (cf, log) = crate::log::log_capture(|| parse(&text));
        cf.unwrap();
        log.len()
    };
    // The original accepts them, although only some bits of the number are used.
    assert_eq!((list(255, ""), list(256, "")), (0, 1));
    assert_eq!(list(256, "{ id 7; }"), 0);
}

#[test]
fn interface_patterns() {
    let l =
        options("interface \"eth*\", -\"eth0\", 10.0.0.0/8, \"lo\" 10.0.0.1; interface \"x\"; tx dscp 5;");
    let node = |n: &crate::iface::IfacePattNode| {
        (
            n.positive,
            n.pattern.clone().unwrap_or_default(),
            n.prefix.as_ref().map_or(String::new(), NetAddr::to_string),
        )
    };
    let first: Vec<_> = l.ifaces[0].0.iter().map(node).collect();
    let expected =
        [(true, "eth*", ""), (false, "eth0", ""), (true, "", "10.0.0.0/8"), (true, "lo", "10.0.0.1/32")];
    assert_eq!(first, expected.map(|(s, p, n)| (s, p.to_string(), n.to_string())));
    assert_eq!(l.ifaces.len(), 2);
    assert_eq!(l.tos, Some(5 << 2));
}

#[test]
fn bfd() {
    let o = options("bfd { interval 1 s; min tx interval 5 ms; multiplier 3; authentication keyed sha1; password \"x\"; };").bfd;
    assert_eq!((o.min_rx_int, o.min_tx_int), (Some(Btime::secs(1)), Some(Btime::millis(5))));
    assert_eq!((o.idle_tx_int, o.multiplier, o.passive), (None, Some(3), None));
    assert_eq!(o.auth_type, Some(4));
    let list = o.passwords.unwrap();
    assert_eq!((list.len(), list[0].alg), (1, Some(MacAlg::Sha1)));
    // The default from the BFD protocol
    let o = options("bfd { interval 0 s; idle tx interval 0 ms; multiplier 0; };").bfd;
    assert_eq!((o.min_rx_int, o.min_tx_int, o.idle_tx_int, o.multiplier), (None, None, None, None));
}

#[test]
fn mpls_domains() {
    let cf = parse_with_proto(
        "mpls domain a { label range x { start 5000; length 100; }; label range static { start 16; length 84; }; };",
    );
    let d = &cf.mpls_domains[0];
    let ranges: Vec<_> =
        d.ranges.borrow().iter().map(|r| (r.name.clone(), r.start.unwrap(), r.length.unwrap())).collect();
    assert_eq!(
        ranges,
        [("static", 16, 84), ("dynamic", 1000, 9000), ("x", 5000, 100)].map(|(n, s, l)| (
            n.to_string(),
            s,
            l
        ))
    );
}

/// Predefined ranges are those of the domain, no matter which option is the first one.
#[test]
fn mpls_range_and_domain() {
    use crate::mpls::MplsChannelSpec;
    let range = |options: &str| {
        let cf = parse(&format!(
            "mpls domain a; mpls domain b {{ label range static {{ start 50; length 9; }}; label range x {{ start 70; length 9; }}; }};
            mpls table m; protocol dummy {{ ipv4; mpls {{ table m; {options} }}; }}"
        ))?;
        let spec = cf.protos[0].channels[1].spec::<MplsChannelSpec>();
        let r = spec.range.as_ref().unwrap();
        Ok::<_, String>((r.domain.clone(), r.name.clone(), r.start))
    };
    let found = |start| Ok(("b".to_string(), "static".to_string(), Some(start)));
    assert_eq!(range("domain b; label range static;"), found(50));
    assert_eq!(range("label range static; domain b;"), found(50));
    assert_eq!(range("domain b;").map(|r| r.1), Ok("dynamic".to_string()));
    assert!(range("label range x;").unwrap_err().contains("MPLS label range from different MPLS domain"));
}

#[test]
fn include_positions() {
    let dir = Dir::new();
    let write = |name: &str, text: &str| std::fs::write(dir.0.join(name), text).unwrap();
    write("main.conf", "include \"part-*.conf\";\n  foo;\n");
    write("part-1.conf", "router id 5;\n");
    write("part-2.conf", "hostname \"x\";\n");
    let mut core = core();
    let e = core.config_parse_file(&dir.0.join("main.conf")).err().unwrap();
    assert_eq!((e.file, e.line, e.col), (dir.file("main.conf"), 2, 3));
    write("part-2.conf", "\n\n   bar");
    let e = core.config_parse_file(&dir.0.join("main.conf")).err().unwrap();
    assert_eq!((e.file, e.line, e.col), (dir.file("part-2.conf"), 3, 4));
    let e = core.config_parse_file(&dir.0.join("none")).err().unwrap();
    assert_eq!(
        e.msg,
        format!("Unable to open configuration file {}: No such file or directory", dir.file("none"))
    );
}

#[test]
fn commands() {
    let mut core = core();
    let cf =
        core.config_parse_str("t.conf", "define a = 5; define show = 6; protocol dummy p { ipv4; }").unwrap();
    core.config = Some(Rc::new(cf));
    let cli = crate::cli::Cli::detached();
    let mut check = |line: &str, error: &str| {
        let e = core.cli_parse(&cli, line).err().map(|e| e.to_string());
        assert_eq!(e.as_deref().unwrap_or(""), error, "{line}");
    };
    // The name `show` does not make commands unusable.
    for ok in
        ["show status", "show protocols p", "disable p \"text\"", "eval a + 1", "configure \"x\" timeout 5"]
    {
        check(ok, "");
    }
    check("show statuses", "syntax error, unknown symbol statuses");
    check("show status 5", "syntax error, unexpected NUM");
    check("show protocols a", "Protocol name required");
    check("disable nothing", "syntax error, unknown symbol nothing");
    check("configure timeout", "");
    check("show route 10.0.0.0/8 11.0.0.0/8", "Only one prefix expected");
    // An IP or VPN prefix, not other networks
    check("show route in 1:2 10.0.0.0/8", "");
    check("show route in 10.0.0.0/8 max 24 as 1", "Only IP networks accepted for 'in' argument");
    check("show route for fd00::1 from fd00::2 stats", "");
    check("show damping 10.0.0.0/8", "");
    check("show route damped all", "");
    // Definitions do not get to the configuration.
    check("eval b", "syntax error, unknown symbol b");
}

/// Files of old routers are not always in UTF-8. Keys and names must keep their octets.
#[test]
fn other_encodings() {
    let text = b"define a = \"\xe9\xff\"; define same = \"\xe9\xff\" = a && \"\xe9\xff\" ~ \"?\xff\" && !(\"\xe8\xff\" ~ a);
        protocol opts { password \"k\xedl\"; interface \"\xe9*\"; }";
    let lexer = Lexer::new("t.conf", text[..].into(), false);
    let (cf, _) = core().config_parse_text("t.conf", lexer, ReadMode::Load, None).unwrap();
    let Val::String(a) = constant(&cf, "a") else { panic!() };
    assert_eq!(*bird_lib::text::encode(&a), *b"\xe9\xff");
    assert!(matches!(constant(&cf, "same"), Val::Bool(true)));
    let o = cf.protos[0].spec::<Options>();
    assert_eq!(*o.passwords[0].key, *b"k\xedl");
    assert_eq!(bird_lib::text::encode(o.ifaces[0].0[0].pattern.as_deref().unwrap())[..], *b"\xe9*");
}

#[test]
fn candidate_router_id_diagnostics() {
    use crate::iface::{IfFlags, Ifa};
    use crate::log::log_capture;
    static AUTO: ProtoClass = ProtoClass {
        postconfig: |p, cf| {
            p.cf.reserve_rd(cf, None);
            Ok(())
        },
        ..crate::testutil::DUMMY_CLASS
    };
    let mut core = Core::new(vec![&AUTO]);
    let active = Rc::new(Config::new("active", core.now(), Scope::root()));
    active.router_id.set(7);
    core.config = Some(active.clone());
    let dir = Dir::new();
    core.params.config_name = dir.0.join("bird.conf");
    std::fs::write(
        &core.params.config_name,
        r#"router id from "candidate0";
           function constant_value() -> int { print "candidate-constant"; return 9; }
           define status = constant_value();
           protocol dummy { disabled; }"#,
    )
    .unwrap();
    let check = |core: &mut Core, message: &str| {
        let (reply, log) = log_capture(|| core.cli_run("configure check"));
        assert!(reply.contains(message) && reply.ends_with("0020 Configuration OK\n"), "{reply}");
        assert!(reply.contains("<INFO> candidate-constant"), "{reply}");
        assert!(reply.contains("Symbol 'status' overrides existing keyword"), "{reply}");
        assert!(log.is_empty(), "{log:?}");
        assert_eq!(active.router_id.get(), 7);
        let path = core.params.config_name.clone();
        let (load, log) = log_capture(|| core.config_parse_file(&path));
        load.unwrap();
        assert!(!log.iter().any(|(_, text)| text.contains("router ID")), "{log:?}");
    };
    check(&mut core, "<WARN> Cannot determine router ID, using old one");
    let iface = core.if_get_by_name("candidate0");
    iface.flags.set(IfFlags::ADMIN_UP);
    let ip = IpAddr::parse("192.0.2.1").unwrap();
    iface.addrs.borrow_mut().push(Rc::new(Ifa {
        iface: Rc::downgrade(&iface),
        prefix: NetAddr::host(ip),
        ip,
        brd: IpAddr::NONE,
        opposite: IpAddr::NONE,
        scope: bird_lib::Scope::Universe,
        flags: Cell::default(),
    }));
    check(&mut core, "<INFO> Chosen router ID 192.0.2.1 according to interface candidate0");
}

/// Included files are found next to the configuration in any directory.
#[test]
fn directory_in_other_encoding() {
    use std::os::unix::ffi::OsStrExt;
    let dir = Dir::new();
    let sub = dir.0.join(std::ffi::OsStr::from_bytes(b"k\xedl"));
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("a.conf"), "define a = 1;\n").unwrap();
    std::fs::write(sub.join("main.conf"), "include \"a.conf\";\ninclude \"a*.co\";\ninclude \"[a].conf\"; b").unwrap();
    let e = core().config_parse_file(&sub.join("main.conf")).err().unwrap();
    assert_eq!((&*e.msg, e.line), ("Symbol 'a' already defined", 1));
    std::fs::write(sub.join("main.conf"), "include \"[a].conf\";\n b;").unwrap();
    let e = core().config_parse_file(&sub.join("main.conf")).err().unwrap();
    assert_eq!((&*e.msg, e.line), ("syntax error, unknown symbol b", 2));
    assert!(bird_lib::text::encode(&e.file).ends_with(b"/k\xedl/main.conf"));
}

/// Devices without an end do not take all memory.
#[test]
fn devices() {
    let error = |name: &str| core().config_parse_file(name.as_ref()).err().unwrap().to_string();
    assert_eq!(error("/dev/zero"), "/dev/zero:1:1 Unknown character");
    assert_eq!(error("/dev/null"), "/dev/null:1:0 No protocol is specified in the config file");
    let dir = Dir::new();
    std::fs::write(dir.0.join("a.conf"), "include \"/dev/zero\";").unwrap();
    assert_eq!(error(&dir.file("a.conf")), "/dev/zero:1:1 Unknown character");
}

/// Everything made by the parser is freed with the configuration.
#[test]
fn no_leaks() {
    for text in [
        "filter f { accept; } protocol dummy { ipv4 { import filter f; }; }",
        "filter f { accept; } protocol dummy { ipv4 { import filter f; export where true; }; }",
        "function g(int a) -> int { if a > 0 then return g(a - 1); return 0; } filter f { if g(3) = 0 then accept; }",
        "filter f { int x = 1; if x = 1 then { print x; accept; } reject; }",
        "define c = 7; filter f { if c ~ [1..9] then accept; else reject; }",
        "roa4 table r; filter f { if roa_check(r, net, 1) = ROA_VALID then accept; }",
    ] {
        let filter = {
            let cf = parse_with_proto(text);
            let f = cf.root_scope.find("f").unwrap().filter().unwrap();
            Rc::downgrade(&f)
        };
        assert_eq!(filter.strong_count(), 0, "{text}");
    }
}
