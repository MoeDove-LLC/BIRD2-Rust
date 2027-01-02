//! Label routes and settings for them in a real kernel. That of this computer seldom has MPLS;
//! `tools/ci.sh mpls` runs these tests in the kernels of `tools/testkernel`, too.

use bird_core::conf::Reconfig;
use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT, MAX_LABEL_LIMIT};
use bird_core::sys::testns::{cmd, has_mpls, lock_settings, unlock_settings};
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;

/// A protocol which uses labels on some interfaces when the test wants it
static PATHS: ProtoClass = DUMMY;
const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTIACCESS);
const ROUTES: &str = "protocol static { mpls; route mpls 100 via 10.0.0.2 mpls 200; }";

/// Dummy interfaces `d0` and `d1`
fn lab(kernel: &str) -> Lab {
    lab_with(&config(kernel))
}
fn lab_with(config: &str) -> Lab {
    // The module is loaded before the daemon looks for it.
    has_mpls();
    let mut l = Lab::new(&[&KERNEL, &STATIC, &PATHS]);
    for i in [0, 1] {
        add_iface(&mut l, i);
    }
    l.configure(config);
    l
}
fn config(kernel: &str) -> String {
    format!(
        "mpls domain d; mpls table labels; {ROUTES} protocol dummy ldp {{ }}
        protocol kernel k {{ mpls {{ export all; }}; scan time 1000; {kernel} }}"
    )
}
fn add_iface(l: &mut Lab, i: u8) {
    cmd(&format!("ip link add d{i} type dummy"));
    cmd(&format!("ip addr add 10.0.{i}.1/24 dev d{i}"));
    cmd(&format!("ip link set d{i} up"));
    let line = cmd(&format!("ip -o link show d{i}"));
    let index = line.split(':').next().unwrap().parse().unwrap();
    l.iface_flags(&format!("d{i}"), index, UP, &[&format!("10.0.{i}.1/24")]);
}
fn use_iface(l: &mut Lab, name: &str, on: bool) {
    let pid = l.proto("ldp").id;
    l.run(|core| {
        let i = core.if_find_by_name(name).unwrap();
        core.mpls_use_iface(pid, &i, on);
    });
    l.settle();
}
/// Which interfaces accept labels
fn open_ifaces() -> Vec<&'static str> {
    ["lo", "d0", "d1"].into_iter().filter(|i| mpls::get(&mpls::input(i)) == Some(1)).collect()
}
/// Limits of labels which a protocol hears from now on
fn watch(l: &mut Lab, name: &str) -> Rc<RefCell<Vec<Option<u32>>>> {
    let answers = Rc::new(RefCell::new(vec![]));
    let (pid, list) = (l.proto(name).id, answers.clone());
    l.run(|core| {
        let hook = move |core: &mut Core| list.borrow_mut().push(core.mpls_kernel().map(|k| k.limit));
        core.mpls_watch_kernel(pid, Rc::new(hook));
    });
    answers
}
/// Is the route in the kernel, as `show route` says?
fn is_installed(l: &mut Lab) -> bool {
    l.wait(Btime::millis(20));
    !l.cli("show route table labels").contains('!')
}

bird_core::sys::netns_tests! {
    /// One message, no requests, and others can know it.
    fn kernel_without_mpls() {
        if has_mpls() {
            return eprintln!("SKIPPED: the kernel has MPLS");
        }
        let mut l = lab("mpls setup;");
        assert!(!is_installed(&mut l));
        assert!(!l.core.mpls_kernel().unwrap().present);
        use_iface(&mut l, "d0", true);
        l.configure(&config("mpls setup; scan time 900;"));
        let log = l.log_level(bird_core::log::Level::Warn);
        assert_eq!(log, ["k: Kernel has no MPLS, run: modprobe mpls_router"]);
        assert!(l.cli("show mpls kernel").contains("Module:          none"));
        l.configure("protocol dummy ldp { }");
        assert_eq!(l.core.mpls_kernel(), None);
        assert_eq!(l.log_level(bird_core::log::Level::Warn), [""; 0]);
    }

    /// What `gateway indirect` needs besides label routes
    fn next_hop_objects_with_labels() {
        cmd("ip link set lo up");
        let mut l = lab("mpls setup;");
        assert!(l.core.krt_try_objects().is_err(), "the daemon does not know lo");
        l.iface_flags("lo", 1, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::LOOPBACK, &["127.0.0.1/8"]);
        let result = l.core.krt_try_objects().map_err(|e| e.errno);
        // The module for labels in IP routes comes with that for label routes.
        assert_eq!(result, if has_mpls() { Ok(()) } else { Err(libc::EOPNOTSUPP) });
        l.core.krt_flush();
        assert_eq!(cmd("ip nexthop show"), "");
        assert_eq!(l.log_level(bird_core::log::Level::Warn).len(), usize::from(!has_mpls()), "just one about MPLS");
    }

    /// Another protocol for the same routes waits, and nobody hears from it.
    fn second_protocol() {
        let mut l = lab("mpls setup;");
        let is_present = Some(has_mpls());
        let present = |l: &Lab| l.core.mpls_kernel().map(|k| k.present);
        assert_eq!(present(&l), is_present);
        let second = "mpls table others; protocol kernel k2 { mpls { table others; export all; }; mpls setup; }";
        l.configure(&(config("mpls setup;") + second));
        assert_eq!((present(&l), l.proto("k2").state), (is_present, PState::Start));
        use_iface(&mut l, "d0", true);
        assert_eq!(open_ifaces(), if has_mpls() { &["lo", "d0"][..] } else { &[] });
        l.configure(&config("mpls setup;"));
        assert_eq!(present(&l), is_present);
        // It gets the routes when the first one ends.
        l.configure(&(config("mpls setup;") + second));
        use_iface(&mut l, "d0", true);
        l.command("disable k");
        assert_eq!((present(&l), l.proto("k2").state), (is_present, PState::Up));
        assert_eq!(open_ifaces(), if has_mpls() { &["lo", "d0"][..] } else { &[] });
        l.command("disable k2");
        assert_eq!((present(&l), open_ifaces()), (None, vec![]));
        l.configure(&config("disabled;"));
        assert_eq!(present(&l), None);
        l.command("enable k");
        assert_eq!(present(&l), is_present);
    }

    /// Somebody else removes or changes a label route. It comes back at once, also without periodic scans.
    fn label_routes_changed_by_others() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let mut l = lab("mpls setup; scan time 0;");
        assert!(is_installed(&mut l));
        let shown = || cmd("ip -f mpls route show proto bird");
        let wanted = shown();
        assert!(wanted.contains("as to 200 via inet 10.0.0.2 dev d0"), "{wanted}");
        for (i, change) in ["del 100", "replace 100 as to 201 via inet 10.0.0.2 proto bird"].iter().enumerate() {
            cmd(&format!("ip -f mpls route {change}"));
            assert_ne!(shown(), wanted);
            // Every delay is twice the previous one.
            l.wait(Btime::millis(300) + Btime::secs(1 << i));
            assert_eq!(shown(), wanted, "{change}");
        }
        // A route of another origin excludes ours until it is removed.
        cmd("ip -f mpls route replace 100 as to 201 via inet 10.0.0.2 proto static");
        l.wait(Btime::millis(4300));
        assert_ne!(shown(), wanted);
        cmd("ip -f mpls route del 100");
        l.wait(Btime::millis(8300));
        assert_eq!(shown(), wanted);
    }

    /// Only interfaces which a protocol uses accept labels (RFC 8402 8.1).
    fn interfaces_which_accept_labels() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let mut l = lab("mpls setup;");
        assert!(is_installed(&mut l));
        assert_eq!(open_ifaces(), ["lo"]);
        for i in ["d0", "d1"] {
            use_iface(&mut l, i, true);
        }
        assert_eq!(open_ifaces(), ["lo", "d0", "d1"]);
        let shown = l.cli("show mpls kernel");
        assert!(shown.contains("d0               accepted   ldp"), "{shown}");
        use_iface(&mut l, "d1", false);
        assert_eq!(open_ifaces(), ["lo", "d0"]);
        // A new interface of the same name has the usual settings.
        cmd("ip link del d0");
        l.iface_delete("d0");
        l.settle();
        add_iface(&mut l, 0);
        l.settle();
        assert_eq!(open_ifaces(), ["lo", "d0"]);
        // The administrator has done it himself.
        mpls::set(&mpls::input("d1"), 1).unwrap();
        use_iface(&mut l, "d1", true);
        l.command("disable ldp");
        assert_eq!(open_ifaces(), ["lo", "d1"]);
        l.command("enable ldp");
        use_iface(&mut l, "d0", true);
        l.command("disable k");
        assert_eq!((open_ifaces(), mpls::get(LABEL_LIMIT)), (vec!["d1"], Some(0)));
        // What was wanted meanwhile
        use_iface(&mut l, "d0", false);
        l.command("enable k");
        assert_eq!(open_ifaces(), ["lo", "d1"]);
        // The same when the settings stay without the protocol
        l.configure(&config("mpls setup; persist;"));
        use_iface(&mut l, "d0", true);
        l.command("disable k");
        use_iface(&mut l, "d0", false);
        assert_eq!(open_ifaces(), ["lo", "d0", "d1"]);
        l.command("enable k");
        assert_eq!(open_ifaces(), ["lo", "d1"]);
        l.configure("protocol dummy ldp { }");
        assert_eq!((open_ifaces(), mpls::get(LABEL_LIMIT)), (vec!["d1"], Some(0)));
        // An end before the first scan, which means before any route
        l.commit(&config("mpls setup;"), Reconfig::Hard);
        assert_eq!(open_ifaces(), ["lo", "d1"]);
        l.command("disable k");
        assert_eq!(open_ifaces(), ["d1"]);
        assert_eq!(l.log_level(bird_core::log::Level::Warn), [""; 0]);
    }

    /// A setting which we have changed goes with its interface when that gets another name, and so does its old value.
    /// Otherwise a port which becomes one for customers would still accept labels.
    fn renamed_interfaces() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let is_open = |i: &str| mpls::get(&mpls::input(i)) == Some(1);
        let rename = |l: &mut Lab, i: u8, from: &str, to: &str| {
            let index = l.core.if_find_by_name(from).unwrap().index.get();
            for c in [format!("{from} down"), format!("{from} name {to}"), format!("{to} up")] {
                cmd(&format!("ip link set {c}"));
            }
            l.iface_delete(from);
            l.iface_flags(to, index, UP, &[&format!("10.0.{i}.1/24")]);
        };
        let mut l = lab("mpls setup;");
        for i in ["d0", "d1"] {
            use_iface(&mut l, i, true);
        }
        let pid = l.proto("ldp").id;
        let [old0, old1] = ["d0", "d1"].map(|i| l.core.if_find_by_name(i).unwrap());
        rename(&mut l, 0, "d0", "x0");
        rename(&mut l, 1, "d1", "x1");
        // The first one is used under its new name as well, and the other one is not used any more.
        use_iface(&mut l, "x0", true);
        l.run(|core| [&old0, &old1].into_iter().for_each(|i| core.mpls_use_iface(pid, i, false)));
        l.settle();
        assert_eq!((is_open("x0"), is_open("x1")), (true, false));
        // Another interface has the old name.
        rename(&mut l, 1, "x1", "d0");
        use_iface(&mut l, "d0", true);
        assert_eq!((is_open("x0"), is_open("d0")), (true, true));
        l.command("disable k");
        assert_eq!((is_open("x0"), is_open("d0"), is_open("lo")), (false, false, false));
    }

    /// Protocols which use labels end before the settings are restored, or before they are left to the next daemon.
    fn settings_at_the_end_of_the_daemon() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        for (is_graceful, ifaces, limit) in [(true, &["lo", "d0"][..], 128), (false, &[], 0)] {
            let mut l = lab("mpls setup;");
            assert!(is_installed(&mut l));
            use_iface(&mut l, "d0", true);
            assert_eq!(open_ifaces(), ["lo", "d0"]);
            l.run(|core| core.order_shutdown(is_graceful));
            l.settle();
            assert_eq!((open_ifaces(), mpls::get(LABEL_LIMIT)), (ifaces.to_vec(), Some(limit)));
            for i in ["d0", "d1"] {
                cmd(&format!("ip link del {i}"));
            }
            mpls::set(LABEL_LIMIT, 0).unwrap();
            mpls::set(&mpls::input("lo"), 0).unwrap();
        }
    }

    /// The kernel has not answered yet when a route changes again.
    fn changes_in_one_step() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let mut l = lab("mpls setup;");
        let route = || cmd("ip -color=never -f mpls route show 100");
        assert!(is_installed(&mut l) && route().contains("10.0.0.2 "));
        // The step of the main loop does not end between these.
        let change = |l: &mut Lab, hop: Option<(&str, u32)>| {
            let n = NetAddr::Mpls { label: 100 };
            let old = l.table("labels").fib.find(&n).and_then(|n| n.best()).cloned().unwrap();
            let (ch, src) = (l.proto("static1").channels[0], old.src.clone());
            l.run(|core| {
                let new = hop.map(|(gw, label)| {
                    let mut a = (*old.attrs).clone();
                    (a.nh[0].gw, a.nh[0].labels) = (IpAddr::parse(gw).unwrap(), [label][..].into());
                    Rte::new(core.rta_lookup(Rc::new(a)), &src)
                });
                core.rte_update_later(ch, n, new, src);
                core.run_announcements();
            });
        };
        change(&mut l, Some(("10.0.0.3", 200)));
        change(&mut l, Some(("10.0.0.4", 200)));
        assert!(is_installed(&mut l) && route().contains("10.0.0.4 "), "{}", route());
        assert_eq!(l.log_level(bird_core::log::Level::Warn), [""; 0]);
        // Implicit null is not a label for packets, so the kernel refuses that and keeps the old route.
        change(&mut l, Some(("10.0.0.5", 3)));
        change(&mut l, None);
        l.wait(Btime::millis(20));
        Lab::skip_time(Btime::secs(2));
        l.wait(Btime::millis(20));
        assert_eq!(route(), "");
    }

    /// Others hear which labels may have routes, and the limit is raised for them.
    fn limit_of_labels() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let limits = |l: &Lab| (l.core.mpls_kernel().unwrap().limit, mpls::get(LABEL_LIMIT).unwrap());
        let mut l = lab("");
        assert_eq!((is_installed(&mut l), limits(&l)), (false, (0, 0)));
        mpls::set(LABEL_LIMIT, 128).unwrap();
        l.command("reload k");
        assert_eq!((is_installed(&mut l), limits(&l)), (true, (128, 128)));
        // Nobody may wait for a limit which waits for labels.
        l.command("disable k");
        mpls::set(LABEL_LIMIT, 0).unwrap();
        l.configure(&config("mpls setup;").replace(ROUTES, ""));
        l.command("enable k");
        assert_eq!(limits(&l), (MAX_LABEL_LIMIT, 0));
        l.configure(&config("mpls setup;"));
        assert_eq!((is_installed(&mut l), limits(&l)), (true, (MAX_LABEL_LIMIT, 128)));
        // The value of the administrator comes back, also when it was not enough.
        mpls::set(LABEL_LIMIT, 300).unwrap();
        l.configure(&config("mpls setup;").replace("route mpls 100", "route mpls 5000"));
        assert_eq!((is_installed(&mut l), limits(&l)), (true, (MAX_LABEL_LIMIT, 8192)));
        l.configure(&config("mpls setup;").replace("route mpls 100", "route mpls 1048574"));
        assert_eq!((is_installed(&mut l), limits(&l)), (true, (MAX_LABEL_LIMIT, MAX_LABEL_LIMIT)));
        l.command("disable k");
        assert_eq!(mpls::get(LABEL_LIMIT), Some(300));
        // It has to be raised, but nobody may do that, as in containers.
        mpls::set(LABEL_LIMIT, 0).unwrap();
        lock_settings();
        l.command("enable k");
        assert_eq!((is_installed(&mut l), limits(&l)), (false, (0, 0)));
    }

    /// Another protocol gets the label routes while labels are in use. Nobody hears from it that there may be none, before it
    /// has raised the limit.
    fn successor_with_labels_in_use() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        let labelled = "protocol static s2 { ipv4; mpls { label policy prefix; }; route 10.1.0.0/16 via 10.0.0.2; }";
        let text = config("mpls setup;") + labelled;
        let mut l = lab_with(&text);
        assert!(is_installed(&mut l));
        l.command("disable k");
        assert_eq!(mpls::get(LABEL_LIMIT), Some(0));
        let answers = watch(&mut l, "s2");
        l.configure(&text.replace("kernel k ", "kernel k2 "));
        assert!(is_installed(&mut l));
        // Other answers are about `lo`, and say that label routes are installed now.
        let mut limits = answers.borrow().clone();
        limits.dedup();
        assert_eq!((&limits[..], mpls::get(LABEL_LIMIT)), (&[Some(MAX_LABEL_LIMIT)][..], Some(10000)));
    }

    /// A protocol returns its labels when the limit cannot be raised, but will need as many again. So the command which the
    /// administrator has to enter stays the same.
    fn limit_which_cannot_be_raised() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        lock_settings();
        let idle = config("mpls setup;").replace(ROUTES, "");
        let labelled = "protocol static s2 { ipv4; mpls { label policy prefix; }; route 10.1.0.0/16 via 10.0.0.2; }";
        let mut l = lab_with(&idle);
        let commands = |l: &mut Lab| {
            l.command("reload k");
            l.wait(Btime::millis(20));
            let log = l.log_level(bird_core::log::Level::Warn);
            log.iter().filter_map(|m| m.split_once("platform_labels=")).map(|m| m.1.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(commands(&mut l), [""; 0]);
        l.configure(&(idle.clone() + labelled));
        assert_eq!(commands(&mut l), ["10000"]);
        l.configure(&idle);
        assert_eq!(commands(&mut l), [""; 0]);
        // It is entered outside.
        unlock_settings();
        mpls::set(LABEL_LIMIT, 10000).unwrap();
        lock_settings();
        assert_eq!(commands(&mut l), [""; 0]);
        assert_eq!(l.core.mpls_kernel().unwrap().limit, MAX_LABEL_LIMIT);
    }

    /// Linux has just one table for labels. When the protocol takes another one, nobody goes by the last answer any more.
    fn other_table() {
        let mut l = lab("");
        let answers = watch(&mut l, "static1");
        l.configure(&config("kernel table 100;"));
        l.wait(Btime::millis(20));
        assert!(l.cli("show route table labels").contains('!'));
        assert_eq!((l.proto("k").state, l.core.mpls_kernel()), (PState::Up, None));
        assert_eq!((answers.borrow().last(), answers.borrow().iter().flatten().count()), (Some(&None), 1));
        l.command("disable k");
        assert_eq!(l.core.mpls_kernel(), None);
    }

    /// A protocol which will announce labels hears before the first one whether the kernel accepts it.
    fn limit_before_the_first_label() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        for (is_read_only, result, limit) in [(false, MAX_LABEL_LIMIT, 10000), (true, 0, 0)] {
            if is_read_only {
                lock_settings();
            }
            let mut l = lab_with(&(config("mpls setup;").replace(ROUTES, "") + "protocol static s2 { ipv4; mpls; }"));
            assert_eq!((l.core.mpls_kernel().unwrap().limit, mpls::get(LABEL_LIMIT)), (MAX_LABEL_LIMIT, Some(0)));
            let ch = l.proto("s2").mpls_channel.unwrap();
            l.run(|core| core.mpls_range(ch, None)).unwrap();
            l.settle();
            assert_eq!((l.core.mpls_kernel().unwrap().limit, mpls::get(LABEL_LIMIT)), (result, Some(limit)));
            l.command("disable k");
            for i in ["d0", "d1"] {
                cmd(&format!("ip link del {i}"));
            }
        }
    }

    /// Some protocol waits until the kernel accepts all labels below a number. There is one command which is enough for
    /// everybody, or the limit is raised.
    fn labels_which_are_needed() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        mpls::set(LABEL_LIMIT, 20000).unwrap();
        let mut l = lab_with(&config("").replace("mpls domain d;", "mpls domain d { label range dynamic { start 30000; length 1000; }; };"));
        let (ldp, k) = (l.proto("ldp").id, l.proto("k").id);
        let mut need = |ends: [u32; 2]| {
            l.log();
            for (pid, end) in [ldp, k].into_iter().zip(ends) {
                l.run(|core| core.mpls_need_labels(pid, end));
            }
            l.settle();
            l.log_level(bird_core::log::Level::Warn)
        };
        let command = |end: u32| format!("k: Kernel accepts only labels below 20000, run: sysctl -w net.mpls.platform_labels={end}");
        assert_eq!(need([20000, 19000]), [""; 0]);
        assert_eq!(need([24000, 22000]), [command(24000)]);
        assert_eq!(need([24000, 23000]), [""; 0]);
        l.command("disable ldp");
        assert_eq!(l.core.mpls_needed_labels(), 23000);
        l.configure(&config("mpls setup;"));
        assert_eq!(mpls::get(LABEL_LIMIT), Some(23000));
    }

    /// Without the option there is a message for each missing setting, once.
    fn messages_about_interfaces() {
        if !has_mpls() {
            return eprintln!("SKIPPED: no MPLS in the kernel");
        }
        // Also before there are any labels, as protocols may wait
        let mut l = lab_with(&config("").replace(ROUTES, ""));
        let expect = |l: &mut Lab, want: &[&str]| {
            assert_eq!(l.log_level(bird_core::log::Level::Warn), want);
            assert_eq!(open_ifaces(), [""; 0]);
        };
        expect(&mut l, &["k: Kernel accepts no labels, run: sysctl -w net.mpls.platform_labels=10000"]);
        l.configure(&config(""));
        l.wait(Btime::millis(20));
        expect(&mut l, &[]);
        use_iface(&mut l, "d0", true);
        let of_d0 = "k: Kernel drops packets with labels from d0, run: sysctl -w net.mpls.conf.d0.input=1";
        expect(&mut l, &[of_d0]);
        l.command("reload k");
        use_iface(&mut l, "d0", false);
        use_iface(&mut l, "d0", true);
        expect(&mut l, &[]);
        assert!(l.cli("show mpls kernel").contains("d0               dropped    ldp"));
        // It has helped for a while.
        for (value, messages) in [(1, &[][..]), (0, &[of_d0])] {
            mpls::set(&mpls::input("d0"), value).unwrap();
            l.command("reload k");
            l.wait(Btime::millis(20));
            assert_eq!(l.log_level(bird_core::log::Level::Warn), messages);
        }
    }
}
