//! Label routes and settings for them in a real kernel. That of this computer seldom has MPLS;
//! `tools/ci.sh mpls` runs these tests in the kernels of `tools/testkernel`, too.

use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT, MAX_LABEL_LIMIT};
use bird_core::sys::testns::cmd;
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, DUMMY};

/// A protocol which uses labels on some interfaces when the test wants it
static PATHS: ProtoClass = DUMMY;
const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTIACCESS);
const ROUTES: &str = "protocol static { mpls; route mpls 100 via 10.0.0.2 mpls 200; }";

/// Dummy interfaces `d0` and `d1`
fn lab(kernel: &str) -> Lab {
    lab_with(&config(kernel))
}
fn lab_with(config: &str) -> Lab {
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
fn has_mpls() -> bool {
    mpls::get(LABEL_LIMIT).is_some()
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
        l.configure("protocol dummy ldp { }");
        assert_eq!((open_ifaces(), mpls::get(LABEL_LIMIT)), (vec!["d1"], Some(0)));
        assert_eq!(l.log_level(bird_core::log::Level::Warn), [""; 0]);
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
        l.command("disable k");
        assert_eq!(mpls::get(LABEL_LIMIT), Some(300));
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
