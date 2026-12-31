//! Support for tests which need their own network namespace.

use crate::mpls::{self, LABEL_LIMIT};
use std::io::Write;
use std::process::{Command, Output};
use std::sync::Once;

const INSIDE: &str = "BIRD_TEST_IN_NETNS";
/// Options of the program `unshare`. In a test kernel, where the user is root and nobody else is
/// there, it is `-nm`: the root of a new user namespace has no access to files of the user.
const OPTIONS: &str = "BIRD_TEST_UNSHARE";
fn unshare(seconds: &str) -> Command {
    // Kill the whole PID namespace on timeout. A descendant could
    // otherwise keep an output pipe open after the test exits.
    let options = std::env::var(OPTIONS).unwrap_or("-Urnm".into());
    let mut cmd = Command::new("timeout");
    cmd.args(["-s", "KILL", seconds, "unshare", &options, "-p", "--mount-proc", "--kill-child"]);
    cmd
}

/// Define tests running inside new namespaces for the network and for mounts, where they are root and
/// may change anything. Each is executed in a separate process. They are
/// skipped with a message when the system does not allow it, unless the
/// runner explicitly requested a namespace with `BIRD_TEST_UNSHARE`.
#[macro_export]
macro_rules! netns_tests {
    ($($(#[$m:meta])* fn $name:ident() $body:block)*) => {$(
        #[test]
        $(#[$m])*
        fn $name() {
            $crate::testns::run(module_path!(), stringify!($name), || $body)
        }
    )*};
}

/// Implementation of [`netns_tests!`]: runs the current test program again for
/// just this test.
pub fn run(module: &str, name: &str, test: impl FnOnce()) {
    if std::process::id() == 1 && std::env::var_os(INSIDE).is_some() {
        return test();
    }
    if let Err(reason) = available() {
        assert!(std::env::var_os(OPTIONS).is_none(), "{name}: required namespace unavailable: {reason}");
        // Written directly, as the output of successful tests is not shown.
        let _ = writeln!(std::io::stderr().lock(), "SKIPPED {name}: no network namespace: {reason}");
        return;
    }
    let path = match module.split_once("::") {
        Some((_, m)) => format!("{m}::{name}"),
        None => name.to_owned(),
    };
    let exe = std::env::current_exe().expect("path of the test program");
    let out = unshare("180")
        .arg(exe)
        .args(["--exact", &path, "--nocapture"])
        .env(INSIDE, "1")
        .output()
        .expect("unshare");
    // A test which was not found would be a success too.
    assert!(
        out.status.success() && text(&out).contains("1 passed"),
        "in the namespace ({}):\n{}",
        out.status,
        text(&out)
    );
    // The kernel may lack a feature even when namespaces work.
    for line in String::from_utf8_lossy(&out.stderr).lines() {
        if let Some(reason) = line.strip_prefix("SKIPPED: ") {
            let _ = writeln!(std::io::stderr().lock(), "SKIPPED {path}: {reason}");
        }
    }
}

fn available() -> Result<(), String> {
    match unshare("10").args(["ip", "link", "set", "lo", "up"]).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) if matches!(o.status.code(), None | Some(124 | 137)) => {
            panic!("namespace probe failed: {}", o.status)
        }
        Ok(o) => Err(text(&o).trim().to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

/// Run a program and return its output and whether it succeeded.
pub fn try_cmd(line: &str) -> (bool, String) {
    let mut words = line.split_whitespace();
    let out = Command::new(words.next().unwrap_or_default()).args(words).output();
    out.map_or_else(|e| (false, e.to_string()), |o| (o.status.success(), text(&o)))
}

/// Run a program, which must succeed, and return its output.
#[track_caller]
pub fn cmd(line: &str) -> String {
    let (ok, out) = try_cmd(line);
    assert!(ok, "{line}: {out}");
    out
}

/// Does the kernel have MPLS? It loads its module with the first label of any program. That is done here, as
/// the answer would otherwise change while a test runs, also by others at the same time.
pub fn has_mpls() -> bool {
    static LOAD: Once = Once::new();
    // The route is refused, because its gateway is in the same network.
    LOAD.call_once(|| _ = try_cmd("ip route add 192.0.2.0/24 encap mpls 16 via 192.0.2.1"));
    mpls::get(LABEL_LIMIT).is_some()
}

/// Nobody can change settings of the kernel from now on, as in containers.
pub fn lock_settings() {
    // Other users than root may not hide that something is mounted below, nor take back options of `/proc`.
    cmd("mount --rbind /proc/sys /proc/sys");
    cmd("mount -o remount,bind,ro,nosuid,nodev,noexec /proc/sys");
}
