//! Acceptance of configurations and texts of messages, compared with those of the
//! original.
//!
//! Files in `tests/config` contain cases of the form
//!
//! ```text
//! == name
//! configuration
//! -- included-file
//! its text
//! << output of the original
//! >> output of this implementation, when it is different
//! ```
//!
//! Outputs are lists of diagnostics. Accepted configurations can have warnings.
//! To check the output of the original again, set `BIRD_REFERENCE` to its
//! executable. Without it we only check the offline fixtures. `BIRD_BLESS=1`
//! updates our answers and any live reference answers. `BIRD_RECORD=1`
//! requires a live reference and updates only its answers (`tools/original.py record`).
//! Where it has changed, our different output is removed to be reviewed again.
//!
//! Acceptance follows the original except for the reviewed cases in REFUSED.
//! A recorded diagnostic alone cannot authorize a new incompatibility.

use bird_core::log::log_capture;
use bird_core::Core;
use std::fmt::Write;
use std::path::{Path, PathBuf};

#[path = "../src/classes.rs"]
mod classes;

/// Configurations which the original accepts, but we do not.
const REFUSED: &[(&str, &str)] = &[
    // The original crashes when it runs with them.
    ("perf.txt", "no channel"),
    ("aggregator.txt", "no merge by"),
    // Its check of the same thing overflows.
    ("evpn.txt", "collision with the greatest tag"),
    // Only an omitted neighbor address may be supplied by a child protocol.
    ("rfc_bgp_routes.txt", "unspecified neighbor in a BGP template"),
    // Without the original paths validation cannot track authorization changes.
    ("rfc_bgp_routes.txt", "explicit import table off with inbound validation"),
    // OSPFv3 always computes external routes with compatibility disabled (RFC 5340 §4.8.5).
    ("rfc_ospf.txt", "ospfv3 rfc1583compat enabled"),
    ("rfc_ospf.txt", "ospfv3 rfc1583compat implicit yes"),
];

#[derive(Default, Clone, Debug)]
struct Case {
    name: String,
    text: String,
    files: Vec<(String, String)>,
    original: Vec<String>,
    /// `None` when it is equal to the original.
    ours: Option<Vec<String>>,
}

fn read_cases(text: &str) -> (String, Vec<Case>) {
    let (mut head, mut cases) = (String::new(), Vec::<Case>::new());
    for l in text.lines() {
        if let Some(name) = l.strip_prefix("== ") {
            cases.push(Case { name: name.into(), ..Case::default() });
            continue;
        }
        let Some(c) = cases.last_mut() else {
            let _ = writeln!(head, "{l}");
            continue;
        };
        if let Some(name) = l.strip_prefix("-- ") {
            c.files.push((name.into(), String::new()));
        } else if let Some(m) = l.strip_prefix("<<") {
            c.original.extend(m.strip_prefix(' ').map(str::to_string));
        } else if let Some(m) = l.strip_prefix(">>") {
            c.ours.get_or_insert_default().extend(m.strip_prefix(' ').map(str::to_string));
        } else {
            let _ = writeln!(c.files.last_mut().map_or(&mut c.text, |f| &mut f.1), "{l}");
        }
    }
    (head, cases)
}

fn write_cases(head: &str, cases: &[Case]) -> String {
    let mut out = head.to_string();
    for c in cases {
        let _ = write!(out, "== {}\n{}", c.name, c.text);
        for (name, text) in &c.files {
            let _ = write!(out, "-- {name}\n{text}");
        }
        c.original.iter().for_each(|l| _ = writeln!(out, "<< {l}"));
        if let Some(ours) = &c.ours {
            ours.iter().for_each(|l| _ = writeln!(out, ">> {l}"));
            if ours.is_empty() {
                out.push_str(">>\n");
            }
        }
    }
    out
}

/// Directory with files of a test case, removed at the end.
struct Dir(PathBuf);
impl Dir {
    fn new(c: &Case) -> Dir {
        let dir = std::env::temp_dir().join(format!("bird-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in c.files.iter().map(|(n, t)| (&n[..], t)).chain([("t.conf", &c.text)]) {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // The format of cases always ends the last line.
            let text = text.strip_suffix("\\\n").unwrap_or(text);
            std::fs::write(path, text).unwrap();
        }
        Dir(dir)
    }
    fn strip(&self, text: &str) -> String {
        text.replace(&format!("{}/", self.0.display()), "")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_ours(dir: &Dir, at: &str) -> (bool, Vec<String>) {
    let file = dir.0.join("t.conf");
    let parse = || {
        let mut core = Core::new(classes::CLASSES.to_vec());
        core.params.parse_only = true;
        core.config_parse_file(&file)
    };
    // A panic should be reported with the name of the case.
    let (r, log) =
        std::panic::catch_unwind(|| log_capture(parse)).unwrap_or_else(|_| panic!("{at}: parser panicked"));
    let warnings = log.into_iter().map(|(_, m)| m);
    (r.is_ok(), warnings.chain(r.err().map(|e| e.to_string())).map(|m| dir.strip(&m)).collect())
}

fn run_original(program: &Path, dir: &Dir, at: &str) -> (bool, Vec<String>) {
    let out = std::process::Command::new(program)
        .arg("-p")
        .arg("-c")
        .arg(dir.0.join("t.conf"))
        .output()
        .unwrap_or_else(|e| panic!("{at}: cannot start {}: {e}", program.display()));
    let text = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    let lines: Vec<_> = text.lines().map(|l| dir.strip(l.strip_prefix("bird: ").unwrap_or(l))).collect();
    let accepted = reference_outcome(out.status.code(), &lines).unwrap_or_else(|| {
        panic!("{at}: invalid reference result from {} ({}): {lines:?}", program.display(), out.status)
    });
    (accepted, lines)
}

/// Recorded errors have a source position. Warnings have a trailing colon or no position.
fn has_error(lines: &[String]) -> bool {
    lines.iter().any(|l| {
        let Some((pos, msg)) = l.split_once(' ') else { return false };
        let mut fields = pos.rsplitn(3, ':');
        !msg.is_empty()
            && fields.next().is_some_and(|s| s.parse::<u32>().is_ok())
            && fields.next().is_some_and(|s| s.parse::<u32>().is_ok())
            && fields.next().is_some_and(|s| !s.is_empty())
    })
}

fn reference_outcome(code: Option<i32>, lines: &[String]) -> Option<bool> {
    match (code, has_error(lines)) {
        (Some(0), false) => Some(true),
        (Some(1), true) => Some(false),
        _ => None,
    }
}

fn enabled(name: &str) -> bool {
    match std::env::var(name).as_deref() {
        Ok("1") => true,
        Ok("0") | Err(std::env::VarError::NotPresent) => false,
        _ => panic!("{name} must be 0 or 1"),
    }
}

fn check_reference(program: &Path) {
    let ours = Path::new(env!("CARGO_BIN_EXE_bird"));
    if let (Ok(a), Ok(b)) = (program.metadata(), ours.metadata()) {
        if a.len() == b.len() && std::fs::read(program).unwrap() == std::fs::read(ours).unwrap() {
            panic!("BIRD_REFERENCE must be independent of the candidate");
        }
    }
    // Empty output on success is normal. Exercise rejection before trusting either outcome.
    for (text, valid) in [("router id 192.0.2.1; protocol device {}\n", true), ("protocol device {\n", false)]
    {
        let dir = Dir::new(&Case { text: text.into(), ..Case::default() });
        assert_eq!(run_original(program, &dir, "reference check").0, valid, "reference check for {text:?}");
    }
}

#[test]
fn messages() {
    let program = std::env::var_os("BIRD_REFERENCE").map(PathBuf::from);
    let bless = enabled("BIRD_BLESS");
    let record = enabled("BIRD_RECORD");
    assert!(!(record && bless), "choose either BIRD_RECORD or BIRD_BLESS");
    assert!(!record || program.is_some(), "BIRD_RECORD requires BIRD_REFERENCE");
    if let Some(program) = &program {
        check_reference(program);
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config");
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).collect();
    assert!(!files.is_empty(), "no configuration fixtures");
    files.sort();
    let mut failures = String::new();
    let mut updates = Vec::new();
    let mut refused = REFUSED.to_vec();
    for file in files {
        let name = file.file_name().unwrap().to_str().unwrap();
        let (head, mut cases) = read_cases(&std::fs::read_to_string(&file).unwrap());
        assert!(!cases.is_empty(), "no configuration cases in {name}");
        for c in &mut cases {
            let dir = Dir::new(c);
            let at = format!("{} in {name}", c.name);
            let (original_accepted, original) = match &program {
                Some(p) => run_original(p, &dir, &at),
                None => (!has_error(&c.original), c.original.clone()),
            };
            let key = (name, c.name.as_str());
            let must_reject = refused.contains(&key);
            refused.retain(|&entry| entry != key);
            if must_reject && !original_accepted {
                let _ = writeln!(failures, "{at}: expected reference acceptance, got {original:?}");
            }
            if record {
                if original != c.original {
                    (c.original, c.ours) = (original, None);
                }
                continue;
            }
            let (accepted, ours) = run_ours(&dir, &at);
            if accepted && must_reject {
                let _ = writeln!(failures, "{at}: expected rejection here");
            } else if !accepted && original_accepted && !must_reject {
                let _ = writeln!(failures, "{at}: accepted by the original, {ours:?} here");
            }
            if bless {
                c.ours = (ours != original).then_some(ours);
                c.original = original;
                continue;
            }
            let expected = c.ours.as_ref().unwrap_or(&c.original);
            if ours != *expected {
                let _ = writeln!(failures, "{at}:\n  expected {expected:?}\n  got      {ours:?}");
            }
            if original != c.original {
                let _ = writeln!(failures, "{at}: expected reference {:?}, got {original:?}", c.original);
            }
        }
        if bless || record {
            updates.push((file, write_cases(&head, &cases)));
        }
    }
    assert!(refused.is_empty(), "missing reviewed cases: {refused:?}");
    assert!(failures.is_empty(), "\n{failures}");
    // A failed reference invocation must leave even earlier files untouched.
    for (file, text) in updates {
        std::fs::write(file, text).unwrap();
    }
}
