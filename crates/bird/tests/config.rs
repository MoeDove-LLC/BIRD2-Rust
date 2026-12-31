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
//! Outputs are lists of warnings and errors; an accepted configuration has none.
//! To check the output of the original again, set `BIRD_REFERENCE` to its
//! program; with `BIRD_BLESS=1` both outputs are written to the files. With
//! `BIRD_RECORD=1` it is only the one of the original (`tools/original.py record`).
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
const REFUSED: &[&str] = &[
    // The original crashes when it runs with them.
    "no channel",
    "no merge by",
    // Its check of the same thing overflows.
    "collision with the greatest tag",
    // Without the original paths validation cannot track authorization changes.
    "explicit import table off with inbound validation",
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

fn run_ours(dir: &Dir) -> Vec<String> {
    let file = dir.0.join("t.conf");
    // A panic should be reported with the name of the case.
    let parse = || log_capture(|| Core::new(classes::CLASSES.to_vec()).config_parse_file(&file));
    let Ok((r, log)) = std::panic::catch_unwind(parse) else { return vec!["panic".into()] };
    let warnings = log.into_iter().map(|(_, m)| m);
    warnings.chain(r.err().map(|e| e.to_string())).map(|m| dir.strip(&m)).collect()
}

fn run_original(program: &Path, dir: &Dir) -> Vec<String> {
    let out =
        std::process::Command::new(program).arg("-p").arg("-c").arg(dir.0.join("t.conf")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    text.lines().map(|l| dir.strip(l.strip_prefix("bird: ").unwrap_or(l))).collect()
}

/// Is it an error, not a warning? Only the latter has a colon after the position.
fn is_error(line: &str) -> bool {
    let position = line.split(' ').next().unwrap_or_default();
    position.bytes().filter(|c| *c == b':').count() == 2 && !position.ends_with(':')
}

#[test]
fn messages() {
    let program = std::env::var_os("BIRD_REFERENCE").map(PathBuf::from);
    let bless = std::env::var_os("BIRD_BLESS").is_some();
    let record = std::env::var_os("BIRD_RECORD").is_some();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config");
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).collect();
    files.sort();
    let mut failures = String::new();
    for file in files {
        let (head, mut cases) = read_cases(&std::fs::read_to_string(&file).unwrap());
        for c in &mut cases {
            let dir = Dir::new(c);
            let ours = run_ours(&dir);
            let original = program.as_ref().map(|p| run_original(p, &dir)).unwrap_or(c.original.clone());
            if record {
                if original != c.original {
                    (c.original, c.ours) = (original, None);
                }
                continue;
            }
            let expected = c.ours.as_ref().unwrap_or(&c.original);
            let at = format!("{} in {}", c.name, file.file_name().unwrap().display());
            let fails = |lines: &[String]| lines.iter().any(|l| is_error(l));
            if fails(&ours) && !fails(&original) && !REFUSED.contains(&&*c.name) {
                let _ = writeln!(failures, "{at}: accepted by the original, {ours:?} here");
            }
            if bless {
                c.ours = (ours != original).then_some(ours);
                c.original = original;
                continue;
            }
            if ours != *expected {
                let _ = writeln!(failures, "{at}:\n  expected {expected:?}\n  got      {ours:?}");
            }
            if original != c.original {
                let _ = writeln!(failures, "{at}: the original says {original:?}, not {:?}", c.original);
            }
        }
        if bless || record {
            std::fs::write(&file, write_cases(&head, &cases)).unwrap();
        }
    }
    assert!(failures.is_empty(), "\n{failures}");
}
