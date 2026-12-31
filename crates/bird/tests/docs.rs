//! Examples in the documents are accepted, without any warning. A block ```` ```bird ````
//! is a part of a configuration, ```` ```bird channel ```` options of a channel, and
//! ```` ```bird complete ```` a whole configuration, perhaps with the name of an example.

use bird_core::log::log_capture;
use bird_core::Core;
use std::path::Path;

#[path = "../src/classes.rs"]
mod classes;

/// What the examples refer to.
const COMMON: &str = "router id 192.0.2.1; protocol device { }
    ipv4 table aggregates; roa4 table rpki4; evpn table evpntab; eth table etab; vpn4 table vpntab;
    mpls domain core; mpls table labels;";

/// Examples, made to complete configurations, with their first lines.
fn examples(text: &str) -> Vec<(usize, String)> {
    let mut found = vec![];
    let mut lines = text.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        let Some(kind) = line.strip_prefix("```bird") else { continue };
        let code: Vec<&str> = lines.by_ref().map(|(_, l)| l).take_while(|l| *l != "```").collect();
        let code = code.join("\n");
        found.push((
            number + 2,
            match kind {
                "" => format!("{COMMON}\n{code}"),
                " channel" => format!("{COMMON}\nprotocol static {{ ipv4 {{\n{code}\n}}; }}"),
                _ if kind.starts_with(" complete") => code,
                _ => panic!("line {}: unknown kind of an example", number + 1),
            },
        ));
    }
    found
}

fn messages(text: &str) -> Vec<String> {
    let parse = || Core::new(classes::CLASSES.to_vec()).config_parse_str("example", text);
    let (r, log) = log_capture(parse);
    log.into_iter().map(|(_, m)| m).chain(r.err().map(|e| e.to_string())).collect()
}

#[test]
fn examples_in_documents() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let mut count = 0;
    let files = std::fs::read_dir(docs).unwrap().map(|f| f.unwrap().path());
    for file in files.filter(|f| f.extension().is_some_and(|e| e == "md")) {
        for (line, code) in examples(&std::fs::read_to_string(&file).unwrap()) {
            // Log files are opened already when the configuration is read.
            let code = code.replace("/var/log/bird.log", concat!(env!("CARGO_TARGET_TMPDIR"), "/bird.log"));
            let r = messages(&code);
            assert!(r.is_empty(), "{}:{line}: {r:?}", file.display());
            count += 1;
        }
    }
    assert!(count >= 20, "only {count} examples found");
    assert_eq!(messages("protocol foo { }").len(), 1, "errors are noticed");
}
