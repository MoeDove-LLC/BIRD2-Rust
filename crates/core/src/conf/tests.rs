//! Tests of the configuration parser and of commits.

use super::*;

/// Configuration given as text.
fn parse(text: &str) -> Result<Config, String> {
    let mut core = Core::new(vec![&crate::testutil::DUMMY]);
    core.config_parse_str("t.conf", text).map_err(|e| e.to_string())
}

#[test]
fn smoke() {
    let cf = parse("router id 1.2.3.4; protocol dummy {}\ndefine a = 5;\nipv4 table t4 { trie yes; };\nwatchdog timeout a s;").unwrap();
    assert_eq!(cf.router_id.get(), 0x0102_0304);
    assert_eq!(cf.tables.iter().map(|t| &t.name[..]).collect::<Vec<_>>(), ["master4", "master6", "t4"]);
}
