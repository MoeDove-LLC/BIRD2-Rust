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

#[test]
fn log_targets() {
    use crate::log::LogTarget;
    let dir = std::env::temp_dir().join(format!("bird-conf-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a").to_str().unwrap().to_owned();
    let target = |line: &str| {
        let text = format!("{line} all; protocol dummy {{}}").replace("FILE", &file);
        parse(&text).map(|c| c.logs[0].target.clone())
    };
    let plain = |limit, backup: &str| {
        Ok(LogTarget::File { name: file.clone(), limit, backup: backup.to_owned() })
    };
    assert_eq!(target("log \"FILE\""), plain(0, ""));
    assert_eq!(target("log \"FILE\" 16384 \"old\""), plain(16384, "old"));
    assert_eq!(target("log fixed \"FILE\" 20000"), Ok(LogTarget::FixedSize { name: file.clone(), limit: 20000 }));
    // It is not reserved, configurations may have such a constant.
    assert_eq!(target("define fixed = \"FILE\"; log fixed"), plain(0, ""));
    let low = "Log file size limit too low, must be at least 16384.";
    assert!(target("log fixed \"FILE\" 100").unwrap_err().contains(low));
    assert!(target("log \"FILE\" 100 \"old\"").unwrap_err().contains(low));
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}
