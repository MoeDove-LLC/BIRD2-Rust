//! The clients have a table of their own with all commands of the daemon.

use bird_client::table::{Kind, COMMANDS};
use bird_core::cli::CORE_COMMANDS;

#[path = "../src/classes.rs"]
mod classes;
#[path = "../src/libraries.rs"]
mod libraries;

#[test]
fn clients_know_all_commands() {
    let of_classes = classes::CLASSES.iter().flat_map(|c| c.commands);
    let of_libraries = libraries::LIBRARIES.iter().copied().flatten();
    let daemon: Vec<_> = CORE_COMMANDS.iter().chain(of_classes).chain(of_libraries).collect();
    for c in &daemon {
        let known = COMMANDS.iter().find(|k| k.kind == Kind::Real && k.words == c.path);
        assert_eq!(known.map(|k| (k.args, k.help)), Some((c.args, c.help)), "{}", c.path);
    }
    // Handled by the clients
    let own = ["quit", "exit", "help"];
    for k in COMMANDS.iter().filter(|k| k.kind == Kind::Real && !own.contains(&k.words)) {
        // Some are arguments of a shorter command, as `configure timeout`.
        let has = |path: &str| k.words.strip_prefix(path).is_some_and(|r| r.is_empty() || r.starts_with(' '));
        assert!(daemon.iter().any(|c| has(c.path)), "the daemon has no command {}", k.words);
    }
}
