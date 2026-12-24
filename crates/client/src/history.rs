//! History of commands in `~/.birdc_history`, a plain text file as written by
//! GNU readline.

use bird_lib::text;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub struct History {
    path: PathBuf,
    last: Option<String>,
    added: Vec<String>,
}

impl History {
    /// Returns also the stored commands.
    pub fn load() -> (History, Vec<String>) {
        let home = std::env::var_os("HOME").unwrap_or_else(|| ".".into());
        History::load_from(PathBuf::from(home).join(".birdc_history"))
    }

    fn load_from(path: PathBuf) -> (History, Vec<String>) {
        let stored = fs::read(&path).unwrap_or_default();
        let lines: Vec<String> = text::decode(&stored).lines().map(str::to_owned).collect();
        (History { path, last: lines.last().cloned(), added: vec![] }, lines)
    }

    /// Returns false for a repeated command, which is not stored again.
    pub fn add(&mut self, command: &str) -> bool {
        if self.last.as_deref() == Some(command) {
            return false;
        }
        self.last = Some(command.to_owned());
        self.added.push(command.to_owned());
        true
    }

    /// Append new commands, so clients which run together do not overwrite each
    /// other. A failure is not worth a message.
    pub fn save(&mut self) {
        let new: String = self.added.drain(..).map(|c| c + "\n").collect();
        if !new.is_empty() {
            let file = OpenOptions::new().append(true).create(true).mode(0o600).open(&self.path);
            let _ = file.and_then(|mut f| f.write_all(&text::encode(&new)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage() {
        let path = std::env::temp_dir().join(format!("birdc_history_test_{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let (mut a, old) = History::load_from(path.clone());
        assert_eq!(old, Vec::<String>::new());
        assert!(a.add("show status"));
        assert!(!a.add("show status"));
        assert!(a.add("show route"));
        a.save();
        a.save();
        let (mut b, old) = History::load_from(path.clone());
        assert_eq!(old, ["show status", "show route"]);
        assert!(!b.add("show route"));
        assert!(b.add("down"));
        b.save();
        assert_eq!(fs::read_to_string(&path).unwrap(), "show status\nshow route\ndown\n");
        fs::remove_file(&path).unwrap();
    }
}
