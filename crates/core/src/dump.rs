//! Texts with the internal state of the daemon for debugging (`struct dump_request`).

use std::fmt;

/// Size of parts in which a dump is written.
const PART_SIZE: usize = 1 << 16;

/// Output of functions which describe the state. The whole text may be larger than what it
/// describes, so it is passed on in parts.
#[derive(Default)]
pub struct Dump<'a> {
    text: String,
    /// Takes parts of the text. They are collected when there is none.
    sink: Option<&'a mut dyn FnMut(&str)>,
}

impl<'a> Dump<'a> {
    /// Pass the output of `f` to `sink` in parts.
    pub fn run(sink: &'a mut dyn FnMut(&str), f: impl FnOnce(&mut Dump<'_>)) {
        let mut dump = Dump { text: String::with_capacity(PART_SIZE + 1024), sink: Some(sink) };
        f(&mut dump);
        dump.flush(0);
    }
    /// The whole output of `f`.
    pub fn text(f: impl FnOnce(&mut Dump<'_>)) -> String {
        let mut dump = Dump::default();
        f(&mut dump);
        dump.text
    }

    pub fn push_str(&mut self, s: &str) {
        self.text.push_str(s);
        self.flush(PART_SIZE);
    }
    pub fn push(&mut self, c: char) {
        self.text.push(c);
    }
    /// Get rid of the text when it is longer than `limit`.
    fn flush(&mut self, limit: usize) {
        if self.text.len() > limit {
            if let Some(sink) = &mut self.sink {
                sink(&self.text);
                self.text.clear();
            }
        }
    }
}

impl fmt::Write for Dump<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}
impl std::ops::AddAssign<&str> for Dump<'_> {
    fn add_assign(&mut self, s: &str) {
        self.push_str(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn parts() {
        let fill = |d: &mut Dump<'_>| {
            for i in 0..100_000 {
                write!(d, "{i}").unwrap();
                d.push(',');
                *d += "\n";
            }
        };
        let (mut text, mut sizes) = (String::new(), vec![]);
        let mut sink = |part: &str| {
            text += part;
            sizes.push(part.len());
        };
        Dump::run(&mut sink, fill);
        assert!(sizes.len() > 10 && sizes.iter().all(|n| *n <= PART_SIZE + 100), "{sizes:?}");
        assert_eq!(text, Dump::text(fill));
        Dump::run(&mut |_| panic!("nothing to write"), |_| {});
    }
}
