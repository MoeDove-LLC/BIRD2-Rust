//! Output of answers with a pager.

use crate::reply::Reply;
use bird_sys::tty::{window_size, KeyReader};
use std::io::{self, BufWriter, Stdout, Write};

pub struct Console {
    out: BufWriter<Stdout>,
    verbose: bool,
    /// Stop after every page.
    pub use_pager: bool,
    page: Page,
    /// The user does not want the rest of the answer.
    skip: bool,
    pub last_code: u16,
}

/// Position in a page of the terminal.
struct Page {
    rows: usize,
    columns: usize,
    used: usize,
}

/// Rows left for the prompt and for `--More--`.
const RESERVED: usize = 2;

impl Page {
    fn new((rows, columns): (u16, u16)) -> Page {
        Page { rows: rows.into(), columns: columns.into(), used: RESERVED }
    }
    /// Returns whether the page is full.
    fn add(&mut self, text: &[u8]) -> bool {
        let width = String::from_utf8_lossy(text).chars().count();
        self.used += width.div_ceil(self.columns).max(1);
        self.used >= self.rows
    }
}

impl Console {
    pub fn new(verbose: bool) -> Console {
        let out = BufWriter::with_capacity(1 << 16, io::stdout());
        let page = Page::new((25, 80));
        Console { out, verbose, use_pager: false, page, skip: false, last_code: 0 }
    }

    /// Prepare for an answer.
    pub fn begin(&mut self) {
        self.skip = false;
        if self.use_pager {
            self.page = Page::new(window_size().unwrap_or((25, 80)));
        }
    }

    /// Print a line of an answer. Returns whether it is the last one.
    pub fn show(&mut self, line: &[u8]) -> bool {
        let reply = Reply::parse(line);
        if let Reply::Coded { code, .. } = reply {
            self.last_code = code;
        }
        if !self.skip {
            if let Some(mut text) = reply.render(self.verbose) {
                let is_full = self.page.add(&text);
                text.push(b'\n');
                self.print(&text);
                if self.use_pager && is_full && !reply.is_last() {
                    self.wait_for_key();
                }
            }
        }
        reply.is_last()
    }

    /// Print a text. There is nobody to talk to when it is not possible, for
    /// example in `birdc show route | head`.
    pub fn print(&mut self, text: &[u8]) {
        if self.out.write_all(text).is_err() {
            std::process::exit(1);
        }
    }
    pub fn flush(&mut self) {
        if self.out.flush().is_err() {
            std::process::exit(1);
        }
    }

    /// Space shows the next page, Enter the next line and `q` skips the rest
    /// (`more`).
    fn wait_for_key(&mut self) {
        // Switch the echo off first, the user may be fast.
        let keys = KeyReader::new();
        self.print(b"--More--\r");
        self.flush();
        let is_known = |key: &u8| matches!(key, b' ' | b'\n' | b'\r' | b'q');
        let key = keys.ok().and_then(|keys| std::iter::from_fn(|| keys.read()).find(is_known));
        match key {
            Some(b' ') => self.page.used = RESERVED,
            Some(b'\n' | b'\r') => self.page.used -= 1,
            // The terminal may be gone.
            _ => self.skip = true,
        }
        self.print(b"        \r");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages() {
        let mut p = Page::new((5, 10));
        assert!(!p.add(b""));
        assert!(!p.add(b"0123456789"));
        assert!(p.add(b"0123"));
        let mut p = Page::new((5, 10));
        assert!(!p.add("áéíóúáéíóúá".as_bytes()));
        assert!(p.add(b"01234567890"));
    }
}
