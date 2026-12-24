//! Input without line editing (`client/birdcl.c`), used also by `birdc` when
//! its input is not a terminal or a terminal without control sequences.

use crate::connection::IdleHandler;
use crate::reply::Reply;
use crate::{fail, Entry, Input, PROMPT};
use bird_lib::text;
use std::io::{self, BufRead, Write};

pub struct PlainInput {
    /// Copy commands to the output, as the terminal does not do it.
    pub echo: bool,
}

impl Input for PlainInput {
    fn next(&mut self) -> Entry {
        print_now(PROMPT);
        let mut line = vec![];
        match io::stdin().lock().read_until(b'\n', &mut line) {
            Ok(n) if n > 0 => {}
            _ => {
                print_now("\n");
                return Entry::End;
            }
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let line = text::decode(&line).into_owned();
        if self.echo {
            print_now(&format!("{line}\n"));
        }
        if line.trim_end_matches([' ', '\t']).ends_with('?') {
            Entry::Help(line)
        } else {
            Entry::Command(line)
        }
    }

    fn idle_handler(&mut self) -> Box<dyn IdleHandler> {
        Box::new(PlainHandler { is_terminal: !self.echo })
    }
}

/// Output of the main thread is flushed at this moment, so there is no need for
/// a buffer.
fn print_now(text: &str) {
    let mut out = io::stdout().lock();
    if out.write_all(&text::encode(text)).and_then(|()| out.flush()).is_err() {
        std::process::exit(1);
    }
}

struct PlainHandler {
    is_terminal: bool,
}

impl IdleHandler for PlainHandler {
    fn message(&mut self, reply: Reply<'_>) {
        let Some(text) = reply.text() else { return };
        let text = text::decode(&text);
        // Overwrite the prompt and display it again.
        match self.is_terminal {
            true => print_now(&format!("\r{text}\n{PROMPT}")),
            false => print_now(&format!("{text}\n")),
        }
    }
    fn closed(&mut self, reason: &str) {
        if self.is_terminal {
            print_now("\n");
        }
        fail(reason)
    }
}
