//! Input with line editing, history and completion (`client/birdc.c`).

use crate::commands::{CommandTree, Names};
use crate::connection::{Connection, IdleHandler};
use crate::history::History;
use crate::reply::Reply;
use crate::{fail, Entry, Input, PROMPT};
use bird_lib::text;
use rustyline::completion::{Completer, Pair};
use rustyline::config::Configurer;
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::MemHistory;
use rustyline::validate::Validator;
use rustyline::{
    Cmd, CompletionType, ConditionalEventHandler, Config, Context, Editor, Event, EventContext, EventHandler,
    ExternalPrinter, Helper, KeyEvent, RepeatCount,
};
use std::cell::RefCell;
use std::io::ErrorKind;
use std::rc::Rc;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Line and cursor position at the time when `?` was pressed.
type HelpRequest = Arc<Mutex<Option<(String, usize)>>>;

/// Can lines be edited on this terminal? The editor does nothing on these, for example in
/// a shell inside of Emacs.
pub fn is_usable() -> bool {
    let term = std::env::var("TERM").unwrap_or_default().to_ascii_lowercase();
    !["dumb", "cons25", "emacs"].contains(&term.as_str())
}

pub struct ReadlineInput {
    editor: Editor<LineHelper, MemHistory>,
    history: Arc<Mutex<History>>,
    help_request: HelpRequest,
    /// Line to be edited again after its help was displayed.
    unfinished: Option<(String, usize)>,
}

impl ReadlineInput {
    pub fn new(
        tree: Rc<CommandTree>,
        connection: Rc<RefCell<Connection>>,
    ) -> Result<ReadlineInput, ReadlineError> {
        let config = Config::builder()
            .completion_type(CompletionType::List)
            .max_history_size(usize::MAX)?
            // Pasted lines are commands, not one long text.
            .bracketed_paste(false)
            .build();
        let stored = MemHistory::with_config(&config);
        let mut editor = Editor::with_history(config, stored)?;
        editor.enable_synchronized_output(false);
        let (history, old) = History::load();
        for line in old {
            editor.add_history_entry(line)?;
        }
        let help_request = HelpRequest::default();
        let handler = Box::new(HelpKey { request: help_request.clone() });
        editor.bind_sequence(KeyEvent::from('?'), EventHandler::Conditional(handler));
        editor.set_helper(Some(LineHelper { tree, connection, current: RefCell::default() }));
        let history = Arc::new(Mutex::new(history));
        Ok(ReadlineInput { editor, history, help_request, unfinished: None })
    }
}

impl Input for ReadlineInput {
    fn next(&mut self) -> Entry {
        let line = loop {
            let line = match self.unfinished.take() {
                Some((line, pos)) => self.editor.readline_with_initial(PROMPT, line.split_at(pos)),
                None => self.editor.readline(PROMPT),
            };
            match line {
                // An octet which is not in UTF-8 was typed. The editor gives up then, so go
                // on without that.
                Err(ReadlineError::Io(e)) if e.kind() == ErrorKind::InvalidData => {
                    let current = self.editor.helper().map(|h| h.current.take()).unwrap_or_default();
                    self.unfinished = Some((current.clone(), current.len()));
                }
                line => break line,
            }
        };
        if let Some((line, pos)) = lock(&self.help_request).take() {
            let context = format!("{}?", &line[..pos]);
            self.unfinished = Some((line, pos));
            return Entry::Help(context);
        }
        match line {
            Ok(line) => {
                if !line.is_empty() && lock(&self.history).add(&line) {
                    let _ = self.editor.add_history_entry(&line);
                }
                Entry::Command(line)
            }
            Err(ReadlineError::Interrupted) => Entry::Interrupt,
            Err(_) => Entry::End,
        }
    }

    fn idle_handler(&mut self) -> Box<dyn IdleHandler> {
        let messages = self.editor.create_external_printer().ok().map(start_printer);
        Box::new(EditingHandler { messages, history: self.history.clone() })
    }
}

impl Drop for ReadlineInput {
    fn drop(&mut self) {
        lock(&self.history).save();
    }
}

/// The printer waits until the editor takes a message, therefore it needs its
/// own thread.
fn start_printer(mut printer: impl ExternalPrinter + Send + 'static) -> Sender<String> {
    let (sender, messages) = channel();
    thread::spawn(move || messages.into_iter().try_for_each(|m| printer.print(m)));
    sender
}

struct EditingHandler {
    messages: Option<Sender<String>>,
    history: Arc<Mutex<History>>,
}

impl IdleHandler for EditingHandler {
    fn message(&mut self, reply: Reply<'_>) {
        if let (Some(m), Some(text)) = (&self.messages, reply.text()) {
            let _ = m.send(format!("{}\n", text::decode(&text)));
        }
    }
    fn closed(&mut self, reason: &str) {
        lock(&self.history).save();
        bird_sys::tty::restore();
        println!();
        fail(reason)
    }
}

/// Handler of the `?` key (`input_help`).
struct HelpKey {
    request: HelpRequest,
}

/// Whether the position is in a string or in a set or path mask, where the
/// question mark has another meaning.
fn is_quoted(line: &str) -> bool {
    let (mut in_string, mut brackets) = (false, 0);
    for c in line.chars() {
        match c {
            '"' => in_string = !in_string,
            '[' if !in_string => brackets += 1,
            ']' if !in_string => brackets -= 1,
            _ => {}
        }
    }
    in_string || brackets != 0
}

impl ConditionalEventHandler for HelpKey {
    fn handle(&self, _: &Event, n: RepeatCount, _: bool, ctx: &EventContext) -> Option<Cmd> {
        let (line, pos) = (ctx.line(), ctx.pos());
        if n != 1 || is_quoted(&line[..pos]) {
            return None;
        }
        // Leave the editor to make space for the help.
        *lock(&self.request) = Some((line.to_owned(), pos));
        Some(Cmd::AcceptLine)
    }
}

struct LineHelper {
    tree: Rc<CommandTree>,
    connection: Rc<RefCell<Connection>>,
    /// The edited line after its last change.
    current: RefCell<String>,
}

impl LineHelper {
    /// Ask the daemon for names of a kind.
    fn names(&self, kind: Names) -> Vec<String> {
        let command = match kind {
            Names::Protocols => "show symbols protocol",
            Names::Tables => "show symbols table",
            Names::Filters => "show symbols filter",
        };
        let answer = self.connection.borrow_mut().query(command);
        let mut names: Vec<String> =
            answer.iter().filter_map(|l| Some(l.split_once('\t')?.0.trim_end().to_owned())).collect();
        names.sort();
        names
    }
}

impl Completer for LineHelper {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, _: &Context<'_>) -> rustyline::Result<(usize, Vec<Pair>)> {
        let completion = self.tree.complete(&line[..pos]);
        let word = &line[completion.start..pos];
        let mut pairs: Vec<Pair> = completion
            .candidates
            .into_iter()
            .map(|c| Pair { display: c.help, replacement: c.text })
            .collect();
        if let Some(kind) = completion.names {
            let names = self.names(kind).into_iter().filter(|n| n.starts_with(word));
            pairs.extend(names.map(|n| Pair { display: n.clone(), replacement: n }));
        }
        if let [only] = &mut pairs[..] {
            only.replacement.push(' ');
        }
        Ok((completion.start, pairs))
    }
}

impl Highlighter for LineHelper {}
impl Hinter for LineHelper {
    type Hint = String;
    /// There are no hints, but this is called after every change.
    fn hint(&self, line: &str, _: usize, _: &Context<'_>) -> Option<String> {
        line.clone_into(&mut self.current.borrow_mut());
        None
    }
}
impl Validator for LineHelper {}
impl Helper for LineHelper {}

#[cfg(test)]
mod tests {
    use super::is_quoted;

    #[test]
    fn question_marks() {
        for (line, want) in [
            ("show route ", false),
            ("show route where bgp_path ~ [= 1 ", true),
            ("show route where bgp_path ~ [= 1 ? =] ", false),
            ("show protocols \"b", true),
            ("show protocols \"b[\" ", false),
        ] {
            assert_eq!(is_quoted(line), want, "{line}");
        }
    }
}
