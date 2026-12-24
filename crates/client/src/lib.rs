//! Clients of the control socket, `birdc` and `birdcl` (`client/`).
//!
//! The protocol is a sequence of commands, one per line, and of answers with
//! numeric codes. Abbreviated commands are expanded here, the daemon needs full
//! keywords.

pub mod commands;
mod connection;
mod console;
mod history;
mod options;
mod plain;
mod readline;
mod reply;
pub mod table;

use bird_lib::text;
use commands::{CommandTree, Expansion};
use connection::{Connection, IdleHandler, Next, MAX_COMMAND};
use console::Console;
use options::Options;
use plain::PlainInput;
use readline::ReadlineInput;
use std::cell::RefCell;
use std::io::{IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;
use std::rc::Rc;

const PROMPT: &str = "bird> ";

/// What the user wants.
enum Entry {
    Command(String),
    /// Show what may follow the text.
    Help(String),
    End,
    Interrupt,
}

/// Source of commands.
trait Input {
    fn next(&mut self) -> Entry;
    fn idle_handler(&mut self) -> Box<dyn IdleHandler>;
}

/// Print a message and exit.
fn fail(message: &str) -> ! {
    complain(message);
    std::process::exit(1)
}
/// Print an error. It may have a name which is not in UTF-8.
fn complain(message: &str) {
    let mut line = text::encode(message).into_owned();
    line.push(b'\n');
    let _ = std::io::stderr().write_all(&line);
}

struct Client {
    tree: Rc<CommandTree>,
    connection: Rc<RefCell<Connection>>,
    console: Console,
}

/// Whether to go on after a command.
#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Quit,
}

impl Client {
    /// Show the answer to the current command.
    fn finish(&mut self) -> Result<(), String> {
        self.console.begin();
        let mut connection = self.connection.borrow_mut();
        loop {
            let next = match connection.next_line(false)? {
                Next::Wait => {
                    self.console.flush();
                    connection.next_line(true)?
                }
                line => line,
            };
            if matches!(next, Next::Line(line) if self.console.show(line)) {
                self.console.flush();
                return Ok(());
            }
        }
    }

    fn execute(&mut self, command: &str) -> Result<(), String> {
        self.connection.borrow_mut().send(command)?;
        self.finish()
    }

    fn print(&mut self, text: &str) {
        self.console.print(&text::encode(text));
        self.console.flush();
    }

    /// Process a command of the user. The error is fatal.
    fn submit(&mut self, line: &str) -> Result<Flow, String> {
        // The daemon would take the next line for another command.
        let line = line.replace(['\n', '\r'], " ");
        let command = match self.tree.expand(&line) {
            Expansion::Command(c) => c,
            Expansion::Failure(text) => {
                self.console.last_code = 9001;
                self.print(&text);
                return Ok(Flow::Continue);
            }
        };
        match command.split(' ').next() {
            Some("exit" | "quit") => return Ok(Flow::Quit),
            Some("help") => self.print("Press `?' for context sensitive help.\n"),
            _ if text::encode(&command).len() > MAX_COMMAND => {
                self.console.last_code = 9001;
                self.print("Input too long.\n")
            }
            _ => self.execute(&command)?,
        }
        Ok(Flow::Continue)
    }

    /// Execute the only command. Returns whether it was successful.
    fn run_once(&mut self, command: &str) -> Result<bool, String> {
        if command.ends_with(" ?") || command == "?" {
            let help = self.tree.help(command);
            self.print(&help);
            return Ok(true);
        }
        self.submit(command)?;
        Ok(self.console.last_code < 8000)
    }

    fn run_interactive(&mut self, mut input: Box<dyn Input>) -> Result<ExitCode, String> {
        self.connection.borrow().set_idle_handler(input.idle_handler());
        loop {
            match input.next() {
                Entry::Command(line) if line.is_empty() => {}
                Entry::Command(line) => {
                    if self.submit(&line)? == Flow::Quit {
                        return Ok(ExitCode::SUCCESS);
                    }
                }
                Entry::Help(line) => {
                    let help = self.tree.help(&line);
                    self.print(&help);
                }
                Entry::End => return Ok(ExitCode::SUCCESS),
                // As if the signal killed the process.
                Entry::Interrupt => return Ok(ExitCode::from(130)),
            }
        }
    }
}

/// Variant of the client.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// `birdc`
    Full,
    /// `birdcl`
    Light,
}

fn run(variant: Variant, options: Options) -> Result<ExitCode, String> {
    let mut client = Client {
        tree: Rc::new(CommandTree::new(table::COMMANDS)),
        connection: Rc::new(RefCell::new(Connection::open(&options.socket)?)),
        console: Console::new(options.verbose),
    };
    // The daemon introduces itself.
    client.finish()?;
    if options.restricted {
        client.execute("restrict")?;
    }
    if let Some(command) = options.command {
        let is_ok = client.run_once(&command)?;
        return Ok(ExitCode::from(!is_ok as u8));
    }

    let is_terminal = std::io::stdin().is_terminal();
    if is_terminal {
        bird_sys::tty::restore_when_killed()
            .map_err(|e| format!("tcgetattr: {}", connection::error_text(&e)))?;
        client.console.use_pager = true;
    }
    let input: Box<dyn Input> = if is_terminal && variant == Variant::Full && readline::is_usable() {
        let input = ReadlineInput::new(client.tree.clone(), client.connection.clone());
        Box::new(input.map_err(|e| e.to_string())?)
    } else {
        Box::new(PlainInput { echo: !is_terminal })
    };
    client.run_interactive(input)
}

/// The whole program.
pub fn main(variant: Variant) -> ExitCode {
    let mut args = std::env::args_os().map(|a| text::decode(a.as_bytes()).into_owned());
    let name = args.next().unwrap_or_else(|| "birdc".into());
    let result = Options::parse(&name, args).and_then(|options| run(variant, options));
    result.unwrap_or_else(|message| {
        complain(&message);
        ExitCode::FAILURE
    })
}
