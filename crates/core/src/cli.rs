//! Command line interface: sessions and commands (`nest/cli.c`,
//! `nest/cmds.c`).

use crate::conf::{CfResult, Parser};
use crate::sock::SockId;
use crate::Core;
use bird_lib::time::TimeFormat;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::rc::Rc;

/// Called repeatedly to produce long output in parts, until it returns `true`.
pub type CliCont = Box<dyn FnMut(&mut Core, &CliRef) -> bool>;
/// Parsed command ready to run. Its output ends by [`Cli::end`] or by the end
/// of a continuation set by [`Cli::set_cont`].
pub type CliAction = Box<dyn FnOnce(&mut Core, &CliRef)>;

/// Control session. Output methods work with a shared reference, so they can be
/// used while anything of [`Core`] is borrowed.
pub struct Cli {
    pub sock: Cell<SockId>,
    pub restricted: Cell<bool>,
    pub(crate) out: RefCell<String>,
    pub(crate) last_reply: Cell<i32>,
    pub(crate) cont: RefCell<Option<CliCont>>,
    /// Called when the session is closed during a continuation.
    pub(crate) cleanup: RefCell<Option<Box<dyn FnOnce(&mut Core)>>>,
    pub(crate) time_format: RefCell<Option<TimeFormat>>,
    pub(crate) log_mask: Cell<u32>,
    pub(crate) log_ring: RefCell<VecDeque<String>>,
    pub(crate) log_size: Cell<usize>,
}
pub type CliRef = Rc<Cli>;

impl Cli {
    /// Session without a connection, collecting its output.
    pub fn detached() -> CliRef {
        Rc::new(Cli {
            sock: Cell::new(SockId::NONE),
            restricted: Cell::new(false),
            out: Default::default(),
            last_reply: Cell::new(0),
            cont: Default::default(),
            cleanup: Default::default(),
            time_format: Default::default(),
            log_mask: Cell::new(0),
            log_ring: Default::default(),
            log_size: Cell::new(0),
        })
    }
    /// Reply with a code (`cli_printf`): negative codes mean that more lines
    /// follow. Newlines split the text to more lines with the same code.
    pub fn msg(&self, code: i32, text: fmt::Arguments<'_>) {
        let _ = (code, text);
        todo!()
    }
    /// Final empty reply `0000`.
    pub fn end(&self) {
        self.msg(0, format_args!(""))
    }
    /// Empty line between parts of output (`cli_separator`).
    pub fn separator(&self) {
        let c = self.last_reply.get();
        if c != 0 {
            self.msg(-c.abs(), format_args!(""))
        }
    }
    pub fn set_cont(&self, cont: CliCont) {
        *self.cont.borrow_mut() = Some(cont);
    }
    /// Set a continuation with a function which releases its resources, whether it
    /// finishes or the session is closed before. The function runs exactly once.
    pub fn set_cont_cleanup(&self, mut cont: CliCont, cleanup: Box<dyn FnOnce(&mut Core)>) {
        *self.cleanup.borrow_mut() = Some(cleanup);
        self.set_cont(Box::new(move |core, cli| {
            let done = cont(core, cli);
            if done {
                let cleanup = cli.cleanup.borrow_mut().take();
                if let Some(f) = cleanup {
                    f(core)
                }
            }
            done
        }));
    }
    /// Refuse the command in a restricted session.
    pub fn access_restricted(&self) -> bool {
        if self.restricted.get() {
            self.msg(8007, format_args!("Access denied"));
        }
        self.restricted.get()
    }
    /// Take the collected output of a detached session.
    pub fn take_output(&self) -> String {
        std::mem::take(&mut self.out.borrow_mut())
    }
}

/// `cli_msg!(cli, -1002, "{} up", name)`
#[macro_export]
macro_rules! cli_msg {
    ($cli:expr, $code:expr, $($a:tt)*) => { $cli.msg($code, format_args!($($a)*)) };
}

/// Definition of a command (`CF_CLI`).
pub struct CliCommand {
    /// Keywords separated by spaces, e.g. `show ospf state`.
    pub path: &'static str,
    /// Arguments as shown in the help.
    pub args: &'static str,
    pub help: &'static str,
    /// Parse the arguments after the keywords, without the end of the command.
    pub parse: fn(&mut Parser<'_>) -> CfResult<CliAction>,
}

#[derive(Default)]
pub struct CliState {
    pub sessions: Vec<CliRef>,
}

#[allow(unused_variables)]
impl Core {
    /// Start listening on a control socket.
    pub fn cli_listen(&mut self, cf: &crate::conf::CliConfig) -> Result<SockId, crate::sock::SkError> {
        todo!()
    }
    /// Run one command and collect its whole output; for tests.
    pub fn cli_run(&mut self, line: &str) -> String {
        todo!()
    }
}

/// Commands of the core; those of protocols are in their classes.
pub const CORE_COMMANDS: &[CliCommand] = crate::cmds::COMMANDS;
