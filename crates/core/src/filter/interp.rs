//! Execution of compiled filters (`filter/filter.c`, `filter/f-inst.c`).

use super::code::{argument_error, ec_construct, path_mask, Code, Inst, Op};
use super::{FilterResult, Line, Ty, Val};
use crate::attrs::Adata;
use crate::log::{log_rl_msg, Level, RateLimit};
use crate::proto::ProtoClassId;
use crate::sets::{self, SetItem};
use crate::table::{Rte, TableConfig};
use crate::{aspath, log_info, Core};
use bird_lib::{NetAddr, NetType};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Depth of function calls. The interpreter does not use the native stack for
/// them, so this only stops endless recursion.
const MAX_CALLS: usize = 4096;

/// `BA_AS_PATH`, needed by `roa_check` with one argument.
const EA_BGP_PATH: u16 = crate::attrs::ea_code(ProtoClassId::Bgp, 0x02);

/// Receiver of results of `bt_assert`: the result, text and line.
pub type AssertHook = Box<dyn FnMut(bool, &str, u32)>;

thread_local! {
    static ERROR_LIMIT: RefCell<RateLimit> = const { RefCell::new(RateLimit::log_default()) };
    static ASSERT_HOOK: RefCell<Option<AssertHook>> = const { RefCell::new(None) };
    /// Value stack kept for the next run to save allocations.
    static STACK: Cell<Vec<Val>> = const { Cell::new(Vec::new()) };
}

/// Set the function called by `bt_assert`, which is an error without it.
pub fn set_assert_hook(hook: Option<AssertHook>) {
    ASSERT_HOOK.with(|h| *h.borrow_mut() = hook);
}

/// Log a run-time error, with a limit on frequency.
pub(super) fn log_error(msg: std::fmt::Arguments<'_>) {
    ERROR_LIMIT.with(|l| log_rl_msg(&mut l.borrow_mut(), Level::Err, msg));
}

#[cfg(test)]
pub(super) fn reset_error_limit() {
    ERROR_LIMIT.replace(RateLimit::log_default());
}

/// Suspended caller of a function.
struct Frame {
    code: Rc<Code>,
    pc: usize,
    base: usize,
}

/// State of evaluation (`struct filter_state`).
struct Run<'a> {
    core: &'a Core,
    rte: Option<(&'a NetAddr, &'a mut Rte)>,
    args: &'a [Val],
    stack: Vec<Val>,
    /// Text printed and not logged yet.
    out: String,
    silent: bool,
}

/// End of evaluation before the end of code.
enum Stop {
    Result(FilterResult),
    /// Run-time error with the instruction line.
    Error(String),
}

impl From<String> for Stop {
    fn from(msg: String) -> Stop {
        Stop::Error(msg)
    }
}
impl From<&str> for Stop {
    fn from(msg: &str) -> Stop {
        Stop::Error(msg.into())
    }
}

/// Evaluate a line. The value is that left on the stack, or void.
pub(super) fn run(
    core: &Core,
    line: &Line,
    rte: Option<(&NetAddr, &mut Rte)>,
    args: &[Val],
    silent: bool,
) -> Result<Val, FilterResult> {
    let mut r = Run { core, rte, args, stack: STACK.take(), out: String::new(), silent };
    r.stack.clear();
    r.stack.extend_from_slice(args);
    let mut at = 0;
    let res = r.exec(line.0.clone(), &mut at);
    if !r.out.is_empty() {
        r.flush();
    }
    let val = r.stack.pop();
    // Do not keep an extreme amount of memory, nor references to attributes
    r.stack.clear();
    r.stack.shrink_to(1024);
    STACK.set(r.stack);
    match res {
        Ok(()) => Ok(val.unwrap_or_default()),
        Err(Stop::Result(res)) => Err(res),
        Err(Stop::Error(msg)) => {
            if !silent {
                log_error(format_args!("filters, line {at}: {msg}"));
            }
            Err(FilterResult::Error)
        }
    }
}

/// Element of a list by its index.
fn item<T: SetItem>(list: &Adata, i: usize) -> Option<T> {
    list.get(i * T::LEN..(i + 1) * T::LEN).map(T::get)
}

impl Run<'_> {
    fn flush(&mut self) {
        if !self.silent {
            log_info!("{}", self.out);
        }
        self.out.clear();
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or_default()
    }

    /// Current route.
    fn route(&mut self) -> Result<(&NetAddr, &mut Rte), Stop> {
        match &mut self.rte {
            Some((n, r)) => Ok((n, r)),
            None => Err("No route to access".into()),
        }
    }

    /// Pop a value of the type given by the instruction.
    fn arg(&mut self, n: usize, op: &Op, want: Ty) -> Result<Val, Stop> {
        let v = self.pop();
        if v.ty() != want {
            return Err(argument_error(n, op.name(), want, v.ty()).into());
        }
        Ok(v)
    }

    /// Pop two values of the given types.
    fn args(&mut self, op: &Op, want: [Ty; 2]) -> Result<(Val, Val), Stop> {
        let second = self.pop();
        let first = self.arg(1, op, want[0])?;
        if second.ty() != want[1] {
            return Err(argument_error(2, op.name(), want[1], second.ty()).into());
        }
        Ok((first, second))
    }

    /// Execute code of the top level and of all called functions. `line` is
    /// left at that of the last instruction.
    fn exec(&mut self, mut code: Rc<Code>, line: &mut u32) -> Result<(), Stop> {
        let mut frames: Vec<Frame> = Vec::new();
        let mut base = 0;
        let mut pc = 0;
        self.stack.resize(code.vars.max(self.stack.len()), Val::Void);

        loop {
            let Some(Inst { op, line: l }) = code.ops.get(pc) else {
                // The end of a function without `return`
                let Some(f) = frames.pop() else { return Ok(()) };
                self.stack.truncate(base);
                self.stack.push(Val::Void);
                (code, pc, base) = (f.code, f.pc, f.base);
                continue;
            };
            *line = *l;
            pc += 1;
            match op {
                Op::Const(v) => self.stack.push(v.clone()),
                Op::Builtin(b) => {
                    let at = self.stack.len().saturating_sub(b.args.len());
                    let args = &self.stack[at..];
                    for (i, (v, want)) in args.iter().zip(b.args).enumerate() {
                        if *want != Ty::Void && v.ty() != *want {
                            return Err(argument_error(i + 1, b.name, *want, v.ty()).into());
                        }
                    }
                    let v = (b.call)(args)?;
                    self.stack.truncate(at);
                    self.stack.push(v);
                }
                Op::Ec(kind) => {
                    let Val::Int(val) = self.arg(2, op, Ty::Int)? else { continue };
                    let key = self.pop();
                    self.stack.push(ec_construct(*kind, &key, val)?);
                }
                Op::PathMask(n) => {
                    let at = self.stack.len().saturating_sub(*n as usize);
                    let v = path_mask(&self.stack[at..])?;
                    self.stack.truncate(at);
                    self.stack.push(v);
                }
                Op::Format => {
                    let v = self.pop();
                    self.stack.push(Val::String(self.core.format_val(&v).into()));
                }

                Op::And(skip) | Op::Or(skip) => {
                    let v = self.arg(1, op, Ty::Bool)?;
                    if matches!(v, Val::Bool(b) if b == matches!(op, Op::Or(_))) {
                        self.stack.push(v);
                        pc += *skip as usize;
                    }
                }
                Op::JumpUnless(skip) => {
                    if let Val::Bool(false) = self.arg(1, op, Ty::Bool)? {
                        pc += *skip as usize;
                    }
                }
                Op::Jump(n) => pc += *n as usize,
                Op::JumpBack(n) => pc -= *n as usize,
                Op::Switch(s) => {
                    let v = self.pop();
                    let found = s.tree.as_ref().and_then(|t| t.find(&v));
                    pc += match found.and_then(|t| s.targets.get(t.branch as usize)) {
                        Some(t) => *t as usize,
                        None => s.default as usize,
                    };
                }

                Op::VarInit(v) | Op::VarSet(v) => self.stack[base + v.slot as usize] = {
                    let val = self.stack.pop().unwrap_or_default();
                    if val.ty() != v.ty {
                        return Err(argument_error(1, op.name(), v.ty, val.ty()).into());
                    }
                    val
                },
                Op::VarReset(v) => self.stack[base + v.slot as usize] = v.ty.empty(),
                Op::VarGet(slot) => self.stack.push(self.stack[base + *slot as usize].clone()),
                Op::ForInit(v) => {
                    let list = match self.arg(1, op, v.ty)? {
                        // AS numbers without boundaries of segments
                        Val::Path(p) => Val::Path(sets::from_iter(aspath::asns(&p))),
                        list => list,
                    };
                    let at = base + v.slot as usize;
                    self.stack[at] = list;
                    self.stack[at + 1] = Val::Int(0);
                }
                Op::ForNext { slot, exit } => {
                    let at = base + *slot as usize;
                    let Val::Int(pos) = self.stack[at + 1] else { continue };
                    let i = pos as usize;
                    let next = match &self.stack[at] {
                        Val::Path(l) => item(l, i).map(Val::Int),
                        Val::Clist(l) => item(l, i).map(Val::Pair),
                        Val::Eclist(l) => item(l, i).map(Val::Ec),
                        Val::Lclist(l) => item(l, i).map(Val::Lc),
                        Val::RoutesBlock(l) => l.get(i).map(|r| Val::Route(Some(Rc::new(r.clone())))),
                        _ => None,
                    };
                    match next {
                        Some(v) => {
                            self.stack[at + 1] = Val::Int(pos + 1);
                            self.stack[at + 2] = v;
                        }
                        None => pc += *exit as usize,
                    }
                }

                Op::Print => {
                    let v = self.pop();
                    if !self.silent {
                        self.out += &self.core.format_val(&v);
                    }
                }
                Op::Flush => self.flush(),
                Op::Die(res) => return Err(Stop::Result(*res)),

                Op::RtaGet { attr, current } => {
                    let v = match if *current { Val::Route(None) } else { self.arg(1, op, Ty::Route)? } {
                        Val::Route(Some(r)) => attr.get(&r.0, &r.1),
                        _ => {
                            let (n, r) = self.route()?;
                            attr.get(n, r)
                        }
                    };
                    self.stack.push(v);
                }
                Op::EaGet { attr, current } => {
                    let v = match if *current { Val::Route(None) } else { self.arg(1, op, Ty::Route)? } {
                        Val::Route(Some(r)) => attr.get(&r.1),
                        _ => attr.get(self.route()?.1),
                    };
                    self.stack.push(v);
                }
                Op::RtaSet(attr) => {
                    self.route()?;
                    let v = self.arg(1, op, attr.ty())?;
                    let core = self.core;
                    attr.set(core, self.route()?.1, v)?;
                }
                Op::EaSet(attr) => {
                    self.route()?;
                    let v = self.arg(1, op, attr.f_type)?;
                    attr.set(self.route()?.1, v);
                }
                Op::EaUnset(attr) => attr.unset(self.route()?.1),

                Op::Routes => {
                    let routes = self.args.iter().find(|a| matches!(a, Val::RoutesBlock(_)));
                    self.stack.push(routes.ok_or("Routes are available only for merging of routes")?.clone());
                }

                Op::Return => {
                    let v = self.pop();
                    let Some(f) = frames.pop() else {
                        return Err(match v {
                            Val::Bool(true) => Stop::Result(FilterResult::Accept),
                            Val::Bool(false) => Stop::Result(FilterResult::Reject),
                            _ => "Can't return non-bool from non-function".into(),
                        });
                    };
                    self.stack.truncate(base);
                    self.stack.push(v);
                    (code, pc, base) = (f.code, f.pc, f.base);
                }
                Op::Call(_) | Op::CallSelf(..) => {
                    let (name, args, callee) = match op {
                        Op::Call(f) => (&f.name, f.args.len(), f.body.get().map(|l| l.0.clone())),
                        Op::CallSelf(name, args) => (name, *args as usize, Some(code.clone())),
                        _ => continue,
                    };
                    let callee = callee.ok_or("Function without a body")?;
                    if frames.len() >= MAX_CALLS {
                        return Err(format!("Recursion too deep in function {name}").into());
                    }
                    let new_base = self.stack.len().saturating_sub(args);
                    self.stack.resize(new_base + callee.vars.max(args), Val::Void);
                    let caller = std::mem::replace(&mut code, callee);
                    frames.push(Frame { code: caller, pc, base });
                    (base, pc) = (new_base, 0);
                }
                Op::Drop => drop(self.pop()),

                Op::RoaCheck { table, explicit } => {
                    let res = if *explicit {
                        match self.args(op, [Ty::Net, Ty::Int])? {
                            (Val::Net(n), Val::Int(asn)) => self.roa_check(table, &n, asn)?,
                            _ => 0,
                        }
                    } else {
                        let (n, r) = self.route()?;
                        let path = r.attrs.eattrs.find(EA_BGP_PATH).ok_or("Missing AS_PATH attribute")?;
                        let asn = aspath::last(path.val.data()).unwrap_or(0);
                        let n = n.clone();
                        self.roa_check(table, &n, asn)?
                    };
                    self.stack.push(Val::Enum(Ty::EnumRoa, res));
                }
                Op::AspaCheck(table) => {
                    let args = self.args(op, [Ty::Path, Ty::Bool])?;
                    if table.addr_type != NetType::Aspa {
                        return Err("Table type must be ASPA".into());
                    }
                    let t = self.core.tables.get(table.table.get()).ok_or("Missing ASPA table")?;
                    let res = match args {
                        (Val::Path(p), Val::Bool(up)) => t.aspa_check(&p, up) as u32,
                        _ => 0,
                    };
                    self.stack.push(Val::Enum(Ty::EnumAspa, res));
                }

                Op::Assert(text) => {
                    let ok = matches!(self.arg(1, op, Ty::Bool)?, Val::Bool(true));
                    // The hook may run other filters, so it is not borrowed then
                    let hook = ASSERT_HOOK.with(|h| h.borrow_mut().take());
                    let mut hook = hook.ok_or("No bt_assert hook registered, can't assert")?;
                    hook(ok, text, *l);
                    // Restore it, unless it has set another one
                    ASSERT_HOOK.with(|h| {
                        h.borrow_mut().get_or_insert(hook);
                    });
                }
            }
        }
    }

    fn roa_check(&self, table: &TableConfig, n: &NetAddr, asn: u32) -> Result<u32, Stop> {
        if !matches!(table.addr_type, NetType::Roa4 | NetType::Roa6) {
            return Err("Table type must be either ROA4 or ROA6".into());
        }
        let t = self.core.tables.get(table.table.get()).ok_or("Missing ROA table")?;
        let wanted = if n.net_type() == NetType::Ip4 { NetType::Roa4 } else { NetType::Roa6 };
        // Unknown when the table is for another family
        Ok(if table.addr_type == wanted { t.roa_check(n, asn) as u32 } else { 0 })
    }
}
