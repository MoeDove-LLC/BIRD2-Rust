//! Execution of compiled filters (`filter/filter.c`, `filter/f-inst.c`).

use super::code::{argument_error, ec_construct, path_mask, Code, Op, Place};
use super::methods::Call;
use super::route::StaticAttr;
use super::{DynAttr, FilterResult, Line, Ty, Val};
use crate::aspath::Origin;
use crate::attrs::{Adata, BgpInput, BgpRole};
use crate::conf::Report;
use crate::log::{log_rl_msg, Level, RateLimit};
use crate::proto::ProtoClassId;
use crate::sets::SetItem;
use crate::table::{Aspa, Rte, Table, TableConfig};
use crate::{aspath, Core};
use bird_lib::{NetAddr, NetType};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Depth of function calls. The interpreter does not use the native stack for
/// them, so this only stops endless recursion.
const MAX_CALLS: usize = 4096;

/// `BA_AS_PATH` for origin and session validation.
const EA_BGP_PATH: u16 = crate::attrs::ea_code(ProtoClassId::Bgp, 0x02);

/// Receiver of results of `bt_assert`: the result, text and line.
pub type AssertHook = Box<dyn FnMut(bool, &str, u32)>;

thread_local! {
    static ERROR_LIMIT: RefCell<RateLimit> = const { RefCell::new(RateLimit::log_default()) };
    static ASSERT_HOOK: RefCell<Option<AssertHook>> = const { RefCell::new(None) };
    /// Slots kept for the next run to save allocations.
    static SLOTS: Cell<Vec<Val>> = const { Cell::new(Vec::new()) };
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
struct Frame<'a> {
    code: &'a Code,
    pc: usize,
    base: usize,
}

/// Route which a filter works with.
pub(super) enum RouteArg<'a, 'r> {
    Own(&'a mut Rte),
    Import(&'a mut Rte, &'a Received),
    /// It is copied before the first change.
    Shared(&'a mut Cow<'r, Rte>),
}

/// One snapshot for this invocation and all its callees. Keep just a
/// shared path handle so a subsequent policy write can replace the path.
pub(super) struct Received {
    session: BgpInput,
    path: Option<Adata>,
}

impl Received {
    pub(super) fn new(r: &Rte) -> Option<Self> {
        Some(Self { session: r.bgp_input()?, path: r.attrs.eattrs.get_data(EA_BGP_PATH).cloned() })
    }
}

#[derive(Clone, Copy)]
pub(super) enum EvalMode<'a> {
    Runtime,
    Silent,
    Config(Report<'a>),
}

impl EvalMode<'_> {
    fn report(self, level: Level, msg: std::fmt::Arguments<'_>) {
        match self {
            EvalMode::Config(report) => report(level, msg),
            EvalMode::Silent => {}
            EvalMode::Runtime if level == Level::Err => log_error(msg),
            EvalMode::Runtime => crate::log::log_msg(level, msg),
        }
    }
}

/// State of evaluation (`struct filter_state`).
struct Run<'a, 'r> {
    core: &'a Core,
    rte: Option<(&'a NetAddr, RouteArg<'a, 'r>)>,
    args: &'a [Val],
    /// Text printed and not logged yet.
    out: String,
    mode: EvalMode<'a>,
    /// First effective origin used by an implicit check in this export.
    checked_origin: Option<u32>,
    /// Attributes which were set to an undefined list by this run
    undefined: SmallVec<[u16; 4]>,
}
/// Variables and intermediate results of all running functions
struct Slots {
    list: Vec<Val>,
    /// End of those which were used
    end: usize,
}
impl Slots {
    /// Make place up to the given number.
    fn reserve(&mut self, end: usize) {
        self.end = self.end.max(end);
        if self.list.len() < self.end {
            self.list.resize(self.end, Val::Void);
        }
    }
    /// Keep the memory for the next run, but no references to attributes and not an
    /// extreme amount.
    fn keep(mut self) {
        const MAX: usize = 256;
        self.list[..self.end].iter_mut().for_each(|v| put(v, Val::Void));
        if self.end > MAX {
            self.list.truncate(MAX);
            self.list.shrink_to(MAX);
        }
        SLOTS.set(self.list);
    }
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
    rte: Option<(&NetAddr, RouteArg)>,
    args: &[Val],
    mode: EvalMode<'_>,
) -> Result<Val, FilterResult> {
    let mut r =
        Run { core, rte, args, out: String::new(), mode, checked_origin: None, undefined: SmallVec::new() };
    let mut slots = Slots { list: SLOTS.take(), end: 0 };
    slots.reserve((line.0.slots as usize).max(args.len()));
    slots.list[..args.len()].clone_from_slice(args);
    let mut at = 0;
    let res = r.exec(&line.0, &mut slots, &mut at);
    let res = r.check_export_origin(res);
    if !r.out.is_empty() {
        r.flush();
    }
    let val = line.0.result.map(|slot| std::mem::take(&mut slots.list[slot as usize]));
    slots.keep();
    match res {
        Ok(()) => Ok(val.unwrap_or_default()),
        Err(Stop::Result(FilterResult::Accept)) if line.changes_route() => {
            // RFC 9234 section 5. A unicast OTC cannot be erased by a policy
            // on an intermediate hop, even when neither peer negotiates roles.
            if let Ok((n, route)) = r.route() {
                // BGP checks its own target AFI/SAFI after export policy.
                // An IP table can receive multicast and labelled paths too.
                if n.net_type().is_ip()
                    && route.attrs.eattrs.otc_changed()
                    && route.src.uses_unicast_otc()
                    && !core
                        .channels
                        .get(core.rt.export_to.get())
                        .is_some_and(|ch| core.protos[ch.proto].class.id == ProtoClassId::Bgp)
                {
                    mode.report(Level::Err, format_args!("filters, line {at}: cannot change or remove OTC"));
                    return Err(FilterResult::Reject);
                }
            }
            Err(FilterResult::Accept)
        }
        Err(Stop::Result(res)) => Err(res),
        Err(Stop::Error(msg)) => {
            mode.report(Level::Err, format_args!("filters, line {at}: {msg}"));
            Err(FilterResult::Error)
        }
    }
}

/// Replace a value. Old ones usually need no cleanup, which is expensive otherwise.
#[inline(always)]
fn put(slot: &mut Val, v: Val) {
    if slot.is_plain() {
        std::mem::forget(std::mem::replace(slot, v));
    } else {
        *slot = v;
    }
}

#[inline(always)]
fn check_type(n: usize, op: &Op, want: Ty, v: &Val) -> Result<(), Stop> {
    #[cold]
    fn wrong(n: usize, op: &Op, want: Ty, got: Ty) -> Stop {
        argument_error(n, op.name(), want, got).into()
    }
    if v.ty() == want {
        Ok(())
    } else {
        Err(wrong(n, op, want, v.ty()))
    }
}

/// Element of a list by its index.
fn item<T: SetItem>(list: &Adata, i: usize) -> Option<T> {
    list.get(i * T::LEN..(i + 1) * T::LEN).map(T::get)
}

impl<'a> Run<'a, '_> {
    fn flush(&mut self) {
        self.mode.report(Level::Info, format_args!("{}", self.out));
        self.out.clear();
    }

    /// Current route.
    fn route(&self) -> Result<(&NetAddr, &Rte), Stop> {
        match &self.rte {
            Some((n, RouteArg::Own(r) | RouteArg::Import(r, _))) => Ok((n, r)),
            Some((n, RouteArg::Shared(r))) => Ok((n, r)),
            None => Err("No route to access".into()),
        }
    }
    fn route_mut(&mut self) -> Result<&mut Rte, Stop> {
        match &mut self.rte {
            Some((_, RouteArg::Own(r) | RouteArg::Import(r, _))) => Ok(r),
            Some((_, RouteArg::Shared(r))) => Ok(r.to_mut()),
            None => Err("No route to access".into()),
        }
    }
    /// Dynamic attribute of the current route
    fn attr(&self, a: &DynAttr) -> Result<Val, Stop> {
        if !self.undefined.is_empty() && self.undefined.contains(&a.code) {
            return Ok(a.f_type.empty());
        }
        Ok(a.get(self.route()?.1))
    }
    fn set_attr(&mut self, a: &DynAttr, v: Val) -> Result<(), Stop> {
        if !self.undefined.is_empty() {
            self.undefined.retain(|c| *c != a.code);
        }
        if !v.is_defined() {
            self.undefined.push(a.code);
        }
        a.set(self.route_mut()?, v);
        Ok(())
    }
    fn static_attr(&self, a: StaticAttr) -> Result<Val, Stop> {
        let (n, r) = self.route()?;
        Ok(a.get(n, r))
    }

    /// Execute code of the top level and of all called functions. `line` is
    /// left at that of the last instruction.
    fn exec(&mut self, mut code: &'a Code, slots: &mut Slots, line: &mut u32) -> Result<(), Stop> {
        let mut frames: SmallVec<[Frame<'a>; 8]> = SmallVec::new();
        let (mut pc, mut base) = (0, 0);
        // Slots from the first one of the present function
        let mut own = &mut slots.list[..];

        /// Slot of the present function
        macro_rules! slot {
            ($i:expr) => {
                own[$i as usize]
            };
        }
        /// Reference to an argument. An attribute gets its value to the variable `attr`.
        macro_rules! arg {
            ($arg:expr, $attr:ident) => {
                match $arg {
                    Place::Slot(s) => &slot!(s),
                    Place::Const(i) => &code.values[i as usize],
                    Place::Ea(i) => {
                        $attr = self.attr(&code.attrs[i as usize])?;
                        &$attr
                    }
                    Place::Rta(a) => {
                        $attr = self.static_attr(a)?;
                        &$attr
                    }
                    Place::None => &Val::Void,
                }
            };
        }

        loop {
            let Some(inst) = code.ops.get(pc) else {
                // The end of a function without `return`
                let Some(f) = frames.pop() else { return Ok(()) };
                put(&mut slot!(0), Val::Void);
                (code, pc, base) = (f.code, f.pc, f.base);
                own = &mut slots.list[base..];
                continue;
            };
            *line = inst.line;
            pc += 1;
            let attr;
            match &inst.op {
                Op::Load => {
                    let v = arg!(inst.arg, attr).copy();
                    put(&mut slot!(inst.to), v);
                }
                Op::Builtin(b) => {
                    let other;
                    let y = arg!(inst.arg, attr);
                    /// Call the function and store its result.
                    macro_rules! call {
                        ($f:ident(first, y), $result:expr) => {{
                            let x = arg!(inst.first, other);
                            call!($f(x, y), $result)
                        }};
                        ($f:ident($($x:ident),*), $result:expr) => {
                            match $f($($x),*) {
                                Ok(v) => put(&mut slot!(inst.to), $result(v)),
                                Err(e) => return Err(b.explain(e, &[$($x),*]).into()),
                            }
                        };
                    }
                    match b.call {
                        Call::Bool1(f) => call!(f(y), Val::Bool),
                        Call::Int1(f) => call!(f(y), Val::Int),
                        Call::Val1(f) => call!(f(y), |v| v),
                        Call::Bool2(f) => call!(f(first, y), Val::Bool),
                        Call::Int2(f) => call!(f(first, y), Val::Int),
                        Call::Val2(f) => call!(f(first, y), |v| v),
                        Call::Val3(f) => {
                            let (x1, x2) = (&slot!(inst.to), &slot!(inst.to + 1));
                            call!(f(x1, x2, y), |v| v)
                        }
                    }
                }
                Op::Test { function, on, skip } => {
                    let other;
                    let y = arg!(inst.arg, attr);
                    let result = match function.call {
                        Call::Bool1(f) => f(y).map_err(|e| function.explain(e, &[y])),
                        Call::Bool2(f) => {
                            let x = arg!(inst.first, other);
                            f(x, y).map_err(|e| function.explain(e, &[x, y]))
                        }
                        _ => continue,
                    };
                    pc += if result? == *on { *skip as usize } else { 1 };
                }
                Op::Ec(kind) => {
                    let val = arg!(inst.arg, attr);
                    check_type(2, &inst.op, Ty::Int, val)?;
                    let Val::Int(val) = *val else { continue };
                    let v = ec_construct(*kind, &slot!(inst.to), val)?;
                    put(&mut slot!(inst.to), v);
                }
                Op::PathMask(n) => {
                    let at = inst.to as usize;
                    let v = path_mask(&own[at..at + *n as usize])?;
                    put(&mut slot!(inst.to), v);
                }
                Op::Set(s) => {
                    let at = inst.to as usize;
                    let values = &own[at..at + s.count as usize];
                    let v = match self.mode {
                        EvalMode::Config(_) => s.build(values)?,
                        _ => s.cached(values)?,
                    };
                    put(&mut slot!(inst.to), v);
                }
                Op::Format => {
                    let v = self.core.format_val(arg!(inst.arg, attr)).into();
                    put(&mut slot!(inst.to), Val::String(v));
                }

                Op::And(skip) | Op::Or(skip) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Bool, v)?;
                    let is_or = matches!(inst.op, Op::Or(_));
                    if matches!(*v, Val::Bool(b) if b == is_or) {
                        put(&mut slot!(inst.to), Val::Bool(is_or));
                        pc += *skip as usize;
                    }
                }
                Op::JumpUnless(skip) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Bool, v)?;
                    if let Val::Bool(false) = v {
                        pc += *skip as usize;
                    }
                }
                Op::JumpIf(skip) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Bool, v)?;
                    if let Val::Bool(true) = v {
                        pc += *skip as usize;
                    }
                }
                Op::Jump(n) => pc += *n as usize,
                Op::JumpBack(n) => pc -= *n as usize,
                Op::Switch(s) => {
                    let v = arg!(inst.arg, attr);
                    let found = s.labels.as_ref().and_then(|l| l.branch(v));
                    pc += match found.and_then(|b| s.targets.get(b as usize)) {
                        Some(t) => *t as usize,
                        None => s.default as usize,
                    };
                }

                Op::VarInit(var) | Op::VarSet(var) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, var.ty, v)?;
                    let v = v.copy();
                    put(&mut slot!(var.slot), v);
                }
                Op::VarReset(var) => put(&mut slot!(var.slot), var.ty.empty()),
                Op::ForInit(var) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, var.ty, v)?;
                    let v = v.copy();
                    put(&mut slot!(var.slot), v);
                    put(&mut slot!(var.slot + 1), Val::Int(0));
                }
                Op::ForNext { slot, exit } => {
                    let slot = usize::from(*slot);
                    let Val::Int(pos) = slot!(slot + 1) else { continue };
                    let (i, mut next) = (pos as usize, pos + 1);
                    let v = match &slot!(slot) {
                        Val::Path(p) => {
                            next = pos;
                            aspath::next(p, &mut next).map(Val::Int)
                        }
                        Val::Clist(l) => item(l, i).map(Val::Pair),
                        Val::Eclist(l) => item(l, i).map(Val::Ec),
                        Val::Lclist(l) => item(l, i).map(Val::Lc),
                        Val::RoutesBlock(l) => l.get(i).map(|r| Val::Route(Some(Rc::new(r.clone())))),
                        _ => None,
                    };
                    match v {
                        Some(v) => {
                            put(&mut slot!(slot + 1), Val::Int(next));
                            put(&mut slot!(slot + 2), v);
                        }
                        None => pc += *exit as usize,
                    }
                }

                Op::Print => {
                    let v = arg!(inst.arg, attr);
                    if !matches!(self.mode, EvalMode::Silent) {
                        self.out += &self.core.format_val(v);
                    }
                }
                Op::Flush => self.flush(),
                Op::Die(res) => return Err(Stop::Result(*res)),

                Op::RtaGet(a) => {
                    let route = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Route, route)?;
                    let v = match route {
                        Val::Route(Some(r)) => a.get(&r.0, &r.1),
                        _ => self.static_attr(*a)?,
                    };
                    put(&mut slot!(inst.to), v);
                }
                Op::EaGet => {
                    let Some(a) = code.attr(inst.first) else { continue };
                    let route = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Route, route)?;
                    let v = match route {
                        Val::Route(Some(r)) => a.get(&r.1),
                        _ => self.attr(a)?,
                    };
                    put(&mut slot!(inst.to), v);
                }
                Op::RtaSet(a) => {
                    self.route()?;
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, a.ty(), v)?;
                    let (core, v) = (self.core, v.clone());
                    a.set(core, self.route_mut()?, v)?;
                }
                Op::EaSet => {
                    let Some(a) = code.attr(inst.first) else { continue };
                    self.route()?;
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, a.f_type, v)?;
                    let v = v.copy();
                    self.set_attr(a, v)?;
                }
                Op::EaChange(f) => {
                    let (Call::Val2(call), Some(a)) = (&f.call, code.attr(inst.first)) else { continue };
                    let y = arg!(inst.arg, attr);
                    let call = |x: &Val| call(x, y).map_err(|e| f.explain(e, &[x, y]));
                    if !self.undefined.is_empty() || !a.change_list(self.route_mut()?, call)? {
                        let v = call(&self.attr(a)?)?;
                        self.set_attr(a, v)?;
                    }
                }
                Op::EaUnset => {
                    let Some(a) = code.attr(inst.first) else { continue };
                    a.unset(self.route_mut()?);
                }

                Op::Routes => {
                    let routes = self.args.iter().find(|a| matches!(a, Val::RoutesBlock(_)));
                    let v = routes.ok_or("Routes are available only for merging of routes")?.clone();
                    put(&mut slot!(inst.to), v);
                }

                Op::Return => {
                    let v = arg!(inst.arg, attr);
                    let Some(f) = frames.pop() else {
                        return Err(match v {
                            Val::Bool(true) => Stop::Result(FilterResult::Accept),
                            Val::Bool(false) => Stop::Result(FilterResult::Reject),
                            _ => "Can't return non-bool from non-function".into(),
                        });
                    };
                    // The first slot of a function is that of its result.
                    let v = v.copy();
                    put(&mut slot!(0), v);
                    (code, pc, base) = (f.code, f.pc, f.base);
                    own = &mut slots.list[base..];
                }
                Op::Call(_) | Op::CallSelf(_) => {
                    let (name, callee): (_, &'a Code) = match &inst.op {
                        Op::Call(f) => (&f.name, &f.body.get().ok_or("Function without a body")?.0),
                        Op::CallSelf(f) => (&f.0, code),
                        _ => continue,
                    };
                    if frames.len() >= MAX_CALLS {
                        return Err(format!("Recursion too deep in function {name}").into());
                    }
                    frames.push(Frame { code, pc, base });
                    base += inst.to as usize;
                    // There is always a place for the result.
                    slots.reserve(base + callee.slots.max(1) as usize);
                    own = &mut slots.list[base..];
                    (code, pc) = (callee, 0);
                }
                Op::Drop => {}

                Op::RoaCheck { table, explicit } => {
                    let res = if *explicit {
                        let (net, asn) = (&slot!(inst.to), arg!(inst.arg, attr));
                        check_type(1, &inst.op, Ty::Net, net)?;
                        check_type(2, &inst.op, Ty::Int, asn)?;
                        match (net, asn) {
                            (Val::Net(n), Val::Int(asn)) => self.roa_check(table, n, *asn)?,
                            _ => 0,
                        }
                    } else {
                        self.implicit_roa_check(table)?
                    };
                    put(&mut slot!(inst.to), Val::Enum(Ty::EnumRoa, res));
                }
                Op::AspaCheck(table) => {
                    let (path, upstream) = (&slot!(inst.to), arg!(inst.arg, attr));
                    check_type(1, &inst.op, Ty::Path, path)?;
                    check_type(2, &inst.op, Ty::Bool, upstream)?;
                    let t = self.aspa_table(table)?;
                    let res = match (path, upstream) {
                        (Val::Path(p), Val::Bool(up)) => t.aspa_check(p, *up) as u32,
                        _ => 0,
                    };
                    put(&mut slot!(inst.to), Val::Enum(Ty::EnumAspa, res));
                }
                Op::AspaSession(table) => {
                    let res = self.aspa_session(table)?;
                    put(&mut slot!(inst.to), Val::Enum(Ty::EnumAspa, res as u32));
                }

                Op::Assert(text) => {
                    let v = arg!(inst.arg, attr);
                    check_type(1, &inst.op, Ty::Bool, v)?;
                    let ok = matches!(v, Val::Bool(true));
                    // The hook may run other filters, so it is not borrowed then
                    let hook = ASSERT_HOOK.with(|h| h.borrow_mut().take());
                    let mut hook = hook.ok_or("No bt_assert hook registered, can't assert")?;
                    hook(ok, text, inst.line);
                    // Restore it, unless it has set another one
                    ASSERT_HOOK.with(|h| {
                        h.borrow_mut().get_or_insert(hook);
                    });
                }
            }
        }
    }

    fn aspa_table(&self, table: &TableConfig) -> Result<&Table, Stop> {
        if table.addr_type != NetType::Aspa {
            return Err("Table type must be ASPA".into());
        }
        self.core.tables.get(table.table.get()).ok_or_else(|| "Missing ASPA table".into())
    }

    fn aspa_session(&self, table: &TableConfig) -> Result<Aspa, Stop> {
        let Some((n, RouteArg::Import(_, received))) = &self.rte else {
            return Err("Missing receiving BGP session for aspa_check_session".into());
        };
        let input = &received.session;
        if input.is_interior {
            return Err("aspa_check_session requires eBGP outside the confederation".into());
        }
        if input.remote_as == 0 {
            return Err("Missing neighbor AS for aspa_check_session".into());
        }
        if !matches!((input.afi, input.safi, n.net_type()), (1, 1, NetType::Ip4) | (2, 1, NetType::Ip6)) {
            return Err("aspa_check_session requires IPv4 or IPv6 unicast".into());
        }
        // Use the effective local role even if the neighbor advertised no role.
        let role = input.local_role.ok_or("Missing local BGP role for aspa_check_session")?;
        let path = received.path.as_deref().ok_or("Missing received AS_PATH for aspa_check_session")?;
        let t = self.aspa_table(table)?;
        // A transparent route server does not prepend its own AS.
        if role != BgpRole::RsClient && aspath::first(path) != Some(input.remote_as) {
            return Ok(Aspa::Invalid);
        }
        let upstream = match role {
            BgpRole::Customer => false,
            BgpRole::Provider | BgpRole::Peer | BgpRole::RsServer | BgpRole::RsClient => true,
        };
        Ok(t.aspa_check(path, upstream))
    }

    fn implicit_roa_check(&mut self, table: &TableConfig) -> Result<u32, Stop> {
        let (n, r) = self.route()?;
        if let Some(asn) = self.export_origin(r)? {
            let value = self.roa_check(table, n, asn)?;
            if self.checked_origin.replace(asn).is_some_and(|old| old != asn) {
                return Err("BGP origin changed between implicit roa_check calls".into());
            }
            Ok(value)
        } else {
            let path = r.attrs.eattrs.get_data(EA_BGP_PATH).ok_or("Missing AS_PATH attribute")?;
            let source = r.src.class.rte.roa_origin;
            let asn = match aspath::origin(path) {
                Origin::As(asn) => asn,
                Origin::Unknown => 0,
                // The original source survives import replay and a pipe.
                Origin::Own => source
                    .and_then(|origin| origin(&r.src, None))
                    .ok_or("Missing receiving BGP session for roa_check")?,
            };
            self.roa_check(table, n, asn)
        }
    }

    /// Non-BGP exports (including Pipe) retain the origin of the received route.
    fn export_origin(&self, r: &Rte) -> Result<Option<u32>, Stop> {
        let Some(channel) = self.core.channels.get(self.core.rt.export_to.get()) else { return Ok(None) };
        let target = &self.core.protos[channel.proto];
        let Some(project) = target.class.rte.roa_origin else { return Ok(None) };
        target
            .main_source
            .as_ref()
            .and_then(|to| project(to, Some(r)))
            .map(Some)
            .ok_or_else(|| "Missing exporting BGP session for roa_check".into())
    }

    /// Recheck only the projected origin. Running the filter a second time
    /// could repeat mutations, function calls and policy side effects.
    fn check_export_origin(&self, res: Result<(), Stop>) -> Result<(), Stop> {
        if let (Err(Stop::Result(FilterResult::Accept)), Some(expected)) = (&res, self.checked_origin) {
            let (_, r) = self.route()?;
            if self.export_origin(r)? != Some(expected) {
                return Err("BGP origin changed after implicit roa_check".into());
            }
        }
        res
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{log_capture, EchoRing};
    use crate::testutil::{temp_dir, DUMMY};

    #[test]
    fn candidate_diagnostics_leave_runtime_errors_alone() {
        let mut core = Core::new(vec![&DUMMY]);
        let bad = "function candidate_failure() -> int { return 1 + candidate_failure(); }";
        let running = format!("{bad} protocol dummy {{}}");
        core.config = Some(Rc::new(core.config_parse_str("active", &running).unwrap()));
        let ring = EchoRing::new(Level::Err.mask(), 65536, core.waker());
        let path = temp_dir("candidate-error").join("bird.conf");
        let invalid = format!("{bad} define bad_result = candidate_failure(); protocol dummy {{}}");
        std::fs::write(&path, &invalid).unwrap();
        core.params.config_name = path;
        let error = "filters, line 1: Recursion too deep in function candidate_failure";

        reset_error_limit();
        // A shared borrow catches any attempt to charge the bucket, regardless of
        // test speed or the time since the preceding error.
        ERROR_LIMIT.with_borrow(|_| {
            for (command, code) in [
                ("configure check", "8002 "),
                ("configure", "8002 "),
                ("configure check (candidate_failure())", "9001 "),
                ("configure soft timeout (candidate_failure())", "9001 "),
            ] {
                let (reply, log) = log_capture(|| core.cli_run(command));
                assert!(reply.contains(&format!("<ERR> {error}")), "{reply}");
                assert!(reply.contains(code) && reply.contains("Runtime error while evaluating expression"));
                assert!(!reply.contains("see log for details"));
                assert!(log.is_empty(), "{log:?}");
            }
            let (parsed, log) = log_capture(|| core.config_parse_str("invalid", &invalid));
            assert_eq!(
                parsed.unwrap_err().msg,
                "Runtime error while evaluating expression; see log for details"
            );
            assert_eq!(log, [(Level::Err, error.to_owned())]);
            let (parsed, _) =
                log_capture(|| core.config_parse_str("t.conf", "define a = net;\nprotocol dummy {}"));
            assert_eq!(
                parsed.unwrap_err().to_string(),
                "t.conf:1:12 Runtime error while evaluating expression; see log for details"
            );
            let (_, log) = log_capture(|| core.async_config());
            assert!(log.iter().any(|(_, s)| s == error));
            assert!(log.iter().any(|(_, s)| s.contains("Runtime error while evaluating expression")));
        });
        assert!(!std::iter::from_fn(|| ring.pop()).any(|s| s == error || s.contains("candidate-error")));
        let (reply, log) = log_capture(|| core.cli_run("eval candidate_failure()"));
        assert_eq!(reply, "8008 runtime error\n");
        assert_eq!(log, [(Level::Err, error.to_string())]);
        assert!(std::iter::from_fn(|| ring.pop()).any(|s| s == error));
    }
}
