//! Definitions, control flow, sameness and limits.

use super::eval::eval;
use super::*;

/// Core with a committed configuration.
fn with(text: &str) -> Core {
    let mut core = core();
    let cf = log_capture(|| parse(&mut core, text)).0.unwrap_or_else(|e| panic!("{e}\n{text}"));
    core.config = Some(Rc::new(cf));
    core
}
/// Result of an expression after definitions.
fn result(defs: &str, expr: &str) -> String {
    eval(&mut with(defs), expr).join("; ")
}
/// Warnings and a possible error of a configuration.
fn messages(text: &str) -> Vec<String> {
    let mut core = core();
    let (res, log) = log_capture(|| parse(&mut core, text));
    log.into_iter().map(|m| m.1).chain(res.err()).collect()
}

#[test]
fn recursion() {
    let defs = "function f(int n) -> int { if n = 0 then return 0; return 1 + f(n - 1); }
        function endless(int n) -> int { return 1 + endless(n + 1); }
        function tail() -> int { tail(); return 1; }";
    // The original does not check the limit of 4096 values and frames
    assert_eq!(result(defs, "f(4000)"), "= 4000");
    let error = |f| format!("= runtime error; # <ERR> filters, line {f}: Recursion too deep in function ");
    assert_eq!(result(defs, "f(5000)"), error(1) + "f");
    assert_eq!(result(defs, "endless(0)"), error(2) + "endless");
    assert_eq!(result(defs, "tail()"), error(3) + "tail");
    // The state is not left over
    let mut core = with(defs);
    for _ in 0..3 {
        eval(&mut core, "endless(0)");
        assert_eq!(eval(&mut core, "f(10) + f(20)"), ["= 30"]);
    }
}

/// The original accepts 10000 parentheses and up to 5000 nested blocks, so
/// configurations with thousands of levels work with the usual stack of 8 MB.
#[test]
fn deep_nesting() {
    let test = || {
        let paren = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
        assert_eq!(result("", &paren), "= 1");
        for open in ["{ ", "if 1 = 1 then { ", "if 1 = 2 then return 1; else { ", "case 1 { 1: "] {
            let f = format!("function f() -> int {{ {} return 5; {} return 6; }}", open.repeat(1500), "}".repeat(1500));
            assert_eq!(result(&f, "f()"), "= 5", "{open}");
        }
    };
    std::thread::Builder::new().stack_size(8 << 20).spawn(test).unwrap().join().unwrap();
}

/// Nesting is limited, so even a hostile text does not exhaust the stack.
#[test]
fn nesting() {
    let deep = |n: usize, open: &str, inner: &str, close: &str| open.repeat(n) + inner + &close.repeat(n);
    let cases = [("(", "1", ")"), ("!(", "true", ")"), ("(1 + ", "1", ")"), ("id(", "1", ")"), ("1 + (", "1", ")")];
    for (open, inner, close) in cases {
        let expr = |n| deep(n, open, inner, close);
        let defs = "function id(int x) { return x; }";
        assert!(!result(defs, &expr(100)).contains("nested too"), "{open}");
        assert_eq!(result(defs, &expr(100_000)), "= Expression or commands nested too deep", "{open}");
    }
    let body = |n| format!("function f() -> int {{ {} return 5; }}", deep(n, "if 1 = 1 then { ", "", "}"));
    assert_eq!(result(&body(50), "f()"), "= 5");
    assert_eq!(messages(&body(100_000)), ["Expression or commands nested too deep"]);
    // No recursion here
    assert_eq!(result("", &format!("{}true", "!".repeat(100_000))), "= TRUE");
    assert_eq!(result("", &vec!["1"; 50_000].join(" + ")), "= 50000");
    assert_eq!(result("", &format!("+empty+{}.len", ".prepend(1)".repeat(1000))), "= 1000");
}

#[test]
fn variables() {
    let defs = "
        function shadow(int x) -> int { { int x = 5; x = x + 1; } { int y = 7; { int z = y; x = x + z; } } return x; }
        function reused() -> string { { int a = 5; } { int b; return format(b); } }
        function empty() -> string { int a; bool b; string c; bgppath d; clist e; int set f; prefix set g; ip h;
            return format(a) ++ format(b) ++ format(c) ++ format(d) ++ format(e) ++ format(f) ++ format(g) ++ format(h); }
        function order(int a; int b; int c) -> int int d; { d = a * 100 + b * 10 + c; return d; }
        function pass(int a) -> int { int b = a; a = 5; return b + order(a, b, order(1, 2, 3)); }";
    let mut core = with(defs);
    assert_eq!(eval(&mut core, "shadow(3)"), ["= 10"]);
    // A new variable does not have the old value of the slot
    assert_eq!(eval(&mut core, "reused()"), ["= (void)"]);
    assert_eq!(eval(&mut core, "empty()"), ["= (void)(void)(void)(path )(clist )(void)(void)(void)"]);
    assert_eq!(eval(&mut core, "order(1, 2, 3)"), ["= 123"]);
    assert_eq!(eval(&mut core, "pass(2)"), ["= 645"]);

    let many = |n: usize| format!("function f() {{ {} }}", (0..n).map(|i| format!("int var{i};")).collect::<String>());
    assert_eq!(messages(&many(255)), [""; 0]);
    assert_eq!(messages(&many(256)), ["Too many variables, at most 255 allowed"]);
}

/// All chains of three conditions, which are constant or not, with and without commands
/// and `else`, and with something behind them.
#[test]
fn constant_and_variable_conditions() {
    // Text and value of a condition. The variables are `t` and `f`.
    let conditions = [("t", true), ("f", false), ("true", true), ("false", false), ("(t && f)", false)];
    let (mut defs, mut calls, mut expected) = (String::new(), vec![], String::new());
    for n in 0..5 * 5 * 5 * 8 {
        let arms = [n % 5, n / 5 % 5, n / 25 % 5].map(|i| conditions[i]);
        let (last, empty) = (n / 125 % 2 == 1, n / 250);
        let body = |i: usize| if empty == i { "{ }".to_string() } else { format!("{{ s = s ++ \"{i}\"; }}") };
        let mut text: Vec<_> = (0..3).map(|i| format!("if {} then {}", arms[i].0, body(i))).collect();
        text.extend(last.then(|| body(3)));
        let used = arms.iter().position(|a| a.1).or(last.then_some(3)).filter(|i| *i != empty);
        expected += &used.map_or(String::new(), |i| i.to_string());
        expected.push(';');
        let chain = text.join(" else ");
        defs += &format!("function f{n}(bool t; bool f) -> string {{ string s = \"\"; {chain} return s ++ \";\"; }}\n");
        calls.push(format!("f{n}(true, false)"));
    }
    assert_eq!(result(&defs, &calls.join(" ++ ")), format!("= {expected}"));

    // The same branches for a variable and a constant value
    let defs: String = ["a", "1", "2", "3", "4"]
        .map(|v| format!("function c{v}(int a) -> int {{ int r = 9; case {v} {{ 1: r = 1; else: r = 0; 2..3: if a = 3 then r = 3; else r = 2; }} return r; }}\n"))
        .concat();
    let calls = "ca(1) * 1000 + ca(2) * 100 + ca(3) * 10 + ca(4)";
    assert_eq!(result(&defs, calls), "= 1230");
    assert_eq!(result(&defs, "c1(1) * 1000 + c2(2) * 100 + c3(3) * 10 + c4(4)"), "= 1230");
}

#[test]
fn control_flow() {
    let defs = "
        function first(bgppath p; int set s) -> int { for int i in p do { if i ~ s then return i; } return 0; }
        function pairs(bgppath p) -> int { int n; n = 0; for int i in p do for int j in p do if i < j then n = n + 1; return n; }
        function ecs(eclist l) -> string { string s = \"\"; for ec e in l do s = s ++ format(e); return s; }
        function lcs(lclist l) -> int { int n = 0; for lc e in l do n = n + e.data1; return n; }
        function coms(clist l) -> int { int n = 0; for pair e in l do { int k = e.data; n = n + k; } return n; }
        function changed(bgppath p) -> int { int n = 0; for int i in p do { p.prepend(i); n = n + 1; } return n; }
        function grade(int n) -> int {
            if n < 10 then return 1; else if n < 20 then { if n = 15 then return 15; } else if n < 30 then return 3;
            else return 4;
            return 2; }
        function label(pair p) -> int { case p { (1,2): return 1; (2,*): return 2; (5..6,7..8): return 3; } return 0; }
        function net_kind(prefix n) -> int { case n.type { NET_IP4: return 4; NET_IP6: return 6; else : return 0; } }
        function address(ip a) -> int { case a { 10.0.0.0..10.255.255.255: return 1; ::1: return 2; else: return 3; } }
        function quads(quad a) -> int { case a { 10.0.0.0..10.255.255.255: return 1; 1.2.3.4: return 2; } return 3; }
        function strange(int a) -> int { case a { (1,2): return 1; else: return 2; } }
        function twice(int a) -> string {
            string s = \"\";
            if a = 1 then s = \"a\"; else { s = s ++ \"b\"; }
            if a = 2 then s = s ++ \"c\"; else if a = 3 then s = s ++ \"d\"; else s = s ++ \"e\";
            if a = 4 then s = s ++ \"f\";
            if a = 5 then { if a > 1 then s = s ++ \"g\"; else return s; if a > 2 then s = s ++ \"h\"; }
            return s; }";
    let mut core = with(defs);
    let cases = [
        ("first(+empty+.prepend(3).prepend(2).prepend(1), [2..9])", "2"),
        ("first(+empty+, [2..9])", "0"),
        ("pairs(+empty+.prepend(3).prepend(2).prepend(1))", "3"),
        ("ecs(--empty--.add((rt,1,2)).add((ro,3,4)))", "(rt, 1, 2)(ro, 3, 4)"),
        ("lcs(---empty---.add((1,2,3)).add((4,5,6)))", "7"),
        ("coms(-empty-.add((1,2)).add((3,4)))", "6"),
        ("changed(+empty+.prepend(3).prepend(2))", "2"),
        ("grade(5) * 10000 + grade(12) * 1000 + grade(25) * 100 + grade(99)", "12304"),
        ("grade(15)", "15"),
        ("label((1,2)) * 1000 + label((2,3)) * 100 + label((6,8)) * 10 + label((7,7))", "1230"),
        ("net_kind(10.0.0.0/8) + net_kind(::/0) + net_kind(1:2 10.0.0.0/8)", "10"),
        ("address(10.1.1.1) * 100 + address(::1) * 10 + address(9.9.9.9)", "123"),
        ("quads(10.1.1.1) * 100 + quads(1.2.3.4) * 10 + quads(9.9.9.9)", "123"),
        // The original takes the first branch
        ("strange(5)", "2"),
        // Conditions one after another are independent
        ("format(twice(1)) ++ twice(2) ++ twice(3) ++ twice(4) ++ twice(5)", "aebcbdbefbegh"),
        ("idx(3)", "syntax error, unknown symbol idx"),
    ];
    for (expr, expected) in cases {
        assert_eq!(eval(&mut core, expr), [format!("= {expected}")], "{expr}");
    }
}

/// Text of `printn` is not lost when nothing follows, unlike in the original.
#[test]
fn printing() {
    let defs = "
        function a() -> int { printn \"a\"; return 1; }
        function b() -> int { print \"b\"; print; printn \"c\", 1; print \"d\"; return 1; }
        function c() -> int { printn \"x\"; return 1 / a(); }
        function d(int x) -> int { printn \"y\"; return 1 / x; }";
    let mut core = with(defs);
    assert_eq!(eval(&mut core, "a()"), ["= 1", "# <INFO> a"]);
    assert_eq!(eval(&mut core, "b()"), ["= 1", "# <INFO> b", "# <INFO> ", "# <INFO> c1d"]);
    assert_eq!(eval(&mut core, "c()"), ["= 1", "# <INFO> xa"]);
    let error = "# <ERR> filters, line 5: Mother told me not to divide by 0";
    assert_eq!(eval(&mut core, "d(0)"), ["= runtime error", "# <INFO> y", error]);
}

/// What is not in the original.
#[test]
fn additions() {
    let defs = "function nothing(int x) { if x = 1 then return; print \"two\"; }
        function mixed(int x; int y) -> bool { return x ~ [1] || y ~ [2] && true; }
        filter unused { bgp_path.prepend(1); accept; }
        define COMMUNITIES = --empty--.add((rt, 1.2.3.4, 5)).add((rt, 1, 2));";
    let mut core = with(defs);
    let cases = [
        ("nothing(1)", "= (void)"),
        ("nothing(2)", "= (void); # <INFO> two"),
        ("17 % 5 * 2", "= 4"),
        ("5 % 0", "= filter preevaluation, line 1: Mother told me not to divide by 0"),
        ("aspa_check_session(master4)", "= Table type must be ASPA"),
        ("COMMUNITIES ~ [(rt, 1.2.3.4, *)]", "= TRUE"),
        ("COMMUNITIES ~ [(rt, 1.2.3.4, 6..7)]", "= FALSE"),
        ("COMMUNITIES ~ [(rt, 1.2.3.5, *)]", "= FALSE"),
        ("COMMUNITIES.delete([(rt, 1.2.3.4, *)])", "= (eclist (rt, 1, 2))"),
        ("9 ~ [1, (2,3), 9]", "= TRUE; # <WARN> Mixed types in set: int and pair, ignoring (2,3)"),
        ("(flow4 { dst 10.0.0.0/8; proto 6; dport 80..90, 443; }).flow_dport", "= [80..90, 443]"),
        ("80 ~ (flow4 { dst 10.0.0.0/8; }).flow_dport", "= TRUE"),
        ("(flow4 { dst 10.0.0.0/8; proto = 6; }).flow_proto", "= [6]"),
        ("RTS_PERF ~ [RTS_PERF, RTS_EVPN]", "= TRUE"),
        ("1.2.3.4.mask(40)", "= 1.2.3.4"),
        ("1::1.mask(200)", "= 1::1"),
        ("(mpls 100).label", "= 100"),
        // Errors in the original, as `!` is applied first
        ("!6 ~ [6]", "= FALSE"),
        ("!10.0.0.0/8 ~ [::/0+] && !1 + 1 = 3", "= TRUE"),
        ("!!6 ~ [6]", "= TRUE"),
    ];
    for (expr, expected) in cases {
        assert_eq!(eval(&mut core, expr).join("; "), expected, "{expr}");
    }
}

/// `format()` in the original cuts texts longer than 1024 bytes.
#[test]
fn long_texts() {
    let expr = format!("format(+empty+{})", ".prepend(4200000000)".repeat(400));
    let text = result("", &expr);
    assert_eq!(text.len(), "= (path )".len() + 400 * 11 - 1);
    assert!(text.ends_with(" 4200000000)"));
}

/// Bodies of functions which differ in one thing each.
const BODIES: &[&str] = &[
    "return (1, 2, 3) ~ [(1, 2, x), (4, 5, 6)];",
    "return (1, 2, 3) ~ [(1, 2, y), (4, 5, 6)];",
    "return (1, 2, 3) ~ [(1, 3, x), (4, 5, 6)];",
    "return (1, 2, 3) ~ [(1, 2, x), (4, 5, 7)];",
    "return (1, 2, 3) ~ [(1, 2, x)];",
    "return (1, 2) ~ [(1..2, x)];",
    "return (1, 2) ~ [(*, x)];",
    "return (rt, 1, 2) ~ [(rt, x, *)];",
    "return (rt, 1, 2) ~ [(rt, x, 0..65535)];",
    "return (rt, 1, 2) ~ [(ro, x, *)];",
    "return 1 ~ [(x)];",
    "return 1;",
    "return 2;",
    "return true;",
    "return (1,1);",
    "return 1.2.3.4;",
    "return 1::1;",
    "return \"a\";",
    "return \"b\";",
    "return 10.0.0.0/8;",
    "return 10.0.0.0/9;",
    "return 1:2;",
    "return 01:02:03:04:05:06;",
    "return hex:01:02;",
    "return hex:01:03;",
    "return (1,2,3);",
    "return (rt,1,2);",
    "return (ro,1,2);",
    "return RTS_BGP;",
    "return SCOPE_HOST;",
    "return +empty+;",
    "return -empty-;",
    "return --empty--;",
    "return ---empty---;",
    "return [1];",
    "return [1, 2];",
    "return [1..2];",
    "return [(1,2)];",
    "return [];",
    "return [10.0.0.0/8];",
    "return [10.0.0.0/8+];",
    "return [10.0.0.0/8{9,10}];",
    "return [= 1 =];",
    "return [= 1 2 =];",
    "return [= 1..2 =];",
    "return [= ? =];",
    "return [= * =];",
    "return [= 1 + =];",
    "return [= [1] =];",
    "return [= [2] =];",
    "return x;",
    "return y;",
    "return x + y;",
    "return y + x;",
    "return x - y;",
    "return x = y;",
    "return x < y;",
    "return y < x;",
    "return x <= y;",
    "return x ~ [1];",
    "return x !~ [1];",
    "return x = 1 && y = 1;",
    "return x = 1 || y = 1;",
    "return !(x = 1);",
    "return -empty-.add((x, 1));",
    "return -empty-.delete((x, 1));",
    "return (x, y);",
    "return (x, y, 1);",
    "return (rt, x, y);",
    "return (ro, x, y);",
    "return (generic, x, y);",
    "return [= x =];",
    "return [= x y =];",
    "return format(x);",
    "return from_hex(format(x));",
    "return defined(x);",
    "return net;",
    "return from;",
    "return bgp_path;",
    "return bgp_community;",
    "return rip_metric;",
    "return ospf_tag;",
    "return krt_lock_mtu;",
    "return krt_lock_window;",
    "return a_one;",
    "return a_two;",
    "from = 1.2.3.4;",
    "gw = 1.2.3.4;",
    "rip_metric = 1;",
    "ospf_tag = 1;",
    "krt_lock_mtu = true;",
    "krt_lock_window = true;",
    "unset(rip_metric);",
    "unset(ospf_tag);",
    "unset(krt_lock_mtu);",
    "unset(krt_lock_window);",
    "print x;",
    "printn x;",
    "print y;",
    "print x, y;",
    "accept;",
    "reject;",
    "error;",
    "accept \"x\";",
    "x = 1;",
    "x = 2;",
    "y = 1;",
    "int z; z = 1;",
    "int z = 1;",
    "int z;",
    "bool z;",
    "one();",
    "other();",
    "print one();",
    "if x = 1 then y = 1;",
    "if x = 1 then y = 1; else y = 2;",
    "if x = 1 then { } else y = 1;",
    "if x = 2 then y = 1;",
    "case x { 1: y = 1; }",
    "case x { 2: y = 1; }",
    "case x { 1..2: y = 1; }",
    "case x { 1: y = 2; }",
    "case x { 1: y = 1; else: y = 2; }",
    "case x { 1: y = 1; 2: y = 2; }",
    "case x { 1: y = 2; 2: y = 1; }",
    "for int i in bgp_path do print i;",
    "for int i in bgp_path do print x;",
    "for pair i in bgp_community do print i;",
    "return roa_check(r1);",
    "return roa_check(r2);",
    "return roa_check(r1, net, 1);",
    "return roa_check(r1, net, 2);",
    "return aspa_check(a1, bgp_path, true);",
    "return aspa_check(a1, bgp_path, false);",
    "return aspa_check(a2, bgp_path, true);",
    "return aspa_check_session(a1);",
    "return aspa_check_session(a2);",
    "bt_assert(x = 1);",
    "bt_assert(x  =  y);",
];

/// Two functions are the same just when they have the same body. In the
/// original, some instructions are always or never equal.
#[test]
fn sameness() {
    let defs = "attribute int a_one; attribute int a_two; roa4 table r1; roa4 table r2; aspa table a1; aspa table a2;
        function one() { return 1; } function other() { return 1 + net.len; }\n";
    let functions = |bodies: &mut dyn Iterator<Item = &str>| {
        let f = |(i, b)| format!("function f{i}(int x; int y) {{ {b} }}\n");
        defs.to_string() + &bodies.enumerate().map(f).collect::<String>()
    };
    let mut core = core();
    let text = functions(&mut BODIES.iter().copied());
    let (cf, _) = log_capture(|| parse(&mut core, &text));
    let cf = Rc::new(cf.unwrap());
    let shorthand = text
        .replace("aspa_check(a1, bgp_path, true)", "aspa_check_upstream(a1)")
        .replace("aspa_check(a1, bgp_path, false)", "aspa_check_downstream(a1)");
    let (again, _) = log_capture(|| parse(&mut core, &shorthand));
    let again = Rc::new(again.unwrap());
    core.rt_commit(&cf, None);
    core.rt_commit(&again, Some(&cf));
    filter_commit(&again, Some(&cf));
    let line = |cf: &Config, i: usize| match &*cf.root_scope.find(&format!("f{i}")).unwrap().class.borrow() {
        SymClass::Function(f) => f.body.get().unwrap().clone(),
        c => panic!("{c:?}"),
    };
    for (i, a) in BODIES.iter().enumerate() {
        for (j, b) in BODIES.iter().enumerate() {
            assert_eq!(line(&again, i).same(&line(&cf, j)), i == j, "{a}   {b}");
        }
        let text = crate::dump::Dump::text(|out| line(&cf, i).dump(out));
        assert!(!text.is_empty());
    }
    // Changes of names, arguments and results
    let mut change = |old: &str, new: &str| {
        let mut parsed = |t: &str| log_capture(|| parse(&mut core, t)).0.unwrap();
        let (old, new) = (parsed(old), parsed(new));
        filter_commit(&new, Some(&old));
        let syms = new.root_scope.order.borrow();
        let code = syms.iter().filter(|s| s.class.borrow().name() == "function" || s.filter().is_some());
        code.map(|s| s.same.get()).collect::<Vec<_>>()
    };
    let f = "function f(int x) -> int { return x; }";
    assert_eq!(change(f, f), [true]);
    let unbound = "roa4 table r; function valid() -> bool { return roa_check(r) = ROA_VALID; }";
    assert_eq!(change(unbound, unbound), [false]);
    assert_eq!(change(f, "function f(int y) -> int { return y; }"), [true]);
    assert_eq!(change(f, "function f(int x; int y) -> int { return x; }"), [false]);
    assert_eq!(change(f, "function g(int x) -> int { return x; }"), [false]);
    assert_eq!(change("function f() { print 1; }", "function f() -> int { print 1; }"), [false]);
    assert_eq!(change(f, &format!("{f} filter g {{ f(1); accept; }}")), [true, false]);
    let recursive = |n| format!("function f(int x) -> int {{ return {n} + f(x); }}");
    assert_eq!(change(&recursive(1), &recursive(1)), [true]);
    assert_eq!(change(&recursive(1), &recursive(2)), [false]);
    let chain = |n| format!("function a() {{ return {n}; }} function b() {{ return a(); }} filter c {{ b(); accept; }}");
    assert_eq!(change(&chain(1), &chain(1)), [true; 3]);
    assert_eq!(change(&chain(1), &chain(2)), [false; 3]);

    let quad = Val::Quad(0x0102_0304);
    let ip = quad.convert(Ty::Ip).unwrap();
    assert!(quad.same(&ip));
    assert!(!Expr::constant(quad, 1).line().same(&Expr::constant(ip, 1).line()));
}

/// Tables whose changes reload channels are found even in called functions.
#[test]
fn used_tables() {
    let core = with(
        "roa4 table r1; roa6 table r2; aspa table a; roa4 table unused;
        function f() -> bool { return roa_check(r1) = ROA_VALID; }
        function g(int x) -> bool { if x = 1 then return g(0); return f() || aspa_check(a, bgp_path, true) = ASPA_VALID; }
        filter used { if g(1) || roa_check(r2, net, 5) = ROA_VALID || roa_check(r1) = ROA_VALID then accept; reject; }
        filter none { accept; }",
    );
    let names = |f: &str| {
        let f = core.config.as_ref().unwrap().root_scope.find(f).unwrap().filter().unwrap();
        let mut names: Vec<_> = FilterRef::Filter(f).roa_tables().iter().map(|t| t.name.to_string()).collect();
        names.sort();
        names
    };
    assert_eq!(names("used"), ["a", "r1", "r2"]);
    assert_eq!(names("none"), [""; 0]);
}

/// Item of `aggregate on`.
fn grouping_key(core: &mut Core, text: &str) -> Result<Option<RouteKey>, String> {
    let scope = core.config.as_ref().unwrap().root_scope.child(None, false);
    let cf = Config::new("", core.now(), scope);
    let lexer = crate::conf::lexer::Lexer::new("", text.as_bytes().into(), true);
    route_key(&mut Parser::new(core, cf, lexer).unwrap()).map_err(|e| e.msg)
}

#[test]
fn grouping_keys() {
    let mut core = with("attribute int color; define ONE = 1; function f() { return 1; }");
    let mut key = |text: &str| {
        grouping_key(&mut core, text).map(|k| match k {
            Some(k) if k.is_net() => "net".to_string(),
            Some(k) => format!("{k:?}"),
            None => "none".to_string(),
        })
    };
    assert_eq!(key("net;").unwrap(), "net");
    assert_eq!(key("ONE,").unwrap(), "none");
    assert_eq!(key("preference,").unwrap(), "RouteKey(Static(Preference))");
    for k in ["bgp_path;", "color,"] {
        assert!(key(k).unwrap().starts_with("RouteKey(Dynamic("), "{k}: {:?}", key(k));
    }
    // An attribute in parentheses is an expression, which is not copied to the
    // merged route.
    for k in ["(net.len);", "bgp_path.len,", "(color);", "(net),", "f(),", "ONE + 1;"] {
        assert!(key(k).unwrap().starts_with("RouteKey(Term("), "{k}: {:?}", key(k));
    }
    assert_eq!(key("f;").unwrap_err(), "Can't aggregate on symbol type function.");
    assert_eq!(key("nothing;").unwrap_err(), "syntax error, unknown symbol nothing");
}

/// Keys are the same only for the same value of the same type.
#[test]
fn values_of_grouping_keys() {
    const DIFFERENT: &[&str] = &[
        "1", "2", "true", "0.0.0.1", "0.0.0.2", "(0,1)", "::1", "(generic,0,1)", "(0,0,1)", "(0,1,0)", "net",
        "10.0.0.0/9", "\"\"", "\"a\"", "\"ab\"", "preference", "+empty+", "-empty-", "RTD_UNREACHABLE", "0:1",
        "02:00:00:00:00:01", "label", "color",
    ];
    let mut core = with("attribute string label; attribute int color;
        function modify() -> int { preference = 5; return 1; }
        function change(int x) -> int { color = x; return color; }");
    let r = route(&core, [10, 0, 0, 0], 8, 3);
    let mut value = |e: &str| {
        let k = grouping_key(&mut core, &format!("{e};")).unwrap_or_else(|x| panic!("{e}: {x}")).unwrap();
        let mut out = KeyBytes::new();
        k.write(&core, &r.0, &r.1, &mut out).map(|()| out)
    };
    let values: Vec<_> = DIFFERENT.iter().map(|e| value(e).ok().unwrap()).collect();
    for (i, v) in values.iter().enumerate() {
        assert_eq!(values.iter().position(|w| w == v), Some(i), "{}", DIFFERENT[i]);
    }
    assert!(value("bgp_path").ok() == value("bgp_path").ok() && value("1 + 1").ok().unwrap() == values[1]);

    assert!(matches!(value("bgp_med + 1"), Err(KeyError::Failed)));
    assert!(matches!(value("modify()"), Err(KeyError::ModifiesRoute)));
    assert!(matches!(value("[1, 2]"), Err(KeyError::Unsupported("set"))));
}

/// Common attributes in a merged route do not depend on the order of keys.
#[test]
fn common_attributes() {
    use crate::attrs::{Nexthop, Rta};
    let mut core = with("attribute int color;");
    let (_, mut r) = route(&core, [10, 0, 0, 0], 8, 7);
    let a = r.attrs_mut();
    a.dest = Rtd::Unicast;
    a.scope = Scope::Site;
    a.nh.push(Nexthop { gw: IpAddr::parse("1.2.3.4").unwrap(), weight: 4, ..Nexthop::default() });
    a.nh[0].labels.push(100);
    let mut merge = |text: &str| {
        let keys: Vec<_> = text.split(' ').map(|k| grouping_key(&mut core, k).unwrap().unwrap()).collect();
        let mut to = Rta::new(Rts::Aggregated, Scope::Universe, Rtd::Unreachable);
        copy_common(&keys, std::iter::once(&r), &mut to);
        let nh = to.nh.first().map(|n| format!("{} {} {:?}", n.gw, n.weight, &n.labels[..]));
        (to.dest, to.scope, to.pref, to.eattrs.iter().count(), nh)
    };
    let gw = |weight, labels| Some(format!("1.2.3.4 {weight} {labels}"));
    assert_eq!(merge("net;"), (Rtd::Unreachable, Scope::Universe, 0, 0, None));
    assert_eq!(merge("scope, color, preference;"), (Rtd::Unreachable, Scope::Site, 107, 1, None));
    for keys in ["gw, gw_mpls, ifname, dest;", "gw_mpls, gw;", "dest, gw_mpls_stack, gw;"] {
        assert_eq!(merge(keys), (Rtd::Unicast, Scope::Universe, 0, 0, gw(0, "[100]")), "{keys}");
    }
    assert_eq!(merge("weight, gw, proto, source, ifindex, onlink;").4, gw(4, "[]"));
    assert_eq!(merge("dest;"), (Rtd::Unicast, Scope::Universe, 0, 0, None));
}

/// Static route with the attribute `color` and preference 100 more than it.
fn route(core: &Core, net: [u8; 4], pxlen: u8, color: u32) -> (NetAddr, Rte) {
    let attr = match &*core.config.as_ref().unwrap().root_scope.find("color").unwrap().class.borrow() {
        SymClass::Attribute(a) => *a,
        c => panic!("{c:?}"),
    };
    let (n, mut r) = plain_route(net, pxlen);
    r.attrs_mut().pref = 100 + color as u16;
    attr.set(&mut r, Val::Int(color));
    (n, r)
}
fn plain_route(net: [u8; 4], pxlen: u8) -> (NetAddr, Rte) {
    use crate::attrs::Rta;
    use bird_lib::Ip4;
    let src = Rc::new(crate::attrs::RteSrc {
        proto: crate::proto::ProtoId::NONE,
        class: &DUMMY,
        private_id: 0,
        global_id: 0,
        info: Default::default(),
        proto_name: std::cell::RefCell::new("dummy1".into()),
    });
    let r = Rte::new(Rta::new(Rts::Static, Scope::Universe, Rtd::Unreachable), &src);
    let [a, b, c, d] = net;
    (NetAddr::from_ipa(Ip4::new(a, b, c, d).into(), pxlen), r)
}

/// Routes given as values, unlike the current one.
#[test]
fn route_objects() {
    use bird_lib::time::Btime;
    let core = with("attribute int color; attribute lclist colors;");
    let scope = core.config.as_ref().unwrap().root_scope.child(None, false);
    let cf = Config::new("", core.now(), scope);
    let text = "int n = 0; {
        for route r in routes do {
            print r.net, \" \", r.net.len, \" \", r.preference, \" \", r.color, \" \", r.colors, \" \", r.bgp_path.len;
            n = n * 10 + r.color;
            r.net = 10.0.0.0/8;
        }
        color = n; accept; }";
    let parse = |text: &str| {
        let scope = cf.root_scope.child(None, false);
        let cf = Config::new("", Btime(0), scope);
        let lexer = crate::conf::lexer::Lexer::new("", text.as_bytes().into(), true);
        let mut p = Parser::new(&core, cf, lexer).unwrap();
        parse::body_with_args(&mut p, &[("routes", Ty::RoutesBlock)]).map_err(|e| e.msg)
    };
    // Only the current route may be modified
    assert_eq!(parse(text).unwrap_err(), "syntax error, unexpected '=', expecting ';'");
    let body = parse(&text.replace("r.net = 10.0.0.0/8;", "").replace("int n = 0; {", "int n; { n = 0;")).unwrap();

    let route = |net, pxlen, value| route(&core, net, pxlen, value);
    let routes: Rc<[_]> = vec![route([10, 1, 0, 0], 16, 1), route([10, 2, 0, 0], 24, 2)].into();
    let filter = Filter { id: None, root: body };
    let (n, mut r) = route([10, 9, 0, 0], 16, 9);
    let (res, log) = log_capture(|| core.f_run_args(&filter, &n, &mut r, &[Val::RoutesBlock(routes)], false));
    assert_eq!(res, FilterResult::Accept);
    let log: Vec<_> = log.into_iter().map(|m| m.1).collect();
    assert_eq!(log, ["10.1.0.0/16 16 101 1 (lclist ) 0", "10.2.0.0/24 24 102 2 (lclist ) 0"]);
    assert_eq!(r.attrs.eattrs.iter().map(|e| e.val.int()).collect::<Vec<_>>(), [12]);
}

/// Arguments are used from their places, but functions see and change attributes in the
/// order in which they are written.
#[test]
fn order_of_evaluation() {
    let core = with(
        "attribute int x; attribute int y; attribute clist l;
        function change(int to) -> int { x = to; return 1; }
        function both(int a; int b) -> int { return a * 100 + b; }
        filter sum { x = 2; y = x + change(5) * 10; y = y * 10 + x; accept; }
        filter arguments { x = 2; y = both(x, change(5) + x); accept; }
        filter compare { x = 2; y = 0; if x < change(1) + 1 then y = 1; if x = 1 then y = y + 2; accept; }
        filter target { int a = 3; int b = 4; a = a * a + b; b = b - a; a = 0 - b; y = a; accept; }
        filter logical { bool t = 1 = 1; bool a = t && x = 7; bool b = t || x = 7; x = 7; bool c = t && x = 7;
            y = 0; if a then y = 1; if b then y = y + 2; if c then y = y + 4; if t && ! a then y = y + 8; accept; }
        filter lists { l.add((1,2)); l.add((3,4)); for pair p in l do { l.delete(p); y = p.asn; } accept; }
        filter early { y = 0; for int i in + empty + .prepend(1).prepend(2) do { if i = 2 then { y = i; } else accept; } }",
    );
    let y = core.config.as_ref().unwrap().root_scope.find("y").unwrap();
    let y = match &*y.class.borrow() {
        SymClass::Attribute(a) => a.code,
        c => panic!("{c:?}"),
    };
    let expected =
        [("sum", 125), ("arguments", 206), ("compare", 2), ("target", 9), ("logical", 14), ("lists", 3), ("early", 2)];
    for (name, value) in expected {
        let f = core.config.as_ref().unwrap().root_scope.find(name).unwrap().filter().unwrap();
        let (n, mut r) = plain_route([10, 0, 0, 0], 8);
        assert_eq!(core.f_run(&FilterRef::Filter(f), &n, &mut r, false), FilterResult::Accept, "{name}");
        assert_eq!(r.attrs.eattrs.find(y).map(|a| a.val.int()), Some(value), "{name}");
    }
}

/// Attributes are not copied when a method has not changed the list.
#[test]
fn unchanged_lists() {
    let core = with(
        "filter same { bgp_community.delete((3,4)); bgp_community.add((1,2)); bgp_community.delete([(5,*)]);
            bgp_path.delete(7); accept; }
        filter other { bgp_community.add((3,4)); accept; }
        filter slow { clist l = bgp_community; bgp_community = add(l, (3,4)); accept; }",
    );
    let run = |name: &str, flags: u8| {
        let f = core.config.as_ref().unwrap().root_scope.find(name).unwrap().filter().unwrap();
        let (n, mut r) = plain_route([10, 0, 0, 0], 8);
        let list = &mut r.attrs_mut().eattrs;
        list.set_data(ea_code(BGP, 8), flags, EaType::IntSet, &[0, 1, 0, 2]);
        list.set_data(ea_code(BGP, 2), 0x40, EaType::AsPath, &[2, 1, 0, 0, 0, 5]);
        let before = r.attrs.clone();
        assert_eq!(core.f_run(&FilterRef::Filter(f), &n, &mut r, false), FilterResult::Accept);
        let a = r.attrs.eattrs.find(ea_code(BGP, 8)).unwrap();
        (Rc::ptr_eq(&before, &r.attrs), a.flags, a.val.data().len(), a.fresh, a.originated)
    };
    assert_eq!(run("same", 0xc0), (true, 0xc0, 4, false, false));
    assert_eq!(run("other", 0xc0), (false, 0xc0, 8, true, false));
    // The same without the quick way, which needs an attribute with the list
    assert_eq!(run("slow", 0xc0), (false, 0xc0, 8, true, false));
    // Flags of a new attribute replace those of the received one.
    assert_eq!(run("same", 0xe0), (false, 0xc0, 4, true, false));
}

/// Conditions jump directly to their results. All combinations of values are compared
/// with a plain evaluation.
#[test]
fn logical_operators() {
    /// Random expression with its value for each of 8 combinations of three variables.
    fn random(seed: &mut u32, depth: u32) -> (String, u8) {
        *seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let kind = (*seed >> 16) % if depth == 0 { 4 } else { 9 };
        if kind < 4 {
            // An argument, or a function with a logical result
            let (name, values) = [("a", 0xaa), ("b", 0xcc), ("c", 0xf0)][(*seed >> 20) as usize % 3];
            return match kind {
                0 => (name.into(), values),
                1 => (format!("{name} = true"), values),
                2 => (format!("(if_int({name}) ~ [2..9])"), values),
                _ => (format!("! {name}"), !values),
            };
        }
        let (x, v) = random(seed, depth - 1);
        let (y, w) = random(seed, depth - 1);
        match kind {
            4 | 5 => (format!("({x}) && ({y})"), v & w),
            6 | 7 => (format!("({x}) || ({y})"), v | w),
            _ => (format!("!({x})"), !v),
        }
    }
    let mut seed = 1;
    let cases: Vec<(String, u8)> = (0..300).map(|i| random(&mut seed, i % 5 + 1)).collect();
    let functions: String = cases
        .iter()
        .enumerate()
        .map(|(i, (e, _))| {
            format!(
                "function f{i}(bool a; bool b; bool c) -> int {{
                    int n = 0; bool x = {e}; bool y = x && ({e});
                    if {e} then n = 1; else n = 2;
                    if y then n = n + 10;
                    if ! ({e}) || y = false then n = n + 100;
                    if x then {{ if {e} then n = n + 1000; }}
                    return n; }}\n"
            )
        })
        .collect();
    let mut core = with(&format!("function if_int(bool b) -> int {{ if b then return 5; return 1; }}\n{functions}"));
    for (i, (text, values)) in cases.iter().enumerate() {
        for bits in 0..8 {
            let [a, b, c] = [1, 2, 4].map(|bit| bits & bit != 0);
            let expected = if values >> bits & 1 != 0 { 1011 } else { 102 };
            let call = format!("f{i}({a}, {b}, {c})");
            assert_eq!(eval(&mut core, &call), [format!("= {expected}")], "{call}: {text}");
        }
    }
}

/// A named filter has the same routes, as well as functions called by it.
#[test]
fn routes_in_named_filters() {
    let core = with(
        "attribute int color; define routes_max = 5;
        function sum() -> int { int n = 0; for route r in routes do n = n + r.color; return n; }
        filter merge { int n = sum(); if n > 9 then reject; color = n; accept; }",
    );
    let f = core.config.as_ref().unwrap().root_scope.find("merge").unwrap().filter().unwrap();
    let routes: Rc<[_]> = vec![route(&core, [10, 1, 0, 0], 16, 3), route(&core, [10, 2, 0, 0], 24, 5)].into();
    let (n, mut r) = route(&core, [10, 0, 0, 0], 8, 0);
    assert_eq!(core.f_run_args(&f, &n, &mut r, &[Val::RoutesBlock(routes)], false), FilterResult::Accept);
    assert_eq!(r.attrs.eattrs.iter().map(|e| e.val.int()).collect::<Vec<_>>(), [8]);
    // Elsewhere, it is an error
    let (res, log) = log_capture(|| core.f_run_args(&f, &n, &mut r, &[], false));
    assert_eq!((res, log.len()), (FilterResult::Error, 1));
    assert!(log[0].1.ends_with("Routes are available only for merging of routes"), "{log:?}");
}

/// Assignments of functions with any number of arguments known only when the filter
/// runs.
#[test]
fn assigned_results() {
    let defs = "function f(int a; int b) -> string {
            lc x = (a, b, a + b); lc y; y = (b, 1, 2); pair p = (a, b); ec e = (rt, a, b);
            bgppath q = +empty+.prepend(b); q = prepend(q, a); bgpmask m = [= a * (b) =];
            return format(x) ++ format(y) ++ format(p) ++ format(e) ++ format(q) ++ format(q ~ m);
        }";
    assert_eq!(result(defs, "f(3, 4)"), "= (3, 4, 7)(4, 1, 2)(3,4)(rt, 3, 4)(path 3 4)TRUE");
}

/// The original compares them in a wrong way.
#[test]
fn order_of_mac_addresses() {
    let defs = "function f(mac m) -> string {
            case m { 01:02:03:04:05:00..01:02:03:04:05:10: return \"in\"; else: return \"out\"; }
        }
        define S = [11:02:03:04:05:06, 21:02:03:04:05:06, 01:02:03:04:05:06];";
    assert_eq!(result(defs, "f(01:02:03:04:05:06) ++ f(01:02:03:04:05:16)"), "= inout");
    assert_eq!(result(defs, "01:02:03:04:05:16 ~ S || !(21:02:03:04:05:06 ~ S)"), "= FALSE");
    assert_eq!(result(defs, "ff:ff:ff:ff:ff:ff > 01:02:03:04:05:06"), "= TRUE");
}

/// A list which became empty is defined, unlike `-empty-`. So is every attribute which
/// the route had already before the filter.
#[test]
fn defined_lists() {
    let defs = "function d(clist l) -> string { return format(defined(l)); }
        function f(clist l) -> string {
            return d(l) ++ d(l.delete((1,1))) ++ d(l.delete([(*,*)])) ++ d(l.filter([(2,2)])) ++ d(l.delete(l)) ++ d(l.empty);
        }
        function g(bgppath p) -> bool { return defined(p.delete(1)) && defined(p.filter([2])) && !defined(p.empty); }
        function u(clist l) -> string {
            clist e = l.delete(l);
            return format(defined(e.add(-empty-))) ++ format(defined((-empty-).add(e))) ++ format(defined(e.add(l)));
        }";
    assert_eq!(result(defs, "f(-empty-.add((1,1)))"), "= TRUETRUETRUETRUETRUEFALSE");
    assert_eq!(result(defs, "f(-empty-)"), "= FALSEFALSEFALSEFALSEFALSEFALSE");
    assert_eq!(result(defs, "g(+empty+.prepend(1))"), "= TRUE");
    assert_eq!(result(defs, "u(-empty-.add((1,1)))"), "= TRUEFALSETRUE");

    let core = with(
        "attribute clist l; attribute bgppath p;
        filter first { print defined(l), defined(p); l = -empty-; p = +empty+; print defined(l), defined(p);
            p = +empty+.prepend(1).delete(1); print defined(l), defined(p); accept; }
        filter second { print defined(l), defined(p); unset(l); print defined(l), defined(p); accept; }",
    );
    let (n, mut r) = plain_route([10, 0, 0, 0], 8);
    let mut run = |name: &str| {
        let f = core.config.as_ref().unwrap().root_scope.find(name).unwrap().filter().unwrap();
        let (res, log) = log_capture(|| core.f_run(&FilterRef::Filter(f), &n, &mut r, false));
        assert_eq!(res, FilterResult::Accept);
        log.into_iter().map(|m| m.1).collect::<Vec<_>>()
    };
    assert_eq!(run("first"), ["FALSEFALSE", "FALSEFALSE", "FALSETRUE"]);
    assert_eq!(run("second"), ["TRUETRUE", "FALSETRUE"]);

    // The stack of labels is a list of every route.
    let core = with("filter f { clist l = gw_mpls_stack; print defined(l), gw_mpls_stack; accept; }");
    let f = core.config.as_ref().unwrap().root_scope.find("f").unwrap().filter().unwrap();
    let (_, log) = log_capture(|| core.f_run(&FilterRef::Filter(f), &n, &mut r, false));
    assert_eq!(log[0].1, "TRUE(clist )");
}

#[test]
fn candidate_filename_leaves_active_set_cache_alone() {
    use crate::conf::lexer::Lexer;
    let mut core = with(
        r#"function numbers(int x) -> int set { return [(x)]; }
           function candidate_path() -> string { print "candidate-filename"; return format(numbers(2)); }"#,
    );
    let active = core.config.clone().unwrap();
    let cf = Config::new("", core.now(), active.root_scope.child(None, false));
    let mut p = Parser::new(&core, cf, Lexer::new("", b"numbers(1)"[..].into(), true)).unwrap();
    let line = p.term_line().unwrap().0;
    let cached = |core: &Core| match core.f_eval(&line).unwrap() {
        Val::Set(Some(v)) => v,
        _ => panic!(),
    };
    let before = cached(&core);
    let ring = crate::log::EchoRing::new(!0, 65536, core.waker());
    let (reply, log) = log_capture(|| core.cli_run("configure check (candidate_path()) garbage"));
    assert!(reply.contains("<INFO> candidate-filename") && reply.contains("9001 "), "{reply}");
    assert!(log.is_empty());
    assert!(!std::iter::from_fn(|| ring.pop()).any(|s| s == "candidate-filename"));
    assert!(Rc::ptr_eq(&before, &cached(&core)));
    assert_eq!(core.cli_run("eval 2 ~ numbers(2)"), "0023 TRUE\n");
    assert!(!Rc::ptr_eq(&before, &cached(&core)));
}

/// Items of sets may have variables: the set has the values which they have when the code
/// runs. The original takes numbers left on its stack instead.
#[test]
fn variables_in_sets() {
    let defs = "define MY = 65000;
        function has(lc c; int last) -> bool { return c ~ [(MY, 1, last), (MY, 2, last), (MY, 209, last), (1, 1, 1)]; }
        function middle(lc c; int x) -> bool { return c ~ [(MY, x, *)]; }
        function lc_range(lc c; int x) -> bool { return c ~ [(MY, x, 5)..(MY, x + 1, 9), (MY, 50, x..x + 3)]; }
        function one_pair(pair c; int a; int b) -> bool { return c ~ [(a, b)]; }
        function pairs(pair c; int a) -> bool { return c ~ [(a, *), (7, a..a + 2), (a + 10..a + 12, a), (*, 3)]; }
        function ext(ec c; int a; int b) -> bool { return c ~ [(rt, a, b), (ro, a, *), (generic, a, b..b + 1)]; }
        function key(ec c; quad a) -> bool { return c ~ [(rt, a, 5)]; }
        function key4(ec c; ip a) -> bool { return c ~ [(rt, a, 5)]; }
        function atom(int i; int x) -> bool { return i ~ [1, (x), (x + 10)..(x + 20)]; }
        function address(ip i; ip x) -> bool { return i ~ [(x)]; }
        function mask(bgppath p; int x) -> bool { return p ~ [= * [1, (x)] =]; }
        function text(int x) -> string { lc l = (MY, x, 1); return format([(l.asn, 1, 2), (x, x, x)]); }
        function local() -> string { int a = 5; int b; b = a + 1; return format([(a, b), (b, a)]); }
        function loop(int n) -> int { int k = 0; int s = 0;
            for int i in +empty+.prepend(3).prepend(2).prepend(1) do { if n ~ [(i)] then s = i; if (i, 1) ~ [(i, 1)] then k = k + 1; }
            return s * 10 + k; }";
    let check = |expr: &str, want: &str| assert_eq!(result(defs, expr), format!("= {want}"), "{expr}");
    for (expr, want) in [
        ("has((65000, 1, 64512), 64512)", "TRUE"),
        ("has((65000, 209, 64512), 64512)", "TRUE"),
        ("has((65000, 3, 64512), 64512)", "FALSE"),
        // What the original looks for
        ("has((65000, 1, 1), 64512)", "FALSE"),
        ("has((1, 1, 1), 64512)", "TRUE"),
        ("middle((65000, 5, 77), 5)", "TRUE"),
        ("middle((65000, 6, 77), 5)", "FALSE"),
        ("lc_range((65000, 5, 5), 5)", "TRUE"),
        ("lc_range((65000, 6, 9), 5)", "TRUE"),
        ("lc_range((65000, 6, 10), 5)", "FALSE"),
        ("lc_range((65000, 50, 8), 5)", "TRUE"),
        ("one_pair((3, 4), 3, 4)", "TRUE"),
        ("one_pair((4, 3), 3, 4)", "FALSE"),
        ("pairs((100, 9), 100)", "TRUE"),
        ("pairs((7, 102), 100)", "TRUE"),
        ("pairs((7, 103), 100)", "FALSE"),
        ("pairs((111, 100), 100)", "TRUE"),
        ("pairs((111, 101), 100)", "FALSE"),
        ("pairs((9, 3), 100)", "TRUE"),
        ("ext((rt, 5, 6), 5, 6)", "TRUE"),
        ("ext((rt, 5, 7), 5, 6)", "FALSE"),
        ("ext((ro, 5, 7), 5, 6)", "TRUE"),
        ("ext((generic, 5, 7), 5, 6)", "TRUE"),
        ("key((rt, 10.0.0.1, 5), 10.0.0.1)", "TRUE"),
        ("key4((rt, 10.0.0.1, 5), 10.0.0.1)", "TRUE"),
        ("key4((rt, 10.0.0.2, 5), 10.0.0.1)", "FALSE"),
        ("atom(5, 5)", "TRUE"),
        ("atom(6, 5)", "FALSE"),
        ("atom(25, 5)", "TRUE"),
        ("address(2001:db8::1, 2001:db8::1)", "TRUE"),
        ("address(2001:db8::1, 2001:db8::2)", "FALSE"),
        ("mask(+empty+.prepend(9).prepend(8), 9)", "TRUE"),
        ("mask(+empty+.prepend(9).prepend(8), 8)", "FALSE"),
        ("text(9)", "[(9, 9, 9), (65000, 1, 2)]"),
        ("local()", "[(5,6), (6,5)]"),
        ("loop(2)", "23"),
    ] {
        check(expr, want);
    }
    // Other arguments make another set, also after the one which is remembered.
    let mut core = with(defs);
    for x in [64512, 1, 64512, 64512, 2] {
        assert_eq!(eval(&mut core, &format!("has((65000, 2, {x}), {x})")), ["= TRUE"]);
        assert_eq!(eval(&mut core, &format!("has((65000, 2, {}), {x})", x + 1)), ["= FALSE"]);
    }
}

/// The function of a user whose communities stayed on the routes with the original.
#[test]
fn deletion_by_sets_with_variables() {
    let defs = "define MY = 65000;
        function delete_last(int lastval) -> lclist {
            lclist l = ---empty---.add((MY, 1, lastval)).add((MY, 209, lastval)).add((MY, 1, 1)).add((MY, 7, lastval));
            l.delete([(MY,   1, lastval),
                      (MY, 209, lastval)]);
            return l;
        }
        function keep(int x) -> clist { return -empty-.add((1, x)).add((2, x)).filter([(1, x)]); }
        function no_ec(int x) -> eclist { return --empty--.add((rt, 1, x)).add((rt, 2, x)).delete([(rt, 1, x)]); }
        function no_as(int x) -> bgppath { return +empty+.prepend(x).prepend(1).delete([(x)]); }";
    assert_eq!(result(defs, "delete_last(64512)"), "= (lclist (65000, 1, 1) (65000, 7, 64512))");
    assert_eq!(result(defs, "keep(5)"), "= (clist (1,5))");
    assert_eq!(result(defs, "no_ec(5)"), "= (eclist (rt, 2, 5))");
    assert_eq!(result(defs, "no_as(5)"), "= (path 1)");
}

#[test]
fn errors_in_sets_with_variables() {
    let runtime = |defs: &str, expr: &str| result(defs, expr);
    let f = "function f(int x) -> bool { return (1, 2) ~ [(1, x)]; }";
    assert_eq!(runtime(f, "f(2)"), "= TRUE");
    assert_eq!(runtime(f, "f(70000)"), "= runtime error; # <ERR> filters, line 1: Value 70000 out of range (0-65535)");
    // Empty ranges match nothing.
    assert_eq!(runtime("function f(int x) -> bool { return 5 ~ [(x)..(3), 9]; }", "f(5)"), "= FALSE");
    let error = |text: &str| messages(text).join("; ");
    for (text, want) in [
        ("function f(ip x) -> bool { return (1, 2) ~ [(1, x)]; }", "Expression of type int expected"),
        ("function f(string x) -> bool { return (rt, 1, 2) ~ [(rt, x, 2)]; }", "Expression of type int expected"),
        ("function f(string x) -> bool { return 1 ~ [(x)]; }", "Set-incompatible type (string)"),
        ("function f(int x) -> bool { return 1 ~ [x]; }", "Constant name required"),
        ("function f(int x) { case (1, 2) { (1, x): accept; } }", "Labels of a case cannot depend on variables"),
        ("function f(int x) -> bool { return 1 ~ [1, (2, x)]; }", "Mixed types in set: int and pair, ignoring the latter"),
    ] {
        assert!(error(text).contains(want), "{text}: {}", error(text));
    }
}
