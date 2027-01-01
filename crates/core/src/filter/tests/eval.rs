//! Evaluation of expressions, compared with answers of the original.

use super::*;
use crate::conf::lexer::Lexer;
use crate::conf::Tok;

const CONF: &str = include_str!("../testdata/eval.conf");
const CASES: &str = include_str!("../testdata/eval.txt");

/// Evaluate an expression as the command `eval` does. Returns lines of the
/// answer and of the log.
pub(super) fn eval(core: &mut Core, text: &str) -> Vec<String> {
    interp::reset_error_limit();
    let (res, log) = log_capture(|| {
        let scope = core.config.as_ref().unwrap().root_scope.child(None, false);
        let cf = Config::new("", core.now(), scope);
        let mut p = Parser::new(core, cf, Lexer::new("", text.as_bytes().into(), true))?;
        let line = parse::term_line(&mut p)?.0;
        if *p.peek() != Tok::End {
            return p.syntax_error();
        }
        Ok(p.core.f_eval(&line))
    });
    let answer = match res {
        Err(e) => e.msg,
        Ok(Err(_)) => "runtime error".into(),
        Ok(Ok(v)) => core.format_val(&v),
    };
    let log = log.iter().map(|(level, msg)| format!("# <{}> {msg}", level.name()));
    std::iter::once(format!("= {answer}").trim_end().to_string()).chain(log).collect()
}

/// With `BIRD_BLESS=1` changed answers are written to the file, for a review.
#[test]
fn answers_of_the_original() {
    let mut core = core();
    let cf = log_capture(|| parse(&mut core, CONF)).0.unwrap();
    core.config = Some(Rc::new(cf));
    let mut blessed = String::new();
    let mut wrong = Vec::new();
    let (head, cases) = CASES.split_once("\n? ").unwrap();
    blessed += head;
    for case in cases.split("\n? ") {
        let mut lines = case.trim_end().lines();
        let expr = lines.next().unwrap();
        let (ours, theirs): (Vec<_>, Vec<_>) = lines.partition(|l| l.starts_with("+ "));
        let expected: Vec<String> = match &ours[..] {
            [] => theirs.iter().map(|l| l.trim_end().to_string()).collect(),
            _ => ours.iter().map(|l| l[2..].to_string()).collect(),
        };
        let got = eval(&mut core, expr);
        if got != expected {
            wrong.push(format!("{expr}\n    expected {expected:?}\n    got      {got:?}"));
        }
        blessed += &format!("\n? {expr}");
        for l in &theirs {
            blessed += &format!("\n{l}");
        }
        if !got.iter().eq(theirs.iter().map(|l| l.trim_end())) {
            for l in &got {
                blessed += &format!("\n+ {l}");
            }
        }
    }
    if std::env::var("BIRD_BLESS").as_deref() == Ok("1") {
        std::fs::write(data_file("eval.txt"), blessed + "\n").unwrap();
    }
    assert!(wrong.is_empty(), "{}\n{} wrong", wrong.join("\n"), wrong.len());
}

/// Networks and methods which BIRD 2.20 does not have.
#[test]
fn evpn_prefix() {
    let mut core = core();
    let cf = log_capture(|| parse(&mut core, CONF)).0.unwrap();
    core.config = Some(Rc::new(cf));
    for (method, answer) in [
        ("type = NET_EVPN", "TRUE"),
        ("evpn_type = NET_EVPN_PREFIX", "TRUE"),
        ("rd", "1:2"),
        ("evpn_tag", "100"),
        ("ip", "10.1.0.0"),
        ("len", "16"),
        ("dst", "10.1.0.0/16"),
    ] {
        let got = eval(&mut core, &format!("(evpn prefix 1:2 100 10.1.0.0/16).{method}"));
        assert_eq!(got, [format!("= {answer}")], "{method}");
    }
    for (expr, error) in [
        ("(evpn imet 1:2 100 10.0.0.1).dst", "Flow or SADR expected"),
        (
            "(evpn es 1:2 00:01:02:03:04:05:06:07:08:09 1.2.3.4).evpn_tag",
            "EVPN EAD/MAC/IMET address expected",
        ),
    ] {
        assert_eq!(eval(&mut core, expr), [format!("= filter preevaluation, line 1: {error}")]);
    }
}
