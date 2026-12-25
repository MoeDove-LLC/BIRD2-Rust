//! Symbolic names of iproute2 as constants: `ipp_*` for protocols, `ipr_*` for
//! realms, `ips_*` for scopes and `ipt_*` for tables.

use super::lexer::Pos;
use super::symbols::Name;
use super::{CfResult, Parser, SymClass, Symbol};
use crate::filter::Val;

/// Directories with definitions of the administrator and of the distribution,
/// the former takes precedence.
const DIRS: [&str; 2] = ["/etc/iproute2", "/usr/share/iproute2"];

const TABLES: [(&str, &str, u32); 4] = [
    ("rt_protos", "ipp_", 255),
    ("rt_realms", "ipr_", u32::MAX),
    ("rt_scopes", "ips_", 255),
    ("rt_tables", "ipt_", u32::MAX),
];

/// Define constants in the current scope. Those of the administrator behave as
/// if they were written in the configuration; the remaining ones may be
/// overridden there.
pub(super) fn define_constants(p: &mut Parser<'_>) -> CfResult {
    let defaults = p.scope.parent.clone();
    // Errors are reported at the beginning of the configuration.
    p.last = Pos { line: 1, col: 1, ..Pos::default() };
    for (file, prefix, max) in TABLES {
        let path = format!("{}/{file}", DIRS[0]);
        for (line, name, val) in read(&path, prefix, max) {
            let name = Name::from(&*name);
            if p.lookup(&name).is_some_and(|s| s.scope == p.scope.depth) {
                return p.err(format!("Error reading value for {name} from {path}:{line}: already defined"));
            }
            let s = p.new_symbol(&name, false)?;
            p.define(&s, SymClass::Constant(Val::Int(val)))?;
        }
        let Some(scope) = &defaults else { continue };
        for (_, name, val) in read(&format!("{}/{file}", DIRS[1]), prefix, max) {
            if scope.find(&name).is_none() {
                scope.insert(&Symbol::new(&*name, SymClass::Constant(Val::Int(val)), scope.depth, false));
            }
        }
    }
    Ok(())
}

/// Read lines `number name [# comment]`, a missing file is empty. The code is
/// equal to `read_iproute_table`: other lines are ignored.
fn read(path: &str, prefix: &str, max: u32) -> Vec<(usize, String, u32)> {
    let text = std::fs::read(path).map(|t| String::from_utf8_lossy(&t).into_owned()).unwrap_or_default();
    let entry = |line: &str| {
        let mut words = line.split_ascii_whitespace();
        let (num, name) = (words.next()?, words.next()?);
        let val = match num.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok()?,
            None => num.parse().ok()?,
        };
        let name = name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_");
        (val <= max).then(|| (format!("{prefix}{name}"), val))
    };
    text.lines().enumerate().filter_map(|(i, l)| entry(l).map(|(n, v)| (i + 1, n, v))).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn table() {
        let path = std::env::temp_dir().join(format!("bird-iproute-{}", std::process::id()));
        std::fs::write(&path, "# comment\n\n0\tunspec\n 0xfe  my-table # x\n300 big\n12\nx y\n").unwrap();
        let r = super::read(path.to_str().unwrap(), "ipt_", 255);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(r, [(3, "ipt_unspec".to_string(), 0), (4, "ipt_my_table".to_string(), 254)]);
    }
}
