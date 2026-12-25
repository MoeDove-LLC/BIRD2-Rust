//! Names with a meaning in filters, found by their hash.
//!
//! Every new name of a configuration or a command is looked up here, and nearly none is found,
//! so names are not compared with all words.

use super::methods::{MethodName, OVERLOADS};
use super::parse::Word;
use crate::conf::symbols::hash_of;
use hashbrown::HashTable;
use std::sync::LazyLock;

struct Known {
    name: &'static str,
    word: Word,
    method: MethodName,
}

static KNOWN: LazyLock<HashTable<Known>> = LazyLock::new(|| {
    let mut table: HashTable<Known> = HashTable::new();
    let mut place = |name: &'static str, change: &dyn Fn(&mut Known)| {
        let new = || Known { name, word: Word::Other, method: MethodName::NONE };
        change(table.entry(hash_of(name), |k| k.name == name, |k| hash_of(k.name)).or_insert_with(new).get_mut());
    };
    Word::all().for_each(|(name, word)| place(name, &|k| k.word = word));
    OVERLOADS.iter().enumerate().for_each(|(i, o)| place(o.name, &|k| k.method = MethodName::nth(i)));
    table
});

/// What a name with the hash means in filters unless it is defined by the user, and which
/// methods it is a name of
pub(crate) fn meaning(name: &str, hash: u64) -> (Word, MethodName) {
    KNOWN.find(hash, |k| k.name == name).map_or((Word::Other, MethodName::NONE), |k| (k.word, k.method))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::{route::StaticAttr, Ty};

    #[test]
    fn meanings() {
        let of = |name| meaning(name, hash_of(name));
        let is_method = |m: MethodName, ty| m.find(ty).next().is_some();
        for (name, word, ty) in [
            ("int", Word::Type(Ty::Int), None),
            ("route", Word::Type(Ty::Route), None),
            ("gw", Word::Attr(StaticAttr::Gw), None),
            ("evpn", Word::Net, None),
            // Both an attribute and a method
            ("net", Word::Attr(StaticAttr::Net), None),
            ("len", Word::Other, Some(Ty::Path)),
            ("add", Word::Other, Some(Ty::Clist)),
            ("ad", Word::Other, None),
            ("adds", Word::Other, None),
            ("", Word::Other, None),
        ] {
            let (found, method) = of(name);
            assert_eq!(found, word, "{name}");
            assert_eq!(ty.is_some(), method != MethodName::NONE, "{name}");
            assert!(ty.is_none_or(|ty| is_method(method, ty) && !is_method(method, Ty::Bool)), "{name}");
        }
        for (i, o) in OVERLOADS.iter().enumerate() {
            assert!(of(o.name).1 == MethodName::nth(i), "{}", o.name);
        }
        for (name, word) in Word::all() {
            assert_eq!(of(name).0, word, "{name}");
        }
    }
}
