//! Prefix trie (`filter/trie.c`), used for prefix sets in filters and for
//! ordered walks, longest matches and interval queries in tables.

use bird_lib::NetAddr;

/// Trie of prefix patterns of one address family.
#[derive(Clone, Default, Debug)]
pub struct Trie {
    // Private representation is up to the implementation.
    _todo: (),
}

/// Asynchronous walk through a trie of plain prefixes in lexicographic order.
/// The position is a prefix, so the trie may be modified meanwhile.
#[derive(Clone, Debug)]
pub struct TrieWalk {
    /// Restriction of the walk.
    pub from: Option<NetAddr>,
    pub last: Option<NetAddr>,
    pub done: bool,
}

#[allow(unused_variables)]
impl Trie {
    pub fn new() -> Trie {
        Trie::default()
    }
    pub fn is_empty(&self) -> bool {
        todo!()
    }
    /// Family of the content, `None` when empty.
    pub fn is_ip4(&self) -> Option<bool> {
        todo!()
    }
    /// Add prefixes matching `n` with length between `l` and `h`
    /// (`trie_add_prefix`). A mixed family is refused by `false`.
    pub fn add_prefix(&mut self, n: &NetAddr, l: u8, h: u8) -> bool {
        todo!()
    }
    /// Add a single prefix.
    pub fn add_net(&mut self, n: &NetAddr) -> bool {
        self.add_prefix(n, n.pxlen(), n.pxlen())
    }
    /// Remove a single prefix; the C code rebuilds the trie instead.
    pub fn remove_net(&mut self, n: &NetAddr) {
        todo!()
    }
    /// `trie_match_net`; networks of other types than IP match by their
    /// prefix part, like in the C code.
    pub fn match_net(&self, n: &NetAddr) -> bool {
        todo!()
    }
    /// Prefixes of the trie containing `n`, from the longest one
    /// (`TRIE_WALK_TO_ROOT`).
    pub fn walk_to_root(&self, n: &NetAddr) -> Vec<NetAddr> {
        todo!()
    }
    pub fn walk(&self, from: Option<&NetAddr>) -> TrieWalk {
        TrieWalk { from: from.cloned(), last: None, done: false }
    }
    pub fn walk_next(&self, w: &mut TrieWalk) -> Option<NetAddr> {
        todo!()
    }
    pub fn same(&self, o: &Trie) -> bool {
        todo!()
    }
    /// Text such as `[10.0.0.0/8{16,24}, ...]` (`trie_format`).
    pub fn format(&self) -> String {
        todo!()
    }
}
