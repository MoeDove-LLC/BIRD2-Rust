//! Prefix trie (`filter/trie.c`), used for prefix sets in filters and for
//! ordered walks, longest matches and interval queries in tables.
//!
//! The trie is path compressed with a branching factor of 16. A node for the
//! prefix `addr/plen` (`plen` is a multiple of 4) describes three groups of
//! accepted prefixes:
//!
//! - Prefixes shorter than `plen` which cover the node, by the bits of the
//!   mask `accept`: bit `i` (from the left) stands for the length `i + 1`.
//!   The bits are propagated from children to parents, so that a lookup may
//!   stop at the first node of the wanted length.
//! - Prefixes of lengths `plen .. plen + 3` inside of the node, by the bits of
//!   `local`: bit 1 is the prefix of the node itself, bits 2 and 3 its halves,
//!   bits 4..7 its quarters and bits 8..15 its eighths. Bit 0 is unused.
//! - Longer ones by the children.
//!
//! The length 0 does not fit into `accept`, so the default prefix has a flag
//! of its own.

use bird_lib::{Ip4, Ip6, NetAddr};
use std::fmt::Write;

/// Prefix length covered by one node.
const STEP: u8 = 4;
const FANOUT: usize = 1 << STEP;
/// Index of the root and, in child links, "no child".
const ROOT: u32 = 0;
/// Links to children by the bits of their addresses behind the node.
type Children = [u32; FANOUT];
/// Index of the links of nodes without children.
const NO_CHILDREN: u32 = 0;

/// Addresses are aligned to the left, also the IPv4 ones.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Node {
    addr: u128,
    accept: u128,
    /// Index of the links in the trie. Most nodes have none, and links need more memory
    /// than all the rest.
    children: u32,
    local: u16,
    plen: u8,
}

/// Trie of prefix patterns of one address family.
#[derive(Clone, Debug)]
pub struct Trie {
    nodes: Vec<Node>,
    /// Unused items of `nodes`.
    free: Vec<u32>,
    links: Vec<Children>,
    /// Unused items of `links`, without any link.
    free_links: Vec<u32>,
    ip4: Option<bool>,
    /// The prefix of length 0 is accepted.
    zero: bool,
}

impl Default for Trie {
    fn default() -> Trie {
        Trie::from_nodes(vec![Node::default()], vec![Children::default()])
    }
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

/// Mask of the first `len` bits.
fn mkmask(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0)
}

/// Bit `pos` counted from the left.
fn getbit(a: u128, pos: u8) -> bool {
    a.checked_shl(pos.into()).is_some_and(|v| v >> 127 != 0)
}

/// `n` bits at the position `pos`, `n` < 8.
fn getbits(a: u128, pos: u8, n: u8) -> usize {
    if n == 0 {
        return 0;
    }
    (a.checked_shl(pos.into()).unwrap_or(0) >> (128 - u32::from(n))) as usize
}

/// Add bits of `v` so that the last one is at the position `pos`.
fn setbits(a: u128, pos: u8, v: usize) -> u128 {
    a | (v as u128) << (127 - u32::from(pos))
}

fn step_down(len: u8) -> u8 {
    len & !(STEP - 1)
}

fn covers(addr: u128, len: u8, a: u128) -> bool {
    (addr ^ a) & mkmask(len) == 0
}

/// Bit of `local` for the prefix `px/plen` in a node of the length `nlen`.
fn local_mask(px: u128, plen: u8, nlen: u8) -> u16 {
    let step = plen - nlen;
    1 << ((1usize << step) + getbits(px, nlen, step))
}

/// Bits of `local` in a node of the length `nlen` for those prefixes of `px`
/// which are accepted by the mask of a node below.
fn accept_to_local(px: u128, accept: u128, nlen: u8) -> u16 {
    (nlen.max(1)..nlen + STEP)
        .filter(|&len| getbit(accept, len - 1))
        .fold(0, |local, len| local | local_mask(px, len, nlen))
}

/// Positions of all subprefixes of `pos` which are longer by `level`.
fn level_mask(pos: usize, level: u8) -> u16 {
    (((1u32 << (1u32 << level)) - 1) << (pos << level)) as u16
}

/// Address part and length of networks with a prefix usable in a trie.
fn key(n: &NetAddr) -> Option<(bool, u128, u8)> {
    match n {
        NetAddr::Ip4 { prefix, pxlen } | NetAddr::Vpn4 { prefix, pxlen, .. } | NetAddr::Roa4 { prefix, pxlen, .. } => {
            Some((true, u128::from(prefix.0) << 96, (*pxlen).min(32)))
        }
        NetAddr::Ip6 { prefix, pxlen } | NetAddr::Roa6 { prefix, pxlen, .. } => {
            Some((false, prefix.to_u128(), (*pxlen).min(128)))
        }
        NetAddr::Vpn6(n) => Some((false, n.prefix.to_u128(), n.pxlen.min(128))),
        NetAddr::Ip6Sadr(s) => Some((false, s.dst.to_u128(), s.dst_len.min(128))),
        _ => None,
    }
}

fn net(ip4: bool, addr: u128, len: u8) -> NetAddr {
    let addr = addr & mkmask(len);
    if ip4 {
        NetAddr::ip4(Ip4((addr >> 96) as u32), len)
    } else {
        NetAddr::ip6(Ip6::from_u128(addr), len)
    }
}

/// Position of a walk: prefixes up to `after` are skipped and only those
/// inside of `within` are reported.
struct Range {
    after: Option<(u128, u8)>,
    within: (u128, u8),
}
impl Range {
    /// Whether the prefix or some of its subprefixes may be reported.
    fn overlaps(&self, addr: u128, len: u8) -> bool {
        covers(self.within.0, self.within.1.min(len), addr)
            && self.after.is_none_or(|(a, _)| addr | !mkmask(len) >= a)
    }
    fn wants(&self, addr: u128, len: u8) -> bool {
        len >= self.within.1 && self.after.is_none_or(|a| (addr, len) > a)
    }
}

impl Trie {
    pub fn new() -> Trie {
        Trie::default()
    }
    fn from_nodes(nodes: Vec<Node>, links: Vec<Children>) -> Trie {
        Trie { nodes, free: Vec::new(), links, free_links: Vec::new(), ip4: None, zero: false }
    }

    pub fn is_empty(&self) -> bool {
        self.ip4.is_none()
    }

    /// Family of the content, `None` when empty.
    pub fn is_ip4(&self) -> Option<bool> {
        self.ip4
    }

    fn node(&self, i: u32) -> &Node {
        &self.nodes[i as usize]
    }

    fn children(&self, n: &Node) -> &Children {
        &self.links[n.children as usize]
    }
    fn child(&self, n: &Node, bits: usize) -> Option<u32> {
        Some(self.children(n)[bits]).filter(|&c| c != ROOT)
    }

    fn new_node(&mut self, n: Node) -> u32 {
        if let Some(i) = self.free.pop() {
            self.nodes[i as usize] = n;
            return i;
        }
        self.nodes.push(n);
        (self.nodes.len() - 1) as u32
    }

    fn attach(&mut self, parent: u32, child: u32) {
        let addr = self.node(child).addr;
        let p = &mut self.nodes[parent as usize];
        if p.children == NO_CHILDREN {
            p.children = self.free_links.pop().unwrap_or_else(|| {
                self.links.push(Children::default());
                (self.links.len() - 1) as u32
            });
        }
        self.links[p.children as usize][getbits(addr, p.plen, STEP)] = child;
    }
    /// Remove a child of a node, and the links with the last one.
    fn detach(&mut self, parent: u32, addr: u128) {
        let p = &mut self.nodes[parent as usize];
        let links = &mut self.links[p.children as usize];
        links[getbits(addr, p.plen, STEP)] = ROOT;
        if *links == Children::default() {
            self.free_links.push(std::mem::take(&mut p.children));
        }
    }

    /// Accept prefixes of lengths from `l` to `h` which cover `px/plen` or
    /// are inside of it, and those of the `local` bits.
    fn add_node(&mut self, plen: u8, px: u128, mut local: u16, l: u8, h: u8) {
        let l1 = l.saturating_sub(1);
        let mut accept = if l1 < h { mkmask(l1) ^ mkmask(h) } else { 0 };
        let pmask = mkmask(plen);
        let addr = px & pmask;

        for i in 0..STEP {
            if (l..=h).contains(&(plen + i)) {
                local |= level_mask(1, i);
            }
        }

        let mut parent = ROOT;
        let mut cur = Some(ROOT);
        while let Some(i) = cur {
            let n = *self.node(i);

            if !covers(addr, plen.min(n.plen), n.addr) {
                // Out of path: a branching node is needed above both
                let blen = step_down((addr ^ n.addr).leading_zeros() as u8);
                let b = self.new_node(Node {
                    addr: addr & mkmask(blen),
                    accept: (accept | n.accept) & mkmask(blen),
                    local: accept_to_local(n.addr, n.accept, blen) | accept_to_local(addr, accept, blen),
                    plen: blen,
                    ..Node::default()
                });
                let a = self.new_node(Node { addr, accept, local, plen, ..Node::default() });
                self.attach(parent, b);
                self.attach(b, i);
                self.attach(b, a);
                return;
            }

            if plen < n.plen {
                // The new node is between two existing ones
                accept |= n.accept & pmask;
                local |= accept_to_local(n.addr, n.accept, plen);
                let a = self.new_node(Node { addr, accept, local, plen, ..Node::default() });
                self.attach(parent, a);
                self.attach(a, i);
                return;
            }

            let m = &mut self.nodes[i as usize];
            if plen == n.plen {
                m.accept |= accept;
                m.local |= local;
                return;
            }
            m.accept |= accept & mkmask(n.plen);
            m.local |= accept_to_local(addr, accept, n.plen);
            parent = i;
            cur = self.child(&n, getbits(addr, n.plen, STEP));
        }

        let a = self.new_node(Node { addr, accept, local, plen, ..Node::default() });
        self.attach(parent, a);
    }

    /// Add prefixes matching `n` with length between `l` and `h`
    /// (`trie_add_prefix`). A mixed family is refused by `false`.
    pub fn add_prefix(&mut self, n: &NetAddr, l: u8, h: u8) -> bool {
        let Some((ip4, px, mut plen)) = key(n) else { return false };
        if *self.ip4.get_or_insert(ip4) != ip4 {
            return false;
        }
        let h = h.min(if ip4 { 32 } else { 128 });
        if l > h {
            return true;
        }

        self.zero |= l == 0;
        plen = plen.min(h);
        let px = px & mkmask(plen);

        // Length of the primary node
        let nlen = step_down(plen);
        if plen == nlen {
            self.add_node(nlen, px, 0, l, h);
            return true;
        }

        // Accepted lengths up to nlen are in the accept mask of the primary
        // node, those up to slen - 1 in its local mask and the longer ones in
        // the secondary nodes.
        let slen = nlen + STEP;
        if l < slen {
            let mut local = 0;
            for i in 0..STEP {
                let len = nlen + i;
                if (l..=h).contains(&len) {
                    let pos = (1usize << i) + getbits(px, nlen, i);
                    let count = if len <= plen { 1 } else { 1u32 << (len - plen) };
                    local |= (((1u32 << count) - 1) << pos) as u16;
                }
            }
            self.add_node(nlen, px, local, l, nlen);
        }
        if slen <= h {
            for i in 0..1usize << (slen - plen) {
                self.add_node(slen, setbits(px, slen - 1, i), 0, l.max(slen), h);
            }
        }
        true
    }

    /// Add a single prefix.
    pub fn add_net(&mut self, n: &NetAddr) -> bool {
        self.add_prefix(n, n.pxlen(), n.pxlen())
    }

    /// Remove a single prefix added by [`Trie::add_net`]. There is no such
    /// function in the C code, which rebuilds the trie from time to time. The
    /// trie must not contain prefix patterns.
    pub fn remove_net(&mut self, n: &NetAddr) {
        let Some((ip4, px, plen)) = key(n) else { return };
        if self.ip4 != Some(ip4) {
            return;
        }
        let nlen = step_down(plen);
        let mut path = vec![ROOT];
        let mut i = ROOT;
        loop {
            let n = self.node(i);
            if n.plen > nlen || !covers(n.addr, n.plen, px) {
                return;
            }
            if n.plen == nlen {
                break;
            }
            match self.child(n, getbits(px, n.plen, STEP)) {
                Some(c) => i = c,
                None => return,
            }
            path.push(i);
        }

        let m = &mut self.nodes[i as usize];
        m.local &= !local_mask(px, plen, nlen);
        if plen == nlen && plen > 0 {
            // Set together with the local bit of the node itself
            m.accept &= !(1 << (128 - u32::from(plen)));
        }
        self.zero &= plen != 0;

        // Drop nodes which became useless, at most the node and its parent
        while let [.., parent, i] = path[..] {
            let n = *self.node(i);
            let mut children = self.children(&n).iter().copied().filter(|&c| c != ROOT);
            let only = children.next();
            if n.local != 0 || n.accept != 0 || children.next().is_some() {
                return;
            }
            match only {
                Some(child) => {
                    self.detach(i, self.node(child).addr);
                    self.attach(parent, child);
                }
                None => self.detach(parent, n.addr),
            }
            self.free.push(i);
            path.pop();
        }
        if self.nodes[ROOT as usize] == Node::default() {
            *self = Trie::default();
        }
    }

    /// Release memory after removal of many networks. Walks are not affected.
    pub fn compact(&mut self) {
        if self.free.len() < 1024 || self.free.len() < self.nodes.len() / 2 {
            return;
        }
        let mut nodes = Vec::with_capacity(self.nodes.len() - self.free.len());
        let mut links = Vec::with_capacity(self.links.len() - self.free_links.len());
        nodes.push(self.nodes[ROOT as usize]);
        links.push(Children::default());
        // Copied nodes have the old links until their turn.
        let mut i = 0;
        while i < nodes.len() {
            let n: &mut Node = &mut nodes[i];
            if n.children != NO_CHILDREN {
                let mut children = self.links[n.children as usize];
                n.children = links.len() as u32;
                for c in children.iter_mut().filter(|c| **c != ROOT) {
                    nodes.push(self.nodes[*c as usize]);
                    *c = (nodes.len() - 1) as u32;
                }
                links.push(children);
            }
            i += 1;
        }
        *self = Trie { ip4: self.ip4, zero: self.zero, ..Trie::from_nodes(nodes, links) };
    }
    pub fn mem_size(&self) -> usize {
        self.nodes.capacity() * size_of::<Node>()
            + self.links.capacity() * size_of::<Children>()
            + (self.free.capacity() + self.free_links.capacity()) * size_of::<u32>()
    }

    /// `trie_match_net`. Networks of other types than IP match by their
    /// prefix part, those with a source prefix by the destination one.
    pub fn match_net(&self, n: &NetAddr) -> bool {
        let Some((ip4, px, plen)) = key(n) else { return false };
        if self.ip4 != Some(ip4) {
            return false;
        }
        if plen == 0 {
            return self.zero;
        }

        let nlen = step_down(plen);
        let local = local_mask(px, plen, nlen);
        let mut n = self.node(ROOT);
        loop {
            if !covers(n.addr, plen.min(n.plen), px) {
                return false;
            }
            if n.plen == nlen && n.local & local != 0 || getbit(n.accept, plen - 1) {
                return true;
            }
            if nlen <= n.plen {
                return false;
            }
            match self.child(n, getbits(px, n.plen, STEP)) {
                Some(c) => n = self.node(c),
                None => return false,
            }
        }
    }

    /// Prefixes of the trie containing `n`, from the longest one
    /// (`TRIE_WALK_TO_ROOT`). Like in the C code, prefixes accepted just by
    /// a pattern are not reliably found.
    pub fn walk_to_root(&self, n: &NetAddr) -> Vec<NetAddr> {
        let mut found = Vec::new();
        let Some((ip4, px, plen)) = key(n) else { return found };
        if self.ip4 != Some(ip4) {
            return found;
        }

        let max = if ip4 { 32 } else { 128 };
        let mut len = 0;
        let mut cur = Some(ROOT);
        'path: while let Some(i) = cur {
            let n = self.node(i);
            if !covers(n.addr, plen.min(n.plen), px) {
                break;
            }
            while len < n.plen {
                if len > plen {
                    break 'path;
                }
                if len > 0 && getbit(n.accept, len - 1) {
                    found.push(net(ip4, px, len));
                }
                len += 1;
            }
            let mut pos = 1;
            while pos < FANOUT && len <= plen {
                if n.local & 1 << pos != 0 {
                    found.push(net(ip4, px, len));
                }
                pos = 2 * pos + getbits(px, len, 1);
                len += 1;
            }
            if len > plen || len > max {
                break;
            }
            cur = self.child(n, getbits(px, n.plen, STEP));
        }
        found.reverse();
        found
    }

    /// Start a walk through all prefixes or those inside of `from`.
    pub fn walk(&self, from: Option<&NetAddr>) -> TrieWalk {
        TrieWalk { from: from.cloned(), last: None, done: false }
    }

    /// Next prefix of a walk, `None` at its end.
    pub fn walk_next(&self, w: &mut TrieWalk) -> Option<NetAddr> {
        if w.done {
            return None;
        }
        let next = self.successor(w);
        w.done = next.is_none();
        w.last.clone_from(&next);
        next
    }

    fn successor(&self, w: &TrieWalk) -> Option<NetAddr> {
        let ip4 = self.ip4?;
        let part = |n: &NetAddr| key(n).filter(|k| k.0 == ip4).map(|(_, a, l)| (a, l));
        let r = Range {
            within: match &w.from {
                Some(f) => part(f)?,
                None => (0, 0),
            },
            after: match &w.last {
                Some(l) => Some(part(l)?),
                None => None,
            },
        };
        let (addr, len) = self.next_in_node(ROOT, 0, &r)?;
        Some(net(ip4, addr, len))
    }

    /// First wanted prefix of a node, of the lengths from `len` up.
    fn next_in_node(&self, i: u32, len: u8, r: &Range) -> Option<(u128, u8)> {
        let n = self.node(i);
        for l in len.max(1)..n.plen {
            let addr = n.addr & mkmask(l);
            if !r.overlaps(addr, l) {
                return None;
            }
            if getbit(n.accept, l - 1) && r.wants(addr, l) {
                return Some((addr, l));
            }
        }
        self.next_in_pos(n, 1, n.addr, n.plen, r)
    }

    /// First wanted prefix at the local position `pos` or below it. Positions
    /// from 16 up are the children.
    fn next_in_pos(&self, n: &Node, pos: usize, addr: u128, len: u8, r: &Range) -> Option<(u128, u8)> {
        if !r.overlaps(addr, len) {
            return None;
        }
        if pos >= FANOUT {
            return self.next_in_node(self.child(n, pos - FANOUT)?, len, r);
        }
        if n.local & 1 << pos != 0 && r.wants(addr, len) {
            return Some((addr, len));
        }
        if len >= 128 {
            return None;
        }
        self.next_in_pos(n, 2 * pos, addr, len + 1, r)
            .or_else(|| self.next_in_pos(n, 2 * pos + 1, setbits(addr, len, 1), len + 1, r))
    }

    /// Equal content. The C code (`trie_same`) ignores prefixes of lengths not
    /// divisible by 4.
    pub fn same(&self, o: &Trie) -> bool {
        self.ip4 == o.ip4 && self.zero == o.zero && self.same_node(ROOT, o, ROOT)
    }

    fn same_node(&self, a: u32, o: &Trie, b: u32) -> bool {
        let (x, y) = (self.node(a), o.node(b));
        (x.addr, x.accept, x.local, x.plen) == (y.addr, y.accept, y.local, y.plen)
            && self.children(x).iter().zip(o.children(y)).all(|(&c, &d)| match (c, d) {
                (ROOT, ROOT) => true,
                (ROOT, _) | (_, ROOT) => false,
                _ => self.same_node(c, o, d),
            })
    }

    /// Text such as `[10.0.0.0/8{1.255.255.255}, ...]` (`trie_format`), where
    /// the mask has a bit for each accepted length.
    pub fn format(&self) -> String {
        let mut s = String::from("[");
        let ip4 = self.ip4.unwrap_or(true);
        if self.zero {
            s += if ip4 { "0.0.0.0/0, " } else { "::/0, " };
        }
        self.format_node(ROOT, ip4, &mut s);
        if s.len() > 1 {
            s.truncate(s.len() - 2);
        }
        s.push(']');
        s
    }

    fn format_node(&self, i: u32, ip4: bool, s: &mut String) {
        fn item(s: &mut String, ip4: bool, addr: u128, len: u8, mask: u128) {
            // Writing to a string does not fail
            let _ = if ip4 {
                write!(s, "{}/{len}{{{}}}, ", Ip4((addr >> 96) as u32), Ip4((mask >> 96) as u32))
            } else {
                write!(s, "{}/{len}{{{}}}, ", Ip6::from_u128(addr), Ip6::from_u128(mask))
            };
        }

        let n = self.node(i);
        if n.accept != 0 {
            item(s, ip4, n.addr, n.plen, n.accept);
        }

        // Skip local prefixes already described by the accept mask
        let max = if ip4 { 32 } else { 128 };
        let mut local = n.local;
        for i in 0..STEP {
            let len = n.plen + i;
            if len > 0 && len <= max && getbit(n.accept, len - 1) {
                local &= !level_mask(1, i);
            }
        }

        // Print the rest as patterns with complete levels
        for pos in 2..FANOUT {
            if local & 1 << pos == 0 {
                continue;
            }
            let level = pos.ilog2() as u8;
            let len = n.plen + level;
            let mut count = 0;
            while level + count < STEP {
                let mask = level_mask(pos, count);
                if local & mask != mask {
                    break;
                }
                local &= !mask;
                count += 1;
            }
            let addr = setbits(n.addr, len - 1, pos & ((1 << level) - 1));
            item(s, ip4, addr, len, setbits(0, len + count - 2, (1 << count) - 1));
        }

        for &c in self.children(n).iter().filter(|&&c| c != ROOT) {
            self.format_node(c, ip4, s);
        }
    }
}

#[cfg(test)]
mod tests;
