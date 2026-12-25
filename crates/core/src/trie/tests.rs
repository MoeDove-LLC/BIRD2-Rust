//! Tests from `filter/trie_test.c` with a reference implementation by lists.

use super::*;
use bird_lib::IpAddr;

/// xorshift64*, so that failures are repeatable.
struct Random(u64);
impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
    fn exp(&mut self) -> u8 {
        self.next().trailing_ones() as u8
    }
    fn bits(&mut self) -> u128 {
        (0..4).fold(0, |v, _| v << 32 | u128::from(self.next()))
    }
    /// Short prefixes are frequent enough to overlap (`bt_random_net`).
    fn net(&mut self, ip4: bool) -> NetAddr {
        let max = if ip4 { 32 } else { 128 };
        let len = if self.below(2) != 0 { self.exp().min(max) } else { max - self.exp().min(max) };
        let len = if self.below(2) != 0 { len } else { self.below(u32::from(max) + 1) as u8 };
        net(ip4, self.bits(), len)
    }
}

#[derive(Clone, Debug)]
struct Pattern {
    net: NetAddr,
    lo: u8,
    hi: u8,
}
impl Pattern {
    fn random(r: &mut Random, ip4: bool, tight: bool) -> Pattern {
        let net = r.net(ip4);
        let len = net.pxlen();
        let (lo, hi) = if tight {
            (len, len)
        } else if r.below(2) != 0 {
            (0, len)
        } else {
            (len, if ip4 { 32 } else { 128 })
        };
        Pattern { net, lo, hi }
    }
    fn matches(&self, n: &NetAddr) -> bool {
        let (_, a, l) = key(&self.net).unwrap();
        let (_, b, m) = key(n).unwrap();
        covers(a, l.min(m), b) && (self.lo..=self.hi).contains(&m)
    }
}

fn patterns(r: &mut Random, n: usize, ip4: bool, tight: bool) -> Vec<Pattern> {
    (0..n).map(|_| Pattern::random(r, ip4, tight)).collect()
}

fn trie<'a>(p: impl IntoIterator<Item = &'a Pattern>) -> Trie {
    let mut t = Trie::new();
    for p in p {
        assert!(t.add_prefix(&p.net, p.lo, p.hi));
    }
    t
}

fn subnet(r: &mut Random, n: &NetAddr, len: u8) -> NetAddr {
    let (ip4, a, l) = key(n).unwrap();
    net(ip4, a | r.bits() & !mkmask(l), len)
}

fn inner(r: &mut Random, p: &Pattern) -> NetAddr {
    let len = if r.below(2) != 0 {
        let step = r.exp().min(p.hi - p.lo);
        if r.below(2) != 0 { p.lo + step } else { p.hi - step }
    } else {
        p.lo + r.below(u32::from(p.hi - p.lo) + 1) as u8
    };
    subnet(r, &p.net, len)
}

fn outer(r: &mut Random, p: &Pattern, ip4: bool) -> NetAddr {
    let max = if ip4 { 32 } else { 128 };
    let mut inside = false;
    let len = if p.lo > 0 && r.below(3) != 0 {
        p.lo - (1 + r.exp()).min(p.lo)
    } else if p.hi < max && r.below(2) != 0 {
        p.hi + (1 + r.exp()).min(max - p.hi)
    } else {
        inside = true;
        p.lo + r.below(u32::from(p.hi - p.lo) + 1) as u8
    };
    let n = subnet(r, &p.net, len);
    if len == 0 || !inside && r.below(4) == 0 {
        return n;
    }
    let (_, mut a, _) = key(&n).unwrap();
    for _ in 0..=r.exp() {
        a ^= 1 << (127 - r.below(len.into()));
    }
    net(ip4, a, len)
}

fn check_match(t: &Trie, p: &[Pattern], n: &NetAddr) {
    assert_eq!(t.match_net(n), p.iter().any(|p| p.matches(n)), "{n} in {p:?}");
}

#[test]
fn match_random_net() {
    let mut r = Random(1);
    for round in 0..10 {
        let ip4 = round % 2 == 0;
        let p = patterns(&mut r, 32, ip4, false);
        let t = trie(&p);
        for i in 0..5000 {
            check_match(&t, &p, &r.net(ip4));
            let n = inner(&mut r, &p[i % p.len()]);
            assert!(t.match_net(&n), "{n}");
            let n = outer(&mut r, &p[i % p.len()], ip4);
            check_match(&t, &p, &n);
        }
    }
}

#[test]
fn same_forward_and_backward() {
    let mut r = Random(2);
    for round in 0..20 {
        let ip4 = round % 2 == 0;
        let mut p = patterns(&mut r, 1600, ip4, round % 4 > 1);
        assert!(trie(&p).same(&trie(p.iter().rev())));
        // A missing prefix is noticed, unless it was redundant
        let last = p.pop().unwrap();
        let full = trie(p.iter().chain([&last]));
        let missing = !p.iter().any(|q| q.net == last.net && q.lo <= last.lo && q.hi >= last.hi);
        if round % 4 > 1 && missing {
            assert!(!trie(&p).same(&full), "{last:?}");
        }
    }
}

/// `trie_same` of C calls these equal.
#[test]
fn same_compares_unaligned_prefixes() {
    let one = |s: &str| {
        let mut t = Trie::new();
        t.add_net(&parse(s));
        t
    };
    assert!(one("10.0.0.0/14").same(&one("10.0.0.0/14")));
    assert!(!one("10.0.0.0/14").same(&one("10.4.0.0/14")));
    assert!(!one("10.0.0.0/14").same(&one("10.0.0.0/13")));
    assert!(!one("0.0.0.0/0").same(&Trie::new()));
    assert!(!one("0.0.0.0/0").same(&one("::/0")));
}

fn parse(s: &str) -> NetAddr {
    let (a, l) = s.split_once('/').unwrap();
    NetAddr::from_ipa(IpAddr::parse(a).unwrap(), l.parse().unwrap())
}

fn walk(t: &Trie, from: Option<&NetAddr>) -> Vec<NetAddr> {
    let mut w = t.walk(from);
    let v = std::iter::from_fn(|| t.walk_next(&mut w)).collect();
    assert!(w.done && t.walk_next(&mut w).is_none());
    v
}

#[test]
fn walks() {
    let mut r = Random(3);
    for round in 0..24 {
        let ip4 = round % 2 == 0;
        let num = [32, 320, 3200][round / 8];
        let t = patterns(&mut r, num, ip4, true);
        let mut nets: Vec<_> = t.iter().map(|p| p.net.clone()).collect();
        let t = trie(&t);
        nets.sort();
        nets.dedup();
        assert_eq!(walk(&t, None), nets);

        for i in 0..50 {
            let from = if i % 2 == 0 {
                r.net(ip4)
            } else {
                // A prefix around some networks
                let n = &nets[r.below(nets.len() as u32) as usize];
                let (_, a, l) = key(n).unwrap();
                net(ip4, a, l - r.exp().min(l))
            };
            let inside: Vec<_> = nets.iter().filter(|n| n.is_in(&from)).cloned().collect();
            assert_eq!(walk(&t, Some(&from)), inside, "{from}");

            let mut covering: Vec<_> = nets.iter().filter(|n| from.is_in(n)).cloned().collect();
            covering.reverse();
            assert_eq!(t.walk_to_root(&from), covering, "{from}");
        }
    }
}

#[test]
fn removal() {
    let mut r = Random(4);
    for round in 0..20 {
        let ip4 = round % 2 == 0;
        let mut nets: Vec<_> = patterns(&mut r, 300, ip4, true).into_iter().map(|p| p.net).collect();
        nets.sort();
        nets.dedup();
        let mut t = Trie::new();
        nets.iter().for_each(|n| assert!(t.add_net(n)));
        while !nets.is_empty() {
            let n = nets.swap_remove(r.below(nets.len() as u32) as usize);
            assert!(t.match_net(&n));
            t.remove_net(&n);
            t.remove_net(&n);
            if nets.len() % 20 == 0 {
                let mut fresh = Trie::new();
                nets.iter().for_each(|n| assert!(fresh.add_net(n)));
                assert!(t.same(&fresh), "after {n}");
            }
        }
        assert!(t.is_empty());
    }
}

/// The position of a walk survives changes of the trie.
#[test]
fn walk_with_changes() {
    let mut t = Trie::new();
    for n in ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "10.2.0.0/15"] {
        t.add_net(&parse(n));
    }
    let mut w = t.walk(Some(&parse("10.0.0.0/8")));
    assert_eq!(t.walk_next(&mut w), Some(parse("10.0.0.0/8")));
    assert_eq!(t.walk_next(&mut w), Some(parse("10.1.0.0/16")));
    t.remove_net(&parse("10.1.0.0/16"));
    t.remove_net(&parse("10.1.2.0/24"));
    t.add_net(&parse("10.0.0.0/16"));
    t.add_net(&parse("10.1.128.0/17"));
    assert_eq!(t.walk_next(&mut w), Some(parse("10.1.2.3/32")));
    assert_eq!(t.walk_next(&mut w), Some(parse("10.1.128.0/17")));
    assert_eq!(t.walk_next(&mut w), Some(parse("10.2.0.0/15")));
    assert_eq!(t.walk_next(&mut w), None);
}

/// Texts printed by the C code for the same sets.
#[test]
fn text() {
    let set = |v: &[(&str, u8, u8)]| {
        let mut t = Trie::new();
        v.iter().for_each(|&(n, l, h)| assert!(t.add_prefix(&parse(n), l, h)));
        t.format()
    };
    assert_eq!(set(&[]), "[]");
    assert_eq!(
        set(&[("10.0.0.0/8", 8, 8), ("10.0.0.0/8", 12, 20), ("192.168.0.0/14", 14, 32), ("1.2.3.0/24", 0, 24)]),
        "[0.0.0.0/0, 0.0.0.0/1{128.0.0.0}, 0.0.0.0/2{64.0.0.0}, 0.0.0.0/3{32.0.0.0}, 0.0.0.0/4{240.0.0.0}, \
         0.0.0.0/5{8.0.0.0}, 0.0.0.0/6{4.0.0.0}, 0.0.0.0/7{2.0.0.0}, 1.2.3.0/24{255.255.255.0}, \
         10.0.0.0/8{1.31.240.0}, 192.168.0.0/14{0.6.0.0}, 192.168.0.0/16{0.1.255.255}, \
         192.169.0.0/16{0.1.255.255}, 192.170.0.0/16{0.1.255.255}, 192.171.0.0/16{0.1.255.255}]"
    );
    assert_eq!(
        set(&[("10.2.0.0/15", 16, 18), ("0.0.0.0/0", 0, 0)]),
        "[0.0.0.0/0, 10.2.0.0/16{0.1.192.0}, 10.3.0.0/16{0.1.192.0}]"
    );
    let s = set(&[("::/0", 0, 0), ("2001:db8::/33", 33, 49)]);
    let start = "[::/0, 2001:db8::/33{0:0:e000::}, 2001:db8::/36{0:0:1fff:8000::}, 2001:db8:1000::/36{0:0:1fff:8000::}, ";
    assert!(s.starts_with(start) && s.ends_with(", 2001:db8:7000::/36{0:0:1fff:8000::}]"), "{s}");
}

#[test]
fn families_and_other_types() {
    use bird_lib::{Ip6, Rd};
    let mut t = Trie::new();
    assert!(t.add_prefix(&parse("2001:db8::/32"), 32, 48));
    assert!(!t.add_net(&parse("10.0.0.0/8")));
    assert!(!t.match_net(&parse("32.1.13.184/32")));
    let p = Ip6::build(0x2001_0db8, 0, 0, 0);
    assert!(t.match_net(&NetAddr::vpn6(Rd(1), p, 40)));
    assert!(t.match_net(&NetAddr::sadr(p, 48, p, 64)));
    assert!(!t.match_net(&NetAddr::sadr(p, 49, p, 40)));
    assert!(!t.match_net(&NetAddr::Mpls { label: 1 }));
}

/// Everything is either in the tree or known as unused, and only nodes with children have links.
fn check_unused(t: &Trie) {
    let (mut nodes, mut links, mut next) = (0, 0, vec![ROOT]);
    while let Some(i) = next.pop() {
        let n = t.node(i);
        let before = next.len();
        next.extend(t.children(n).iter().filter(|c| **c != ROOT));
        assert_eq!(next.len() > before, n.children != NO_CHILDREN);
        nodes += 1;
        links += (n.children != NO_CHILDREN) as usize;
    }
    assert_eq!(nodes + t.free.len(), t.nodes.len());
    assert_eq!(1 + links + t.free_links.len(), t.links.len());
    assert!(t.free_links.iter().chain([&NO_CHILDREN]).all(|l| t.links[*l as usize] == Children::default()));
}

/// Nodes are copied to a smaller place when most of them are not used anymore.
#[test]
fn compaction() {
    for ip4 in [true, false] {
        let mut r = Random(9);
        let mut all: Vec<NetAddr> = (0..20_000).map(|_| r.net(ip4)).collect();
        all.sort();
        all.dedup();
        let mut trie = Trie::new();
        all.iter().for_each(|n| _ = trie.add_net(n));
        trie.compact();
        let full = trie.mem_size();
        let (kept, removed): (Vec<_>, Vec<_>) = all.into_iter().partition(|_| r.below(50) == 0);
        removed.iter().for_each(|n| trie.remove_net(n));
        let mut before = trie.clone();
        trie.compact();
        assert!(trie.mem_size() < full / 8, "{} of {full}", trie.mem_size());
        assert!(trie.same(&before) && trie.free.is_empty() && trie.free_links.is_empty());
        [&trie, &before].iter().for_each(|t| check_unused(t));
        assert!(kept.iter().all(|n| trie.match_net(n)) && !removed.iter().any(|n| trie.match_net(n)));
        for t in [&mut trie, &mut before] {
            removed.iter().take(3000).for_each(|n| _ = t.add_net(n));
            kept.iter().for_each(|n| t.remove_net(n));
        }
        assert!(trie.same(&before));
        check_unused(&trie);
        check_unused(&before);
        for t in [&mut trie, &mut before] {
            removed.iter().take(3000).for_each(|n| t.remove_net(n));
            assert!(t.is_empty() && t.nodes.len() == 1 && t.links.len() == 1);
        }
    }
}
