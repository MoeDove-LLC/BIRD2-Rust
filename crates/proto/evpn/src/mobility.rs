//! Which router an address belongs to (RFC 7432 7.7 and 15).
//!
//! Every move of an address increases its sequence number, so the last location is
//! known everywhere. An address which moves too often is probably used twice; it stays
//! with its local owner then, and other routers are not told any more.

use bird_core::prelude::*;
use bird_vpn::Mobility;
use std::cmp::Ordering;

/// When is an address considered duplicate?
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// Number of moves in the given time, zero means that it does not matter.
    pub moves: u32,
    pub time: Btime,
    /// Try again after this time. With zero, only when one of the owners is gone.
    pub hold: Btime,
}
impl Default for Limits {
    fn default() -> Self {
        Limits { moves: 5, time: Btime::secs(180), hold: Btime(0) }
    }
}

/// The best of remote routes for an address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Remote {
    pub mobility: Mobility,
    pub router: IpAddr,
    /// The session with the router is down, RFC 9494.
    pub is_stale: bool,
    /// The latest move told by any route, also by a stale one, whose router may come back with it.
    pub last: Mobility,
}
impl Remote {
    /// The better one is less.
    fn compare(&self, o: &Remote) -> Ordering {
        let by_mobility = || o.mobility.compare(self.mobility);
        self.is_stale.cmp(&o.is_stale).then_with(by_mobility).then_with(|| self.router.cmp(&o.router))
    }
    pub fn better(self, o: Remote) -> Remote {
        // Static addresses do not move.
        let last = match (self.last.is_static, o.last.is_static) {
            (true, _) => o.last,
            (_, true) => self.last,
            _ => self.last.better(o.last),
        };
        Remote { last, ..if o.compare(&self).is_lt() { o } else { self } }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    Nobody,
    /// This router, which announces the address with the given number.
    Local(Mobility),
    Remote,
    /// Both; the local one is used, but not announced.
    Duplicate,
}

/// Location of one address.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct Tracker {
    /// The local address and its number.
    local: Option<Mobility>,
    /// Moves to this router since `first_move`.
    moves: u32,
    first_move: Btime,
    /// The address is duplicate since the given time.
    pub duplicate: Option<Btime>,
}

impl Tracker {
    /// The address is here with this number, or elsewhere, and it has never moved.
    pub fn settled(local: Option<Mobility>) -> Tracker {
        Tracker { local, ..Tracker::default() }
    }
    /// Something has changed. Returns the owner. `local` tells whether the local address is static, `me` is the
    /// address of this router.
    pub fn update(
        &mut self,
        local: Option<bool>,
        remote: Option<Remote>,
        me: IpAddr,
        limits: &Limits,
        now: Btime,
    ) -> Owner {
        let Some(is_static) = local else {
            (self.local, self.duplicate) = (None, None);
            return if remote.is_some() { Owner::Remote } else { Owner::Nobody };
        };
        let is_over = |since: Btime| !limits.hold.is_zero() && since + limits.hold <= now;
        let is_released = self.duplicate.is_some_and(|d| remote.is_none() || limits.moves == 0 || is_over(d));
        if is_released {
            (self.duplicate, self.moves, self.local) = (None, 0, None);
        }
        let is_new = self.local.is_none();
        let old = self.local.unwrap_or_default();
        // A static address does not move, neither here nor there.
        let seq = match remote {
            _ if is_static => 0,
            Some(r) if is_new && !r.mobility.is_static => r.last.next_seq(),
            _ => old.seq,
        };
        let mine = Mobility { is_static, seq };
        self.local = Some(mine);
        let Some(remote) = remote else { return Owner::Local(mine) };
        if is_static {
            self.duplicate = None;
            return Owner::Local(mine);
        }
        if is_new && !is_released && !remote.mobility.is_static {
            self.count_move(limits, now);
        }
        let here = Remote { mobility: mine, router: me, is_stale: false, last: mine };
        if self.duplicate.is_some() {
            Owner::Duplicate
        } else if remote.compare(&here).is_lt() {
            Owner::Remote
        } else {
            Owner::Local(mine)
        }
    }

    fn count_move(&mut self, limits: &Limits, now: Btime) {
        if self.moves == 0 || self.first_move + limits.time < now {
            (self.moves, self.first_move) = (0, now);
        }
        self.moves += 1;
        if self.moves == limits.moves && self.duplicate.is_none() {
            self.duplicate = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct World {
        t: Tracker,
        limits: Limits,
        now: Btime,
    }
    impl World {
        fn new() -> World {
            World { t: Tracker::default(), limits: Limits::default(), now: Btime::secs(1000) }
        }
        fn update(&mut self, local: Option<bool>, remote: Option<Remote>) -> Owner {
            self.t.update(local, remote, router(5), &self.limits, self.now)
        }
        /// The address goes to the remote router and back here.
        fn move_around(&mut self, seq: u32) -> Owner {
            self.update(None, remote(seq, 1));
            self.update(Some(false), remote(seq, 1))
        }
    }
    fn router(i: u32) -> IpAddr {
        Ip4(0xc000_0200 | i).into()
    }
    fn with(mobility: Mobility, i: u32) -> Option<Remote> {
        Some(Remote { mobility, router: router(i), is_stale: false, last: mobility })
    }
    fn remote(seq: u32, i: u32) -> Option<Remote> {
        with(Mobility { is_static: false, seq }, i)
    }
    fn fixed(i: u32) -> Option<Remote> {
        with(Mobility { is_static: true, seq: 0 }, i)
    }
    fn local(seq: u32) -> Owner {
        Owner::Local(Mobility { is_static: false, seq })
    }

    #[test]
    fn moves() {
        let mut w = World::new();
        assert_eq!(w.update(None, None), Owner::Nobody);
        assert_eq!(w.update(None, remote(0, 1)), Owner::Remote);
        // It comes here and nothing changes until the remote route is newer.
        assert_eq!(w.update(Some(false), remote(0, 1)), local(1));
        assert_eq!(w.update(Some(false), remote(0, 1)), local(1));
        assert_eq!(w.update(Some(false), None), local(1));
        assert_eq!(w.update(Some(false), remote(2, 9)), Owner::Remote);
        assert_eq!(w.update(None, remote(2, 9)), Owner::Remote);
        assert_eq!(w.update(Some(false), remote(2, 9)), local(3));
        assert_eq!(w.update(None, None), Owner::Nobody);
        assert_eq!(w.update(Some(false), None), local(0));
    }

    #[test]
    fn simultaneous_announcements() {
        let mut w = World::new();
        assert_eq!(w.update(Some(false), None), local(0));
        assert_eq!(w.update(Some(false), remote(0, 9)), local(0));
        // The lower address wins.
        assert_eq!(w.update(Some(false), remote(0, 1)), Owner::Remote);
    }

    /// The address of this router is higher, so an equal number would not be enough.
    #[test]
    fn after_the_last_number() {
        let mut w = World::new();
        assert_eq!(w.move_around(u32::MAX), local(0));
        assert_eq!(w.update(Some(false), remote(u32::MAX, 1)), local(0));
        assert_eq!(w.move_around(1), local(2));
    }

    /// The route of a router which is gone does not win over the host which is here.
    #[test]
    fn stale_routes() {
        let stale = |r: Option<Remote>| r.map(|r| Remote { is_stale: true, ..r });
        for new in [remote(9, 1), fixed(1)] {
            let mut w = World::new();
            assert_eq!(w.update(Some(false), None), local(0));
            assert_eq!(w.update(Some(false), new), Owner::Remote);
            assert_eq!(w.update(Some(false), stale(new)), local(0));
            assert_eq!(w.update(Some(false), new), Owner::Remote);
            assert_eq!(w.update(None, stale(new)), Owner::Remote);
        }
        let mut w = World::new();
        w.update(None, stale(remote(4, 1)));
        assert_eq!(w.update(Some(false), stale(remote(4, 1))), local(5));
        // All routes tell about moves, except for static ones.
        let list = [stale(remote(8, 1)), remote(2, 3), stale(fixed(4)), remote(2, 2)].map(Option::unwrap);
        for i in 0..4 {
            let mut list = list;
            list.rotate_left(i);
            let r = list.into_iter().reduce(Remote::better).unwrap();
            assert_eq!((r.router, r.last.seq, r.is_stale), (router(2), 8, false));
            assert_eq!(World::new().update(Some(false), Some(r)), local(9));
        }
    }

    #[test]
    fn static_addresses() {
        let mut w = World::new();
        let mine = Owner::Local(Mobility { is_static: true, seq: 0 });
        assert_eq!(w.update(Some(true), None), mine);
        assert_eq!(w.update(Some(true), remote(9, 1)), mine);
        assert_eq!(w.update(Some(true), fixed(1)), mine);
        // The remote one was configured, so the local one is an intruder.
        assert_eq!(w.update(Some(false), fixed(9)), Owner::Remote);
        assert_eq!(w.update(None, fixed(9)), Owner::Remote);
        assert_eq!(w.update(Some(false), fixed(9)), Owner::Remote);
    }

    #[test]
    fn duplicate_addresses() {
        let mut w = World::new();
        for i in 0..4 {
            assert_eq!(w.move_around(2 * i), local(2 * i + 1));
        }
        // Remote changes do not matter any more.
        assert_eq!(w.move_around(8), Owner::Duplicate);
        assert_eq!(w.update(Some(false), remote(100, 1)), Owner::Duplicate);
        w.now += Btime::secs(100_000);
        assert_eq!(w.update(Some(false), remote(100, 1)), Owner::Duplicate);
        // One of them is gone.
        assert_eq!(w.update(Some(false), None), local(0));
        assert_eq!(w.update(Some(false), remote(100, 1)), Owner::Remote);
    }

    #[test]
    fn limits_of_moves() {
        let mut w = World::new();
        w.limits = Limits { moves: 2, time: Btime::secs(10), hold: Btime::secs(50) };
        assert_eq!(w.move_around(0), local(1));
        // Too late to be counted together with the first one
        w.now += Btime::secs(11);
        assert_eq!(w.move_around(2), local(3));
        w.now += Btime::secs(9);
        assert_eq!(w.move_around(4), Owner::Duplicate);
        w.now += Btime::secs(49);
        assert_eq!(w.update(Some(false), remote(6, 1)), Owner::Duplicate);
        // Another attempt after the hold time
        w.now += Btime::secs(1);
        assert_eq!(w.update(Some(false), remote(6, 1)), local(7));
        assert_eq!(w.move_around(8), local(9));
        assert_eq!(w.move_around(10), Owner::Duplicate);
        // The detection is turned off.
        w.limits.moves = 0;
        for i in 6..20 {
            assert_eq!(w.move_around(2 * i), local(2 * i + 1));
        }
    }
}
