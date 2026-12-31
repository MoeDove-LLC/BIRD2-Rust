//! Hellos with one neighbor (RFC 3209 5). Each side has a number which it changes when it begins a new
//! life or has lost the other one. So both see when their common states are not common any more.

use crate::packet;
use bird_lib::Btime;

/// Requests with a wrong number of ours, one after another, after which the neighbor is lost. It may have
/// sent some before it has heard our new number.
const MAX_WRONG: u8 = 3;

/// A neighbor which has answered before may be silent for so long (RFC 3209 5.3).
fn patience(interval: Btime) -> Btime {
    interval * 7 / 2
}

pub struct Hello {
    /// Our present number, and the one before.
    ours: u32,
    before: u32,
    /// Zero when it is not known.
    theirs: u32,
    wrong: u8,
    /// When to send a request, and when silence has lasted too long. `INFINITY` when we do not ask, or
    /// the neighbor has never answered: it may not know Hellos.
    ask_at: Btime,
    deadline: Btime,
}

impl Hello {
    pub fn new(ours: u32) -> Hello {
        let never = Btime::INFINITY;
        Hello { ours, before: ours, theirs: 0, wrong: 0, ask_at: never, deadline: never }
    }
    /// There is the first common state. What the neighbor has done before does not matter for it, so its number
    /// is found out anew. Otherwise two routers which have lost each other and ask at the same moment would
    /// take the first question for another life, change their numbers, and lose their common states again and again.
    pub fn begin(&mut self) {
        (self.theirs, self.wrong) = (0, 0);
    }
    /// Process a message. `number` is a new one for us, in case we need it. `true` when the neighbor has
    /// to be treated as lost.
    ///
    /// Our number changes with every loss, but not when the neighbor has begun a new life and knows our
    /// present number in it. RFC 3209 5.2 can be read in another way: then the change of one side makes
    /// the other side change its number, too, and with messages which cross each other this never ends.
    pub fn hear(&mut self, now: Btime, h: &packet::Hello, interval: Option<Btime>, number: u32) -> bool {
        let is_new = self.theirs != 0 && self.theirs != h.source || h.source == 0;
        let knows_us = h.destination == self.ours;
        let is_wrong = !knows_us && h.destination != self.before;
        let is_wrong = if h.is_request {
            self.wrong = if is_wrong && h.destination != 0 { self.wrong + 1 } else { 0 };
            self.wrong >= MAX_WRONG
        } else {
            is_wrong
        };
        if is_wrong || is_new && !knows_us {
            self.renew(number);
        }
        // Its number is not trusted when it does not know ours. If it knows an older one, it will change its own when it
        // hears the present one. It will not if it knows none.
        let knows_older = !knows_us && h.destination != 0;
        self.theirs = match knows_older {
            true if is_wrong => 0,
            true => self.theirs,
            false => h.source,
        };
        if let Some(t) = interval.filter(|_| self.ask_at < Btime::INFINITY) {
            // A request of the neighbor says as much as an answer, so we need not ask.
            self.ask_at = if h.is_request { now + t } else { self.ask_at };
            self.deadline = now + patience(t);
        }
        is_new || is_wrong
    }
    /// The neighbor is lost: begin again with another number.
    pub fn renew(&mut self, number: u32) {
        (self.before, self.ours, self.theirs, self.wrong) = (self.ours, number, 0, 0);
        self.deadline = Btime::INFINITY;
    }
    /// The neighbor knows our present life.
    pub fn is_answered(&self) -> bool {
        self.theirs != 0
    }
    /// It was silent for too long. When we did not ask in time ourselves, as this router was busy or stood still,
    /// its silence says nothing, and it gets the whole time again.
    pub fn is_late(&mut self, now: Btime, interval: Btime) -> bool {
        if now > self.ask_at + interval && self.deadline < Btime::INFINITY {
            self.deadline = now + patience(interval);
        }
        now >= self.deadline
    }

    /// Begin to ask, or do not ask any more.
    pub fn track(&mut self, now: Btime, on: bool) {
        match on {
            true => self.ask_at = self.ask_at.min(now),
            false => (self.ask_at, self.deadline) = (Btime::INFINITY, Btime::INFINITY),
        }
    }
    /// A request when it is time for one.
    pub fn request(&mut self, now: Btime, interval: Btime) -> Option<packet::Hello> {
        if now < self.ask_at {
            return None;
        }
        self.ask_at = now + interval;
        Some(packet::Hello { ttl: 1, is_request: true, source: self.ours, destination: self.theirs })
    }
    /// The answer to a request. It has the number from there in any case, as another one would mean a loss.
    pub fn answer(&self, request: &packet::Hello) -> packet::Hello {
        packet::Hello { ttl: 1, is_request: false, source: self.ours, destination: request.source }
    }
    pub fn next_time(&self) -> Btime {
        self.ask_at.min(self.deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both sides have lost each other and ask at the same moment when they have a common state again.
    #[test]
    fn questions_which_cross() {
        let interval = Some(Btime::secs(1));
        let mut number = 100;
        let mut losses = vec![];
        let mut sides = [Hello::new(1), Hello::new(2)];
        // Each side knows an old number of the other one.
        for (i, old) in [(0, 98), (1, 99)] {
            let h = packet::Hello { ttl: 1, is_request: true, source: old, destination: 0 };
            sides[i].hear(Btime::secs(1), &h, None, 0);
        }
        for round in 0..10 {
            let now = Btime::secs(10 * (round + 1));
            sides.iter_mut().for_each(|s| {
                s.begin();
                s.track(now, true);
            });
            let requests = sides.each_mut().map(|s| s.request(now, Btime::secs(1)).unwrap());
            let mut hear = |side: &mut Hello, h: &packet::Hello| {
                number += 1;
                side.hear(now, h, interval, number)
            };
            let is_lost = [hear(&mut sides[0], &requests[1]), hear(&mut sides[1], &requests[0])];
            let answers = [sides[0].answer(&requests[1]), sides[1].answer(&requests[0])];
            hear(&mut sides[0], &answers[1]);
            hear(&mut sides[1], &answers[0]);
            sides.iter_mut().for_each(|s| s.track(now, false));
            losses.push(is_lost.contains(&true));
        }
        assert_eq!(losses, [false; 10]);
    }
}
