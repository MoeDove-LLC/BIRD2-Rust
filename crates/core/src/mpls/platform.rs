//! A Linux router has a single incoming label space. Ranges may overlap,
//! even when the protocols using them select different domains.

use super::*;
use crate::channel::{ChState, ChannelId};
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::bits::Bmap;
use bird_lib::Btime;
use hashbrown::HashMap;

/// Shared by domains, including removed domains which still have users.
#[derive(Default)]
pub(super) struct Platform {
    /// The writer could not obtain exclusive access or a complete initial dump.
    pub blocked: bool,
    /// Labels found before our first write or installed by another program.
    pub external: Bmap,
    /// Allocated by a FEC, a lease or an explicit MPLS route, in any domain.
    active: Bmap,
    direct: HashMap<u32, ProtoId>,
    /// A newly enabled explicit route cannot displace a live binding.
    waiting: HashMap<u32, ProtoId>,
    retry: Vec<ProtoId>,
    resting: HashMap<u32, Btime>,
    /// A peer can still be using this label after its withdrawal.
    pub advertised: Bmap,
    retired: Bmap,
}

impl Platform {
    pub fn available(&self, label: u32, now: Btime) -> bool {
        !self.retired.test(label) && self.unoccupied(label, now)
    }

    pub fn reservation(&self, label: u32, now: Btime) -> Option<&'static str> {
        if self.external.test(label) {
            Some("reserved by a pre-existing kernel route")
        } else if self.direct.contains_key(&label) {
            Some("reserved by a static MPLS route")
        } else if self.active.test(label) {
            Some("used by another domain")
        } else if self.retired.test(label) {
            Some("withdrawn, reserved for its former binding")
        } else if self.blocked {
            Some("waiting for the kernel label table")
        } else if self.resting.get(&label).is_some_and(|from| *from > now) {
            Some("resting in another domain")
        } else {
            None
        }
    }

    pub fn unoccupied(&self, label: u32, now: Btime) -> bool {
        !self.blocked
            && !self.external.test(label)
            && !self.active.test(label)
            && self.resting.get(&label).is_none_or(|from| *from <= now)
    }

    pub fn claim(&mut self, label: u32) {
        self.active.set(label);
        self.retired.clear(label);
        self.resting.remove(&label);
    }

    pub fn release(&mut self, label: u32, from: Option<Btime>) {
        self.active.clear(label);
        if let Some(from) = from {
            self.resting.insert(label, from);
        }
        if self.advertised.test(label) {
            self.retired.set(label);
        } else if let Some(pid) = self.waiting.remove(&label) {
            if !self.retry.contains(&pid) {
                self.retry.push(pid);
            }
        }
    }

    pub fn next_candidate(&self, label: u32, hi: u32) -> u32 {
        let next = self.active.first_zero_in_range(label, hi);
        let next = self.external.first_zero_in_range(next, hi);
        self.retired.first_zero_in_range(next, hi).max(label + 1)
    }
}

impl Core {
    /// Reserve an explicit MPLS route before other protocols start allocating
    /// labels. This prevents a local conflict, without granting kernel access.
    pub fn mpls_reserve_direct(&mut self, pid: ProtoId, label: u32) -> bool {
        if label >= MPLS_MAX_LABEL {
            return false;
        }
        let mut p = self.mpls_setup.platform.borrow_mut();
        if p.active.test(label) {
            if p.direct.get(&label) == Some(&pid) {
                return true;
            }
            p.waiting.entry(label).or_insert(pid);
            return false;
        }
        if p.retired.test(label) || p.resting.get(&label).is_some_and(|from| *from > self.now()) {
            return false;
        }
        p.claim(label);
        p.direct.insert(label, pid);
        true
    }

    pub fn mpls_release_direct(&mut self, pid: ProtoId, label: u32) {
        let mut p = self.mpls_setup.platform.borrow_mut();
        if p.waiting.get(&label) == Some(&pid) {
            p.waiting.remove(&label);
        }
        if p.direct.get(&label) == Some(&pid) {
            p.direct.remove(&label);
            p.release(label, None);
            drop(p);
            self.mpls_retry_direct();
            self.mpls_retry_ranges([label]);
        }
    }

    /// Only retry failed channels whose range gained a usable label. Coalesce
    /// a batch of withdrawals into one reload per channel, even across domains.
    pub(super) fn mpls_retry_ranges(&mut self, labels: impl IntoIterator<Item = u32>) {
        let mut retry = vec![];
        for label in labels {
            if self.mpls_setup.waiting.is_empty() {
                break;
            }
            if !self.mpls_setup.platform.borrow().available(label, self.now()) {
                continue;
            }
            let can_use = |ch: &ChannelId| {
                self.channels
                    .get(*ch)
                    .and_then(|c| c.mpls)
                    .and_then(|m| self.mpls_domains.get(m.domain)?.range(m.range))
                    .is_some_and(|r| r.contains(label))
            };
            let ready = self
                .mpls_setup
                .waiting
                .extract_if(.., |ch, w| w.fixed.test(label) || (w.dynamic && can_use(ch)));
            retry.extend(ready.map(|(ch, _)| ch));
        }
        retry.sort_unstable();
        self.mpls_retry_channels(retry);
    }

    pub(super) fn mpls_retry_direct(&mut self) {
        let retry = std::mem::take(&mut self.mpls_setup.platform.borrow_mut().retry);
        for pid in retry {
            self.defer_for(pid, move |core| {
                if let Some(ch) = core.protos[pid].main_channel {
                    core.channel_request_reload(ch);
                }
            });
        }
    }

    /// Do not announce a local incoming label before the platform is ready
    /// or after its binding was released.
    pub fn mpls_label_usable(&self, label: u32) -> bool {
        let p = self.mpls_setup.platform.borrow();
        !p.blocked
            && !p.external.test(label)
            && !p.retired.test(label)
            && label < MPLS_MAX_LABEL
            && (label < MPLS_FIRST_LABEL || self.mpls_kernel().is_none_or(|k| k.present && label < k.limit))
    }

    /// Withdrawal of a local label, even after the kernel has deleted it,
    /// cannot prove that the last remote packet has been delivered.
    pub fn mpls_label_advertised(&mut self, label: u32) {
        if (MPLS_FIRST_LABEL..MPLS_MAX_LABEL).contains(&label) {
            self.mpls_setup.platform.borrow_mut().advertised.set(label);
        }
    }

    /// Stop allocations until the writer owns the platform and has enumerated
    /// the labels already in use.
    pub fn mpls_platform_wait(&mut self) {
        let was_blocked = std::mem::replace(&mut self.mpls_setup.platform.borrow_mut().blocked, true);
        if !was_blocked {
            self.mpls_call_watchers();
        }
    }

    /// Only a complete kernel dump may make a previously occupied label free.
    pub fn mpls_platform_ready(&mut self, labels: &Bmap) {
        let mut p = self.mpls_setup.platform.borrow_mut();
        let retry = p.blocked || !p.external.is_subset(labels);
        if !retry && labels.is_subset(&p.external) {
            return;
        }
        p.blocked = false;
        p.external = labels.clone();
        drop(p);
        self.mpls_call_watchers();
        if retry {
            self.mpls_retry_labels();
        }
    }

    pub(super) fn mpls_retry_labels(&mut self) {
        let channels = self
            .channels
            .iter()
            .filter_map(|(id, c)| (c.state == ChState::Up && c.mpls.is_some() && c.reloadable).then_some(id))
            .collect();
        self.mpls_retry_channels(channels);
    }

    fn mpls_retry_channels(&mut self, channels: Vec<ChannelId>) {
        for ch in channels {
            self.defer(move |core| {
                if core.channels.get(ch).is_some() {
                    core.channel_request_reload(ch);
                }
            });
        }
    }
}
