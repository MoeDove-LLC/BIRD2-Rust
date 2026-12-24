//! Messages from other threads to the main one.

use super::{Hook, Owner};
use crate::arena::{Arena, Id};
use crate::proto::{Proto, ProtoId};
use crate::Core;
use bird_lib::IpAddr;
use bird_sys::poll::Waker;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Default)]
struct Flags {
    /// Something was sent since the last delivery.
    pending: AtomicBool,
    /// The receiver is gone.
    closed: AtomicBool,
}

/// Receiving side of a [`Mailbox`].
pub struct MailSlot {
    owner: Owner,
    flags: Arc<Flags>,
    deliver: Hook,
}
pub type MailboxId = Id<MailSlot>;

/// All mailboxes of the main loop.
#[derive(Default)]
pub(super) struct Mail(Arena<MailSlot>);

impl Mail {
    fn free(&mut self, id: MailboxId) {
        if let Some(m) = self.0.remove(id) {
            m.flags.closed.store(true, SeqCst);
        }
    }
    pub fn free_owned(&mut self, owner: Owner) {
        let ids: Vec<_> = self.0.iter().filter(|(_, m)| m.owner == owner).map(|(i, _)| i).collect();
        ids.into_iter().for_each(|i| self.free(i));
    }
}

struct Shared<T> {
    queue: Mutex<VecDeque<T>>,
    flags: Arc<Flags>,
    waker: Waker,
}

impl<T> Shared<T> {
    fn queue(&self) -> MutexGuard<'_, VecDeque<T>> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn notify(&self) {
        // One wakeup is enough for all messages sent before it is handled.
        if !self.flags.pending.swap(true, SeqCst) {
            self.waker.wake();
        }
    }
}

/// Sends messages to a hook in the main thread. May be cloned and moved to
/// other threads.
pub struct Mailbox<T>(Arc<Shared<T>>);

impl<T> Clone for Mailbox<T> {
    fn clone(&self) -> Self {
        Mailbox(self.0.clone())
    }
}

impl<T: Send> Mailbox<T> {
    /// Returns `false` when nobody will receive the message any more.
    pub fn send(&self, msg: T) -> bool {
        if self.0.flags.closed.load(SeqCst) {
            return false;
        }
        self.0.queue().push_back(msg);
        self.0.notify();
        true
    }
}

/// Wrap a function working with a protocol instance into a hook of a mailbox.
pub fn proto_mail<P: Proto, T>(
    pid: ProtoId,
    f: impl Fn(&mut P, &mut Core, T) + 'static,
) -> impl Fn(&mut Core, T) + 'static {
    move |core, msg| {
        core.with_proto::<P, _>(pid, |p, core| f(p, core, msg));
    }
}

impl Core {
    /// Create a mailbox. The hook is called for every message, in order.
    pub fn mailbox_new<T: Send + 'static>(
        &mut self,
        owner: Owner,
        hook: impl Fn(&mut Core, T) + 'static,
    ) -> (MailboxId, Mailbox<T>) {
        let flags = Arc::new(Flags::default());
        let shared = Arc::new(Shared {
            queue: Mutex::new(VecDeque::new()),
            flags: flags.clone(),
            waker: self.waker(),
        });
        let rx = shared.clone();
        let id = self.evloop.mail.0.insert_with(|id| MailSlot {
            owner,
            flags,
            deliver: Rc::new(move |core: &mut Core| {
                // Messages sent meanwhile wait for the next iteration.
                let count = rx.queue().len();
                for _ in 0..count {
                    let Some(msg) = rx.queue().pop_front() else { break };
                    core.run_hook("message", owner, |core| hook(core, msg));
                    if !core.evloop.mail.0.contains(id) {
                        return;
                    }
                }
            }),
        });
        (id, Mailbox(shared))
    }

    /// Stop receiving; undelivered messages are dropped with the last sender.
    pub fn mailbox_free(&mut self, id: MailboxId) {
        self.evloop.mail.free(id);
    }

    /// Deliver messages after a wakeup.
    pub(crate) fn run_mail(&mut self) {
        for id in self.evloop.mail.0.ids() {
            let Some(m) = self.evloop.mail.0.get(id) else { continue };
            if m.flags.pending.swap(false, SeqCst) {
                let deliver = m.deliver.clone();
                deliver(self);
            }
        }
    }

    /// Find addresses of a host without blocking the main loop. The hook gets
    /// all of them in the order of preference, or an error text. The request is
    /// cancelled by [`Core::mailbox_free`].
    pub fn resolve_hostname(
        &mut self,
        owner: Owner,
        host: &str,
        datagram: bool,
        hook: impl FnOnce(&mut Core, Result<Vec<IpAddr>, String>) + 'static,
    ) -> MailboxId {
        let hook = std::cell::Cell::new(Some(hook));
        let own = Rc::new(std::cell::Cell::new(MailboxId::NONE));
        let own2 = own.clone();
        let (id, mb) = self.mailbox_new(owner, move |core, r| {
            core.mailbox_free(own2.get());
            if let Some(h) = hook.take() {
                h(core, r)
            }
        });
        own.set(id);
        let (host, mb2) = (host.to_owned(), mb.clone());
        let work = move || {
            mb2.send(bird_sys::resolve::resolve_hostname(&host, datagram));
        };
        if let Err(e) = std::thread::Builder::new().name("resolver".into()).spawn(work) {
            mb.send(Err(format!("Cannot create thread: {e}")));
        }
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_lib::Btime;
    use std::cell::RefCell;

    #[test]
    fn messages_from_threads() {
        let mut core = Core::new(vec![]);
        let got = Rc::new(RefCell::new(vec![]));
        let g = got.clone();
        let (id, mb) =
            core.mailbox_new(Owner::Core, move |_, (t, i): (u32, u32)| g.borrow_mut().push((t, i)));
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let mb = mb.clone();
                std::thread::spawn(move || (0..500).for_each(|i| assert!(mb.send((t, i)))))
            })
            .collect();
        let start = std::time::Instant::now();
        while got.borrow().len() < 2000 {
            core.run_once(Btime::INFINITY);
            assert!(start.elapsed().as_secs() < 10);
        }
        threads.into_iter().for_each(|t| t.join().unwrap());
        // Messages of each thread are in order.
        for t in 0..4 {
            assert!(got.borrow().iter().filter(|m| m.0 == t).map(|m| m.1).eq(0..500));
        }
        core.mailbox_free(id);
        assert!(!mb.send((0, 0)));
    }

    #[test]
    fn mailbox_freed_by_its_hook() {
        let mut core = Core::new(vec![]);
        let count = Rc::new(std::cell::Cell::new(0));
        let id = Rc::new(std::cell::Cell::new(MailboxId::NONE));
        let (c, i) = (count.clone(), id.clone());
        let (new, mb) = core.mailbox_new(Owner::Core, move |core, _: ()| {
            c.set(c.get() + 1);
            core.mailbox_free(i.get());
        });
        id.set(new);
        mb.send(());
        mb.send(());
        core.run_once(Btime(0));
        core.run_once(Btime(0));
        assert_eq!(count.get(), 1);
    }

    #[test]
    fn resolver() {
        let mut core = Core::new(vec![]);
        let got = Rc::new(RefCell::new(None));
        let g = got.clone();
        core.resolve_hostname(Owner::Core, "::1", false, move |_, r| *g.borrow_mut() = Some(r));
        let start = std::time::Instant::now();
        while got.borrow().is_none() {
            core.run_once(Btime::millis(100));
            assert!(start.elapsed().as_secs() < 10);
        }
        assert_eq!(got.take(), Some(Ok(vec![IpAddr::parse("::1").unwrap()])));
    }
}
