//! Named interfaces in a configuration. Parsing must not register interfaces,
//! even when the name does not yet exist.

use super::{Config, Parser};
use crate::iface::Iface;
use crate::Core;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// All uses of a name within one configuration share its binding. A later
/// configuration has its own reference even when the name is unchanged.
#[derive(Debug, PartialEq)]
pub struct IfaceRef {
    pub name: Rc<str>,
    binding: RefCell<Option<Binding>>,
}

/// A port can leave and rejoin its master with both objects and indices intact.
/// Compare the attachment at publication with subsequent bindings.
#[derive(Debug)]
struct Binding {
    iface: Rc<Iface>,
    identity: Identity,
}

impl PartialEq for Binding {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.iface, &other.iface) && self.identity == other.identity
    }
}

#[derive(Debug, PartialEq)]
struct Identity {
    attachment: u64,
    index: u32,
    master_index: u32,
    // A master may have disappeared before the next resolution of its ports.
    resolved_index: Option<u32>,
}

impl Identity {
    fn of(iface: &Iface) -> Self {
        Self {
            attachment: iface.attachment_generation(),
            index: iface.index.get(),
            master_index: iface.master_index.get(),
            resolved_index: iface.master.borrow().as_ref().map(|m| m.index.get()),
        }
    }
}

impl IfaceRef {
    fn bind(&self, iface: Rc<Iface>) {
        *self.binding.borrow_mut() = Some(Binding { identity: Identity::of(&iface), iface });
    }

    fn is_current(&self) -> bool {
        self.binding.borrow().as_ref().is_some_and(|b| b.identity == Identity::of(&b.iface))
    }

    /// Would publishing this name now preserve the running binding? Even a
    /// placeholder stays in the name index while the running config holds it.
    /// An undo target may still have a binding from its previous publication.
    pub fn same_for_reconfigure(running: &Option<Rc<Self>>, candidate: &Option<Rc<Self>>) -> bool {
        match (running, candidate) {
            (None, None) => true,
            (Some(old), Some(new)) => old.name == new.name && old.is_current(),
            _ => false,
        }
    }

    /// A dynamic protocol is created with an already known interface.
    pub fn bound(iface: &Rc<Iface>) -> Rc<Self> {
        let r = Rc::new(Self { name: iface.name.as_str().into(), binding: RefCell::new(None) });
        r.bind(iface.clone());
        r
    }

    /// An unpublished declaration has a name but no runtime object.
    pub fn get(&self) -> Option<Rc<Iface>> {
        self.binding.borrow().as_ref().map(|b| b.iface.clone())
    }

    /// Protocol instances require a binding. An unbound name must never
    /// silently turn into an unspecified interface or the default VRF.
    #[track_caller]
    pub fn published(&self) -> Rc<Iface> {
        self.get().expect("interface before configuration commit")
    }
}

impl Parser<'_> {
    /// Record a reference, preserving the order of first use.
    pub fn iface_ref(&mut self, name: Rc<str>) -> Rc<IfaceRef> {
        self.iface_names
            .entry(name.clone())
            .or_insert_with(|| {
                let r = Rc::new(IfaceRef { name, binding: RefCell::new(None) });
                self.cf.iface_refs.push(Rc::downgrade(&r));
                r
            })
            .clone()
    }

    /// Drop the parser's index before checking which options survived.
    /// A weak reference still keeps the allocation of a discarded option.
    pub(super) fn finish_ifaces(&mut self) {
        self.iface_names.clear();
        let refs = &mut self.cf.iface_refs;
        let count = refs.len();
        refs.retain(|r| r.strong_count() != 0);
        if refs.len() != count {
            refs.shrink_to_fit();
        }
    }
}

impl Config {
    /// Bind before the first module sees a publication, including on undo.
    pub(crate) fn bind_ifaces(&self, core: &mut Core) {
        for r in self.iface_refs.iter().filter_map(|r| r.upgrade()) {
            r.bind(core.if_get_by_name(&r.name));
        }
    }

    /// A device scan can fill placeholders as an instance starts or reconfigures.
    /// Preserve the bindings already used by active instances. An instance
    /// still on the old configuration has its own reference to the same name.
    pub(crate) fn refresh_ifaces_after_scan(&self, core: &Core, before: u64) {
        if core.if_generation() == before {
            return;
        }
        let mut changed: HashMap<_, _> = self
            .iface_refs
            .iter()
            .filter_map(|r| r.upgrade())
            .filter(|r| !r.is_current())
            .map(|r| (Rc::as_ptr(&r), r))
            .collect();
        for p in core.protos_iter() {
            if changed.is_empty() {
                return;
            }
            if !p.active || p.reconfiguring {
                continue;
            }
            let mut keep = |r: &Rc<IfaceRef>| {
                changed.remove(&Rc::as_ptr(r));
            };
            p.cf.vrf.iter().for_each(&mut keep);
            if let Some(instance) = &p.inst {
                instance.visit_ifaces(&mut keep);
            }
        }
        for r in changed.into_values() {
            r.bind(r.published());
        }
    }
}
