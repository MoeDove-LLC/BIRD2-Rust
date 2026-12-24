//! Authentication of TCP connections: passwords of TCP-MD5 and management of
//! TCP-AO keys.
//!
//! Keys are installed on listening sockets, from which accepted connections
//! inherit them, and on sockets of both connections. Every side chooses the key
//! the neighbor should use (RNext key) and the change of keys is done by sending
//! any message.

use crate::config::{AuthType, BgpConfig};
use crate::proto::{BgpProto, ConnPending, Side};
use bird_core::prelude::*;

/// A key of TCP-AO (`struct bgp_ao_key`).
#[derive(Clone)]
struct KeySlot {
    key: Rc<AoKey>,
    /// Some socket has refused it, for example because of its algorithm.
    failed: bool,
}

/// Keys of an instance, empty when TCP-AO is not used.
#[derive(Default)]
pub(crate) struct AoKeys {
    keys: Vec<KeySlot>,
    /// The key which the neighbor should use.
    best: Option<Rc<AoKey>>,
    /// Number of attempts to connect which ended by a timeout.
    timeouts: usize,
}

fn same_ids(a: &AoKey, b: &AoKey) -> bool {
    (a.send_id, a.recv_id) == (b.send_id, b.recv_id)
}
/// Keys which differ just in the preference (`bgp_same_ao_key`).
fn same_key(a: &AoKey, b: &AoKey) -> bool {
    same_ids(a, b) && a.algorithm == b.algorithm && a.key == b.key
}

impl AoKeys {
    pub fn new(cf: &BgpConfig) -> AoKeys {
        let keys = cf.ao_keys.iter().map(|k| KeySlot { key: k.clone(), failed: false }).collect();
        AoKeys { keys, ..AoKeys::default() }
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    fn active(&self) -> impl Iterator<Item = &Rc<AoKey>> {
        self.keys.iter().filter(|k| !k.failed).map(|k| &k.key)
    }
    /// The first one with the highest preference which is not deprecated
    /// (`bgp_select_best_ao_key`).
    fn select_best(&self) -> Option<Rc<AoKey>> {
        let usable = self.active().filter(|k| k.preference >= 0);
        usable.reduce(|best, k| if k.preference > best.preference { k } else { best }).cloned()
    }
    /// All working keys, the best one first (`bgp_list_ao_keys`).
    pub fn usable(&self, name: &str) -> Option<Vec<Rc<AoKey>>> {
        let Some(best) = &self.best else {
            log_err!("{name}: No usable TCP-AO key");
            return None;
        };
        let others = self.active().filter(|k| !same_ids(k, best));
        Some(std::iter::once(best).chain(others).cloned().collect())
    }
    /// The same for a new connection. The first key is used for the handshake, so
    /// if the neighbor did not answer, we try another one.
    pub fn for_connect(&self, name: &str) -> Option<Vec<Rc<AoKey>>> {
        let mut list = self.usable(name)?;
        let usable: Vec<usize> = (0..list.len()).filter(|&i| list[i].preference >= 0).collect();
        if !usable.is_empty() {
            list.swap(0, usable[self.timeouts % usable.len()]);
        }
        Some(list)
    }
    /// The neighbor has not answered in time.
    pub fn connect_timeout(&mut self) {
        self.timeouts = self.timeouts.wrapping_add(1);
    }

    fn mark_failed(&mut self, key: &AoKey) {
        for k in self.keys.iter_mut().filter(|k| same_ids(&k.key, key)) {
            k.failed = true;
        }
    }
    /// Take a new list of keys. Returns keys to be removed from sockets and those
    /// to be added.
    fn replace(&mut self, new: &BgpConfig) -> (Vec<Rc<AoKey>>, Vec<Rc<AoKey>>) {
        let mut old = std::mem::take(&mut self.keys);
        let mut added = vec![];
        for key in &new.ao_keys {
            let known = old.iter().position(|o| same_key(&o.key, key)).map(|i| old.remove(i));
            if known.is_none() {
                added.push(key.clone());
            }
            self.keys.push(KeySlot { key: key.clone(), failed: known.is_some_and(|k| k.failed) });
        }
        self.timeouts = 0;
        (old.into_iter().filter(|k| !k.failed).map(|k| k.key).collect(), added)
    }
}

/// What a socket is used for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Listening,
    Conn(Side),
}
impl Use {
    fn name(self) -> &'static str {
        match self {
            Use::Listening => "listening",
            Use::Conn(Side::In) => "session (in)",
            Use::Conn(Side::Out) => "session (out)",
        }
    }
}

impl BgpProto {
    fn auth_sockets(&self) -> Vec<(SockId, Use)> {
        let listening = self.listen.iter().filter_map(|r| r.sk).map(|sk| (sk, Use::Listening));
        listening.chain(self.conn_sockets()).collect()
    }
    fn conn_sockets(&self) -> impl Iterator<Item = (SockId, Use)> + '_ {
        [Side::In, Side::Out].into_iter().filter_map(|s| Some((self.conns[s].sk?, Use::Conn(s))))
    }
    /// Addresses of neighbors a key is valid for. Accepted connections have keys
    /// of the listening socket, which are for the whole range of a dynamic BGP.
    fn key_prefix(&self, usage: Use) -> (IpAddr, u8) {
        match &self.conf.remote_range {
            Some(r) if usage != Use::Conn(Side::Out) => (r.prefix(), r.pxlen()),
            _ => (self.remote_ip, self.remote_ip.max_pxlen()),
        }
    }

    fn add_key(&self, core: &mut Core, (sk, usage): (SockId, Use), key: &AoKey) -> Result<(), ()> {
        let (prefix, pxlen) = self.key_prefix(usage);
        core.sk_add_ao_key(sk, prefix, pxlen, self.conf.iface.as_ref(), key, false, false).map_err(|e| {
            let (name, s, r) = (&core.protos[self.id].name, key.send_id, key.recv_id);
            sk_log_error(name, &e);
            log_err!("{name}: Cannot add TCP-AO key {s}/{r} to BGP {} socket", usage.name());
        })
    }
    fn delete_key(
        &self,
        core: &mut Core,
        (sk, usage): (SockId, Use),
        key: &AoKey,
        current: Option<&AoKey>,
        rnext: Option<&AoKey>,
    ) -> Result<(), ()> {
        let (prefix, pxlen) = self.key_prefix(usage);
        let iface = self.conf.iface.as_ref();
        core.sk_delete_ao_key(sk, prefix, pxlen, iface, key, current, rnext).map_err(|e| {
            let (name, s, r) = (&core.protos[self.id].name, key.send_id, key.recv_id);
            sk_log_error(name, &e);
            log_err!("{name}: Cannot delete TCP-AO key {s}/{r} from BGP {} socket", usage.name());
        })
    }

    /// Prepare a listening socket for the neighbor (`bgp_setup_auth`). A key
    /// which cannot be used is given up, but at least one has to remain.
    pub(crate) fn install_keys(&mut self, core: &mut Core, sk: SockId) -> Result<(), ()> {
        match self.conf.auth_type {
            AuthType::None => Ok(()),
            AuthType::Md5 => self.set_password(core, sk, self.conf.password.clone()),
            AuthType::Ao => {
                let mut installed = vec![];
                for key in self.ao.active().cloned().collect::<Vec<_>>() {
                    let (s, r) = (key.send_id, key.recv_id);
                    trace!(core, self.id, D_EVENTS, "Adding TCP-AO key {s}/{r}");
                    if self.add_key(core, (sk, Use::Listening), &key).is_ok() {
                        installed.push(key);
                    } else {
                        self.give_up_key(core, &key);
                    }
                }
                self.ao.best = self.ao.select_best();
                if self.ao.best.is_some() {
                    return Ok(());
                }
                log_err!("{}: No usable TCP-AO key", core.protos[self.id].name);
                for key in &installed {
                    let _ = self.delete_key(core, (sk, Use::Listening), key, None, None);
                }
                Err(())
            }
        }
    }
    /// Remove everything `install_keys` has added.
    pub(crate) fn remove_keys(&mut self, core: &mut Core, sk: SockId) {
        // There is nothing to do about errors, which are logged.
        match self.conf.auth_type {
            AuthType::None => {}
            AuthType::Md5 => drop(self.set_password(core, sk, None)),
            AuthType::Ao => {
                for key in self.ao.active() {
                    let (s, r) = (key.send_id, key.recv_id);
                    trace!(core, self.id, D_EVENTS, "Deleting TCP-AO key {s}/{r}");
                    let _ = self.delete_key(core, (sk, Use::Listening), key, None, None);
                }
            }
        }
    }
    fn set_password(&self, core: &mut Core, sk: SockId, password: Option<Rc<str>>) -> Result<(), ()> {
        let (addr, pxlen) = match &self.conf.remote_range {
            Some(r) => (r.prefix(), Some(r.pxlen())),
            None => (self.remote_ip, None),
        };
        core.sk_set_md5(sk, addr, pxlen, self.conf.iface.as_ref(), password.as_deref())
            .map_err(|e| sk_log_error(&core.protos[self.id].name, &e))
    }
    /// Remove a key which does not work from all other sockets.
    fn give_up_key(&mut self, core: &mut Core, key: &AoKey) {
        for s in self.auth_sockets() {
            let _ = self.delete_key(core, s, key, None, None);
        }
        self.ao.mark_failed(key);
    }

    /// Switch to new TCP-AO keys (`bgp_reconfigure_ao_keys`). `false` means that
    /// the protocol has to be restarted.
    pub(crate) fn reconfigure_keys(&mut self, core: &mut Core, new: &BgpConfig) -> bool {
        if self.ao.is_empty() && new.ao_keys.is_empty() {
            return true;
        }
        // TCP-AO cannot be turned on or off, and nothing can be done before it is
        // set up.
        if self.ao.is_empty() || new.ao_keys.is_empty() || self.start_state.is_preparing() {
            return false;
        }
        let (removed, added) = self.ao.replace(new);
        self.remove_old_keys(core, &removed) && {
            self.add_new_keys(core, &added);
            self.update_rnext_key(core)
        }
    }
    fn remove_old_keys(&mut self, core: &mut Core, removed: &[Rc<AoKey>]) -> bool {
        if removed.is_empty() {
            return true;
        }
        let name = core.protos[self.id].name.clone();
        // The connections cannot do without a current key. There may be no new best
        // key yet, then the old one is used, even when it became deprecated.
        let is_kept = |k: &Rc<AoKey>| self.ao.active().any(|x| same_key(x, k));
        let backup = self.ao.select_best().or(self.ao.best.clone().filter(is_kept));
        if backup.is_none() {
            log_warn!("{name}: No usable backup key");
        }
        let mut ok = true;
        for s in self.auth_sockets() {
            let info = match s.1 {
                Use::Listening => AoInfo::default(),
                Use::Conn(_) => match core.sk_get_ao_info(s.0) {
                    Ok(info) => info,
                    Err(e) => {
                        // Without the keys in use, one of them could be removed.
                        sk_log_error(&name, &e);
                        ok = false;
                        continue;
                    }
                },
            };
            for key in removed {
                let (send, recv) = (key.send_id, key.recv_id);
                trace!(core, self.id, D_EVENTS, "Deleting TCP-AO key {send}/{recv}");
                let replacement = |used: bool, what: &str| {
                    let b = backup.as_deref().filter(|_| used)?;
                    let (s, r) = (b.send_id, b.recv_id);
                    log_warn!(
                        "{name}: Deleting TCP-AO {what} key {send}/{recv}, setting {what} key to {s}/{r}"
                    );
                    Some(b)
                };
                let current = replacement(info.current_key == Some(send), "Current");
                let rnext = replacement(info.rnext_key == Some(recv), "RNext");
                ok &= self.delete_key(core, s, key, current, rnext).is_ok();
            }
        }
        ok
    }
    fn add_new_keys(&mut self, core: &mut Core, added: &[Rc<AoKey>]) {
        for key in added {
            trace!(core, self.id, D_EVENTS, "Adding TCP-AO key {}/{}", key.send_id, key.recv_id);
            let mut done = vec![];
            for s in self.auth_sockets() {
                if self.add_key(core, s, key).is_err() {
                    for s in done {
                        let _ = self.delete_key(core, s, key, None, None);
                    }
                    self.ao.mark_failed(key);
                    break;
                }
                done.push(s);
            }
        }
    }
    /// Tell the neighbor to use the best key (`bgp_update_rnext_ao_key`).
    fn update_rnext_key(&mut self, core: &mut Core) -> bool {
        let name = core.protos[self.id].name.clone();
        let Some(best) = self.ao.select_best() else {
            log_err!("{name}: No usable TCP-AO key");
            return false;
        };
        let old = self.ao.best.replace(best.clone());
        if old.is_some_and(|o| same_ids(&o, &best)) {
            return true;
        }
        trace!(core, self.id, D_EVENTS, "Setting TCP-AO key {}/{} as RNext key", best.send_id, best.recv_id);
        let socks: Vec<_> = self.conn_sockets().collect();
        for (sk, _) in socks {
            if let Err(e) = core.sk_set_rnext_ao_key(sk, &best) {
                sk_log_error(&name, &e);
                let (s, r) = (best.send_id, best.recv_id);
                log_err!("{name}: Cannot set TCP-AO key {s}/{r} as RNext key");
                return false;
            }
        }
        // Any message makes both sides exchange identifiers of keys. The limit of
        // one KEEPALIVE per second does not matter, as this is rare.
        if let Some(side) = self.conn {
            self.schedule(core, side, ConnPending::KEEPALIVE);
        }
        true
    }
    /// A connection was made, perhaps with another key than the best one.
    pub(crate) fn use_best_key(&mut self, core: &mut Core, sk: SockId) {
        if let Some(best) = self.ao.best.clone().filter(|_| self.ao.timeouts > 0) {
            if let Err(e) = core.sk_set_rnext_ao_key(sk, &best) {
                sk_log_error(&core.protos[self.id].name, &e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u8, secret: &str, preference: i32) -> Rc<AoKey> {
        let algorithm = mac::MacAlg::HmacSha1;
        Rc::new(AoKey { send_id: id, recv_id: id, key: secret.as_bytes().into(), algorithm, preference })
    }
    fn config(keys: &[Rc<AoKey>]) -> BgpConfig {
        BgpConfig { ao_keys: keys.to_vec(), ..BgpConfig::default() }
    }
    fn ids(list: &[Rc<AoKey>]) -> Vec<u8> {
        list.iter().map(|k| k.send_id).collect()
    }

    #[test]
    fn selection() {
        let mut ao = AoKeys::new(&config(&[key(1, "a", -1), key(2, "b", 0), key(3, "c", 1), key(4, "d", 1)]));
        assert!(ao.usable("t").is_none(), "nothing is selected yet");
        ao.best = ao.select_best();
        assert_eq!(ids(&ao.usable("t").unwrap()), [3, 1, 2, 4]);
        ao.mark_failed(&key(3, "c", 1));
        ao.best = ao.select_best();
        assert_eq!(ids(&ao.usable("t").unwrap()), [4, 1, 2]);
        ao = AoKeys::new(&config(&[key(1, "a", -1)]));
        assert!(ao.select_best().is_none());
    }

    #[test]
    fn other_keys_are_tried_after_a_timeout() {
        let mut ao = AoKeys::new(&config(&[key(1, "a", 0), key(2, "b", -1), key(3, "c", 1)]));
        ao.best = ao.select_best();
        let mut first = vec![];
        for _ in 0..4 {
            let list = ao.for_connect("t").unwrap();
            assert_eq!(list.len(), 3);
            first.push(list[0].send_id);
            ao.connect_timeout();
        }
        // Never the deprecated one.
        assert_eq!(first, [3, 1, 3, 1]);
    }

    #[test]
    fn replacement() {
        let mut ao = AoKeys::new(&config(&[key(1, "a", 0), key(2, "b", 0), key(3, "c", 0), key(4, "d", 0)]));
        ao.mark_failed(&key(3, "c", 0));
        ao.mark_failed(&key(4, "d", 0));
        // The first one has just another preference, the second one another secret.
        let new = config(&[key(1, "a", 1), key(2, "x", 0), key(4, "d", 0), key(5, "e", 0)]);
        let (removed, added) = ao.replace(&new);
        assert_eq!((ids(&removed), ids(&added)), (vec![2], vec![2, 5]));
        assert_eq!(ao.active().map(|k| (k.send_id, k.preference)).collect::<Vec<_>>(), [(1, 1), (2, 0), (5, 0)]);
    }
}
