//! Keys of TCP connections: passwords of TCP-MD5 (RFC 5036 2.9) and keys of TCP-AO (RFC 5925).
//!
//! A key belongs to the transport address of a neighbor, which is known from its first Hello. It is installed
//! on the listening socket then, from which accepted connections inherit it, and given to connections which
//! we open. The kernel drops segments without the right key by itself.

use bird_core::conf::TcpAuth;
use bird_core::prelude::*;

/// Keys for connecting, the best one first. The first one is used for the handshake, and nobody answers when the
/// neighbor does not know it. So another one has its turn with the next attempt.
pub(crate) fn for_connecting(auth: &TcpAuth, attempt: usize) -> TcpAuth {
    let TcpAuth::Ao(keys) = auth else { return auth.clone() };
    let mut keys = by_preference(keys);
    let usable = keys.iter().filter(|k| k.preference >= 0).count().max(1);
    keys.swap(0, attempt % usable);
    TcpAuth::Ao(keys)
}
fn by_preference(keys: &[Rc<AoKey>]) -> Vec<Rc<AoKey>> {
    let mut keys = keys.to_vec();
    keys.sort_by_key(|k| -k.preference);
    keys
}

/// Prepare a listening socket for a neighbor.
pub(crate) fn install(core: &mut Core, sk: SockId, who: IpAddr, auth: &TcpAuth) -> SkResult {
    match auth {
        TcpAuth::None => Ok(()),
        TcpAuth::Md5(password) => core.sk_set_md5(sk, who, None, None, Some(password)),
        TcpAuth::Ao(keys) => keys.iter().try_for_each(|k| add(core, sk, who, k)),
    }
}
/// Remove what was installed. Keys which are not there do not matter.
pub(crate) fn remove(core: &mut Core, sk: SockId, who: IpAddr, auth: &TcpAuth) {
    match auth {
        TcpAuth::None => {}
        TcpAuth::Md5(_) => drop(core.sk_set_md5(sk, who, None, None, None)),
        TcpAuth::Ao(keys) => {
            for k in keys {
                let _ = core.sk_delete_ao_key(sk, who, who.max_pxlen(), None, k, None, None);
            }
        }
    }
}
fn add(core: &mut Core, sk: SockId, who: IpAddr, key: &AoKey) -> SkResult {
    core.sk_add_ao_key(sk, who, who.max_pxlen(), None, key, false, false)
}

/// Has an accepted connection a key of TCP-AO?
pub(crate) fn has_ao(core: &Core, sk: SockId) -> bool {
    core.sk_get_ao_info(sk).is_ok_and(|i| i.current_key.is_some())
}
/// A new connection may have another key than the best one of ours. The neighbor is told to use that (RFC 5925 3.3,
/// RNextKeyID). When this fails, the present one stays.
pub(crate) fn prefer_best(core: &mut Core, sk: SockId, auth: &TcpAuth) {
    if let TcpAuth::Ao(keys) = auth {
        if let Some(best) = by_preference(keys).first() {
            let _ = core.sk_set_rnext_ao_key(sk, best);
        }
    }
}

/// Do both keys mean the same on the wire?
fn is_same(a: &AoKey, b: &AoKey) -> bool {
    (a.send_id, a.recv_id, a.algorithm, &a.key) == (b.send_id, b.recv_id, b.algorithm, &b.key)
}
/// Can a session go on when these keys are replaced? Both sides need a common key at any time.
pub(crate) fn can_replace(old: &TcpAuth, new: &TcpAuth) -> bool {
    match (old, new) {
        (TcpAuth::Ao(old), TcpAuth::Ao(new)) => new.iter().any(|n| old.iter().any(|o| is_same(o, n))),
        _ => false,
    }
}
/// Replace keys of a socket, of which one at least stays (RFC 5925 6). With `is_open`, the neighbor is told to
/// use the best one.
pub(crate) fn replace(
    core: &mut Core,
    sk: SockId,
    who: IpAddr,
    old: &[Rc<AoKey>],
    new: &[Rc<AoKey>],
    is_open: bool,
) -> SkResult {
    let new = by_preference(new);
    let is_in = |k: &AoKey, list: &[Rc<AoKey>]| list.iter().any(|o| is_same(o, k));
    // The new ones may not be known to the neighbor yet.
    let kept = new.iter().find(|k| is_in(k, old));
    let info = if is_open { core.sk_get_ao_info(sk)? } else { AoInfo::default() };
    for k in old.iter().filter(|k| !is_in(k, &new)) {
        let current = kept.filter(|_| info.current_key == Some(k.send_id));
        let next = kept.filter(|_| info.rnext_key == Some(k.recv_id));
        core.sk_delete_ao_key(sk, who, who.max_pxlen(), None, k, current.map(|k| &**k), next.map(|k| &**k))?;
    }
    for k in new.iter().filter(|k| !is_in(k, old)) {
        add(core, sk, who, k)?;
    }
    match new.first() {
        Some(best) if is_open => core.sk_set_rnext_ao_key(sk, best),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::lib::mac::MacAlg;

    fn key(id: u8, secret: &str, preference: i32) -> Rc<AoKey> {
        let key = secret.as_bytes().into();
        Rc::new(AoKey { send_id: id, recv_id: id, key, algorithm: MacAlg::HmacSha1, preference })
    }

    #[test]
    fn keys_for_connecting() {
        let auth = TcpAuth::Ao(vec![key(1, "a", -1), key(2, "b", 0), key(3, "c", 1)]);
        let first = |attempt| match for_connecting(&auth, attempt) {
            TcpAuth::Ao(keys) => {
                assert_eq!(keys.len(), 3);
                keys[0].send_id
            }
            _ => panic!(),
        };
        // Never the deprecated one
        assert_eq!([first(0), first(1), first(2), first(3)], [3, 2, 3, 2]);
        // Unless there is no other one
        let auth = TcpAuth::Ao(vec![key(1, "a", -1)]);
        assert_eq!((for_connecting(&auth, 0), for_connecting(&auth, 5)), (auth.clone(), auth));
    }

    #[test]
    fn a_common_key_is_needed() {
        let ao = |keys: &[Rc<AoKey>]| TcpAuth::Ao(keys.to_vec());
        let old = ao(&[key(1, "a", 0), key(2, "b", 0)]);
        assert!(can_replace(&old, &ao(&[key(2, "b", 1), key(3, "c", 0)])));
        assert!(!can_replace(&old, &ao(&[key(1, "x", 0), key(3, "a", 0)])));
        assert!(!can_replace(&old, &TcpAuth::None));
        assert!(!can_replace(&TcpAuth::Md5("a".into()), &TcpAuth::Md5("a".into())));
    }
}
