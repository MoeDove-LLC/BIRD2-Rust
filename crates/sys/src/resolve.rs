//! Name resolution. These calls block, possibly for many seconds.

use bird_lib::{Ip4, Ip6, IpAddr};
use std::ffi::{CStr, CString};

/// All addresses of a host in the order of preference, without duplicates.
/// The error is a text for the user.
pub fn resolve_hostname(host: &str, datagram: bool) -> Result<Vec<IpAddr>, String> {
    let chost = CString::new(host).map_err(|_| "Invalid host name".to_owned())?;
    // SAFETY: all-zero `addrinfo` is a valid value, meaning no restrictions.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = if datagram { libc::SOCK_DGRAM } else { libc::SOCK_STREAM };
    hints.ai_flags = libc::AI_ADDRCONFIG;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: arguments are valid pointers; the list returned is walked before
    // it is freed and its addresses have the size given by their family.
    unsafe {
        let r = libc::getaddrinfo(chost.as_ptr(), std::ptr::null(), &hints, &mut res);
        if r != 0 {
            return Err(CStr::from_ptr(libc::gai_strerror(r)).to_string_lossy().into_owned());
        }
        let mut out = Vec::new();
        let mut p = res;
        while !p.is_null() {
            let a = &*p;
            let addr = match a.ai_family {
                libc::AF_INET => {
                    let sa = &*a.ai_addr.cast::<libc::sockaddr_in>();
                    Some(IpAddr::from_ip4(Ip4(u32::from_be(sa.sin_addr.s_addr))))
                }
                libc::AF_INET6 => {
                    let sa = &*a.ai_addr.cast::<libc::sockaddr_in6>();
                    Some(IpAddr::from_ip6(Ip6::from_bytes(sa.sin6_addr.s6_addr)))
                }
                _ => None,
            };
            out.extend(addr.filter(|x| !out.contains(x)));
            p = a.ai_next;
        }
        libc::freeaddrinfo(res);
        if out.is_empty() {
            return Err("No address associated with hostname".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_and_wrong_names() {
        // Not affected by the configuration of the machine.
        assert_eq!(resolve_hostname("192.0.2.1", true), Ok(vec![IpAddr::from_ip4(Ip4::new(192, 0, 2, 1))]));
        assert!(resolve_hostname("host name with spaces", false).is_err());
        assert!(resolve_hostname("a\0b", false).is_err());
    }
}
