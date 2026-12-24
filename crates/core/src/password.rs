//! Lists of authentication keys (`nest/password.c`).

use bird_lib::{mac::MacAlg, Btime};
use std::rc::Rc;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Password {
    pub key: Rc<[u8]>,
    pub id: u32,
    pub alg: Option<MacAlg>,
    /// Validity intervals in wall clock time, zero for unlimited.
    pub accept_from: Btime,
    pub accept_to: Btime,
    pub generate_from: Btime,
    pub generate_to: Btime,
}

/// Key for generation of messages: the first valid one, or the one with the
/// most recent `generate from` (`password_find`).
pub fn password_find(list: &[Password], first_fit: bool, now_real: Btime) -> Option<&Password> {
    let _ = (list, first_fit, now_real);
    todo!()
}
/// Key valid for received messages (`password_find_by_id`).
pub fn password_find_by_id(list: &[Password], id: u32, now_real: Btime) -> Option<&Password> {
    let _ = (list, id, now_real);
    todo!()
}
/// Valid key with the given text, padded by zeros to the field length.
pub fn password_find_by_value<'a>(
    list: &'a [Password],
    pass: &[u8],
    now_real: Btime,
) -> Option<&'a Password> {
    let _ = (list, pass, now_real);
    todo!()
}
/// Longest authentication code of the list (`max_mac_length`).
pub fn max_mac_length(list: &[Password]) -> usize {
    list.iter().filter_map(|p| p.alg).map(|a| a.length()).max().unwrap_or(0)
}
