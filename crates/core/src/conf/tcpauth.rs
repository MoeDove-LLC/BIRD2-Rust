//! Authentication of TCP connections: keys of TCP-AO (`proto/bgp/config.Y`) and
//! the choice between them and TCP-MD5 for clients as RPKI and BMP.

use super::{CfResult, Parser};
use crate::filter::Val;
use crate::sock::{AoKey, SockParams};
use bird_lib::mac::MacAlg;
use bird_sys::tcp_auth;
use std::rc::Rc;

/// Authentication of an outgoing connection.
#[derive(Clone, PartialEq, Default, Debug)]
pub enum TcpAuth {
    #[default]
    None,
    Md5(Rc<str>),
    Ao(Vec<Rc<AoKey>>),
}
impl TcpAuth {
    pub fn apply(&self, par: &mut SockParams) {
        match self {
            TcpAuth::None => {}
            TcpAuth::Md5(password) => par.password = Some(password.clone()),
            TcpAuth::Ao(keys) => par.ao_keys = keys.clone(),
        }
    }
    /// Text for `show protocols all`.
    pub fn name(&self) -> &'static str {
        match self {
            TcpAuth::None => "None",
            TcpAuth::Md5(_) => "MD5",
            TcpAuth::Ao(_) => "AO",
        }
    }
}

/// Options `authentication none|md5|ao`, `password` and `keys` before they are
/// checked together.
#[derive(Clone, Default, Debug)]
pub struct TcpAuthOptions {
    /// Index in `KINDS`
    kind: Option<usize>,
    password: Option<Rc<str>>,
    keys: Vec<Rc<AoKey>>,
}
const KINDS: &[&str] = &["none", "md5", "ao"];

impl TcpAuthOptions {
    pub fn item(&mut self, p: &mut Parser<'_>) -> CfResult<bool> {
        if p.eat_kw("authentication")? {
            self.kind = p.one_of(KINDS)?;
            if self.kind.is_none() {
                return p.syntax_error();
            }
        } else if p.eat_kw("password")? {
            self.password = Some(p.text()?);
        } else if p.eat_kw("keys")? {
            self.keys = p.ao_keys()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
    /// For protocols which have nothing else to use a password for: alone, it means TCP-MD5. Without any of the
    /// options, the authentication stays as it was.
    pub fn finish_with_md5(self, p: &Parser<'_>, before: TcpAuth) -> CfResult<TcpAuth> {
        let kind = self.kind.or(self.password.is_some().then_some(1));
        if kind.is_none() && self.keys.is_empty() {
            return Ok(before);
        }
        TcpAuthOptions { kind, ..self }.finish(p)
    }
    pub fn finish(self, p: &Parser<'_>) -> CfResult<TcpAuth> {
        match (self.kind.unwrap_or(0), self.password, self.keys.is_empty()) {
            (0, None, true) => Ok(TcpAuth::None),
            (1, Some(password), true) => Ok(TcpAuth::Md5(password)),
            (2, None, false) => Ok(TcpAuth::Ao(self.keys)),
            (2, _, _) | (_, _, false) => p.err("AO authentication and keys option should be used together"),
            _ => p.err("Authentication and password options should be used together"),
        }
    }
}

impl Parser<'_> {
    /// List of keys in braces.
    pub fn ao_keys(&mut self) -> CfResult<Vec<Rc<AoKey>>> {
        let p = self;
        let mut keys = vec![];
        p.expect("{")?;
        while !p.eat("}")? {
            p.expect_kw("key")?;
            keys.push(Rc::new(ao_key(p)?));
            p.expect(";")?;
        }
        if !p.at(";") {
            return p.expected("';'");
        }
        for (i, k) in keys.iter().enumerate() {
            let k: &AoKey = k;
            let before = &keys[..i];
            if before.iter().any(|o| o.send_id == k.send_id) {
                return p.err(format!("Multiple keys with Send ID {}", k.send_id));
            }
            if before.iter().any(|o| o.recv_id == k.recv_id) {
                return p.err(format!("Multiple keys with Recv ID {}", k.recv_id));
            }
        }
        Ok(keys)
    }
}

/// One key in braces after the keyword.
fn ao_key(p: &mut Parser<'_>) -> CfResult<AoKey> {
    let (mut send, mut recv, mut secret) = (None, None, None);
    let (mut algorithm, mut preference) = (MacAlg::HmacSha1, 0);
    let id = |p: &mut Parser<'_>, name: &str| -> CfResult<Option<u8>> {
        Ok(Some(p.expr_range(0, 255, &format!("{name} ID must be in range 0-255"))? as u8))
    };
    p.expect("{")?;
    while !p.eat("}")? {
        if p.eat_kw("id")? {
            send = id(p, "Key")?;
            recv = send;
        } else if p.eat_kws(&["send", "id"])? {
            send = id(p, "Send")?;
        } else if p.eat_kws(&["recv", "id"])? {
            recv = id(p, "Recv")?;
        } else if p.eat_kw("algorithm")? {
            algorithm = ao_algorithm(p)?;
        } else if p.eat_kw("secret")? {
            secret = Some(ao_secret(p)?);
        } else if let Some(i) = p.one_of(&["deprecated", "preferred"])? {
            let value = [-1, 1][i];
            if preference == -value {
                return p.err("Key cannot be both preferred and deprecated");
            }
            preference = value;
        } else {
            return p.syntax_error();
        }
        p.expect(";")?;
    }
    let Some(send_id) = send else { return p.err("No key Send ID") };
    let Some(recv_id) = recv else { return p.err("No key Recv ID") };
    match secret.filter(|s| !s.is_empty()) {
        Some(key) => Ok(AoKey { send_id, recv_id, key, algorithm, preference }),
        None => p.err(format!("No secret defined for key {send_id}/{recv_id}")),
    }
}
fn ao_algorithm(p: &mut Parser<'_>) -> CfResult<MacAlg> {
    if p.eat_kws(&["cmac", "aes128"])? {
        return Ok(MacAlg::CmacAes128Ao);
    }
    match p.password_algorithm()? {
        Some(a) if tcp_auth::ao_alg_name(a).is_some() => Ok(a),
        Some(_) => p.err("Unknown algorithm for TCP-AO"),
        None => p.syntax_error(),
    }
}
fn ao_secret(p: &mut Parser<'_>) -> CfResult<Rc<[u8]>> {
    let key: Rc<[u8]> = match p.bytestring_or_text()? {
        Val::Bytestring(b) => b[..].into(),
        Val::String(s) => bird_lib::text::encode(&s)[..].into(),
        _ => return p.err("Bytestring or string expected"),
    };
    if key.len() > tcp_auth::MAX_KEY_LENGTH {
        return p.err("TCP-AO secret too long");
    }
    Ok(key)
}
