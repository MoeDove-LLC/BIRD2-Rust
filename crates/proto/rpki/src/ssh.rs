//! SSH transport (`proto/rpki/ssh_transport.c` and the part of `io.c` about SSH).
//!
//! TCP is connected by the core. The descriptor is given to a thread which
//! authenticates both sides, opens the subsystem `rpki-rtr` and then copies data
//! between it and a pair of local sockets. The main thread works with the other end
//! of the pair as with any other connection. When one end is closed, the thread
//! finishes the session and closes the rest.

use bird_core::evloop::Mailbox;
use bird_lib::mac::{mac_compute, MacAlg};
use bird_lib::patmatch::patmatch;
use russh::client::{self, AuthResult, Handle};
use russh::keys::ssh_key::PublicKey;
use russh::keys::{
    load_secret_key, parse_public_key_base64, Algorithm, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{ChannelMsg, Disconnect, Preferred};
use std::fmt;
use std::io;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SUBSYSTEM: &str = "rpki-rtr";
/// Limit for a polite end of a session.
const CLOSE_TIME: Duration = Duration::from_secs(5);
/// Private keys tried when none is configured, relative to the home directory.
const DEFAULT_KEYS: [&str; 3] = [".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_rsa"];

/// Parameters of a session.
pub struct Request {
    pub user: String,
    /// Name of the server as configured, used to find it among known hosts.
    pub host: String,
    pub port: u16,
    pub private_key: Option<PathBuf>,
    pub known_hosts: Option<PathBuf>,
    pub socket: TcpStream,
}

/// Why a session ended, set before the end of the local connection.
#[derive(Clone, Default)]
pub struct Failure(Arc<Mutex<Option<String>>>);
impl Failure {
    fn set(&self, text: String) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(text);
    }
    pub fn take(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// News for the main thread, which has the log.
pub enum Message {
    Warning(String),
    /// The subsystem is open.
    Ready,
    /// The preparation failed.
    Failed(String),
}

/// Start the thread. Errors after `Message::Ready` are in `failure`.
pub fn start(
    request: Request,
    local: UnixStream,
    failure: Failure,
    news: Mailbox<Message>,
) -> io::Result<()> {
    request.socket.set_nonblocking(true)?;
    request.socket.set_nodelay(true)?;
    local.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build()?;
    std::thread::Builder::new().name("rpki-ssh".into()).spawn(move || {
        runtime.block_on(async {
            let Ok(mut local) = tokio::net::UnixStream::from_std(local) else { return };
            if let Err(e) = session(request, &mut local, &news).await {
                // The text has to be there before the main thread finds that the
                // connection is closed.
                failure.set(e);
            }
        });
    })?;
    Ok(())
}

/// Whole life of a session. The result is about its end after `Message::Ready`.
async fn session(
    request: Request,
    local: &mut tokio::net::UnixStream,
    news: &Mailbox<Message>,
) -> Result<(), String> {
    let mut nothing = [0];
    let (mut handle, channel) = tokio::select! {
        r = open(request, news) => match r {
            Ok(s) => s,
            Err(e) => {
                news.send(Message::Failed(e));
                // The mailbox is read before the main thread closes the connection.
                let _ = local.read(&mut nothing).await;
                return Ok(());
            }
        },
        // Nobody is interested any more.
        _ = local.read(&mut nothing) => return Ok(()),
    };
    if !news.send(Message::Ready) {
        return Ok(());
    }
    let (mut from_cache, mut to_cache) = tokio::io::split(channel);
    let (mut from_router, mut to_router) = local.split();
    let is_finished = tokio::select! {
        r = tokio::io::copy(&mut from_router, &mut to_cache) => {
            r.map_err(|e| e.to_string())?;
            let _ = to_cache.shutdown().await;
            true
        }
        r = tokio::io::copy(&mut from_cache, &mut to_router) => {
            r.map_err(|e| e.to_string())?;
            false
        }
    };
    if !is_finished {
        // A lost connection ends the channel first and tells the reason later.
        const REASON_TIME: Duration = Duration::from_millis(200);
        if let Ok(r) = tokio::time::timeout(REASON_TIME, &mut handle).await {
            return r.map_err(|e| e.to_string());
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
    let _ = tokio::time::timeout(CLOSE_TIME, &mut handle).await;
    Ok(())
}

/// Authenticate and open the subsystem.
async fn open(
    r: Request,
    news: &Mailbox<Message>,
) -> Result<(Handle<HostCheck>, russh::ChannelStream<client::Msg>), String> {
    let text = |e: russh::Error| e.to_string();
    let identity = format!("SSH Identity {}@{}:{}", r.user, r.host, r.port);
    let known = match &r.known_hosts {
        None => {
            let text = "The server is not verified, option 'remote public key' is not set";
            news.send(Message::Warning(format!("{identity}: {text}")));
            None
        }
        Some(path) => match KnownHosts::read(path, &r.host, r.port) {
            Ok(k) => Some(k),
            Err(e) => {
                let reason = match e.kind() {
                    io::ErrorKind::NotFound => "does not exist".to_owned(),
                    _ => format!("cannot be read: {e}"),
                };
                let text = format!("The known host file {} {reason}", path.display());
                news.send(Message::Warning(format!("{identity}: {text}")));
                return Err(text);
            }
        },
    };
    let mut preferred = Preferred::default();
    // Signatures with SHA-1 are not accepted.
    let mut algorithms: Vec<_> =
        preferred.key.iter().filter(|a| !matches!(a, Algorithm::Rsa { hash: None })).cloned().collect();
    // The server may have more keys, so ask for the known one.
    algorithms.sort_by_key(|a| !known.as_ref().is_some_and(|k| k.has_type(a)));
    preferred.key = algorithms.into();
    let mut config = client::Config::default();
    config.preferred = preferred;

    let socket = tokio::net::TcpStream::from_std(r.socket).map_err(|e| e.to_string())?;
    let check = HostCheck { identity, known, news: news.clone() };
    let mut handle = client::connect_stream(Arc::new(config), socket, check).await.map_err(text)?;
    authenticate(&mut handle, &r.user, r.private_key.as_deref()).await?;

    let mut channel = handle.channel_open_session().await.map_err(text)?;
    channel.request_subsystem(true, SUBSYSTEM).await.map_err(text)?;
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok((handle, channel.into_stream())),
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(format!("The server refused the subsystem {SUBSYSTEM}")),
        }
    }
}

async fn authenticate(handle: &mut Handle<HostCheck>, user: &str, key: Option<&Path>) -> Result<(), String> {
    let load = |path: &Path| {
        load_secret_key(path, None).map_err(|e| format!("Cannot use private key {}: {e}", path.display()))
    };
    let keys = match key {
        Some(path) => vec![load(path)?],
        None => {
            let home = std::env::home_dir().unwrap_or_default();
            let files = DEFAULT_KEYS.iter().map(|f| home.join(f)).filter(|f| f.exists());
            files.map(|f| load(&f)).collect::<Result<_, _>>()?
        }
    };
    if keys.is_empty() {
        return Err("No private key for authentication".into());
    }
    for key in keys {
        let hash = if key.algorithm().is_rsa() {
            handle.best_supported_rsa_hash().await.map_err(|e| e.to_string())?.flatten()
        } else {
            None
        };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        match handle.authenticate_publickey(user, key).await {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(AuthResult::Failure { .. }) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("Authentication of the user failed".into())
}

/// Verification of the key of the server.
struct HostCheck {
    /// Beginning of messages.
    identity: String,
    /// `None` when there is nothing to compare the key with.
    known: Option<KnownHosts>,
    news: Mailbox<Message>,
}
impl client::Handler for HostCheck {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        let Some(known) = &self.known else { return Ok(true) };
        // Certificates are not asked for.
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        match known.check(key) {
            Ok(()) => Ok(true),
            Err(e) => {
                self.news.send(Message::Warning(format!("{}: {e}", self.identity)));
                Ok(false)
            }
        }
    }
}

/// Records of one server in a file in the format of OpenSSH.
struct KnownHosts {
    path: PathBuf,
    keys: Vec<PublicKey>,
    revoked: Vec<PublicKey>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum HostError {
    Unknown(PathBuf),
    Changed,
    OtherType,
    Revoked,
}
impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Unknown(path) => write!(
                f,
                "The server is unknown, its public key was not found in the known host file {}",
                path.display()
            ),
            HostError::Changed => f.write_str(
                "The server key has changed. Either you are under attack or the administrator changed the key.",
            ),
            HostError::OtherType => f.write_str(
                "The server gave use a key of a different type than we have recorded. It is a possible attack.",
            ),
            HostError::Revoked => f.write_str("The server key was revoked."),
        }
    }
}

impl KnownHosts {
    fn read(path: &Path, host: &str, port: u16) -> io::Result<KnownHosts> {
        let text = String::from_utf8_lossy(&std::fs::read(path)?).into_owned();
        Ok(KnownHosts::parse(path, &text, host, port))
    }
    fn parse(path: &Path, text: &str, host: &str, port: u16) -> KnownHosts {
        let name = if port == crate::config::SSH_PORT { host.to_owned() } else { format!("[{host}]:{port}") };
        let name = name.to_ascii_lowercase();
        let mut known = KnownHosts { path: path.into(), keys: vec![], revoked: vec![] };
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let mut words = line.split_whitespace().peekable();
            let marker = words.next_if(|w| w.starts_with('@'));
            let (Some(hosts), Some(_type), Some(key)) = (words.next(), words.next(), words.next()) else {
                continue;
            };
            let Some(key) = parse_public_key_base64(key).ok().filter(|_| is_listed(&name, hosts)) else {
                continue;
            };
            match marker {
                None => known.keys.push(key),
                Some("@revoked") => known.revoked.push(key),
                // Certificates of servers are not supported.
                Some(_) => {}
            }
        }
        known
    }
    fn has_type(&self, a: &Algorithm) -> bool {
        self.keys.iter().any(|k| is_same_type(&k.algorithm(), a))
    }
    fn check(&self, key: &PublicKey) -> Result<(), HostError> {
        let is_among = |keys: &[PublicKey]| keys.iter().any(|k| k.key_data() == key.key_data());
        if is_among(&self.revoked) {
            Err(HostError::Revoked)
        } else if is_among(&self.keys) {
            Ok(())
        } else if self.keys.is_empty() {
            Err(HostError::Unknown(self.path.clone()))
        } else if self.has_type(&key.algorithm()) {
            Err(HostError::Changed)
        } else {
            Err(HostError::OtherType)
        }
    }
}

fn is_same_type(a: &Algorithm, b: &Algorithm) -> bool {
    a == b || matches!((a, b), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }))
}

/// Does a list of patterns or a hashed name belong to the server?
fn is_listed(name: &str, hosts: &str) -> bool {
    if let Some(hashed) = hosts.strip_prefix("|1|") {
        let parts = hashed.split_once('|');
        let decoded = parts.and_then(|(salt, hash)| Some((base64(salt)?, base64(hash)?)));
        return decoded
            .is_some_and(|(salt, h)| mac_compute(MacAlg::HmacSha1, &salt, &[name.as_bytes()]) == h);
    }
    let mut is_found = false;
    for p in hosts.split(',').map(str::to_ascii_lowercase) {
        match p.strip_prefix('!') {
            Some(p) if patmatch(p, name) => return false,
            Some(_) => {}
            None => is_found |= p == name || patmatch(&p, name),
        }
    }
    is_found
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(v);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}
