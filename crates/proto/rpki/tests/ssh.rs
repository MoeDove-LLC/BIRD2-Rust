//! SSH transport with a server in the same process, which passes the subsystem on
//! to the scripted cache.
#![cfg(feature = "ssh")]

mod common;

use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_rpki::RPKI;
use bird_testkit::Lab;
use common::*;
use russh::keys::ssh_key::{rand_core, LineEnding};
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const ECDSA: Algorithm = Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 };

struct Random;
impl rand_core::TryRng for Random {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(bird_sys::random::random_u32())
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(bird_sys::random::random_u64())
    }
    fn try_fill_bytes(&mut self, buf: &mut [u8]) -> Result<(), Self::Error> {
        bird_sys::random::random_bytes(buf);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Random {}

fn new_key(a: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut Random, a).unwrap()
}

/// The SSH server, a directory with files of the router and the cache behind it.
struct Setup {
    cache: Cache,
    port: u16,
    keys: Vec<PrivateKey>,
    dir: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}
impl Setup {
    fn new(name: &str) -> Setup {
        Setup::with(name, "rpki-rtr")
    }
    fn with(name: &str, subsystem: &'static str) -> Setup {
        let dir = std::env::temp_dir().join(format!("bird-rpki-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let user_key = new_key(Algorithm::Ed25519);
        user_key.write_openssh_file(&dir.join("id"), LineEnding::LF).unwrap();
        new_key(Algorithm::Ed25519).write_openssh_file(&dir.join("other"), LineEnding::LF).unwrap();

        let cache = Cache::new();
        let keys = vec![new_key(Algorithm::Ed25519), new_key(ECDSA)];
        let handler = Handler {
            subsystem,
            cache_port: cache.port,
            user_key: user_key.public_key().clone(),
            channel: None,
        };
        let mut config = server::Config::default();
        config.keys = keys.clone();
        config.auth_rejection_time = Duration::ZERO;
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let serve = async {
                    loop {
                        let (s, _) = listener.accept().await.unwrap();
                        let (config, handler) = (config.clone(), handler.clone());
                        tokio::spawn(async move {
                            if let Ok(s) = server::run_stream(config, s, handler).await {
                                let _ = s.await;
                            }
                        });
                    }
                };
                tokio::select! { _ = serve => {} _ = stopped => {} }
            });
        });
        Setup { cache, port, keys, dir, stop: Some(stop) }
    }
    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }
    fn known_hosts(&self, lines: &[String]) {
        std::fs::write(self.path("known"), lines.join("\n")).unwrap();
    }
    fn line(&self, host: &str, key: usize) -> String {
        format!("{host} {}", self.keys[key].public_key().to_openssh().unwrap())
    }
    fn conf(&self, options: &str) -> String {
        format!(
            "roa4 table r4;
             protocol rpki r {{ debug {{ states, events }}; roa4; remote 127.0.0.1 port {}; retry keep 1;
             transport ssh {{ user \"router\"; {options} }}; }}",
            self.port
        )
    }
    fn lab(&self, key: &str) -> Lab {
        let mut lab = Lab::new(&[&RPKI]);
        lab.configure(&self.conf(&format!(
            "bird private key \"{}\"; remote public key \"{}\";",
            self.path(key),
            self.path("known")
        )));
        lab
    }
}
impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone)]
struct Handler {
    subsystem: &'static str,
    cache_port: u16,
    user_key: PublicKey,
    channel: Option<Arc<std::sync::Mutex<Option<Channel<Msg>>>>>,
}
impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, russh::Error> {
        let is_known = user == "router" && key.public_key.key_data() == self.user_key.key_data();
        Ok(if is_known { Auth::Accept } else { Auth::reject() })
    }
    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.channel = Some(Arc::new(std::sync::Mutex::new(Some(channel))));
        reply.accept().await;
        Ok(())
    }
    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let channel = self.channel.take().and_then(|c| c.lock().unwrap().take());
        let Some(channel) = channel.filter(|_| name == self.subsystem) else {
            return session.channel_failure(id);
        };
        session.channel_success(id)?;
        let port = self.cache_port;
        tokio::spawn(async move {
            let mut cache = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut cache).await;
        });
        Ok(())
    }
}

fn synchronize(s: &Setup, l: &mut Lab, count: u32) -> Peer {
    let mut p = s.cache.accept_query(l, 2);
    let roas: Vec<_> = (0..count).map(|i| format!("10.{}.{}.0/24-24 AS1", i >> 8, i & 255)).collect();
    let mut all = response(2);
    all.extend(roas.iter().flat_map(|r| roa(2, r)));
    all.extend(end(2, 1));
    // More than the buffers of sockets, so the test has to read meanwhile.
    for part in all.chunks(5000) {
        p.send(part);
        l.wait(Btime::millis(1));
    }
    wait_status(l, "Established");
    p
}

#[test]
fn session() {
    let s = Setup::new("session");
    s.known_hosts(&["# comment".into(), s.line(&format!("[127.0.0.1]:{}", s.port), 0)]);
    let mut l = s.lab("id");
    let mut p = synchronize(&s, &mut l, 20000);
    assert_eq!(l.routes("r4").len(), 20000);
    assert_eq!(l.log_level(Level::Warn), [""; 0]);
    let out = l.cli("show protocols all r");
    assert!(out.contains("  Transport:        SSHv2\n"), "{out}");
    assert!(out.contains("  SSH port:         ") || out.contains("  Cache port:       "), "{out}");
    p.send(&notify(2, 2));
    assert_eq!(p.recv(&mut l), serial_query(2, 1));
    // The end of the protocol ends the session at the server.
    l.command("disable r");
    p.expect_close(&mut l);

    l.command("enable r");
    let p = synchronize(&s, &mut l, 1);
    drop(p);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(l.routes("r4").len(), 1);
    synchronize(&s, &mut l, 2);
    assert_eq!(l.routes("r4").len(), 2);
}

#[test]
fn lost_server() {
    let mut s = Setup::new("lost");
    s.known_hosts(&[s.line("127.*,[127.*]:*", 0)]);
    let mut l = s.lab("id");
    let _p = synchronize(&s, &mut l, 1);
    s.stop.take();
    wait_status(&mut l, "Transport-Error");
    assert_eq!(l.routes("r4").len(), 1);
    assert_ne!(info(&mut l, "Last error"), "");
}

#[test]
fn server_with_more_keys() {
    let s = Setup::new("more-keys");
    // Only the less preferred key is recorded.
    s.known_hosts(&[s.line(&format!("other,[127.0.0.1]:{}", s.port), 1)]);
    let mut l = s.lab("id");
    synchronize(&s, &mut l, 1);
}

/// Text of the warning when the server is refused.
fn refused(s: &Setup) -> String {
    let mut l = s.lab("id");
    wait_status(&mut l, "Transport-Error");
    assert!(s.cache.try_accept().is_none());
    let log = l.log_level(Level::Warn);
    let prefix = format!("SSH Identity router@127.0.0.1:{}: ", s.port);
    log.iter().find_map(|m| m.strip_prefix(&prefix)).unwrap_or_else(|| panic!("{log:?}")).to_owned()
}

#[test]
fn unverified_servers() {
    let s = Setup::new("unverified");
    let me = format!("[127.0.0.1]:{}", s.port);
    assert_eq!(refused(&s), format!("The known host file {} does not exist", s.path("known")));

    // The same host with the standard port is something else.
    s.known_hosts(&[s.line("127.0.0.1", 0), s.line(&format!("*,!{me}"), 0)]);
    assert_eq!(
        refused(&s),
        format!(
            "The server is unknown, its public key was not found in the known host file {}",
            s.path("known")
        )
    );
    let foreign = new_key(Algorithm::Ed25519);
    s.known_hosts(&[format!("{me} {}", foreign.public_key().to_openssh().unwrap())]);
    assert_eq!(
        refused(&s),
        "The server key has changed. Either you are under attack or the administrator changed the key."
    );
    s.known_hosts(&[s.line(&me, 0), s.line(&format!("@revoked {me}"), 0)]);
    assert_eq!(refused(&s), "The server key was revoked.");
}

#[test]
fn verification_not_configured() {
    let s = Setup::new("not-configured");
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&s.conf(&format!("bird private key \"{}\";", s.path("id"))));
    synchronize(&s, &mut l, 1);
    let id = format!("SSH Identity router@127.0.0.1:{}", s.port);
    assert_eq!(
        l.log_level(Level::Warn),
        [format!("{id}: The server is not verified, option 'remote public key' is not set")]
    );
}

#[test]
fn refused_router() {
    let s = Setup::new("refused");
    s.known_hosts(&[s.line("[127.0.0.1]:*", 0)]);
    let mut l = s.lab("other");
    wait_status(&mut l, "Transport-Error");
    assert_eq!(info(&mut l, "Last error"), "Authentication of the user failed");
    let mut l = s.lab("missing");
    wait_status(&mut l, "Transport-Error");
    let error = info(&mut l, "Last error");
    assert!(error.starts_with(&format!("Cannot use private key {}: ", s.path("missing"))), "{error}");
}

#[test]
fn missing_subsystem() {
    let s = Setup::with("subsystem", "sftp");
    s.known_hosts(&[s.line("[127.0.0.1]:*", 0)]);
    let mut l = s.lab("id");
    wait_status(&mut l, "Transport-Error");
    assert_eq!(info(&mut l, "Last error"), "The server refused the subsystem rpki-rtr");
}

#[test]
fn silent_server() {
    // Something else listens there and says nothing.
    let s = Setup::new("silent");
    s.known_hosts(&[]);
    let mut l = Lab::new(&[&RPKI]);
    let conf = s.conf("").replace(&format!("port {}", s.port), &format!("port {}", s.cache.port));
    l.configure(&conf);
    let mut p = s.cache.accept(&mut l);
    // The router does not wait for it when told to stop.
    l.command("disable r");
    assert_eq!(l.state("r"), "down");
    p.skip_greeting(&mut l);
}
