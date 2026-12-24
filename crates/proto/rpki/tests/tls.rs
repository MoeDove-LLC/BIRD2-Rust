//! TLS transport with a server in the same process, which passes the connection on
//! to the scripted cache.
#![cfg(feature = "tls")]

mod common;

use bird_core::prelude::*;
use bird_proto_rpki::RPKI;
use bird_testkit::Lab;
use common::*;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use std::path::PathBuf;
use std::sync::Arc;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{crypto, RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

/// The TLS server, a directory with certificates and the cache behind it.
struct Setup {
    cache: Cache,
    port: u16,
    dir: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}
type Issuer = CertifiedIssuer<'static, KeyPair>;

fn authority() -> Issuer {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap()
}

impl Setup {
    /// The certificate of the server is for the given name. Routers need a
    /// certificate of the same authority.
    fn new(name: &str, server: &str) -> Setup {
        let dir = std::env::temp_dir().join(format!("bird-rpki-tls-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ca, other) = (authority(), authority());
        let s = |name: &str| dir.join(name);
        std::fs::write(s("ca"), ca.pem()).unwrap();
        std::fs::write(s("other-ca"), other.pem()).unwrap();
        let issue = |file: &str, name: &str, issuer: &Issuer| {
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new([name.to_owned()]).unwrap().signed_by(&key, issuer).unwrap();
            std::fs::write(s(file), cert.pem()).unwrap();
            std::fs::write(s(&format!("{file}.key")), key.serialize_pem()).unwrap();
        };
        issue("server", server, &ca);
        issue("router", "router.example.org", &ca);
        issue("stranger", "router.example.org", &other);

        #[expect(deprecated)]
        let provider = Arc::new(crypto::ring::default_provider());
        let read = |name: &str| CertificateDer::from_pem_file(s(name)).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(read("ca")).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![read("server")], PrivateKeyDer::from_pem_file(s("server.key")).unwrap())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let cache = Cache::new();
        let cache_port = cache.port;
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
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let Ok(mut s) = acceptor.accept(s).await else { return };
                            let mut c =
                                tokio::net::TcpStream::connect(("127.0.0.1", cache_port)).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut c).await;
                        });
                    }
                };
                tokio::select! { _ = serve => {} _ = stopped => {} }
            });
        });
        Setup { cache, port, dir, stop: Some(stop) }
    }
    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }
    fn conf(&self, options: &str) -> String {
        format!(
            "roa4 table r4;
             protocol rpki r {{ debug {{ states, events }}; roa4; remote 127.0.0.1 port {}; retry keep 1;
             transport tls {{ {options} }}; }}",
            self.port
        )
    }
    /// Options with the given certificates of the authority and of the router.
    fn options(&self, ca: &str, router: &str) -> String {
        let p = |name: &str| self.path(name);
        format!(
            "ca certificate \"{}\"; certificate \"{}\"; private key \"{}\";",
            p(ca),
            p(router),
            p(&format!("{router}.key"))
        )
    }
    fn lab(&self, options: &str) -> Lab {
        let mut lab = Lab::new(&[&RPKI]);
        lab.configure(&self.conf(options));
        lab
    }
    fn refused(&self, options: &str) -> String {
        let mut l = self.lab(options);
        wait_status(&mut l, "Transport-Error");
        info(&mut l, "Last error")
    }
}
impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn synchronize(s: &Setup, l: &mut Lab, count: u32) -> Peer {
    let mut p = s.cache.accept_query(l, 2);
    let mut all = response(2);
    all.extend((0..count).flat_map(|i| roa(2, &format!("10.{}.{}.0/24-24 AS1", i >> 8, i & 255))));
    all.extend(end(2, 1));
    for part in all.chunks(5000) {
        p.send(part);
        l.wait(Btime::millis(1));
    }
    wait_status(l, "Established");
    p
}

#[test]
fn session() {
    let mut s = Setup::new("session", "127.0.0.1");
    let mut l = s.lab(&s.options("ca", "router"));
    let mut p = synchronize(&s, &mut l, 20000);
    assert_eq!(l.routes("r4").len(), 20000);
    let out = l.cli("show protocols all r");
    assert!(out.contains("  Transport:        TLS\n"), "{out}");
    p.send(&notify(2, 2));
    assert_eq!(p.recv(&mut l), serial_query(2, 1));
    // The end of the protocol ends the connection.
    l.command("disable r");
    p.expect_close(&mut l);

    l.command("enable r");
    let p = synchronize(&s, &mut l, 1);
    drop(p);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(l.routes("r4").len(), 1);

    let _p = synchronize(&s, &mut l, 2);
    s.stop.take();
    wait_status(&mut l, "Transport-Error");
    assert_eq!(l.routes("r4").len(), 2);
}

#[test]
fn name_of_the_server() {
    let s = Setup::new("name", "cache.example.org");
    let options = s.options("ca", "router");
    let mut l = s.lab(&format!("{options} server name \"cache.example.org\";"));
    synchronize(&s, &mut l, 1);
    let e = s.refused(&options);
    assert!(e.contains("certificate not valid for name \"127.0.0.1\""), "{e}");
    assert_eq!(s.refused(&format!("{options} server name \"a b\";")), "Invalid name of server 'a b'");
    assert!(s.cache.try_accept().is_none());
}

#[test]
fn verification() {
    let s = Setup::new("verification", "127.0.0.1");
    let e = s.refused(&s.options("other-ca", "router"));
    assert!(e.contains("invalid peer certificate"), "{e}");
    // The server refuses the router.
    let e = s.refused(&s.options("ca", "stranger"));
    assert!(e.contains("fatal alert"), "{e}");
    let e = s.refused(&format!("ca certificate \"{}\";", s.path("ca")));
    assert!(e.contains("fatal alert"), "{e}");
    assert!(s.cache.try_accept().is_none());
}

#[test]
fn wrong_files() {
    let s = Setup::new("files", "127.0.0.1");
    let e = s.refused(&s.options("missing", "router"));
    assert!(e.starts_with(&format!("Cannot read certificate {}: ", s.path("missing"))), "{e}");
    let e = s.refused(&s.options("router.key", "router"));
    assert_eq!(e, format!("No certificate in {}", s.path("router.key")));
    std::fs::copy(s.path("server.key"), s.path("router.key")).unwrap();
    let e = s.refused(&s.options("ca", "router"));
    assert!(e.starts_with(&format!("Cannot use private key {}: ", s.path("router.key"))), "{e}");
}

#[test]
fn silent_server() {
    let s = Setup::new("silent", "127.0.0.1");
    let mut l = Lab::new(&[&RPKI]);
    let conf = s.conf(&s.options("ca", "router"));
    l.configure(&conf.replace(&format!("port {}", s.port), &format!("port {}", s.cache.port)));
    let mut p = s.cache.accept(&mut l);
    // The router does not wait for it when told to stop.
    l.command("disable r");
    assert_eq!(l.state("r"), "down");
    p.skip_greeting(&mut l);
}
