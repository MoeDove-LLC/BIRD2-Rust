//! TLS transport, RFC 8210 9.2.
//!
//! Certificates are read for every connection, so they may be renewed without any
//! notice.

use crate::config::TlsConfig;
use crate::helper::Local;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{crypto, ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Limit for a polite end of a session.
const CLOSE_TIME: Duration = Duration::from_secs(5);

/// Parameters of a session.
pub struct Request {
    /// Name of the server as configured, compared with its certificate.
    pub host: String,
    pub ca: String,
    /// Certificate of the router with intermediate ones, and its private key.
    pub own: Option<(String, String)>,
}
impl Request {
    pub fn new(host: &str, c: &TlsConfig) -> Request {
        Request {
            host: c.server_name.as_deref().unwrap_or(host).to_owned(),
            ca: c.ca.to_string(),
            own: c
                .certificate
                .as_ref()
                .zip(c.private_key.as_ref())
                .map(|(c, k)| (c.to_string(), k.to_string())),
        }
    }
}

/// Whole life of a session.
pub async fn session(request: Request, remote: TcpStream, local: &mut Local) -> Result<(), String> {
    let Some(mut cache) = local.prepare(open(request, remote)).await else { return Ok(()) };
    let (mut from_cache, mut to_cache) = tokio::io::split(&mut cache);
    let (mut from_router, mut to_router) = local.socket.split();
    let result = tokio::select! {
        r = tokio::io::copy(&mut from_router, &mut to_cache) => r,
        r = tokio::io::copy(&mut from_cache, &mut to_router) => r,
    };
    let _ = tokio::time::timeout(CLOSE_TIME, cache.shutdown()).await;
    result.map(|_| ()).map_err(|e| e.to_string())
}

async fn open(r: Request, remote: TcpStream) -> Result<TlsStream<TcpStream>, String> {
    let name =
        ServerName::try_from(r.host.clone()).map_err(|_| format!("Invalid name of server '{}'", r.host))?;
    let connector = TlsConnector::from(Arc::new(config(&r)?));
    connector.connect(name, remote).await.map_err(|e| e.to_string())
}

fn config(r: &Request) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for c in certificates(&r.ca)? {
        roots.add(c).map_err(|e| format!("Cannot use certificate {}: {e}", r.ca))?;
    }
    // Another library only for algorithms resistant to quantum computers would be
    // too much, SSH uses this one too.
    #[expect(deprecated)]
    let provider = crypto::ring::default_provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);
    let Some((certificate, key)) = &r.own else { return Ok(builder.with_no_client_auth()) };
    let chain = certificates(certificate)?;
    let bad_key = |e: &dyn std::fmt::Display| format!("Cannot use private key {key}: {e}");
    let secret = PrivateKeyDer::from_pem_file(key).map_err(|e| bad_key(&e))?;
    builder.with_client_auth_cert(chain, secret).map_err(|e| bad_key(&e))
}

/// All certificates of a file, at least one.
fn certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let read = || CertificateDer::pem_file_iter(Path::new(path))?.collect::<Result<Vec<_>, _>>();
    let list = read().map_err(|e| format!("Cannot read certificate {path}: {e}"))?;
    if list.is_empty() {
        return Err(format!("No certificate in {path}"));
    }
    Ok(list)
}
