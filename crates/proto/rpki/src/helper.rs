//! Threads which work with encrypted connections, by SSH or TLS.
//!
//! TCP is connected by the core. The descriptor is given to a thread, which
//! authenticates both sides and then copies data between the connection and a pair
//! of local sockets. The main thread works with the other end of the pair as with
//! any other connection. When one end is closed, the thread finishes the session
//! and closes the rest. The other side cannot delay that by not reading.

use bird_core::evloop::Mailbox;
use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;

/// Limit for a polite end of a session.
pub const CLOSE_TIME: Duration = Duration::from_secs(5);
/// Limit for everything after the main thread gave the connection up.
const FINISH_TIME: Duration = Duration::from_secs(10);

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
    #[cfg_attr(not(feature = "ssh"), expect(dead_code))]
    Warning(String),
    /// Data may be sent.
    Ready,
    /// The preparation failed.
    Failed(String),
}

/// End of the pair of sockets in the thread, with the mailbox of the main one.
pub struct Local {
    pub socket: tokio::net::UnixStream,
    pub news: Mailbox<Message>,
}

impl Local {
    /// Wait until the connection is prepared. `None` when that failed or when nobody
    /// is interested any more.
    pub async fn prepare<T>(&mut self, open: impl Future<Output = Result<T, String>>) -> Option<T> {
        let mut nothing = [0];
        let connection = tokio::select! {
            r = open => match r {
                Ok(c) => c,
                Err(e) => {
                    self.news.send(Message::Failed(e));
                    // The mailbox is read before the main thread closes the
                    // connection.
                    let _ = self.socket.read(&mut nothing).await;
                    return None;
                }
            },
            _ = self.socket.read(&mut nothing) => return None,
        };
        self.news.send(Message::Ready).then_some(connection)
    }
}

/// The thread ends soon after this is dropped, whatever it waits for.
pub struct Guard(#[expect(dead_code)] oneshot::Sender<()>);

/// Start the thread. The result of the session is about its end after
/// `Message::Ready`, the error is stored to `failure`.
pub fn start(
    remote: TcpStream,
    local: UnixStream,
    failure: Failure,
    news: Mailbox<Message>,
    session: impl AsyncFnOnce(tokio::net::TcpStream, &mut Local) -> Result<(), String> + Send + 'static,
) -> io::Result<Guard> {
    remote.set_nonblocking(true)?;
    remote.set_nodelay(true)?;
    local.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build()?;
    let (guard, dropped) = oneshot::channel();
    std::thread::Builder::new().name("rpki".into()).spawn(move || {
        let work = async {
            let Ok(socket) = tokio::net::UnixStream::from_std(local) else { return };
            let mut local = Local { socket, news };
            let result = match tokio::net::TcpStream::from_std(remote) {
                Ok(remote) => session(remote, &mut local).await,
                Err(e) => Err(e.to_string()),
            };
            if let Err(e) = result {
                // The text has to be there before the main thread finds that the
                // connection is closed.
                failure.set(e);
            }
        };
        let limit = async {
            let _ = dropped.await;
            tokio::time::sleep(FINISH_TIME).await;
        };
        runtime.block_on(async {
            tokio::select! { () = work => {} () = limit => {} }
        });
    })?;
    Ok(Guard(guard))
}
