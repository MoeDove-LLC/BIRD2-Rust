//! The system logger.

use std::ffi::CString;
use std::sync::Mutex;

/// The logger keeps a pointer to the name, so it must live while it is open.
static IDENT: Mutex<Option<CString>> = Mutex::new(None);

pub const LOG_DAEMON: i32 = libc::LOG_DAEMON;
pub const LOG_DEBUG: i32 = libc::LOG_DEBUG;
pub const LOG_INFO: i32 = libc::LOG_INFO;
pub const LOG_WARNING: i32 = libc::LOG_WARNING;
pub const LOG_ERR: i32 = libc::LOG_ERR;
pub const LOG_CRIT: i32 = libc::LOG_CRIT;

/// Remove what cannot be passed through C strings.
fn cstring(s: &str) -> CString {
    CString::new(bird_lib::text::encode(&s.replace('\0', " "))).unwrap_or_default()
}

/// Connect to the logger under a name, or disconnect.
pub fn open(name: Option<&str>) {
    let mut ident = IDENT.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: the old name is freed after `closelog`, the new one is kept in
    // the static variable as long as the log is open.
    unsafe {
        libc::closelog();
        *ident = name.map(cstring);
        if let Some(n) = &*ident {
            libc::openlog(n.as_ptr(), libc::LOG_CONS | libc::LOG_NDELAY, libc::LOG_DAEMON);
        }
    }
}

pub fn log(priority: i32, msg: &str) {
    let msg = cstring(msg);
    // SAFETY: the format takes one string, which is passed.
    unsafe { libc::syslog(priority, c"%s".as_ptr(), msg.as_ptr()) };
}
