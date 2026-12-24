//! Control of the terminal on the standard input, for the command line clients.

use std::io;
use std::mem::MaybeUninit;
use std::sync::OnceLock;

/// Settings to be restored when the process is killed.
static ORIGINAL: OnceLock<libc::termios> = OnceLock::new();

fn get_settings() -> io::Result<libc::termios> {
    let mut tio = MaybeUninit::uninit();
    // SAFETY: `tio` is a valid buffer and the call fills it on success.
    unsafe {
        if libc::tcgetattr(libc::STDIN_FILENO, tio.as_mut_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(tio.assume_init())
    }
}

fn set_settings(tio: &libc::termios) -> io::Result<()> {
    // SAFETY: `tio` was filled by `tcgetattr`.
    match unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, tio) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Height and width of the terminal, `None` when it is not known.
pub fn window_size() -> Option<(u16, u16)> {
    let mut ws = MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: the call writes at most one `winsize`, which is valid when zeroed.
    let ws = unsafe {
        if libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) < 0 {
            return None;
        }
        ws.assume_init()
    };
    (ws.ws_row > 0 && ws.ws_col > 0).then_some((ws.ws_row, ws.ws_col))
}

/// Set the terminal back as it was at the call of [`restore_when_killed`].
pub fn restore() {
    if let Some(tio) = ORIGINAL.get() {
        let _ = set_settings(tio);
    }
}

extern "C" fn restore_and_die(sig: libc::c_int) {
    restore();
    // SAFETY: both functions may be called from a signal handler. The signal is
    // delivered again when the handler returns.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Remember current settings and restore them when a signal terminates the
/// process. Signals which are ignored stay so.
pub fn restore_when_killed() -> io::Result<()> {
    let tio = get_settings()?;
    if ORIGINAL.set(tio).is_err() {
        return Ok(());
    }
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler calls async-signal-safe functions only.
        unsafe {
            let handler: extern "C" fn(libc::c_int) = restore_and_die;
            if libc::signal(sig, handler as libc::sighandler_t) == libc::SIG_IGN {
                libc::signal(sig, libc::SIG_IGN);
            }
        }
    }
    Ok(())
}

/// Reads single keys without echo until it is dropped.
pub struct KeyReader {
    saved: libc::termios,
}

impl KeyReader {
    pub fn new() -> io::Result<KeyReader> {
        let saved = get_settings()?;
        let mut tio = saved;
        tio.c_lflag &= !(libc::ECHO | libc::ICANON);
        tio.c_cc[libc::VMIN] = 1;
        tio.c_cc[libc::VTIME] = 0;
        set_settings(&tio)?;
        Ok(KeyReader { saved })
    }
    /// Wait for a key; `None` when the terminal is gone.
    pub fn read(&self) -> Option<u8> {
        let mut c = 0u8;
        loop {
            // SAFETY: the buffer has one octet.
            let n = unsafe { libc::read(libc::STDIN_FILENO, (&raw mut c).cast(), 1) };
            match n {
                1 => return Some(c),
                -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                _ => return None,
            }
        }
    }
}

impl Drop for KeyReader {
    fn drop(&mut self) {
        let _ = set_settings(&self.saved);
    }
}
