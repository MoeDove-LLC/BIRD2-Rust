//! Thin wrappers of system calls. All `unsafe` code related to the operating
//! system is in this crate.

/// Text of an errno value.
pub fn strerror(errno: i32) -> String {
    std::io::Error::from_raw_os_error(errno)
        .to_string()
        .split(" (os error")
        .next()
        .unwrap_or_default()
        .to_owned()
}
