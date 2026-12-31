//! The module of the kernel for MPLS and its settings, `net.mpls` of sysctl. The latter belong to
//! the network namespace. Who has CAP_NET_ADMIN there may change them.

use std::fs;
use std::io;

/// The kernel accepts routes only for labels below this value, which is zero at first.
pub const LABEL_LIMIT: &str = "platform_labels";
/// The highest value of [`LABEL_LIMIT`]
pub const MAX_LABEL_LIMIT: u32 = (1 << 20) - 1;

/// Setting of an interface which accepts packets with labels when it is not zero
pub fn input(iface: &str) -> String {
    format!("conf/{iface}/input")
}
/// Name of the interface which has the setting, or nothing
pub fn iface_of(setting: &str) -> &str {
    setting.strip_prefix("conf/").and_then(|s| s.split('/').next()).unwrap_or_default()
}

/// Value of a setting. There is none when the kernel cannot do MPLS or has no such interface.
pub fn get(setting: &str) -> Option<u32> {
    fs::read_to_string(path(setting)).ok()?.trim().parse().ok()
}
pub fn set(setting: &str, value: u32) -> io::Result<()> {
    fs::write(path(setting), format!("{value}\n"))
}
fn path(setting: &str) -> String {
    format!("/proc/sys/net/mpls/{setting}")
}
/// What the administrator enters to change a setting
pub fn command(setting: &str, value: u32) -> String {
    // Separators are dots there, so a dot in the name of an interface is written as a slash.
    let swapped = setting.chars().map(|c| match c {
        '/' => '.',
        '.' => '/',
        c => c,
    });
    format!("sysctl -w net.mpls.{}={value}", swapped.collect::<String>())
}

/// Version of the module, which only mpls-router-enhanced has. It knows weights and the MTU of
/// label routes.
pub fn enhanced_version() -> Option<String> {
    Some(fs::read_to_string("/sys/module/mpls_router/version").ok()?.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert_eq!(command(LABEL_LIMIT, 10000), "sysctl -w net.mpls.platform_labels=10000");
        assert_eq!(command(&input("eth0.100"), 1), "sysctl -w net.mpls.conf.eth0/100.input=1");
        assert_eq!((iface_of(&input("eth0.100")), iface_of(LABEL_LIMIT)), ("eth0.100", ""));
        assert_eq!(get("conf/no such interface/input"), None);
    }
}
