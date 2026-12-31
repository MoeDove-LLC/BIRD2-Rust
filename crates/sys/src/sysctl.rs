//! Settings of the network in the kernel, as files below `/proc/sys`.

use std::fs;

/// `None` when the kernel does not have the setting.
fn get(setting: &str) -> Option<u32> {
    fs::read_to_string(format!("/proc/sys/{setting}")).ok()?.trim().parse().ok()
}
/// What the administrator enters to change a setting
pub(crate) fn command(setting: &str, value: u32) -> String {
    // Separators are dots there, so a dot in the name of an interface is written as a slash.
    let swapped = setting.chars().map(|c| match c {
        '/' => '.',
        '.' => '/',
        c => c,
    });
    format!("sysctl -w {}={value}", swapped.collect::<String>())
}

/// Why sockets do not get packets with the option router alert ([`crate::sock::SkFlags::ROUTER_ALERT`]) which
/// come from this interface for others, and the command which changes that. Nobody hears about these packets
/// otherwise.
pub fn router_alert_obstacles(iface: &str) -> Vec<(&'static str, String)> {
    #[cfg(feature = "test-net")]
    if crate::test_net::current().is_some() {
        return vec![];
    }
    obstacles(iface, get)
}
fn obstacles(iface: &str, get: impl Fn(&str) -> Option<u32>) -> Vec<(&'static str, String)> {
    let of = |iface: &str, name: &str| format!("net/ipv4/conf/{iface}/{name}");
    let mut found = vec![];
    if get(&of(iface, "forwarding")) == Some(0) {
        // The first one switches on all interfaces.
        let all = "net/ipv4/ip_forward";
        let setting = if get(all) == Some(0) { all.into() } else { of(iface, "forwarding") };
        found.push(("Kernel does not forward packets", command(&setting, 1)));
    }
    // The higher value counts, and 2 is less strict than 1.
    let filter = [iface, "all"].iter().filter_map(|i| get(&of(i, "rp_filter"))).max();
    if filter == Some(1) {
        found.push((
            "Kernel drops packets whose way back is another one",
            command(&of(iface, "rp_filter"), 2),
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_for_others() {
        let commands = |forward: u32, own: [u32; 2], all: u32| {
            let value = move |setting: &str| match setting {
                "net/ipv4/ip_forward" => Some(forward),
                "net/ipv4/conf/eth0.7/forwarding" => Some(own[0]),
                "net/ipv4/conf/eth0.7/rp_filter" => Some(own[1]),
                "net/ipv4/conf/all/rp_filter" => Some(all),
                _ => None,
            };
            obstacles("eth0.7", value).into_iter().map(|(_, c)| c).collect::<Vec<_>>()
        };
        assert_eq!(commands(1, [1, 0], 0), [""; 0]);
        assert_eq!(commands(0, [0, 0], 0), ["sysctl -w net.ipv4.ip_forward=1"]);
        assert_eq!(commands(1, [0, 0], 0), ["sysctl -w net.ipv4.conf.eth0/7.forwarding=1"]);
        let filter = "sysctl -w net.ipv4.conf.eth0/7.rp_filter=2";
        for (own, all) in [(1, 0), (0, 1), (1, 1)] {
            assert_eq!(commands(1, [1, own], all), [filter]);
        }
        for (own, all) in [(2, 0), (0, 2), (2, 1), (1, 2)] {
            assert_eq!(commands(1, [1, own], all), [""; 0]);
        }
        assert_eq!(
            router_alert_obstacles("no such interface").len(),
            usize::from(get("net/ipv4/conf/all/rp_filter") == Some(1))
        );
    }
}
