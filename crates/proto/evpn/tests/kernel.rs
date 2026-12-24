//! Protocols `evpn` and `bridge` with the kernel, in a network namespace.

mod common;

use bird_core::prelude::*;
use bird_core::sys::testns::{cmd, try_cmd};
use bird_proto_bgp::BGP;
use bird_proto_bridge::BRIDGE;
use bird_proto_evpn::EVPN;
use bird_proto_kernel::DEVICE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use common::*;

fn lab(evpn: &str, bridge: &str) -> Lab {
    let mut l = Lab::new(&[&BGP, &BRIDGE, &EVPN, &DEVICE, &STATIC]);
    configure(&mut l, evpn, bridge);
    l
}
fn configure(l: &mut Lab, evpn: &str, bridge: &str) {
    l.configure(&format!(
        "eth table et; evpn table ev; protocol device {{}} {OTHERS}
         protocol bridge b {{ debug all; eth {{ table et; export all; }}; bridge device \"br0\"; {bridge} }}
         protocol evpn e {{ debug all; eth {{ table et; }}; evpn {{ table ev; }}; rd 1:1; route target (rt,1,1);
             encapsulation vxlan {{ tunnel device \"vx0\"; router address 192.0.2.1; }}; {evpn} }}"
    ));
}
/// Bridge `br0` with a tunnel and another port.
fn prepare(bridge: &str, vxlan: &str) {
    cmd("ip link set lo up");
    cmd("ip addr add 192.0.2.1/24 dev lo");
    cmd(&format!("ip link add br0 address 02:00:00:00:00:ff type bridge {bridge}"));
    cmd(&format!("ip link add vx0 address 02:00:00:00:00:ee type vxlan dstport 4789 nolearning {vxlan}"));
    cmd("ip link add d0 address 02:00:00:00:00:d0 type dummy");
    for port in ["d0", "vx0"] {
        cmd(&format!("ip link set {port} master br0 up"));
    }
    cmd("ip link set br0 up");
}
/// Wait for lines of a command which contain all the given texts, or none of them.
fn wait(l: &mut Lab, command: &str, texts: &[&str], is_there: bool) {
    for _ in 0..2000 {
        let out = cmd(command);
        if texts.iter().all(|t| out.contains(t) == is_there) {
            return;
        }
        l.wait(Btime::millis(5));
    }
    panic!("{texts:?} {is_there}: {}\n{:#?}", cmd(command), l.log());
}
const ENTRIES: &str = "/sbin/bridge fdb show dev vx0";

bird_core::sys::netns_tests! {
    fn single_network() {
        prepare("", "id 100 local 192.0.2.1");
        let mut l = lab("", "");
        let moved = Remote::mac(2, 0, 1, None).moved(3);
        add(&mut l, &moved);
        add(&mut l, &Remote::imet(2, 0));
        add(&mut l, &Remote::imet(3, 0));
        let remote = ["02:00:00:00:00:01 dst 192.0.2.2 vni 200", "02:00:00:00:00:01 extern_learn master br0"];
        wait(&mut l, ENTRIES, &remote, true);
        wait(&mut l, ENTRIES, &["00:00:00:00:00:00 dst 192.0.2.2", "00:00:00:00:00:00 dst 192.0.2.3"], true);

        // The address appears here, then it moves to a third router. The kernel has to
        // forget the local entry.
        cmd("ip link add p0 type veth peer name p1 address 02:00:00:00:00:01");
        cmd("ip link set p1 addrgenmode none");
        cmd("ip addr add 10.9.0.1/24 dev p1");
        cmd("ip link set p0 master br0 up");
        cmd("ip link set p1 up");
        cmd("ip neigh add 10.9.0.2 lladdr 02:00:00:00:00:77 dev p1 nud permanent");
        try_cmd("ping -c 1 -W 0.1 10.9.0.2");
        l.run_until("the announcement of the address", |core| own_mac(core, 1).is_some_and(|m| m.seq == 4));
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01"], false);
        add(&mut l, &Remote::mac(3, 0, 1, None).moved(5));
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 dst 192.0.2.3 vni 200", "02:00:00:00:00:01 extern_learn master br0"], true);
        wait(&mut l, "/sbin/bridge fdb show dev p0", &["02:00:00:00:00:01"], false);
        assert_eq!(own_mac(&l.core, 1), None);

        l.command("disable e");
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01", "00:00:00:00:00:00"], false);
    }

    fn network_with_vlans() {
        prepare("vlan_filtering 1", "external");
        cmd("ip link set dev vx0 type bridge_slave vlan_tunnel on");
        let vlans = "vni 50; vlan 10 { vni 1000; range 2; };";
        let mut l = lab(vlans, "vlan filtering;");
        for tag in [0, 10] {
            add(&mut l, &Remote::mac(2, tag, 1, None));
            add(&mut l, &Remote::imet(2, tag));
        }
        // Untagged traffic is in the default VLAN of the bridge.
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 vlan 1 ", "02:00:00:00:00:01 vlan 10 ", "src_vni 50", "src_vni 1000"], true);
        wait(&mut l, "/sbin/bridge vlan tunnelshow dev vx0", &["1000", "1001", "50"], true);

        configure(&mut l, "vlan 10 { vni 1000; };", "vlan filtering;");
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 vlan 1 ", "src_vni 50 "], false);
        wait(&mut l, "/sbin/bridge vlan tunnelshow dev vx0", &["1001", "50"], false);
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 vlan 10 ", "src_vni 1000"], true);
        // The device goes down and back.
        cmd("ip link set vx0 down");
        l.run_until("the end of the protocol", |core| core.protos.iter().any(|(_, p)| p.name[..] == *"e" && p.state != PState::Up));
        cmd("ip link set vx0 up");
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 vlan 10 ", "src_vni 1000"], true);
    }

    /// A device with its own VNI on a bridge with VLANs: the port becomes a member of
    /// the default one.
    fn single_network_in_vlan() {
        prepare("vlan_filtering 1 vlan_default_pvid 7", "id 100 local 192.0.2.1");
        let mut l = lab("", "vlan filtering;");
        add(&mut l, &Remote::mac(2, 0, 1, None));
        wait(&mut l, ENTRIES, &["02:00:00:00:00:01 vlan 7 ", "02:00:00:00:00:01 dst 192.0.2.2 vni 200"], true);
        wait(&mut l, "/sbin/bridge vlan show dev vx0", &["7 PVID Egress Untagged"], true);
        cmd("/sbin/bridge fdb add 02:00:00:00:00:05 dev d0 master static vlan 7");
        l.run_until("the announcement of the address", |core| own_mac(core, 5).is_some_and(|m| m.is_static));
    }
}
