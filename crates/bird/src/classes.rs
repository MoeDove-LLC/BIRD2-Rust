//! The list of protocols, also for tests.

use bird_core::proto::ProtoClass;

/// All protocols, in the order of their definition in the documentation.
pub const CLASSES: &[&ProtoClass] = &[
    &bird_proto_aggregator::AGGREGATOR,
    &bird_proto_babel::BABEL,
    &bird_proto_bfd::BFD,
    &bird_proto_bgp::BGP,
    &bird_proto_bmp::BMP,
    &bird_proto_bridge::BRIDGE,
    &bird_proto_direct::DIRECT,
    &bird_proto_evpn::EVPN,
    &bird_proto_indirect::INDIRECT,
    &bird_proto_kernel::DEVICE,
    &bird_proto_kernel::KERNEL,
    &bird_proto_l3vpn::L3VPN,
    &bird_proto_ldp::LDP,
    &bird_proto_ospf::OSPF,
    &bird_proto_mrt::MRT,
    &bird_proto_perf::PERF,
    &bird_proto_pipe::PIPE,
    &bird_proto_radv::RADV,
    &bird_proto_rip::RIP,
    &bird_proto_rpki::RPKI,
    &bird_proto_rsvp::RSVP,
    &bird_proto_sr::SR,
    &bird_proto_static::STATIC,
];
