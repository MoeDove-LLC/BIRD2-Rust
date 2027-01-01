//! The daemon with just what OSPF needs and the protocol `segments` ([`bird_testkit::segments`]), for
//! tests with other programs while no real protocol announces bandwidth.
//!
//! Usage: `segments -f -c CONFIG -s SOCKET`

use bird_core::conf::{CliConfig, Reconfig, SysdepHooks};
use bird_core::lib::Btime;
use bird_core::sys::signal;
use bird_core::{log, Core, Params};
use bird_testkit::segments::SEGMENTS;

const CLASSES: &[&bird_core::proto::ProtoClass] = &[
    &bird_proto_kernel::DEVICE,
    &bird_proto_kernel::KERNEL,
    &bird_proto_ospf::OSPF,
    &bird_proto_static::STATIC,
    &SEGMENTS,
];

fn main() {
    log::abort_on_panic();
    log::log_switch(true, &[], None).expect("the terminal can be used");
    let args: Vec<String> = std::env::args().collect();
    let [_, _, _, config, _, socket] = &args[..] else { panic!("usage: segments -f -c CONFIG -s SOCKET") };

    let mut core = Core::new(CLASSES.to_vec());
    core.libraries = &[bird_te::COMMANDS];
    core.params = Params {
        config_name: config.into(),
        control_socket: socket.into(),
        debug: false,
        parse_only: false,
        graceful_recovery: false,
        is_new_start: false,
        signals: true,
    };
    core.sysdep =
        SysdepHooks { commit: Some(Core::sysdep_commit), shutdown_done: Some(Core::sysdep_shutdown_done) };
    let control = CliConfig { name: socket.clone(), restricted: false, uid: 0, gid: 0, mode: 0o660 };
    core.cli_init(control).expect("a control socket is needed");
    let config = core.config_parse_file(config.as_ref()).unwrap_or_else(|e| panic!("{e}"));
    signal::signal_init(core.waker()).expect("signals can be used");
    core.config_commit(config, Reconfig::Hard, Btime::ZERO);
    core.run();
    core.cli_shutdown();
}
