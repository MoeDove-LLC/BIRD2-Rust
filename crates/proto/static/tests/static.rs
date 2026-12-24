//! Protocol `static` in a running daemon.

use bird_proto_static::STATIC;
use bird_testkit::Lab;

fn lab(text: &str) -> Lab {
    let mut lab = Lab::new(&[&STATIC]);
    lab.configure(text);
    lab
}

#[test]
fn destinations() {
    let mut l = lab("protocol static s {
        ipv4;
        route 10.1.0.0/16 blackhole;
        route 10.2.0.0/16 drop;
        route 10.3.0.0/16 reject;
        route 10.4.0.0/16 unreachable;
        route 10.5.0.0/16 prohibit;
    }");
    assert_eq!(l.state("s"), "up");
    assert_eq!(
        l.routes("master4"),
        [
            "10.1.0.0/16 blackhole [s]",
            "10.2.0.0/16 blackhole [s]",
            "10.3.0.0/16 unreachable [s]",
            "10.4.0.0/16 unreachable [s]",
            "10.5.0.0/16 prohibited [s]",
        ]
    );
    println!("{}", l.cli("show static"));
    println!("{}", l.cli("show protocols all"));
}
