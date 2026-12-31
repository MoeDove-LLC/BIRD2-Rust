//! Messages in the log, for `debug { packets }`.

use crate::packet::*;
use bird_core::prelude::*;
use std::fmt::Write;

/// More networks or addresses of one message are not shown.
const SHOWN: usize = 4;

/// Log the messages of sent or received PDUs.
pub(crate) fn pdus(core: &Core, pid: ProtoId, what: &str, who: IpAddr, mut data: &[u8]) {
    if core.protos[pid].debug & D_PACKETS == 0 {
        return;
    }
    while let Ok(Some((pdu, len))) = first_pdu(data, usize::MAX) {
        data = &data[len..];
        for m in pdu {
            match m {
                Ok(m) => trace!(core, pid, D_PACKETS, "{what} {who}: {}", text(&m.body)),
                Err(fault) => {
                    trace!(
                        core,
                        pid,
                        D_PACKETS,
                        "{what} {who}: a message with an error: {}",
                        fault.event.status
                    )
                }
            }
        }
    }
}

fn text(body: &Body) -> String {
    match body {
        Body::KeepAlive => "KeepAlive".into(),
        Body::Capability(_) => "Capability".into(),
        Body::Hello(h) => {
            let kind = if h.targeted { "targeted Hello" } else { "Hello" };
            let transport = h.transport.map_or(String::new(), |a| format!(", transport address {a}"));
            format!("{kind}, hold time {} s{transport}", h.hold)
        }
        Body::Init(i) => format!("Initialization for {}, keepalive time {} s", i.receiver, i.keepalive),
        Body::Notification(n) => format!("Notification: {}", n.event.status),
        Body::Address(a) => {
            let kind = if a.withdraw { "Address Withdraw" } else { "Address" };
            format!("{kind} {}", list(&a.addresses))
        }
        Body::Label(m) => label_text(m),
    }
}
fn label_text(m: &LabelMessage) -> String {
    let kind = match m.kind {
        LabelKind::Mapping => "Label Mapping",
        LabelKind::Request => "Label Request",
        LabelKind::Withdraw => "Label Withdraw",
        LabelKind::Release => "Label Release",
        LabelKind::Abort => "Label Abort Request",
    };
    let fec = match &m.fec {
        Fec::All => "*".into(),
        Fec::Family(f) => format!("* of {f:?}"),
        Fec::Nets(nets) => list(nets),
    };
    let mut s = format!("{kind} {fec}");
    if let Some(l) = m.label {
        let _ = write!(s, " label {l}");
    }
    if let Some(e) = m.event {
        let _ = write!(s, ": {}", e.status);
    }
    s
}
fn list<T: ToString>(items: &[T]) -> String {
    let shown: Vec<_> = items.iter().take(SHOWN).map(T::to_string).collect();
    let more = items.len().saturating_sub(SHOWN);
    shown.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        let net = |s: &str| NetAddr::host(IpAddr::parse(s).unwrap());
        let m = LabelMessage::new(LabelKind::Mapping, net("192.0.2.9").into(), Some(100));
        assert_eq!(text(&Body::Label(m)), "Label Mapping 192.0.2.9/32 label 100");
        let m = LabelMessage::new(LabelKind::Withdraw, Fec::Family(Family::Ip4), None);
        assert_eq!(text(&Body::Label(m)), "Label Withdraw * of Ip4");
        let addresses = (1..=6).map(|i| Ip4::new(10, 0, 0, i).into()).collect();
        let a = AddressMessage { withdraw: false, family: Family::Ip4, addresses };
        assert_eq!(text(&Body::Address(a)), "Address 10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4 and 2 more");
    }
}
