//! Messages in the log, for `debug { packets }`, and words for LSPs.

use crate::packet::*;
use crate::speaker::Datagram;
use bird_core::prelude::*;

/// Log a message of ours by its first packet, behind the IP header.
pub(crate) fn sent(core: &Core, pid: ProtoId, d: &Datagram) {
    let Some(first) = d.packets.first() else { return };
    let header = usize::from(first[0] & 15) * 4;
    message(core, pid, "Sending to", d.to.address, &first[header..]);
}
/// Log a received message, or one of ours.
pub(crate) fn message(core: &Core, pid: ProtoId, what: &str, who: Ip4, data: &[u8]) {
    if core.protos[pid].debug & D_PACKETS == 0 {
        return;
    }
    let text = match decode(data) {
        Ok(m) => text(&m),
        Err(Fault::Refused(r)) => format!("a message with an error: {}", r.error),
        // The first part of one which does not fit into a packet looks like this, too.
        Err(Fault::Malformed(why)) => format!("a message which is not understood: {why}"),
    };
    trace!(core, pid, D_PACKETS, "{what} {who}: {text}");
}

/// Which LSP it is
pub(crate) fn lsp_text(session: &Session, sender: &Sender) -> String {
    let Session { endpoint, tunnel, .. } = session;
    format!("LSP {} of tunnel {tunnel} from {} to {endpoint}", sender.lsp, sender.address)
}
pub(crate) fn label_text(label: u32) -> String {
    match label {
        IMPLICIT_NULL => "implicit null".into(),
        EXPLICIT_NULL | EXPLICIT_NULL6 => "explicit null".into(),
        l => format!("label {l}"),
    }
}

fn text(m: &Message<'_>) -> String {
    let filters = |session: &Session, all: &[Filter<'_>]| {
        let one = |f: &Filter<'_>| {
            let label = f.label.map_or(String::new(), |l| format!(", {}", label_text(l)));
            lsp_text(session, &f.sender) + &label
        };
        all.iter().map(one).collect::<Vec<_>>().join("; ")
    };
    match m {
        Message::Path(p) => format!("Path for {}", lsp_text(&p.session, &p.sender)),
        Message::PathTear(p) => format!("PathTear for {}", lsp_text(&p.session, &p.sender)),
        Message::PathErr(p) => {
            let ErrorSpec { node, error, .. } = p.error;
            format!("PathErr for {}: {error} (from {node})", lsp_text(&p.session, &p.sender))
        }
        Message::Resv(r) => format!("Resv for {}", filters(&r.session, &r.filters)),
        Message::ResvTear(r) => format!("ResvTear for {}", filters(&r.session, &r.filters)),
        Message::ResvErr(r) => {
            let ErrorSpec { node, error, .. } = r.error;
            format!("ResvErr for {}: {error} (from {node})", filters(&r.session, &r.filters))
        }
        Message::ResvConf(r) => format!("ResvConf for {}", filters(&r.session, &r.filters)),
        Message::Hello(h) => {
            let kind = if h.is_request { "request" } else { "answer" };
            format!("Hello {kind}, number {:08x}, that of the other side {:08x}", h.source, h.destination)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        let address = |i| Ip4::new(192, 0, 2, i);
        let (session, sender) = (
            Session { endpoint: address(9), tunnel: 3, extended: 1 },
            Sender { address: address(1), lsp: 17 },
        );
        let (hop, passed) = (RsvpHop { address: address(5), handle: 1 }, Objects::default());
        let filter =
            Filter { flow: &[], sender, label: Some(IMPLICIT_NULL), record: None, passed: passed.clone() };
        let filters = vec![filter.clone(), Filter { label: Some(100), ..filter }];
        let resv = Resv {
            ttl: 1,
            session,
            hop,
            refresh: 1,
            confirm: None,
            passed: passed.clone(),
            style: Style::Shared,
            filters,
        };
        let lsp = "LSP 17 of tunnel 3 from 192.0.2.1 to 192.0.2.9";
        assert_eq!(text(&Message::Resv(resv)), format!("Resv for {lsp}, implicit null; {lsp}, label 100"));
        let error = ErrorSpec { node: address(7), flags: 0, error: Error::NO_ROUTE };
        let e = PathErr { ttl: 1, session, error, passed: passed.clone(), sender, traffic: passed };
        let expected = format!("PathErr for {lsp}: No route to the destination (from 192.0.2.7)");
        assert_eq!(text(&Message::PathErr(e)), expected);
    }
}
