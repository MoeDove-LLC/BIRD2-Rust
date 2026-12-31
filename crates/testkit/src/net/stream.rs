//! Connections of a simulated network. What the daemons write is sent in segments, which are
//! packets as others: they are routed, lost and delayed. As in TCP, a segment is sent again after
//! some time until it comes, and the next one is sent then. Acknowledgements are never lost, which
//! nobody can notice.

use super::sockets::{Body, Packet, SocketId};
use super::{Net, NodeId};
use bird_core::lib::Btime;
use bird_sys::sock::Endpoint;
use std::io::Write;
use std::net::Shutdown;

/// Largest segment, which is the window at the same time
const MAX_SEGMENT: usize = 65536;
/// Attempts to connect, after 1, 2, 4... seconds, as in Linux
const CONNECT_TRIES: u32 = 7;
/// Attempts to send data, the first pause between them and the longest one
const TRIES: u32 = 16;
const FIRST_PAUSE: Btime = Btime::millis(200);
const LONGEST_PAUSE: Btime = Btime::secs(120);

#[derive(Clone, Copy, Debug)]
pub(super) struct Segment {
    connection: usize,
    /// The end which has sent it
    end: usize,
    kind: Kind,
}
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Of the end 0, answered by one of the next two
    Connect,
    Accept,
    Refuse,
    /// The segment with this number, whose content waits at its end
    Data(u32),
    /// There is no connection any more.
    Reset,
}

/// One direction of a connection
#[derive(Default)]
struct Flow {
    /// What is on the way, nothing for the end of the stream, and its number
    segment: Option<Vec<u8>>,
    number: u32,
    tries: u32,
    next_try: Btime,
    /// Data which came and were not taken by the receiver yet
    arrived: Vec<u8>,
    is_finished: bool,
}

struct End {
    node: NodeId,
    /// `None` when there is none any more, or not yet
    socket: Option<SocketId>,
    addr: Endpoint,
    /// TTL of packets while there is no socket
    ttl: u8,
    /// What this end sends
    flow: Flow,
}
struct Connection {
    /// The first one has connected.
    ends: [End; 2],
    listener: Option<SocketId>,
    is_open: bool,
}

#[derive(Default)]
pub(super) struct Streams(Vec<Option<Connection>>);

impl Net {
    /// Do everything about connections for which it is time.
    pub(super) fn run_streams(&mut self) {
        for id in self.sockets.take_connecting() {
            self.begin(id);
        }
        for c in 0..self.streams.0.len() {
            self.with_connection(c, |net, connection| {
                for e in &mut connection.ends {
                    // The node may have lost its power.
                    e.socket = e.socket.filter(|id| net.sockets.with(*id, |_| ()).is_some());
                }
                if connection.is_open {
                    for end in 0..2 {
                        net.hand_over(connection, end);
                        net.send_data(c, connection, end);
                    }
                } else {
                    net.try_connect(c, connection);
                }
            });
        }
    }
    /// Work with a connection, which is forgotten when no daemon has it any more. Nobody would notice
    /// what happens to data on the way.
    fn with_connection(&mut self, c: usize, f: impl FnOnce(&mut Net, &mut Connection)) {
        let Some(mut connection) = self.streams.0[c].take() else { return };
        f(self, &mut connection);
        let is_used = |e: &End| e.socket.is_some_and(|id| self.is_open(id));
        if connection.ends.iter().any(is_used) {
            self.streams.0[c] = Some(connection);
        } else {
            connection.ends.iter_mut().for_each(|e| self.finish(e));
        }
    }
    /// Does the daemon have the socket still open?
    fn is_open(&self, id: SocketId) -> bool {
        self.sockets.with(id, |s| !s.is_closed()) == Some(true)
    }
    /// Forget the socket of an end.
    fn finish(&mut self, end: &mut End) {
        if let Some(id) = end.socket.take() {
            self.sockets.finish(id);
        }
    }

    // Connecting

    fn begin(&mut self, id: SocketId) {
        let known = self.sockets.with(id, |s| (s.node, s.iface, s.local, s.remote));
        let Some((node, iface, mut local, remote)) = known else { return };
        if local.addr.is_zero2() {
            let Some(source) = self.source_for(node, iface.max(remote.scope), remote.addr) else {
                self.sockets.with(id, |s| s.result = Some(libc::EHOSTUNREACH));
                return self.sockets.finish(id);
            };
            local = Endpoint::new(source, local.port, iface.max(remote.scope));
            self.sockets.with(id, |s| s.local = local);
        }
        let end = |addr, socket| End { node, socket, addr, ttl: 64, flow: Flow::default() };
        let ends = [end(local, Some(id)), end(remote, None)];
        self.streams.0.push(Some(Connection { ends, listener: None, is_open: false }));
    }
    fn try_connect(&mut self, c: usize, connection: &mut Connection) {
        let client = &mut connection.ends[0];
        if client.socket.is_none() || self.now() < client.flow.next_try {
            return;
        }
        if client.flow.tries == CONNECT_TRIES {
            return self.fail(client, libc::ETIMEDOUT);
        }
        client.flow.next_try = self.now() + Btime::secs(1 << client.flow.tries);
        client.flow.tries += 1;
        self.send_segment(c, connection, 0, Kind::Connect);
    }
    /// An answer to `Connect` came. The other end is made just now, so that there is none when the
    /// answer cannot come back.
    fn establish(&mut self, connection: &mut Connection, ttl: u8) {
        let [client, server] = &mut connection.ends;
        let Some(id) = client.socket else { return };
        if self.sockets.with(id, |s| !s.is_closed() && ttl >= s.min_ttl) != Some(true) {
            return;
        }
        server.socket =
            connection.listener.and_then(|l| self.sockets.accept_for(l, server.addr, client.addr));
        connection.is_open = server.socket.is_some();
        if connection.is_open {
            client.flow = Flow::default();
            self.sockets.with(id, |s| s.result = Some(0));
        } else {
            self.fail(client, libc::ECONNREFUSED);
        }
    }
    /// There is no connection because of an error.
    fn fail(&mut self, client: &mut End, errno: i32) {
        if let Some(id) = client.socket {
            self.sockets.with(id, |s| s.result = Some(errno));
        }
        self.finish(client);
    }

    // Data

    /// Give data to the daemon at this end, as far as it wants them. Sometimes it gets just a part.
    fn hand_over(&mut self, connection: &mut Connection, end: usize) {
        let receiver = connection.ends[end].socket;
        let flow = &mut connection.ends[1 - end].flow;
        let mut length = flow.arrived.len();
        if length == 0 {
            return;
        }
        if length > 1 && self.random.chance(25) {
            length = 1 + self.random.below(length - 1);
        }
        let written =
            receiver.and_then(|id| self.sockets.with(id, |s| s.wire.write(&flow.arrived[..length])));
        match written {
            Some(Ok(n)) => drop(flow.arrived.drain(..n)),
            Some(Err(e)) if bird_sys::is_temporary(&e) => {}
            // It was closed. The other side is told when it sends more.
            _ => flow.arrived.clear(),
        }
    }
    /// Send what the daemon at this end has written.
    fn send_data(&mut self, c: usize, connection: &mut Connection, end: usize) {
        let now = self.now();
        let sender = &mut connection.ends[end];
        let (Some(id), flow) = (sender.socket, &mut sender.flow) else { return };
        if flow.is_finished {
            // The daemon may still receive.
            if !self.is_open(id) {
                self.finish(sender);
            }
            return;
        }
        if flow.segment.is_none() && flow.arrived.is_empty() {
            flow.segment = self.sockets.with(id, |s| s.read(MAX_SEGMENT)).flatten();
            (flow.tries, flow.next_try) = (0, now);
        }
        if flow.segment.is_none() || now < flow.next_try {
            return;
        }
        if flow.tries == TRIES {
            return self.reset(sender);
        }
        flow.next_try = now + LONGEST_PAUSE.min(FIRST_PAUSE * (1 << flow.tries));
        flow.tries += 1;
        let number = flow.number;
        self.send_segment(c, connection, end, Kind::Data(number));
    }
    /// Data of an end came to the other one. Returns whether that has no connection any more. A
    /// closed one still has it until its last data came, so these are not lost by a reset.
    fn receive_data(&mut self, connection: &mut Connection, end: usize, number: u32, ttl: u8) -> bool {
        let receiver = connection.ends[1 - end].socket;
        let flow = &mut connection.ends[end].flow;
        let wants = receiver.and_then(|id| self.sockets.with(id, |s| !s.is_closed() && ttl >= s.min_ttl));
        let (Some(id), Some(wants)) = (receiver, wants) else { return true };
        if !wants || number != flow.number {
            return false;
        }
        flow.arrived = flow.segment.take().unwrap_or_default();
        flow.is_finished = flow.arrived.is_empty();
        flow.number += 1;
        if flow.is_finished {
            self.sockets.with(id, |s| s.wire.shutdown(Shutdown::Write));
        }
        false
    }
    /// The connection does not work for this end any more.
    fn reset(&mut self, end: &mut End) {
        if let Some(id) = end.socket {
            self.sockets.with(id, |s| s.wire.shutdown(Shutdown::Both));
        }
        self.finish(end);
    }

    // Segments

    fn send_segment(&mut self, c: usize, connection: &Connection, end: usize, kind: Kind) {
        let (own, other) = (&connection.ends[end], &connection.ends[1 - end]);
        let ttl = own.socket.and_then(|id| self.sockets.with(id, |s| s.ttl)).unwrap_or(own.ttl);
        let packet = Packet {
            from: own.addr.addr,
            to: other.addr.addr,
            ttl,
            // Of link-local addresses
            iface: own.addr.scope,
            next_hop: None,
            has_alert: false,
            labels: vec![],
            body: Body::Segment(Segment { connection: c, end, kind }),
        };
        self.send(own.node, packet);
    }
    /// A segment came to the node with its address.
    pub(super) fn receive_segment(&mut self, n: NodeId, iface: u32, ttl: u8, s: Segment) {
        let own = 1 - s.end;
        self.with_connection(s.connection, |net, connection| {
            let answer = match s.kind {
                Kind::Connect if !connection.is_open => {
                    connection.listener = net.sockets.listener(n, iface, connection.ends[1].addr);
                    let server = &mut connection.ends[1];
                    server.node = n;
                    server.addr.scope = if server.addr.addr.is_link_local() { iface } else { 0 };
                    match connection.listener.and_then(|l| net.sockets.with(l, |l| (l.ttl, l.min_ttl))) {
                        // Linux does not answer it (RFC 5082).
                        Some((_, least)) if ttl < least => return,
                        Some((own, _)) => {
                            server.ttl = own;
                            Kind::Accept
                        }
                        None => Kind::Refuse,
                    }
                }
                Kind::Accept if !connection.is_open => return net.establish(connection, ttl),
                Kind::Refuse if !connection.is_open => {
                    return net.fail(&mut connection.ends[0], libc::ECONNREFUSED)
                }
                Kind::Data(number) if net.receive_data(connection, s.end, number, ttl) => Kind::Reset,
                Kind::Reset => return net.reset(&mut connection.ends[own]),
                _ => return,
            };
            net.send_segment(s.connection, connection, own, answer);
        });
    }
}
