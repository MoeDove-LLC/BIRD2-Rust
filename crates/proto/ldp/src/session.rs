//! State machine of one session (RFC 5036 2.5.3, 2.5.4 and 2.5.6): negotiation, KeepAlives, and
//! what an error means for it. Which neighbor it belongs to and when a new connection is tried
//! is the matter of [`crate::Speaker`].

use crate::packet::*;
use bird_lib::Btime;
use std::fmt;

/// Time for the exchange of initializations. RFC 5036 has a timeout in its table without a
/// value; FRR has the same.
const INIT_TIME: Btime = Btime::secs(15);
/// So many PDUs are sent in the time after which the neighbor would give up.
const PDUS_PER_KEEPALIVE: i64 = 3;
/// Values up to this one stand for the usual length.
const USUAL_MAX_PDU: u16 = 255;
/// Unknown TLVs of a mapping, which are passed on, are dropped when they are longer.
pub(crate) const MAX_UNKNOWN: usize = 64;
/// Space for a message about a label with everything except for a path vector.
const LABEL_MESSAGE: usize = 80 + MAX_UNKNOWN;
/// Longer TLVs are not returned to their sender. The rest fits into the shortest PDU, 256 octets.
const MAX_RETURNED: usize = 200;

/// The states of RFC 5036. In `NON EXISTENT`, there is no session or no connection yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Connecting,
    Initialized,
    OpenSent,
    OpenRec,
    Operational,
}

/// Why a session has ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    /// We have ended it with this status.
    Sent(Status),
    /// The neighbor has ended it.
    Received(Status),
    /// We do not want it any more, or not with this configuration.
    Stopped,
    /// There is no interface any more on which we hear the neighbor.
    NoLink,
    /// The connection was lost or could not be made.
    Lost,
    /// Nobody has answered to our attempt to connect.
    NoAnswer,
    /// The neighbor is there, but does not answer to what we send over the connection.
    Silent,
    /// The neighbor has a new connection, so it does not know this one any more.
    Replaced,
}
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::Sent(s) => write!(f, "{s}"),
            Cause::Received(s) => write!(f, "neighbor says: {s}"),
            Cause::Stopped => f.write_str("ended by us"),
            Cause::NoLink => f.write_str("its interface is down or not used any more"),
            Cause::Lost => f.write_str("connection lost"),
            Cause::NoAnswer => f.write_str("no answer from TCP port 646"),
            Cause::Silent => f.write_str("no answer to what we have sent"),
            Cause::Replaced => f.write_str("replaced by a new connection"),
        }
    }
}

/// What we propose in an initialization.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Proposal {
    pub id: LdpId,
    /// Seconds.
    pub keepalive: u16,
    /// Longest path vector when loops are detected by them.
    pub path_limit: Option<u8>,
    /// Labels of a restarting neighbor are kept.
    pub helps_restart: bool,
}
impl Proposal {
    fn init(&self, receiver: LdpId) -> Body {
        Body::Init(Init {
            keepalive: self.keepalive,
            on_demand: false,
            loop_detection: self.path_limit.is_some(),
            path_limit: self.path_limit.unwrap_or(0),
            max_pdu: MAX_PDU,
            receiver,
            // Zeros mean that nothing of ours is preserved, but we help others (RFC 3478 2).
            restart: self.helps_restart.then_some(Restart { reconnect: 0, recovery: 0 }),
            capabilities: vec![
                Capability::Dynamic,
                Capability::TypedWildcard,
                Capability::UnknownNotification,
            ],
        })
    }
    /// The longest message which has to fit into a PDU.
    fn longest_message(&self) -> usize {
        LABEL_MESSAGE + 4 * usize::from(self.path_limit.unwrap_or(0))
    }
}

/// Result of a received message.
#[derive(Clone, PartialEq, Debug)]
pub enum Step {
    Nothing,
    /// The session is operational now.
    Up,
    /// Addresses, labels or a notification to be processed.
    Message(Message),
    /// The session has ended, [`Session::take`] gives the last words.
    End(Cause),
}

pub struct Session {
    state: State,
    ours: Proposal,
    /// The other side: chosen before the connection by the active one, and known from
    /// the first message to the passive one.
    peer: Option<LdpId>,
    out: Writer,
    max_pdu: usize,
    keepalive: Btime,
    /// The session ends when nothing comes until then.
    deadline: Btime,
    /// We have to send something until then.
    send_by: Btime,
    /// What the neighbor has announced.
    restart: Option<Restart>,
    ignores_unknown: bool,
}

impl Session {
    /// A session with this neighbor for which a connection is being opened until `deadline`.
    pub fn active(deadline: Btime, ours: Proposal, peer: LdpId) -> Session {
        Session { state: State::Connecting, peer: Some(peer), ..Session::new(ours, deadline) }
    }
    /// A session for a connection which somebody has opened.
    pub fn passive(now: Btime, ours: Proposal) -> Session {
        Session::new(ours, now + INIT_TIME)
    }
    fn new(ours: Proposal, deadline: Btime) -> Session {
        Session {
            state: State::Initialized,
            ours,
            peer: None,
            out: Writer::new(ours.id),
            max_pdu: MAX_PDU.into(),
            keepalive: Btime::INFINITY,
            deadline,
            send_by: Btime::INFINITY,
            restart: None,
            ignores_unknown: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn peer(&self) -> Option<LdpId> {
        self.peer
    }
    pub fn max_pdu(&self) -> usize {
        self.max_pdu
    }
    pub fn restart(&self) -> Option<Restart> {
        self.restart
    }
    /// May it get notifications with codes which are newer than RFC 5036?
    pub fn ignores_unknown(&self) -> bool {
        self.ignores_unknown
    }
    pub fn keepalive(&self) -> Btime {
        self.keepalive
    }

    /// The connection which we have opened is there.
    pub fn connected(&mut self, now: Btime) {
        if let (State::Connecting, Some(peer)) = (self.state, self.peer) {
            self.out.push(&self.ours.init(peer));
            self.state = State::OpenSent;
            self.deadline = now + INIT_TIME;
        }
    }
    /// The passive side has found out who it talks to. This may have taken most of the time.
    pub fn introduce(&mut self, now: Btime, peer: LdpId) {
        self.peer = Some(peer);
        self.deadline = now + INIT_TIME;
    }
    /// Wait until then for something else than the neighbor.
    pub fn wait_until(&mut self, t: Btime) {
        self.deadline = t;
    }
    /// Any PDU says that the neighbor is alive.
    pub fn heard(&mut self, now: Btime) {
        if self.state == State::Operational {
            self.deadline = now + self.keepalive;
        }
    }

    /// The table of states in RFC 5036 2.5.4.
    pub fn receive(&mut self, now: Btime, m: Message) -> Step {
        match (self.state, m.body) {
            (_, Body::Notification(n)) if n.event.status.is_fatal() => {
                self.out.take();
                if n.event.status == Status::SHUTDOWN {
                    self.notify(Status::SHUTDOWN.into(), None);
                }
                Step::End(Cause::Received(n.event.status))
            }
            (state @ (State::Initialized | State::OpenSent), Body::Init(i)) => {
                let Some(peer) = self.peer else { return self.end(Status::SHUTDOWN.into(), None) };
                if let Err(status) = self.negotiate(&i) {
                    return self.end(status.into(), None);
                }
                if state == State::Initialized {
                    self.out.push(&self.ours.init(peer));
                }
                self.out.push(&Body::KeepAlive);
                self.state = State::OpenRec;
                Step::Nothing
            }
            (State::OpenRec, Body::KeepAlive) => {
                self.state = State::Operational;
                self.out.set_max(self.max_pdu);
                self.deadline = now + self.keepalive;
                self.send_by = now + self.keepalive / PDUS_PER_KEEPALIVE;
                Step::Up
            }
            (State::Operational, body) => match body {
                Body::Address(_) | Body::Label(_) | Body::Notification(_) => {
                    Step::Message(Message { id: m.id, body })
                }
                Body::KeepAlive | Body::Hello(_) | Body::Init(_) | Body::Capability(_) => Step::Nothing,
            },
            // Advice without consequences for the negotiation
            (_, Body::Notification(_)) => Step::Nothing,
            _ => self.end(Status::SHUTDOWN.into(), None),
        }
    }

    /// A message could not be decoded.
    pub fn refuse(&mut self, fault: Fault) -> Step {
        let Fault { event, tlv, is_quiet } = fault;
        let status = event.status;
        let is_unknown = status == Status::UNKNOWN_MESSAGE;
        if self.state != State::Operational {
            // Nothing but the messages above is allowed, whatever the bit U says (RFC 5036 2.5.3).
            let event = if is_unknown { Status::SHUTDOWN.into() } else { event };
            return self.end(event, tlv);
        }
        if status.is_fatal() || status == Status::UNSUPPORTED_CAPABILITY {
            return self.end(event, tlv);
        }
        if !is_quiet {
            self.notify(event, tlv);
        }
        Step::Nothing
    }

    /// Check the parameters of the neighbor and calculate those of the session (RFC 5036 3.5.3).
    /// Labels are always unsolicited, also when it proposes the other way.
    fn negotiate(&mut self, i: &Init) -> Result<(), Status> {
        if i.receiver != self.ours.id {
            return Err(Status::NO_HELLO);
        }
        if i.keepalive == 0 {
            return Err(Status::BAD_KEEPALIVE_TIME);
        }
        let max = if i.max_pdu <= USUAL_MAX_PDU { MAX_PDU } else { i.max_pdu.min(MAX_PDU) };
        if usize::from(max) < self.ours.longest_message() {
            return Err(Status::BAD_MAX_PDU);
        }
        self.max_pdu = max.into();
        self.keepalive = Btime::secs(i.keepalive.min(self.ours.keepalive).into());
        self.restart = i.restart;
        self.ignores_unknown = i.capabilities.contains(&Capability::UnknownNotification);
        Ok(())
    }

    /// End the session with a notification. What has not been sent before is dropped.
    pub fn end(&mut self, event: Event, tlv: Option<Vec<u8>>) -> Step {
        self.out.take();
        self.notify(event, tlv);
        Step::End(Cause::Sent(event.status))
    }
    /// Send a notification. TLVs which are too long for the shortest PDU are not returned.
    pub fn notify(&mut self, event: Event, tlv: Option<Vec<u8>>) {
        let tlvs = tlv.filter(|t| t.len() <= MAX_RETURNED);
        self.push(&Body::Notification(Notification { tlvs, ..event.into() }));
    }
    pub fn push(&mut self, body: &Body) -> u32 {
        self.out.push(body)
    }
    /// Have something to send.
    pub fn probe(&mut self) {
        if self.out.is_empty() {
            self.out.push(&Body::KeepAlive);
        }
    }
    /// Octets which wait.
    pub fn waiting(&self) -> usize {
        self.out.len()
    }
    pub fn max_addresses(&self, family: Family) -> usize {
        self.out.max_addresses(family)
    }
    /// Everything to be sent now.
    pub fn take(&mut self, now: Btime) -> Vec<u8> {
        let data = self.out.take();
        if !data.is_empty() && self.state == State::Operational {
            self.send_by = now + self.keepalive / PDUS_PER_KEEPALIVE;
        }
        data
    }

    pub fn next_time(&self) -> Btime {
        self.deadline.min(self.send_by)
    }
    /// `true` when the time of the neighbor is up. Otherwise a KeepAlive may be waiting then.
    pub fn is_late(&mut self, now: Btime) -> bool {
        if now >= self.send_by {
            self.probe();
            // Without space in the socket, the message above still waits then.
            self.send_by = now + self.keepalive / PDUS_PER_KEEPALIVE;
        }
        now >= self.deadline
    }
}
