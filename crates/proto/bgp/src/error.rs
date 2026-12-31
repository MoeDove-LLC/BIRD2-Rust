//! Errors of the protocol and their texts (RFC 4271, section 6).

use std::fmt;

/// An error which ends a session, together with data of its NOTIFICATION.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpError {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
    /// Data are only logged, because the standard does not define any.
    pub is_local: bool,
}

/// Error codes.
pub const ERR_HEADER: u8 = 1;
pub const ERR_OPEN: u8 = 2;
pub const ERR_UPDATE: u8 = 3;
pub const ERR_HOLD_TIMER: u8 = 4;
pub const ERR_FSM: u8 = 5;
pub const ERR_CEASE: u8 = 6;
pub const ERR_ROUTE_REFRESH: u8 = 7;
pub const ERR_SEND_HOLD_TIMER: u8 = 8;

/// Subcode of errors in OPEN: a required capability is missing, RFC 5492.
pub const OPEN_CAPABILITY: u8 = 7;

/// Subcodes of Cease, RFC 4486 and later ones.
pub const CEASE_PREFIX_LIMIT: u8 = 1;
pub const CEASE_SHUTDOWN: u8 = 2;
pub const CEASE_DECONFIGURED: u8 = 3;
pub const CEASE_RESET: u8 = 4;
pub const CEASE_REJECTED: u8 = 5;
pub const CEASE_CONFIG_CHANGE: u8 = 6;
pub const CEASE_COLLISION: u8 = 7;
pub const CEASE_RESOURCES: u8 = 8;
pub const CEASE_HARD_RESET: u8 = 9;
pub const CEASE_BFD_DOWN: u8 = 10;

impl BgpError {
    pub fn new(code: u8, subcode: u8) -> BgpError {
        BgpError { code, subcode, data: vec![], is_local: false }
    }
    pub fn with(code: u8, subcode: u8, data: &[u8]) -> BgpError {
        BgpError { data: data.to_vec(), ..BgpError::new(code, subcode) }
    }
    pub fn local(code: u8, subcode: u8, data: &[u8]) -> BgpError {
        BgpError { is_local: true, ..BgpError::with(code, subcode, data) }
    }
}

const TABLE: &[(u8, u8, &str)] = &[
    (1, 0, "Invalid message header"),
    (1, 1, "Connection not synchronized"),
    (1, 2, "Bad message length"),
    (1, 3, "Bad message type"),
    (2, 0, "Invalid OPEN message"),
    (2, 1, "Unsupported version number"),
    (2, 2, "Bad peer AS"),
    (2, 3, "Bad BGP identifier"),
    (2, 4, "Unsupported optional parameter"),
    (2, 5, "Authentication failure"),
    (2, 6, "Unacceptable hold time"),
    // RFC 5492
    (2, 7, "Required capability missing"),
    // Not in any standard.
    (2, 8, "No supported AFI/SAFI"),
    // RFC 9234
    (2, 11, "Role mismatch"),
    (3, 0, "Invalid UPDATE message"),
    (3, 1, "Malformed attribute list"),
    (3, 2, "Unrecognized well-known attribute"),
    (3, 3, "Missing mandatory attribute"),
    (3, 4, "Invalid attribute flags"),
    (3, 5, "Invalid attribute length"),
    (3, 6, "Invalid ORIGIN attribute"),
    (3, 7, "AS routing loop"),
    (3, 8, "Invalid NEXT_HOP attribute"),
    (3, 9, "Optional attribute error"),
    (3, 10, "Invalid network field"),
    (3, 11, "Malformed AS_PATH"),
    (4, 0, "Hold timer expired"),
    // RFC 6608
    (5, 0, "Finite state machine error"),
    (5, 1, "Unexpected message in OpenSent state"),
    (5, 2, "Unexpected message in OpenConfirm state"),
    (5, 3, "Unexpected message in Established state"),
    // RFC 4486
    (6, 0, "Cease"),
    (6, 1, "Maximum number of prefixes reached"),
    (6, 2, "Administrative shutdown"),
    (6, 3, "Peer de-configured"),
    (6, 4, "Administrative reset"),
    (6, 5, "Connection rejected"),
    (6, 6, "Other configuration change"),
    (6, 7, "Connection collision resolution"),
    (6, 8, "Out of Resources"),
    // RFC 8538
    (6, 9, "Hard reset"),
    // RFC 9384
    (6, 10, "BFD down"),
    // RFC 7313
    (7, 0, "Invalid ROUTE-REFRESH message"),
    (7, 1, "Invalid ROUTE-REFRESH message length"),
    // RFC 9687
    (8, 0, "Send hold timer expired"),
];

/// Description of an error (`bgp_error_dsc`).
pub fn describe(code: u8, subcode: u8) -> String {
    match TABLE.iter().find(|e| (e.0, e.1) == (code, subcode)) {
        Some(e) => e.2.into(),
        None => format!("Unknown error {code}.{subcode}"),
    }
}

impl From<MiscError> for LastError {
    fn from(e: MiscError) -> LastError {
        LastError::Misc(e)
    }
}

/// Reason of the last end of a session (`BE_*`), for `show protocols`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LastError {
    #[default]
    None,
    Misc(MiscError),
    /// End of the connection with a system error, zero when closed by the
    /// neighbor.
    Socket(i32),
    Received(u8, u8),
    Sent(u8, u8),
    AutoDown(AutoDown),
    ManDown,
}

/// `BEM_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MiscError {
    NeighborLost,
    InvalidNextHop,
    InvalidAuth,
    NoSocket,
    LinkDown,
    BfdDown,
    GracefulRestart,
}
/// `BEA_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AutoDown {
    RouteLimitExceeded,
}

impl fmt::Display for LastError {
    /// Both parts of the status line (`bgp_last_errmsg`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.class())?;
        match self {
            LastError::Misc(e) => f.write_str(match e {
                MiscError::NeighborLost => "Neighbor lost",
                MiscError::InvalidNextHop => "Invalid next hop",
                MiscError::InvalidAuth => "Authentication failed",
                MiscError::NoSocket => "No listening socket",
                MiscError::LinkDown => "Link down",
                MiscError::BfdDown => "BFD session down",
                MiscError::GracefulRestart => "Graceful restart",
            }),
            LastError::Socket(0) => f.write_str("Connection closed"),
            LastError::Socket(e) => f.write_str(&bird_core::sys::strerror(*e)),
            LastError::Received(code, subcode) | LastError::Sent(code, subcode) => {
                f.write_str(&describe(*code, *subcode))
            }
            LastError::AutoDown(AutoDown::RouteLimitExceeded) => f.write_str("Route limit exceeded"),
            LastError::None | LastError::ManDown => Ok(()),
        }
    }
}
impl LastError {
    fn class(self) -> &'static str {
        match self {
            LastError::None | LastError::ManDown => "",
            LastError::Misc(_) => "Error: ",
            LastError::Socket(_) => "Socket: ",
            LastError::Received(..) => "Received: ",
            LastError::Sent(..) => "BGP Error: ",
            LastError::AutoDown(_) => "Automatic shutdown: ",
        }
    }
}
