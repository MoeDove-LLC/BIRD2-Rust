//! Error codes and values (RFC 2205 appendix B, RFC 3209 4.5 and 7.3, RFC 2750 4, RFC 4736 7).

use std::fmt;

/// Code and value of an ERROR_SPEC object.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Error {
    pub code: u8,
    pub value: u16,
}

/// Codes whose value depends on the message.
const ADMISSION: u8 = 1;
const STYLE_CONFLICT: u8 = 5;
const SERVICE_PREEMPTED: u8 = 12;
const UNKNOWN_CLASS: u8 = 13;
const UNKNOWN_CTYPE: u8 = 14;
const NOTIFY: u8 = 25;
const REROUTE: u8 = 34;

impl Error {
    /// There is a reservation of another style, whose bits are the value.
    pub(crate) const fn style_conflict(existing: u16) -> Error {
        Error { code: STYLE_CONFLICT, value: existing }
    }
    /// `kind` has class and C-Type.
    pub(super) const fn unknown_class(kind: u16) -> Error {
        Error { code: UNKNOWN_CLASS, value: kind }
    }
    pub(super) const fn unknown_ctype(kind: u16) -> Error {
        Error { code: UNKNOWN_CTYPE, value: kind }
    }
    /// Bandwidth, delay or MTU are not possible. These errors make blockade state (RFC 2205 3.5).
    pub const fn is_admission(self) -> bool {
        self.code == ADMISSION && !self.is_informational()
    }
    /// The LSP cannot work any more. Others are news about an LSP which works (RFC 5711 2, RFC 5710 2.1).
    pub const fn is_fatal(self) -> bool {
        !matches!(self.code, 0 | NOTIFY | REROUTE) && !self.is_informational()
    }
    /// The router knows no way to the next step, or to the end.
    pub fn is_no_way(self) -> bool {
        matches!(self, Error::NO_ROUTE | Error::BAD_STRICT_NODE | Error::BAD_LOOSE_NODE)
    }
    /// The bit "u" in values of these codes: the message was not refused (RFC 2205 appendix B).
    const fn is_informational(self) -> bool {
        matches!(self.code, ADMISSION | SERVICE_PREEMPTED) && self.value & 0x2000 != 0
    }
}

macro_rules! errors {
    ($($name:ident = $code:literal, $value:literal, $text:literal;)*) => {
        impl Error {
            $(pub const $name: Error = Error { code: $code, value: $value };)*
        }
        impl fmt::Display for Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self {
                    $(Error::$name => f.write_str($text),)*
                    Error { code: STYLE_CONFLICT, .. } => f.write_str("Conflicting reservation style"),
                    Error { code: UNKNOWN_CLASS, value } => {
                        write!(f, "Unknown object class {}", value >> 8)
                    }
                    Error { code: UNKNOWN_CTYPE, value } => {
                        write!(f, "Unknown type {} of the object class {}", value & 0xff, value >> 8)
                    }
                    Error { code: ADMISSION, value } => write!(f, "Admission control failure {value}"),
                    Error { code: 2, value } => write!(f, "Policy control failure {value}"),
                    Error { code: SERVICE_PREEMPTED, .. } => f.write_str("Service preempted"),
                    Error { code: 24, value } => write!(f, "Routing problem {value}"),
                    Error { code: NOTIFY, value } => write!(f, "Notification {value}"),
                    Error { code: REROUTE, value } => write!(f, "Request {value} for another path"),
                    Error { code, value } => write!(f, "Error {code}, value {value}"),
                }
            }
        }
    };
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{} {self}", self.code, self.value)
    }
}

errors! {
    CONFIRMATION = 0, 0, "Confirmation";
    NO_DELAY = 1, 1, "Delay bound cannot be met";
    NO_BANDWIDTH = 1, 2, "Not enough bandwidth";
    MTU_TOO_LARGE = 1, 3, "MTU larger than that of the interface";
    POLICY = 2, 3, "Refused by policy";
    QUOTA = 2, 4, "More LSPs than a router allows";
    PREEMPTED = 2, 5, "Preempted by an LSP with a higher priority";
    NO_PATH = 3, 0, "No Path message for this reservation";
    NO_SENDER = 4, 0, "No sender for this reservation";
    UNKNOWN_STYLE = 6, 0, "Unknown reservation style";
    SERVICE_CONFLICT = 21, 1, "Conflicting services in one session";
    UNSUPPORTED_SERVICE = 21, 2, "Unsupported service";
    BAD_FLOWSPEC = 21, 3, "Bad flowspec";
    BAD_TSPEC = 21, 4, "Bad traffic parameters";
    BAD_ADSPEC = 21, 5, "Bad advertisement of services";
    SYSTEM = 23, 0, "Error in the system of RSVP";
    BAD_ROUTE = 24, 1, "Bad explicit route";
    BAD_STRICT_NODE = 24, 2, "Bad strict node in the explicit route";
    BAD_LOOSE_NODE = 24, 3, "Bad loose node in the explicit route";
    BAD_FIRST_NODE = 24, 4, "The explicit route does not begin with this router";
    NO_ROUTE = 24, 5, "No route to the destination";
    BAD_LABEL = 24, 6, "Unacceptable label";
    LOOP = 24, 7, "Routing loop";
    NOT_CAPABLE = 24, 8, "A router without RSVP is on the path";
    NO_LABEL = 24, 9, "No free label";
    BAD_L3PID = 24, 10, "Unsupported protocol in the LSP";
    RECORD_TOO_LARGE = 25, 1, "Recorded route too large";
    RECORD_NOTIFICATION = 25, 2, "Recorded route was too large for the reservation";
    REPAIRED = 25, 3, "Tunnel was repaired by a router on the path";
    BETTER_PATH = 25, 6, "A better path exists";
    LINK_MAINTENANCE = 25, 7, "Maintenance of a link";
    NODE_MAINTENANCE = 25, 8, "Maintenance of a router";
}
