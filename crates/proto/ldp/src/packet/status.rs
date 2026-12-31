//! Status codes of notifications (RFC 5036 3.9, RFC 5561 8, RFC 5919 4).

use std::fmt;

/// The bit E and the number of an event, as in the Status TLV. The bit F, a wish to pass the
/// notification on, is not kept: we send notifications about messages of the neighbor only.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status(pub u32);

const FATAL: u32 = 1 << 31;
const FORWARD: u32 = 1 << 30;

impl Status {
    pub(super) fn from_wire(code: u32) -> Status {
        Status(code & !FORWARD)
    }
    /// Does the session end by it?
    pub const fn is_fatal(self) -> bool {
        self.0 & FATAL != 0
    }
}

macro_rules! statuses {
    ($($name:ident = $code:expr, $text:literal;)*) => {
        impl Status {
            $(pub const $name: Status = Status($code);)*
            /// All codes which we know.
            pub const ALL: &'static [Status] = &[$(Status::$name),*];
        }
        impl fmt::Display for Status {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match *self {
                    $(Status::$name => f.write_str($text),)*
                    Status(code) => write!(f, "Unknown status 0x{code:08x}"),
                }
            }
        }
    };
}
impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

statuses! {
    SUCCESS = 0x00, "Success";
    BAD_LDP_ID = FATAL | 0x01, "Bad LDP identifier";
    BAD_VERSION = FATAL | 0x02, "Bad protocol version";
    BAD_PDU_LENGTH = FATAL | 0x03, "Bad PDU length";
    UNKNOWN_MESSAGE = 0x04, "Unknown message type";
    BAD_MESSAGE_LENGTH = FATAL | 0x05, "Bad message length";
    UNKNOWN_TLV = 0x06, "Unknown TLV";
    BAD_TLV_LENGTH = FATAL | 0x07, "Bad TLV length";
    MALFORMED_TLV = FATAL | 0x08, "Malformed TLV value";
    HOLD_EXPIRED = FATAL | 0x09, "Hold timer expired";
    SHUTDOWN = FATAL | 0x0a, "Shutdown";
    LOOP_DETECTED = 0x0b, "Loop detected";
    UNKNOWN_FEC = 0x0c, "Unknown FEC";
    NO_ROUTE = 0x0d, "No route";
    NO_LABELS = 0x0e, "No label resources";
    LABELS_AVAILABLE = 0x0f, "Label resources available";
    NO_HELLO = FATAL | 0x10, "Session rejected, no Hello";
    BAD_MODE = FATAL | 0x11, "Session rejected, advertisement mode";
    BAD_MAX_PDU = FATAL | 0x12, "Session rejected, max PDU length";
    BAD_LABEL_RANGE = FATAL | 0x13, "Session rejected, label range";
    KEEPALIVE_EXPIRED = FATAL | 0x14, "KeepAlive timer expired";
    REQUEST_ABORTED = 0x15, "Label request aborted";
    MISSING_PARAMETERS = 0x16, "Missing message parameters";
    UNSUPPORTED_FAMILY = 0x17, "Unsupported address family";
    BAD_KEEPALIVE_TIME = FATAL | 0x18, "Session rejected, bad KeepAlive time";
    INTERNAL_ERROR = FATAL | 0x19, "Internal error";
    UNSUPPORTED_CAPABILITY = 0x2e, "Unsupported capability";
    END_OF_LIB = 0x2f, "End of LIB";
}
