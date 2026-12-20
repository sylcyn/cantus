//! Structured error types for `cantus-tonic`.

use core::fmt;

/// Errors produced by `cantus-tonic` primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TonicError {
    /// Hex string did not have the exact expected length or contained non-hex characters.
    InvalidHex,
    /// Input byte slice was shorter than required.
    UnexpectedEof,
    /// Encoded payload exceeded the configured maximum byte length.
    PayloadTooLarge {
        /// Encoded length requested.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// Nested structure exceeded maximum recursion depth.
    MaxDepthExceeded {
        /// Maximum permitted nesting depth.
        max: usize,
    },
    /// Unexpected wire tag encountered while decoding.
    UnexpectedTag {
        /// Expected tag byte.
        expected: u8,
        /// Actual tag byte read from input.
        actual: u8,
    },
    /// Decoded byte slice was not valid UTF-8.
    InvalidUtf8,
    /// Decoded boolean byte was neither `0` nor `1`.
    InvalidBool(u8),
    /// Unconsumed trailing bytes remained after decoding a canonical frame.
    TrailingBytes(usize),
    /// SQL schema identifier contained invalid characters or exceeded length bounds.
    InvalidIdentifier(String),
    /// Logical clock counter overflowed `u32::MAX`.
    ClockOverflow,
    /// Remote HLC timestamp exceeded the allowed physical drift bound.
    ClockDriftExceeded {
        /// Remote timestamp in milliseconds.
        remote_ms: u64,
        /// Local wall-clock timestamp in milliseconds.
        local_ms: u64,
        /// Maximum permitted forward drift in milliseconds.
        max_drift_ms: u64,
    },
}

impl fmt::Display for TonicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex => f.write_str("invalid hexadecimal identifier"),
            Self::UnexpectedEof => f.write_str("unexpected end of binary input"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "payload length {len} exceeds maximum allowed {max}")
            }
            Self::MaxDepthExceeded { max } => {
                write!(f, "binary nesting depth exceeds maximum allowed {max}")
            }
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    f,
                    "unexpected wire tag: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string in binary frame"),
            Self::InvalidBool(b) => write!(f, "invalid boolean byte 0x{b:02x}"),
            Self::TrailingBytes(n) => {
                write!(f, "{n} unexpected trailing byte(s) in canonical frame")
            }
            Self::InvalidIdentifier(name) => {
                write!(f, "invalid SQL schema identifier '{name}'")
            }
            Self::ClockOverflow => f.write_str("hybrid logical clock counter overflow"),
            Self::ClockDriftExceeded {
                remote_ms,
                local_ms,
                max_drift_ms,
            } => write!(
                f,
                "remote clock {remote_ms}ms exceeds local {local_ms}ms by more than {max_drift_ms}ms"
            ),
        }
    }
}

impl std::error::Error for TonicError {}
