//! Strongly-typed 128-bit domain identifiers for the Cantus hierarchy.

use core::fmt;

use crate::error::TonicError;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn encode_hex_16(bytes: &[u8; 16], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut out = [0u8; 32];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_LOWER[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX_LOWER[usize::from(b & 0x0f)];
    }
    if let Ok(s) = core::str::from_utf8(&out) {
        f.write_str(s)
    } else {
        Err(fmt::Error)
    }
}

fn hex_nibble(b: u8) -> Result<u8, TonicError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TonicError::InvalidHex),
    }
}

fn decode_hex_16(input: &str) -> Result<[u8; 16], TonicError> {
    let bytes = input.as_bytes();
    if bytes.len() != 32 {
        return Err(TonicError::InvalidHex);
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

macro_rules! define_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Creates an identifier from raw 16-byte representation.
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// Returns the raw 16-byte representation.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            /// Parses a 32-character hexadecimal string into this identifier.
            pub fn from_hex(hex: &str) -> Result<Self, TonicError> {
                decode_hex_16(hex).map(Self)
            }

            /// Returns `true` if all 16 bytes are zero.
            pub const fn is_nil(&self) -> bool {
                u128::from_be_bytes(self.0) == 0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                encode_hex_16(&self.0, f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "("))?;
                encode_hex_16(&self.0, f)?;
                f.write_str(")")
            }
        }
    };
}

define_id!(
    OpusId,
    "Opaque 128-bit identifier for an `Opus` (organization)."
);
define_id!(
    OctaveId,
    "Opaque 128-bit identifier for an `Octave` (tenant / location)."
);
define_id!(
    GroupId,
    "Opaque 128-bit identifier for a `Group` within an `Opus`/`Octave`."
);
define_id!(UserId, "Opaque 128-bit identifier for a `User`.");
define_id!(DeviceId, "Opaque 128-bit identifier for a client `Device`.");
define_id!(
    RecordId,
    "Opaque 128-bit identifier for an encrypted `Record`."
);
define_id!(
    TraceId,
    "Opaque 128-bit identifier correlating audit events across a logical job, request, or session."
);
define_id!(
    SpanId,
    "Opaque 128-bit identifier for a single unit of work (span) within a correlated trace."
);

impl OpusId {
    /// Deterministic identifier used for implicit single-`Opus` deployments.
    pub const DEFAULT: Self = Self([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);
}

impl OctaveId {
    /// Deterministic identifier used for implicit single-`Octave` deployments.
    pub const DEFAULT: Self = Self([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() -> Result<(), TonicError> {
        let raw = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let id = OpusId::from_bytes(raw);
        let hex = id.to_string();
        assert_eq!(hex, "0123456789abcdeffedcba9876543210");
        assert_eq!(OpusId::from_hex(&hex)?, id);
        assert_eq!(OpusId::from_hex(&hex.to_uppercase())?, id);
        Ok(())
    }

    #[test]
    fn rejects_invalid_hex() {
        assert_eq!(UserId::from_hex("short"), Err(TonicError::InvalidHex));
        assert_eq!(
            UserId::from_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            Err(TonicError::InvalidHex)
        );
    }

    #[test]
    fn default_ids_are_non_nil() {
        assert!(!OpusId::DEFAULT.is_nil());
        assert!(!OctaveId::DEFAULT.is_nil());
        assert!(RecordId::from_bytes([0u8; 16]).is_nil());
        let trace = TraceId::from_bytes([0xaa; 16]);
        let span = SpanId::from_bytes([0xbb; 16]);
        assert!(!trace.is_nil());
        assert!(!span.is_nil());
        assert_eq!(TraceId::from_hex(&trace.to_string()), Ok(trace));
        assert_eq!(SpanId::from_hex(&span.to_string()), Ok(span));
    }
}
