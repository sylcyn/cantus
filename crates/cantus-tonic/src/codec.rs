//! Deterministic canonical binary wire codec for signing, hashing, and FFI framing.
//!
//! All integers are encoded in big-endian byte order with explicit type tags and
//! bounded lengths so every value maps to a single unambiguous byte sequence.

use crate::error::TonicError;
use crate::hlc::{HLC_ENCODED_LEN, Hlc};

/// Default maximum byte length permitted for a single variable-length field (16 MiB).
pub const DEFAULT_MAX_FIELD_LEN: usize = 16 * 1024 * 1024;

/// Default maximum nesting depth for structured frames.
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Canonical wire type tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Tag {
    /// Boolean (`0x00` or `0x01`).
    Bool = 0x01,
    /// Unsigned 8-bit integer.
    U8 = 0x02,
    /// Unsigned 16-bit big-endian integer.
    U16 = 0x03,
    /// Unsigned 32-bit big-endian integer.
    U32 = 0x04,
    /// Unsigned 64-bit big-endian integer.
    U64 = 0x05,
    /// Length-prefixed (`u32`) raw byte slice.
    Bytes = 0x06,
    /// Length-prefixed (`u32`) UTF-8 string.
    Str = 0x07,
    /// Fixed 16-byte domain identifier.
    Id16 = 0x08,
    /// Fixed 28-byte Hybrid Logical Clock.
    Hlc = 0x09,
    /// Length-prefixed (`u32` item count) sequence header.
    Array = 0x0a,
}

/// Deterministic canonical binary encoder.
#[derive(Debug, Default)]
pub struct WireEncoder {
    buf: Vec<u8>,
}

impl WireEncoder {
    /// Creates an empty encoder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an encoder with pre-allocated capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Encodes a boolean value.
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(Tag::Bool as u8);
        self.buf.push(u8::from(value));
    }

    /// Encodes a `u8`.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(Tag::U8 as u8);
        self.buf.push(value);
    }

    /// Encodes a big-endian `u16`.
    pub fn write_u16(&mut self, value: u16) {
        self.buf.push(Tag::U16 as u8);
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Encodes a big-endian `u32`.
    pub fn write_u32(&mut self, value: u32) {
        self.buf.push(Tag::U32 as u8);
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Encodes a big-endian `u64`.
    pub fn write_u64(&mut self, value: u64) {
        self.buf.push(Tag::U64 as u8);
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Encodes a length-prefixed byte slice.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), TonicError> {
        let len = u32::try_from(bytes.len()).map_err(|_| TonicError::PayloadTooLarge {
            len: bytes.len(),
            max: DEFAULT_MAX_FIELD_LEN,
        })?;
        if bytes.len() > DEFAULT_MAX_FIELD_LEN {
            return Err(TonicError::PayloadTooLarge {
                len: bytes.len(),
                max: DEFAULT_MAX_FIELD_LEN,
            });
        }
        self.buf.push(Tag::Bytes as u8);
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Encodes a length-prefixed UTF-8 string.
    pub fn write_str(&mut self, s: &str) -> Result<(), TonicError> {
        let raw = s.as_bytes();
        let len = u32::try_from(raw.len()).map_err(|_| TonicError::PayloadTooLarge {
            len: raw.len(),
            max: DEFAULT_MAX_FIELD_LEN,
        })?;
        if raw.len() > DEFAULT_MAX_FIELD_LEN {
            return Err(TonicError::PayloadTooLarge {
                len: raw.len(),
                max: DEFAULT_MAX_FIELD_LEN,
            });
        }
        self.buf.push(Tag::Str as u8);
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(raw);
        Ok(())
    }

    /// Encodes a fixed 16-byte domain identifier.
    pub fn write_id16(&mut self, id: &[u8; 16]) {
        self.buf.push(Tag::Id16 as u8);
        self.buf.extend_from_slice(id);
    }

    /// Encodes a canonical 28-byte Hybrid Logical Clock.
    pub fn write_hlc(&mut self, hlc: &Hlc) {
        self.buf.push(Tag::Hlc as u8);
        self.buf.extend_from_slice(&hlc.to_bytes());
    }

    /// Encodes an array header specifying `count` subsequent elements.
    pub fn write_array_header(&mut self, count: u32) {
        self.buf.push(Tag::Array as u8);
        self.buf.extend_from_slice(&count.to_be_bytes());
    }

    /// Consumes the encoder and returns the canonical encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Deterministic canonical binary decoder with strict bounds and depth enforcement.
#[derive(Debug)]
pub struct WireDecoder<'a> {
    input: &'a [u8],
    pos: usize,
    max_field_len: usize,
    max_depth: usize,
    depth: usize,
}

impl<'a> WireDecoder<'a> {
    /// Creates a decoder using default safety limits.
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            max_field_len: DEFAULT_MAX_FIELD_LEN,
            max_depth: DEFAULT_MAX_DEPTH,
            depth: 0,
        }
    }

    /// Configures tighter maximum field length and nesting depth limits.
    #[must_use]
    pub const fn with_limits(mut self, max_field_len: usize, max_depth: usize) -> Self {
        self.max_field_len = max_field_len;
        self.max_depth = max_depth;
        self
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], TonicError> {
        let end = self.pos.checked_add(n).ok_or(TonicError::UnexpectedEof)?;
        if end > self.input.len() {
            return Err(TonicError::UnexpectedEof);
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn expect_tag(&mut self, expected: Tag) -> Result<(), TonicError> {
        let actual = self.take(1)?[0];
        if actual != expected as u8 {
            return Err(TonicError::UnexpectedTag {
                expected: expected as u8,
                actual,
            });
        }
        Ok(())
    }

    fn read_len_u32(&mut self) -> Result<usize, TonicError> {
        let raw = self.take(4)?;
        let len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if len > self.max_field_len {
            return Err(TonicError::PayloadTooLarge {
                len,
                max: self.max_field_len,
            });
        }
        Ok(len)
    }

    /// Reads a tagged boolean.
    pub fn read_bool(&mut self) -> Result<bool, TonicError> {
        self.expect_tag(Tag::Bool)?;
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(TonicError::InvalidBool(b)),
        }
    }

    /// Reads a tagged `u8`.
    pub fn read_u8(&mut self) -> Result<u8, TonicError> {
        self.expect_tag(Tag::U8)?;
        Ok(self.take(1)?[0])
    }

    /// Reads a tagged big-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, TonicError> {
        self.expect_tag(Tag::U16)?;
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a tagged big-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, TonicError> {
        self.expect_tag(Tag::U32)?;
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a tagged big-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, TonicError> {
        self.expect_tag(Tag::U64)?;
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a tagged length-prefixed byte slice without copying.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], TonicError> {
        self.expect_tag(Tag::Bytes)?;
        let len = self.read_len_u32()?;
        self.take(len)
    }

    /// Reads a tagged UTF-8 string slice without copying.
    pub fn read_str(&mut self) -> Result<&'a str, TonicError> {
        self.expect_tag(Tag::Str)?;
        let len = self.read_len_u32()?;
        let raw = self.take(len)?;
        core::str::from_utf8(raw).map_err(|_| TonicError::InvalidUtf8)
    }

    /// Reads a tagged 16-byte domain identifier.
    pub fn read_id16(&mut self) -> Result<[u8; 16], TonicError> {
        self.expect_tag(Tag::Id16)?;
        let raw = self.take(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(raw);
        Ok(out)
    }

    /// Reads a tagged 28-byte Hybrid Logical Clock.
    pub fn read_hlc(&mut self) -> Result<Hlc, TonicError> {
        self.expect_tag(Tag::Hlc)?;
        let raw = self.take(HLC_ENCODED_LEN)?;
        let mut arr = [0u8; HLC_ENCODED_LEN];
        arr.copy_from_slice(raw);
        Ok(Hlc::from_bytes(&arr))
    }

    /// Returns the number of unread bytes remaining in the decoder buffer.
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// Reads an array header, enforces the nesting depth limit, and rejects counts exceeding
    /// the remaining input byte length (preventing attacker-driven `Vec::with_capacity` OOM).
    pub fn enter_array(&mut self) -> Result<u32, TonicError> {
        if self.depth >= self.max_depth {
            return Err(TonicError::MaxDepthExceeded {
                max: self.max_depth,
            });
        }
        self.expect_tag(Tag::Array)?;
        let b = self.take(4)?;
        let count = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        if (count as usize) > self.remaining() {
            return Err(TonicError::UnexpectedEof);
        }
        self.depth += 1;
        Ok(count)
    }

    /// Marks exit from a previously entered array scope.
    pub fn exit_array(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Verifies that all input bytes have been consumed (strict canonical check).
    pub fn finish(self) -> Result<(), TonicError> {
        let remaining = self.input.len().saturating_sub(self.pos);
        if remaining != 0 {
            return Err(TonicError::TrailingBytes(remaining));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{DeviceId, OpusId};

    #[test]
    fn canonical_roundtrip() -> Result<(), TonicError> {
        let opus = OpusId::DEFAULT;
        let hlc = Hlc::new(1_765_800_000_000, DeviceId::from_bytes([9u8; 16]));

        let mut enc = WireEncoder::new();
        enc.write_bool(true);
        enc.write_u8(0x01);
        enc.write_u16(0x0203);
        enc.write_u32(42);
        enc.write_u64(999_999);
        enc.write_bytes(b"fermata")?;
        enc.write_str("octave-home")?;
        enc.write_id16(opus.as_bytes());
        enc.write_hlc(&hlc);
        enc.write_array_header(2);
        enc.write_u8(10);
        enc.write_u8(20);
        let bytes = enc.finish();

        let mut dec = WireDecoder::new(&bytes);
        assert!(dec.read_bool()?);
        assert_eq!(dec.read_u8()?, 0x01);
        assert_eq!(dec.read_u16()?, 0x0203);
        assert_eq!(dec.read_u32()?, 42);
        assert_eq!(dec.read_u64()?, 999_999);
        assert_eq!(dec.read_bytes()?, b"fermata");
        assert_eq!(dec.read_str()?, "octave-home");
        assert_eq!(OpusId::from_bytes(dec.read_id16()?), opus);
        assert_eq!(dec.read_hlc()?, hlc);
        let count = dec.enter_array()?;
        assert_eq!(count, 2);
        assert_eq!(dec.read_u8()?, 10);
        assert_eq!(dec.read_u8()?, 20);
        dec.exit_array();
        dec.finish()?;
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_and_depth_bombs() -> Result<(), TonicError> {
        let mut enc = WireEncoder::new();
        enc.write_u8(7);
        let mut bytes = enc.finish();
        bytes.push(0xff);

        let mut dec = WireDecoder::new(&bytes);
        assert_eq!(dec.read_u8()?, 7);
        assert_eq!(dec.finish(), Err(TonicError::TrailingBytes(1)));

        let mut nested = WireEncoder::new();
        nested.write_array_header(1);
        nested.write_array_header(0);
        let nested_bytes = nested.finish();
        let mut depth_dec = WireDecoder::new(&nested_bytes).with_limits(1024, 1);
        assert_eq!(depth_dec.enter_array()?, 1);
        assert_eq!(
            depth_dec.enter_array(),
            Err(TonicError::MaxDepthExceeded { max: 1 })
        );
        Ok(())
    }

    #[test]
    fn rejects_array_count_exceeding_remaining_bytes() {
        let mut crafted = WireEncoder::new();
        crafted.write_array_header(u32::MAX);
        let bytes = crafted.finish();
        assert_eq!(bytes.len(), 5);

        let mut dec = WireDecoder::new(&bytes);
        assert_eq!(dec.enter_array(), Err(TonicError::UnexpectedEof));
    }
}
