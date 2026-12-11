//! Minimal strict reader/writer for the bincode-1.x *fixint, little-endian* layout.
//!
//! * integers: fixed width, little-endian
//! * `String` / `Vec<u8>`: `u64` LE length prefix followed by the bytes
//! * `[u8; N]`: raw bytes, no prefix
//!
//! This is byte-identical to `bincode::serialize` for the types used by witan's
//! `GossipEnvelope` and by `SecureFrame`, but decoding is *strict*: length prefixes are
//! checked against a per-field limit **and** the remaining input before anything is
//! allocated, and the caller must call [`Reader::finish`] so trailing bytes are rejected
//! (bincode's own `deserialize` silently accepts them, which would make the encoding
//! malleable).

use crate::secure::error::DecodeError;

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.buf.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, DecodeError> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(a))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    /// Length-prefixed byte string with an explicit upper bound.
    pub(crate) fn bytes(&mut self, max: usize) -> Result<&'a [u8], DecodeError> {
        let len = self.u64()?;
        let len = usize::try_from(len).map_err(|_| DecodeError::LengthOutOfRange)?;
        if len > max || len > self.buf.len() {
            return Err(DecodeError::LengthOutOfRange);
        }
        self.take(len)
    }

    pub(crate) fn string(&mut self, max: usize) -> Result<String, DecodeError> {
        let b = self.bytes(max)?;
        core::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8)
    }

    /// Reject trailing bytes (canonical encoding).
    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u64(out, b.len() as u64);
    out.extend_from_slice(b);
}
