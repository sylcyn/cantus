//! Hardened secret byte storage with volatile zeroization on drop and constant-time equality.

use core::fmt;
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// Constant-time comparison of two byte slices.
///
/// Returns `true` if and only if both slices have identical length and contents.
/// Length comparison is non-secret; content comparison scans every byte without
/// short-circuiting.
pub fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= black_box(a) ^ black_box(b);
    }
    black_box(diff) == 0
}

/// Wipes a mutable byte slice using volatile writes followed by a compiler fence
/// so dead-store elimination cannot remove the wipe.
#[allow(unsafe_code)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed pointer to `u8`.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Owned byte buffer for cryptographic keys and sensitive material.
///
/// Guarantees:
/// * Memory is overwritten with zeroes via volatile writes on `Drop`.
/// * `Debug` and `Display` always emit `[REDACTED]` to prevent accidental log leaks.
/// * Equality uses constant-time comparison (`ct_eq`).
pub struct SecretBytes {
    inner: Box<[u8]>,
}

impl SecretBytes {
    /// Wraps an owned `Vec<u8>` as a zeroizing secret buffer.
    ///
    /// Any spare capacity in the source `Vec` is not carried into the boxed slice.
    pub fn from_vec(mut data: Vec<u8>) -> Self {
        let inner = data.as_slice().to_vec().into_boxed_slice();
        zeroize_slice(&mut data);
        Self { inner }
    }

    /// Allocates a zero-initialized secret buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        Self {
            inner: vec![0u8; len].into_boxed_slice(),
        }
    }

    /// Exposes the secret bytes for tightly scoped cryptographic operations.
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Exposes mutable access to the underlying secret bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.inner
    }

    /// Returns the number of bytes stored.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the buffer contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.inner);
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.inner, &other.inner)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_debug_and_display() {
        let secret = SecretBytes::from_vec(b"super-secret-key".to_vec());
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
    }

    #[test]
    fn constant_time_equality_works() {
        let a = SecretBytes::from_vec(vec![1, 2, 3, 4]);
        let b = SecretBytes::from_vec(vec![1, 2, 3, 4]);
        let c = SecretBytes::from_vec(vec![1, 2, 3, 5]);
        let d = SecretBytes::from_vec(vec![1, 2, 3]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn zeroize_slice_clears_buffer() {
        let mut buf = [0xaa_u8; 32];
        zeroize_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }
}
