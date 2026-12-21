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

#[cfg(all(feature = "os-mlock", windows))]
#[allow(unsafe_code)]
mod os_sys {
    use core::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualLock(lp_address: *const c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *const c_void, dw_size: usize) -> i32;
    }

    /// Windows uses 4 KiB pages on every supported architecture.
    pub const fn page_size() -> usize {
        4096
    }

    /// Locks (`on == true`) or unlocks one page, returning `true` on success.
    pub fn set_page_locked(page: usize, size: usize, on: bool) -> bool {
        let addr = core::ptr::with_exposed_provenance::<c_void>(page);
        // SAFETY: `page` is the start of a page overlapping a live heap allocation. Locking or
        // unlocking it changes residency only and never reads or writes the memory.
        unsafe {
            if on {
                VirtualLock(addr, size) != 0
            } else {
                VirtualUnlock(addr, size) != 0
            }
        }
    }
}

#[cfg(all(feature = "os-mlock", unix))]
#[allow(unsafe_code)]
mod os_sys {
    use core::ffi::c_void;

    unsafe extern "C" {
        fn mlock(addr: *const c_void, len: usize) -> i32;
        fn munlock(addr: *const c_void, len: usize) -> i32;
        fn getpagesize() -> i32;
    }

    /// Returns the OS page size, or `0` if it cannot be determined.
    pub fn page_size() -> usize {
        // SAFETY: `getpagesize` has no preconditions.
        usize::try_from(unsafe { getpagesize() }).unwrap_or(0)
    }

    /// Locks (`on == true`) or unlocks one page, returning `true` on success.
    pub fn set_page_locked(page: usize, size: usize, on: bool) -> bool {
        let addr = core::ptr::with_exposed_provenance::<c_void>(page);
        // SAFETY: `page` is the start of a page overlapping a live heap allocation. Locking or
        // unlocking it changes residency only and never reads or writes the memory.
        unsafe {
            if on {
                mlock(addr, size) == 0
            } else {
                munlock(addr, size) == 0
            }
        }
    }
}

/// Per-page reference counts for locked memory.
///
/// `VirtualUnlock` and `munlock` unlock whole pages without counting how often they were locked,
/// so small buffers sharing a page would unlock each other. Each page is instead locked when its
/// first buffer arrives and unlocked only when its last buffer leaves.
#[cfg(any(test, all(feature = "os-mlock", any(windows, unix))))]
mod page_refs {
    use std::collections::BTreeMap;

    /// Returns `(first_page, page_count)` for the pages overlapping `[addr, addr + len)`.
    /// `len` must be non-zero and `page_size` a power of two.
    pub fn span(addr: usize, len: usize, page_size: usize) -> (usize, usize) {
        let mask = !(page_size - 1);
        let first = addr & mask;
        let last = (addr + len - 1) & mask;
        (first, (last - first) / page_size + 1)
    }

    /// Takes a reference on each page, locking pages that had none through `set_locked`.
    /// If a lock fails, every reference taken by this call is released and `false` is returned.
    pub fn acquire(
        counts: &mut BTreeMap<usize, usize>,
        (first, n): (usize, usize),
        page_size: usize,
        mut set_locked: impl FnMut(usize, bool) -> bool,
    ) -> bool {
        for i in 0..n {
            let page = first + i * page_size;
            let count = counts.entry(page).or_insert(0);
            if *count == 0 && !set_locked(page, true) {
                counts.remove(&page);
                release(counts, (first, i), page_size, set_locked);
                return false;
            }
            *count += 1;
        }
        true
    }

    /// Drops one reference on each page, unlocking pages whose count reaches zero.
    pub fn release(
        counts: &mut BTreeMap<usize, usize>,
        (first, n): (usize, usize),
        page_size: usize,
        mut set_locked: impl FnMut(usize, bool) -> bool,
    ) {
        for i in 0..n {
            let page = first + i * page_size;
            if let Some(count) = counts.get_mut(&page) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&page);
                    let _ = set_locked(page, false);
                }
            }
        }
    }
}

#[cfg(all(feature = "os-mlock", any(windows, unix)))]
mod os_lock {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};

    use super::{os_sys, page_refs};

    static LOCKED_PAGES: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

    pub fn try_lock(ptr: *const u8, len: usize) -> bool {
        let size = os_sys::page_size();
        if len == 0 || !size.is_power_of_two() {
            return false;
        }
        let span = page_refs::span(ptr.expose_provenance(), len, size);
        let mut pages = LOCKED_PAGES.lock().unwrap_or_else(PoisonError::into_inner);
        page_refs::acquire(&mut pages, span, size, |page, on| {
            os_sys::set_page_locked(page, size, on)
        })
    }

    pub fn unlock(ptr: *const u8, len: usize) {
        let size = os_sys::page_size();
        if len == 0 || !size.is_power_of_two() {
            return;
        }
        let span = page_refs::span(ptr.expose_provenance(), len, size);
        let mut pages = LOCKED_PAGES.lock().unwrap_or_else(PoisonError::into_inner);
        page_refs::release(&mut pages, span, size, |page, on| {
            os_sys::set_page_locked(page, size, on)
        });
    }
}

#[cfg(not(all(feature = "os-mlock", any(windows, unix))))]
mod os_lock {
    pub const fn try_lock(_ptr: *const u8, _len: usize) -> bool {
        false
    }

    pub const fn unlock(_ptr: *const u8, _len: usize) {}
}

/// Owned byte buffer for cryptographic keys and sensitive material.
///
/// Guarantees:
/// * Memory is overwritten with zeroes via volatile writes on `Drop`.
/// * `Debug` and `Display` always emit `[REDACTED]` to prevent accidental log leaks.
/// * Equality uses constant-time comparison (`ct_eq`).
/// * When compiled with the `os-mlock` feature on Windows or Unix, pins underlying RAM pages
///   with `VirtualLock` / `mlock` (unlocked strictly *after* zeroization on drop). Pages shared
///   with other live `SecretBytes` stay locked until the last of them is dropped.
pub struct SecretBytes {
    inner: Box<[u8]>,
    locked: bool,
}

impl SecretBytes {
    /// Wraps an owned `Vec<u8>` as a zeroizing secret buffer.
    ///
    /// Any spare capacity in the source `Vec` is not carried into the boxed slice.
    pub fn from_vec(mut data: Vec<u8>) -> Self {
        let inner = data.as_slice().to_vec().into_boxed_slice();
        zeroize_slice(&mut data);
        let locked = os_lock::try_lock(inner.as_ptr(), inner.len());
        Self { inner, locked }
    }

    /// Allocates a zero-initialized secret buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        let inner = vec![0u8; len].into_boxed_slice();
        let locked = os_lock::try_lock(inner.as_ptr(), inner.len());
        Self { inner, locked }
    }

    /// Returns `true` if every backing page is pinned in RAM by the OS (`os-mlock`). Stays
    /// accurate when other buffers sharing a page are dropped; `false` when locking failed (for
    /// example once the process's lock quota is exhausted) or the feature is off.
    pub const fn is_memory_locked(&self) -> bool {
        self.locked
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
        if self.locked {
            os_lock::unlock(self.inner.as_ptr(), self.inner.len());
            self.locked = false;
        }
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

    #[test]
    fn shared_pages_unlock_only_after_last_release() {
        use std::collections::{BTreeMap, BTreeSet};

        const PAGE: usize = 0x1000;
        let mut counts = BTreeMap::new();
        // Simulated OS lock state; locking an already locked page or unlocking an unlocked one
        // reports failure, as a non-counting OS would make that state wrong.
        let mut os = BTreeSet::new();
        let mut set = |page: usize, on: bool| {
            if on {
                os.insert(page)
            } else {
                os.remove(&page)
            }
        };

        let a = page_refs::span(0x1010, 32, PAGE);
        let b = page_refs::span(0x1ff0, 32, PAGE);
        assert_eq!(a, (0x1000, 1));
        assert_eq!(b, (0x1000, 2));
        assert!(page_refs::acquire(&mut counts, a, PAGE, &mut set));
        assert!(page_refs::acquire(&mut counts, b, PAGE, &mut set));

        // Releasing `a` keeps the page it shares with `b` locked.
        page_refs::release(&mut counts, a, PAGE, &mut set);
        assert_eq!(counts.get(&0x1000), Some(&1));
        assert_eq!(counts.get(&0x2000), Some(&1));

        page_refs::release(&mut counts, b, PAGE, &mut set);
        assert_eq!(counts.len(), 0);
        drop(set);
        assert_eq!(os.len(), 0);
    }

    #[test]
    fn failed_page_lock_rolls_back_earlier_pages() {
        use std::collections::BTreeMap;

        const PAGE: usize = 0x1000;
        let mut counts = BTreeMap::new();
        let mut unlocked = Vec::new();
        let span = page_refs::span(0x1000, 3 * PAGE, PAGE);
        let ok = page_refs::acquire(&mut counts, span, PAGE, |page, on| {
            if !on {
                unlocked.push(page);
            }
            !(on && page == 0x3000)
        });
        assert!(!ok);
        assert_eq!(counts.len(), 0);
        assert_eq!(unlocked, vec![0x1000, 0x2000]);
    }

    #[cfg(all(feature = "os-mlock", windows))]
    #[test]
    fn os_mlock_pins_secret_pages_on_windows() {
        let secret = SecretBytes::from_vec(vec![0x5a_u8; 32]);
        assert!(secret.is_memory_locked());
        drop(secret);
    }
}
