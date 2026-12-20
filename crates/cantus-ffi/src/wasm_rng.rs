//! WebAssembly (`wasm32-unknown-unknown`) host CSPRNG bridge and linear-memory allocator.
//!
//! Avoids external `wasm-bindgen` / `js-sys` bloat by importing one tiny host function
//! (`env.cantus_host_random`) backed by Node/Browser `crypto.getRandomValues`.

#![cfg(target_arch = "wasm32")]
#![allow(unsafe_code)]

use core::alloc::Layout;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// Fills `len` bytes at `dest` with cryptographically secure randomness from the JS host.
    /// Returns `0` on success, non-zero on failure.
    fn cantus_host_random(dest: *mut u8, len: usize) -> u32;
}

/// Custom `getrandom` 0.4 backend hook wired via `.cargo/config.toml` (`getrandom_backend="custom"`).
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    if dest.is_null() {
        return Err(getrandom::Error::UNEXPECTED);
    }
    // SAFETY: Caller (`getrandom`) guarantees `dest` points to `len` writable bytes.
    let code = unsafe { cantus_host_random(dest, len) };
    if code == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::UNEXPECTED)
    }
}

/// Allocates `size` bytes (8-byte aligned) in WASM linear memory for JS host input/output staging.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_wasm_alloc(size: usize) -> *mut u8 {
    let alloc_size = size.max(1);
    let Ok(layout) = Layout::from_size_align(alloc_size, 8) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `alloc_size >= 1` and alignment `8` is a valid non-zero power of two.
    unsafe { std::alloc::alloc_zeroed(layout) }
}

fn dealloc_inner(ptr: *mut u8, size: usize) {
    if ptr.is_null() {
        return;
    }
    let alloc_size = size.max(1);
    let Ok(layout) = Layout::from_size_align(alloc_size, 8) else {
        return;
    };
    // SAFETY: Caller guarantees `ptr` came from `cantus_wasm_alloc(size)`.
    unsafe {
        let slice = core::slice::from_raw_parts_mut(ptr, alloc_size);
        cantus_tonic::secret::zeroize_slice(slice);
        std::alloc::dealloc(ptr, layout);
    }
}

/// Zeroizes and frees memory previously allocated via [`cantus_wasm_alloc`].
#[unsafe(no_mangle)]
pub extern "C" fn cantus_wasm_dealloc(ptr: *mut u8, size: usize) {
    dealloc_inner(ptr, size);
}
