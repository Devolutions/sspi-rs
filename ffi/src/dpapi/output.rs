// Output buffers that `DpapiProtectSecretV2` and `DpapiUnprotectSecretV2` hand over to the caller.
//
// `DpapiFree` receives only the buffer pointer, as `LocalFree` does for the Windows functions,
// but the decrypted secret must be wiped before its memory is freed.
// So each buffer is allocated with a hidden header in front of it that records the data length:
//
// | header: data length (`usize`), padded to `HEADER_LEN` bytes | data |
// ^ allocation start                                            ^ pointer returned to the caller
//
// The caller never sees the header, so the exported functions keep their signatures,
// and a caller cannot make the wipe overrun the buffer by passing a wrong length.

use std::ptr::null_mut;
use std::slice::from_raw_parts_mut;

use secrecy::zeroize::Zeroize;

// The header is 16 bytes long, which keeps the data at the alignment of `libc::malloc`, as the callers received before.
const HEADER_LEN: usize = 16;
const _: () = assert!(size_of::<usize>() <= HEADER_LEN);

// Copies `data` into a new output buffer and returns the pointer to hand over to the caller.
// Returns null when the memory cannot be allocated.
pub(super) fn allocate(data: &[u8]) -> *mut u8 {
    let Some(allocation_len) = HEADER_LEN.checked_add(data.len()) else {
        return null_mut();
    };

    // SAFETY: Memory allocation is safe.
    let allocation = unsafe { libc::malloc(allocation_len) }.cast::<u8>();
    if allocation.is_null() {
        return null_mut();
    }

    // SAFETY: `allocation` holds `HEADER_LEN` bytes for the header and is aligned for `usize`, as `malloc` guarantees.
    unsafe { allocation.cast::<usize>().write(data.len()) };
    // SAFETY: `allocation` holds `HEADER_LEN + data.len()` bytes.
    let buf = unsafe { allocation.add(HEADER_LEN) };
    // The data is copied through the raw pointer, because the allocation is uninitialized.
    //
    // SAFETY: `buf` is valid for writes of `data.len()` bytes, and the new allocation cannot overlap `data`.
    unsafe { buf.copy_from_nonoverlapping(data.as_ptr(), data.len()) };

    buf
}

// Wipes and frees an output buffer.
//
// # Safety
//
// `buf` must be a pointer returned by `allocate` that was not freed yet.
pub(super) unsafe fn free(buf: *mut u8) {
    // SAFETY: `allocate` returned `buf` `HEADER_LEN` bytes after the start of its allocation.
    let allocation = unsafe { buf.sub(HEADER_LEN) };
    // SAFETY: `allocate` wrote the data length at the start of the allocation.
    let len = unsafe { allocation.cast::<usize>().read() };

    // SAFETY: `allocate` initialized the `len` bytes at `buf`.
    unsafe { from_raw_parts_mut(buf, len) }.zeroize();

    // SAFETY: `allocation` was returned by `libc::malloc` and is freed once, per the safety preconditions.
    unsafe { libc::free(allocation.cast()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: mutant `free` passes the caller's pointer instead of the allocation start to `libc::free`,
    // or reads the length from the wrong place, which Miri reports as an invalid free or an out-of-bounds access.
    #[test]
    fn output_holds_the_data_and_is_freed() {
        let data = [1, 2, 3, 4, 5];

        let buf = allocate(&data);

        assert!(!buf.is_null());
        // SAFETY: `allocate` returned a buffer of `data.len()` bytes.
        assert_eq!(unsafe { std::slice::from_raw_parts(buf, data.len()) }, data);
        // SAFETY: `buf` was returned by `allocate` and is freed once.
        unsafe { free(buf) };
    }
}
