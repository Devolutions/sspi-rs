use super::*;

/// FreeRDP on macOS passes `SCARD_AUTOALLOCATE` output pointers that are not aligned for a pointer store.
#[test]
fn save_out_buf_wide_writes_allocated_pointer_to_unaligned_buffer() {
    let mut data = [0x41, 0x00, 0x00, 0x00];
    let data_ptr = data.as_mut_ptr();
    // Backed by `u64` so that offset 1 is misaligned for both `u16` and pointers.
    let mut storage = [0_u64; 3];
    // SAFETY: Offset 1 stays within `storage`.
    let p_buf = unsafe { storage.as_mut_ptr().cast::<u8>().add(1) };
    let mut cb_buf = SCARD_AUTOALLOCATE;

    // SAFETY: `p_buf` is valid for writes of a pointer, and `cb_buf` is a local variable.
    unsafe { save_out_buf_wide(OutBuffer::Allocated(&mut data), p_buf.cast(), &mut cb_buf) }.unwrap();

    // SAFETY: `save_out_buf_wide` wrote a pointer at `p_buf`.
    let written = unsafe { ptr::read_unaligned(p_buf.cast::<*mut u8>()) };
    assert_eq!(data_ptr, written);
    // oracle: spec Microsoft Learn winscard.h §SCardListReadersW function: the wide functions count the length
    // in characters.
    assert_eq!(2, cb_buf);
}
