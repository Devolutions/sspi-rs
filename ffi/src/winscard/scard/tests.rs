use std::ffi::CString;

use winscard::winscard::State;

use super::*;
use crate::winscard::buf_alloc::SCARD_AUTOALLOCATE;
use crate::winscard::scard_context::{SCardFreeMemory, SCardReleaseContext};
use crate::winscard::test_utils::{ATR, READER_NAME, establish_test_context};

/// `SCARD_SHARE_SHARED`.
const SHARE_SHARED: u32 = 2;
/// `SCARD_PROTOCOL_T1`.
const PROTOCOL_T1: u32 = 2;
/// `SCARD_LEAVE_CARD`.
const LEAVE_CARD: u32 = 0;

/// Connects to the smart card of `context` and returns the card handle.
fn connect(context: ScardContext) -> ScardHandle {
    let reader = CString::new(READER_NAME).unwrap();
    let mut handle = 0;
    let mut active_protocol = 0;

    // SAFETY: `context` is a valid context handle, and all pointers point to valid local variables.
    let status = unsafe {
        SCardConnectA(
            context,
            reader.as_ptr().cast(),
            SHARE_SHARED,
            PROTOCOL_T1,
            &mut handle,
            &mut active_protocol,
        )
    };
    assert_eq!(0, status);

    handle
}

/// Under Miri, this test fails with a memory leak if `SCardDisconnect` does not free the card handle,
/// and with a double free if `SCardReleaseContext` frees it again.
// oracle: spec Microsoft Learn winscard.h §SCardReleaseContext function: releasing a context frees the card handles
// that are still open under it, so a disconnected handle is not freed again.
#[test]
fn disconnect_frees_card_handle() {
    let context = establish_test_context();
    let handle = connect(context);

    // SAFETY: `handle` is a valid card handle.
    assert_eq!(0, unsafe { SCardDisconnect(handle, LEAVE_CARD) });
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

/// Returns the number of buffers allocated in `context` and not yet freed.
fn allocation_count(context: ScardContext) -> usize {
    // SAFETY: `context` is a valid context handle.
    unsafe { raw_scard_context_handle_to_scard_context_handle(context) }
        .unwrap()
        .allocation_count()
}

/// The caller frees an auto-allocated buffer only on success, so a failed call must not leave one behind.
#[test]
fn status_a_with_too_small_atr_buffer_keeps_no_reader_allocation() {
    let context = establish_test_context();
    let handle = connect(context);
    let mut readers: *mut u8 = ptr::null_mut();
    let mut readers_len = SCARD_AUTOALLOCATE;
    let (mut state, mut protocol) = (0, 0);
    let mut atr = [0_u8; 1];
    let mut atr_len = 1;

    // SAFETY: `handle` is a valid card handle, and all pointers point to valid local variables.
    let status = unsafe {
        SCardStatusA(
            handle,
            ptr::from_mut(&mut readers).cast(),
            &mut readers_len,
            &mut state,
            &mut protocol,
            atr.as_mut_ptr(),
            &mut atr_len,
        )
    };

    // oracle: spec Microsoft Learn winscard.h §SCardStatusA function: an ATR buffer too small for the ATR fails
    // the call.
    assert_eq!(u32::from(ErrorKind::InsufficientBuffer), status);
    // oracle: mutant SCardStatus keeps the auto-allocated reader names in the context when the ATR copy fails.
    assert_eq!(0, allocation_count(context));
    // SAFETY: `handle` is a valid card handle.
    assert_eq!(0, unsafe { SCardDisconnect(handle, LEAVE_CARD) });
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

/// The caller frees an auto-allocated buffer only on success, so a failed call must not leave one behind.
#[test]
fn status_w_with_too_small_atr_buffer_keeps_no_reader_allocation() {
    let context = establish_test_context();
    let handle = connect(context);
    let mut readers: *mut u16 = ptr::null_mut();
    let mut readers_len = SCARD_AUTOALLOCATE;
    let (mut state, mut protocol) = (0, 0);
    let mut atr = [0_u8; 1];
    let mut atr_len = 1;

    // SAFETY: `handle` is a valid card handle, and all pointers point to valid local variables.
    let status = unsafe {
        SCardStatusW(
            handle,
            ptr::from_mut(&mut readers).cast(),
            &mut readers_len,
            &mut state,
            &mut protocol,
            atr.as_mut_ptr(),
            &mut atr_len,
        )
    };

    // oracle: spec Microsoft Learn winscard.h §SCardStatusA function: an ATR buffer too small for the ATR fails
    // the call.
    assert_eq!(u32::from(ErrorKind::InsufficientBuffer), status);
    // oracle: mutant SCardStatus keeps the auto-allocated reader names in the context when the ATR copy fails.
    assert_eq!(0, allocation_count(context));
    // SAFETY: `handle` is a valid card handle.
    assert_eq!(0, unsafe { SCardDisconnect(handle, LEAVE_CARD) });
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

/// Auto-allocated reader names stay allocated in the context for the caller to free.
///
/// Also run it under [Miri](https://github.com/rust-lang/miri) with `MIRIFLAGS=-Zmiri-recursive-validation`,
/// which rejects references to the uninitialized allocation.
// oracle: spec Microsoft Learn winscard.h §SCardStatusA function: with `SCARD_AUTOALLOCATE`, `mszReaderNames` receives
// the allocated reader names, which the caller frees with `SCardFreeMemory`.
#[test]
fn status_a_hands_auto_allocated_readers_to_caller() {
    let context = establish_test_context();
    let handle = connect(context);
    let mut readers: *mut u8 = ptr::null_mut();
    let mut readers_len = SCARD_AUTOALLOCATE;
    let (mut state, mut protocol) = (0, 0);
    let mut atr = [0_u8; 33];
    let mut atr_len = 33;

    // SAFETY: `handle` is a valid card handle, and all pointers point to valid local variables.
    let status = unsafe {
        SCardStatusA(
            handle,
            ptr::from_mut(&mut readers).cast(),
            &mut readers_len,
            &mut state,
            &mut protocol,
            atr.as_mut_ptr(),
            &mut atr_len,
        )
    };

    assert_eq!(0, status);
    assert_eq!(u32::from(State::Specific), state);
    assert_eq!(ATR, atr[..3]);
    // SAFETY: `SCardStatusA` allocated `readers_len` bytes at `readers`.
    let readers_names = unsafe { from_raw_parts(readers, readers_len.try_into().unwrap()) };
    assert_eq!([READER_NAME.as_bytes(), b"\0\0"].concat(), readers_names);
    // SAFETY: `readers` was allocated in `context`.
    assert_eq!(0, unsafe { SCardFreeMemory(context, readers.cast()) });
    // SAFETY: `handle` is a valid card handle.
    assert_eq!(0, unsafe { SCardDisconnect(handle, LEAVE_CARD) });
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}
