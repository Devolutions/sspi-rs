use std::ffi::CString;

use super::*;
use crate::winscard::scard_context::SCardReleaseContext;
use crate::winscard::test_utils::{READER_NAME, establish_test_context};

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
#[test]
fn disconnect_frees_card_handle() {
    let context = establish_test_context();
    let handle = connect(context);

    // SAFETY: `handle` is a valid card handle.
    assert_eq!(0, unsafe { SCardDisconnect(handle, LEAVE_CARD) });
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}
