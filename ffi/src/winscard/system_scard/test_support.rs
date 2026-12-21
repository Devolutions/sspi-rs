//! A PC/SC function table for tests that run without an installed pcsc-lite library or a smart card reader.

use std::process::abort;
use std::ptr::null;

use crate::winscard::pcsc_lite::functions::PcscLiteApiFunctionTable;
use crate::winscard::pcsc_lite::{Dword, ScardContext, ScardHandle, ScardStatus};

unsafe extern "system" fn release_context(_: ScardContext) -> ScardStatus {
    0
}

unsafe extern "system" fn disconnect(_: ScardHandle, _: Dword) -> ScardStatus {
    0
}

unsafe extern "system" fn unexpected_call() -> ScardStatus {
    abort()
}

/// Builds a function table that does not need an installed pcsc-lite library.
///
/// Only the functions that `SystemScardContext` and `SystemScard` call on drop succeed.
/// Every other function aborts the process, so a test replaces the ones it expects to be called.
pub(super) fn fake_api() -> PcscLiteApiFunctionTable {
    macro_rules! unexpected {
        () => {{
            #[expect(
                clippy::missing_transmute_annotations,
                reason = "the table field supplies the function type"
            )]
            // SAFETY: Both types are non-null function pointers, and the test never calls the resulting one.
            unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> ScardStatus, _>(unexpected_call)
            }
        }};
    }

    PcscLiteApiFunctionTable {
        SCardEstablishContext: unexpected!(),
        SCardReleaseContext: release_context,
        SCardConnect: unexpected!(),
        SCardReconnect: unexpected!(),
        SCardDisconnect: disconnect,
        SCardBeginTransaction: unexpected!(),
        SCardEndTransaction: unexpected!(),
        SCardStatus: unexpected!(),
        SCardGetStatusChange: unexpected!(),
        SCardControl: unexpected!(),
        SCardGetAttrib: unexpected!(),
        SCardSetAttrib: unexpected!(),
        SCardTransmit: unexpected!(),
        SCardListReaders: unexpected!(),
        SCardListReaderGroups: unexpected!(),
        SCardCancel: unexpected!(),
        SCardIsValidContext: unexpected!(),

        g_rgSCardT0Pci: null(),
        g_rgSCardT1Pci: null(),
        g_rgSCardRawPci: null(),
    }
}
