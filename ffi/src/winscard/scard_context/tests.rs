use std::ptr::{null, null_mut};

use super::*;
use crate::winscard::test_utils::{CARD_NAME, establish_test_context};

/// Returns the length of the ATR that [atr_from_ptr] reads from the start of `buf`.
fn atr_len(buf: &[u8]) -> WinScardResult<usize> {
    // SAFETY: `buf` is a valid buffer. Under Miri, reading past its end fails the test.
    unsafe { atr_from_ptr(buf.as_ptr()) }.map(<[u8]>::len)
}

// oracle: reference YubiKey 5 ATR capture: TA1 TB1 TC1 TD1(T=1) TD2(T=1) TA3 TB3, 13 historical bytes, and TCK.
#[test]
fn atr_len_of_yubikey_atr_includes_interface_bytes_and_tck() {
    let atr = [
        0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21, 0xC0, 0x57, 0x59, 0x75, 0x62,
        0x69, 0x4B, 0x65, 0x79, 0x40,
    ];

    assert_eq!(23, atr_len(&atr).unwrap());
}

// oracle: spec ISO/IEC 7816-3 §8.2: TCK is absent when only T=0 is indicated, which is implied without TD1.
#[test]
fn atr_len_of_t0_atr_excludes_tck() {
    // Schlumberger Multiflex 3k: no interface bytes and 2 historical bytes.
    let atr = [0x3B, 0x02, 0x14, 0x50];

    assert_eq!(4, atr_len(&atr).unwrap());
}

// oracle: spec ISO/IEC 7816-3 §8.2: TCK is present when any protocol other than T=0 is indicated.
#[test]
fn atr_len_of_t0_then_t1_atr_includes_tck() {
    // PC/SC ATR of a contactless ISO/IEC 14443-4 card without historical bytes: TD1(T=0) TD2(T=1) and TCK.
    let atr = [0x3B, 0x80, 0x80, 0x01, 0x01];

    assert_eq!(5, atr_len(&atr).unwrap());
}

// oracle: spec ISO/IEC 7816-3 §8.2: at most 32 characters follow TS, so an ATR is at most 33 bytes long.
#[test]
fn atr_longer_than_33_bytes_is_rejected() {
    // Four full interface byte groups (16 bytes), 15 historical bytes, and TCK: 34 bytes.
    let mut atr = vec![0x3B, 0xFF];
    for td in [0xF1, 0xF1, 0xF1, 0x01] {
        atr.extend_from_slice(&[0x00, 0x00, 0x00, td]);
    }
    atr.extend_from_slice(&[0x00; 15 + 1]);

    let err = atr_len(&atr).unwrap_err();

    assert_eq!(ErrorKind::InvalidParameter, err.error_kind);
}

/// A TD chain that never ends must be rejected without reading past the maximal ATR length.
// oracle: spec ISO/IEC 7816-3 §8.2: at most 32 characters follow TS, so an ATR is at most 33 bytes long.
#[test]
fn atr_with_endless_interface_bytes_is_rejected_within_33_bytes() {
    // Every TDi announces only TD(i+1).
    let mut atr = [0x80; 33];
    atr[0] = 0x3B;

    let err = atr_len(&atr).unwrap_err();

    assert_eq!(ErrorKind::InvalidParameter, err.error_kind);
}

/// `SCardListCards` used to read 32 bytes of the ATR regardless of its length.
// oracle: mutant SCardListCards reads a fixed number of bytes from `pbAtr` instead of the length of its ATR.
#[test]
fn list_cards_reads_only_the_atr_bytes() {
    let context = establish_test_context();
    // Allocated with its exact length, so that Miri reports any read past it.
    let atr: Box<[u8]> = Box::new([0x3B, 0x02, 0x14, 0x50]);
    let mut cards = [0_u16; 32];
    let mut cards_len_a = 64;
    let mut cards_len_w = 32;

    // SAFETY: `context` is a valid context handle, `atr` is a valid ATR, and `cards` holds `cards_len_a` bytes.
    let status_a = unsafe {
        SCardListCardsA(
            context,
            atr.as_ptr(),
            null(),
            0,
            cards.as_mut_ptr().cast(),
            &mut cards_len_a,
        )
    };
    // SAFETY: `context` is a valid context handle, `atr` is a valid ATR, and `cards` holds `cards_len_w` characters.
    let status_w = unsafe { SCardListCardsW(context, atr.as_ptr(), null(), 0, cards.as_mut_ptr(), &mut cards_len_w) };

    assert_eq!(0, status_a);
    assert_eq!(0, status_w);
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

#[test]
fn list_cards_a_with_null_buffer_returns_required_length() {
    let context = establish_test_context();
    let mut cards_len = 0;

    // SAFETY: `context` is a valid context handle, and a null `mszCards` asks for the length only.
    let status = unsafe { SCardListCardsA(context, null(), null(), 0, null_mut(), &mut cards_len) };

    // oracle: spec Microsoft Learn winscard.h §SCardListCardsA function: a NULL `mszCards` returns the required length
    // and a success code.
    assert_eq!(0, status);
    // The multi-string of the one test card: its name and two terminators.
    assert_eq!(CARD_NAME.len() + 2, usize::try_from(cards_len).unwrap());
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

#[test]
fn list_cards_w_with_null_buffer_returns_required_length() {
    let context = establish_test_context();
    let mut cards_len = 0;

    // SAFETY: `context` is a valid context handle, and a null `mszCards` asks for the length only.
    let status = unsafe { SCardListCardsW(context, null(), null(), 0, null_mut(), &mut cards_len) };

    // oracle: spec Microsoft Learn winscard.h §SCardListCardsW function: a NULL `mszCards` returns the required length
    // in characters and a success code.
    assert_eq!(0, status);
    // The multi-string of the one test card: its name and two terminators.
    assert_eq!(
        CARD_NAME.encode_utf16().count() + 2,
        usize::try_from(cards_len).unwrap()
    );
    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

/// `SCARD_PROVIDER_CSP`, whose test name has no terminator, and `SCARD_PROVIDER_CARD_MODULE`, whose test name has one.
const PROVIDERS: [(u32, &str); 2] = [(2, "Test CSP"), (0x8000_0001, "test.dll")];

#[test]
fn card_type_provider_name_a_is_null_terminated() {
    let context = establish_test_context();
    let card_name = CString::new(CARD_NAME).unwrap();

    for (provider_id, expected) in PROVIDERS {
        let mut provider = [0xFF_u8; 32];
        let mut provider_len = 32;

        // SAFETY: `context` is a valid context handle, `card_name` is a C string, and `provider` holds `provider_len` bytes.
        let status = unsafe {
            SCardGetCardTypeProviderNameA(
                context,
                card_name.as_ptr().cast(),
                provider_id,
                provider.as_mut_ptr(),
                &mut provider_len,
            )
        };

        // oracle: spec Microsoft Learn winscard.h §SCardGetCardTypeProviderNameA function: `pcchProvider` receives the
        // number of characters including the terminating null character.
        assert_eq!(0, status, "provider {provider_id:#x}");
        let expected = [expected.as_bytes(), b"\0"].concat();
        assert_eq!(
            expected.len(),
            usize::try_from(provider_len).unwrap(),
            "provider {provider_id:#x}"
        );
        assert_eq!(&expected[..], &provider[..expected.len()], "provider {provider_id:#x}");
    }

    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

#[test]
fn card_type_provider_name_w_is_null_terminated() {
    let context = establish_test_context();
    let card_name = CARD_NAME.encode_utf16().chain([0]).collect::<Vec<_>>();

    for (provider_id, expected) in PROVIDERS {
        let mut provider = [0xFFFF_u16; 32];
        let mut provider_len = 32;

        // SAFETY: `context` is a valid context handle, `card_name` is a wide C string,
        // and `provider` holds `provider_len` characters.
        let status = unsafe {
            SCardGetCardTypeProviderNameW(
                context,
                card_name.as_ptr(),
                provider_id,
                provider.as_mut_ptr(),
                &mut provider_len,
            )
        };

        // oracle: spec Microsoft Learn winscard.h §SCardGetCardTypeProviderNameW function: `pcchProvider` receives the
        // number of characters including the terminating null character.
        assert_eq!(0, status, "provider {provider_id:#x}");
        let expected = expected.encode_utf16().chain([0]).collect::<Vec<_>>();
        assert_eq!(
            expected.len(),
            usize::try_from(provider_len).unwrap(),
            "provider {provider_id:#x}"
        );
        assert_eq!(&expected[..], &provider[..expected.len()], "provider {provider_id:#x}");
    }

    // SAFETY: `context` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(context) });
}

/// Returns the status of `SCardListReadersA` for `context`.
fn list_readers_status(context: ScardContext) -> u32 {
    let mut readers = [0_u8; 64];
    let mut readers_len = 64;

    // SAFETY: `SCardListReadersA` accepts any `context` value, and `readers` holds `readers_len` bytes.
    unsafe { SCardListReadersA(context, null(), readers.as_mut_ptr().cast(), &mut readers_len) }
}

/// A released context handle stays invalid after a new context is established, so it never reaches another context.
#[test]
fn released_context_handle_is_rejected() {
    let released = establish_test_context();
    // SAFETY: `released` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(released) });
    let live = establish_test_context();

    // SAFETY: `SCardIsValidContext` and `SCardReleaseContext` accept any handle value.
    let (is_valid_status, release_status) = unsafe { (SCardIsValidContext(released), SCardReleaseContext(released)) };
    // oracle: SCardIsValidContext and SCardReleaseContext documentation: an invalid `hContext` returns ERROR_INVALID_HANDLE.
    assert_eq!(
        (ERROR_INVALID_HANDLE, ERROR_INVALID_HANDLE),
        (is_valid_status, release_status)
    );
    // oracle: smart card return values, SCARD_E_INVALID_HANDLE: "The supplied handle was not valid."
    assert_eq!(u32::from(ErrorKind::InvalidHandle), list_readers_status(released));

    // SAFETY: `live` is a valid context handle.
    assert_eq!(0, unsafe { SCardReleaseContext(live) });
}

/// A context handle value that `SCardEstablishContext` never returned must not be dereferenced.
#[test]
fn forged_context_handle_is_rejected() {
    let forged = ScardContext::MAX;

    // oracle: smart card return values, SCARD_E_INVALID_HANDLE: "The supplied handle was not valid."
    assert_eq!(u32::from(ErrorKind::InvalidHandle), list_readers_status(forged));
    // SAFETY: `SCardReleaseContext` accepts any handle value.
    // oracle: SCardReleaseContext documentation: an invalid `hContext` returns ERROR_INVALID_HANDLE.
    assert_eq!(ERROR_INVALID_HANDLE, unsafe { SCardReleaseContext(forged) });
}
