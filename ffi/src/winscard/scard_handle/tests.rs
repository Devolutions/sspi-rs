use super::*;

/// `SCARD_IO_REQUEST` followed by the protocol-specific bytes, as the caller lays it out.
#[repr(C)]
struct IoRequestWithPci {
    header: ScardIoRequest,
    pci: [u8; 4],
}

fn io_request() -> IoRequest {
    IoRequest {
        protocol: Protocol::T1,
        pci_info: vec![1, 2, 3, 4],
    }
}

// oracle: spec Microsoft Learn winscard.h §SCARD_IO_REQUEST structure: `cbPciLength` is the length of the header
// (8 bytes) and the protocol control information that follows it.
#[test]
fn io_request_pci_is_copied_after_header() {
    let mut request = IoRequestWithPci {
        header: ScardIoRequest {
            dw_protocol: 0,
            cb_pci_length: 8 + 4,
        },
        pci: [0; 4],
    };

    // SAFETY: `request` holds the header and `cb_pci_length - 8` bytes after it.
    unsafe { copy_io_request_to_scard_io_request(&io_request(), ptr::from_mut(&mut request).cast()) }.unwrap();

    assert_eq!(Protocol::T1.bits(), request.header.dw_protocol);
    assert_eq!(8 + 4, request.header.cb_pci_length);
    assert_eq!([1, 2, 3, 4], request.pci);
}

/// A header-only `cbPciLength` has no room for the PCI bytes, which would otherwise be written past the structure.
// oracle: spec Microsoft Learn winscard.h §SCARD_IO_REQUEST structure: `cbPciLength` is the length of the header
// (8 bytes) and the protocol control information that follows it.
#[test]
fn io_request_without_room_for_pci_is_rejected() {
    let mut request = ScardIoRequest {
        dw_protocol: 0,
        cb_pci_length: 8,
    };

    // SAFETY: `request` holds the header and `cb_pci_length - 8` bytes after it.
    let err = unsafe { copy_io_request_to_scard_io_request(&io_request(), &mut request) }.unwrap_err();

    assert_eq!(ErrorKind::InsufficientBuffer, err.error_kind);
    assert_eq!(8, request.cb_pci_length);
}

/// A card handle value passed where a context is expected must not resolve to an unrelated context with the same value.
#[test]
fn context_and_card_handle_values_are_distinct() {
    let mut contexts = HandleRegistry::<u8>::new();
    let mut cards = HandleRegistry::<u8>::new();

    let context = contexts.register(0).unwrap();
    let card = cards.register(0).unwrap();

    assert_ne!(context, card);
    assert!(contexts.get(card).is_err());

    drop(contexts.remove(context));
    drop(cards.remove(card));
}
