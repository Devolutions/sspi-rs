// The network_client and __test-data features are required for the client_server tests.
#![cfg(all(feature = "network_client", feature = "__test-data"))]

mod credssp;
mod kerberos;
mod negotiate;
mod ntlm;

use sspi::credssp::SspiContext;
use sspi::log_capture::LogCapture;
use sspi::{EncryptionFlags, SecurityBufferFlags, SecurityBufferRef, Sspi, Utf16Password};

const TARGET_NAME: &str = "TERMSRV/DESKTOP-8F33RFH.example.com";

/// A password like that of a group managed service account, with lone surrogates.
fn random_password() -> Utf16Password {
    let units = [
        0xDC00_u16, 0x41, 0xD800, 0x42, 0xDFFF, 0xD801, 0xD83D, 0xDE00, 0xFFFE, 0xFFFF, 0xFDD0, 0x1, 0xE000, 0xD8FF,
    ];
    let bytes: Vec<u8> = units.into_iter().flat_map(u16::to_le_bytes).collect();
    Utf16Password::from_bytes_le(bytes).unwrap()
}

/// Its hash, as `SystemFunction007` of Windows computes it, in the form that a password can have.
const NT_HASH_OF_RANDOM_PASSWORD: &str = "$NTLM$:fa438a920a5693029b43d7ad916d82d0";

fn test_encryption(client: &mut SspiContext, server: &mut SspiContext) {
    let plain_message = b"Devolutions/sspi-rs";
    LogCapture::record_secret("plain message", plain_message);

    let mut token = [0; 1024];
    let mut data = plain_message.to_vec();

    let mut message = vec![
        SecurityBufferRef::token_buf(token.as_mut_slice()),
        SecurityBufferRef::data_buf(data.as_mut_slice()),
    ];

    client.encrypt_message(EncryptionFlags::empty(), &mut message).unwrap();
    server.decrypt_message(&mut message).unwrap();

    assert_eq!(plain_message, message[1].data());
}

fn test_stream_buffer_encryption(client: &mut SspiContext, server: &mut SspiContext) {
    // https://learn.microsoft.com/en-us/windows/win32/secauthn/sspi-kerberos-interoperability-with-gssapi

    let plain_message = b"Devolutions/sspi-rs";

    let mut token = [0; 1024];
    let mut data = plain_message.to_vec();
    let mut message = [
        SecurityBufferRef::token_buf(token.as_mut_slice()),
        SecurityBufferRef::data_buf(data.as_mut_slice()),
    ];

    client.encrypt_message(EncryptionFlags::empty(), &mut message).unwrap();

    let mut buffer = message[0].data().to_vec();
    buffer.extend_from_slice(message[1].data());

    let mut message = [
        SecurityBufferRef::stream_buf(&mut buffer),
        SecurityBufferRef::data_buf(&mut []),
    ];

    server.decrypt_message(&mut message).unwrap();

    assert_eq!(message[1].data(), plain_message);
}

fn test_rpc_request_encryption(client: &mut SspiContext, server: &mut SspiContext) {
    // RPC header
    let header = [
        5, 0, 0, 3, 16, 0, 0, 0, 60, 1, 76, 0, 1, 0, 0, 0, 208, 0, 0, 0, 0, 0, 0, 0,
    ];
    // Unencrypted data in RPC Request
    let plaintext = [
        108, 0, 0, 0, 0, 0, 0, 0, 108, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 128, 84, 0, 0, 0, 96, 0, 0, 0, 0, 0, 0, 0, 20, 0,
        0, 0, 2, 0, 64, 0, 2, 0, 0, 0, 0, 0, 36, 0, 3, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 223, 243, 137, 88,
        86, 131, 83, 53, 105, 218, 109, 33, 80, 4, 0, 0, 0, 0, 20, 0, 2, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
        1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 138, 227, 19, 113, 2, 244, 54, 113, 2, 64, 40, 0,
        96, 89, 120, 185, 79, 82, 223, 17, 139, 109, 131, 220, 222, 215, 32, 133, 1, 0, 0, 0, 51, 5, 113, 113, 186,
        190, 55, 73, 131, 25, 181, 219, 239, 156, 204, 54, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    LogCapture::record_secret("RPC request body", &plaintext);
    // RPC security trailer header
    let trailer = [16, 6, 8, 0, 0, 0, 0, 0];

    let mut header_data = header.to_vec();
    let mut data = plaintext.to_vec();
    let mut trailer_data = trailer.to_vec();
    let mut token_data = vec![0; 76];
    let mut message = vec![
        SecurityBufferRef::data_buf(&mut header_data).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
        SecurityBufferRef::data_buf(&mut data),
        SecurityBufferRef::data_buf(&mut trailer_data)
            .with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
        SecurityBufferRef::token_buf(&mut token_data),
    ];

    client.encrypt_message(EncryptionFlags::empty(), &mut message).unwrap();

    assert_eq!(header[..], message[0].data()[..]);
    assert_eq!(trailer[..], message[2].data()[..]);

    server.decrypt_message(&mut message).unwrap();

    assert_eq!(header[..], message[0].data()[..]);
    assert_eq!(message[1].data(), plaintext);
    assert_eq!(trailer[..], message[2].data()[..]);
}

/// Protects an RPC request and its response at the packet integrity level ([MS-RPCE] 3.3.1.5.2.2 with header
/// signing): the segments stay in clear text and the signature goes in the token.
fn test_rpc_signature(client: &mut SspiContext, server: &mut SspiContext) {
    fn sign_and_verify(sender: &mut SspiContext, receiver: &mut SspiContext) {
        let header = [
            5, 0, 0, 3, 16, 0, 0, 0, 60, 1, 28, 0, 1, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0,
        ];
        let body = *b"RPC body protected for integrity";
        let trailer = [10, 5, 0, 0, 0, 0, 0, 0];

        let max_signature = sender.query_context_sizes().unwrap().max_signature;
        let mut token = vec![0; usize::try_from(max_signature).unwrap()];
        let (mut header_data, mut body_data, mut trailer_data) = (header, body, trailer);
        let mut message = vec![
            SecurityBufferRef::data_buf(&mut header_data)
                .with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::data_buf(&mut body_data),
            SecurityBufferRef::data_buf(&mut trailer_data)
                .with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::token_buf(&mut token),
        ];

        sender.make_signature(0, &mut message, 0).unwrap();

        assert_eq!(message[0].data(), header);
        assert_eq!(message[1].data(), body);
        assert_eq!(message[2].data(), trailer);

        receiver.verify_signature(&mut message, 0).unwrap();
    }

    sign_and_verify(client, server);
    sign_and_verify(server, client);
}
