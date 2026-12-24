use picky_krb::constants::key_usages::{ACCEPTOR_SEAL, INITIATOR_SEAL, INITIATOR_SIGN};
use picky_krb::crypto::CipherSuite;
use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
use picky_krb::gss_api::MicToken;

use crate::kerberos::config::KdcResolution;
use crate::kerberos::{EncryptionParams, KerberosConfig, KerberosState, test_data, utils};
use crate::{EncryptionFlags, ErrorKind, Kerberos, SecurityBufferFlags, SecurityBufferRef, Sspi, SspiEx};

#[test]
fn stream_buffer_decryption() {
    // https://learn.microsoft.com/en-us/windows/win32/secauthn/sspi-kerberos-interoperability-with-gssapi

    let mut kerberos_server = test_data::fake_server();
    let mut kerberos_client = test_data::fake_client();

    let plain_message = b"some plain message";

    let mut token = [0; 1024];
    let mut data = plain_message.to_vec();
    let mut message = [
        SecurityBufferRef::token_buf(token.as_mut_slice()),
        SecurityBufferRef::data_buf(data.as_mut_slice()),
    ];

    kerberos_server
        .encrypt_message(EncryptionFlags::empty(), &mut message)
        .unwrap();

    let mut buffer = message[0].data().to_vec();
    buffer.extend_from_slice(message[1].data());

    let mut message = [
        SecurityBufferRef::stream_buf(&mut buffer),
        SecurityBufferRef::data_buf(&mut []),
    ];

    kerberos_client.decrypt_message(&mut message).unwrap();

    assert_eq!(message[1].data(), plain_message);
}

#[test]
fn secbuffer_readonly_with_checksum() {
    // All values in this test (session keys, sequence number, encrypted and decrypted data) were extracted
    // from the original Windows Kerberos implementation calls.
    // We keep this test to guarantee full compatibility with the original Kerberos.

    let session_key = [
        114, 67, 55, 26, 76, 210, 61, 0, 164, 44, 11, 133, 108, 220, 234, 145, 61, 144, 123, 45, 54, 175, 164, 168, 99,
        18, 99, 240, 242, 157, 95, 134,
    ];
    let sub_session_key = [
        91, 11, 188, 227, 10, 91, 180, 246, 64, 129, 251, 200, 118, 82, 109, 65, 241, 177, 109, 32, 124, 39, 127, 171,
        222, 132, 199, 199, 126, 110, 3, 166,
    ];

    let mut kerberos_server = Kerberos {
        state: KerberosState::Final,
        config: KerberosConfig::new(KdcResolution::KdcUrl(None), "hostname".into()),
        auth_identity: None,
        encryption_params: EncryptionParams {
            encryption_type: Some(CipherSuite::Aes256CtsHmacSha196),
            session_key: Some(session_key.to_vec().into()),
            sub_session_key: Some(sub_session_key.to_vec().into()),
            sspi_encrypt_key_usage: ACCEPTOR_SEAL,
            sspi_decrypt_key_usage: INITIATOR_SEAL,
            ec: 16,
        },
        seq_number: 681238048,
        realm: None,
        channel_bindings: None,
        #[cfg(feature = "scard")]
        key_agreement: None,
        #[cfg(feature = "scard")]
        signed_as_req: None,
        krb5_user_to_user: false,
        client_principal: None,
        initiator_request: None,
        ticket_pac: Default::default(),
        server: Some(Box::new(test_data::fake_server_properties())),
        remote_seq_number: 0,
        clock_offset: time::Duration::ZERO,
        iakerb_cookie: None,
        iakerb_gss_transcript: Vec::new(),
        remote_guard: None,
        kdc_cache: super::KdcCache::default(),
        discovered_kdcs: None,
    };

    // RPC header
    let header = [
        5, 0, 0, 3, 16, 0, 0, 0, 60, 1, 76, 0, 1, 0, 0, 0, 208, 0, 0, 0, 0, 0, 0, 0,
    ];
    // RPC security trailer header
    let trailer = [16, 6, 8, 0, 0, 0, 0, 0];
    // Encrypted data in RPC Request
    let enc_data = [
        41, 85, 192, 239, 104, 188, 180, 100, 229, 73, 83, 199, 77, 83, 79, 17, 163, 206, 241, 29, 90, 28, 89, 203, 83,
        176, 160, 252, 197, 221, 76, 113, 185, 141, 16, 200, 149, 55, 32, 96, 29, 49, 57, 124, 181, 147, 110, 198, 125,
        116, 150, 47, 35, 224, 117, 25, 10, 229, 201, 222, 153, 101, 131, 93, 204, 32, 9, 145, 186, 45, 224, 160, 131,
        23, 236, 111, 88, 48, 54, 4, 118, 114, 129, 119, 130, 164, 178, 4, 110, 74, 37, 1, 215, 177, 16, 204, 238, 83,
        255, 40, 240, 32, 209, 213, 90, 19, 126, 58, 34, 33, 72, 15, 206, 96, 67, 15, 169, 248, 176, 9, 173, 196, 159,
        239, 250, 120, 206, 52, 53, 229, 230, 66, 64, 109, 100, 21, 77, 193, 3, 40, 183, 209, 177, 152, 165, 171, 108,
        151, 112, 134, 53, 165, 128, 145, 147, 167, 5, 72, 35, 101, 42, 183, 67, 101, 48, 255, 84, 208, 112, 199, 154,
        62, 185, 87, 204, 228, 45, 30, 184, 47, 129, 145, 245, 168, 118, 174, 48, 98, 174, 167, 208, 0, 113, 246, 219,
        29, 192, 171, 97, 117, 115, 120, 115, 45, 44, 113, 62, 39,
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
    // RPC Request security trailer data. Basically, it's a GSS API Wrap token
    let security_trailer_data = [
        5, 4, 6, 255, 0, 16, 0, 28, 0, 0, 0, 0, 40, 154, 222, 33, 170, 177, 218, 93, 176, 5, 210, 44, 38, 242, 179,
        168, 249, 202, 242, 199, 63, 162, 33, 40, 106, 186, 187, 28, 11, 229, 207, 219, 66, 86, 243, 16, 158, 100, 133,
        159, 87, 153, 196, 14, 251, 169, 164, 12, 18, 85, 182, 56, 72, 30, 137, 238, 50, 122, 73, 95, 109, 194, 60,
        120,
    ];

    let mut header_data = header.to_vec();
    let mut encrypted_data = enc_data.to_vec();
    let mut trailer_data = trailer.to_vec();
    let mut token_data = security_trailer_data.to_vec();
    let mut message = vec![
        SecurityBufferRef::data_buf(&mut header_data).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
        SecurityBufferRef::data_buf(&mut encrypted_data),
        SecurityBufferRef::data_buf(&mut trailer_data)
            .with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
        SecurityBufferRef::token_buf(&mut token_data),
    ];

    kerberos_server.decrypt_message(&mut message).unwrap();

    assert_eq!(header[..], message[0].data()[..]);
    assert_eq!(plaintext[..], message[1].data()[..]);
    assert_eq!(trailer[..], message[2].data()[..]);
}

#[test]
fn rpc_request_encryption() {
    let mut kerberos_server = test_data::fake_server();
    let mut kerberos_client = test_data::fake_client();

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

    kerberos_client
        .encrypt_message(EncryptionFlags::empty(), &mut message)
        .unwrap();

    assert_eq!(header[..], message[0].data()[..]);
    assert_eq!(trailer[..], message[2].data()[..]);

    kerberos_server.decrypt_message(&mut message).unwrap();

    assert_eq!(header[..], message[0].data()[..]);
    assert_eq!(message[1].data(), plaintext);
    assert_eq!(trailer[..], message[2].data()[..]);
}

#[test]
fn integrity_only_wrap_decryption() {
    // A standards-compliant SASL/GSSAPI peer (RFC 4752 / RFC 4121 §4.2.4) may
    // send an integrity-only (conf=false) Wrap token: the payload is carried in
    // the clear followed by the get_mic checksum, right-rotated by RRC. This
    // exercises the unsealed WRAP verification path (RRC undo, EC/RRC header
    // zeroing for the checksum input, and checksum validation) by feeding a
    // known-good token built the way a compliant sender would and asserting the
    // cleartext is recovered.
    use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
    use picky_krb::gss_api::WrapToken;

    // Arbitrary AES-256 session key.
    let session_key = [
        0x9e, 0x8f, 0x7d, 0x6c, 0x5b, 0x4a, 0x39, 0x28, 0x17, 0x06, 0xf5, 0xe4, 0xd3, 0xc2, 0xb1, 0xa0, 0x10, 0x21,
        0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    ];

    let plaintext: &[u8] = b"GSSAPI integrity-only payload";

    // The acceptor sends the token; a client (initiator) decrypts it with the
    // ACCEPTOR_SEAL key usage. Wrap tokens — sealed or not — use the SEAL usage.
    let key_usage = ACCEPTOR_SEAL;
    let aes_size = AesSize::Aes256;

    // The checksum is computed over `plaintext | header`, with the EC and RRC
    // fields of the 16-octet header zeroed.
    let seq_num = 42;
    let mut wrap_token = WrapToken::with_seq_number(seq_num);
    // SentByAcceptor (0x01) set, Sealed (0x02) clear -> integrity-only.
    wrap_token.flags = 0x01;
    wrap_token.ec = 0;
    wrap_token.rrc = 0;

    let mut to_sign = plaintext.to_vec();
    to_sign.extend_from_slice(&wrap_token.header());
    let checksum = checksum_sha_aes(&session_key, key_usage, &to_sign, &aes_size).unwrap();

    // For unsealed tokens, EC encodes the trailing checksum length (RFC 4121
    // §4.2.3). The sender right-rotates `plaintext | checksum` by RRC.
    let rrc = u16::try_from(checksum.len()).unwrap();
    let mut payload = plaintext.to_vec();
    payload.extend_from_slice(&checksum);
    payload.rotate_right(usize::from(rrc));

    wrap_token.ec = rrc;
    wrap_token.rrc = rrc;
    wrap_token.checksum = payload;

    let mut token_bytes = Vec::new();
    wrap_token.encode(&mut token_bytes).unwrap();

    let mut kerberos_client = Kerberos {
        state: KerberosState::Final,
        config: KerberosConfig::new(KdcResolution::KdcUrl(None), "hostname".into()),
        auth_identity: None,
        encryption_params: EncryptionParams {
            encryption_type: Some(CipherSuite::Aes256CtsHmacSha196),
            session_key: None,
            sub_session_key: Some(session_key.to_vec().into()),
            sspi_encrypt_key_usage: INITIATOR_SEAL,
            sspi_decrypt_key_usage: ACCEPTOR_SEAL,
            ec: 0,
        },
        seq_number: 0,
        realm: None,
        channel_bindings: None,
        #[cfg(feature = "scard")]
        key_agreement: None,
        #[cfg(feature = "scard")]
        signed_as_req: None,
        krb5_user_to_user: false,
        client_principal: None,
        initiator_request: None,
        ticket_pac: Default::default(),
        server: None,
        remote_seq_number: 0,
        clock_offset: time::Duration::ZERO,
        iakerb_cookie: None,
        iakerb_gss_transcript: Vec::new(),
        remote_guard: None,
        kdc_cache: super::KdcCache::default(),
        discovered_kdcs: None,
    };

    let mut buffer = token_bytes;
    let mut message = [
        SecurityBufferRef::stream_buf(&mut buffer),
        SecurityBufferRef::data_buf(&mut []),
    ];

    kerberos_client.decrypt_message(&mut message).unwrap();

    assert_eq!(message[1].data(), plaintext);
}

fn assert_mic_uses_aes_size(encryption_type: CipherSuite, aes_size: AesSize, key: &[u8]) {
    let data = b"SPNEGO mechTypes";
    let mut client = test_data::fake_client();
    client.encryption_params.encryption_type = Some(encryption_type.clone());
    client.encryption_params.sub_session_key = Some(key.to_vec().into());

    let token = client
        .generate_mic_token(data, crate::private::Sealed)
        .expect("MIC generation should use the negotiated AES key size");
    let mic_token = MicToken::decode(token.as_slice()).unwrap();

    let mut checksum_input = data.to_vec();
    checksum_input.extend_from_slice(&mic_token.header());
    let expected_checksum = checksum_sha_aes(key, INITIATOR_SIGN, &checksum_input, &aes_size).unwrap();
    assert_eq!(mic_token.checksum, expected_checksum);

    let mut server = test_data::fake_server();
    server.encryption_params.encryption_type = Some(encryption_type);
    server.encryption_params.sub_session_key = Some(key.to_vec().into());
    server.remote_seq_number = client.seq_number;
    server
        .verify_mic_token(&token, data, crate::private::Sealed)
        .expect("MIC verification should use the negotiated AES key size");
}

#[test]
fn aes128_mic_uses_aes128_checksum() {
    let key = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    assert_mic_uses_aes_size(CipherSuite::Aes128CtsHmacSha196, AesSize::Aes128, &key);
}

#[test]
fn aes256_mic_preserves_aes256_checksum() {
    let key = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x21,
        0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    ];

    assert_mic_uses_aes_size(CipherSuite::Aes256CtsHmacSha196, AesSize::Aes256, &key);
}

#[test]
fn aes128_subkey_mic_uses_subkey_size_with_aes256_ticket_enctype() {
    let key = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];

    assert_mic_uses_aes_size(CipherSuite::Aes256CtsHmacSha196, AesSize::Aes128, &key);
}

#[test]
fn initiator_accepts_mic_token_with_invalid_seq_number() {
    let mut client = test_data::fake_client();
    client.remote_seq_number = 10;

    let data = b"SPNEGO mechTypes";
    let sub_session_key = client.encryption_params.sub_session_key.clone().unwrap();
    let mic_token = utils::generate_mic_token(false, 0, data.to_vec(), &sub_session_key, &AesSize::Aes256).unwrap();

    client
        .verify_mic_token(&mic_token, data, crate::private::Sealed)
        .expect("MIC verification should succeed with seq number 0");
}

#[test]
fn acceptor_rejects_mic_token_with_invalid_seq_number() {
    let mut server = test_data::fake_server();
    server.remote_seq_number = 10;

    let data = b"SPNEGO mechTypes";
    let sub_session_key = server.encryption_params.sub_session_key.clone().unwrap();
    let mic_token = utils::generate_mic_token(true, 0, data.to_vec(), &sub_session_key, &AesSize::Aes256).unwrap();

    assert_eq!(
        server
            .verify_mic_token(&mic_token, data, crate::private::Sealed)
            .unwrap_err()
            .error_type,
        ErrorKind::InvalidToken
    );
}

mod sealed_wrap_rotation {
    use picky_krb::gss_api::WrapToken;
    use rstest::rstest;

    use super::*;

    /// Builds a sealed Wrap token as an initiator would, following RFC 4121 §4.2.4 and §4.2.5.
    ///
    /// `rotation` is the number of octets the sender right-rotates the body by.
    /// It is independent of the `rrc` header field, so a test can build a token whose header and rotation disagree.
    fn sealed_token(server: &Kerberos, plaintext: &[u8], ec: u16, rrc: u16, rotation: usize) -> Vec<u8> {
        let key = server.encryption_params.sub_session_key.clone().unwrap();
        let cipher = CipherSuite::Aes256CtsHmacSha196.cipher();

        let mut wrap_token = WrapToken::with_seq_number(0);
        // Sealed (0x02), sent by the initiator (SentByAcceptor clear).
        wrap_token.flags = 0x02;
        wrap_token.ec = ec;
        // The RRC field in the to-be-encrypted header is zero.
        wrap_token.rrc = 0;

        let mut payload = plaintext.to_vec();
        payload.extend_from_slice(&vec![0; usize::from(ec)]);
        payload.extend_from_slice(&wrap_token.header());

        let mut body = cipher
            .encrypt(secrecy::ExposeSecret::expose_secret(&key), INITIATOR_SEAL, &payload)
            .unwrap();
        let body_len = body.len();
        body.rotate_right(rotation % body_len);

        wrap_token.rrc = rrc;
        wrap_token.checksum = body;

        let mut raw = Vec::new();
        wrap_token.encode(&mut raw).unwrap();
        raw
    }

    fn decrypt(server: &mut Kerberos, mut token: Vec<u8>) -> crate::Result<Vec<u8>> {
        let mut message = [
            SecurityBufferRef::stream_buf(&mut token),
            SecurityBufferRef::data_buf(&mut []),
        ];

        server.decrypt_message(&mut message)?;

        Ok(message[1].data().to_vec())
    }

    // RFC 4121 §4.2.5: the receiver MUST interpret every rotation count, including ones larger than the token.
    // Rotation is by RRC alone when EC is zero; with a non-zero EC the Windows sender rotates by RRC+EC (MS-KILE 3.4.5.4.1).
    #[rstest]
    #[case::no_rotation(0, 0)]
    #[case::small_rotation(5, 0)]
    #[case::windows_default(28, 0)]
    #[case::larger_than_token(1000, 0)]
    #[case::windows_with_filler(28, 4)]
    fn sealed_wrap_honors_the_rrc_header_field(#[case] rrc: u16, #[case] ec: u16) {
        let plaintext = b"sealed payload";
        let mut server = test_data::fake_server();
        let token = sealed_token(&server, plaintext, ec, rrc, usize::from(rrc) + usize::from(ec));

        let decrypted = decrypt(&mut server, token).expect("a well-formed sealed token must decrypt");

        assert_eq!(decrypted, plaintext);
    }

    // A peer controls the token length, so a truncated body must be an error and never a panic.
    #[rstest]
    #[case::empty(0)]
    #[case::one_octet(1)]
    #[case::shorter_than_default_rotation(27)]
    fn truncated_sealed_wrap_is_an_error(#[case] body_len: usize) {
        let mut server = test_data::fake_server();
        let mut wrap_token = WrapToken::with_seq_number(0);
        wrap_token.flags = 0x02;
        wrap_token.rrc = 28;
        wrap_token.checksum = vec![0xaa; body_len];
        let mut token = Vec::new();
        wrap_token.encode(&mut token).unwrap();

        decrypt(&mut server, token).unwrap_err();
    }

    // The rotation arithmetic must not overflow `u16` for an attacker-chosen RRC/EC pair.
    #[test]
    fn huge_rrc_and_ec_are_an_error() {
        let mut server = test_data::fake_server();
        let mut wrap_token = WrapToken::with_seq_number(0);
        wrap_token.flags = 0x02;
        wrap_token.ec = u16::MAX;
        wrap_token.rrc = u16::MAX;
        wrap_token.checksum = vec![0xaa; 64];
        let mut token = Vec::new();
        wrap_token.encode(&mut token).unwrap();

        decrypt(&mut server, token).unwrap_err();
    }

    // RFC 4121 §4.2.4: the header in the encrypted body repeats the outer header, with RRC zero.
    // A changed outer EC moves the boundary between plaintext and header, and the checksum covers the same bytes,
    // so only this comparison detects the truncated plaintext.
    #[test]
    fn sealed_wrap_rejects_an_outer_header_with_another_extra_count() {
        let plaintext = b"sealed payload";
        let mut token = sealed_token(&test_data::fake_server(), plaintext, 0, 28, 28);
        // Same rotation (RRC + EC stays 28), but the last plaintext octet would be dropped.
        token[5] = 1;
        token[7] = 27;
        let mut server = test_data::fake_server();

        let error = decrypt(&mut server, token).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::MessageAltered);
    }

    // RFC 4121 §4.2.4: the sequence number in the outer header is covered by the encrypted header copy.
    #[test]
    fn sealed_wrap_rejects_an_outer_header_with_another_sequence_number() {
        let plaintext = b"sealed payload";
        let mut token = sealed_token(&test_data::fake_server(), plaintext, 0, 28, 28);
        token[15] ^= 1;
        let mut server = test_data::fake_server();

        let error = decrypt(&mut server, token).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::MessageAltered);
    }
}

mod message_signature {
    use picky_krb::constants::key_usages::{ACCEPTOR_SIGN, INITIATOR_SIGN};
    use picky_krb::crypto::CipherSuite;
    use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
    use secrecy::ExposeSecret as _;

    use crate::kerberos::{Kerberos, test_data};
    use crate::{EncryptionFlags, ErrorKind, Result, SecurityBufferFlags, SecurityBufferRef, Sspi};

    const HEADER: &[u8] = b"rpc header";
    const BODY: &[u8] = b"rpc body signed for integrity";
    const TRAILER: &[u8] = b"trailer";

    fn sign(sender: &mut Kerberos) -> Vec<u8> {
        let (mut header, mut body, mut trailer) = (HEADER.to_vec(), BODY.to_vec(), TRAILER.to_vec());
        let mut token = vec![0; 1024];
        let mut message = [
            SecurityBufferRef::data_buf(&mut header).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::data_buf(&mut body),
            SecurityBufferRef::data_buf(&mut trailer).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::token_buf(&mut token),
        ];

        sender.make_signature(0, &mut message, 0).unwrap();

        assert_eq!(message[0].data(), HEADER);
        assert_eq!(message[1].data(), BODY);
        assert_eq!(message[2].data(), TRAILER);
        message[3].data().to_vec()
    }

    fn verify(receiver: &mut Kerberos, body: &[u8], token: &[u8]) -> Result<u32> {
        let (mut header, mut body, mut trailer) = (HEADER.to_vec(), body.to_vec(), TRAILER.to_vec());
        let mut token = token.to_vec();
        let mut message = [
            SecurityBufferRef::data_buf(&mut header).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::data_buf(&mut body),
            SecurityBufferRef::data_buf(&mut trailer).with_flags(SecurityBufferFlags::SECBUFFER_READONLY_WITH_CHECKSUM),
            SecurityBufferRef::token_buf(&mut token),
        ];

        receiver.verify_signature(&mut message, 0)
    }

    #[test]
    fn client_signature_is_an_rfc4121_mic_token_over_all_data_buffers() {
        let mut client = test_data::fake_client();
        let seq_number = u64::from(client.seq_number) + 1;
        let key = client.encryption_params.sub_session_key.clone().unwrap();

        let token = sign(&mut client);

        // oracle: RFC 4121 4.2.6.1 MIC token header (TOK_ID 04 04, flags AcceptorSubkey, filler, big-endian
        // SND_SEQ) and 4.2.4 checksum over the data followed by the header, with the initiator sign key usage.
        let mut header = vec![0x04, 0x04, 0x04, 0xff, 0xff, 0xff, 0xff, 0xff];
        header.extend_from_slice(&seq_number.to_be_bytes());
        let mut signed = [HEADER, BODY, TRAILER].concat();
        signed.extend_from_slice(&header);
        let checksum = checksum_sha_aes(key.expose_secret(), INITIATOR_SIGN, &signed, &AesSize::Aes256).unwrap();

        assert_eq!(token, [header, checksum].concat());
    }

    #[test]
    fn signatures_verify_in_both_directions() {
        let mut client = test_data::fake_client();
        let mut server = test_data::fake_server();

        let request = sign(&mut client);
        assert_eq!(verify(&mut server, BODY, &request).unwrap(), 0);

        let response = sign(&mut server);
        let key = server.encryption_params.sub_session_key.clone().unwrap();
        let mut signed = [HEADER, BODY, TRAILER].concat();
        signed.extend_from_slice(&response[..16]);
        // oracle: RFC 4121 2: the acceptor signs with KG-USAGE-ACCEPTOR-SIGN and sets SentByAcceptor.
        assert_eq!(response[2], 0x05);
        assert_eq!(
            response[16..],
            checksum_sha_aes(key.expose_secret(), ACCEPTOR_SIGN, &signed, &AesSize::Aes256).unwrap()
        );
        assert_eq!(verify(&mut client, BODY, &response).unwrap(), 0);
    }

    #[test]
    fn signature_fits_in_max_signature() {
        let mut client = test_data::fake_client();

        let token = sign(&mut client);

        let max_signature = client.query_context_sizes().unwrap().max_signature;
        assert_eq!(token.len(), usize::try_from(max_signature).unwrap());
    }

    #[test]
    fn altered_body_is_rejected() {
        let mut client = test_data::fake_client();
        let mut server = test_data::fake_server();
        let token = sign(&mut client);

        let mut body = BODY.to_vec();
        body[0] ^= 0x01;

        assert_eq!(
            verify(&mut server, &body, &token).unwrap_err().error_type,
            ErrorKind::MessageAltered
        );
    }

    #[test]
    fn reflected_signature_is_rejected() {
        let mut client = test_data::fake_client();
        let token = sign(&mut client);

        assert_eq!(
            verify(&mut client, BODY, &token).unwrap_err().error_type,
            ErrorKind::InvalidToken
        );
    }

    #[test]
    fn wrap_token_is_not_accepted_as_a_signature() {
        let mut client = test_data::fake_client();
        let mut server = test_data::fake_server();
        let mut body = BODY.to_vec();
        let mut token = vec![0; 1024];
        let mut message = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut body),
        ];
        client.encrypt_message(EncryptionFlags::empty(), &mut message).unwrap();
        let wrap_token = message[0].data().to_vec();

        assert!(verify(&mut server, BODY, &wrap_token).is_err());
    }

    #[test]
    fn signatures_need_an_aes_key() {
        let mut client = test_data::fake_client();
        client.encryption_params.encryption_type = Some(CipherSuite::Des3CbcSha1Kd);
        client.encryption_params.sub_session_key = Some(vec![0x11; 24].into());
        let mut body = BODY.to_vec();
        let mut token = vec![0; 1024];
        let mut message = [
            SecurityBufferRef::data_buf(&mut body),
            SecurityBufferRef::token_buf(&mut token),
        ];

        let error = client.make_signature(0, &mut message, 0).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::UnsupportedFunction);
    }
}

#[test]
fn initialize_security_context_refuses_target_name_with_null() {
    let mut client = test_data::fake_client();
    let mut credentials = None;
    let mut output = [crate::SecurityBuffer::new(Vec::new(), crate::BufferType::Token)];
    let mut builder = client
        .initialize_security_context()
        .with_credentials_handle(&mut credentials)
        .with_context_requirements(crate::ClientRequestFlags::empty())
        .with_target_data_representation(crate::DataRepresentation::Native)
        .with_target_name("HTTP/a\0b")
        .with_output(&mut output);

    let error = crate::SspiImpl::initialize_security_context_impl(&mut client, &mut builder)
        .unwrap()
        .resolve_to_result()
        .unwrap_err();

    assert_eq!(error.error_type, ErrorKind::InvalidParameter);
    assert_eq!(error.description, "the target name contains a NULL character");
}
