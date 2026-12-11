//! A Kerberos initiator asks for mutual authentication with `MUTUAL_AUTH`, and the acceptor answers it with an AP-REP.
//! Without it, the acceptor sends no AP-REP, and both peers protect messages with the initiator subkey.

use picky_asn1::wrapper::{ExplicitContextTag0, ExplicitContextTag2, OctetStringAsn1, Optional};
use picky_asn1_der::Asn1RawDer;
use picky_krb::constants::gss_api::ACCEPT_COMPLETE;
use picky_krb::gss_api::{NegTokenTarg, NegTokenTarg1};
use rstest::rstest;
use sspi::{EncryptionFlags, SecurityBufferRef};

use super::*;

/// The flags of an initiator that protects messages but does not ask for mutual authentication.
const CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH: ClientRequestFlags =
    ClientRequestFlags::INTEGRITY.union(ClientRequestFlags::CONFIDENTIALITY);

/// The flags of an acceptor that protects messages.
const SERVER_FLAGS: ServerRequestFlags = ServerRequestFlags::INTEGRITY.union(ServerRequestFlags::CONFIDENTIALITY);

/// The AcceptorSubkey bit of the Flags field of a per-message token.
///
/// See [RFC 4121, section 4.2.2: "Flags Field"][flags].
///
/// [flags]: https://www.rfc-editor.org/rfc/rfc4121#section-4.2.2
const ACCEPTOR_SUBKEY: u8 = 0x04;

/// A Kerberos initiator and acceptor that have not started the authentication yet.
struct KerberosPeers {
    client: SspiContext,
    client_handle: Option<CredentialsBuffers>,
    server: SspiContext,
    server_handle: Option<CredentialsBuffers>,
    network: NetworkClientMock,
    target_name: String,
    /// The key of the target service, which decrypts its tickets.
    service_key: Vec<u8>,
}

fn kerberos_peers() -> KerberosPeers {
    let KrbEnvironment {
        realm,
        credentials,
        keys,
        users,
        target_name,
        target_service_name,
    } = init_krb_environment();

    let service_key = keys[&UserName(target_service_name.clone())].clone();
    let network = NetworkClientMock {
        kdc: KdcMock::new(
            realm,
            keys,
            users,
            Validators {
                as_req: Box::new(|_| {}),
                tgs_req: Box::new(|_| {}),
            },
        ),
    };

    let client = Kerberos::new_client_from_config(KerberosConfig::new(
        KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
        CLIENT_COMPUTER_NAME.into(),
    ))
    .unwrap();
    let server = Kerberos::new_server_from_config(
        KerberosConfig::new(
            KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
            SERVER_COMPUTER_NAME.into(),
        ),
        ServerProperties {
            mech_types: MechTypeList::from(Vec::new()),
            max_time_skew: MAX_TIME_SKEW,
            ticket_decryption_key: Some(service_key.clone().into()),
            service_name: target_service_name,
            additional_service_keys: Vec::new(),
            user: None,
            client: None,
            authenticators_cache: Default::default(),
        },
    )
    .unwrap();

    let credentials = CredentialsBuffers::try_from(credentials).unwrap();

    KerberosPeers {
        client: SspiContext::Kerberos(client),
        client_handle: Some(credentials.clone()),
        server: SspiContext::Kerberos(server),
        server_handle: Some(credentials),
        network,
        target_name,
        service_key,
    }
}

/// Regression test for #498: an initiator that did not ask for mutual authentication gets no AP-REP.
/// It must therefore complete its context with the AP-REQ instead of waiting for one.
// oracle: regression #498
// oracle: spec RFC 4120 §3.2.4 (the server replies with a KRB_AP_REP only when MUTUAL-REQUIRED is set)
#[test]
fn kerberos_without_mutual_auth_completes_with_the_ap_req() {
    let mut peers = kerberos_peers();

    let (client_status, ap_req) = initialize_security_context(
        &mut peers.client,
        &mut peers.client_handle,
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        &peers.target_name,
        Vec::new(),
        &mut peers.network,
    );
    assert_eq!(client_status, SecurityStatus::Ok);

    let initiator_subkey = ap_req_authenticator(&ap_req, &peers.service_key)
        .0
        .subkey
        .0
        .expect("the initiator sends a subkey")
        .0
        .key_value
        .0
        .0;

    let (server_status, ap_rep) = accept_security_context(
        &mut peers.server,
        &mut peers.server_handle,
        SERVER_FLAGS,
        ap_req,
        &mut peers.network,
    );
    assert_eq!(server_status, SecurityStatus::Ok);
    assert!(ap_rep.is_empty(), "the acceptor sends no AP-REP");

    // oracle: spec RFC 4121 §2 (without an acceptor subkey, the initiator subkey is the base key)
    for peer in [&peers.client, &peers.server] {
        assert_eq!(
            peer.query_context_session_key().unwrap().session_key.expose_secret(),
            initiator_subkey.as_slice()
        );
    }
    test_encryption(&mut peers.client, &mut peers.server);
    test_encryption(&mut peers.server, &mut peers.client);
}

// oracle: spec RFC 4121 §4.2.2 (AcceptorSubkey is set only when the token is protected with the acceptor subkey)
#[rstest]
#[case::with_mutual_auth(ClientRequestFlags::MUTUAL_AUTH | CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH, ACCEPTOR_SUBKEY)]
#[case::without_mutual_auth(CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH, 0)]
fn both_peers_set_acceptor_subkey_only_when_the_acceptor_sent_a_subkey(
    #[case] client_flags: ClientRequestFlags,
    #[case] expected_acceptor_subkey: u8,
) {
    let mut peers = kerberos_peers();
    run_kerberos(
        &mut peers.client,
        &mut peers.client_handle,
        client_flags,
        &peers.target_name,
        &mut peers.server,
        &mut peers.server_handle,
        SERVER_FLAGS,
        &mut peers.network,
        2,
        EmptySspiContextValidator,
    );

    for peer in [&mut peers.client, &mut peers.server] {
        let mut token = [0; 1024];
        let mut data = b"Devolutions/sspi-rs".to_vec();
        let mut message = [
            SecurityBufferRef::token_buf(token.as_mut_slice()),
            SecurityBufferRef::data_buf(data.as_mut_slice()),
        ];
        peer.encrypt_message(EncryptionFlags::empty(), &mut message).unwrap();

        assert_eq!(
            message[0].data()[2 /* Flags */] & ACCEPTOR_SUBKEY,
            expected_acceptor_subkey
        );
    }
}

/// An initiator that asked for mutual authentication cannot complete its context without the AP-REP of the acceptor.
// oracle: spec RFC 4120 §3.2.4 (with MUTUAL-REQUIRED, a KRB_AP_REP message is required in response)
// oracle: spec MS-KILE §Three-Leg DCE-Style Mutual Authentication (DCE style always exchanges AP-REPs)
#[rstest]
#[case::gss_framed(ClientRequestFlags::MUTUAL_AUTH | CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH)]
#[case::dce_style(ClientRequestFlags::MUTUAL_AUTH | ClientRequestFlags::USE_DCE_STYLE | CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH)]
fn kerberos_with_mutual_auth_fails_without_an_ap_rep(#[case] client_flags: ClientRequestFlags) {
    let mut peers = kerberos_peers();

    let (client_status, _ap_req) = initialize_security_context(
        &mut peers.client,
        &mut peers.client_handle,
        client_flags,
        &peers.target_name,
        Vec::new(),
        &mut peers.network,
    );
    assert_eq!(client_status, SecurityStatus::ContinueNeeded);

    let error = try_initialize_security_context(
        &mut peers.client,
        &mut peers.client_handle,
        client_flags,
        &peers.target_name,
        Vec::new(),
        &mut peers.network,
    )
    .expect_err("the initiator must not complete mutual authentication without an AP-REP");

    // oracle: spec COM Error Codes §SEC_E_MUTUAL_AUTH_FAILED (the identity of the server computer could not be verified)
    // https://learn.microsoft.com/en-us/windows/win32/com/com-error-codes-4
    assert_eq!(error.error_type, ErrorKind::MutualAuthFailed);
}

/// Regression test for #498 over SPNEGO: the acceptor answers with `accept-completed` and no response token.
// oracle: regression #498
// oracle: spec RFC 4120 §3.2.4 (the server replies with a KRB_AP_REP only when MUTUAL-REQUIRED is set)
#[test]
fn spnego_kerberos_without_mutual_auth() {
    let package_list = Some(String::from("kerberos,!ntlm"));

    run_spnego(
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        SERVER_FLAGS,
        2,
        |kdc| Box::new(NetworkClientMock { kdc }),
        package_list.clone(),
        package_list,
        SpnegoKerberosContextValidator,
    );
}

/// The Kerberos context of the initiator completes with its optimistic AP-REQ,
/// but an acceptor without Kerberos selects NTLM instead, and the initiator must follow it.
// oracle: spec RFC 4178 §3.2 (the initiator continues with the mechanism the acceptor selected)
#[test]
fn spnego_kerberos_without_mutual_auth_follows_the_acceptor_to_ntlm() {
    let (client, _server) = run_spnego(
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        SERVER_FLAGS,
        4,
        |kdc| Box::new(NetworkClientMock { kdc }),
        Some(String::from("kerberos,ntlm")),
        Some(String::from("!kerberos,ntlm")),
        SpnegoServerNtlmFallbackValidator,
    );

    let SspiContext::Negotiate(negotiate) = client else {
        panic!("client must be a Negotiate context");
    };
    assert!(matches!(negotiate.negotiated_protocol(), NegotiatedProtocol::Ntlm(_)));
}

/// A SPNEGO initiator whose Kerberos context completed with the AP-REQ, waiting for the reply of the acceptor.
struct SpnegoClientAfterApReq {
    client: SspiContext,
    client_handle: Option<CredentialsBuffers>,
    network: NetworkClientMock,
    target_name: String,
}

fn spnego_client_after_ap_req() -> SpnegoClientAfterApReq {
    let KerberosPeers {
        client_handle,
        network,
        target_name,
        ..
    } = kerberos_peers();
    let mut client = SpnegoClientAfterApReq {
        client: SspiContext::Negotiate(
            Negotiate::new_client(NegotiateConfig::new(
                Box::new(KerberosConfig::new(
                    KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
                    CLIENT_COMPUTER_NAME.into(),
                )),
                Some(String::from("kerberos,!ntlm")),
                CLIENT_COMPUTER_NAME.into(),
            ))
            .unwrap(),
        ),
        client_handle,
        network,
        target_name,
    };

    let (status, _neg_token_init) = initialize_security_context(
        &mut client.client,
        &mut client.client_handle,
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        &client.target_name,
        Vec::new(),
        &mut client.network,
    );
    assert_eq!(status, SecurityStatus::ContinueNeeded);

    client
}

/// Encodes a `negTokenResp` with the given `negResult` and response token.
fn neg_token_resp(neg_result: [u8; 3], response_token: Option<Vec<u8>>) -> Vec<u8> {
    picky_asn1_der::to_vec(&NegTokenTarg1::from(NegTokenTarg {
        neg_result: Optional::from(Some(ExplicitContextTag0::from(Asn1RawDer(neg_result.to_vec())))),
        supported_mech: Optional::from(None),
        response_token: Optional::from(
            response_token.map(|token| ExplicitContextTag2::from(OctetStringAsn1::from(token))),
        ),
        mech_list_mic: Optional::from(None),
    }))
    .unwrap()
}

/// An AP-REP that arrives anyway would carry an acceptor subkey that the initiator never uses.
/// So the initiator rejects the token instead of ignoring it.
// oracle: reference krb5/krb5@dcc97991606d:src/lib/gssapi/spnego/spnego_mech.c (init_ctx_nego rejects a spurious mech token)
#[test]
fn spnego_kerberos_without_mutual_auth_rejects_a_response_token() {
    let mut spnego = spnego_client_after_ap_req();

    let error = try_initialize_security_context(
        &mut spnego.client,
        &mut spnego.client_handle,
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        &spnego.target_name,
        neg_token_resp(ACCEPT_COMPLETE, Some(vec![0x30, 0x00])),
        &mut spnego.network,
    )
    .expect_err("the initiator must reject a response token after its mechanism completed");

    assert_eq!(error.error_type, ErrorKind::InvalidToken);
}

/// Some acceptors send an empty response token instead of none when they do not reply to the mechanism.
// oracle: reference krb5/krb5@dcc97991606d:src/lib/gssapi/spnego/spnego_mech.c (init_ctx_nego completes on an empty mech token)
#[test]
fn spnego_kerberos_without_mutual_auth_accepts_an_empty_response_token() {
    let mut spnego = spnego_client_after_ap_req();

    let (status, _) = initialize_security_context(
        &mut spnego.client,
        &mut spnego.client_handle,
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        &spnego.target_name,
        neg_token_resp(ACCEPT_COMPLETE, Some(Vec::new())),
        &mut spnego.network,
    );

    assert_eq!(status, SecurityStatus::Ok);
}

/// Without an AP-REP, only the `negResult` tells the initiator whether the acceptor accepted the AP-REQ.
// oracle: spec RFC 4178 §4.2.2 (reject: the acceptor rejects the proposed mechanism)
#[test]
fn spnego_kerberos_without_mutual_auth_fails_when_the_acceptor_rejects() {
    let mut spnego = spnego_client_after_ap_req();

    try_initialize_security_context(
        &mut spnego.client,
        &mut spnego.client_handle,
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH,
        &spnego.target_name,
        neg_token_resp(REJECT, None),
        &mut spnego.network,
    )
    .expect_err("the initiator must fail when the acceptor rejects its AP-REQ");
}

/// The DER encoding of the `reject` value of `negResult`.
///
/// See [RFC 4178, section 4.2.2: "negTokenResp"][neg-token-resp].
///
/// [neg-token-resp]: https://www.rfc-editor.org/rfc/rfc4178#section-4.2.2
const REJECT: [u8; 3] = [0x0a, 0x01, 0x02];

/// DCE style is a three-leg mutual authentication.
/// So the acceptor answers the AP-REQ with an AP-REP even when the AP-REQ does not set MUTUAL-REQUIRED.
// oracle: spec MS-KILE §Three-Leg DCE-Style Mutual Authentication
#[test]
fn spnego_kerberos_dce_style_without_mutual_auth() {
    let package_list = Some(String::from("kerberos,!ntlm"));

    run_spnego(
        CLIENT_FLAGS_WITHOUT_MUTUAL_AUTH | ClientRequestFlags::USE_DCE_STYLE,
        SERVER_FLAGS | ServerRequestFlags::USE_DCE_STYLE,
        4,
        |kdc| Box::new(NetworkClientMock { kdc }),
        package_list.clone(),
        package_list,
        SpnegoKerberosContextValidator,
    );
}
