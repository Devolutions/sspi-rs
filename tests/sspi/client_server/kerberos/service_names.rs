//! An acceptor configured for several service names, as a WinRM listener answering both `WSMAN/host` and `HTTP/host`.

use std::sync::Arc;

use picky_asn1::restricted_string::IA5String;
use picky_asn1::wrapper::{Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, IntegerAsn1};
use picky_krb::constants::types::NT_SRV_INST;
use picky_krb::data_types::{KerberosStringAsn1, PrincipalName};
use rstest::rstest;
use secrecy::SecretSlice;
use sspi::credssp::SspiContext;
use sspi::kerberos::ServerProperties;
use sspi::network_client::NetworkClient;
use sspi::{
    BufferType, ClientRequestFlags, Credentials, CredentialsBuffers, DataRepresentation, ErrorKind, KdcResolution,
    Kerberos, KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, SecurityBuffer, SecurityStatus,
    ServerRequestFlags, Sspi, SspiImpl,
};
use url::Url;

use super::kdc::{CLIENT_COMPUTER_NAME, KDC_URL, KdcMock, MAX_TIME_SKEW, SERVER_COMPUTER_NAME, UserName, Validators};
use super::network_client::NetworkClientMock;
use super::{KrbEnvironment, init_krb_environment};
use crate::client_server::test_encryption;

/// The service name the acceptor is configured with first.
pub(crate) const FIRST_SERVICE: &str = "WSMAN";
/// The service name the acceptor is configured with second.
pub(crate) const SECOND_SERVICE: &str = "HTTP";
/// A service of the same host the acceptor is not configured for.
pub(crate) const UNCONFIGURED_SERVICE: &str = "CIFS";

/// `<service>/<host>` for the host of the acceptor.
pub(crate) fn target_name(service: &str) -> String {
    format!("{service}/{SERVER_COMPUTER_NAME}")
}

fn service_principal(service: &str) -> PrincipalName {
    let component = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());

    PrincipalName {
        name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![NT_SRV_INST])),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(vec![
            component(service),
            component(SERVER_COMPUTER_NAME),
        ])),
    }
}

/// A key the KDC holds for `service`.
fn service_key(service: &str) -> Vec<u8> {
    let seed = match service {
        FIRST_SERVICE => 0x11,
        SECOND_SERVICE => 0x22,
        _ => 0x33,
    };

    vec![seed; 32]
}

/// The test realm, with a KDC that knows the first, second and unconfigured services of the acceptor host.
pub(crate) fn environment() -> (Credentials, NetworkClientMock) {
    let KrbEnvironment {
        realm,
        credentials,
        mut keys,
        users,
        ..
    } = init_krb_environment();

    for service in [FIRST_SERVICE, SECOND_SERVICE, UNCONFIGURED_SERVICE] {
        keys.insert(UserName(service_principal(service)), service_key(service));
    }

    let kdc = KdcMock::new(realm, keys, users, Validators::default());

    (credentials, NetworkClientMock { kdc })
}

/// An acceptor configured for the first service and, with [`ServerProperties::add_service_key`], the second one,
/// each with the key the KDC holds for it.
///
/// For user-to-user authentication it requests its own TGT with `credentials`.
pub(crate) fn kerberos_server_config(credentials: &Credentials) -> KerberosServerConfig {
    let mut server_properties = ServerProperties::new(
        &[FIRST_SERVICE, SERVER_COMPUTER_NAME],
        Some(CredentialsBuffers::try_from(credentials.clone()).unwrap()),
        MAX_TIME_SKEW,
        Some(SecretSlice::from(service_key(FIRST_SERVICE))),
        Arc::default(),
    )
    .unwrap();
    server_properties
        .add_service_key(
            &[SECOND_SERVICE, SERVER_COMPUTER_NAME],
            SecretSlice::from(service_key(SECOND_SERVICE)),
        )
        .unwrap();

    KerberosServerConfig {
        kerberos_config: KerberosConfig::new(
            KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
            SERVER_COMPUTER_NAME.into(),
        ),
        server_properties,
    }
}

pub(crate) fn client_config() -> KerberosConfig {
    KerberosConfig::new(
        KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
        CLIENT_COMPUTER_NAME.into(),
    )
}

/// Runs the exchange until the client completes, and returns the first error of the client or the acceptor.
fn authenticate(
    client: &mut SspiContext,
    client_flags: ClientRequestFlags,
    target_name: &str,
    server: &mut SspiContext,
    server_flags: ServerRequestFlags,
    credentials: &Credentials,
    network_client: &mut dyn NetworkClient,
) -> sspi::Result<()> {
    let mut client_credentials_handle = Some(CredentialsBuffers::try_from(credentials.clone()).unwrap());
    let mut server_credentials_handle = client_credentials_handle.clone();
    let mut client_in_token = Vec::new();

    for _ in 0..4 {
        let mut input = [SecurityBuffer::new(client_in_token, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = client
            .initialize_security_context()
            .with_credentials_handle(&mut client_credentials_handle)
            .with_context_requirements(client_flags)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target_name)
            .with_input(&mut input)
            .with_output(&mut output);
        let client_status = client
            .initialize_security_context_impl(&mut builder)?
            .resolve_with_client(network_client)?
            .status;
        let [SecurityBuffer { buffer: token, .. }] = output;

        if client_status == SecurityStatus::Ok && token.is_empty() {
            return Ok(());
        }

        let mut input = [SecurityBuffer::new(token, BufferType::Token)];
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let builder = server
            .accept_security_context()
            .with_credentials_handle(&mut server_credentials_handle)
            .with_context_requirements(server_flags)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        server
            .accept_security_context_impl(builder)?
            .resolve_with_client(network_client)?;

        if client_status == SecurityStatus::Ok {
            return Ok(());
        }

        let [SecurityBuffer { buffer: token, .. }] = output;
        client_in_token = token;
    }

    panic!("Kerberos authentication should not exceed 4 steps");
}

const USER_TO_USER_CLIENT_FLAGS: ClientRequestFlags = ClientRequestFlags::MUTUAL_AUTH
    .union(ClientRequestFlags::INTEGRITY)
    .union(ClientRequestFlags::USE_SESSION_KEY)
    .union(ClientRequestFlags::CONFIDENTIALITY);
const USER_TO_USER_SERVER_FLAGS: ServerRequestFlags = ServerRequestFlags::MUTUAL_AUTH
    .union(ServerRequestFlags::INTEGRITY)
    .union(ServerRequestFlags::USE_SESSION_KEY)
    .union(ServerRequestFlags::CONFIDENTIALITY);

/// Runs user-to-user Kerberos in SPNEGO against the acceptor of [`kerberos_server_config`].
fn negotiate_user_to_user(target_service: &str) -> sspi::Result<()> {
    let (credentials, mut network_client) = environment();
    let mut client = SspiContext::Negotiate(
        Negotiate::new_client(NegotiateConfig::new(
            Box::new(client_config()),
            Some(String::from("kerberos,!ntlm")),
            CLIENT_COMPUTER_NAME.into(),
        ))
        .unwrap(),
    );
    let mut server = SspiContext::Negotiate(
        Negotiate::new_server_authorizing_externally(NegotiateConfig::new(
            Box::new(kerberos_server_config(&credentials)),
            Some(String::from("kerberos,!ntlm")),
            SERVER_COMPUTER_NAME.into(),
        ))
        .unwrap(),
    );

    authenticate(
        &mut client,
        USER_TO_USER_CLIENT_FLAGS,
        &target_name(target_service),
        &mut server,
        USER_TO_USER_SERVER_FLAGS,
        &credentials,
        &mut network_client,
    )?;
    test_encryption(&mut client, &mut server);

    Ok(())
}

// oracle: RFC 4120 §6.2 and draft-swift-win2k-krb-user2user: an acceptor answers for every service principal it is
// configured with, and a user-to-user ticket is encrypted with the session key of the acceptor's TGT.
#[rstest]
#[case::first_service_name(FIRST_SERVICE)]
#[case::second_service_name(SECOND_SERVICE)]
fn negotiate_user_to_user_authenticates_a_client_of_any_configured_service_name(#[case] target_service: &str) {
    negotiate_user_to_user(target_service).unwrap();
}

#[test]
fn negotiate_user_to_user_refuses_a_client_of_an_unconfigured_service_name() {
    let error = negotiate_user_to_user(UNCONFIGURED_SERVICE).unwrap_err();

    assert_eq!(error.error_type, ErrorKind::InvalidToken);
    assert!(error.description.contains("invalid ticket service name"), "{error}");
}

/// Without user-to-user, the ticket is encrypted with the long-term key of the service it names.
#[rstest]
#[case::first_service_name(FIRST_SERVICE)]
#[case::second_service_name(SECOND_SERVICE)]
fn kerberos_authenticates_a_client_of_any_configured_service_name_with_its_key(#[case] target_service: &str) {
    let (credentials, mut network_client) = environment();
    let mut client = SspiContext::Kerberos(Kerberos::new_client_from_config(client_config()).unwrap());
    let KerberosServerConfig {
        kerberos_config,
        server_properties,
    } = kerberos_server_config(&credentials);
    let mut server =
        SspiContext::Kerberos(Kerberos::new_server_from_config(kerberos_config, server_properties).unwrap());

    authenticate(
        &mut client,
        ClientRequestFlags::MUTUAL_AUTH | ClientRequestFlags::INTEGRITY | ClientRequestFlags::CONFIDENTIALITY,
        &target_name(target_service),
        &mut server,
        ServerRequestFlags::MUTUAL_AUTH | ServerRequestFlags::INTEGRITY | ServerRequestFlags::CONFIDENTIALITY,
        &credentials,
        &mut network_client,
    )
    .unwrap();
    test_encryption(&mut client, &mut server);
}

#[test]
fn kerberos_refuses_a_client_of_an_unconfigured_service_name() {
    let (credentials, mut network_client) = environment();
    let mut client = SspiContext::Kerberos(Kerberos::new_client_from_config(client_config()).unwrap());
    let KerberosServerConfig {
        kerberos_config,
        server_properties,
    } = kerberos_server_config(&credentials);
    let mut server =
        SspiContext::Kerberos(Kerberos::new_server_from_config(kerberos_config, server_properties).unwrap());

    let error = authenticate(
        &mut client,
        ClientRequestFlags::MUTUAL_AUTH | ClientRequestFlags::INTEGRITY | ClientRequestFlags::CONFIDENTIALITY,
        &target_name(UNCONFIGURED_SERVICE),
        &mut server,
        ServerRequestFlags::MUTUAL_AUTH | ServerRequestFlags::INTEGRITY | ServerRequestFlags::CONFIDENTIALITY,
        &credentials,
        &mut network_client,
    )
    .unwrap_err();

    assert_eq!(error.error_type, ErrorKind::InvalidToken);
    assert!(error.description.contains("invalid ticket service name"), "{error}");
}

// oracle: RFC 4120 §3.2.3: the acceptor selects the key by the encryption type and version of the ticket, so it can have
// others for the same name.
#[rstest]
#[case::integrity(ClientRequestFlags::INTEGRITY, true, false)]
#[case::confidentiality(ClientRequestFlags::INTEGRITY.union(ClientRequestFlags::CONFIDENTIALITY), true, true)]
fn kerberos_authenticates_with_any_key_of_the_service_and_tells_what_the_client_asked_for(
    #[case] client_flags: ClientRequestFlags,
    #[case] integrity: bool,
    #[case] confidentiality: bool,
) {
    let (credentials, mut network_client) = environment();
    let mut client = SspiContext::Kerberos(Kerberos::new_client_from_config(client_config()).unwrap());
    let service: &[&str] = &[FIRST_SERVICE, SERVER_COMPUTER_NAME];
    let mut server_properties = ServerProperties::new(
        service,
        None,
        MAX_TIME_SKEW,
        Some(SecretSlice::from(vec![0x44; 16])),
        Arc::default(),
    )
    .unwrap();
    for key in [vec![0x44; 32], service_key(FIRST_SERVICE)] {
        server_properties
            .add_service_key(service, SecretSlice::from(key))
            .unwrap();
    }
    let kerberos_config = kerberos_server_config(&credentials).kerberos_config;
    let mut server =
        SspiContext::Kerberos(Kerberos::new_server_from_config(kerberos_config, server_properties).unwrap());

    authenticate(
        &mut client,
        ClientRequestFlags::MUTUAL_AUTH | client_flags,
        &target_name(FIRST_SERVICE),
        &mut server,
        ServerRequestFlags::MUTUAL_AUTH,
        &credentials,
        &mut network_client,
    )
    .unwrap();

    let request = server.initiator_request().unwrap();
    assert_eq!(request.integrity, integrity);
    assert_eq!(request.confidentiality, confidentiality);
    assert!(!request.channel_bindings);
    assert_eq!(client.initiator_request(), None);
}
