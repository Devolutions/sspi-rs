//! Logins with the `Negotiate` scheme of HTTP.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use picky::oids;
use picky_asn1::wrapper::{
    Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag2, ExplicitContextTag3, ObjectIdentifierAsn1,
    OctetStringAsn1, Optional,
};
use picky_krb::gss_api::{
    ApplicationTag0, GssApiNegInit, MechType, MechTypeList, NegTokenInit, NegTokenTarg, NegTokenTarg1,
};
use rstest::rstest;
use sspi::credssp::SspiContext;
use sspi::http_negotiate::{ChannelBindingCheck, HttpNegotiateAcceptor, HttpNegotiateResponse};
use sspi::{
    BufferType, ClientRequestFlags, Credentials, CredentialsBuffers, DataRepresentation, ErrorKind, Kerberos,
    KerberosServerConfig, Negotiate, NegotiateConfig, SecurityBuffer, SecurityBufferRef, SecurityStatus, Sspi,
    SspiImpl,
};

use super::kdc::CLIENT_COMPUTER_NAME;
use super::network_client::NetworkClientMock;
use super::service_names::{SECOND_SERVICE, client_config, environment, kerberos_server_config, target_name};

/// The KDC of the tests makes no PAC.
fn new_acceptor(config: KerberosServerConfig) -> HttpNegotiateAcceptor {
    HttpNegotiateAcceptor::new(config).accept_missing_identity()
}

const BINDING: &[u8] = b"tls-server-end-point:0123456789abcdef0123456789abcdef";

/// A browser, or another client of a web server.
struct Client {
    context: SspiContext,
    credentials: Option<CredentialsBuffers>,
    network: NetworkClientMock,
    channel_binding: Option<&'static [u8]>,
}

impl Client {
    fn new(context: SspiContext, credentials: Credentials, network: NetworkClientMock) -> Self {
        Self {
            context,
            credentials: Some(credentials.try_into().unwrap()),
            network,
            channel_binding: None,
        }
    }

    fn step(&mut self, token: Vec<u8>) -> sspi::Result<(SecurityStatus, Vec<u8>)> {
        let target_name = target_name(SECOND_SERVICE);
        let mut input = vec![SecurityBuffer::new(token, BufferType::Token)];
        if let Some(binding) = self.channel_binding {
            let mut data = vec![0; 24];
            data.extend(u32::try_from(binding.len()).unwrap().to_le_bytes());
            data.extend(32u32.to_le_bytes());
            data.extend(binding);
            input.push(SecurityBuffer::new(data, BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = self
            .context
            .initialize_security_context()
            .with_credentials_handle(&mut self.credentials)
            .with_context_requirements(ClientRequestFlags::MUTUAL_AUTH)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(&target_name)
            .with_input(&mut input)
            .with_output(&mut output);
        let status = self
            .context
            .initialize_security_context_impl(&mut builder)?
            .resolve_with_client(&self.network)?
            .status;
        let [output] = output;
        Ok((status, output.buffer))
    }
}

fn kerberos() -> SspiContext {
    SspiContext::Kerberos(Kerberos::new_client_from_config(client_config()).unwrap())
}

fn negotiate() -> SspiContext {
    SspiContext::Negotiate(
        Negotiate::new_client(NegotiateConfig::new(
            Box::new(client_config()),
            Some("kerberos,!ntlm".to_owned()),
            CLIENT_COMPUTER_NAME.into(),
        ))
        .unwrap(),
    )
}

fn header(token: &[u8]) -> String {
    format!("Negotiate {}", BASE64_STANDARD.encode(token))
}

fn token(header: &str) -> Vec<u8> {
    BASE64_STANDARD
        .decode(header.strip_prefix("Negotiate ").unwrap())
        .unwrap()
}

fn challenge(response: HttpNegotiateResponse) -> String {
    let HttpNegotiateResponse::Challenge { www_authenticate } = response else {
        panic!("expected a challenge, got {response:?}");
    };
    www_authenticate
}

// oracle: RFC 4559 5: the server asks with the scheme alone, and the last token of the server is in the 200 response
#[rstest]
#[case::spnego(negotiate())]
#[case::kerberos_alone(kerberos())]
fn client_logs_on_with_one_request(#[case] context: SspiContext) {
    let (credentials, network) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials));
    let mut client = Client::new(context, credentials, network);

    assert_eq!(challenge(acceptor.process(None).unwrap()), "Negotiate");
    assert!(acceptor.client().is_none());

    let (_, first) = client.step(Vec::new()).unwrap();
    let response = acceptor.process(Some(&header(&first))).unwrap();
    let HttpNegotiateResponse::Authenticated {
        www_authenticate: Some(last),
    } = response
    else {
        panic!("unexpected response: {response:?}");
    };

    // The client checks that this is the right server.
    let (status, _) = client.step(token(&last)).unwrap();
    assert_eq!(status, SecurityStatus::Ok);
    let authenticated = acceptor.client().unwrap();
    assert_eq!(authenticated.principal().components(), ["pw13"]);
    assert!(authenticated.identity().is_none());
    assert!(!authenticated.is_channel_bound());

    // A request without the header starts again.
    challenge(acceptor.process(None).unwrap());
    assert!(acceptor.client().is_none());
}

#[rstest]
#[case::bound(Some(BINDING), ChannelBindingCheck::Required, Ok(true))]
#[case::missing(None, ChannelBindingCheck::Required, Err(ErrorKind::BadBindings))]
#[case::missing_and_not_required(None, ChannelBindingCheck::WhenSent, Ok(false))]
#[case::of_another_server(
    Some(b"tls-server-end-point:of another server".as_slice()),
    ChannelBindingCheck::WhenSent,
    Err(ErrorKind::BadBindings)
)]
fn channel_binding(
    #[case] binding: Option<&'static [u8]>,
    #[case] check: ChannelBindingCheck,
    #[case] expected: Result<bool, ErrorKind>,
) {
    let (credentials, network) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials))
        .with_channel_binding(BINDING, check)
        .unwrap();
    let mut client = Client::new(negotiate(), credentials, network);
    client.channel_binding = binding;

    let (_, first) = client.step(Vec::new()).unwrap();
    let result = acceptor.process(Some(&header(&first)));

    assert_eq!(
        result
            .map(|_| acceptor.client().unwrap().is_channel_bound())
            .map_err(|error| error.error_type),
        expected
    );
    assert_eq!(acceptor.client().is_some(), expected.is_ok());
}

#[test]
fn ticket_without_an_identity_is_refused_by_default() {
    let (credentials, network) = environment();
    let mut acceptor = HttpNegotiateAcceptor::new(kerberos_server_config(&credentials));
    let mut client = Client::new(negotiate(), credentials, network);
    let (_, first) = client.step(Vec::new()).unwrap();

    let error = acceptor.process(Some(&header(&first))).unwrap_err();

    assert_eq!(error.error_type, ErrorKind::LogonDenied);
    assert!(acceptor.client().is_none());
}

#[test]
fn replayed_request_is_refused_on_another_connection() {
    let (credentials, network) = environment();
    let config = kerberos_server_config(&credentials);
    let mut client = Client::new(negotiate(), credentials, network);
    let (_, first) = client.step(Vec::new()).unwrap();
    let first = header(&first);

    new_acceptor(config.clone()).process(Some(&first)).unwrap();
    let mut other = new_acceptor(config);

    other.process(Some(&first)).unwrap_err();
    assert!(other.client().is_none());
}

fn mech_types(types: &[oid::ObjectIdentifier]) -> MechTypeList {
    MechTypeList::from(Asn1SequenceOf::from(
        types.iter().cloned().map(MechType::from).collect::<Vec<_>>(),
    ))
}

fn neg_token_init(mech_types: MechTypeList) -> Vec<u8> {
    picky_asn1_der::to_vec(&ApplicationTag0(GssApiNegInit {
        oid: ObjectIdentifierAsn1::from(oids::spnego()),
        neg_token_init: ExplicitContextTag0::from(NegTokenInit {
            mech_types: Optional::from(Some(ExplicitContextTag0::from(mech_types))),
            req_flags: Optional::from(None),
            mech_token: Optional::from(None),
            mech_list_mic: Optional::from(None),
        }),
    }))
    .unwrap()
}

fn neg_token_resp(response_token: Option<Vec<u8>>, mic: Option<Vec<u8>>) -> Vec<u8> {
    picky_asn1_der::to_vec(&NegTokenTarg1::from(NegTokenTarg {
        neg_result: Optional::from(None),
        supported_mech: Optional::from(None),
        response_token: Optional::from(
            response_token.map(|token| ExplicitContextTag2::from(OctetStringAsn1::from(token))),
        ),
        mech_list_mic: Optional::from(mic.map(|mic| ExplicitContextTag3::from(OctetStringAsn1::from(mic)))),
    }))
    .unwrap()
}

/// A client that prefers NTLM: Kerberos takes three requests.
///
/// Gives the headers of the first two, and a function that makes the last one from the answer to the second.
fn log_on_in_three_requests(
    credentials: Credentials,
    network: NetworkClientMock,
) -> (String, String, impl FnOnce(&str) -> String) {
    let mech_types = mech_types(&[oids::ntlm_ssp(), oids::ms_krb5()]);
    let signed = picky_asn1_der::to_vec(&mech_types).unwrap();
    let mut client = Client::new(kerberos(), credentials, network);
    let (_, ap_req) = client.step(Vec::new()).unwrap();

    let last = move |answer: &str| {
        let answer: NegTokenTarg1 = picky_asn1_der::from_bytes(&token(answer)).unwrap();
        client.step(answer.0.response_token.0.unwrap().0.0).unwrap();
        let mut mic = [0; 64];
        let mut signed = signed;
        let mut message = [
            SecurityBufferRef::data_buf(&mut signed),
            SecurityBufferRef::token_buf(&mut mic),
        ];
        client.context.make_signature(0, &mut message, 0).unwrap();
        let mic = message[1].data().to_vec();
        header(&neg_token_resp(None, Some(mic)))
    };
    (
        header(&neg_token_init(mech_types)),
        header(&neg_token_resp(Some(ap_req), None)),
        last,
    )
}

// oracle: RFC 4178 5: the client signs its list of mechanisms when the server does not take the first one
#[test]
fn client_logs_on_with_several_requests() {
    let (credentials, network) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials));
    let (first, second, last) = log_on_in_three_requests(credentials, network);

    challenge(acceptor.process(Some(&first)).unwrap());
    let answer = challenge(acceptor.process(Some(&second)).unwrap());
    // Its list of mechanisms could have been changed on the way.
    assert!(acceptor.client().is_none());
    let response = acceptor.process(Some(&last(&answer))).unwrap();

    assert!(matches!(response, HttpNegotiateResponse::Authenticated { .. }));
    assert_eq!(acceptor.client().unwrap().principal().components(), ["pw13"]);
}

#[test]
fn login_does_not_go_on_with_another_connection() {
    let (credentials, network) = environment();
    let config = kerberos_server_config(&credentials);
    let (first, second, _) = log_on_in_three_requests(credentials, network);
    let mut acceptor = new_acceptor(config.clone());
    challenge(acceptor.process(Some(&first)).unwrap());

    new_acceptor(config).process(Some(&second)).unwrap_err();
}

#[test]
fn request_without_the_header_gives_up_the_login() {
    let (credentials, network) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials));
    let (first, second, _) = log_on_in_three_requests(credentials, network);
    challenge(acceptor.process(Some(&first)).unwrap());

    assert_eq!(challenge(acceptor.process(Some("Basic YTpi")).unwrap()), "Negotiate");
    acceptor.process(Some(&second)).unwrap_err();
}

#[rstest]
#[case::ntlm_alone(b"NTLMSSP\0\x01\0\0\0".to_vec())]
#[case::ntlm_in_spnego(neg_token_init(mech_types(&[oids::ntlm_ssp()])))]
fn ntlm_is_refused_with_a_reason(#[case] token: Vec<u8>) {
    let (credentials, _) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials));

    let error = acceptor.process(Some(&header(&token))).unwrap_err();

    assert_eq!(error.error_type, ErrorKind::UnsupportedFunction);
    assert!(error.description.contains("NTLM is not supported"), "{error}");
}

#[test]
fn login_works_after_an_error() {
    let (credentials, network) = environment();
    let mut acceptor = new_acceptor(kerberos_server_config(&credentials));
    let mut client = Client::new(negotiate(), credentials, network);

    for invalid in ["Negotiate", "Negotiate !", "Negotiate AAAA", "Negotiate YA=="] {
        acceptor.process(Some(invalid)).unwrap_err();
    }

    let (_, first) = client.step(Vec::new()).unwrap();
    acceptor.process(Some(&header(&first))).unwrap();
    assert!(acceptor.client().is_some());
}
