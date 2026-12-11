//! Smart card logon: the client authenticates to the KDC with PKINIT instead of a password.

use std::sync::Mutex;

use oid::ObjectIdentifier;
use picky::key::PrivateKey;
use picky_asn1_x509::{Certificate, oids};
use picky_krb::constants::error_codes::{
    KDC_ERR_CANT_VERIFY_CERTIFICATE, KDC_ERR_CLIENT_NAME_MISMATCH, KDC_ERR_INCONSISTENT_KEY_PURPOSE,
    KDC_ERR_INVALID_CERTIFICATE, KDC_ERROR_CLIENT_NOT_TRUSTED, KDC_ERROR_INVALID_SIG,
};
use picky_krb::messages::KrbError;
use rstest::rstest;
use sspi::generator::NetworkRequest;
use sspi::{SmartCardIdentity, SmartCardType};
use time::Duration;

use super::kdc::pki::{Identity, Validity, smart_card_logon_purposes};
use super::kdc::pkinit::Pkinit;
use super::*;

const REALM: &str = "EXAMPLE.COM";
const USER_PRINCIPAL_NAME: &str = "pw13@example.com";
const PIN: &str = "98273645";
const RSA_KEY: &str = include_str!("../../../../test_assets/rsa_2048.key");
const P256_KEY: &str = include_str!("../../../../test_assets/ec_p256.key");

const CLIENT_FLAGS: ClientRequestFlags = ClientRequestFlags::MUTUAL_AUTH
    .union(ClientRequestFlags::INTEGRITY)
    .union(ClientRequestFlags::SEQUENCE_DETECT)
    .union(ClientRequestFlags::REPLAY_DETECT)
    .union(ClientRequestFlags::CONFIDENTIALITY);
const SERVER_FLAGS: ServerRequestFlags = ServerRequestFlags::MUTUAL_AUTH
    .union(ServerRequestFlags::INTEGRITY)
    .union(ServerRequestFlags::SEQUENCE_DETECT)
    .union(ServerRequestFlags::REPLAY_DETECT)
    .union(ServerRequestFlags::CONFIDENTIALITY);

/// A domain with a CA that issues the certificates of the KDC and of the smart card.
struct ScardEnvironment {
    ca: Identity,
    pkinit: Pkinit,
    card: SmartCardIdentity,
}

/// The outcome of the first client call, which runs the whole AS and TGS exchanges.
struct Logon {
    result: sspi::Result<SecurityStatus>,
    /// The error codes of the KRB-ERROR messages that the KDC sent, in order.
    kdc_errors: Vec<u32>,
}

/// Forwards the requests of the client to the KDC mock and records the error codes of its KRB-ERROR messages.
struct RecordingNetworkClient {
    kdc: NetworkClientMock,
    kdc_errors: Mutex<Vec<u32>>,
}

impl NetworkClient for RecordingNetworkClient {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let response = self.kdc.send(request)?;
        // The message follows its 4-byte length, as on a TCP connection.
        if let Ok(error) = picky_asn1_der::from_bytes::<KrbError>(&response[4..]) {
            self.kdc_errors.lock().unwrap().push(error.0.error_code.0);
        }

        Ok(response)
    }
}

impl ScardEnvironment {
    fn new(card_key: &str) -> Self {
        let ca = Identity::root_ca("Test CA");
        let kdc = ca.issue_kdc(REALM);
        let card = ca.issue_smart_card(USER_PRINCIPAL_NAME, PrivateKey::from_pem_str(card_key).unwrap());

        Self {
            card: SmartCardIdentity {
                username: USER_PRINCIPAL_NAME.to_owned(),
                certificate: Certificate::from(card.cert),
                ca_cert: Some(Certificate::from(ca.cert.clone())),
                reader_name: "Test Reader".to_owned(),
                card_name: None,
                container_name: None,
                csp_name: "Microsoft Base Smart Card Crypto Provider".to_owned(),
                pin: PIN.as_bytes().to_vec().into(),
                private_key: Some(card.key.into()),
                scard_type: SmartCardType::Emulated {
                    scard_pin: PIN.as_bytes().to_vec().into(),
                },
            },
            pkinit: Pkinit::new(vec![kdc.cert], kdc.key, ca.cert.clone()),
            ca,
        }
    }

    /// Runs the first client call, which logs on to the KDC and gets the service ticket.
    fn logon(self) -> Logon {
        let KrbEnvironment {
            realm,
            keys,
            target_name,
            ..
        } = init_krb_environment();
        let network_client = RecordingNetworkClient {
            kdc: NetworkClientMock {
                kdc: KdcMock::new(realm, keys, HashMap::new(), Validators::default()).with_pkinit(self.pkinit),
            },
            kdc_errors: Mutex::new(Vec::new()),
        };

        let mut client = spnego_client();
        let mut credentials = Some(Credentials::from(self.card).try_into().unwrap());
        let mut input_token = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut output_token = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = client
            .initialize_security_context()
            .with_credentials_handle(&mut credentials)
            .with_context_requirements(CLIENT_FLAGS)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(&target_name)
            .with_input(&mut input_token)
            .with_output(&mut output_token);

        let result = client
            .initialize_security_context_impl(&mut builder)
            .unwrap()
            .resolve_with_client(&network_client)
            .map(|result| result.status);

        Logon {
            result,
            kdc_errors: network_client.kdc_errors.into_inner().unwrap(),
        }
    }
}

fn rsa_card_key() -> PrivateKey {
    PrivateKey::from_pem_str(RSA_KEY).unwrap()
}

/// Issues a certificate for the key of the RSA smart card.
fn rsa_card_certificate(
    issuer: &Identity,
    user_principal_name: &str,
    validity: Validity,
    extended_key_usage: Vec<ObjectIdentifier>,
) -> Certificate {
    Certificate::from(
        issuer
            .issue_user(user_principal_name, rsa_card_key(), validity, extended_key_usage)
            .cert,
    )
}

fn spnego_client() -> SspiContext {
    let config = KerberosConfig::new(
        KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
        CLIENT_COMPUTER_NAME.into(),
    );

    SspiContext::Negotiate(
        Negotiate::new_client(NegotiateConfig::new(
            Box::new(config),
            Some("kerberos,ntlm".into()),
            CLIENT_COMPUTER_NAME.into(),
        ))
        .unwrap(),
    )
}

fn spnego_server(service_name: PrincipalName, ticket_decryption_key: Vec<u8>) -> SspiContext {
    let config = KerberosServerConfig {
        kerberos_config: KerberosConfig::new(
            KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
            SERVER_COMPUTER_NAME.into(),
        ),
        server_properties: ServerProperties {
            mech_types: MechTypeList::from(Vec::new()),
            max_time_skew: MAX_TIME_SKEW,
            ticket_decryption_key: Some(ticket_decryption_key.into()),
            service_name,
            additional_service_keys: Vec::new(),
            user: None,
            client: None,
            authenticators_cache: Default::default(),
        },
    };
    // The server knows the user, but not a password: the service ticket authenticates the client.
    let user = AuthIdentity {
        username: Username::parse(USER_PRINCIPAL_NAME).unwrap(),
        password: String::new().into(),
    };

    SspiContext::Negotiate(
        Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(config),
                Some("kerberos,ntlm".into()),
                SERVER_COMPUTER_NAME.into(),
            ),
            vec![user],
        )
        .unwrap(),
    )
}

/// The client and the server derive the same keys from a logon with each supported card key type.
// oracle: spec RFC 4556 §3.2.3.1 and RFC 5349 §4 (the KDC mock derives the AS reply key from them)
#[rstest]
#[case::rsa_card_with_diffie_hellman(RSA_KEY)]
#[case::p256_card_with_ecdh(P256_KEY)]
fn spnego_scard_logon(#[case] card_key: &str) {
    let ScardEnvironment { pkinit, card, .. } = ScardEnvironment::new(card_key);
    let KrbEnvironment {
        realm,
        keys,
        target_name,
        target_service_name,
        ..
    } = init_krb_environment();

    let capture = LogCapture::start(tracing::Level::DEBUG);
    LogCapture::record_secret("smart card PIN", PIN.as_bytes());
    let private_key = PrivateKey::from_pem_str(card_key).unwrap();
    LogCapture::record_secret("smart card private key PEM", card_key.as_bytes());
    LogCapture::record_secret(
        "smart card private key PEM",
        private_key.to_pem_str().unwrap().as_bytes(),
    );
    LogCapture::record_secret("smart card private key DER", &private_key.to_pkcs8().unwrap());

    let mut server = spnego_server(
        target_service_name.clone(),
        keys[&UserName(target_service_name)].clone(),
    );
    // The KDC has no password of the user.
    let kdc = KdcMock::new(realm, keys, HashMap::new(), Validators::default()).with_pkinit(pkinit);

    run_kerberos(
        &mut spnego_client(),
        &mut Some(Credentials::from(card).try_into().unwrap()),
        CLIENT_FLAGS,
        &target_name,
        &mut server,
        &mut None,
        SERVER_FLAGS,
        &mut NetworkClientMock { kdc },
        3,
        SpnegoKerberosContextValidator,
    );

    capture.assert_no_secrets();
}

/// The KDC rejects a card certificate that does not bind the key of the card to the user for a smart card logon.
// oracle: spec RFC 4556 §3.2.2 (the error code of each check of the client certificate)
#[rstest]
#[case::issued_by_another_ca(
    |_: &Identity| Certificate::from(Identity::root_ca("Another CA").issue_smart_card(USER_PRINCIPAL_NAME, rsa_card_key()).cert),
    KDC_ERR_CANT_VERIFY_CERTIFICATE,
)]
#[case::signature_of_the_ca_altered(
    |ca: &Identity| {
        let mut certificate = Certificate::from(ca.issue_smart_card(USER_PRINCIPAL_NAME, rsa_card_key()).cert);
        certificate.signature_value.0.payload_view_mut()[0] ^= 1;
        certificate
    },
    KDC_ERR_INVALID_CERTIFICATE,
)]
#[case::for_another_key(
    |ca: &Identity| Certificate::from(ca.issue_smart_card(USER_PRINCIPAL_NAME, PrivateKey::generate_rsa(1024).unwrap()).cert),
    KDC_ERROR_INVALID_SIG,
)]
#[case::expired(
    |ca: &Identity| rsa_card_certificate(
        ca,
        USER_PRINCIPAL_NAME,
        Validity { from: Duration::days(-2), to: Duration::days(-1) },
        smart_card_logon_purposes(),
    ),
    KDC_ERROR_CLIENT_NOT_TRUSTED,
)]
#[case::not_yet_valid(
    |ca: &Identity| rsa_card_certificate(
        ca,
        USER_PRINCIPAL_NAME,
        Validity { from: Duration::days(1), to: Duration::days(2) },
        smart_card_logon_purposes(),
    ),
    KDC_ERROR_CLIENT_NOT_TRUSTED,
)]
#[case::of_another_user(
    |ca: &Identity| rsa_card_certificate(ca, "user@example.com", Validity::CURRENT, smart_card_logon_purposes()),
    KDC_ERR_CLIENT_NAME_MISMATCH,
)]
#[case::for_tls_client_authentication_only(
    |ca: &Identity| rsa_card_certificate(ca, USER_PRINCIPAL_NAME, Validity::CURRENT, vec![oids::kp_client_auth()]),
    KDC_ERR_INCONSISTENT_KEY_PURPOSE,
)]
fn card_certificate_rejected_by_the_kdc_fails_the_logon(
    #[case] issue_card_certificate: fn(&Identity) -> Certificate,
    #[case] kdc_error: u32,
) {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.card.certificate = issue_card_certificate(&environment.ca);

    let Logon { result, kdc_errors } = environment.logon();

    result.unwrap_err();
    assert_eq!(kdc_errors.last(), Some(&kdc_error));
}
