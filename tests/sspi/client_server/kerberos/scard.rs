//! Smart card logon: the client authenticates to the KDC with PKINIT instead of a password.

use std::sync::Mutex;

use oid::ObjectIdentifier;
use picky::key::PrivateKey;
use picky::x509::Cert;
use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::wrapper::{BitStringAsn1, ExplicitContextTag2, Optional};
use picky_asn1_x509::content_info::ContentValue;
use picky_asn1_x509::signed_data::{CertificateChoices, SignedData};
use picky_asn1_x509::{Certificate, oids};
use picky_krb::constants::error_codes::{
    KDC_ERR_CANT_VERIFY_CERTIFICATE, KDC_ERR_CLIENT_NAME_MISMATCH, KDC_ERR_ETYPE_NOSUPP,
    KDC_ERR_INCONSISTENT_KEY_PURPOSE, KDC_ERR_INVALID_CERTIFICATE, KDC_ERR_POLICY, KDC_ERROR_CLIENT_NOT_TRUSTED,
    KDC_ERROR_INVALID_SIG,
};
use picky_krb::constants::types::{NT_ENTERPRISE, PA_ENC_TIMESTAMP, PA_PK_AS_REQ};
use picky_krb::data_types::{KerberosTime, PaData};
use picky_krb::messages::{AsReq, KrbError};
use picky_krb::pkinit::KdcDhKeyInfo;
use rstest::rstest;
use sspi::generator::NetworkRequest;
use sspi::{SmartCardIdentity, SmartCardType};
use time::Duration;

use super::kdc::pki::{Identity, Validity, smart_card_logon_purposes};
use super::kdc::pkinit::{
    ClientAuthPack, Pkinit, decode_auth_pack, decode_signed_auth_pack, signing_certificate, verify_signed_auth_pack,
};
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
    enforce_kdc_ca_cert: bool,
}

/// The outcome of the first client call, which runs the whole AS and TGS exchanges.
struct Logon {
    result: sspi::Result<SecurityStatus>,
    requests: KdcRequests,
    /// The error codes of the KRB-ERROR messages that the KDC sent, in order.
    kdc_errors: Vec<u32>,
}

/// The requests that the KDC received.
#[derive(Default)]
struct KdcRequests {
    as_reqs: Vec<AsReq>,
    tgs_req_count: usize,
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
    /// The client trusts the CA and requires the KDC certificate to be verified.
    fn new(card_key: &str) -> Self {
        let ca = Identity::root_ca("Test CA");
        let kdc = ca.issue_kdc(REALM, Validity::CURRENT);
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
            enforce_kdc_ca_cert: true,
        }
    }

    /// Replaces the KDC certificate, and sends the intermediate CA certificates along with it.
    fn set_kdc(&mut self, kdc: Identity, intermediates: &[Cert]) {
        self.pkinit.certificates = std::iter::once(kdc.cert).chain(intermediates.iter().cloned()).collect();
        self.pkinit.key = kdc.key;
    }

    fn spnego_client(&self) -> SspiContext {
        let config = KerberosConfig::new(
            KdcResolution::KdcUrl(Some(Url::parse(KDC_URL).unwrap())),
            CLIENT_COMPUTER_NAME.into(),
        )
        .with_enforce_kdc_ca_cert(self.enforce_kdc_ca_cert);

        // NTLM stays enabled, so a test that expects an error also checks that the client does not fall back to it.
        SspiContext::Negotiate(
            Negotiate::new_client(NegotiateConfig::new(
                Box::new(config),
                Some("kerberos,ntlm".into()),
                CLIENT_COMPUTER_NAME.into(),
            ))
            .unwrap(),
        )
    }

    /// Logs on to the KDC and gets the service ticket.
    fn logon(self, configure_kdc: impl FnOnce(KdcMock) -> KdcMock) -> Logon {
        let KrbEnvironment {
            realm,
            keys,
            target_name,
            ..
        } = init_krb_environment();
        let mut client = self.spnego_client();
        let requests = Arc::new(Mutex::new(KdcRequests::default()));
        let (as_requests, tgs_requests) = (Arc::clone(&requests), Arc::clone(&requests));
        let validators = Validators {
            as_req: Box::new(move |as_req| as_requests.lock().unwrap().as_reqs.push(as_req.clone())),
            tgs_req: Box::new(move |_| tgs_requests.lock().unwrap().tgs_req_count += 1),
        };
        let network_client = RecordingNetworkClient {
            kdc: NetworkClientMock {
                kdc: configure_kdc(KdcMock::new(realm, keys, HashMap::new(), validators).with_pkinit(self.pkinit)),
            },
            kdc_errors: Mutex::new(Vec::new()),
        };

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
        if result.is_ok() {
            // A fallback to NTLM also returns a token.
            SpnegoKerberosContextValidator.validate_client(0, &client);
        }

        let requests = std::mem::take(&mut *requests.lock().unwrap());
        Logon {
            result,
            requests,
            kdc_errors: network_client.kdc_errors.into_inner().unwrap(),
        }
    }

    /// Establishes the security context with the server and exchanges protected messages with it.
    fn authenticate(self, configure_kdc: impl FnOnce(KdcMock) -> KdcMock) {
        let KrbEnvironment {
            realm,
            keys,
            target_name,
            target_service_name,
            ..
        } = init_krb_environment();
        let mut client = self.spnego_client();
        let mut server = spnego_server(
            target_service_name.clone(),
            keys[&UserName(target_service_name)].clone(),
        );
        // The KDC has no password of the user.
        let kdc = KdcMock::new(realm, keys, HashMap::new(), Validators::default()).with_pkinit(self.pkinit);

        run_kerberos(
            &mut client,
            &mut Some(Credentials::from(self.card).try_into().unwrap()),
            CLIENT_FLAGS,
            &target_name,
            &mut server,
            &mut None,
            SERVER_FLAGS,
            &mut NetworkClientMock {
                kdc: configure_kdc(kdc),
            },
            3,
            SpnegoKerberosContextValidator,
        );
    }
}

impl Logon {
    /// Returns the error of a logon that the client gave up after the AS exchange with PKINIT.
    fn expect_failed_pkinit(self) -> sspi::Error {
        let error = self.result.expect_err("the logon should fail");
        let [_, as_req] = self.requests.as_reqs.as_slice() else {
            panic!("the client should send exactly two AS-REQs");
        };
        assert_eq!(pa_datas(as_req, &PA_PK_AS_REQ).len(), 1);
        assert_eq!(
            self.requests.tgs_req_count, 0,
            "the client should not use the rejected reply"
        );

        error
    }

    /// Returns the AS-REQ without pre-authentication and the one with PKINIT of a successful logon.
    fn expect_as_reqs(self) -> [AsReq; 2] {
        assert_eq!(self.result.unwrap(), SecurityStatus::ContinueNeeded);

        self.requests
            .as_reqs
            .try_into()
            .expect("the client should send exactly two AS-REQs")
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

fn pa_datas<'a>(as_req: &'a AsReq, padata_type: &[u8]) -> Vec<&'a PaData> {
    as_req
        .0
        .padata
        .0
        .iter()
        .flat_map(|padata| &padata.0.0)
        .filter(|pa_data| pa_data.padata_type.0.0 == padata_type)
        .collect()
}

/// Decodes the `AuthPack` of the AS-REQ with the code of the KDC.
fn auth_pack(as_req: &AsReq) -> ClientAuthPack {
    let signed_data = decode_signed_auth_pack(&pa_datas(as_req, &PA_PK_AS_REQ)[0].padata_data.0.0).unwrap();
    let client_cert = signing_certificate(&signed_data).unwrap();

    decode_auth_pack(verify_signed_auth_pack(&signed_data, &client_cert).unwrap()).unwrap()
}

fn krb_strings(name: &PrincipalName) -> Vec<&str> {
    name.name_string.0.0.iter().map(|part| part.0.as_utf8()).collect()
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
    let capture = LogCapture::start(tracing::Level::DEBUG);
    LogCapture::record_secret("smart card PIN", PIN.as_bytes());
    let private_key = PrivateKey::from_pem_str(card_key).unwrap();
    LogCapture::record_secret("smart card private key PEM", card_key.as_bytes());
    LogCapture::record_secret(
        "smart card private key PEM",
        private_key.to_pem_str().unwrap().as_bytes(),
    );
    LogCapture::record_secret("smart card private key DER", &private_key.to_pkcs8().unwrap());

    ScardEnvironment::new(card_key).authenticate(|kdc| kdc);

    capture.assert_no_secrets();
}

/// The AS reply key is as long as the key of the encryption type that the KDC selects, not of the strongest one.
// oracle: spec RFC 4556 §3.2.3.1 (octetstring2key truncates to the key-generation seed length of the enctype)
#[rstest]
#[case::rsa_card_with_diffie_hellman(RSA_KEY)]
#[case::p256_card_with_ecdh(P256_KEY)]
fn aes128_reply_key_is_supported(#[case] card_key: &str) {
    ScardEnvironment::new(card_key).authenticate(KdcMock::aes128_user_key);
}

// oracle: spec RFC 4556 §3.2.4 and RFC 5280 §6.1 (the KDC certificate has a path to a trust anchor)
#[test]
fn kdc_certificate_issued_by_an_intermediate_ca_is_accepted() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    let intermediate = environment.ca.issue_ca("Intermediate CA");
    environment.set_kdc(
        intermediate.issue_kdc(REALM, Validity::CURRENT),
        std::slice::from_ref(&intermediate.cert),
    );

    environment.authenticate(|kdc| kdc);
}

// oracle: mutant the system trust store is enforced even if `enforce_kdc_ca_cert` is not set
#[test]
fn unverified_kdc_certificate_is_accepted_without_ca_and_enforcement() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.card.ca_cert = None;
    environment.enforce_kdc_ca_cert = false;

    environment.authenticate(|kdc| kdc);
}

/// The configured CA is the only trust anchor, so the client rejects a KDC that it does not vouch for.
// oracle: spec RFC 5280 §6.1.3 (signature, validity period and issuer name) and §6.1.4 (the issuer is a CA)
#[rstest]
#[case::issued_by_another_ca(|environment: &mut ScardEnvironment| {
    environment.set_kdc(Identity::root_ca("Another CA").issue_kdc(REALM, Validity::CURRENT), &[]);
})]
#[case::issued_by_a_ca_with_the_same_name_and_another_key(|environment: &mut ScardEnvironment| {
    environment.set_kdc(Identity::root_ca("Test CA").issue_kdc(REALM, Validity::CURRENT), &[]);
})]
#[case::another_ca_sent_in_the_reply(|environment: &mut ScardEnvironment| {
    let ca = Identity::root_ca("Another CA");
    environment.set_kdc(ca.issue_kdc(REALM, Validity::CURRENT), std::slice::from_ref(&ca.cert));
})]
#[case::intermediate_ca_missing_in_the_reply(|environment: &mut ScardEnvironment| {
    let intermediate = environment.ca.issue_ca("Intermediate CA");
    environment.set_kdc(intermediate.issue_kdc(REALM, Validity::CURRENT), &[]);
})]
#[case::issued_with_a_smart_card_certificate(|environment: &mut ScardEnvironment| {
    let user = environment.ca.issue_smart_card("user@example.com", PrivateKey::generate_rsa(1024).unwrap());
    environment.set_kdc(user.issue_kdc(REALM, Validity::CURRENT), std::slice::from_ref(&user.cert));
})]
#[case::expired(|environment: &mut ScardEnvironment| {
    let validity = Validity { from: Duration::days(-2), to: Duration::hours(-1) };
    environment.set_kdc(environment.ca.issue_kdc(REALM, validity), &[]);
})]
#[case::not_yet_valid(|environment: &mut ScardEnvironment| {
    let validity = Validity { from: Duration::hours(1), to: Duration::days(2) };
    environment.set_kdc(environment.ca.issue_kdc(REALM, validity), &[]);
})]
fn kdc_certificate_is_rejected(#[case] configure: fn(&mut ScardEnvironment)) {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    // The client always verifies the KDC certificate against a configured CA.
    environment.enforce_kdc_ca_cert = false;
    configure(&mut environment);

    let error = environment.logon(|kdc| kdc).expect_failed_pkinit();

    // oracle: mutant the logon fails for another reason than the certificate
    assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
}

// oracle: spec RFC 4556 §3.2.4 (the KDC certificate must be validated, so it needs a trust anchor)
#[test]
fn kdc_certificate_unknown_to_the_system_is_rejected_with_enforcement() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.card.ca_cert = None;

    let error = environment.logon(|kdc| kdc).expect_failed_pkinit();

    // oracle: mutant the logon fails for another reason than the certificate
    assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
}

/// The trusted certificate of the KDC does not authenticate a reply that its key did not sign.
///
/// The reply key stays correct in every case, so nothing but the verification of the signature rejects the reply.
// oracle: spec RFC 4556 §3.2.4 and RFC 5652 §5.4, §5.6 (signature over the attributes, digest of the content)
#[rstest]
#[case::signed_with_another_key(|pkinit: &mut Pkinit| pkinit.key = PrivateKey::generate_rsa(1024).unwrap())]
#[case::content_altered_after_signing(|pkinit: &mut Pkinit| pkinit.alter_signed_data = Box::new(extend_key_lifetime))]
fn forged_kdc_reply_is_rejected(#[case] forge: fn(&mut Pkinit)) {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    forge(&mut environment.pkinit);

    environment.logon(|kdc| kdc).expect_failed_pkinit();
}

fn extend_key_lifetime(signed_data: &mut SignedData) {
    let Some(ContentValue::Data(content)) = signed_data.content_info.content.as_mut().map(|content| &mut content.0)
    else {
        panic!("the reply should have the KDCDHKeyInfo");
    };
    let mut key_info: KdcDhKeyInfo = picky_asn1_der::from_bytes(&content.0).unwrap();
    set_key_expiration(&mut key_info, Duration::days(365));
    content.0 = picky_asn1_der::to_vec(&key_info).unwrap();
}

/// Sets the `dhKeyExpiration`, relative to the current time.
fn set_key_expiration(key_info: &mut KdcDhKeyInfo, expiration: Duration) {
    key_info.dh_key_expiration = Optional::from(Some(ExplicitContextTag2::from(KerberosTime::from(
        GeneralizedTime::from(OffsetDateTime::now_utc() + expiration),
    ))));
}

/// A signed reply of the genuine KDC is not valid forever, and not for every request.
///
/// The reply key stays correct in every case, so nothing but the check of the signed field rejects the reply.
// oracle: spec RFC 4556 §3.2.3.1 (the nonce and the dhKeyExpiration of the KDCDHKeyInfo)
#[rstest]
#[case::expired_key(RSA_KEY, |key_info: &mut KdcDhKeyInfo| set_key_expiration(key_info, Duration::minutes(-1)))]
#[case::nonce_with_a_reused_key(RSA_KEY, |key_info: &mut KdcDhKeyInfo| key_info.nonce.0 = IntegerAsn1::from(vec![1]))]
// The reply keeps the serverDHNonce, because the client rejects every reply without it.
// It is an ECDH reply, because the client rejects every Diffie-Hellman reply without the dhKeyExpiration.
#[case::nonce_of_another_request_with_an_ephemeral_key(P256_KEY, |key_info: &mut KdcDhKeyInfo| {
    key_info.dh_key_expiration = Optional::from(None);
    key_info.nonce.0 = IntegerAsn1::from(vec![1]);
})]
fn stale_kdc_reply_is_rejected(#[case] card_key: &str, #[case] alter_key_info: fn(&mut KdcDhKeyInfo)) {
    let mut environment = ScardEnvironment::new(card_key);
    environment.pkinit.alter_key_info = Box::new(alter_key_info);

    let error = environment.logon(|kdc| kdc).expect_failed_pkinit();

    // oracle: mutant the logon fails for another reason than the stale field
    assert_eq!(error.error_type, ErrorKind::InvalidToken);
}

/// A public key of 1 makes the shared secret 1, whatever the key of the client is.
// oracle: spec RFC 2631 §2.1.5 (the public key is in the interval [2, p - 1])
#[test]
fn degenerate_kdc_public_key_is_rejected() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.pkinit.alter_key_info = Box::new(|key_info| {
        let public_key = picky_asn1_der::to_vec(&IntegerAsn1::from(vec![1])).unwrap();
        key_info.subject_public_key.0 = BitStringAsn1::from(BitString::with_bytes(public_key));
    });

    let error = environment.logon(|kdc| kdc).expect_failed_pkinit();

    // oracle: mutant the client derives a key from the public key, which fails to decrypt the AS-REP
    assert_eq!(error.error_type, ErrorKind::InvalidToken);
}

// oracle: spec RFC 4120 §3.1.5 (the nonce of the encrypted part matches the one of the request)
#[test]
fn as_rep_with_the_nonce_of_another_request_is_rejected() {
    ScardEnvironment::new(RSA_KEY)
        .logon(KdcMock::wrong_as_rep_nonce)
        .expect_failed_pkinit();
}

/// The client asks the KDC for a TGT by the user principal name, and authenticates with PKINIT only.
// oracle: spec RFC 4120 §5.4.1, §7.3, RFC 6806 §5 (NT-ENTERPRISE) and RFC 4556 §3.2.1
#[rstest]
#[case::rsa_card(RSA_KEY)]
#[case::p256_card(P256_KEY)]
fn as_req_identifies_the_card_user(#[case] card_key: &str) {
    let [initial, pkinit] = ScardEnvironment::new(card_key).logon(|kdc| kdc).expect_as_reqs();

    assert_eq!(pa_datas(&initial, &PA_PK_AS_REQ).len(), 0);
    assert_eq!(pa_datas(&pkinit, &PA_PK_AS_REQ).len(), 1);
    for as_req in [&initial, &pkinit] {
        // oracle: mutant the client also sends a PA-ENC-TIMESTAMP, which needs a password that a card user does not have
        assert_eq!(pa_datas(as_req, &PA_ENC_TIMESTAMP).len(), 0);

        let body = &as_req.0.req_body.0;
        let cname = &body.cname.0.as_ref().unwrap().0;
        assert_eq!(cname.name_type.0.0, [NT_ENTERPRISE]);
        assert_eq!(krb_strings(cname), [USER_PRINCIPAL_NAME]);
        assert_eq!(body.realm.0.0.as_utf8(), REALM);
        let sname = &body.sname.0.as_ref().unwrap().0;
        assert_eq!(sname.name_type.0.0, [NT_SRV_INST]);
        assert_eq!(krb_strings(sname), ["krbtgt", REALM]);
    }
}

/// The KDC mock verifies the signature, the checksum and the domain parameters.
/// This test checks the values of the other fields, but not that their encoding is DER.
// oracle: spec RFC 4556 §3.2.1 (steps 6, 7 and 9) and RFC 4120 §5.2.4 (Microseconds)
#[rstest]
#[case::rsa_card(RSA_KEY)]
#[case::p256_card(P256_KEY)]
fn pa_pk_as_req_has_the_card_certificate_and_the_current_time(#[case] card_key: &str) {
    let environment = ScardEnvironment::new(card_key);
    let card_certificate = picky_asn1_der::to_vec(&environment.card.certificate).unwrap();
    // KerberosTime stores whole seconds, so the ctime can precede the start by less than a second.
    let before = OffsetDateTime::now_utc() - Duration::seconds(1);
    let [_, as_req] = environment.logon(|kdc| kdc).expect_as_reqs();
    let after = OffsetDateTime::now_utc();

    let signed_data = decode_signed_auth_pack(&pa_datas(&as_req, &PA_PK_AS_REQ)[0].padata_data.0.0).unwrap();
    let certificates = &signed_data.certificates.0.0;
    assert!(
        matches!(certificates.as_slice(), [CertificateChoices::Certificate(certificate)]
            if certificate.0 == card_certificate),
        "the client should send the card certificate without the root CA certificate: {certificates:?}"
    );

    let ClientAuthPack {
        pk_authenticator,
        dh_nonce,
        ..
    } = auth_pack(&as_req);
    let ctime = OffsetDateTime::try_from(pk_authenticator.ctime.0.0).unwrap();
    assert!((before..=after).contains(&ctime), "{ctime} is not the current time");
    let cusec = pk_authenticator
        .cusec
        .0
        .as_unsigned_bytes_be()
        .iter()
        .fold(0_u64, |value, octet| (value << 8) | u64::from(*octet));
    assert!(cusec <= 999_999, "{cusec} is not the microsecond part of a timestamp");
    assert_eq!(dh_nonce.len(), 32, "the client supports AES256 keys");
}

/// A nonce that the client repeats lets an attacker replay a KDC reply.
// oracle: spec RFC 4120 §5.4.1 and RFC 4556 §3.2.1 (steps 6 and 9: the nonces are chosen randomly)
#[rstest]
#[case::rsa_card(RSA_KEY)]
#[case::p256_card(P256_KEY)]
fn every_logon_has_its_own_nonces(#[case] card_key: &str) {
    let [first, second] = [(); 2].map(|()| {
        let [_, as_req] = ScardEnvironment::new(card_key).logon(|kdc| kdc).expect_as_reqs();
        (auth_pack(&as_req), as_req.0.req_body.0.nonce.0)
    });

    assert_ne!(first.1, second.1);
    assert_ne!(first.0.pk_authenticator.nonce, second.0.pk_authenticator.nonce);
    assert_ne!(first.0.dh_nonce, second.0.dh_nonce);
}

// oracle: mutant the client gives up on a clock skew, or retries with the timestamp of its own clock
#[rstest]
#[case::kdc_ahead(Duration::seconds(15))]
#[case::kdc_behind(Duration::seconds(-15))]
fn clock_skew_is_corrected_with_a_new_signature(#[case] clock_offset: Duration) {
    let Logon { result, requests, .. } =
        ScardEnvironment::new(RSA_KEY).logon(|kdc| kdc.with_clock_offset(clock_offset));

    assert_eq!(result.unwrap(), SecurityStatus::ContinueNeeded);
    let [_, skewed, corrected] = requests.as_reqs.as_slice() else {
        panic!("the client should retry PKINIT once");
    };
    let [skewed, corrected] = [skewed, corrected]
        .map(|as_req| OffsetDateTime::try_from(auth_pack(as_req).pk_authenticator.ctime.0.0).unwrap());
    assert!(
        (corrected - skewed - clock_offset).abs() <= Duration::seconds(2),
        "{corrected} does not follow the KDC clock"
    );
}

/// The Windows Server 2016 KDC answers the AS-REQ of a smart card user without pre-authentication with this error.
// oracle: regression Devolutions/sspi-rs#790
#[test]
fn etype_nosupp_error_is_a_preauth_hint_for_a_smart_card() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.pkinit.preauth_required_error = KDC_ERR_ETYPE_NOSUPP;

    environment.authenticate(|kdc| kdc);
}

// oracle: spec RFC 4120 §3.1.6 (the client interprets a KRB_ERROR as an error)
#[test]
fn other_error_ends_the_logon_without_pkinit() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.pkinit.preauth_required_error = KDC_ERR_POLICY;

    let Logon { result, requests, .. } = environment.logon(|kdc| kdc);

    result.unwrap_err();
    assert_eq!(requests.as_reqs.len(), 1);
}

/// The KDC rejects a card certificate that does not bind the key of the card to the user for a smart card logon.
/// The client neither retries the request nor falls back to NTLM.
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

    let logon = environment.logon(|kdc| kdc);

    assert_eq!(logon.kdc_errors.last(), Some(&kdc_error));
    logon.expect_failed_pkinit();
}

// oracle: mutant the emulated card signs with a wrong PIN
#[test]
fn wrong_pin_fails_the_logon_without_pkinit() {
    let mut environment = ScardEnvironment::new(RSA_KEY);
    environment.card.pin = b"11111111".to_vec().into();

    let Logon { result, requests, .. } = environment.logon(|kdc| kdc);

    result.unwrap_err();
    let [as_req] = requests.as_reqs.as_slice() else {
        panic!("the client should send only the AS-REQ without pre-authentication");
    };
    assert_eq!(pa_datas(as_req, &PA_PK_AS_REQ).len(), 0);
}
