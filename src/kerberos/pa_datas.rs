use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{KerberosStringAsn1, PaData};
use picky_krb::messages::AsRep;
#[cfg(feature = "scard")]
use picky_krb::messages::AsReq;
use time::OffsetDateTime;

use crate::kerberos::client::extractors::{SessionKey, extract_checked_session_key, password_key};
#[cfg(feature = "scard")]
use crate::kerberos::client::extractors::{as_req_checksum_request, check_as_req_checksum, decrypt_checked_as_rep};
use crate::kerberos::client::generators::{
    GenerateAsPaDataOptions as AuthIdentityPaDataOptions, GenerateKeytabPaDataOptions,
    generate_pa_datas_for_as_req_at as generate_password_based_at,
    generate_pa_datas_for_as_req_with_key_at as generate_keytab_based_at,
};
use crate::kerberos::encryption_params::EncryptionParams;
#[cfg(feature = "scard")]
use crate::kerberos::kdc_cert::ExpectedKdc;
#[cfg(feature = "scard")]
use crate::pk_init::{
    GenerateAsPaDataOptions as SmartCardPaDataOptions, generate_pa_datas_for_as_req_at as generate_private_key_based_at,
};
use secrecy::{ExposeSecret, SecretSlice, SecretString};

use crate::Result;

// PA-DATAs are very different for the Kerberos logon using username+password and smart card.
// This enum provides a unified way to generate PA-DATAs based on the provided options.
pub(crate) enum AsReqPaDataOptions<'a> {
    AuthIdentity(AuthIdentityPaDataOptions<'a>),
    #[cfg(feature = "scard")]
    SmartCard(Box<SmartCardPaDataOptions<'a>>),
    Keytab(GenerateKeytabPaDataOptions),
}

impl AsReqPaDataOptions<'_> {
    pub(crate) fn generate(&mut self, now: OffsetDateTime) -> Result<Vec<PaData>> {
        match self {
            AsReqPaDataOptions::AuthIdentity(options) => generate_password_based_at(options, now),
            #[cfg(feature = "scard")]
            AsReqPaDataOptions::SmartCard(options) => {
                let mut pa_datas = generate_private_key_based_at(options, now)?;
                if options.with_pre_auth {
                    pa_datas.push(as_req_checksum_request());
                }

                Ok(pa_datas)
            }
            AsReqPaDataOptions::Keytab(options) => generate_keytab_based_at(options, now),
        }
    }

    pub(crate) fn with_pre_auth(&mut self, pre_auth: bool) {
        match self {
            AsReqPaDataOptions::AuthIdentity(options) => options.with_pre_auth = pre_auth,
            #[cfg(feature = "scard")]
            AsReqPaDataOptions::SmartCard(options) => options.with_pre_auth = pre_auth,
            AsReqPaDataOptions::Keytab(options) => options.with_pre_auth = pre_auth,
        }
    }

    pub(crate) fn with_salt(&mut self, salt: Vec<u8>) {
        match self {
            AsReqPaDataOptions::AuthIdentity(options) => options.salt = salt,
            #[cfg(feature = "scard")]
            AsReqPaDataOptions::SmartCard(_) => {}
            // The keytab key is pre-derived; the KDC-supplied salt is irrelevant.
            AsReqPaDataOptions::Keytab(_) => {}
        }
    }

    /// Sets the encryption type of the password key of the PA-ENC-TIMESTAMP.
    pub(crate) fn with_encryption_type(&mut self, cipher_suite: CipherSuite) {
        match self {
            AsReqPaDataOptions::AuthIdentity(options) => options.enc_params.encryption_type = Some(cipher_suite),
            #[cfg(feature = "scard")]
            AsReqPaDataOptions::SmartCard(_) => {}
            // The keytab key has its own encryption type.
            AsReqPaDataOptions::Keytab(_) => {}
        }
    }

    pub(crate) fn salt(&self) -> &[u8] {
        match self {
            AsReqPaDataOptions::AuthIdentity(options) => &options.salt,
            #[cfg(feature = "scard")]
            AsReqPaDataOptions::SmartCard(_) => &[],
            AsReqPaDataOptions::Keytab(_) => &[],
        }
    }
}

/// Validates the `SignedData` of the KDC reply.
///
/// The signing certificate is checked against `ca_cert`, `kdc` and `now`.
/// The signature and the `content-type` signed attribute are verified.
/// The caller extracts the KDC public key afterwards, with the expiration checked against `now`.
#[cfg(feature = "scard")]
fn verify_kdc_reply(
    signed_data: &picky_asn1_x509::signed_data::SignedData,
    ca_cert: Option<&picky_asn1_x509::Certificate>,
    kdc: ExpectedKdc<'_>,
    now: OffsetDateTime,
) -> Result<()> {
    use super::kdc_cert::{validate_content_type_attribute, validate_kdc_certificate};
    use crate::pku2u::{validate_server_p2p_certificate, validate_signed_data};

    validate_kdc_certificate(signed_data, ca_cert, kdc, now)?;
    let public_key = validate_server_p2p_certificate(signed_data)?;
    validate_signed_data(signed_data, &public_key)?;
    validate_content_type_attribute(signed_data)
}

/// The nonces the client sent in the AS-REQ, which the AS-REP must echo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsRequestNonces {
    /// The `KDC-REQ-BODY` nonce, echoed in the encrypted part of the AS-REP.
    ///
    /// [RFC 4120, Section 3.1.5](https://www.rfc-editor.org/rfc/rfc4120#section-3.1.5)
    pub kdc_req: u32,
    /// The `PKAuthenticator` nonce, echoed in the `KDCDHKeyInfo`.
    ///
    /// [RFC 4556, Section 3.2.3](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3)
    #[cfg(feature = "scard")]
    pub pk_authenticator: u32,
}

// ApRep session key extraction process is different for the Kerberos logon using username+password and smart card.
// This enum provides a unified way to extract session key from the AsRep.
#[derive(Debug)]
pub(super) enum AsRepSessionKeyExtractor<'a> {
    AuthIdentity {
        salt: &'a str,
        password: &'a SecretString,
        enc_params: &'a EncryptionParams,
        nonces: AsRequestNonces,
    },
    Keytab {
        key: &'a SecretSlice<u8>,
        enc_params: &'a EncryptionParams,
        nonces: AsRequestNonces,
    },
    #[cfg(feature = "scard")]
    SmartCard {
        key_agreement: &'a mut crate::pk_init::KeyAgreement,
        enc_params: &'a mut EncryptionParams,
        /// CA certificate that the KDC certificate must chain up to.
        /// The system trust store is used if it is not set.
        ca_cert: Option<&'a crate::CertificateRaw>,
        /// The realm of the AS-REQ. The KDC certificate must be one for a KDC of this realm.
        realm: &'a str,
        /// The hosts that are configured as KDCs of `realm`.
        /// The certificate of a server with one of these names is accepted too.
        kdc_host_names: Vec<String>,
        /// The time to validate the KDC certificate and the KDC DH key against.
        now: OffsetDateTime,
        nonces: AsRequestNonces,
        /// The AS-REQ that the smart card signed.
        signed_as_req: &'a AsReq,
    },
}

impl AsRepSessionKeyExtractor<'_> {
    #[instrument(level = "trace", ret, skip_all)]
    pub(super) fn session_key(&mut self, as_rep: &AsRep) -> Result<(SessionKey, KerberosStringAsn1)> {
        match self {
            AsRepSessionKeyExtractor::AuthIdentity {
                salt,
                password,
                enc_params,
                nonces,
            } => {
                let key = password_key(password.expose_secret(), salt, enc_params)?;

                extract_checked_session_key(as_rep, &key, enc_params, nonces.kdc_req)
            }
            AsRepSessionKeyExtractor::Keytab {
                key,
                enc_params,
                nonces,
            } => extract_checked_session_key(as_rep, key.expose_secret(), enc_params, nonces.kdc_req),
            #[cfg(feature = "scard")]
            AsRepSessionKeyExtractor::SmartCard {
                key_agreement,
                enc_params,
                ca_cert,
                realm,
                kdc_host_names,
                now,
                nonces,
                signed_as_req,
            } => {
                use picky_asn1_x509::signed_data::SignedData;
                use picky_krb::crypto::CipherSuite;
                use picky_krb::crypto::diffie_hellman::{DhNonce, generate_key, generate_key_from_shared_secret};
                use picky_krb::pkinit::PaPkAsRep;

                use crate::pk_init::{
                    KeyAgreement, Wrapper, check_kdc_dh_key_info_nonce, extract_server_dh_public_key,
                    extract_server_ecdh_public_key, validate_dh_public_key,
                };
                use crate::pku2u::{extract_pa_pk_as_rep, extract_server_nonce};
                use crate::{Error, ErrorKind, check_if_empty};

                let dh_rep_info = match extract_pa_pk_as_rep(as_rep)? {
                    PaPkAsRep::DhInfo(dh) => dh.0,
                    PaPkAsRep::EncKeyPack(_) => {
                        return Err(Error::new(
                            ErrorKind::OperationNotSupported,
                            "encKeyPack is not supported for the PA-PK-AS-REP",
                        ));
                    }
                };

                let server_nonce = extract_server_nonce(&dh_rep_info)?;

                let wrapped_signed_data: Wrapper<SignedData> =
                    picky_asn1_der::from_bytes(&dh_rep_info.dh_signed_data.0)?;
                let signed_data = wrapped_signed_data.content.0;

                let ca_cert = ca_cert.map(picky_asn1_x509::Certificate::from);
                let kdc = ExpectedKdc {
                    realm,
                    host_names: kdc_host_names,
                };

                enc_params.encryption_type = Some(CipherSuite::try_from(as_rep.0.enc_part.0.etype.0.0.as_slice())?);
                let cipher =
                    check_if_empty!(enc_params.encryption_type.as_ref(), "encryption type is not set").cipher();

                let key = match key_agreement {
                    KeyAgreement::Dh(dh_parameters) => {
                        dh_parameters.server_nonce = Some(server_nonce);

                        verify_kdc_reply(&signed_data, ca_cert.as_ref(), kdc, *now)?;
                        check_kdc_dh_key_info_nonce(&signed_data, nonces.pk_authenticator, *now)?;
                        let public_key = extract_server_dh_public_key(&signed_data, Some(*now))?;
                        validate_dh_public_key(&public_key, &dh_parameters.modulus)?;
                        dh_parameters.other_public_key = Some(public_key);

                        generate_key(
                            check_if_empty!(dh_parameters.other_public_key.as_ref(), "dh public key is not set"),
                            dh_parameters.private_key.expose_secret(),
                            &dh_parameters.modulus,
                            Some(DhNonce {
                                client_nonce: check_if_empty!(
                                    dh_parameters.client_nonce.as_ref(),
                                    "dh client none is not set"
                                ),
                                server_nonce: check_if_empty!(
                                    dh_parameters.server_nonce.as_ref(),
                                    "dh server nonce is not set"
                                ),
                            }),
                            cipher.as_ref(),
                        )?
                    }
                    KeyAgreement::Ecdh(ecdh_parameters) => {
                        verify_kdc_reply(&signed_data, ca_cert.as_ref(), kdc, *now)?;
                        check_kdc_dh_key_info_nonce(&signed_data, nonces.pk_authenticator, *now)?;
                        let server_public_key = extract_server_ecdh_public_key(&signed_data, Some(*now))?;
                        let shared_secret = ecdh_parameters.shared_secret(&server_public_key)?;

                        generate_key_from_shared_secret(
                            shared_secret,
                            Some(DhNonce {
                                client_nonce: &ecdh_parameters.client_nonce,
                                server_nonce: &server_nonce,
                            }),
                            cipher.as_ref(),
                        )?
                    }
                };

                let enc_part = decrypt_checked_as_rep(as_rep, &key, enc_params, nonces.kdc_req)?;
                check_as_req_checksum(&enc_part, &key, cipher.as_ref(), signed_as_req)?;

                Ok((SessionKey::from_encryption_key(&enc_part.key.0)?, enc_part.srealm.0))
            }
        }
    }
}

#[cfg(all(test, feature = "scard"))]
mod tests {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, KeyKind, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::Cert;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;
    use picky_asn1::bit_string::BitString;
    use picky_asn1::date::GeneralizedTime;
    use picky_asn1::restricted_string::IA5String;
    use picky_asn1::wrapper::{
        Asn1SequenceOf, Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
        IntegerAsn1, ObjectIdentifierAsn1, OctetStringAsn1, Optional,
    };
    use picky_asn1_der::Asn1RawDer;
    use picky_asn1_x509::cmsversion::CmsVersion;
    use picky_asn1_x509::content_info::EncapsulatedContentInfo;
    use picky_asn1_x509::name::GeneralName;
    use picky_asn1_x509::signed_data::{
        CertificateChoices, CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos,
    };
    use picky_asn1_x509::signer_info::{
        Attributes, CertificateSerialNumber, DigestAlgorithmIdentifier, IssuerAndSerialNumber,
        SignatureAlgorithmIdentifier, SignatureValue, SignerIdentifier, SignerInfo, UnsignedAttributes,
    };
    use picky_asn1_x509::{AlgorithmIdentifier, Attribute, AttributeValues, Certificate, ExtendedKeyUsage, oids};
    use picky_krb::data_types::KerberosTime;
    use picky_krb::pkinit::KdcDhKeyInfo;
    use rstest::rstest;
    use time::{Date, Month, OffsetDateTime};

    use super::{ExpectedKdc, verify_kdc_reply};
    use crate::ErrorKind;
    use crate::pk_init::extract_server_dh_public_key;

    const DH_PUBLIC_KEY: [u8; 3] = [0x01, 0x02, 0x03];

    struct KdcFixture {
        root: Cert,
        kdc_cert: Cert,
        kdc_key: PrivateKey,
        /// The digest algorithm of the reply.
        digest: HashAlgorithm,
    }

    fn date(year: u16) -> UtcDate {
        UtcDate::ymd(year, 1, 1).unwrap()
    }

    fn utc(year: i32, month: Month) -> OffsetDateTime {
        Date::from_calendar_date(year, month, 1)
            .unwrap()
            .midnight()
            .assume_utc()
    }

    fn now() -> OffsetDateTime {
        utc(2027, Month::June)
    }

    fn kdc_fixture(kdc_valid_to: u16) -> KdcFixture {
        fixture_with_purpose(kdc_valid_to, "1.3.6.1.5.2.3.5" /* id-pkinit-KPKdc */)
    }

    fn fixture_with_purpose(kdc_valid_to: u16, purpose: &str) -> KdcFixture {
        fixture_with_key(
            kdc_valid_to,
            purpose,
            PrivateKey::generate_rsa(1024).unwrap(),
            HashAlgorithm::SHA1,
        )
    }

    fn fixture_with_key(kdc_valid_to: u16, purpose: &str, kdc_key: PrivateKey, digest: HashAlgorithm) -> KdcFixture {
        let purpose = ObjectIdentifierAsn1::from(oid::ObjectIdentifier::try_from(purpose).unwrap());
        // RSA-1024 keeps key generation fast in debug builds. Nothing in the validation depends on the key size.
        let root_key = PrivateKey::generate_rsa(1024).unwrap();
        let root = CertificateBuilder::new()
            .validity(date(2026), date(2030))
            .self_signed(DirectoryName::new_common_name("Test Root"), &root_key)
            .ca(true)
            .build()
            .unwrap();
        let kdc_cert = CertificateBuilder::new()
            .validity(date(2026), date(kdc_valid_to))
            .subject(DirectoryName::new_common_name("kdc"), kdc_key.to_public_key().unwrap())
            .issuer_cert(&root, &root_key)
            .ca(false)
            .extended_key_usage(ExtendedKeyUsage::new(vec![purpose]))
            .subject_alt_name(
                Asn1SequenceOf::from(vec![GeneralName::DnsName(
                    IA5String::from_string("example.com".to_owned()).unwrap().into(),
                )])
                .into(),
            )
            .build()
            .unwrap();

        KdcFixture {
            root,
            kdc_cert,
            kdc_key,
            digest,
        }
    }

    fn asn1_cert(cert: &Cert) -> Certificate {
        picky_asn1_der::from_bytes(&cert.to_der().unwrap()).unwrap()
    }

    /// Builds the DH reply `SignedData` the way a KDC does, signed with the KDC key.
    fn signed_dh_reply(
        fixture: &KdcFixture,
        with_content_type: bool,
        dh_key_expiration: Option<OffsetDateTime>,
    ) -> SignedData {
        let key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
                picky_asn1_der::to_vec(&IntegerAsn1::from(DH_PUBLIC_KEY.to_vec())).unwrap(),
            ))),
            nonce: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x07])),
            dh_key_expiration: Optional::from(
                dh_key_expiration
                    .map(|time| ExplicitContextTag2::from(KerberosTime::from(GeneralizedTime::from(time)))),
            ),
        };
        let content = picky_asn1_der::to_vec(&key_info).unwrap();

        let mut attributes = Vec::new();
        if with_content_type {
            attributes.push(Attribute {
                ty: ObjectIdentifierAsn1::from(oids::content_type()),
                value: AttributeValues::ContentType(Asn1SetOf::from(vec![ObjectIdentifierAsn1::from(
                    oids::kpinit_dh_key_data(),
                )])),
            });
        }
        attributes.push(Attribute {
            ty: ObjectIdentifierAsn1::from(oids::message_digest()),
            value: AttributeValues::MessageDigest(Asn1SetOf::from(vec![OctetStringAsn1::from(
                fixture.digest.digest(&content),
            )])),
        });
        let (algorithm, algorithm_identifier) = match fixture.kdc_key.kind() {
            KeyKind::Ec => (
                SignatureAlgorithm::Ecdsa(fixture.digest),
                AlgorithmIdentifier::new_ecdsa_with_sha256(),
            ),
            _ => (
                SignatureAlgorithm::RsaPkcs1v15(fixture.digest),
                AlgorithmIdentifier::new_rsa_encryption(),
            ),
        };
        let digest_algorithm = AlgorithmIdentifier::new_sha(fixture.digest.try_into().unwrap());
        let signature = algorithm
            .sign(
                &picky_asn1_der::to_vec(&Asn1SetOf::from(attributes.clone())).unwrap(),
                &fixture.kdc_key,
            )
            .unwrap();

        let kdc_cert = asn1_cert(&fixture.kdc_cert);
        let signed_data = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![digest_algorithm.clone()])),
            content_info: EncapsulatedContentInfo::new(oids::kpinit_dh_key_data(), Some(content)),
            certificates: Optional::from(CertificateSet(vec![CertificateChoices::Certificate(Asn1RawDer(
                fixture.kdc_cert.to_der().unwrap(),
            ))])),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(vec![SignerInfo {
                version: CmsVersion::V1,
                sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                    issuer: kdc_cert.tbs_certificate.issuer.clone(),
                    serial_number: CertificateSerialNumber(kdc_cert.tbs_certificate.serial_number.clone()),
                }),
                digest_algorithm: DigestAlgorithmIdentifier(digest_algorithm),
                signed_attrs: Optional::from(Attributes(Asn1SequenceOf::from(attributes))),
                signature_algorithm: SignatureAlgorithmIdentifier(algorithm_identifier),
                signature: SignatureValue(OctetStringAsn1::from(signature)),
                unsigned_attrs: Optional::from(UnsignedAttributes(Vec::new())),
            }])),
        };

        // The content is only decoded as an octet string when it is read from the wire.
        picky_asn1_der::from_bytes(&picky_asn1_der::to_vec(&signed_data).unwrap()).unwrap()
    }

    /// Verifies the reply and extracts the DH key the way the smart card logon does.
    fn verify(signed_data: &SignedData, ca_cert: Option<&Certificate>, now: OffsetDateTime) -> crate::Result<Vec<u8>> {
        let kdc = ExpectedKdc {
            realm: "EXAMPLE.COM",
            host_names: &[],
        };
        verify_kdc_reply(signed_data, ca_cert, kdc, now)?;
        extract_server_dh_public_key(signed_data, Some(now))
    }

    // oracle: spec RFC 4556 §3.2.4 (the client verifies the KDC reply signature and certificate chain)
    #[test]
    fn well_formed_dh_reply_is_accepted_and_yields_the_dh_key() {
        let fixture = kdc_fixture(2028);
        let signed_data = signed_dh_reply(&fixture, true, Some(now() + time::Duration::hours(1)));

        let key = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap();

        assert_eq!(key, DH_PUBLIC_KEY);
    }

    fn ec_key(curve: EcCurve) -> PrivateKey {
        PrivateKey::generate_ec(curve).unwrap()
    }

    // oracle: spec RFC 5652 §5.4 (the signature covers the digest of the content, made with the `digestAlgorithm`), and
    // RFC 5753 §2.1 (it is made with ECDSA if the signer has an EC key)
    #[rstest]
    #[case::rsa_with_sha256(PrivateKey::generate_rsa(1024).unwrap(), HashAlgorithm::SHA2_256)]
    #[case::rsa_with_sha512(PrivateKey::generate_rsa(1024).unwrap(), HashAlgorithm::SHA2_512)]
    #[case::p256(ec_key(EcCurve::NistP256), HashAlgorithm::SHA2_256)]
    #[case::p384(ec_key(EcCurve::NistP384), HashAlgorithm::SHA2_384)]
    fn dh_reply_is_accepted_with_the_algorithms_of_the_kdc(#[case] key: PrivateKey, #[case] digest: HashAlgorithm) {
        let fixture = fixture_with_key(2028, "1.3.6.1.5.2.3.5", key, digest);
        let mut signed_data = signed_dh_reply(&fixture, true, Some(now() + time::Duration::hours(1)));

        let key = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap();

        assert_eq!(key, DH_PUBLIC_KEY);

        signed_data.signers_infos.0.0[0].signature = signed_dh_reply(&fixture, false, None).signers_infos.0.0[0]
            .signature
            .clone();
        let error = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap_err();
        assert_eq!(
            error.error_type,
            ErrorKind::InvalidToken,
            "the signature of another reply"
        );
    }

    // oracle: spec RFC 5652 §11.1 (the content-type attribute MUST be present)
    #[test]
    fn dh_reply_without_content_type_attribute_is_rejected() {
        let fixture = kdc_fixture(2028);
        let signed_data = signed_dh_reply(&fixture, false, None);

        let error = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    // oracle: spec RFC 4556 §3.2.3.1 (the KDC key MUST NOT be used past its expiration)
    #[test]
    fn dh_reply_with_expired_dh_key_is_rejected() {
        let fixture = kdc_fixture(2028);
        let signed_data = signed_dh_reply(&fixture, true, Some(now() - time::Duration::hours(1)));

        let error = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    // oracle: spec RFC 4556 §3.2.4 (the certificate of a KDC has the purpose id-pkinit-KPKdc)
    #[test]
    fn dh_reply_signed_with_the_certificate_of_a_client_is_rejected() {
        let fixture = fixture_with_purpose(2028, "1.3.6.1.5.5.7.3.2" /* id-kp-clientAuth */);
        let signed_data = signed_dh_reply(&fixture, true, None);

        let error = verify(&signed_data, Some(&asn1_cert(&fixture.root)), now()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: spec RFC 5280 §4.1.2.5 (an expired certificate is not valid)
    #[test]
    fn dh_reply_signed_with_an_expired_kdc_certificate_is_rejected() {
        let fixture = kdc_fixture(2027);
        let signed_data = signed_dh_reply(&fixture, true, None);

        let error = verify(
            &signed_data,
            Some(&asn1_cert(&fixture.root)),
            utc(2027, Month::February),
        )
        .unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: spec RFC 5280 §6.1 (a chain that does not end in the configured trust anchor is not valid)
    #[test]
    fn dh_reply_signed_by_a_certificate_outside_the_ca_certificate_is_rejected() {
        let fixture = kdc_fixture(2028);
        let other = kdc_fixture(2028);
        let signed_data = signed_dh_reply(&fixture, true, None);

        let error = verify(&signed_data, Some(&asn1_cert(&other.root)), now()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }
}
