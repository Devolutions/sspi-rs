//! The PKINIT part of the [KdcMock](super::KdcMock): it authenticates a client by its smart card certificate.
//!
//! The mock validates the request and derives the AS reply key from the shared secret on its own,
//! as [RFC 4556] and [RFC 5349] define, so a mistake of the client in these steps is not hidden.
//! The modular exponentiation and the P-256 arithmetic are the ones of the client.
//! The mock does not require the DER encoding of the integers in the request.
//!
//! [RFC 4556]: https://www.rfc-editor.org/rfc/rfc4556.html
//! [RFC 5349]: https://www.rfc-editor.org/rfc/rfc5349.html

use crypto_bigint::BoxedUint;
use oid::ObjectIdentifier;
use p256::elliptic_curve::Generate as _;
use picky::hash::HashAlgorithm;
use picky::key::{KeyKind, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::Cert;
use picky::x509::date::UtcDate;
use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::restricted_string::Utf8String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ImplicitContextTag0, IntegerAsn1, ObjectIdentifierAsn1, OctetStringAsn1, Optional,
    Utf8StringAsn1,
};
use picky_asn1_der::Asn1RawDer;
use picky_asn1_x509::cmsversion::CmsVersion;
use picky_asn1_x509::content_info::{ContentValue, EncapsulatedContentInfo};
use picky_asn1_x509::pkcs7::Pkcs7Certificate;
use picky_asn1_x509::signed_data::{
    CertificateChoices, CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos,
};
use picky_asn1_x509::signer_info::{
    Attributes, CertificateSerialNumber, DigestAlgorithmIdentifier, IssuerAndSerialNumber,
    SignatureAlgorithmIdentifier, SignatureValue, SignerIdentifier, SignerInfo, UnsignedAttributes,
};
use picky_asn1_x509::{
    AlgorithmIdentifier, AlgorithmIdentifierParameters, Attribute, AttributeValues, Certificate, ExtensionView,
    GeneralName, PublicKey, oids,
};
use picky_krb::constants::error_codes::{
    KDC_ERR_CANT_VERIFY_CERTIFICATE, KDC_ERR_CLIENT_NAME_MISMATCH, KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED,
    KDC_ERR_INCONSISTENT_KEY_PURPOSE, KDC_ERR_INVALID_CERTIFICATE, KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED,
    KDC_ERR_PREAUTH_FAILED, KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED,
    KDC_ERROR_CLIENT_NOT_TRUSTED, KDC_ERROR_INVALID_SIG, KRB_AP_ERR_SKEW,
};
use picky_krb::constants::types::{NT_ENTERPRISE, PA_PK_AS_REP, PA_PK_AS_REQ};
use picky_krb::crypto::CipherSuite;
use picky_krb::crypto::diffie_hellman::{compute_public_key, generate_private_key};
use picky_krb::data_types::{KerberosTime, PaData, PrincipalName};
use picky_krb::pkinit::{DhAuthPack, DhRepInfo, EcAuthPack, KdcDhKeyInfo, PaPkAsRep, PaPkAsReq, PkAuthenticator};
use rand::rngs::{StdRng, SysRng};
use rand_core::{Rng as _, SeedableRng as _};
use sha1::{Digest as _, Sha1};
use sspi::log_capture::LogCapture;
use time::{Duration, OffsetDateTime};

use super::MAX_TIME_SKEW;

/// The prime of the 2048-bit MODP group.
///
/// [2048-bit MODP Group](https://www.rfc-editor.org/rfc/rfc3526#section-3)
const MODP_GROUP_14_PRIME: &str = "\
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
    29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
    EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
    E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D\
    C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
    83655D23DCA3AD961C62F356208552BB9ED529077096966D\
    670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9\
    DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
    15728E5A8AACAA68FFFFFFFFFFFFFFFF";

/// The generator of the 2048-bit MODP group.
const MODP_GROUP_14_GENERATOR: [u8; 1] = [2];

/// `KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED` of RFC 4556, which `picky-krb` exposes under another name.
const KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED: u32 = 65;

/// The length of the `serverDHNonce`: it is at least as long as the longest AS reply key.
const SERVER_DH_NONCE_LEN: usize = 32;

/// Alters a part of the KDC reply.
type Alter<T> = Box<dyn Fn(&mut T) + Send + Sync>;

/// The PKINIT configuration of the KDC.
pub(crate) struct Pkinit {
    /// The certificates of the reply: the KDC certificate, then the intermediate CA certificates.
    pub certificates: Vec<Cert>,
    /// The private key of the KDC certificate.
    pub key: PrivateKey,
    /// The CA certificate that the client certificates must be issued by.
    pub client_ca: Cert,
    /// The error code of the reply to the AS-REQ without pre-authentication.
    pub preauth_required_error: u32,
    /// Alters the `KDCDHKeyInfo` before the KDC signs it.
    pub alter_key_info: Alter<KdcDhKeyInfo>,
    /// Alters the `SignedData` after the KDC signed it, as an attacker on the network would do.
    pub alter_signed_data: Alter<SignedData>,
}

/// The AS reply key and the pre-authentication data that lets the client derive it.
pub(super) struct PkinitReply {
    pub reply_key: Vec<u8>,
    pub pa_data: PaData,
}

/// The key agreement values of the client.
pub(crate) enum ClientPublicValue {
    /// The Diffie-Hellman public key in the 2048-bit MODP group, as a big-endian integer.
    Modp(Vec<u8>),
    /// The ECDH public key on the P-256 curve.
    P256(p256::PublicKey),
}

/// The content of the `AuthPack`.
pub(crate) struct ClientAuthPack {
    pub pk_authenticator: PkAuthenticator,
    pub public_value: ClientPublicValue,
    pub dh_nonce: Vec<u8>,
}

impl Pkinit {
    /// Creates the configuration of a KDC that follows the specification.
    pub(crate) fn new(certificates: Vec<Cert>, key: PrivateKey, client_ca: Cert) -> Self {
        Self {
            certificates,
            key,
            client_ca,
            preauth_required_error: KDC_ERR_PREAUTH_REQUIRED,
            alter_key_info: Box::new(|_| {}),
            alter_signed_data: Box::new(|_| {}),
        }
    }

    /// Validates the `PA-PK-AS-REQ` and generates the reply to it.
    ///
    /// Returns the Kerberos error code if the KDC rejects the request.
    ///
    /// * [Receipt of Client Request](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.2)
    /// * [Generation of KDC Reply](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3)
    pub(super) fn exchange(
        &self,
        pa_pk_as_req: &[u8],
        encoded_req_body: &[u8],
        cname: &PrincipalName,
        cipher_suite: &CipherSuite,
        now: OffsetDateTime,
    ) -> Result<PkinitReply, u32> {
        let signed_data = decode_signed_auth_pack(pa_pk_as_req)?;
        let client_cert = signing_certificate(&signed_data)?;

        self.validate_client_certificate(&client_cert, cname, now)?;
        let auth_pack = verify_signed_auth_pack(&signed_data, &client_cert)?;
        let auth_pack = validate_auth_pack(auth_pack, encoded_req_body, now)?;

        Ok(self.reply(&auth_pack, cipher_suite, now))
    }

    fn validate_client_certificate(&self, cert: &Cert, cname: &PrincipalName, now: OffsetDateTime) -> Result<(), u32> {
        self.client_ca
            .is_parent_of(cert)
            .map_err(|_| KDC_ERR_CANT_VERIFY_CERTIFICATE)?;

        let chain = std::slice::from_ref(&self.client_ca);
        cert.verifier()
            .chain(chain.iter())
            .ignore_not_before_check()
            .ignore_not_after_check()
            .verify()
            .map_err(|_| KDC_ERR_INVALID_CERTIFICATE)?;
        cert.verifier::<std::slice::Iter<'_, Cert>>()
            .exact_date(&utc_date(now))
            .ignore_chain_check()
            .verify()
            .map_err(|_| KDC_ERROR_CLIENT_NOT_TRUSTED)?;

        let is_bound_to_cname = match cname.name_string.0.0.as_slice() {
            [name] if cname.name_type.0.0 == [NT_ENTERPRISE] => {
                user_principal_name(cert).is_some_and(|upn| upn.eq_ignore_ascii_case(name.0.as_utf8()))
            }
            _ => false,
        };
        if !is_bound_to_cname {
            return Err(KDC_ERR_CLIENT_NAME_MISMATCH);
        }

        let allows_smart_card_logon = cert.extensions().iter().any(|extension| match extension.extn_value() {
            ExtensionView::ExtendedKeyUsage(usage) => {
                usage.contains(oids::smart_card_logon()) || usage.contains(pkinit_kp_client_auth())
            }
            _ => false,
        });
        if !allows_smart_card_logon {
            return Err(KDC_ERR_INCONSISTENT_KEY_PURPOSE);
        }

        Ok(())
    }

    /// Generates the reply in the form of a KDC that reuses its key pair: with `dhKeyExpiration` and `serverDHNonce`.
    /// The client does not support the other form, and the key pair itself is new for every reply.
    ///
    /// [Using Diffie-Hellman Key Exchange](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3.1)
    fn reply(&self, client: &ClientAuthPack, cipher_suite: &CipherSuite, now: OffsetDateTime) -> PkinitReply {
        let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
        let mut server_dh_nonce = vec![0; SERVER_DH_NONCE_LEN];
        rng.fill_bytes(&mut server_dh_nonce);

        let (subject_public_key, shared_secret) = match &client.public_value {
            ClientPublicValue::Modp(client_public_key) => {
                let (p, q) = (
                    modp_group_14_prime().to_be_bytes(),
                    modp_group_14_subgroup_order().to_be_bytes(),
                );
                let private_key = generate_private_key(&q, &mut rng).unwrap();
                let public_key = compute_public_key(&private_key, &p, &MODP_GROUP_14_GENERATOR).unwrap();
                // `ZZ = (ya ^ xb) mod p` has the form of the public key computation with another base.
                let shared_secret = compute_public_key(&private_key, &p, client_public_key).unwrap();
                assert_eq!(
                    shared_secret.len(),
                    p.len(),
                    "the shared secret is padded to the modulus size"
                );

                let public_key = IntegerAsn1::from_bytes_be_unsigned(public_key);
                (picky_asn1_der::to_vec(&public_key).unwrap(), shared_secret)
            }
            ClientPublicValue::P256(client_public_key) => {
                let private_key = p256::SecretKey::generate_from_rng(&mut rng);

                (
                    private_key.public_key().to_sec1_bytes().into_vec(),
                    private_key
                        .diffie_hellman(client_public_key)
                        .raw_secret_bytes()
                        .to_vec(),
                )
            }
        };

        let reply_key = octet_string_to_key(
            cipher_suite,
            &[
                shared_secret.as_slice(),
                client.dh_nonce.as_slice(),
                server_dh_nonce.as_slice(),
            ]
            .concat(),
        );
        LogCapture::record_secret("PKINIT shared secret", &shared_secret);
        LogCapture::record_secret("AS reply key", &reply_key);

        let mut key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
                subject_public_key,
            ))),
            // The nonce is 0 in the reply of a KDC that reuses its key pair.
            nonce: ExplicitContextTag1::from(IntegerAsn1::from(vec![0])),
            dh_key_expiration: Optional::from(Some(ExplicitContextTag2::from(KerberosTime::from(
                GeneralizedTime::from(now + Duration::hours(1)),
            )))),
        };
        (self.alter_key_info)(&mut key_info);

        let mut signed_data = self.sign(picky_asn1_der::to_vec(&key_info).unwrap());
        (self.alter_signed_data)(&mut signed_data);

        let pa_pk_as_rep = PaPkAsRep::DhInfo(ExplicitContextTag0::from(DhRepInfo {
            dh_signed_data: ImplicitContextTag0::from(OctetStringAsn1::from(
                picky_asn1_der::to_vec(&Pkcs7Certificate {
                    oid: ObjectIdentifierAsn1::from(oids::signed_data()),
                    signed_data: ExplicitContextTag0::from(signed_data),
                })
                .unwrap(),
            )),
            server_dh_nonce: Optional::from(Some(ExplicitContextTag1::from(OctetStringAsn1::from(server_dh_nonce)))),
        }));

        PkinitReply {
            reply_key,
            pa_data: PaData {
                padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_PK_AS_REP.to_vec())),
                padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(
                    picky_asn1_der::to_vec(&pa_pk_as_rep).unwrap(),
                )),
            },
        }
    }

    /// Signs the encoded `KDCDHKeyInfo` with the key of the KDC certificate.
    fn sign(&self, key_info: Vec<u8>) -> SignedData {
        let kdc_cert = Certificate::from(self.certificates[0].clone());
        let attributes = vec![
            Attribute {
                ty: ObjectIdentifierAsn1::from(oids::content_type()),
                value: AttributeValues::ContentType(Asn1SetOf::from(vec![ObjectIdentifierAsn1::from(
                    oids::kpinit_dh_key_data(),
                )])),
            },
            Attribute {
                ty: ObjectIdentifierAsn1::from(oids::message_digest()),
                value: AttributeValues::MessageDigest(Asn1SetOf::from(vec![OctetStringAsn1::from(
                    HashAlgorithm::SHA1.digest(&key_info),
                )])),
            },
        ];
        let signature = SignatureAlgorithm::RsaPkcs1v15(HashAlgorithm::SHA1)
            .sign(
                &picky_asn1_der::to_vec(&Asn1SetOf::from(attributes.clone())).unwrap(),
                &self.key,
            )
            .unwrap();

        SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![AlgorithmIdentifier::new_sha1()])),
            content_info: EncapsulatedContentInfo::new(oids::kpinit_dh_key_data(), Some(key_info)),
            certificates: Optional::from(CertificateSet(
                self.certificates
                    .iter()
                    .map(|cert| CertificateChoices::Certificate(Asn1RawDer(cert.to_der().unwrap())))
                    .collect(),
            )),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(vec![SignerInfo {
                version: CmsVersion::V1,
                sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                    issuer: kdc_cert.tbs_certificate.issuer,
                    serial_number: CertificateSerialNumber(kdc_cert.tbs_certificate.serial_number),
                }),
                digest_algorithm: DigestAlgorithmIdentifier(AlgorithmIdentifier::new_sha1()),
                signed_attrs: Optional::from(Attributes(Asn1SequenceOf::from(attributes))),
                signature_algorithm: SignatureAlgorithmIdentifier(AlgorithmIdentifier::new_rsa_encryption()),
                signature: SignatureValue(OctetStringAsn1::from(signature)),
                unsigned_attrs: Optional::from(UnsignedAttributes(Vec::new())),
            }])),
        }
    }
}

/// The hint of the pre-authentication error that the KDC supports PKINIT.
pub(super) fn pkinit_hint() -> PaData {
    PaData {
        padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_PK_AS_REQ.to_vec())),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(Vec::new())),
    }
}

/// `id-pkinit-KPClientAuth`
fn pkinit_kp_client_auth() -> ObjectIdentifier {
    ObjectIdentifier::try_from("1.3.6.1.5.2.3.4").unwrap()
}

/// Decodes the `SignedData` of the `signedAuthPack`.
pub(crate) fn decode_signed_auth_pack(pa_pk_as_req: &[u8]) -> Result<SignedData, u32> {
    let pa_pk_as_req: PaPkAsReq = picky_asn1_der::from_bytes(pa_pk_as_req).map_err(|_| KDC_ERR_PREAUTH_FAILED)?;
    let content_info: Pkcs7Certificate =
        picky_asn1_der::from_bytes(&pa_pk_as_req.signed_auth_pack.0.0).map_err(|_| KDC_ERR_PREAUTH_FAILED)?;
    if content_info.oid.0 != oids::signed_data() {
        return Err(KDC_ERR_PREAUTH_FAILED);
    }

    Ok(content_info.signed_data.0)
}

/// Returns the single `SignerInfo` of the request.
fn signer_info(signed_data: &SignedData) -> Result<&SignerInfo, u32> {
    match signed_data.signers_infos.0.0.as_slice() {
        [signer_info] => Ok(signer_info),
        _ => Err(KDC_ERROR_INVALID_SIG),
    }
}

/// Finds the certificate that the `SignerInfo` refers to.
pub(crate) fn signing_certificate(signed_data: &SignedData) -> Result<Cert, u32> {
    let SignerIdentifier::IssuerAndSerialNumber(signer) = &signer_info(signed_data)?.sid else {
        return Err(KDC_ERR_CANT_VERIFY_CERTIFICATE);
    };

    signed_data
        .certificates
        .0
        .0
        .iter()
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(raw) => Cert::from_der(&raw.0).ok(),
            _ => None,
        })
        .find(|cert| {
            let cert = Certificate::from(cert.clone());
            cert.tbs_certificate.issuer == signer.issuer && cert.tbs_certificate.serial_number == signer.serial_number.0
        })
        .ok_or(KDC_ERR_CANT_VERIFY_CERTIFICATE)
}

/// Verifies the signature of the client and returns the encoded `AuthPack`.
///
/// [Signed-data Content Type](https://www.rfc-editor.org/rfc/rfc5652#section-5)
pub(crate) fn verify_signed_auth_pack<'a>(signed_data: &'a SignedData, client_cert: &Cert) -> Result<&'a [u8], u32> {
    if signed_data.content_info.content_type.0 != oids::pkinit_auth_data() {
        return Err(KDC_ERR_PREAUTH_FAILED);
    }
    let Some(ContentValue::OctetString(auth_pack)) =
        signed_data.content_info.content.as_ref().map(|content| &content.0)
    else {
        return Err(KDC_ERR_PREAUTH_FAILED);
    };

    let signer_info = signer_info(signed_data)?;
    let hash = if signer_info.digest_algorithm.0.is_a(oids::sha1()) {
        HashAlgorithm::SHA1
    } else if signer_info.digest_algorithm.0.is_a(oids::sha256()) {
        HashAlgorithm::SHA2_256
    } else {
        return Err(KDC_ERR_DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED);
    };

    let attributes = &signer_info.signed_attrs.0.0.0;
    let has_content_type = attributes.iter().any(|attribute| {
        matches!(&attribute.value, AttributeValues::ContentType(values)
            if matches!(values.0.as_slice(), [value] if value.0 == oids::pkinit_auth_data()))
    });
    let has_message_digest = attributes.iter().any(|attribute| {
        matches!(&attribute.value, AttributeValues::MessageDigest(values)
            if matches!(values.0.as_slice(), [value] if value.0 == hash.digest(&auth_pack.0)))
    });
    if !has_content_type || !has_message_digest {
        return Err(KDC_ERROR_INVALID_SIG);
    }

    // [Message Digest Calculation Process](https://www.rfc-editor.org/rfc/rfc5652#section-5.4):
    // the signature covers the DER encoding of the `SET OF` signed attributes, which sorts them by their encodings.
    let mut sorted_attributes = attributes.clone();
    sorted_attributes.sort_by_cached_key(|attribute| picky_asn1_der::to_vec(attribute).unwrap());

    let public_key = client_cert.public_key();
    let signature_algorithm = &signer_info.signature_algorithm.0;
    let algorithm = match (public_key.kind(), hash) {
        (KeyKind::Rsa, _) if signature_algorithm.is_a(oids::rsa_encryption()) => SignatureAlgorithm::RsaPkcs1v15(hash),
        (KeyKind::Ec, HashAlgorithm::SHA2_256) if signature_algorithm.is_a(oids::ecdsa_with_sha256()) => {
            SignatureAlgorithm::Ecdsa(hash)
        }
        _ => return Err(KDC_ERROR_INVALID_SIG),
    };
    algorithm
        .verify(
            public_key,
            &picky_asn1_der::to_vec(&Asn1SetOf::from(sorted_attributes)).unwrap(),
            &signer_info.signature.0.0,
        )
        .map_err(|_| KDC_ERROR_INVALID_SIG)?;

    Ok(&auth_pack.0)
}

/// Validates the timestamp, the checksum and the key agreement values of the encoded `AuthPack`.
fn validate_auth_pack(auth_pack: &[u8], encoded_req_body: &[u8], now: OffsetDateTime) -> Result<ClientAuthPack, u32> {
    let auth_pack = decode_auth_pack(auth_pack)?;
    let authenticator = &auth_pack.pk_authenticator;

    let client_time = OffsetDateTime::try_from(authenticator.ctime.0.0.clone()).map_err(|_| KDC_ERR_PREAUTH_FAILED)?;
    if MAX_TIME_SKEW < (client_time - now).unsigned_abs() {
        return Err(KRB_AP_ERR_SKEW);
    }

    let checksum = authenticator
        .pa_checksum
        .0
        .as_ref()
        .ok_or(KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED)?;
    if checksum.0.0 != HashAlgorithm::SHA1.digest(encoded_req_body) {
        return Err(KDC_ERR_PREAUTH_FAILED);
    }

    Ok(auth_pack)
}

pub(crate) fn decode_auth_pack(auth_pack: &[u8]) -> Result<ClientAuthPack, u32> {
    let dh_nonce = |nonce: Option<_>| {
        nonce
            .map(|nonce: ExplicitContextTag3<OctetStringAsn1>| nonce.0.0)
            // The KDC does not reuse its key pair without the nonce of the client.
            .ok_or(KDC_ERR_PREAUTH_FAILED)
    };

    // An `AuthPack` with an EC key also decodes as `DhAuthPack`, but without the public value.
    if let Ok(DhAuthPack {
        pk_authenticator,
        client_public_value: Optional(Some(ExplicitContextTag1(public_value))),
        client_dh_nonce,
        ..
    }) = picky_asn1_der::from_bytes(auth_pack)
    {
        let parameters = &public_value.key_info.key_info;
        // The client omits the leading zero octet of a value with the high bit set, so the values are read as unsigned.
        let is_group_14 = public_value.key_info.identifier.0 == oids::diffie_hellman()
            && parameters.p.as_unsigned_bytes_be() == &*modp_group_14_prime().to_be_bytes()
            && parameters.g.as_unsigned_bytes_be() == MODP_GROUP_14_GENERATOR
            && parameters.q.as_unsigned_bytes_be() == &*modp_group_14_subgroup_order().to_be_bytes();
        if !is_group_14 {
            return Err(KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
        }
        let public_key: IntegerAsn1 = picky_asn1_der::from_bytes(public_value.key_value.0.payload_view())
            .map_err(|_| KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED)?;
        let public_key = public_key.as_unsigned_bytes_be();

        // [Public Key Validation](https://www.rfc-editor.org/rfc/rfc2631#section-2.1.5):
        // a public key of 0, 1 or p - 1 makes the shared secret predictable.
        let prime = modp_group_14_prime();
        let y = BoxedUint::from_be_slice(public_key, prime.bits_precision())
            .map_err(|_| KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED)?;
        let one = BoxedUint::one_with_precision(prime.bits_precision());
        if !(one < y && y < prime.wrapping_sub(&one)) {
            return Err(KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
        }

        return Ok(ClientAuthPack {
            pk_authenticator: pk_authenticator.0,
            public_value: ClientPublicValue::Modp(public_key.to_vec()),
            dh_nonce: dh_nonce(client_dh_nonce.0)?,
        });
    }

    let auth_pack: EcAuthPack = picky_asn1_der::from_bytes(auth_pack).map_err(|_| KDC_ERR_PREAUTH_FAILED)?;
    let public_value = auth_pack
        .client_public_value
        .0
        .ok_or(KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED)?
        .0;
    let is_p256 = matches!(
        public_value.algorithm.parameters(),
        AlgorithmIdentifierParameters::Ec(parameters) if parameters.curve_oid() == &oids::secp256r1()
    );
    let PublicKey::Ec(point) = &public_value.subject_public_key else {
        return Err(KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
    };
    if !is_p256 {
        return Err(KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED);
    }

    Ok(ClientAuthPack {
        pk_authenticator: auth_pack.pk_authenticator.0,
        public_value: ClientPublicValue::P256(
            p256::PublicKey::from_sec1_bytes(point.0.payload_view())
                .map_err(|_| KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED)?,
        ),
        dh_nonce: dh_nonce(auth_pack.client_dh_nonce.0)?,
    })
}

/// `octetstring2key` for the AES encryption types.
///
/// Their key-generation seed is as long as the key, and their `random-to-key` is the identity function.
///
/// * [Using Diffie-Hellman Key Exchange](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3.1)
/// * [Kerberos Algorithm Profile Parameters](https://www.rfc-editor.org/rfc/rfc3962#section-6)
fn octet_string_to_key(cipher_suite: &CipherSuite, octet_string: &[u8]) -> Vec<u8> {
    (0_u8..)
        .flat_map(|counter| {
            Sha1::new()
                .chain_update([counter])
                .chain_update(octet_string)
                .finalize()
        })
        .take(cipher_suite.key_generator().key_size())
        .collect()
}

fn modp_group_14_prime() -> BoxedUint {
    BoxedUint::from_be_hex(MODP_GROUP_14_PRIME, 2048).unwrap()
}

/// The group has a safe prime, so the order of its subgroup is `(p - 1) / 2`.
fn modp_group_14_subgroup_order() -> BoxedUint {
    modp_group_14_prime() >> 1_u32
}

/// Returns the user principal name from the Subject Alternative Name of the certificate.
fn user_principal_name(cert: &Cert) -> Option<String> {
    cert.extensions().iter().find_map(|extension| {
        let ExtensionView::SubjectAltName(names) = extension.extn_value() else {
            return None;
        };

        names.0.iter().find_map(|name| match name {
            GeneralName::OtherName(name) if name.type_id.0 == oids::user_principal_name() => {
                let upn: Utf8StringAsn1 = picky_asn1_der::from_bytes(&name.value.0.0).ok()?;
                Some(Utf8String::from(upn).as_utf8().to_owned())
            }
            _ => None,
        })
    })
}

pub(super) fn utc_date(time: OffsetDateTime) -> UtcDate {
    UtcDate::new(
        time.year().try_into().unwrap(),
        time.month().into(),
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
    )
    .unwrap()
}
