use oid::ObjectIdentifier;
use picky::hash::HashAlgorithm;
use picky::key::PublicKey as RsaPublicKey;
use picky::signature::SignatureAlgorithm;
use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::wrapper::{
    Asn1SequenceOf, Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ImplicitContextTag0, IntegerAsn1, ObjectIdentifierAsn1, OctetStringAsn1, Optional,
};
use picky_asn1_der::Asn1RawDer;
use picky_asn1_x509::cmsversion::CmsVersion;
use picky_asn1_x509::content_info::{ContentValue, EncapsulatedContentInfo};
use picky_asn1_x509::oids::PKINIT_DH_KEY_DATA;
use picky_asn1_x509::signed_data::{
    CertificateChoices, CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos,
};
use picky_asn1_x509::signer_info::{
    Attributes, CertificateSerialNumber, DigestAlgorithmIdentifier, IssuerAndSerialNumber,
    SignatureAlgorithmIdentifier, SignatureValue, SignerIdentifier, SignerInfo, UnsignedAttributes,
};
use picky_asn1_x509::{
    AlgorithmIdentifier, AlgorithmIdentifierParameters, Attribute, AttributeValues, Certificate, PublicKey, ShaVariant,
    SubjectPublicKeyInfo, oids,
};
use picky_krb::constants::types::{PA_PAC_REQUEST_TYPE, PA_PK_AS_REQ};
use picky_krb::crypto::diffie_hellman::compute_public_key;
use picky_krb::data_types::{KerbPaPacRequest, KerberosTime, PaData};
use picky_krb::messages::KdcReqBody;
use picky_krb::pkinit::{
    DhAuthPack, DhDomainParameters, DhReqInfo, DhReqKeyInfo, EcAuthPack, KdcDhKeyInfo, PaPkAsReq, PkAuthenticator,
};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use time::OffsetDateTime;

use secrecy::{ExposeSecret, SecretSlice};

use crate::kerberos::client::generators::{MAX_MICROSECONDS, nonce_to_asn1};
use crate::{Error, ErrorKind, Result};

/// [Generation of Client Request](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.1)
/// 9. This nonce string MUST be as long as the longest key length of the symmetric key types that the client supports.
/// Key length of Aes256 is equal to 32
pub(crate) const DH_NONCE_LEN: usize = 32;

/// Key agreement used by PKINIT to protect the reply key.
///
/// [RFC 4556: Using Diffie-Hellman Key Exchange][rfc4556-dh] is used for RSA certificates and
/// [RFC 5349: Elliptic Curve Cryptography Support for PKINIT][rfc5349] is used for EC certificates (the same as Windows does).
///
/// [rfc4556-dh]: https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3.1
/// [rfc5349]: https://www.rfc-editor.org/rfc/rfc5349.html
#[derive(Debug, Clone)]
pub(crate) enum KeyAgreement {
    Dh(DhParameters),
    // Only the smart card logon (the `scard` feature) selects ECDH.
    #[cfg_attr(not(feature = "scard"), allow(dead_code))]
    Ecdh(EcdhParameters),
}

impl KeyAgreement {
    /// Generates the client key agreement parameters suitable for the provided client certificate.
    #[cfg(feature = "scard")]
    pub(crate) fn for_certificate(certificate: &Certificate, rng: &mut rand::rngs::StdRng) -> Result<Self> {
        Ok(match SigningScheme::from_certificate(certificate)? {
            SigningScheme::RsaSha1 => Self::Dh(crate::pku2u::generate_client_dh_parameters(rng)),
            SigningScheme::EcdsaP256Sha256 => Self::Ecdh(EcdhParameters::generate(rng)),
        })
    }
}

/// Client parameters of the PKINIT ECDH key agreement on the P-256 curve.
#[derive(Debug, Clone)]
pub(crate) struct EcdhParameters {
    /// Client private key (the 32-byte big-endian P-256 scalar).
    private_key: SecretSlice<u8>,
    pub client_nonce: [u8; DH_NONCE_LEN],
}

impl EcdhParameters {
    #[cfg(feature = "scard")]
    pub(crate) fn generate(rng: &mut rand::rngs::StdRng) -> Self {
        use rand_core::Rng as _;
        use zeroize::Zeroizing;

        let private_key = loop {
            // The candidate scalar is wiped from the stack when it goes out of scope.
            let mut candidate = Zeroizing::new([0_u8; 32]);
            rng.fill_bytes(candidate.as_mut_slice());

            // Rejects zero and values greater than or equal to the curve order.
            if p256::SecretKey::from_slice(candidate.as_slice()).is_ok() {
                break SecretSlice::from(candidate.to_vec());
            }
        };

        let mut client_nonce = [0; DH_NONCE_LEN];
        rng.fill_bytes(&mut client_nonce);

        Self {
            private_key,
            client_nonce,
        }
    }

    fn secret_key(&self) -> Result<p256::SecretKey> {
        p256::SecretKey::from_slice(self.private_key.expose_secret())
            .map_err(|_| Error::new(ErrorKind::InternalError, "invalid ECDH private key"))
    }

    /// Returns the client public key as an uncompressed SEC1 point.
    pub(crate) fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.secret_key()?.public_key().to_sec1_bytes().into_vec())
    }

    /// Computes the ECDH shared secret.
    ///
    /// [RFC 5349, Section 2.2](https://www.rfc-editor.org/rfc/rfc5349.html#section-2.2): the shared secret is the x-coordinate of the shared point.
    #[cfg(feature = "scard")]
    pub(crate) fn shared_secret(&self, server_public_key: &[u8]) -> Result<Vec<u8>> {
        let server_public_key = p256::PublicKey::from_sec1_bytes(server_public_key)
            .map_err(|_| Error::new(ErrorKind::InvalidToken, "KDC sent an invalid P-256 ECDH public key"))?;

        Ok(self
            .secret_key()?
            .diffie_hellman(&server_public_key)
            .raw_secret_bytes()
            .to_vec())
    }
}

/// Signature scheme used to sign the PKINIT `AuthPack` with the client certificate key.
///
/// The scheme is selected by the type of the client certificate public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningScheme {
    /// `rsaEncryption` signature over a SHA-1 digest.
    RsaSha1,
    /// `ecdsa-with-SHA256` signature over a SHA-256 digest. Only the P-256 curve is supported.
    EcdsaP256Sha256,
}

impl SigningScheme {
    /// Selects the signing scheme for the provided client certificate.
    pub(crate) fn from_certificate(certificate: &Certificate) -> Result<Self> {
        let spki = &certificate.tbs_certificate.subject_public_key_info;

        match &spki.subject_public_key {
            PublicKey::Rsa(_) => Ok(Self::RsaSha1),
            PublicKey::Ec(_) => {
                let is_p256 = matches!(
                    spki.algorithm.parameters(),
                    AlgorithmIdentifierParameters::Ec(params) if params.curve_oid() == &oids::secp256r1()
                );

                if is_p256 {
                    Ok(Self::EcdsaP256Sha256)
                } else {
                    Err(Error::new(
                        ErrorKind::OperationNotSupported,
                        "unsupported smart card certificate elliptic curve: only P-256 is supported",
                    ))
                }
            }
            _ => Err(Error::new(
                ErrorKind::OperationNotSupported,
                "unsupported smart card certificate public key type: only RSA and EC keys are supported",
            )),
        }
    }

    /// Hashes the data using the digest algorithm of this scheme.
    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::RsaSha1 => Sha1::digest(data).to_vec(),
            Self::EcdsaP256Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn digest_algorithm(self) -> AlgorithmIdentifier {
        match self {
            Self::RsaSha1 => AlgorithmIdentifier::new_sha(ShaVariant::SHA1),
            Self::EcdsaP256Sha256 => AlgorithmIdentifier::new_sha(ShaVariant::SHA2_256),
        }
    }

    fn signature_algorithm(self) -> AlgorithmIdentifier {
        match self {
            Self::RsaSha1 => AlgorithmIdentifier::new_rsa_encryption(),
            Self::EcdsaP256Sha256 => AlgorithmIdentifier::new_ecdsa_with_sha256(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DhParameters {
    // g
    pub base: Vec<u8>,
    // p
    pub modulus: Vec<u8>,
    // q
    pub q: Vec<u8>,
    // generated private key
    pub private_key: SecretSlice<u8>,
    // received public key
    pub other_public_key: Option<Vec<u8>>,
    pub client_nonce: Option<[u8; DH_NONCE_LEN]>,
    pub server_nonce: Option<[u8; DH_NONCE_LEN]>,
}

// PA_DATAs in the Kerberos smart card logon is packed into a wrapper with OID.
// It's very similar to the `EncapsulatedContentInfo` structure, but the content field has another type.
#[derive(Serialize, Deserialize)]
pub(crate) struct Wrapper<T> {
    pub content_info: ObjectIdentifierAsn1,
    pub content: ExplicitContextTag0<T>,
}

pub(crate) type SignDataFn = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>> + Send>;

pub(crate) struct GenerateAsPaDataOptions<'a> {
    pub p2p_cert: Certificate,
    pub kdc_req_body: &'a KdcReqBody,
    pub key_agreement: KeyAgreement,
    pub sign_data: SignDataFn,
    pub with_pre_auth: bool,
    pub authenticator_nonce: u32,
}

#[instrument(level = "trace", skip_all, ret)]
pub(crate) fn generate_pa_datas_for_as_req(options: &mut GenerateAsPaDataOptions<'_>) -> Result<Vec<PaData>> {
    generate_pa_datas_for_as_req_at(options, OffsetDateTime::now_utc())
}

pub(crate) fn generate_pa_datas_for_as_req_at(
    options: &mut GenerateAsPaDataOptions<'_>,
    current_date: OffsetDateTime,
) -> Result<Vec<PaData>> {
    let GenerateAsPaDataOptions {
        p2p_cert,
        kdc_req_body,
        key_agreement,
        sign_data,
        with_pre_auth,
        authenticator_nonce,
    } = options;

    if !*with_pre_auth {
        return Ok(vec![
            PaData {
                padata_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x00, 0x96])),
                padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(Vec::new())),
            },
            PaData {
                padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_PAC_REQUEST_TYPE.to_vec())),
                padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(picky_asn1_der::to_vec(
                    &KerbPaPacRequest {
                        include_pac: ExplicitContextTag0::from(true),
                    },
                )?)),
            },
        ]);
    }

    let mut microseconds = current_date.microsecond();
    if microseconds > MAX_MICROSECONDS {
        microseconds = MAX_MICROSECONDS;
    }

    // [Generation of Client Request](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.1)
    // paChecksum: Contains the SHA1 checksum, performed over KDC-REQ-BODY.
    let encoded_kdc_req_body = picky_asn1_der::to_vec(&kdc_req_body)?;
    trace!(?kdc_req_body, "Encoded KdcReqBody");

    let mut sha1 = Sha1::new();
    sha1.update(&encoded_kdc_req_body);

    let kdc_req_body_sha1_hash = sha1.finalize().to_vec();

    let pk_authenticator = ExplicitContextTag0::from(PkAuthenticator {
        cusec: ExplicitContextTag0::from(IntegerAsn1::from(microseconds.to_be_bytes().to_vec())),
        ctime: ExplicitContextTag1::from(KerberosTime::from(GeneralizedTime::from(current_date))),
        nonce: ExplicitContextTag2::from(nonce_to_asn1(*authenticator_nonce)),
        pa_checksum: Optional::from(Some(ExplicitContextTag3::from(OctetStringAsn1::from(
            kdc_req_body_sha1_hash,
        )))),
    });

    let encoded_auth_pack = match key_agreement {
        KeyAgreement::Dh(dh_parameters) => {
            let public_value = compute_public_key(
                dh_parameters.private_key.expose_secret(),
                &dh_parameters.modulus,
                &dh_parameters.base,
            )?;

            let auth_pack = DhAuthPack {
                pk_authenticator,
                client_public_value: Optional::from(Some(ExplicitContextTag1::from(DhReqInfo {
                    key_info: DhReqKeyInfo {
                        identifier: ObjectIdentifierAsn1::from(oids::diffie_hellman()),
                        key_info: DhDomainParameters {
                            p: IntegerAsn1::from(dh_parameters.modulus.clone()),
                            g: IntegerAsn1::from(dh_parameters.base.clone()),
                            q: IntegerAsn1::from(dh_parameters.q.clone()),
                            j: Optional::from(None),
                            validation_params: Optional::from(None),
                        },
                    },
                    key_value: BitStringAsn1::from(BitString::with_bytes(picky_asn1_der::to_vec(&IntegerAsn1::from(
                        public_value,
                    ))?)),
                }))),
                supported_cms_types: Optional::from(Some(ExplicitContextTag2::from(Asn1SequenceOf::from(Vec::new())))),
                client_dh_nonce: Optional::from(
                    dh_parameters
                        .client_nonce
                        .as_ref()
                        .map(|nonce| ExplicitContextTag3::from(OctetStringAsn1::from(nonce.to_vec()))),
                ),
            };

            picky_asn1_der::to_vec(&auth_pack)?
        }
        KeyAgreement::Ecdh(ecdh_parameters) => {
            let auth_pack = EcAuthPack {
                pk_authenticator,
                client_public_value: Optional::from(Some(ExplicitContextTag1::from(SubjectPublicKeyInfo::new_ec_key(
                    oids::secp256r1(),
                    BitString::with_bytes(ecdh_parameters.public_key()?),
                )))),
                supported_cms_types: Optional::from(Some(ExplicitContextTag2::from(Asn1SequenceOf::from(Vec::new())))),
                client_dh_nonce: Optional::from(Some(ExplicitContextTag3::from(OctetStringAsn1::from(
                    ecdh_parameters.client_nonce.to_vec(),
                )))),
            };

            picky_asn1_der::to_vec(&auth_pack)?
        }
    };

    trace!(?encoded_auth_pack, "Encoded auth pack");

    let signing_scheme = SigningScheme::from_certificate(p2p_cert)?;
    let digest = signing_scheme.digest(&encoded_auth_pack);

    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![signing_scheme.digest_algorithm()])),
        content_info: EncapsulatedContentInfo::new(oids::pkinit_auth_data(), Some(encoded_auth_pack)),
        certificates: Optional::from(CertificateSet(vec![CertificateChoices::Certificate(Asn1RawDer(
            picky_asn1_der::to_vec(p2p_cert)?,
        ))])),
        crls: None,
        signers_infos: SignersInfos(Asn1SetOf::from(vec![generate_signer_info(
            p2p_cert, digest, sign_data,
        )?])),
    };

    let e = Wrapper {
        content_info: ObjectIdentifierAsn1::from(oids::signed_data()),
        content: ExplicitContextTag0::from(signed_data),
    };

    let pa_pk_as_req = PaPkAsReq {
        signed_auth_pack: ImplicitContextTag0::from(OctetStringAsn1::from(picky_asn1_der::to_vec(&e)?)),
        trusted_certifiers: Optional::from(None),
        kdc_pk_id: Optional::from(None),
    };

    Ok(vec![
        PaData {
            padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_PK_AS_REQ.to_vec())),
            padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(picky_asn1_der::to_vec(&pa_pk_as_req)?)),
        },
        PaData {
            padata_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x12])),
            padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(Vec::new())),
        },
        PaData {
            padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_PAC_REQUEST_TYPE.to_vec())),
            padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(picky_asn1_der::to_vec(&KerbPaPacRequest {
                include_pac: ExplicitContextTag0::from(true),
            })?)),
        },
    ])
}

pub(crate) fn generate_signer_info(
    p2p_cert: &Certificate,
    digest: Vec<u8>,
    sign_data: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<SignerInfo> {
    let signing_scheme = SigningScheme::from_certificate(p2p_cert)?;

    let signed_attributes = Asn1SetOf::from(vec![
        Attribute {
            ty: ObjectIdentifierAsn1::from(oids::content_type()),
            value: AttributeValues::ContentType(Asn1SetOf::from(vec![ObjectIdentifierAsn1::from(
                oids::pkinit_auth_data(),
            )])),
        },
        Attribute {
            ty: ObjectIdentifierAsn1::from(oids::message_digest()),
            value: AttributeValues::MessageDigest(Asn1SetOf::from(vec![OctetStringAsn1::from(digest)])),
        },
    ]);

    let encoded_signed_attributes = picky_asn1_der::to_vec(&signed_attributes)?;

    let signature = sign_data(&encoded_signed_attributes)?;

    trace!(?encoded_signed_attributes, ?signature, "Signed attributes",);

    Ok(SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: p2p_cert.tbs_certificate.issuer.clone(),
            serial_number: CertificateSerialNumber(p2p_cert.tbs_certificate.serial_number.clone()),
        }),
        digest_algorithm: DigestAlgorithmIdentifier(signing_scheme.digest_algorithm()),
        signed_attrs: Optional::from(Attributes(Asn1SequenceOf::from(signed_attributes.0))),
        signature_algorithm: SignatureAlgorithmIdentifier(signing_scheme.signature_algorithm()),
        signature: SignatureValue(OctetStringAsn1::from(signature)),
        unsigned_attrs: Optional::from(UnsignedAttributes(Vec::new())),
    })
}

/// Validates the message digest and the RSA signature of a PKINIT `SignedData`.
///
/// The digest algorithm that the signer names must be one of the `accepted_digests`.
/// It hashes both the content and the signed attributes.
/// See [RFC 5652, Section 5.4: Message Digest Calculation Process][digest].
///
/// [digest]: https://www.rfc-editor.org/rfc/rfc5652#section-5.4
pub(crate) fn validate_signed_data(
    signed_data: &SignedData,
    rsa_public_key: &RsaPublicKey,
    accepted_digests: &[HashAlgorithm],
) -> Result<()> {
    let signer_info = signed_data
        .signers_infos
        .0
        .0
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Missing signers_infos in signed data"))?;

    let digest_algorithm = &signer_info.digest_algorithm.0;
    let hash_algorithm = [
        (oids::sha1(), HashAlgorithm::SHA1),
        (oids::sha256(), HashAlgorithm::SHA2_256),
        (oids::sha384(), HashAlgorithm::SHA2_384),
        (oids::sha512(), HashAlgorithm::SHA2_512),
    ]
    .into_iter()
    .find_map(|(oid, hash)| digest_algorithm.is_a(oid).then_some(hash))
    .filter(|hash| accepted_digests.contains(hash))
    .ok_or_else(|| {
        let oid: String = digest_algorithm.oid().into();
        Error::new(
            ErrorKind::InvalidToken,
            format!("SignedData uses an unsupported digest algorithm: {oid}"),
        )
    })?;

    let content = match &signed_data
        .content_info
        .content
        .as_ref()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "SignedData has no encapsulated content"))?
        .0
    {
        ContentValue::OctetString(content) => &content.0,
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "SignedData encapsulated content is not an octet string",
            ));
        }
    };

    let mut message_digests = signer_info.signed_attrs.0.0.0.iter().filter_map(|attribute| {
        if attribute.ty.0 == oids::message_digest() {
            if let AttributeValues::MessageDigest(values) = &attribute.value {
                values.0.first().map(|value| value.0.as_slice())
            } else {
                None
            }
        } else {
            None
        }
    });
    let message_digest = message_digests
        .next()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "SignedData has no messageDigest attribute"))?;
    if message_digests.next().is_some() || message_digest != hash_algorithm.digest(content) {
        return Err(Error::new(
            ErrorKind::MessageAltered,
            "SignedData messageDigest does not match its encapsulated content",
        ));
    }

    let signed_attributes = Asn1SetOf::from(signer_info.signed_attrs.0.0.0.clone());
    let encoded_signed_attributes = picky_asn1_der::to_vec(&signed_attributes)?;

    SignatureAlgorithm::RsaPkcs1v15(hash_algorithm)
        .verify(rsa_public_key, &encoded_signed_attributes, &signer_info.signature.0.0)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "Invalid signed data signature"))
}

/// Extracts the server DH public key (the DER-encoded `INTEGER` inside of the `subjectPublicKey`).
///
/// If `now` is provided, the key must carry a `dhKeyExpiration` that is not before `now`.
/// A reply without the expiration is rejected in that case, because the smart card logon also requires
/// the `serverDHNonce`, which RFC 4556 allows only together with the expiration.
///
/// [RFC 4556, Section 3.2.3.1](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3.1):
/// "The dhKeyExpiration field is present if and only if the DH keys are reused. If the dhKeyExpiration field is
/// present, the KDC's public key in this KDCDHKeyInfo structure MUST NOT be used past the point of this expiration time."
#[instrument(level = "trace", ret)]
pub(crate) fn extract_server_dh_public_key(signed_data: &SignedData, now: Option<OffsetDateTime>) -> Result<Vec<u8>> {
    let dh_key_info = extract_kdc_dh_key_info(signed_data)?;
    if now.is_some() && dh_key_info.dh_key_expiration.0.is_none() {
        return Err(Error::new(ErrorKind::InvalidToken, "KDC DH key has no dhKeyExpiration"));
    }
    check_dh_key_expiration(&dh_key_info, now)?;

    dh_public_key(&dh_key_info)
}

/// Extracts the server ECDH public key (the SEC1-encoded EC point stored in the `subjectPublicKey`).
///
/// If `now` is provided, the key is rejected when its `dhKeyExpiration` is before `now`.
///
/// [RFC 5349, Section 2.2](https://www.rfc-editor.org/rfc/rfc5349.html#section-2.2)
#[cfg(feature = "scard")]
#[instrument(level = "trace", ret)]
pub(crate) fn extract_server_ecdh_public_key(signed_data: &SignedData, now: Option<OffsetDateTime>) -> Result<Vec<u8>> {
    let dh_key_info = extract_kdc_dh_key_info(signed_data)?;
    check_dh_key_expiration(&dh_key_info, now)?;

    Ok(dh_key_info.subject_public_key.0.payload_view().to_vec())
}

fn check_dh_key_expiration(dh_key_info: &KdcDhKeyInfo, now: Option<OffsetDateTime>) -> Result<()> {
    if let (Some(now), Some(expiration)) = (now, &dh_key_info.dh_key_expiration.0) {
        let expiration = OffsetDateTime::try_from(expiration.0.0.clone()).map_err(|error| {
            Error::new(
                ErrorKind::InvalidToken,
                format!("invalid DH key expiration time: {error}"),
            )
        })?;
        if expiration < now {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                format!("KDC DH key expired at {expiration}"),
            ));
        }
    }

    Ok(())
}

/// Checks that the `KDCDHKeyInfo` nonce echoes the `PKAuthenticator` nonce of the request.
///
/// [RFC 4556, Section 3.2.3: Generation of KDC Reply][pkinit-reply] specifies a zero nonce for reused keys
/// and prohibits using the key past `dhKeyExpiration`.
/// As a compatibility exception, a reused key's nonce can also be an exact echo of the current request.
///
/// [pkinit-reply]: https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3
#[cfg(feature = "scard")]
pub(crate) fn check_kdc_dh_key_info_nonce(
    signed_data: &SignedData,
    expected_nonce: u32,
    now: OffsetDateTime,
) -> Result<()> {
    use crate::kerberos::client::generators::nonce_matches;

    let kdc_dh_key_info = extract_kdc_dh_key_info(signed_data)?;
    let nonce = &kdc_dh_key_info.nonce.0;
    let nonce_matches_request = nonce_matches(nonce, expected_nonce);

    if let Some(expiration) = kdc_dh_key_info.dh_key_expiration.0 {
        let expiration = OffsetDateTime::try_from(expiration.0.0).map_err(|err| {
            Error::new(
                ErrorKind::InvalidToken,
                format!("KDC DH key expiration is not valid: {err:?}"),
            )
        })?;
        if !(nonce_matches_request || nonce_matches(nonce, 0)) {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "KDC DH key info of a reused key has a nonce that does not match the request",
            ));
        }

        if !(now < expiration) {
            return Err(Error::new(ErrorKind::InvalidToken, "KDC DH key has expired"));
        }
    } else if !nonce_matches_request {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "KDC DH key info nonce does not match the PKAuthenticator nonce",
        ));
    }

    Ok(())
}

/// Checks that the server DH public value `y` is in the range `1 < y < p - 1`.
///
/// [RFC 2631, Section 2.1.5](https://www.rfc-editor.org/rfc/rfc2631#section-2.1.5):
/// a value of 0, 1 or `p - 1` makes the shared secret predictable, so a peer can force the session key.
/// The values are big-endian unsigned integers.
#[cfg(feature = "scard")]
pub(crate) fn validate_dh_public_key(public_key: &[u8], modulus: &[u8]) -> Result<()> {
    use std::cmp::Ordering;

    use crate::utils::trim_leading_zeros;

    let public_key = trim_leading_zeros(public_key);
    let modulus = trim_leading_zeros(modulus);

    // A DH modulus is odd, so `p - 1` only differs from `p` in the last octet and never borrows.
    let mut modulus_minus_one = modulus.to_vec();
    match modulus_minus_one.last_mut() {
        Some(last) if *last & 1 == 1 => *last -= 1,
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "DH modulus is not an odd number",
            ));
        }
    }

    if compare(public_key, &[1]) != Ordering::Greater || compare(public_key, &modulus_minus_one) != Ordering::Less {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "server DH public key is out of the valid range",
        ));
    }

    return Ok(());

    // Big-endian integers without leading zeros: the longer one is greater.
    fn compare(left: &[u8], right: &[u8]) -> Ordering {
        left.len().cmp(&right.len()).then_with(|| left.cmp(right))
    }
}

fn extract_kdc_dh_key_info(signed_data: &SignedData) -> Result<KdcDhKeyInfo> {
    let pkinit_dh_key_data = ObjectIdentifier::try_from(PKINIT_DH_KEY_DATA).unwrap();
    if signed_data.content_info.content_type.0 != pkinit_dh_key_data {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            format!(
                "Invalid content info identifier: {:?}. Expected: {:?}",
                signed_data.content_info.content_type.0, pkinit_dh_key_data
            ),
        ));
    }

    let dh_key_info_data = match &signed_data
        .content_info
        .content
        .as_ref()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "content info is not present"))?
        .0
    {
        ContentValue::OctetString(data) => &data.0,
        content_value => {
            error!(
                ?content_value,
                "The server has sent KDC DH key info in unsupported format. Only ContentValue::OctetString is supported",
            );

            return Err(Error::new(ErrorKind::InvalidToken, "unexpected content info"));
        }
    };

    Ok(picky_asn1_der::from_bytes(dh_key_info_data)?)
}

fn dh_public_key(dh_key_info: &KdcDhKeyInfo) -> Result<Vec<u8>> {
    let key: IntegerAsn1 = picky_asn1_der::from_bytes(dh_key_info.subject_public_key.0.payload_view())?;

    Ok(key.as_unsigned_bytes_be().to_vec())
}

#[cfg(test)]
mod tests {
    use picky::x509::Cert;
    use picky_asn1::bit_string::BitString;
    use picky_asn1::date::GeneralizedTime;
    use picky_asn1::wrapper::{
        Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, IntegerAsn1,
        ObjectIdentifierAsn1, OctetStringAsn1, Optional,
    };
    use picky_asn1_x509::cmsversion::CmsVersion;
    use picky_asn1_x509::content_info::EncapsulatedContentInfo;
    use picky_asn1_x509::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos};
    use picky_asn1_x509::{AlgorithmIdentifier, Attribute, AttributeValues, Certificate, oids};
    use picky_krb::data_types::KerberosTime;
    use picky_krb::pkinit::KdcDhKeyInfo;
    use time::OffsetDateTime;

    use super::{SigningScheme, extract_server_dh_public_key, generate_signer_info};
    use crate::ErrorKind;

    fn load_certificate(pem: &str) -> Certificate {
        Cert::from_pem_str(pem).unwrap().into()
    }

    #[test]
    fn signing_scheme_is_selected_by_certificate_key_type() {
        let rsa = load_certificate(include_str!("../test_assets/pw11.cer"));
        let ec_p256 = load_certificate(include_str!("../test_assets/ec_p256.cer"));

        assert_eq!(SigningScheme::RsaSha1, SigningScheme::from_certificate(&rsa).unwrap());
        assert_eq!(
            SigningScheme::EcdsaP256Sha256,
            SigningScheme::from_certificate(&ec_p256).unwrap()
        );
    }

    #[test]
    fn unsupported_curve_is_rejected() {
        let ec_p384 = load_certificate(include_str!("../test_assets/ec_p384.cer"));

        SigningScheme::from_certificate(&ec_p384).unwrap_err();
    }

    #[test]
    fn signing_scheme_digest_lengths() {
        assert_eq!(20, SigningScheme::RsaSha1.digest(b"data").len());
        assert_eq!(32, SigningScheme::EcdsaP256Sha256.digest(b"data").len());
    }

    #[test]
    fn signer_info_algorithms_follow_certificate_key_type() {
        let rsa = load_certificate(include_str!("../test_assets/pw11.cer"));
        let ec_p256 = load_certificate(include_str!("../test_assets/ec_p256.cer"));

        let signer_info = generate_signer_info(&rsa, vec![0; 20], &mut |_| Ok(vec![1, 2, 3])).unwrap();
        assert!(signer_info.digest_algorithm.0.is_a(oids::sha1()));
        assert!(signer_info.signature_algorithm.0.is_a(oids::rsa_encryption()));

        let signer_info = generate_signer_info(&ec_p256, vec![0; 32], &mut |_| Ok(vec![1, 2, 3])).unwrap();
        assert!(signer_info.digest_algorithm.0.is_a(oids::sha256()));
        assert!(signer_info.signature_algorithm.0.is_a(oids::ecdsa_with_sha256()));
    }

    #[test]
    fn signing() {
        let digest = vec![
            22, 144, 59, 22, 68, 47, 213, 64, 69, 126, 237, 38, 151, 109, 213, 92, 122, 198, 202, 21,
        ];
        let signed_attributes = Asn1SetOf::from(vec![
            Attribute {
                ty: ObjectIdentifierAsn1::from(oids::content_type()),
                value: AttributeValues::ContentType(Asn1SetOf::from(vec![ObjectIdentifierAsn1::from(
                    oids::pkinit_auth_data(),
                )])),
            },
            Attribute {
                ty: ObjectIdentifierAsn1::from(oids::message_digest()),
                value: AttributeValues::MessageDigest(Asn1SetOf::from(vec![OctetStringAsn1::from(digest)])),
            },
        ]);
        let encoded_signed_attributes = picky_asn1_der::to_vec(&signed_attributes).unwrap();
        println!("{encoded_signed_attributes:?}");
    }

    pub(super) fn dh_key_signed_data(expiration: Option<OffsetDateTime>) -> SignedData {
        let key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
                picky_asn1_der::to_vec(&IntegerAsn1::from(vec![0x01, 0x02, 0x03])).unwrap(),
            ))),
            nonce: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x07])),
            dh_key_expiration: Optional::from(
                expiration.map(|time| ExplicitContextTag2::from(KerberosTime::from(GeneralizedTime::from(time)))),
            ),
        };

        let signed_data = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![AlgorithmIdentifier::new_sha1()])),
            content_info: EncapsulatedContentInfo::new(
                oids::kpinit_dh_key_data(),
                Some(picky_asn1_der::to_vec(&key_info).unwrap()),
            ),
            certificates: Optional::from(CertificateSet(Vec::new())),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(Vec::new())),
        };

        // The content is only decoded as an octet string when it is read from the wire.
        picky_asn1_der::from_bytes(&picky_asn1_der::to_vec(&signed_data).unwrap()).unwrap()
    }

    const NOW_UNIX_SECONDS: i64 = 1_800_000_000;

    pub(super) fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW_UNIX_SECONDS).unwrap()
    }

    #[test]
    fn dh_key_without_expiration_is_accepted_when_the_expiration_is_not_checked() {
        let key = extract_server_dh_public_key(&dh_key_signed_data(None), None).unwrap();

        assert_eq!(key, [0x01, 0x02, 0x03]);
    }

    #[test]
    fn dh_key_without_expiration_is_rejected_when_the_expiration_is_checked() {
        let error = extract_server_dh_public_key(&dh_key_signed_data(None), Some(now())).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    // oracle: spec RFC 4556 §3.2.3.1 (the key "MUST NOT be used past the point of this expiration time")
    #[test]
    fn dh_key_expiring_in_the_future_is_accepted() {
        let signed_data = dh_key_signed_data(Some(now() + time::Duration::seconds(1)));

        extract_server_dh_public_key(&signed_data, Some(now())).unwrap();
    }

    // oracle: spec RFC 4556 §3.2.3.1 (only "past" the expiration time is rejected, so the instant itself is accepted)
    #[test]
    fn dh_key_expiring_at_the_current_time_is_accepted() {
        extract_server_dh_public_key(&dh_key_signed_data(Some(now())), Some(now())).unwrap();
    }

    #[test]
    fn dh_key_expired_in_the_past_is_rejected() {
        let signed_data = dh_key_signed_data(Some(now() - time::Duration::seconds(1)));

        let error = extract_server_dh_public_key(&signed_data, Some(now())).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }
}

#[cfg(all(test, feature = "scard"))]
mod ecdh_tests {
    use super::tests::{dh_key_signed_data, now};
    use picky::x509::Cert;
    use picky_asn1::wrapper::{Asn1SetOf, ObjectIdentifierAsn1, OctetStringAsn1};
    use picky_asn1_x509::signed_data::SignedData;
    use picky_asn1_x509::{Certificate, oids};
    use picky_krb::pkinit::PaPkAsReq;
    use rand::SeedableRng as _;
    use rand::rngs::StdRng;
    use time::OffsetDateTime;

    use super::{EcdhParameters, GenerateAsPaDataOptions, KeyAgreement, Wrapper, generate_pa_datas_for_as_req_at};
    use crate::ClientRequestFlags;
    use crate::kerberos::client::generators::{GenerateAsReqOptions, generate_as_req_kdc_body};

    fn load_certificate(pem: &str) -> Certificate {
        Cert::from_pem_str(pem).unwrap().into()
    }

    #[test]
    fn ecdh_shared_secret_is_symmetric() {
        let mut rng = StdRng::seed_from_u64(7);
        let client = EcdhParameters::generate(&mut rng);
        let server = EcdhParameters::generate(&mut rng);

        let client_public_key = client.public_key().unwrap();
        assert_eq!(65, client_public_key.len());
        assert_eq!(0x04, client_public_key[0]);

        let client_secret = client.shared_secret(&server.public_key().unwrap()).unwrap();
        let server_secret = server.shared_secret(&client_public_key).unwrap();

        assert_eq!(32, client_secret.len());
        assert_eq!(client_secret, server_secret);
    }

    #[test]
    fn ecdh_rejects_invalid_server_public_key() {
        let mut rng = StdRng::seed_from_u64(7);
        let client = EcdhParameters::generate(&mut rng);

        client.shared_secret(&[]).unwrap_err();
        client.shared_secret(&[0x04; 65]).unwrap_err();
    }

    #[test]
    fn ec_certificate_produces_ecdh_as_req() {
        let mut rng = StdRng::seed_from_u64(7);
        let certificate = load_certificate(include_str!("../test_assets/ec_p256.cer"));
        let key_agreement = KeyAgreement::for_certificate(&certificate, &mut rng).unwrap();
        let KeyAgreement::Ecdh(ecdh) = &key_agreement else {
            panic!("EC certificate must select ECDH");
        };
        let expected_public_key = ecdh.public_key().unwrap();
        let expected_nonce = ecdh.client_nonce.to_vec();

        let kdc_req_body = generate_as_req_kdc_body(&GenerateAsReqOptions {
            realm: "EXAMPLE.COM",
            username: "user",
            cname_type: 1,
            snames: &["krbtgt", "EXAMPLE.COM"],
            nonce: 1,
            hostname: "host",
            context_requirements: ClientRequestFlags::empty(),
        })
        .unwrap();

        let pa_datas = generate_pa_datas_for_as_req_at(
            &mut GenerateAsPaDataOptions {
                p2p_cert: certificate,
                kdc_req_body: &kdc_req_body,
                key_agreement,
                sign_data: Box::new(|data| {
                    // The signing callback receives the DER-encoded signed attributes.
                    assert_eq!(0x31, data[0]);
                    Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
                }),
                with_pre_auth: true,
                authenticator_nonce: 1,
            },
            OffsetDateTime::now_utc(),
        )
        .unwrap();

        let pa_pk_as_req: PaPkAsReq =
            picky_asn1_der::from_bytes(&pa_datas[0].padata_data.0.0).expect("PA-PK-AS-REQ is decodable");
        let signed_data: Wrapper<SignedData> =
            picky_asn1_der::from_bytes(&pa_pk_as_req.signed_auth_pack.0.0).expect("SignedData is decodable");
        let signed_data = signed_data.content.0;

        assert!(signed_data.digest_algorithms.0.0[0].is_a(oids::sha256()));
        let signer_info = &signed_data.signers_infos.0.0[0];
        assert!(signer_info.digest_algorithm.0.is_a(oids::sha256()));
        assert!(signer_info.signature_algorithm.0.is_a(oids::ecdsa_with_sha256()));

        let picky_asn1_x509::content_info::ContentValue::OctetString(encoded_auth_pack) =
            &signed_data.content_info.content.as_ref().unwrap().0
        else {
            panic!("the AuthPack must be an octet string");
        };
        let auth_pack: picky_krb::pkinit::EcAuthPack =
            picky_asn1_der::from_bytes(&encoded_auth_pack.0).expect("EC AuthPack is decodable");

        let public_value = &auth_pack
            .client_public_value
            .0
            .as_ref()
            .expect("clientPublicValue is present")
            .0;
        assert!(public_value.algorithm.is_a(oids::ec_public_key()));
        assert!(matches!(
            public_value.algorithm.parameters(),
            picky_asn1_x509::AlgorithmIdentifierParameters::Ec(params) if params.curve_oid() == &oids::secp256r1()
        ));
        let picky_asn1_x509::PublicKey::Ec(point) = &public_value.subject_public_key else {
            panic!("clientPublicValue must be an EC key");
        };
        assert_eq!(expected_public_key, point.0.payload_view());
        assert_eq!(
            expected_nonce,
            auth_pack
                .client_dh_nonce
                .0
                .as_ref()
                .expect("clientDHNonce is present")
                .0
                .0
        );
    }

    #[test]
    fn ecdh_key_expired_in_the_past_is_rejected() {
        let signed_data = dh_key_signed_data(Some(now() - time::Duration::seconds(1)));

        let error = super::extract_server_ecdh_public_key(&signed_data, Some(now())).unwrap_err();

        assert_eq!(error.error_type, crate::ErrorKind::InvalidToken);
    }

    #[test]
    fn server_ecdh_public_key_extraction() {
        use picky_asn1::bit_string::BitString;
        use picky_asn1::wrapper::{BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, IntegerAsn1, Optional};
        use picky_asn1_x509::cmsversion::CmsVersion;
        use picky_asn1_x509::content_info::{ContentValue, EncapsulatedContentInfo};
        use picky_asn1_x509::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, SignersInfos};
        use picky_krb::pkinit::KdcDhKeyInfo;

        use super::extract_server_ecdh_public_key;

        let mut rng = StdRng::seed_from_u64(11);
        let server_public_key = EcdhParameters::generate(&mut rng).public_key().unwrap();

        let kdc_dh_key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
                server_public_key.clone(),
            ))),
            nonce: ExplicitContextTag1::from(IntegerAsn1::from(vec![1])),
            dh_key_expiration: Optional::from(None),
        };

        let signed_data = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(Vec::new())),
            content_info: EncapsulatedContentInfo {
                content_type: ObjectIdentifierAsn1::from(oids::kpinit_dh_key_data()),
                // The deserialized KDC replies carry the content as the `OctetString` variant.
                content: Some(ExplicitContextTag0::from(ContentValue::OctetString(
                    OctetStringAsn1::from(picky_asn1_der::to_vec(&kdc_dh_key_info).unwrap()),
                ))),
            },
            certificates: Optional::from(CertificateSet(Vec::new())),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(Vec::new())),
        };

        assert_eq!(
            server_public_key,
            extract_server_ecdh_public_key(&signed_data, None).unwrap()
        );
    }
}

#[cfg(all(test, feature = "scard"))]
mod kdc_dh_key_info_nonce_tests {
    use picky_asn1::bit_string::BitString;
    use picky_asn1::date::GeneralizedTime;
    use picky_asn1::wrapper::{
        Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, IntegerAsn1,
        ObjectIdentifierAsn1, OctetStringAsn1, Optional,
    };
    use picky_asn1_x509::cmsversion::CmsVersion;
    use picky_asn1_x509::content_info::{ContentValue, EncapsulatedContentInfo};
    use picky_asn1_x509::oids;
    use picky_asn1_x509::signed_data::{CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos};
    use picky_krb::data_types::KerberosTime;
    use picky_krb::pkinit::KdcDhKeyInfo;
    use rstest::rstest;
    use time::OffsetDateTime;

    use super::check_kdc_dh_key_info_nonce;
    use crate::ErrorKind;

    /// Builds the `SignedData` a KDC sends in `DHRepInfo.dhSignedData`.
    ///
    /// `nonce` is the raw big-endian content of the `KDCDHKeyInfo.nonce` INTEGER.
    /// The signature is irrelevant here: only the encapsulated `KDCDHKeyInfo` is inspected.
    fn signed_data(nonce: Vec<u8>, dh_keys_reused: bool) -> SignedData {
        let dh_key_expiration = dh_keys_reused.then(|| {
            ExplicitContextTag2::from(KerberosTime::from(GeneralizedTime::from(
                OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            )))
        });

        let kdc_dh_key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(vec![2, 1, 5]))),
            nonce: ExplicitContextTag1::from(IntegerAsn1::from(nonce)),
            dh_key_expiration: Optional::from(dh_key_expiration),
        };

        SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(Vec::new())),
            content_info: EncapsulatedContentInfo {
                content_type: ObjectIdentifierAsn1::from(oids::kpinit_dh_key_data()),
                content: Some(ExplicitContextTag0::from(ContentValue::OctetString(
                    OctetStringAsn1::from(picky_asn1_der::to_vec(&kdc_dh_key_info).unwrap()),
                ))),
            },
            certificates: Optional::from(CertificateSet(Vec::new())),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(Vec::new())),
        }
    }

    /// The `signed_data` helper sets the expiration of a reused key to 1700000000.
    fn before_expiration() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_600_000_000).unwrap()
    }

    fn after_expiration() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    // RFC 4556 §3.2.3: the nonce of the KDCDHKeyInfo is the pkAuthenticator nonce when the KDC does not reuse its DH keys.
    #[test]
    fn matching_nonce_is_accepted() {
        let signed_data = signed_data(vec![0x01, 0x02, 0x03, 0x04], false);

        check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, before_expiration()).unwrap();
    }

    // The nonce 0x81020304 has the high bit set, so its minimal DER INTEGER starts with a `00` sign octet.
    // The sign octet is not part of the value.
    #[test]
    fn nonce_with_a_sign_octet_is_accepted() {
        let signed_data = signed_data(vec![0x00, 0x81, 0x02, 0x03, 0x04], false);

        check_kdc_dh_key_info_nonce(&signed_data, 0x8102_0304, before_expiration()).unwrap();
    }

    // A replayed reply carries the nonce of an earlier request.
    #[rstest]
    #[case::other_value(vec![0x01, 0x02, 0x03, 0x05])]
    #[case::zero(vec![0x00])]
    #[case::longer_than_32_bits(vec![0x01, 0x01, 0x02, 0x03, 0x04])]
    fn mismatched_nonce_is_rejected_when_dh_keys_are_not_reused(#[case] nonce: Vec<u8>) {
        let signed_data = signed_data(nonce, false);

        let error = check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, before_expiration()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    // RFC 4556 §3.2.3: the nonce of a reused DH key is 0, whatever the request nonce is.
    #[test]
    fn reused_key_with_a_zero_nonce_is_accepted_before_its_expiration() {
        let signed_data = signed_data(vec![0x00], true);

        check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, before_expiration()).unwrap();
    }

    // oracle: reference macOS ARM64 PKINIT capture summarized in https://github.com/Devolutions/sspi-rs/pull/833
    #[test]
    fn reused_key_echoing_the_request_nonce_is_accepted_before_its_expiration() {
        let signed_data = signed_data(vec![0x01, 0x02, 0x03, 0x04], true);

        check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, before_expiration()).unwrap();
    }

    // oracle: spec RFC 4556 §3.2.3 (a reused key does not permit an unrelated nonzero nonce).
    #[test]
    fn reused_key_with_a_mismatched_nonzero_nonce_is_rejected() {
        let signed_data = signed_data(vec![0x01, 0x02, 0x03, 0x05], true);

        let error = check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, before_expiration()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    // oracle: spec RFC 4556 §3.2.3 (the KDC's public key must not be used past `dhKeyExpiration`).
    #[rstest]
    #[case::zero(vec![0x00])]
    #[case::echoed(vec![0x01, 0x02, 0x03, 0x04])]
    fn reused_key_is_rejected_after_its_expiration(#[case] nonce: Vec<u8>) {
        let signed_data = signed_data(nonce, true);

        let error = check_kdc_dh_key_info_nonce(&signed_data, 0x0102_0304, after_expiration()).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }
}

#[cfg(all(test, feature = "scard"))]
mod dh_public_key_range_tests {
    use rstest::rstest;

    use super::validate_dh_public_key;
    use crate::ErrorKind;

    // RFC 2631 §2.1.5: 1 < y < p - 1.
    // The modulus 23 is a toy safe prime, 0x0101 is 257.
    #[rstest]
    #[case::two(&[0x02], &[0x17])]
    #[case::p_minus_two(&[0x15], &[0x17])]
    #[case::leading_zero_octet(&[0x00, 0x05], &[0x17])]
    #[case::multi_octet_modulus(&[0x00, 0xff], &[0x01, 0x01])]
    fn value_in_range_is_accepted(#[case] public_key: &[u8], #[case] modulus: &[u8]) {
        validate_dh_public_key(public_key, modulus).unwrap();
    }

    #[rstest]
    #[case::empty(&[], &[0x17])]
    #[case::zero(&[0x00], &[0x17])]
    #[case::one(&[0x01], &[0x17])]
    #[case::one_with_leading_zeros(&[0x00, 0x00, 0x01], &[0x17])]
    #[case::p_minus_one(&[0x16], &[0x17])]
    #[case::p(&[0x17], &[0x17])]
    #[case::above_p(&[0x18], &[0x17])]
    #[case::multi_octet_p_minus_one(&[0x01, 0x00], &[0x01, 0x01])]
    #[case::multi_octet_above_p(&[0x01, 0xff], &[0x01, 0x01])]
    #[case::longer_than_p(&[0x01, 0x00, 0x00], &[0x17])]
    fn value_out_of_range_is_rejected(#[case] public_key: &[u8], #[case] modulus: &[u8]) {
        let error = validate_dh_public_key(public_key, modulus).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }
}
