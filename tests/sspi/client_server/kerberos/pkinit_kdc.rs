//! The PKINIT part of the KDC mock: it replies to an AS-REQ that a smart card with a P-256 key signed.

use oid::ObjectIdentifier;
use picky::hash::HashAlgorithm;
use picky::key::PrivateKey;
use picky::signature::SignatureAlgorithm;
use picky::x509::Cert;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;
use picky_asn1::bit_string::BitString;
use picky_asn1::restricted_string::IA5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, Asn1SetOf, BitStringAsn1, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ImplicitContextTag0, IntegerAsn1, ObjectIdentifierAsn1, OctetStringAsn1, Optional,
};
use picky_asn1_der::Asn1RawDer;
use picky_asn1_x509::cmsversion::CmsVersion;
use picky_asn1_x509::content_info::{ContentValue, EncapsulatedContentInfo};
use picky_asn1_x509::name::GeneralName;
use picky_asn1_x509::pkcs7::Pkcs7Certificate;
use picky_asn1_x509::signed_data::{
    CertificateChoices, CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos,
};
use picky_asn1_x509::signer_info::{
    Attributes, CertificateSerialNumber, DigestAlgorithmIdentifier, IssuerAndSerialNumber,
    SignatureAlgorithmIdentifier, SignatureValue, SignerIdentifier, SignerInfo, UnsignedAttributes,
};
use picky_asn1_x509::{
    AlgorithmIdentifier, Attribute, AttributeValues, Certificate, ExtendedKeyUsage, PublicKey, ShaVariant, oids,
};
use picky_krb::constants::types::{PA_PK_AS_REP, PA_PK_AS_REQ};
use picky_krb::crypto::CipherSuite;
use picky_krb::crypto::diffie_hellman::{DhNonce, generate_key_from_shared_secret};
use picky_krb::data_types::{Checksum, PaData, PrincipalName};
use picky_krb::messages::AsReq;
use picky_krb::pkinit::{DhRepInfo, EcAuthPack, KdcDhKeyInfo, PaPkAsRep, PaPkAsReq};
use serde::Serialize;

/// [Negotiation of FAST and Detecting Modified Requests](https://www.rfc-editor.org/rfc/rfc6806.html#section-11)
const PA_REQ_ENC_PA_REP: [u8; 2] = [0x00, 0x95];
/// [Negotiation of FAST and Detecting Modified Requests](https://www.rfc-editor.org/rfc/rfc6806.html#section-11)
const AS_REQ_CHECKSUM: i32 = 56;
/// `hmac-sha1-96-aes256`, the checksum type of the reply key.
///
/// [Assigned Numbers](https://www.rfc-editor.org/rfc/rfc3962.html#section-7)
const HMAC_SHA1_96_AES256: u8 = 16;

const SERVER_NONCE: [u8; 32] = [0x42; 32];
const SERVER_ECDH_KEY: [u8; 32] = [0x17; 32];

/// What the KDC says about the AS-REQ in the encrypted part of its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AsReqConfirmation {
    /// The checksum of the AS-REQ.
    Checksum,
    /// The checksum of an AS-REQ that differs in one octet.
    OtherRequest,
    /// Nothing, as a KDC that does not know RFC 6806.
    Missing,
}

/// The parts of an AS-REP that differ from those of a password logon.
pub(crate) struct PkinitReply {
    /// The reply key.
    pub key: Vec<u8>,
    /// The PA-PK-AS-REP.
    pub pa_data: PaData,
    pub encrypted_pa_data: Vec<PaData>,
    /// The account that the ticket is for.
    pub account: PrincipalName,
}

/// A KDC certificate with its key, and the account of the smart card.
pub(crate) struct PkinitKdc {
    root: Cert,
    certificate: Cert,
    key: PrivateKey,
    account: PrincipalName,
    confirmation: AsReqConfirmation,
}

/// [Generation of KDC Reply](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.3): the content type and its content.
#[derive(Serialize)]
struct ContentInfo<T> {
    content_type: ObjectIdentifierAsn1,
    content: ExplicitContextTag0<T>,
}

impl PkinitKdc {
    /// Creates a KDC of the realm `EXAMPLE.COM` that issues tickets for `account`.
    pub(crate) fn new(account: PrincipalName, confirmation: AsReqConfirmation) -> Self {
        let root_key = PrivateKey::from_pem_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_assets/rsa_2048.key"
        )))
        .unwrap();
        let key = PrivateKey::from_pem_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_assets/ec_p256.key"
        )))
        .unwrap();
        let (from, to) = (UtcDate::ymd(2026, 1, 1).unwrap(), UtcDate::ymd(2126, 1, 1).unwrap());
        let root = CertificateBuilder::new()
            .validity(from.clone(), to.clone())
            .self_signed(DirectoryName::new_common_name("Test Root"), &root_key)
            .ca(true)
            .build()
            .unwrap();
        let kdc_purpose = ObjectIdentifier::try_from("1.3.6.1.5.2.3.5" /* id-pkinit-KPKdc */).unwrap();
        let certificate = CertificateBuilder::new()
            .validity(from, to)
            .subject(DirectoryName::new_common_name("kdc"), key.to_public_key().unwrap())
            .issuer_cert(&root, &root_key)
            .ca(false)
            .extended_key_usage(ExtendedKeyUsage::new(vec![kdc_purpose]))
            .subject_alt_name(
                Asn1SequenceOf::from(vec![GeneralName::DnsName(
                    IA5String::from_string("example.com".to_owned()).unwrap().into(),
                )])
                .into(),
            )
            .build()
            .unwrap();

        Self {
            root,
            certificate,
            key,
            account,
            confirmation,
        }
    }

    /// The certificate authority of the KDC.
    pub(crate) fn ca_cert(&self) -> &Cert {
        &self.root
    }

    /// Replies to a request with a PA-PK-AS-REQ, and gives `None` for one without.
    ///
    /// The signature of the client is not checked.
    pub(crate) fn reply(&self, as_req: &AsReq, encoded_as_req: &[u8]) -> Option<PkinitReply> {
        let pa_datas = &as_req.0.padata.0.as_ref()?.0.0;
        let request = pa_datas
            .iter()
            .find(|pa_data| pa_data.padata_type.0.0 == PA_PK_AS_REQ)?;

        let request: PaPkAsReq = picky_asn1_der::from_bytes(&request.padata_data.0.0).unwrap();
        let signed_pack: Pkcs7Certificate = picky_asn1_der::from_bytes(&request.signed_auth_pack.0.0).unwrap();
        let ContentValue::OctetString(pack) = signed_pack.signed_data.0.content_info.content.unwrap().0 else {
            panic!("AuthPack must be an octet string");
        };
        let pack: EcAuthPack = picky_asn1_der::from_bytes(&pack.0).unwrap();
        let PublicKey::Ec(client_key) = pack.client_public_value.0.unwrap().0.subject_public_key else {
            panic!("the smart card must have an EC key");
        };

        let client_key = p256::PublicKey::from_sec1_bytes(client_key.0.payload_view()).unwrap();
        let server_key = p256::SecretKey::from_slice(&SERVER_ECDH_KEY).unwrap();
        let cipher = CipherSuite::Aes256CtsHmacSha196.cipher();
        let key = generate_key_from_shared_secret(
            server_key.diffie_hellman(&client_key).raw_secret_bytes().to_vec(),
            Some(DhNonce {
                client_nonce: &pack.client_dh_nonce.0.unwrap().0.0,
                server_nonce: &SERVER_NONCE,
            }),
            cipher.as_ref(),
        )
        .unwrap();

        let key_info = KdcDhKeyInfo {
            subject_public_key: ExplicitContextTag0::from(BitStringAsn1::from(BitString::with_bytes(
                server_key.public_key().to_sec1_bytes().to_vec(),
            ))),
            nonce: ExplicitContextTag1::from(pack.pk_authenticator.0.nonce.0),
            dh_key_expiration: Optional::from(None),
        };
        let signed_key = ContentInfo {
            content_type: ObjectIdentifierAsn1::from(oids::signed_data()),
            content: ExplicitContextTag0::from(self.sign(picky_asn1_der::to_vec(&key_info).unwrap())),
        };
        let reply = PaPkAsRep::DhInfo(ExplicitContextTag0::from(DhRepInfo {
            dh_signed_data: ImplicitContextTag0::from(OctetStringAsn1::from(
                picky_asn1_der::to_vec(&signed_key).unwrap(),
            )),
            server_dh_nonce: Optional::from(Some(ExplicitContextTag1::from(OctetStringAsn1::from(
                SERVER_NONCE.to_vec(),
            )))),
        }));

        // The client must ask for the checksum, because a KDC does not send it unasked.
        let asked = pa_datas
            .iter()
            .any(|pa_data| pa_data.padata_type.0.0 == PA_REQ_ENC_PA_REP);
        let mut encrypted_pa_data = Vec::new();
        if asked && self.confirmation != AsReqConfirmation::Missing {
            let mut confirmed = encoded_as_req.to_vec();
            if self.confirmation == AsReqConfirmation::OtherRequest {
                *confirmed.last_mut().unwrap() ^= 1;
            }
            let checksum = Checksum {
                cksumtype: ExplicitContextTag0::from(IntegerAsn1::from(vec![HMAC_SHA1_96_AES256])),
                checksum: ExplicitContextTag1::from(OctetStringAsn1::from(
                    cipher
                        .checksum_type()
                        .hasher()
                        .checksum(&key, AS_REQ_CHECKSUM, &confirmed)
                        .unwrap(),
                )),
            };
            encrypted_pa_data.push(pa_data(&PA_REQ_ENC_PA_REP, picky_asn1_der::to_vec(&checksum).unwrap()));
        }

        Some(PkinitReply {
            key,
            pa_data: pa_data(&PA_PK_AS_REP, picky_asn1_der::to_vec(&reply).unwrap()),
            encrypted_pa_data,
            account: self.account.clone(),
        })
    }

    /// Signs the encoded `KDCDHKeyInfo` with the key of the KDC.
    fn sign(&self, content: Vec<u8>) -> SignedData {
        let digest_algorithm = AlgorithmIdentifier::new_sha(ShaVariant::SHA2_256);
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
                    HashAlgorithm::SHA2_256.digest(&content),
                )])),
            },
        ];
        let signature = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256)
            .sign(
                &picky_asn1_der::to_vec(&Asn1SetOf::from(attributes.clone())).unwrap(),
                &self.key,
            )
            .unwrap();
        let certificate = Certificate::from(self.certificate.clone()).tbs_certificate;

        SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![digest_algorithm.clone()])),
            content_info: EncapsulatedContentInfo::new(oids::kpinit_dh_key_data(), Some(content)),
            certificates: Optional::from(CertificateSet(vec![CertificateChoices::Certificate(Asn1RawDer(
                self.certificate.to_der().unwrap(),
            ))])),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(vec![SignerInfo {
                version: CmsVersion::V1,
                sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                    issuer: certificate.issuer,
                    serial_number: CertificateSerialNumber(certificate.serial_number),
                }),
                digest_algorithm: DigestAlgorithmIdentifier(digest_algorithm),
                signed_attrs: Optional::from(Attributes(Asn1SequenceOf::from(attributes))),
                signature_algorithm: SignatureAlgorithmIdentifier(AlgorithmIdentifier::new_ecdsa_with_sha256()),
                signature: SignatureValue(OctetStringAsn1::from(signature)),
                unsigned_attrs: Optional::from(UnsignedAttributes(Vec::new())),
            }])),
        }
    }
}

fn pa_data(padata_type: &[u8], padata_data: Vec<u8>) -> PaData {
    PaData {
        padata_type: ExplicitContextTag1::from(IntegerAsn1::from(padata_type.to_vec())),
        padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(padata_data)),
    }
}
