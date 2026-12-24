use picky::hash::HashAlgorithm;
use picky::key::{KeyKind, PublicKey};
use picky::signature::SignatureAlgorithm;
use picky_asn1::wrapper::Asn1SetOf;
use picky_asn1_x509::pkcs7::content_info::ContentValue;
use picky_asn1_x509::signed_data::SignedData;
use picky_asn1_x509::{AttributeValues, oids};

use crate::{Error, ErrorKind, Result};

/// Verifies that the owner of `public_key` signed the content of `signed_data`.
///
/// The signature is RSASSA-PKCS1-v1_5 or ECDSA, as the key has it, with the digest algorithm of the signer.
/// The hash of an ECDSA signature must be the one that goes with the curve of the key.
pub fn validate_signed_data(signed_data: &SignedData, public_key: &PublicKey) -> Result<()> {
    let signer_info = signed_data
        .signers_infos
        .0
        .0
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "Missing signers_infos in signed data"))?;

    let digest_algorithm = [
        (oids::sha1(), HashAlgorithm::SHA1),
        (oids::sha256(), HashAlgorithm::SHA2_256),
        (oids::sha384(), HashAlgorithm::SHA2_384),
        (oids::sha512(), HashAlgorithm::SHA2_512),
    ]
    .into_iter()
    .find_map(|(oid, algorithm)| signer_info.digest_algorithm.0.is_a(oid).then_some(algorithm))
    .ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidToken,
            "SignedData uses an unsupported digest algorithm",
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
    if message_digests.next().is_some() || message_digest != digest_algorithm.digest(content) {
        return Err(Error::new(
            ErrorKind::MessageAltered,
            "SignedData messageDigest does not match its encapsulated content",
        ));
    }

    let signed_attributes = Asn1SetOf::from(signer_info.signed_attrs.0.0.0.clone());
    let encoded_signed_attributes = picky_asn1_der::to_vec(&signed_attributes)?;

    let signature_algorithm = match public_key.kind() {
        KeyKind::Rsa => SignatureAlgorithm::RsaPkcs1v15(digest_algorithm),
        KeyKind::Ec => SignatureAlgorithm::Ecdsa(digest_algorithm),
        _ => {
            return Err(Error::new(
                ErrorKind::InvalidToken,
                "SignedData is signed with an unsupported type of key",
            ));
        }
    };

    signature_algorithm
        .verify(public_key, &encoded_signed_attributes, &signer_info.signature.0.0)
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "Invalid signed data signature"))
}
