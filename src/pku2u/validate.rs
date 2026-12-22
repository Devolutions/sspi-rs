use picky::hash::HashAlgorithm;
use picky::key::PublicKey as RsaPublicKey;
use picky_asn1_x509::signed_data::SignedData;

use crate::{Result, pk_init};

/// Validates the message digest and the signature of a PKU2U `SignedData`.
///
/// Only SHA-1 is accepted as the digest algorithm.
pub fn validate_signed_data(signed_data: &SignedData, rsa_public_key: &RsaPublicKey) -> Result<()> {
    pk_init::validate_signed_data(signed_data, rsa_public_key, &[HashAlgorithm::SHA1])
}
