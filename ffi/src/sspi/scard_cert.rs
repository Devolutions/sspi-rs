#![cfg(feature = "scard")]
//! A collection of functions for working with certificates on Linux and macOS.
//! The main purpose of them is to provide an easy way of collecting needed
//! smart card certificate information during scard-based logon.
//!
//! This module is available only on when the `scard` feature
//! is on.

use std::borrow::Cow;
use std::env;
use std::path::Path;

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::object::{Attribute, AttributeType, CertificateType, ObjectClass};
use picky_asn1::wrapper::Utf8StringAsn1;
use picky_asn1_x509::{Certificate, ExtendedKeyUsage, ExtensionView, GeneralName, PublicKey, oids};
use sspi::{Error, ErrorKind, Result, Utf16String, Utf16StringExt};
use winscard::{MICROSOFT_DEFAULT_CSP, MICROSOFT_DEFAULT_KSP};

use crate::winscard::piv::try_get_piv_container_name;

/// Environment variable that specifies a custom CSP name.
///
/// If not set, the default provider is selected by the certificate key type:
/// * [MICROSOFT_DEFAULT_KSP] for EC certificates (the legacy CSP cannot work with EC keys);
/// * [MICROSOFT_DEFAULT_CSP] otherwise.
const CSP_NAME_VAR: &str = "SSPI_CSP_NAME";

/// System smart card information.
///
/// Contains smart card certificate, reader name, container name, and other fields.
#[derive(Debug)]
pub struct SystemSmartCardInfo {
    /// UTF-16 LE encoded reader name.
    ///
    /// Reader name is the selected slot description.
    pub reader_name: Vec<u8>,
    /// UTF-16 LE encoded smart card CSP name.
    pub csp_name: Vec<u8>,
    /// Certificate.
    pub certificate: Vec<u8>,
    /// UTF-16 LE encoded smart card key container name.
    pub container_name: Option<Vec<u8>>,
    /// UTF-16 LE encoded smart card name.
    pub card_name: Option<Vec<u8>>,
}

/// Collects system-provided smart card information.
///
/// The username must be in FQDN (user@domain) format and UTF-16 LE encoded.
#[instrument(level = "trace", ret)]
pub fn smart_card_info(username: &[u8], pkcs11_module: &Path) -> Result<SystemSmartCardInfo> {
    use cryptoki::context::CInitializeFlags;

    let pkcs11 = Pkcs11::new(pkcs11_module)?;
    pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;

    let username = Utf16String::from_bytes_le(username)?.to_string();

    for slot in pkcs11.get_slots_with_token()? {
        let session = pkcs11.open_ro_session(slot)?;

        let slot_info = pkcs11.get_slot_info(slot)?;
        let reader_name = slot_info.slot_description();

        // The first suitable user certificate on smart card.
        let mut certificate = None;

        let query = [
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
        ];
        'certificates: for certificate_handle in session.find_objects(&query)? {
            for encoded_certificate in session.get_attributes(certificate_handle, &[AttributeType::Value])? {
                let Attribute::Value(encoded_certificate) = encoded_certificate else {
                    continue;
                };

                if validate_certificate(&encoded_certificate, &username).is_err() {
                    continue;
                }

                certificate = Some((encoded_certificate, certificate_handle));

                break 'certificates;
            }
        }

        let Some((certificate, certificate_handle)) = certificate else {
            continue;
        };

        let mut container_name = None;
        // We found a suitable certificate for smart card logon on the device.
        // Next, we check if the inserted device is a PIV smart card. If so, we will attempt
        // to extract the container name using raw APDU commands.
        for label in session.get_attributes(certificate_handle, &[AttributeType::Label])? {
            let Attribute::Label(label) = label else {
                continue;
            };

            container_name = try_get_piv_container_name(reader_name, &label)
                .as_deref()
                .map(|name| Utf16String::from_str(name).to_bytes_le())
                .ok();

            if container_name.is_some() {
                break;
            }
        }

        let reader_name = Utf16String::from_str(reader_name).to_bytes_le();

        let csp_name = if let Ok(csp) = env::var(CSP_NAME_VAR) {
            Cow::Owned(csp)
        } else if is_ec_certificate(&certificate) {
            // The legacy CSP cannot work with EC keys.
            Cow::Borrowed(MICROSOFT_DEFAULT_KSP)
        } else {
            Cow::Borrowed(MICROSOFT_DEFAULT_CSP)
        };
        let csp_name = Utf16String::from_str(&csp_name).to_bytes_le();

        let token_info = pkcs11.get_token_info(slot)?;
        let card_name = Some(Utf16String::from_str(token_info.label()).to_bytes_le());

        return Ok(SystemSmartCardInfo {
            reader_name,
            csp_name,
            certificate,
            container_name,
            card_name,
        });
    }

    Err(Error::new(
        ErrorKind::NoCredentials,
        "smart card does not contain suitable credentials",
    ))
}

/// Returns `true` if the DER-encoded certificate contains an EC public key.
fn is_ec_certificate(certificate: &[u8]) -> bool {
    picky_asn1_der::from_bytes::<Certificate>(certificate).is_ok_and(|certificate| {
        matches!(
            certificate.tbs_certificate.subject_public_key_info.subject_public_key,
            PublicKey::Ec(_)
        )
    })
}

/// Validates smart card certificate.
///
/// Certificate requirements:
/// * Subject Alternative name must present and be equal to provided username.
/// * Extended Key Usage extension must present and contain Client Authentication (1.3.6.1.5.5.7.3.2) and Smart Card Logon (1.3.6.1.4.1.311.20.2.2) OIDs.
fn validate_certificate(certificate: &[u8], username: &str) -> Result<()> {
    let certificate: Certificate = picky_asn1_der::from_bytes(certificate)?;
    let certificate_username = extract_upn_from_certificate(&certificate)?;

    if !certificate_username.eq_ignore_ascii_case(username) {
        return Err(Error::new(
            ErrorKind::NoCredentials,
            format!(
                "logon username ({username}) and smart card certificate username ({certificate_username}) do not match"
            ),
        ));
    }

    let extended_key_usage = extract_extended_key_usage_from_certificate(&certificate)?;

    if !extended_key_usage.contains(oids::kp_client_auth()) {
        return Err(Error::new(
            ErrorKind::NoCredentials,
            "smart card certificate does not have Client Authentication (1.3.6.1.5.5.7.3.2) key usage",
        ));
    }

    if !extended_key_usage.contains(oids::smart_card_logon()) {
        return Err(Error::new(
            ErrorKind::NoCredentials,
            "smart card certificate does not have Smart Card Logon (1.3.6.1.4.1.311.20.2.2) key usage",
        ));
    }

    Ok(())
}

/// Extracts Extended Key Usage from the smart card certificate.
pub fn extract_extended_key_usage_from_certificate(certificate: &Certificate) -> Result<ExtendedKeyUsage> {
    let extended_key_usage_ext = &certificate
        .tbs_certificate
        .extensions
        .0
        .0
        .iter()
        .find(|extension| extension.extn_id().0 == oids::extended_key_usage())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::IncompleteCredentials,
                "Extended Key Usage extension is not present",
            )
        })?
        .extn_value();

    let ExtensionView::ExtendedKeyUsage(extended_key_usage) = extended_key_usage_ext else {
        return Err(Error::new(
            ErrorKind::InternalError,
            "ExtensionView must be ExtendedKeyUsage",
        ));
    };

    Ok((*extended_key_usage).clone())
}

/// Extracts the user principal name from the smart card certificate by searching in the Subject Alternative Name.
///
/// [Smart Card Certificate Requirements and Enumeration](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration):
///
/// > Certificate mapping is based on the UPN that is contained in the subjectAltName (SAN) field of the certificate.
///
/// Windows also supports certificates without a SAN:
///
/// > SSL/TLS can map certificates that don't have SAN, and the mapping is done by using the AltSecID attributes on client accounts.
/// > The X509 AltSecID, which is used by SSL/TLS client authentication is of the form `"X509: <Issuer Name> <Subject Name>"`.
/// > The `<Issuer Name>` and `<Subject Name>` are taken from the client certificate, with '\r' and '\n' replaced with ','.
///
/// We cannot use the AltSecID attributes of client accounts, so a certificate without a UPN in its SAN is rejected.
#[instrument(level = "trace", ret)]
pub fn extract_upn_from_certificate(certificate: &Certificate) -> Result<String> {
    let subject_alt_name_ext = &certificate
        .tbs_certificate
        .extensions
        .0
        .0
        .iter()
        .find(|extension| extension.extn_id().0 == oids::subject_alternative_name())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::IncompleteCredentials,
                "Subject Alternative Name certificate extension is not present",
            )
        })?
        .extn_value();

    let ExtensionView::SubjectAltName(alternate_name) = subject_alt_name_ext else {
        return Err(Error::new(
            ErrorKind::InternalError,
            "ExtensionView must be SubjectAltName",
        ));
    };

    let upn = alternate_name
        .0
        .iter()
        .find_map(|name| match name {
            GeneralName::OtherName(other_name) if other_name.type_id.0 == oids::user_principal_name() => {
                Some(other_name)
            }
            _ => None,
        })
        .ok_or_else(|| {
            Error::new(
                ErrorKind::IncompleteCredentials,
                "Subject Alternative Name does not contain a UPN",
            )
        })?;

    let data: Utf8StringAsn1 = picky_asn1_der::from_bytes(&upn.value.0.0)?;
    Ok(data.to_string())
}

#[cfg(test)]
mod tests {
    use picky::x509::Cert;
    use picky_asn1::restricted_string::IA5String;
    use picky_asn1_x509::{Certificate, Extension, ExtensionView, GeneralName, GeneralNames, oids};

    use super::{extract_upn_from_certificate, is_ec_certificate, validate_certificate};

    fn der(pem: &str) -> Vec<u8> {
        Cert::from_pem_str(pem).unwrap().to_der().unwrap()
    }

    #[test]
    fn ec_certificate_detection() {
        let ec = der(include_str!("../../../test_assets/ec_p256.cer"));
        let rsa = der(include_str!("../../../test_assets/pw11.cer"));

        assert!(is_ec_certificate(&ec));
        assert!(!is_ec_certificate(&rsa));
        assert!(!is_ec_certificate(&[1, 2, 3]));
    }

    #[test]
    fn upn_extraction() {
        let certificate: Certificate = Cert::from_pem_str(include_str!("../../../test_assets/pw11.cer"))
            .unwrap()
            .into();

        assert_eq!("pw11@example.com", extract_upn_from_certificate(&certificate).unwrap());
    }

    #[test]
    fn valid_scard_certificate() {
        let certificate = der(include_str!("../../../test_assets/pw11.cer"));
        // The UPN of this certificate is "pW11@ExAmPlE.cOm".
        let cert_uppercase_upn = der(include_str!("../../../test_assets/pw11_upper_case_upn.cer"));

        validate_certificate(&certificate, "pw11@example.com").expect("certificate is valid");
        validate_certificate(&cert_uppercase_upn, "pw11@example.com").expect("certificate is valid");
    }

    #[test]
    fn invalid_scard_certificate() {
        let invalid_certificates = [
            (
                "without UPN",
                der(include_str!("../../../test_assets/pw11_without_upn.cer")),
            ),
            (
                "without extended key usage",
                der(include_str!("../../../test_assets/pw11_without_ext_key_usage.cer")),
            ),
            (
                "without smart card logon",
                der(include_str!("../../../test_assets/pw11_without_scard_logon.cer")),
            ),
            (
                "without client auth",
                der(include_str!("../../../test_assets/pw11_without_client_auth.cer")),
            ),
        ];

        for (name, certificate) in &invalid_certificates {
            assert!(validate_certificate(certificate, "pw11@example.com").is_err(), "{name}");
        }
    }

    /// Replaces the Subject Alternative Name of the `pw11` certificate with `names`.
    fn pw11_with_subject_alt_name(names: Vec<GeneralName>) -> Vec<u8> {
        let mut certificate: Certificate = Cert::from_pem_str(include_str!("../../../test_assets/pw11.cer"))
            .unwrap()
            .into();
        let extensions = &mut certificate.tbs_certificate.extensions.0.0;
        extensions.retain(|extension| extension.extn_id().0 != oids::subject_alternative_name());
        extensions.push(Extension::new_subject_alt_name(GeneralNames::from(names)));

        picky_asn1_der::to_vec(&certificate).unwrap()
    }

    #[test]
    fn empty_subject_alt_name_is_rejected() {
        let certificate = pw11_with_subject_alt_name(Vec::new());

        // oracle: spec RFC 5280 §4.2.1.6: the UPN is an otherName entry of the SAN, which an empty SAN does not have.
        validate_certificate(&certificate, "pw11@example.com").expect_err("certificate has no UPN");
    }

    #[test]
    fn upn_after_other_subject_alt_names_is_found() {
        let upn = pw11_upn();
        let certificate = pw11_with_subject_alt_name(vec![
            GeneralName::DnsName(IA5String::from_string("pw11.example.com".to_owned()).unwrap().into()),
            upn,
        ]);

        // oracle: spec RFC 5280 §4.2.1.6: the UPN is an otherName entry of the SAN, which is a sequence
        // with no ordering.
        validate_certificate(&certificate, "pw11@example.com").expect("certificate is valid");
    }

    fn pw11_upn() -> GeneralName {
        let certificate: Certificate = Cert::from_pem_str(include_str!("../../../test_assets/pw11.cer"))
            .unwrap()
            .into();
        certificate
            .extensions()
            .iter()
            .find_map(|extension| match extension.extn_value() {
                ExtensionView::SubjectAltName(names) => names.0.first().cloned(),
                _ => None,
            })
            .unwrap()
    }
}
