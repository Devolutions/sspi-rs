//! Validation of the KDC reply of the PKINIT smart card logon.

use picky::key::PublicKey as RsaPublicKey;
use picky_asn1::wrapper::{ExplicitContextTag0, ExplicitContextTag1};
use picky_asn1_x509::name::{GeneralName, OtherName};
use picky_asn1_x509::signed_data::{CertificateChoices, SignedData};
use picky_asn1_x509::{AttributeValues, Certificate, ExtensionView, oids};
use picky_krb::data_types::{KerberosStringAsn1, PrincipalName};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::kerberos::TGT_SERVICE_NAME;
use crate::pku2u::{extract_signing_certificate, is_valid_at, signing_certificate_der};
use crate::{Error, ErrorKind, Result};

/// `id-pkinit-KPKdc`: the certificate is for a KDC.
///
/// [KDC Certificate](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.4)
const KDC_PURPOSE: &str = "1.3.6.1.5.2.3.5";

/// `id-pkinit-san`: the type of a name that is a Kerberos principal.
///
/// [KDC Certificate](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.4)
const KRB5_PRINCIPAL_NAME: &str = "1.3.6.1.5.2.2";

/// The most certificates that a KDC reply can have besides the one of the KDC.
///
/// The limit bounds the work and the recursion of the search for a chain, because the reply is not trusted yet.
const MAX_INTERMEDIATES: usize = 16;

/// The KDC that the client asked for a ticket.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpectedKdc<'a> {
    /// The realm of the request.
    pub realm: &'a str,
    /// The hosts that are configured as KDCs of the realm.
    pub host_names: &'a [String],
}

/// Validates the certificate the KDC used to sign its PKINIT reply.
///
/// It must be valid at `now` and chain up to `ca_cert`, or to the system trust store if `ca_cert` is not provided.
/// It must also be the certificate of `kdc`.
pub(crate) fn validate_kdc_certificate(
    signed_data: &SignedData,
    ca_cert: Option<&Certificate>,
    kdc: ExpectedKdc<'_>,
    now: OffsetDateTime,
) -> Result<()> {
    validate_kdc_certificate_chain(signed_data, ca_cert, system_trust_anchors, now)?;

    check_kdc_certificate_subject(&extract_signing_certificate(signed_data)?, kdc)
}

/// Verifies the validity period and the chain of the KDC certificate.
///
/// `system_trust_anchors` is only called if there is no `ca_cert`.
fn validate_kdc_certificate_chain(
    signed_data: &SignedData,
    ca_cert: Option<&Certificate>,
    system_trust_anchors: impl FnOnce() -> Result<Vec<Certificate>>,
    now: OffsetDateTime,
) -> Result<()> {
    let kdc_cert = extract_signing_certificate(signed_data)?;
    check_validity_period(&kdc_cert, now)?;

    if let Some(ca_cert) = ca_cert {
        return verify_kdc_chain(signed_data, kdc_cert, std::slice::from_ref(ca_cert), now);
    }

    system_trust_anchors()
        .and_then(|anchors| verify_kdc_chain(signed_data, kdc_cert, &anchors, now))
        .map_err(|error| {
            Error::new(
                error.error_type,
                format!("the system trust store does not vouch for the KDC certificate, and no CA certificate is configured: {error}"),
            )
        })
}

/// Checks that the certificate is the one of `kdc`.
///
/// [KDC Certificate](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.4): the certificate has the purpose
/// `id-pkinit-KPKdc` and the name `krbtgt/REALM@REALM`.
/// Active Directory has the DNS name of the domain instead, in the certificates of the "Kerberos Authentication" template.
/// The older templates of domain controllers make certificates for any server.
/// Such a certificate is accepted only if it has the name of a configured KDC.
fn check_kdc_certificate_subject(certificate: &Certificate, kdc: ExpectedKdc<'_>) -> Result<()> {
    let mut allows_digital_signature = true;
    let mut is_for_kdc = false;
    let mut is_for_server = false;
    let mut names_realm = false;
    let mut names_host = false;

    for extension in certificate.extensions() {
        match extension.extn_value() {
            ExtensionView::KeyUsage(key_usage) => allows_digital_signature = key_usage.digital_signature(),
            ExtensionView::ExtendedKeyUsage(purposes) => {
                is_for_kdc = purposes
                    .iter()
                    .any(|purpose| Into::<String>::into(&purpose.0) == KDC_PURPOSE);
                is_for_server = purposes.contains(oids::kp_server_auth());
            }
            ExtensionView::SubjectAltName(names) => {
                for name in &names.0 {
                    match name {
                        GeneralName::DnsName(name) => {
                            let name = name.0.as_utf8();
                            names_realm |= name.eq_ignore_ascii_case(kdc.realm);
                            names_host |= kdc.host_names.iter().any(|host| host.eq_ignore_ascii_case(name));
                        }
                        GeneralName::OtherName(name) => names_realm |= is_ticket_granting_service(name, kdc.realm),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !allows_digital_signature {
        return Err(Error::new(
            ErrorKind::Pku2uCertFailure,
            "KDC certificate does not allow digital signatures",
        ));
    }

    if (is_for_kdc && names_realm) || ((is_for_kdc || is_for_server) && names_host) {
        Ok(())
    } else {
        let missing = if kdc.host_names.is_empty() {
            "no KDC host name is configured: set the host name of the KDC, or issue a KDC certificate to it"
        } else {
            "it does not name the configured KDC host"
        };

        Err(Error::new(
            ErrorKind::Pku2uCertFailure,
            format!(
                "KDC certificate is not for a KDC of the realm {}, and {missing}",
                kdc.realm
            ),
        ))
    }
}

/// Returns whether the name is the Kerberos principal `krbtgt/REALM@REALM` of `realm`.
fn is_ticket_granting_service(name: &OtherName, realm: &str) -> bool {
    /// [KDC Certificate](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.4)
    #[derive(Deserialize)]
    struct Krb5PrincipalName {
        realm: ExplicitContextTag0<KerberosStringAsn1>,
        principal_name: ExplicitContextTag1<PrincipalName>,
    }

    if Into::<String>::into(&name.type_id.0) != KRB5_PRINCIPAL_NAME {
        return false;
    }
    let Ok(principal) = picky_asn1_der::from_bytes::<Krb5PrincipalName>(&name.value.0.0) else {
        return false;
    };
    let [service, instance] = principal.principal_name.0.name_string.0.0.as_slice() else {
        return false;
    };

    principal.realm.0.0.as_utf8().eq_ignore_ascii_case(realm)
        && service.0.as_utf8() == TGT_SERVICE_NAME
        && instance.0.as_utf8().eq_ignore_ascii_case(realm)
}

/// Loads the trust anchors of the system trust store.
///
/// The store is read on every call, so a CA installed or removed after the process started takes effect.
/// Certificates that cannot be read or parsed are skipped.
#[cfg(not(target_arch = "wasm32"))]
fn system_trust_anchors() -> Result<Vec<Certificate>> {
    let loaded = rustls_native_certs::load_native_certs();

    for error in &loaded.errors {
        warn!(%error, "Failed to load a certificate from the system trust store");
    }

    Ok(loaded
        .certs
        .iter()
        .filter_map(|cert| picky_asn1_der::from_bytes::<Certificate>(cert.as_ref()).ok())
        .collect())
}

/// The system trust store cannot be loaded on wasm, so the CA certificate has to be provided explicitly.
///
/// TODO: load the trust anchors from `webpki-roots` on wasm instead.
#[cfg(target_arch = "wasm32")]
fn system_trust_anchors() -> Result<Vec<Certificate>> {
    Err(Error::new(
        ErrorKind::Pku2uCertFailure,
        "no CA certificate is configured and the system trust store is not available on wasm",
    ))
}

/// Verifies that the KDC certificate chains up to one of the `trust_anchors`.
///
/// The certificates of the reply other than the signer are the candidate intermediates.
fn verify_kdc_chain(
    signed_data: &SignedData,
    kdc_cert: Certificate,
    trust_anchors: &[Certificate],
    now: OffsetDateTime,
) -> Result<()> {
    let signer_der = signing_certificate_der(signed_data)?;
    let intermediates = signed_data
        .certificates
        .0
        .0
        .iter()
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(raw) if raw.0.as_slice() != signer_der => {
                let certificate = picky_asn1_der::from_bytes::<Certificate>(&raw.0).ok()?;
                Some((certificate, raw.0.as_slice()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();

    if MAX_INTERMEDIATES < intermediates.len() {
        return Err(Error::new(
            ErrorKind::Pku2uCertFailure,
            "KDC reply has too many certificates",
        ));
    }

    let mut visited = vec![false; intermediates.len()];

    verify_path(&kdc_cert, signer_der, &intermediates, &mut visited, trust_anchors, now)
}

/// Searches for a path from `current` to one of the `trust_anchors`.
///
/// `current_der` is the encoding of `current`.
/// Each intermediate is visited at most once in the whole search, which bounds its work and rules out loops.
/// No path is missed, because whether an intermediate leads to an anchor does not depend on how it was reached.
fn verify_path(
    current: &Certificate,
    current_der: &[u8],
    intermediates: &[(Certificate, &[u8])],
    visited: &mut [bool],
    trust_anchors: &[Certificate],
    now: OffsetDateTime,
) -> Result<()> {
    let mut error = Error::new(
        ErrorKind::Pku2uCertFailure,
        "KDC certificate does not chain up to a trusted CA certificate",
    );

    // An issuer may have several certificates with the same name (for example, after a CA key renewal),
    // so every one of them is tried.
    for anchor in trust_anchors
        .iter()
        .filter(|anchor| anchor.tbs_certificate.subject == current.tbs_certificate.issuer)
    {
        match check_validity_period(anchor, now).and_then(|()| verify_issued_by(current_der, anchor, false)) {
            Ok(()) => return Ok(()),
            Err(anchor_error) => error = anchor_error,
        }
    }

    for (index, (intermediate, intermediate_der)) in intermediates.iter().enumerate() {
        if visited[index] || intermediate.tbs_certificate.subject != current.tbs_certificate.issuer {
            continue;
        }

        let issued =
            check_validity_period(intermediate, now).and_then(|()| verify_issued_by(current_der, intermediate, true));
        if let Err(issued_error) = issued {
            error = issued_error;
            continue;
        }

        visited[index] = true;

        match verify_path(
            intermediate,
            intermediate_der,
            intermediates,
            visited,
            trust_anchors,
            now,
        ) {
            Ok(()) => return Ok(()),
            Err(path_error) => error = path_error,
        }
    }

    Err(error)
}

/// Verifies that `issuer` signed the certificate encoded as `der`.
///
/// If `enforce_ca_constraints` is set, the issuer must also be allowed to sign certificates.
/// The configured trust anchor is trusted as is, so its constraints are not enforced.
fn verify_issued_by(der: &[u8], issuer: &Certificate, enforce_ca_constraints: bool) -> Result<()> {
    use picky::signature::SignatureAlgorithm;
    use picky_asn1::wrapper::BitStringAsn1;
    use picky_asn1_der::Asn1RawDer;
    use picky_asn1_x509::AlgorithmIdentifier;

    #[derive(Deserialize)]
    struct SignedCertificate {
        tbs_certificate: Asn1RawDer,
        signature_algorithm: AlgorithmIdentifier,
        signature_value: BitStringAsn1,
    }

    if enforce_ca_constraints {
        // [Basic Constraints](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9): only a CA key may verify
        // certificate signatures, and an asserted key usage extension must allow `keyCertSign`.
        let is_ca = issuer
            .basic_constraints()
            .and_then(|basic_constraints| basic_constraints.ca())
            .unwrap_or(false);
        let allows_cert_sign = issuer
            .extensions()
            .iter()
            .find_map(|extension| match extension.extn_value() {
                ExtensionView::KeyUsage(key_usage) => Some(key_usage.key_cert_sign()),
                _ => None,
            })
            .unwrap_or(true);
        if !is_ca || !allows_cert_sign {
            return Err(Error::new(
                ErrorKind::Pku2uCertFailure,
                "KDC certificate issuer is not allowed to sign certificates",
            ));
        }
    }

    let signed: SignedCertificate = picky_asn1_der::from_bytes(der)?;
    let issuer_key = RsaPublicKey::from(issuer.tbs_certificate.subject_public_key_info.clone());
    let algorithm = SignatureAlgorithm::from_algorithm_identifier(&signed.signature_algorithm).map_err(|error| {
        Error::new(
            ErrorKind::Pku2uCertFailure,
            format!("unsupported certificate signature algorithm: {error}"),
        )
    })?;

    algorithm
        .verify(
            &issuer_key,
            &signed.tbs_certificate.0,
            signed.signature_value.0.payload_view(),
        )
        .map_err(|error| {
            Error::new(
                ErrorKind::Pku2uCertFailure,
                format!("invalid certificate signature: {error}"),
            )
        })
}

fn check_validity_period(certificate: &Certificate, now: OffsetDateTime) -> Result<()> {
    if !is_valid_at(certificate, now)? {
        return Err(Error::new(
            ErrorKind::Pku2uCertFailure,
            format!("certificate is not valid at {now}"),
        ));
    }

    Ok(())
}

/// Requires the `content-type` signed attribute and that it equals the encapsulated content type.
///
/// [Signed-data Type](https://www.rfc-editor.org/rfc/rfc5652#section-5.3):
/// "The signedAttrs [...] MUST include a content-type attribute having as its value the content type of the
/// EncapsulatedContentInfo value being signed."
pub(crate) fn validate_content_type_attribute(signed_data: &SignedData) -> Result<()> {
    let signer_info = signed_data
        .signers_infos
        .0
        .0
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "missing signers_infos in signed data"))?;

    let content_type_attributes = signer_info
        .signed_attrs
        .0
        .0
        .0
        .iter()
        .filter(|attribute| attribute.ty.0 == oids::content_type())
        .collect::<Vec<_>>();
    let [attribute] = content_type_attributes.as_slice() else {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "SignedData must have exactly one content-type attribute",
        ));
    };
    let AttributeValues::ContentType(values) = &attribute.value else {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "SignedData content-type attribute has an unexpected value",
        ));
    };
    let [content_type] = values.0.as_slice() else {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "SignedData content-type attribute must have exactly one value",
        ));
    };

    if content_type.0 != signed_data.content_info.content_type.0 {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "SignedData content-type attribute does not match its encapsulated content type",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::time::{Duration, Instant};

    use picky::key::PrivateKey;
    use picky::x509::Cert;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;
    use picky_asn1::restricted_string::IA5String;
    use picky_asn1::wrapper::{
        Asn1SequenceOf, Asn1SetOf, ExplicitContextTag0, ObjectIdentifierAsn1, OctetStringAsn1, Optional,
    };
    use picky_asn1_der::Asn1RawDer;
    use picky_asn1_x509::cmsversion::CmsVersion;
    use picky_asn1_x509::content_info::EncapsulatedContentInfo;
    use picky_asn1_x509::name::{GeneralName, OtherName};
    use picky_asn1_x509::signed_data::{
        CertificateChoices, CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignersInfos,
    };
    use picky_asn1_x509::signer_info::{
        Attributes, CertificateSerialNumber, DigestAlgorithmIdentifier, IssuerAndSerialNumber,
        SignatureAlgorithmIdentifier, SignatureValue, SignerIdentifier, SignerInfo, UnsignedAttributes,
    };
    use picky_asn1_x509::{AlgorithmIdentifier, ExtendedKeyUsage, KeyUsage, ShaVariant, oids};
    use rstest::rstest;
    use time::{Date, Month, OffsetDateTime};

    use super::{
        ExpectedKdc, KDC_PURPOSE, KRB5_PRINCIPAL_NAME, MAX_INTERMEDIATES, check_kdc_certificate_subject,
        check_validity_period, validate_kdc_certificate_chain,
    };
    use crate::ErrorKind;

    /// Lab KDC certificate issued by a Windows enterprise CA.
    /// Valid from 2026-01-08 17:25:25 UTC until 2027-01-08 17:25:25 UTC.
    const LAB_KDC_CERT: &str = include_str!("../../test_assets/kdc_cert.cer");

    fn signed_data_with_certificates(certificates: &[&Cert]) -> SignedData {
        signed_data_with_signer(certificates, certificates[0])
    }

    fn signed_data_with_signer(certificates: &[&Cert], signer: &Cert) -> SignedData {
        SignedData {
            version: CmsVersion::V3,
            digest_algorithms: DigestAlgorithmIdentifiers(Asn1SetOf::from(vec![AlgorithmIdentifier::new_sha1()])),
            content_info: EncapsulatedContentInfo::new(oids::kpinit_dh_key_data(), Some(Vec::new())),
            certificates: Optional::from(CertificateSet(
                certificates
                    .iter()
                    .map(|cert| CertificateChoices::Certificate(Asn1RawDer(cert.to_der().unwrap())))
                    .collect(),
            )),
            crls: None,
            signers_infos: SignersInfos(Asn1SetOf::from(vec![signer_info(&asn1_cert(signer))])),
        }
    }

    fn signer_info(signer: &picky_asn1_x509::Certificate) -> SignerInfo {
        SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: signer.tbs_certificate.issuer.clone(),
                serial_number: CertificateSerialNumber(signer.tbs_certificate.serial_number.clone()),
            }),
            digest_algorithm: DigestAlgorithmIdentifier(AlgorithmIdentifier::new_sha(ShaVariant::SHA1)),
            signed_attrs: Optional::from(Attributes(Asn1SequenceOf::from(Vec::new()))),
            signature_algorithm: SignatureAlgorithmIdentifier(AlgorithmIdentifier::new_rsa_encryption()),
            signature: SignatureValue(OctetStringAsn1::from(Vec::new())),
            unsigned_attrs: Optional::from(UnsignedAttributes(Vec::new())),
        }
    }

    fn utc(year: i32, month: Month, day: u8, hour: u8, minute: u8, second: u8) -> OffsetDateTime {
        Date::from_calendar_date(year, month, day)
            .unwrap()
            .with_hms(hour, minute, second)
            .unwrap()
            .assume_utc()
    }

    fn lab_kdc_certificate_result_at(now: OffsetDateTime) -> crate::Result<()> {
        check_validity_period(&asn1_cert(&Cert::from_pem_str(LAB_KDC_CERT).unwrap()), now)
    }

    // oracle: reference `openssl x509 -dates` output for the committed fixture test_assets/kdc_cert.cer
    #[test]
    fn lab_kdc_certificate_is_accepted_inside_its_validity_period() {
        lab_kdc_certificate_result_at(utc(2026, Month::June, 1, 0, 0, 0)).unwrap();
    }

    // oracle: spec RFC 5280 §4.1.2.5 (the validity interval includes notBefore and notAfter)
    #[test]
    fn lab_kdc_certificate_is_accepted_at_not_before() {
        lab_kdc_certificate_result_at(utc(2026, Month::January, 8, 17, 25, 25)).unwrap();
    }

    #[test]
    fn lab_kdc_certificate_is_accepted_at_not_after() {
        lab_kdc_certificate_result_at(utc(2027, Month::January, 8, 17, 25, 25)).unwrap();
    }

    #[test]
    fn lab_kdc_certificate_is_rejected_before_not_before() {
        let error = lab_kdc_certificate_result_at(utc(2026, Month::January, 8, 17, 25, 24)).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn lab_kdc_certificate_is_rejected_after_not_after() {
        let error = lab_kdc_certificate_result_at(utc(2027, Month::January, 8, 17, 25, 26)).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    struct Pki {
        ca_key: PrivateKey,
        ca: Cert,
    }

    // RSA-1024 keeps key generation fast in debug builds. Nothing in the validation depends on the key size.
    fn generate_key() -> PrivateKey {
        PrivateKey::generate_rsa(1024).unwrap()
    }

    fn date(year: u16, month: u8) -> UtcDate {
        UtcDate::ymd(year, month, 1).unwrap()
    }

    fn root_ca(name: &str) -> Pki {
        root_ca_valid_until(name, date(2030, 1))
    }

    fn root_ca_valid_until(name: &str, valid_to: UtcDate) -> Pki {
        let ca_key = generate_key();
        let ca = CertificateBuilder::new()
            .validity(date(2026, 1), valid_to)
            .self_signed(DirectoryName::new_common_name(name), &ca_key)
            .ca(true)
            .build()
            .unwrap();

        Pki { ca_key, ca }
    }

    /// Issues a certificate for a freshly generated key. Returns the certificate and its key.
    fn issue(issuer: &Pki, name: &str, ca: bool, valid_from: UtcDate, valid_to: UtcDate) -> Pki {
        issue_with_key(issuer, generate_key(), name, ca, valid_from, valid_to)
    }

    /// Issues a certificate for `key`, so the same key can be certified by several issuers.
    fn issue_with_key(
        issuer: &Pki,
        key: PrivateKey,
        name: &str,
        ca: bool,
        valid_from: UtcDate,
        valid_to: UtcDate,
    ) -> Pki {
        let cert = CertificateBuilder::new()
            .validity(valid_from, valid_to)
            .subject(DirectoryName::new_common_name(name), key.to_public_key().unwrap())
            .issuer_cert(&issuer.ca, &issuer.ca_key)
            .ca(ca)
            .build()
            .unwrap();

        Pki { ca_key: key, ca: cert }
    }

    fn asn1_cert(cert: &Cert) -> picky_asn1_x509::Certificate {
        picky_asn1_der::from_bytes(&cert.to_der().unwrap()).unwrap()
    }

    fn validate_in_2027(reply_certificates: &[&Cert], anchor: &Cert) -> crate::Result<()> {
        let signed_data = signed_data_with_certificates(reply_certificates);

        validate_kdc_certificate_chain(
            &signed_data,
            Some(&asn1_cert(anchor)),
            || panic!("the system trust store must not be read if there is a CA certificate"),
            utc(2027, Month::June, 1, 0, 0, 0),
        )
    }

    // The trust anchor is trusted by configuration, so it does not have to carry CA constraints.
    #[test]
    fn trust_anchor_with_ca_false_is_accepted() {
        let root = self_signed_without_ca_constraint("Test Root", Some(false));
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027(&[&kdc.ca], &root.ca).unwrap();
    }

    #[test]
    fn trust_anchor_without_basic_constraints_is_accepted() {
        let root = self_signed_without_ca_constraint("Test Root", None);
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027(&[&kdc.ca], &root.ca).unwrap();
    }

    fn self_signed_without_ca_constraint(name: &str, ca: Option<bool>) -> Pki {
        let ca_key = generate_key();
        let builder = CertificateBuilder::new();
        builder
            .validity(date(2026, 1), date(2030, 1))
            .self_signed(DirectoryName::new_common_name(name), &ca_key);
        if let Some(ca) = ca {
            builder.ca(ca);
        }

        Pki {
            ca: builder.build().unwrap(),
            ca_key,
        }
    }

    #[test]
    fn kdc_certificate_issued_by_trust_anchor_is_accepted() {
        let root = root_ca("Test Root");
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027(&[&kdc.ca], &root.ca).unwrap();
    }

    #[test]
    fn kdc_certificate_is_accepted_through_intermediates_from_the_reply() {
        let root = root_ca("Test Root");
        let intermediate = issue(&root, "Test Intermediate", true, date(2026, 3), date(2029, 1));
        let kdc = issue(&intermediate, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027(&[&kdc.ca, &intermediate.ca], &root.ca).unwrap();
    }

    #[test]
    fn kdc_certificate_signed_by_another_key_with_the_anchor_name_is_rejected() {
        let root = root_ca("Test Root");
        let imposter = root_ca("Test Root");
        let kdc = issue(&imposter, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn kdc_certificate_without_a_path_to_the_anchor_is_rejected() {
        let root = root_ca("Test Root");
        let other = root_ca("Other Root");
        let kdc = issue(&other, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn kdc_certificate_with_expired_intermediate_is_rejected() {
        let root = root_ca("Test Root");
        let intermediate = issue(&root, "Test Intermediate", true, date(2026, 3), date(2026, 12));
        let kdc = issue(&intermediate, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca, &intermediate.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn valid_intermediate_is_found_among_the_same_named_intermediates() {
        let root = root_ca("Test Root");
        let expired = issue(&root, "Test Intermediate", true, date(2026, 3), date(2026, 12));
        let renewed = issue(&root, "Test Intermediate", true, date(2026, 3), date(2030, 1));
        let kdc = issue(&renewed, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027(&[&kdc.ca, &expired.ca, &renewed.ca], &root.ca).unwrap();
    }

    /// Certificates of one CA, which all have its name and its key, so that each one is a valid issuer of the others.
    fn same_ca_several_times(ca: &Pki, count: usize) -> Vec<Cert> {
        (0..count)
            .map(|_| {
                issue_with_key(
                    ca,
                    ca.ca_key.clone(),
                    "Test Intermediate",
                    true,
                    date(2026, 1),
                    date(2030, 1),
                )
                .ca
            })
            .collect()
    }

    // oracle: mutant the search visits every certificate once, and not every order of the certificates
    #[test]
    fn search_among_intermediates_that_issue_each_other_ends() {
        let intermediate = root_ca("Test Intermediate");
        let kdc = issue(&intermediate, "kdc", false, date(2026, 6), date(2028, 1));
        let intermediates = same_ca_several_times(&intermediate, 9);
        let certificates = iter::once(&kdc.ca).chain(&intermediates).collect::<Vec<_>>();
        let start = Instant::now();

        let error = validate_in_2027(&certificates, &root_ca("Test Root").ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    // oracle: mutant the work of the client does not grow with the number of certificates that the KDC sends
    #[test]
    fn reply_with_too_many_certificates_is_rejected() {
        let root = root_ca("Test Intermediate");
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));
        let intermediates = same_ca_several_times(&root, MAX_INTERMEDIATES + 1);
        let certificates = iter::once(&kdc.ca).chain(&intermediates).collect::<Vec<_>>();

        validate_in_2027(&certificates[..=MAX_INTERMEDIATES], &root.ca).unwrap();
        validate_in_2027(&certificates, &root.ca).unwrap_err();
    }

    #[test]
    fn kdc_certificate_issued_by_a_non_ca_intermediate_is_rejected() {
        let root = root_ca("Test Root");
        let intermediate = issue(&root, "Test Intermediate", false, date(2026, 3), date(2029, 1));
        let kdc = issue(&intermediate, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca, &intermediate.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn kdc_certificate_validity_is_checked_when_the_anchor_is_set() {
        let root = root_ca("Test Root");
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2026, 12));

        let error = validate_in_2027(&[&kdc.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn kdc_certificate_with_expired_trust_anchor_is_rejected() {
        let root = root_ca_valid_until("Test Root", date(2026, 12));
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn kdc_certificate_issued_by_an_issuer_without_key_cert_sign_is_rejected() {
        let root = root_ca("Test Root");
        let key = generate_key();
        let intermediate = Pki {
            ca: CertificateBuilder::new()
                .validity(date(2026, 3), date(2029, 1))
                .subject(
                    DirectoryName::new_common_name("Test Intermediate"),
                    key.to_public_key().unwrap(),
                )
                .issuer_cert(&root.ca, &root.ca_key)
                .ca(true)
                .key_usage(KeyUsage::new(9))
                .build()
                .unwrap(),
            ca_key: key,
        };
        let kdc = issue(&intermediate, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027(&[&kdc.ca, &intermediate.ca], &root.ca).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    #[test]
    fn lab_kdc_certificate_is_rejected_by_an_unrelated_trust_anchor() {
        let kdc_cert = Cert::from_pem_str(LAB_KDC_CERT).unwrap();
        let unrelated_ca = Cert::from_pem_str(include_str!("../../test_assets/pw11.cer")).unwrap();
        let signed_data = signed_data_with_certificates(&[&kdc_cert]);

        let error = validate_kdc_certificate_chain(
            &signed_data,
            Some(&asn1_cert(&unrelated_ca)),
            || panic!("the system trust store must not be read if there is a CA certificate"),
            utc(2026, Month::June, 1, 0, 0, 0),
        )
        .unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    fn validate_in_2027_with_system_roots(
        reply_certificates: &[&Cert],
        ca_cert: Option<&Cert>,
        system_roots: &[&Cert],
    ) -> crate::Result<()> {
        validate_kdc_certificate_chain(
            &signed_data_with_certificates(reply_certificates),
            ca_cert.map(asn1_cert).as_ref(),
            || Ok(system_roots.iter().map(|cert| asn1_cert(cert)).collect()),
            utc(2027, Month::June, 1, 0, 0, 0),
        )
    }

    // oracle: spec RFC 5280 §6.1 (a chain that ends in a trust anchor is valid)
    #[test]
    fn system_trust_anchor_vouches_for_the_kdc_certificate() {
        let root = root_ca("Test Root");
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027_with_system_roots(&[&kdc.ca], None, &[&root.ca]).unwrap();
    }

    // oracle: spec RFC 5280 §6.1 (a chain that ends in an untrusted root is not valid)
    #[test]
    fn kdc_certificate_unknown_to_the_system_store_is_rejected() {
        let trusted = root_ca("Test Root");
        let unknown = root_ca("Other Root");
        let kdc = issue(&unknown, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027_with_system_roots(&[&kdc.ca], None, &[&trusted.ca]).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: mutant an unavailable store fails the logon
    #[test]
    fn kdc_certificate_is_rejected_if_the_system_store_is_unavailable() {
        let root = root_ca("Test Root");
        let kdc = issue(&root, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_kdc_certificate_chain(
            &signed_data_with_certificates(&[&kdc.ca]),
            None,
            || Err(crate::Error::new(ErrorKind::Pku2uCertFailure, "store is unavailable")),
            utc(2027, Month::June, 1, 0, 0, 0),
        )
        .unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: spec RFC 5280 §6.1 (a chain that does not end in the configured trust anchor is not valid)
    #[test]
    fn configured_ca_cert_is_the_only_trust_anchor() {
        let configured = root_ca("Other Root");
        let system = root_ca("Test Root");
        let kdc = issue(&system, "kdc", false, date(2026, 6), date(2028, 1));

        let error = validate_in_2027_with_system_roots(&[&kdc.ca], Some(&configured.ca), &[&system.ca]).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: spec RFC 5280 §6.1 (a same-named trust anchor with the matching key is a valid anchor)
    #[test]
    fn issuer_with_a_renewed_key_is_found_among_the_same_named_trust_anchors() {
        let old_root = root_ca("Test Root");
        let renewed_root = root_ca("Test Root");
        let kdc = issue(&renewed_root, "kdc", false, date(2026, 6), date(2028, 1));

        validate_in_2027_with_system_roots(&[&kdc.ca], None, &[&old_root.ca, &renewed_root.ca]).unwrap();
    }

    const REALM: &str = "EXAMPLE.COM";
    const KDC_HOST: &str = "kdc.example.com";
    const SERVER_PURPOSE: &str = "1.3.6.1.5.5.7.3.1";
    const CLIENT_PURPOSE: &str = "1.3.6.1.5.5.7.3.2";

    fn object_identifier(value: &str) -> ObjectIdentifierAsn1 {
        ObjectIdentifierAsn1::from(oid::ObjectIdentifier::try_from(value).unwrap())
    }

    fn dns(name: &str) -> GeneralName {
        GeneralName::DnsName(IA5String::from_string(name.to_owned()).unwrap().into())
    }

    /// The Kerberos principal `components@realm`, encoded as in RFC 4556 §3.2.2 and RFC 4120 §5.2.2.
    fn principal(type_id: &str, components: &[&str], realm: &str) -> GeneralName {
        const GENERAL_STRING: u8 = 0x1b;

        fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
            [&[tag, u8::try_from(value.len()).unwrap()], value].concat()
        }

        let components = components
            .iter()
            .flat_map(|component| tlv(GENERAL_STRING, component.as_bytes()))
            .collect::<Vec<_>>();
        let name_type = tlv(0xa0, &[0x02, 0x01, 0x02 /* NT-SRV-INST */]);
        let name_string = tlv(0xa1, &tlv(0x30, &components));
        let realm = tlv(0xa0, &tlv(GENERAL_STRING, realm.as_bytes()));
        let name = tlv(0xa1, &tlv(0x30, &[name_type, name_string].concat()));

        GeneralName::OtherName(OtherName {
            type_id: object_identifier(type_id),
            value: ExplicitContextTag0::from(Asn1RawDer(tlv(0x30, &[realm, name].concat()))),
        })
    }

    fn certificate(purposes: &[&str], names: Vec<GeneralName>, usage: KeyUsage) -> picky_asn1_x509::Certificate {
        let purposes = purposes.iter().map(|purpose| object_identifier(purpose)).collect();
        let key = generate_key();
        let builder = CertificateBuilder::new();
        builder
            .validity(date(2026, 1), date(2030, 1))
            .self_signed(DirectoryName::new_common_name("kdc"), &key)
            .key_usage(usage)
            .extended_key_usage(ExtendedKeyUsage::new(purposes));
        if !names.is_empty() {
            builder.subject_alt_name(Asn1SequenceOf::from(names).into());
        }

        asn1_cert(&builder.build().unwrap())
    }

    fn for_signatures() -> KeyUsage {
        let mut usage = KeyUsage::new(9);
        usage.set_digital_signature(true);
        usage.set_key_encipherment(true);
        usage
    }

    /// Checks the certificate against a client that asks a KDC of `REALM` and has `host_names` configured.
    fn check(certificate: &picky_asn1_x509::Certificate, host_names: &[&str]) -> crate::Result<()> {
        let host_names = host_names.iter().map(|&name| name.to_owned()).collect::<Vec<_>>();

        check_kdc_certificate_subject(
            certificate,
            ExpectedKdc {
                realm: REALM,
                host_names: &host_names,
            },
        )
    }

    // oracle: spec RFC 4556 §3.2.4 (the purpose and the name of a KDC certificate)
    // oracle: reference the "Kerberos Authentication" and "Domain Controller" certificate templates of Windows
    #[rstest]
    #[case::principal(&[KDC_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["krbtgt", REALM], REALM)])]
    #[case::domain(&[KDC_PURPOSE, SERVER_PURPOSE], vec![dns("dc1.example.com"), dns("example.com"), dns("EXAMPLE")])]
    #[case::host_of_a_kdc(&[KDC_PURPOSE], vec![dns(KDC_HOST)])]
    #[case::host_of_a_server(&[CLIENT_PURPOSE, SERVER_PURPOSE], vec![dns("KDC.example.com")])]
    fn certificate_of_the_realm_or_the_host_is_accepted(#[case] purposes: &[&str], #[case] names: Vec<GeneralName>) {
        check(&certificate(purposes, names, for_signatures()), &[KDC_HOST]).unwrap();
    }

    // oracle: spec RFC 4556 §3.2.4 (the purpose and the name of a KDC certificate)
    #[rstest]
    #[case::other_service(&[KDC_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["host", REALM], REALM)])]
    #[case::other_instance(&[KDC_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["krbtgt", "OTHER.COM"], REALM)])]
    #[case::other_realm(&[KDC_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["krbtgt", REALM], "OTHER.COM")])]
    #[case::no_instance(&[KDC_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["krbtgt"], REALM)])]
    #[case::other_type_of_name(&[KDC_PURPOSE], vec![principal("1.3.6.1.4.1.311.20.2.3", &["krbtgt", REALM], REALM)])]
    #[case::principal_of_a_server(&[SERVER_PURPOSE], vec![principal(KRB5_PRINCIPAL_NAME, &["krbtgt", REALM], REALM)])]
    #[case::domain_of_a_server(&[SERVER_PURPOSE], vec![dns("example.com")])]
    #[case::other_domain(&[KDC_PURPOSE], vec![dns("other.com"), dns("example.com.other.com")])]
    #[case::other_host(&[SERVER_PURPOSE], vec![dns("www.example.com")])]
    #[case::host_of_a_client(&[CLIENT_PURPOSE], vec![dns(KDC_HOST)])]
    #[case::no_name(&[KDC_PURPOSE], Vec::new())]
    fn certificate_of_another_is_rejected(#[case] purposes: &[&str], #[case] names: Vec<GeneralName>) {
        let error = check(&certificate(purposes, names, for_signatures()), &[KDC_HOST]).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: reference the "Domain Controller" certificate template of Windows, which is for any server
    #[test]
    fn certificate_of_a_server_is_rejected_if_no_kdc_is_configured() {
        let certificate = certificate(&[SERVER_PURPOSE], vec![dns(KDC_HOST)], for_signatures());

        let error = check(&certificate, &[]).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
        assert!(error.description.contains("set the host name of the KDC"), "{error}");
    }

    // oracle: spec RFC 5280 §4.2.1.3 (`digitalSignature` is asserted for a key that verifies signatures)
    #[test]
    fn kdc_certificate_that_is_not_for_signatures_is_rejected() {
        let mut usage = KeyUsage::new(9);
        usage.set_key_encipherment(true);
        let certificate = certificate(&[KDC_PURPOSE], vec![dns("example.com")], usage);

        let error = check(&certificate, &[]).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::Pku2uCertFailure);
    }

    // oracle: reference `openssl x509 -text` output for the committed fixture test_assets/kdc_cert.cer
    #[test]
    fn lab_kdc_certificate_is_the_one_of_its_host() {
        let kdc_cert = asn1_cert(&Cert::from_pem_str(LAB_KDC_CERT).unwrap());

        check(&kdc_cert, &["win-956cqossjtf.tbt.com"]).unwrap();
        check(&kdc_cert, &["other.tbt.com"]).unwrap_err();
    }
}
