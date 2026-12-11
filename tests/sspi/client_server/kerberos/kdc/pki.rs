//! Certificates for the PKINIT tests, issued at run time so that they are valid whenever the tests run.

use oid::ObjectIdentifier;
use picky::key::PrivateKey;
use picky::x509::Cert;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::name::{DirectoryName, GeneralNames};
use picky_asn1::restricted_string::{IA5String, Utf8String};
use picky_asn1::wrapper::{
    Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, IntegerAsn1, ObjectIdentifierAsn1, Utf8StringAsn1,
};
use picky_asn1_der::Asn1RawDer;
use picky_asn1_x509::{ExtendedKeyUsage, GeneralName, OtherName, oids};
use picky_krb::constants::types::NT_SRV_INST;
use picky_krb::data_types::{KerberosStringAsn1, PrincipalName, Realm};
use serde::Serialize;
use time::{Duration, OffsetDateTime};

use super::pkinit::utc_date;

/// A certificate and its private key.
pub(crate) struct Identity {
    pub cert: Cert,
    pub key: PrivateKey,
}

/// The validity period of a certificate, relative to the current time.
#[derive(Clone, Copy)]
pub(crate) struct Validity {
    pub from: Duration,
    pub to: Duration,
}

impl Validity {
    pub(crate) const CURRENT: Self = Self {
        from: Duration::days(-1),
        to: Duration::days(1),
    };
}

impl Identity {
    pub(crate) fn root_ca(name: &str) -> Self {
        let key = generate_key();
        let builder = CertificateBuilder::new();
        set_validity(&builder, Validity::CURRENT);
        let cert = builder
            .self_signed(DirectoryName::new_common_name(name), &key)
            .ca(true)
            .build()
            .unwrap();

        Self { cert, key }
    }

    /// Issues the certificate of an intermediate CA.
    pub(crate) fn issue_ca(&self, name: &str) -> Self {
        let key = generate_key();
        let builder = CertificateBuilder::new();
        set_validity(&builder, Validity::CURRENT);
        let cert = builder
            .subject(DirectoryName::new_common_name(name), key.to_public_key().unwrap())
            .issuer_cert(&self.cert, &self.key)
            .ca(true)
            .build()
            .unwrap();

        Self { cert, key }
    }

    /// Issues a KDC certificate for the realm.
    ///
    /// It carries what [Receipt of KDC Reply] requires: the name of the TGS of the realm and `id-pkinit-KPKdc`.
    ///
    /// [Receipt of KDC Reply]: https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.4
    pub(crate) fn issue_kdc(&self, realm: &str, validity: Validity) -> Self {
        let krb_string = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());
        let tgs_name = Krb5PrincipalName {
            realm: ExplicitContextTag0::from(krb_string(realm)),
            principal_name: ExplicitContextTag1::from(PrincipalName {
                name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![NT_SRV_INST])),
                name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(vec![
                    krb_string("krbtgt"),
                    krb_string(realm),
                ])),
            }),
        };

        let key = generate_key();
        let builder = CertificateBuilder::new();
        set_validity(&builder, validity);
        let cert = builder
            .subject(DirectoryName::new_common_name("kdc"), key.to_public_key().unwrap())
            .issuer_cert(&self.cert, &self.key)
            .ca(false)
            // id-pkinit-san
            .subject_alt_name(other_name(oid("1.3.6.1.5.2.2"), &tgs_name))
            // id-pkinit-KPKdc
            .extended_key_usage(ExtendedKeyUsage::new(vec![oid("1.3.6.1.5.2.3.5")]))
            .build()
            .unwrap();

        Self { cert, key }
    }

    /// Issues a smart card certificate for the user, as an Active Directory enterprise CA does.
    pub(crate) fn issue_smart_card(&self, user_principal_name: &str, key: PrivateKey) -> Self {
        self.issue_user(user_principal_name, key, Validity::CURRENT, smart_card_logon_purposes())
    }

    /// Issues a certificate that binds the key to the user principal name, for the given key purposes.
    pub(crate) fn issue_user(
        &self,
        user_principal_name: &str,
        key: PrivateKey,
        validity: Validity,
        extended_key_usage: Vec<ObjectIdentifier>,
    ) -> Self {
        let upn = Utf8StringAsn1::from(Utf8String::from_string(user_principal_name.to_owned()).unwrap());
        let builder = CertificateBuilder::new();
        set_validity(&builder, validity);
        let cert = builder
            .subject(
                DirectoryName::new_common_name(user_principal_name),
                key.to_public_key().unwrap(),
            )
            .issuer_cert(&self.cert, &self.key)
            .ca(false)
            .subject_alt_name(other_name(oids::user_principal_name(), &upn))
            .extended_key_usage(ExtendedKeyUsage::new(extended_key_usage))
            .build()
            .unwrap();

        Self { cert, key }
    }
}

/// [Receipt of Client Request](https://www.rfc-editor.org/rfc/rfc4556.html#section-3.2.2)
#[derive(Serialize)]
struct Krb5PrincipalName {
    realm: ExplicitContextTag0<Realm>,
    principal_name: ExplicitContextTag1<PrincipalName>,
}

/// The key purposes of a smart card certificate that an Active Directory enterprise CA issues.
pub(crate) fn smart_card_logon_purposes() -> Vec<ObjectIdentifier> {
    vec![oids::smart_card_logon(), oids::kp_client_auth()]
}

// RSA-1024 keeps key generation fast in debug builds.
// Nothing in the tests depends on the key size.
fn generate_key() -> PrivateKey {
    PrivateKey::generate_rsa(1024).unwrap()
}

fn set_validity(builder: &CertificateBuilder<'_>, validity: Validity) {
    let now = OffsetDateTime::now_utc();
    builder.validity(utc_date(now + validity.from), utc_date(now + validity.to));
}

fn oid(value: &str) -> ObjectIdentifier {
    ObjectIdentifier::try_from(value).unwrap()
}

fn other_name(type_id: ObjectIdentifier, value: &impl Serialize) -> GeneralNames {
    GeneralNames::from(Asn1SequenceOf::from(vec![GeneralName::OtherName(OtherName {
        type_id: ObjectIdentifierAsn1::from(type_id),
        value: ExplicitContextTag0::from(Asn1RawDer(picky_asn1_der::to_vec(value).unwrap())),
    })]))
}
