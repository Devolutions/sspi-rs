use picky_asn1::restricted_string::IA5String;
#[cfg(feature = "scard")]
use picky_krb::constants::error_codes::KDC_ERR_ETYPE_NOSUPP;
use picky_krb::constants::error_codes::{KDC_ERR_WRONG_REALM, KRB_AP_ERR_SKEW};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{KerberosStringAsn1, KrbResult, Realm};
use picky_krb::messages::{AsRep, AsReq, KdcReqBody, KrbError};
use time::{Duration, OffsetDateTime};

use crate::kerberos::EncryptionParams;
use crate::kerberos::client::extractors::{default_salt, extract_preauth_hint};
use crate::kerberos::client::generators::{GenerateAsPaDataOptions, GenerateKeytabPaDataOptions, generate_as_req};
use crate::kerberos::client::kdc::decode_kdc_reply;
use crate::kerberos::pa_datas::{AsReqPaDataOptions, AsRequestNonces};
#[cfg(feature = "scard")]
use crate::pk_init::KeyAgreement;
use secrecy::SecretString;

use crate::{CredentialsBuffers, Error, ErrorKind, Kerberos, Result};

/// Maximum number of client referrals to follow in the AS exchange.
const MAX_REFERRAL_HOPS: usize = 5;

pub(crate) enum AsExchangeOutput<'a> {
    SendRequest(AsReq, &'a str),
    Done(AsRep, String, AsRequestNonces),
}

#[derive(Debug, Clone, PartialEq)]
enum AsExchangeState {
    Initial,
    PreauthRequiredErrorResponse,
    AsRequest,
    AsRepResponse,
}

/// Performs the AS exchange as specified in [RFC 4120, section 3.1](https://www.rfc-editor.org/rfc/rfc4120#section-3.1).
///
/// On a KDC clock-skew error, retries pre-authentication once using the server
/// time in the error. The offset is kept on the client context for subsequent
/// TGS and AP authenticators; other errors are returned without retrying.
#[derive(Debug, Clone)]
pub struct AsExchange {
    state: AsExchangeState,
    kdc_req_body: KdcReqBody,
    nonces: AsRequestNonces,
    /// The encryption type of the password key that the KDC asks for in the pre-authentication error.
    preauth_cipher_suite: Option<CipherSuite>,
    retried_skew: bool,
    realm: String,
    hops: usize,
    // Instead of storing the `AsReqPaDataOptions` directly, we store its individual components (fields below).
    // This design avoids introducing lifetime requirement that would require huge refactoring.
    // The `AsReqPaDataOptions` is cheaply reconstructed at each step using the `build_pa_data_options` method.
    password: SecretString,
    salt: Vec<u8>,
    #[cfg(feature = "scard")]
    key_agreement: KeyAgreement,
}

impl AsExchange {
    pub(crate) fn new(
        kdc_req_body: KdcReqBody,
        realm: String,
        nonces: AsRequestNonces,
        password: SecretString,
        salt: Vec<u8>,
        #[cfg(feature = "scard")] key_agreement: KeyAgreement,
    ) -> Self {
        Self {
            state: AsExchangeState::Initial,
            kdc_req_body,
            nonces,
            preauth_cipher_suite: None,
            retried_skew: false,
            realm,
            hops: 0,
            password,
            salt,
            #[cfg(feature = "scard")]
            key_agreement,
        }
    }

    /// The realm the next (or last) AS-REQ is addressed to, after any client referrals.
    pub(crate) fn realm(&self) -> &str {
        &self.realm
    }

    pub(crate) fn step(
        &mut self,
        client: &mut Kerberos,
        credentials: &CredentialsBuffers,
        response: &[u8],
    ) -> Result<AsExchangeOutput<'_>> {
        loop {
            match self.state {
                AsExchangeState::Initial => {
                    let mut pa_data_options = self.build_pa_data_options(credentials, &client.encryption_params)?;

                    pa_data_options.with_pre_auth(false);
                    let pa_datas = pa_data_options.generate(client.current_kdc_time()?)?;
                    let as_req = generate_as_req(pa_datas, self.kdc_req_body.clone());

                    self.state = AsExchangeState::PreauthRequiredErrorResponse;
                    return Ok(AsExchangeOutput::SendRequest(as_req, &self.realm));
                }
                AsExchangeState::PreauthRequiredErrorResponse => {
                    let as_rep: KrbResult<AsRep> = decode_kdc_reply(
                        response,
                        client.is_iakerb(),
                        &mut client.iakerb_cookie,
                        &mut client.iakerb_gss_transcript,
                    )?;

                    let krb_error = match as_rep {
                        Ok(as_rep) => {
                            // [3.1.3.  Receipt of KRB_AS_REQ Message](https://www.rfc-editor.org/rfc/rfc4120#section-3.1.3)
                            // If pre-authentication is not required, the KDC replies with the AS-REP right away.
                            // Active Directory does so for accounts that do not require Kerberos pre-authentication.
                            debug!("KDC replied with AS_REP to the AS_REQ without pre-authentication data");

                            let salt = default_salt(&as_rep.0.crealm.0.to_string(), &as_rep.0.cname.0);
                            return Ok(AsExchangeOutput::Done(as_rep, salt, self.nonces));
                        }
                        Err(krb_error) => krb_error,
                    };

                    if krb_error.0.error_code.0 == KDC_ERR_WRONG_REALM {
                        self.follow_client_referral(&krb_error)?;
                        self.state = AsExchangeState::Initial;

                        continue;
                    }

                    if is_smart_card_preauth_hint(credentials, &krb_error) {
                        debug!(
                            "KDC replied with KDC_ERR_ETYPE_NOSUPP to the smart card AS_REQ; continuing with PKINIT"
                        );
                    } else if let Some(hint) =
                        extract_preauth_hint(
                            &krb_error,
                            self.kdc_req_body.realm.0.0.as_utf8(),
                            self.kdc_req_body.cname.0.as_ref().ok_or_else(|| {
                                Error::new(ErrorKind::InvalidParameter, "missing client name in AS-REQ")
                            })?,
                        )?
                    {
                        debug!("salt extracted successfully from the KRB_ERROR");
                        self.salt = hint.salt.into_bytes();
                        self.preauth_cipher_suite = hint.cipher_suite;
                    }

                    self.state = AsExchangeState::AsRequest;

                    continue;
                }
                AsExchangeState::AsRequest => {
                    let preauth_cipher_suite = self.preauth_cipher_suite.clone();
                    let mut pa_data_options = self.build_pa_data_options(credentials, &client.encryption_params)?;

                    if let Some(cipher_suite) = preauth_cipher_suite {
                        pa_data_options.with_encryption_type(cipher_suite);
                    }
                    pa_data_options.with_pre_auth(true);
                    let pa_datas = pa_data_options.generate(client.current_kdc_time()?)?;

                    self.state = AsExchangeState::AsRepResponse;
                    return Ok(AsExchangeOutput::SendRequest(
                        generate_as_req(pa_datas, self.kdc_req_body.clone()),
                        &self.realm,
                    ));
                }
                AsExchangeState::AsRepResponse => {
                    let received_at = OffsetDateTime::now_utc();

                    let as_rep: KrbResult<AsRep> = decode_kdc_reply(
                        response,
                        client.is_iakerb(),
                        &mut client.iakerb_cookie,
                        &mut client.iakerb_gss_transcript,
                    )?;

                    match as_rep {
                        Ok(as_rep) => {
                            return Ok(AsExchangeOutput::Done(
                                as_rep,
                                String::from_utf8_lossy(&self.salt).into_owned(),
                                self.nonces,
                            ));
                        }
                        Err(err) if !self.retried_skew && err.0.error_code.0 == KRB_AP_ERR_SKEW => {
                            client.clock_offset = clock_offset_from_error(&err, received_at)?;
                            self.retried_skew = true;
                            debug!(offset = ?client.clock_offset, "Retrying AS exchange with KDC clock offset");

                            self.state = AsExchangeState::AsRequest;
                            continue;
                        }
                        Err(err) if err.0.error_code.0 == KDC_ERR_WRONG_REALM => {
                            self.follow_client_referral(&err)?;
                            self.state = AsExchangeState::Initial;
                            continue;
                        }
                        Err(err) => {
                            error!(?err, "AS exchange error");
                            return Err(err.into());
                        }
                    }
                }
            }
        }
    }

    /// Retargets the AS-REQ at the realm named by a `KDC_ERR_WRONG_REALM` error
    /// ([RFC 6806, section 7](https://www.rfc-editor.org/rfc/rfc6806#section-7)).
    fn follow_client_referral(&mut self, error: &KrbError) -> Result<()> {
        let current_realm = self.kdc_req_body.realm.0.0.as_utf8().to_owned();

        let next_realm = error
            .0
            .crealm
            .0
            .as_ref()
            .map(|crealm| crealm.0.0.as_utf8().to_owned())
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("KDC_ERR_WRONG_REALM from realm `{current_realm}` does not name a referral realm"),
                )
            })?;

        self.hops += 1;
        if self.hops > MAX_REFERRAL_HOPS {
            return Err(Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                format!("exceeded maximum Kerberos client referral hops ({MAX_REFERRAL_HOPS}) in the AS exchange"),
            ));
        }
        if next_realm.eq_ignore_ascii_case(&current_realm) {
            return Err(Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                format!("Kerberos client referral did not progress past realm `{current_realm}`"),
            ));
        }

        debug!(%current_realm, %next_realm, "Received client referral; retargeting AS-REQ at referral realm");

        let next_realm_ia5 = IA5String::from_string(next_realm.clone())?;
        let sname = self
            .kdc_req_body
            .sname
            .0
            .as_mut()
            .and_then(|sname| sname.0.name_string.0.0.get_mut(1))
            .ok_or_else(|| Error::new(ErrorKind::InvalidParameter, "AS-REQ server name has no realm component"))?;
        *sname = KerberosStringAsn1::from(next_realm_ia5.clone());
        self.kdc_req_body.realm.0 = Realm::from(next_realm_ia5);

        // The account lives in the referral realm, so the guessed salt must follow it.
        // An empty salt belongs to credentials that do not derive a key from the password.
        if !self.salt.is_empty() {
            let cname = self
                .kdc_req_body
                .cname
                .0
                .as_ref()
                .ok_or_else(|| Error::new(ErrorKind::InvalidParameter, "missing client name in AS-REQ"))?;
            self.salt = default_salt(&next_realm, cname).into_bytes();
        }
        self.realm = next_realm;
        self.retried_skew = false;

        Ok(())
    }

    fn build_pa_data_options<'a>(
        &'a mut self,
        credentials: &'a CredentialsBuffers,
        enc_params: &EncryptionParams,
    ) -> Result<AsReqPaDataOptions<'a>> {
        Ok(match credentials {
            CredentialsBuffers::AuthIdentity(_) => AsReqPaDataOptions::AuthIdentity(GenerateAsPaDataOptions {
                password: &self.password,
                salt: self.salt.clone(),
                enc_params: enc_params.clone(),
                with_pre_auth: false,
            }),
            CredentialsBuffers::Keytab(keytab) => AsReqPaDataOptions::Keytab(GenerateKeytabPaDataOptions {
                key: keytab.key.clone(),
                key_enctype: keytab.key_enctype.clone(),
                with_pre_auth: false,
            }),
            #[cfg(feature = "scard")]
            CredentialsBuffers::SmartCard(scard_identity_buffer) => {
                use crate::smartcard::SmartCard;
                use crate::{SmartCardIdentity, pk_init};

                let scard_identity = SmartCardIdentity::try_from(scard_identity_buffer)?;

                let mut smart_card = SmartCard::from_credentials(&scard_identity)?;
                let p2p_cert = scard_identity.certificate;

                AsReqPaDataOptions::SmartCard(Box::new(pk_init::GenerateAsPaDataOptions {
                    p2p_cert,
                    kdc_req_body: &self.kdc_req_body,
                    key_agreement: self.key_agreement.clone(),
                    sign_data: Box::new(move |data_to_sign| smart_card.sign(data_to_sign)),
                    with_pre_auth: false,
                    authenticator_nonce: self.nonces.pk_authenticator,
                }))
            }
        })
    }
}

/// Returns `true` when the KDC reply to the AS-REQ without pre-authentication data should
/// be treated as `preauth required`.
///
/// The Windows Server 2016 KDC answers a smart card AS-REQ without pre-authentication data
/// with `KDC_ERR_ETYPE_NOSUPP` instead of `KDC_ERR_PREAUTH_REQUIRED`. The error is misleading,
/// since the subsequent AS-REQ offers the same encryption types along with pre-authentication
/// data and succeeds.
///
/// Note: this is workaround for the Windows Server 2016 KDC behavior, which is not compliant with RFC 4120.
#[cfg(feature = "scard")]
fn is_smart_card_preauth_hint(credentials: &CredentialsBuffers, error: &KrbError) -> bool {
    matches!(credentials, CredentialsBuffers::SmartCard(_)) && error.0.error_code.0 == KDC_ERR_ETYPE_NOSUPP
}

#[cfg(not(feature = "scard"))]
fn is_smart_card_preauth_hint(_credentials: &CredentialsBuffers, _error: &KrbError) -> bool {
    false
}

pub(crate) fn clock_offset_from_error(error: &KrbError, received_at: OffsetDateTime) -> Result<Duration> {
    let seconds = OffsetDateTime::try_from(error.0.stime.0.0.clone())
        .map_err(|_| Error::new(ErrorKind::InvalidToken, "KDC skew error has invalid server time"))?;
    let usec = error.0.susec.0.0.as_slice();
    if usec.len() > 4 {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "KDC skew error has invalid microseconds",
        ));
    }
    let microseconds = usec.iter().fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
    if microseconds > 999_999 {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "KDC skew error has invalid microseconds",
        ));
    }
    let server_time = seconds
        .checked_add(Duration::microseconds(i64::from(microseconds)))
        .ok_or_else(|| Error::new(ErrorKind::InvalidToken, "KDC skew error has invalid server time"))?;
    Ok(server_time - received_at)
}

#[cfg(test)]
mod tests {
    use picky_asn1::restricted_string::IA5String;
    use picky_krb::constants::error_codes::KDC_ERR_WRONG_REALM;
    use picky_krb::data_types::{KerberosStringAsn1, Realm};
    use picky_krb::messages::{AsRep, KrbError};
    use time::OffsetDateTime;

    use super::{AsExchange, AsExchangeOutput, MAX_REFERRAL_HOPS};
    use crate::kerberos::client::generators::{GenerateAsReqOptions, generate_as_req_kdc_body};
    use crate::kerberos::client::kdc::tests::as_rep_raw;
    use crate::kerberos::pa_datas::AsRequestNonces;
    use crate::kerberos::test_data::fake_client;
    use secrecy::SecretString;

    use crate::ClientRequestFlags;

    /// The exchange of `myuser@EXAMPLE.COM` with the request nonce 1.
    fn as_exchange() -> AsExchange {
        as_exchange_with_salt(b"EXAMPLE.COMmyuser")
    }

    /// The exchange of `myuser@EXAMPLE.COM` with the request nonce 1, and the salt that the caller guessed.
    fn as_exchange_with_salt(salt: &[u8]) -> AsExchange {
        as_exchange_for_realm("EXAMPLE.COM", salt)
    }

    fn as_exchange_for_realm(realm: &str, salt: &[u8]) -> AsExchange {
        let kdc_req_body = generate_as_req_kdc_body(&GenerateAsReqOptions {
            realm,
            username: "myuser",
            cname_type: 1,
            snames: &["krbtgt", realm],
            nonce: 1,
            hostname: "host",
            context_requirements: ClientRequestFlags::empty(),
        })
        .unwrap();

        AsExchange::new(
            kdc_req_body,
            realm.to_owned(),
            AsRequestNonces {
                kdc_req: 1,
                #[cfg(feature = "scard")]
                pk_authenticator: 2,
            },
            SecretString::from("password"),
            salt.to_vec(),
            #[cfg(feature = "scard")]
            crate::pk_init::KeyAgreement::Dh(crate::pku2u::generate_client_dh_parameters(
                &mut <rand::rngs::StdRng as rand_core::SeedableRng>::seed_from_u64(1),
            )),
        )
    }

    fn wrong_realm_error(crealm: Option<&str>) -> KrbError {
        use picky_asn1::date::GeneralizedTime;
        use picky_asn1::wrapper::{
            Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag4, ExplicitContextTag5,
            ExplicitContextTag6, ExplicitContextTag7, ExplicitContextTag9, ExplicitContextTag10, IntegerAsn1, Optional,
        };
        use picky_krb::data_types::{KerberosTime, Microseconds, PrincipalName};
        use picky_krb::messages::KrbErrorInner;

        let realm = |name: &str| Realm::from(IA5String::from_string(name.to_owned()).unwrap());
        let string = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());

        KrbError::from(KrbErrorInner {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![30])),
            ctime: Optional::from(None),
            cusec: Optional::from(None),
            stime: ExplicitContextTag4::from(KerberosTime::from(GeneralizedTime::from(OffsetDateTime::UNIX_EPOCH))),
            susec: ExplicitContextTag5::from(Microseconds::from(vec![0])),
            error_code: ExplicitContextTag6::from(KDC_ERR_WRONG_REALM),
            crealm: Optional::from(crealm.map(|name| ExplicitContextTag7::from(realm(name)))),
            cname: Optional::from(None),
            realm: ExplicitContextTag9::from(realm("EXAMPLE.COM")),
            sname: ExplicitContextTag10::from(PrincipalName {
                name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![2])),
                name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(vec![
                    string("krbtgt"),
                    string("EXAMPLE.COM"),
                ])),
            }),
            e_text: Optional::from(None),
            e_data: Optional::from(None),
        })
    }

    #[test]
    fn wrong_realm_retargets_request_at_referral_realm_keeping_client_name() {
        let mut exchange = as_exchange();

        exchange
            .follow_client_referral(&wrong_realm_error(Some("CORP.EXAMPLE.COM")))
            .unwrap();

        let body = &exchange.kdc_req_body;
        assert_eq!(body.realm.0.0.as_utf8(), "CORP.EXAMPLE.COM");
        let sname = &body.sname.0.as_ref().unwrap().0.name_string.0.0;
        assert_eq!(sname[0].0.as_utf8(), "krbtgt");
        assert_eq!(sname[1].0.as_utf8(), "CORP.EXAMPLE.COM");
        assert_eq!(
            body.cname.0.as_ref().unwrap().0.name_string.0.0[0].0.as_utf8(),
            "myuser"
        );
        assert_eq!(exchange.realm, "CORP.EXAMPLE.COM");
        assert_eq!(exchange.salt, b"CORP.EXAMPLE.COMmyuser");
    }

    /// The KDC reply that carries `wrong_realm_error`.
    fn wrong_realm_reply(crealm: &str) -> Vec<u8> {
        // The first four bytes are the length of the message.
        let mut message = vec![0, 0, 0, 0];
        message.extend_from_slice(&picky_asn1_der::to_vec(&wrong_realm_error(Some(crealm))).unwrap());

        message
    }

    // RFC 6806 §7: the client restarts the AS exchange at the referral realm.
    #[test]
    fn wrong_realm_reply_to_the_first_request_restarts_the_exchange_at_the_referral_realm() {
        let mut client = fake_client();
        let credentials = client.auth_identity.clone().unwrap();
        let mut exchange = as_exchange();
        exchange.step(&mut client, &credentials, &[]).unwrap();

        let AsExchangeOutput::SendRequest(as_req, realm) = exchange
            .step(&mut client, &credentials, &wrong_realm_reply("CORP.EXAMPLE.COM"))
            .unwrap()
        else {
            panic!("the exchange must send the AS-REQ to the referral realm");
        };

        assert_eq!(realm, "CORP.EXAMPLE.COM");
        assert_eq!(as_req.0.req_body.0.realm.0.0.as_utf8(), "CORP.EXAMPLE.COM");
    }

    #[test]
    fn wrong_realm_reply_to_the_pre_authenticated_request_restarts_without_pre_authentication() {
        use picky_krb::constants::types::PA_ENC_TIMESTAMP;

        let mut client = fake_client();
        let credentials = client.auth_identity.clone().unwrap();
        let mut exchange = as_exchange();
        exchange.step(&mut client, &credentials, &[]).unwrap();
        exchange
            .step(&mut client, &credentials, &preauth_required_error(18, "hint-salt"))
            .unwrap();

        let AsExchangeOutput::SendRequest(as_req, realm) = exchange
            .step(&mut client, &credentials, &wrong_realm_reply("CORP.EXAMPLE.COM"))
            .unwrap()
        else {
            panic!("the exchange must send the AS-REQ to the referral realm");
        };

        assert_eq!(realm, "CORP.EXAMPLE.COM");
        let has_timestamp = as_req
            .0
            .padata
            .0
            .iter()
            .flat_map(|padata| padata.0.0.iter())
            .any(|pa_data| pa_data.padata_type.0.0 == PA_ENC_TIMESTAMP);
        assert!(!has_timestamp);
    }

    #[test]
    fn wrong_realm_without_referral_realm_fails() {
        let mut exchange = as_exchange();

        assert!(exchange.follow_client_referral(&wrong_realm_error(None)).is_err());
    }

    #[test]
    fn wrong_realm_pointing_at_same_realm_fails() {
        let mut exchange = as_exchange();

        assert!(
            exchange
                .follow_client_referral(&wrong_realm_error(Some("example.com")))
                .is_err()
        );
    }

    #[test]
    fn referrals_are_limited() {
        let mut exchange = as_exchange_for_realm("R0.EXAMPLE.COM", b"salt");

        for hop in 1..=MAX_REFERRAL_HOPS {
            exchange
                .follow_client_referral(&wrong_realm_error(Some(&format!("R{hop}.EXAMPLE.COM"))))
                .unwrap();
        }

        assert!(
            exchange
                .follow_client_referral(&wrong_realm_error(Some("LAST.EXAMPLE.COM")))
                .is_err()
        );
    }

    // RFC 4120 §3.1.3: the KDC replies with the AS-REP right away if it does not require pre-authentication.
    // Without an ETYPE-INFO2 the salt is the default one of the realm of the reply, not the name the caller typed.
    #[test]
    fn an_as_rep_without_etype_info_takes_the_salt_of_its_realm() {
        let mut client = fake_client();
        let credentials = client.auth_identity.clone().unwrap();
        let mut exchange = as_exchange_with_salt(b"EXAMPLEmyuser");
        assert!(matches!(
            exchange.step(&mut client, &credentials, &[]).unwrap(),
            AsExchangeOutput::SendRequest(..)
        ));
        let mut reply = vec![0, 0, 0, 0];
        reply.extend_from_slice(&as_rep_raw());

        let AsExchangeOutput::Done(_, salt, _) = exchange.step(&mut client, &credentials, &reply).unwrap() else {
            panic!("the AS-REP must complete the exchange");
        };

        assert_eq!(salt, "EXAMPLE.COMmyuser");
    }

    // RFC 4120 §3.1.3: the KDC replies with the AS-REP right away if it does not require pre-authentication.
    // Active Directory does so for accounts with "Do not require Kerberos preauthentication".
    #[test]
    fn an_as_rep_to_the_request_without_pre_authentication_completes_the_exchange() {
        let mut client = fake_client();
        let credentials = client.auth_identity.clone().unwrap();
        let mut exchange = as_exchange();
        assert!(matches!(
            exchange.step(&mut client, &credentials, &[]).unwrap(),
            AsExchangeOutput::SendRequest(..)
        ));

        // The first four bytes are the length of the message.
        let mut reply = vec![0, 0, 0, 0];
        reply.extend_from_slice(&as_rep_raw());

        let AsExchangeOutput::Done(as_rep, _salt, nonces) = exchange.step(&mut client, &credentials, &reply).unwrap()
        else {
            panic!("the AS-REP must complete the exchange");
        };

        assert_eq!(as_rep, picky_asn1_der::from_bytes::<AsRep>(&as_rep_raw()).unwrap());
        assert_eq!(nonces.kdc_req, 1);
    }

    /// The KRB_ERROR of the KDC that requires pre-authentication, with an ETYPE-INFO2 of the given `(etype, salt)`.
    fn preauth_required_error(etype: u8, salt: &str) -> Vec<u8> {
        use picky_asn1::date::GeneralizedTime;
        use picky_asn1::restricted_string::IA5String;
        use picky_asn1::wrapper::{
            Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, ExplicitContextTag4,
            ExplicitContextTag5, ExplicitContextTag6, ExplicitContextTag9, ExplicitContextTag10, ExplicitContextTag12,
            IntegerAsn1, OctetStringAsn1, Optional,
        };
        use picky_krb::constants::error_codes::KDC_ERR_PREAUTH_REQUIRED;
        use picky_krb::constants::types::PA_ETYPE_INFO2_TYPE;
        use picky_krb::data_types::{
            EtypeInfo2Entry, KerberosStringAsn1, KerberosTime, Microseconds, PaData, PrincipalName,
        };
        use picky_krb::messages::{KrbError, KrbErrorInner};
        use time::OffsetDateTime;

        let string = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());
        let etype_info2 = Asn1SequenceOf::from(vec![PaData {
            padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_ETYPE_INFO2_TYPE.to_vec())),
            padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(
                picky_asn1_der::to_vec(&Asn1SequenceOf::from(vec![EtypeInfo2Entry {
                    etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![etype])),
                    salt: Optional::from(Some(ExplicitContextTag1::from(string(salt)))),
                    s2kparams: Optional::from(None),
                }]))
                .unwrap(),
            )),
        }]);
        let error = KrbError::from(KrbErrorInner {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![30])),
            ctime: Optional::from(None),
            cusec: Optional::from(None),
            stime: ExplicitContextTag4::from(KerberosTime::from(GeneralizedTime::from(OffsetDateTime::now_utc()))),
            susec: ExplicitContextTag5::from(Microseconds::from(vec![0])),
            error_code: ExplicitContextTag6::from(KDC_ERR_PREAUTH_REQUIRED),
            crealm: Optional::from(None),
            cname: Optional::from(None),
            realm: ExplicitContextTag9::from(string("EXAMPLE.COM")),
            sname: ExplicitContextTag10::from(PrincipalName {
                name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![2])),
                name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(vec![
                    string("krbtgt"),
                    string("EXAMPLE.COM"),
                ])),
            }),
            e_text: Optional::from(None),
            e_data: Optional::from(Some(ExplicitContextTag12::from(OctetStringAsn1::from(
                picky_asn1_der::to_vec(&etype_info2).unwrap(),
            )))),
        });

        // The first four bytes are the length of the message.
        let mut message = vec![0, 0, 0, 0];
        message.extend_from_slice(&picky_asn1_der::to_vec(&error).unwrap());

        message
    }

    // RFC 4120 §5.2.7.5: the ETYPE-INFO2 tells which key to use for the PA-ENC-TIMESTAMP.
    // A KDC that has only an AES128 key for the account cannot check a timestamp encrypted with AES256.
    #[test]
    fn the_pre_authentication_uses_the_encryption_type_from_the_kdc_hint() {
        use picky_krb::constants::types::{PA_ENC_TIMESTAMP, PA_ENC_TIMESTAMP_KEY_USAGE};
        use picky_krb::crypto::CipherSuite;
        use picky_krb::data_types::EncryptedData;

        let mut client = fake_client();
        let credentials = client.auth_identity.clone().unwrap();
        let mut exchange = as_exchange();
        exchange.step(&mut client, &credentials, &[]).unwrap();

        let AsExchangeOutput::SendRequest(as_req, _) = exchange
            .step(&mut client, &credentials, &preauth_required_error(17, "hint-salt"))
            .unwrap()
        else {
            panic!("the exchange must send the AS-REQ with the pre-authentication");
        };

        let pa_data = as_req
            .0
            .padata
            .0
            .unwrap()
            .0
            .0
            .into_iter()
            .find(|pa_data| pa_data.padata_type.0.0 == PA_ENC_TIMESTAMP)
            .expect("the AS-REQ carries PA-ENC-TIMESTAMP");
        let encrypted: EncryptedData = picky_asn1_der::from_bytes(&pa_data.padata_data.0.0).unwrap();
        assert_eq!(encrypted.etype.0.0, [17]);
        // The key is the AES128 key of the password and the salt of the hint.
        let cipher = CipherSuite::Aes128CtsHmacSha196.cipher();
        let key = cipher.generate_key_from_password(b"password", b"hint-salt").unwrap();
        cipher
            .decrypt(&key, PA_ENC_TIMESTAMP_KEY_USAGE, &encrypted.cipher.0.0)
            .expect("the timestamp is encrypted with the key of the hint");
    }
}
