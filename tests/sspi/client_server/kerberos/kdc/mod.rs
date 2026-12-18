#[cfg(feature = "scard")]
pub(crate) mod pki;
#[cfg(feature = "scard")]
pub(crate) mod pkinit;

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;
use std::time::Duration as StdDuration;

use picky_asn1::date::GeneralizedTime;
use picky_asn1::restricted_string::IA5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, ExplicitContextTag3,
    ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag6, ExplicitContextTag7, ExplicitContextTag9,
    ExplicitContextTag10, ExplicitContextTag12, IntegerAsn1, OctetStringAsn1, Optional,
};
use picky_krb::constants::error_codes::{KDC_ERR_PREAUTH_FAILED, KDC_ERR_PREAUTH_REQUIRED, KRB_AP_ERR_SKEW};
use picky_krb::constants::etypes::{AES128_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA1_96};
use picky_krb::constants::key_usages::{
    AS_REP_ENC, TGS_REP_ENC_SESSION_KEY, TGS_REP_ENC_SUB_KEY, TGS_REQ_PA_DATA_AP_REQ_AUTHENTICATOR, TICKET_REP,
};
use picky_krb::constants::types::{
    AS_REP_MSG_TYPE, KRB_ERROR_MSG_TYPE, PA_ENC_TIMESTAMP, PA_ENC_TIMESTAMP_KEY_USAGE, PA_ETYPE_INFO2_TYPE,
    PA_TGS_REQ_TYPE, TGS_REP_MSG_TYPE,
};
#[cfg(feature = "scard")]
use picky_krb::constants::types::{NT_PRINCIPAL, PA_PK_AS_REQ};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{
    Authenticator, EncTicketPart, EncTicketPartInner, EncryptedData, EncryptionKey, EtypeInfo2Entry, KerberosFlags,
    KerberosStringAsn1, KerberosTime, LastReq, LastReqInner, Microseconds, PaData, PaEncTsEnc, PrincipalName, Realm,
    Ticket, TicketInner, TransitedEncoding,
};
use picky_krb::messages::{
    ApReq, ApReqInner, AsRep, AsReq, EncAsRepPart, EncKdcRepPart, EncTgsRepPart, KdcRep, KdcReq, KdcReqBody, KrbError,
    KrbErrorInner, TgsRep, TgsReq,
};
use rand::rngs::{StdRng, SysRng};
use rand_core::{Rng as _, SeedableRng as _};
use sspi::kerberos::KERBEROS_VERSION;
use sspi::log_capture::LogCapture;
use time::{Duration, OffsetDateTime};

#[cfg(feature = "scard")]
use self::pkinit::{Pkinit, pkinit_hint};

pub(crate) const MAX_TIME_SKEW: StdDuration = StdDuration::from_secs(3);
pub(crate) const KDC_URL: &str = "tcp://192.168.1.103:88";
pub(crate) const CLIENT_COMPUTER_NAME: &str = "DESKTOP-8F33RFH.example.com";
pub(crate) const SERVER_COMPUTER_NAME: &str = "WIN-956CQOSSJTF.example.com";

/// `AES256_CTS_HMAC_SHA1_96` cast to `u8` for use in ASN.1 encoding.
/// The constant value fits in u8 by definition of the Kerberos etype numbering.
#[expect(
    clippy::as_conversions,
    reason = "AES256_CTS_HMAC_SHA1_96 constant fits in u8 by definition"
)]
const AES256_ENC_TYPE: u8 = AES256_CTS_HMAC_SHA1_96 as u8;

/// `AES128_CTS_HMAC_SHA1_96` cast to `u8` for use in ASN.1 encoding.
#[expect(
    clippy::as_conversions,
    reason = "AES128_CTS_HMAC_SHA1_96 constant fits in u8 by definition"
)]
const AES128_ENC_TYPE: u8 = AES128_CTS_HMAC_SHA1_96 as u8;

/// The bit number of the `canonicalize` KDC option.
///
/// [Name Canonicalization](https://www.rfc-editor.org/rfc/rfc6806#section-6)
#[cfg(feature = "scard")]
const CANONICALIZE_OPTION: usize = 15;

/// Represents user credentials in the internal KDC database.
pub(crate) struct PasswordCreds {
    /// User's password.
    pub password: Vec<u8>,
    /// Salt for deriving the encryption key.
    pub salt: String,
}

/// Wire-level salt advertisement, independent of the key used by the mock KDC.
#[derive(Clone)]
pub(crate) enum SaltHint {
    Absent,
    MissingField,
    Explicit(String),
    /// Advertises the salt for an `aes128-cts-hmac-sha1-96` key, as a KDC does for an account that has no AES256 key.
    Aes128Explicit(String),
}

impl SaltHint {
    fn padata(&self) -> Vec<PaData> {
        let salt_field = |salt: &String| {
            Some(ExplicitContextTag1::from(KerberosStringAsn1::from(
                IA5String::from_string(salt.clone()).unwrap(),
            )))
        };
        let (etype, salt) = match self {
            Self::Absent => return Vec::new(),
            Self::MissingField => (AES256_ENC_TYPE, None),
            Self::Explicit(salt) => (AES256_ENC_TYPE, salt_field(salt)),
            Self::Aes128Explicit(salt) => (AES128_ENC_TYPE, salt_field(salt)),
        };
        vec![PaData {
            padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_ETYPE_INFO2_TYPE.to_vec())),
            padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(
                picky_asn1_der::to_vec(&Asn1SequenceOf::from(vec![EtypeInfo2Entry {
                    etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![etype])),
                    salt: Optional::from(salt),
                    s2kparams: Optional::from(None),
                }]))
                .unwrap(),
            )),
        }]
    }
}

/// Represents user name in the internal KDC database.
///
/// We created a wrapper type because [PrincipalName] does not
/// implement the [Hash] trait.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) struct UserName(pub PrincipalName);

impl Hash for UserName {
    fn hash<H>(&self, state: &mut H)
    where
        H: Hasher,
    {
        self.0.name_type.0.0.hash(state);
        self.0.name_string.0.0.iter().for_each(|s| s.0.hash(state))
    }
}

/// Collection of validators of incoming Kerberos messages.
///
/// The user can provide customs validators to check messages generated by our Kerberos implementation.
pub(crate) struct Validators {
    /// Closure that validates the incoming AsReq message.
    pub as_req: Box<dyn Fn(&AsReq) + Send + Sync>,
    /// Closure that validates the incoming TgsReq message.
    pub tgs_req: Box<dyn Fn(&TgsReq) + Send + Sync>,
}

impl Default for Validators {
    fn default() -> Self {
        Self {
            as_req: Box::new(|_| {}),
            tgs_req: Box::new(|_| {}),
        }
    }
}

/// Simple mock of the KDC server.
///
/// We use it to test our Kerberos implementation.
/// This KDC implementation performs only small amount of all possible checks on
/// the incoming Kerberos messages: encryption keys + key usage number usage
/// and some mandatory fields like `pa-datas`.
/// All other validations like checking user/service names should be done separately. See [Validators] structure for more details.
#[derive(Default)]
pub(crate) struct KdcMock {
    /// Domain's Kerberos realm.
    realm: String,
    /// Represents Kerberos long-term keys.
    keys: HashMap<UserName, Vec<u8>>,
    /// Represents users credentials.
    users: HashMap<UserName, PasswordCreds>,
    /// Incoming Kerberos messages validators.
    validators: Validators,
    clock_offset: Duration,
    reject_valid_preauth_with_skew: bool,
    /// Whether to omit PA-ETYPE-INFO2 from the AS-REP, as MIT and Heimdal KDCs do.
    omit_as_rep_etype_info2: bool,
    /// Whether the AS-REP enc-part is an EncTGSRepPart, as the MIT KDC encodes it.
    tgs_rep_enc_part_in_as_rep: bool,
    /// Whether the AS-REP carries a nonce that differs from the one of the AS-REQ.
    wrong_as_rep_nonce: bool,
    /// Whether the KDC answers an AS-REQ without pre-authentication with the AS-REP, as for an account that
    /// does not require Kerberos pre-authentication.
    no_preauth_required: bool,
    /// Whether the user has only an `aes128-cts-hmac-sha1-96` key: the hints and the AS-REP use it.
    aes128_user_key: bool,
    /// The encryption type of the session key in the service tickets.
    /// The service decides it, not the TGT.
    service_session_key_type: Option<CipherSuite>,
    preauth_salt_hint: Option<SaltHint>,
    as_rep_salt_hint: Option<SaltHint>,
    as_rep_encryption_salt: Option<String>,
    /// If set, the AS exchange accepts only a smart card logon.
    #[cfg(feature = "scard")]
    pkinit: Option<Pkinit>,
}

/// How the KDC protects the AS-REP for the authenticated client.
struct AsReply {
    /// The key of the AS-REP enc-part.
    key: Vec<u8>,
    padata: Option<Vec<PaData>>,
    /// The client name in the AS-REP and in the ticket.
    cname: PrincipalName,
}

impl KdcMock {
    /// Returns empty [KdcMock].
    ///
    /// Methods of the returned [KdcMock] should never be called. It can only be used for mocking in tests
    /// where KDC is not needed but there is a necessary to provide [NetworkClient] because of the API.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Creates a new [KdcMock].
    pub(crate) fn new(
        realm: String,
        keys: HashMap<UserName, Vec<u8>>,
        users: HashMap<UserName, PasswordCreds>,
        validators: Validators,
    ) -> Self {
        Self {
            realm,
            keys,
            users,
            validators,
            clock_offset: Duration::ZERO,
            reject_valid_preauth_with_skew: false,
            omit_as_rep_etype_info2: false,
            tgs_rep_enc_part_in_as_rep: false,
            wrong_as_rep_nonce: false,
            no_preauth_required: false,
            aes128_user_key: false,
            service_session_key_type: None,
            preauth_salt_hint: None,
            as_rep_salt_hint: None,
            as_rep_encryption_salt: None,
            #[cfg(feature = "scard")]
            pkinit: None,
        }
    }

    /// Requires a smart card logon: the KDC authenticates the client by its certificate and ignores the passwords.
    #[cfg(feature = "scard")]
    pub(crate) fn with_pkinit(mut self, pkinit: Pkinit) -> Self {
        self.pkinit = Some(pkinit);
        self
    }

    pub(crate) fn with_clock_offset(mut self, clock_offset: Duration) -> Self {
        self.clock_offset = clock_offset;
        self
    }

    pub(crate) fn reject_valid_preauth_with_skew(mut self) -> Self {
        self.reject_valid_preauth_with_skew = true;
        self
    }

    /// Sends the PA-ETYPE-INFO2 in the pre-authentication error only, not in the AS-REP.
    pub(crate) fn omit_as_rep_etype_info2(mut self) -> Self {
        self.omit_as_rep_etype_info2 = true;
        self
    }

    /// Encodes the AS-REP enc-part as an EncTGSRepPart (APPLICATION 26).
    pub(crate) fn tgs_rep_enc_part_in_as_rep(mut self) -> Self {
        self.tgs_rep_enc_part_in_as_rep = true;
        self
    }

    /// Issues service tickets with an AES128 session key, as for a service account that has no AES256 key.
    pub(crate) fn aes128_service_session_key(mut self) -> Self {
        self.service_session_key_type = Some(CipherSuite::Aes128CtsHmacSha196);
        self
    }

    /// Replies to an AS-REQ without pre-authentication with the AS-REP.
    pub(crate) fn no_preauth_required(mut self) -> Self {
        self.no_preauth_required = true;
        self
    }

    /// Gives the user an AES128 key only: the pre-authentication error and the AS-REP use `aes128-cts-hmac-sha1-96`.
    pub(crate) fn aes128_user_key(mut self) -> Self {
        self.aes128_user_key = true;
        self
    }

    /// Replies to the AS-REQ with the nonce of another request.
    pub(crate) fn wrong_as_rep_nonce(mut self) -> Self {
        self.wrong_as_rep_nonce = true;
        self
    }

    pub(crate) fn with_preauth_salt_hint(mut self, hint: SaltHint) -> Self {
        self.preauth_salt_hint = Some(hint);
        self
    }

    pub(crate) fn with_as_rep_salt_hint(mut self, hint: SaltHint) -> Self {
        self.as_rep_salt_hint = Some(hint);
        self
    }

    pub(crate) fn with_as_rep_encryption_salt(mut self, salt: &str) -> Self {
        self.as_rep_encryption_salt = Some(salt.to_owned());
        self
    }

    fn make_err<const ERROR_CODE: u32>(
        sname: PrincipalName,
        realm: Realm,
        salt: Option<String>,
        clock_offset: Duration,
    ) -> KrbError {
        Self::make_err_with_salt_hint::<ERROR_CODE>(
            sname,
            realm,
            &salt.map(SaltHint::Explicit).unwrap_or(SaltHint::Absent),
            clock_offset,
        )
    }

    fn make_err_with_salt_hint<const ERROR_CODE: u32>(
        sname: PrincipalName,
        realm: Realm,
        salt_hint: &SaltHint,
        clock_offset: Duration,
    ) -> KrbError {
        let mut padata = salt_hint.padata();
        if !matches!(salt_hint, SaltHint::Absent) {
            padata.push(PaData {
                padata_type: ExplicitContextTag1::from(IntegerAsn1::from(PA_ENC_TIMESTAMP.to_vec())),
                padata_data: ExplicitContextTag2::from(OctetStringAsn1::from(Vec::new())),
            });
        }

        Self::make_err_with_padata(ERROR_CODE, sname, realm, Some(padata), clock_offset)
    }

    fn make_err_with_padata(
        error_code: u32,
        sname: PrincipalName,
        realm: Realm,
        padata: Option<Vec<PaData>>,
        clock_offset: Duration,
    ) -> KrbError {
        let current_date = OffsetDateTime::now_utc() + clock_offset;
        // https://www.rfc-editor.org/rfc/rfc4120#section-5.2.4
        // Microseconds    ::= INTEGER (0..999999)
        let microseconds = current_date.microsecond().min(999_999);

        KrbError::from(KrbErrorInner {
            pvno: ExplicitContextTag0::from(IntegerAsn1(vec![KERBEROS_VERSION])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![KRB_ERROR_MSG_TYPE])),
            ctime: Optional::from(None),
            cusec: Optional::from(None),
            stime: ExplicitContextTag4::from(KerberosTime::from(GeneralizedTime::from(current_date))),
            susec: ExplicitContextTag5::from(Microseconds::from(microseconds.to_be_bytes().to_vec())),
            error_code: ExplicitContextTag6::from(error_code),
            crealm: Optional::from(None),
            cname: Optional::from(None),
            realm: ExplicitContextTag9::from(realm),
            sname: ExplicitContextTag10::from(sname),
            e_text: Optional::from(None),
            e_data: Optional::from(padata.map(|padata| {
                ExplicitContextTag12::from(OctetStringAsn1::from(
                    picky_asn1_der::to_vec(&Asn1SequenceOf::from(padata)).unwrap(),
                ))
            })),
        })
    }

    fn validate_timestamp(
        creds: &PasswordCreds,
        sname: PrincipalName,
        realm: Realm,
        pa_datas: &Asn1SequenceOf<PaData>,
        clock_offset: Duration,
        salt_hint: &SaltHint,
    ) -> Result<Vec<u8>, KrbError> {
        macro_rules! err_preauth {
            (failed) => {
                Self::make_err_with_salt_hint::<{ KDC_ERR_PREAUTH_FAILED }>(
                    sname.clone(),
                    realm.clone(),
                    salt_hint,
                    clock_offset,
                )
            };
            (required) => {
                Self::make_err_with_salt_hint::<{ KDC_ERR_PREAUTH_REQUIRED }>(
                    sname.clone(),
                    realm.clone(),
                    salt_hint,
                    clock_offset,
                )
            };
        }

        let enc_data: EncryptedData = picky_asn1_der::from_bytes(
            &pa_datas
                .0
                .iter()
                .find(|pa_data| pa_data.padata_type.0.0 == PA_ENC_TIMESTAMP)
                .ok_or_else(|| err_preauth!(required))?
                .padata_data
                .0
                .0,
        )
        .map_err(|_| err_preauth!(failed))?;

        let cipher_suite = CipherSuite::try_from(enc_data.etype.0.0.as_slice()).map_err(|_| err_preauth!(failed))?;

        let key = cipher_suite
            .key_generator()
            .generate_key_from_password(&creds.password, creds.salt.as_bytes());

        let timestamp: PaEncTsEnc = picky_asn1_der::from_bytes(
            &cipher_suite
                .decryptor(&key, PA_ENC_TIMESTAMP_KEY_USAGE)
                .and_then(|decryptor| decryptor.decrypt(&enc_data.cipher.0.0))
                .map_err(|_| err_preauth!(failed))?,
        )
        .map_err(|_| err_preauth!(failed))?;

        let kdc_timestamp = OffsetDateTime::now_utc() + clock_offset;
        let client_timestamp = OffsetDateTime::try_from(timestamp.patimestamp.0.0)
            .map_err(|_| err_preauth!(failed))
            .map_err(|_| err_preauth!(failed))?;

        if (client_timestamp - kdc_timestamp).abs() > MAX_TIME_SKEW {
            return Err(Self::make_err::<{ KRB_AP_ERR_SKEW }>(sname, realm, None, clock_offset));
        }

        Ok(key)
    }

    fn make_ticket(
        realm: KerberosStringAsn1,
        session_key_type: u8,
        session_key: Vec<u8>,
        service_key: &[u8],
        kdc_options: KerberosFlags,
        sname: PrincipalName,
        cname: PrincipalName,
    ) -> Ticket {
        let auth_time = OffsetDateTime::now_utc();
        let end_time = auth_time + Duration::days(1);

        let ticket_enc_part = EncTicketPart::from(EncTicketPartInner {
            flags: ExplicitContextTag0::from(kdc_options.clone()),
            key: ExplicitContextTag1::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![session_key_type])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(session_key)),
            }),
            crealm: ExplicitContextTag2::from(realm.clone()),
            cname: ExplicitContextTag3::from(cname),
            transited: ExplicitContextTag4::from(TransitedEncoding {
                // the client is unable to check these fields, so we can put any values we want
                tr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                contents: ExplicitContextTag1::from(OctetStringAsn1::from(vec![1])),
            }),
            auth_time: ExplicitContextTag5::from(KerberosTime::from(GeneralizedTime::from(auth_time))),
            starttime: Optional::from(None),
            endtime: ExplicitContextTag7::from(KerberosTime::from(GeneralizedTime::from(end_time))),
            renew_till: Optional::from(None),
            caddr: Optional::from(None),
            authorization_data: Optional::from(None),
        });

        let ticket_enc_data = CipherSuite::Aes256CtsHmacSha196
            .encryptor(service_key, TICKET_REP)
            .unwrap()
            .encrypt(&picky_asn1_der::to_vec(&ticket_enc_part).unwrap())
            .unwrap();

        Ticket::from(TicketInner {
            tkt_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![KERBEROS_VERSION])),
            realm: ExplicitContextTag1::from(realm),
            sname: ExplicitContextTag2::from(sname),
            enc_part: ExplicitContextTag3::from(EncryptedData {
                etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![AES256_ENC_TYPE])),
                kvno: Optional::from(None),
                cipher: ExplicitContextTag2::from(OctetStringAsn1::from(ticket_enc_data)),
            }),
        })
    }

    /// Authenticates the client by the PA-ENC-TIMESTAMP encrypted with its password key.
    fn password_reply(
        &self,
        cname: PrincipalName,
        sname: &PrincipalName,
        realm: &Realm,
        padata: Option<Asn1SequenceOf<PaData>>,
        cipher_suite: &CipherSuite,
    ) -> Result<AsReply, KrbError> {
        let username = UserName(cname);
        let creds = self
            .users
            .get(&username)
            .expect("user's credentials is not found in KDC database");
        let default_hint = if self.aes128_user_key {
            SaltHint::Aes128Explicit(creds.salt.clone())
        } else {
            SaltHint::Explicit(creds.salt.clone())
        };
        let preauth_salt_hint = self.preauth_salt_hint.clone().unwrap_or_else(|| default_hint.clone());

        let has_timestamp = padata.as_ref().is_some_and(|pa_datas| {
            pa_datas
                .0
                .iter()
                .any(|pa_data| pa_data.padata_type.0.0 == PA_ENC_TIMESTAMP)
        });
        if !(self.no_preauth_required && !has_timestamp) {
            Self::validate_timestamp(
                creds,
                sname.clone(),
                realm.clone(),
                &padata.ok_or_else(|| {
                    Self::make_err_with_salt_hint::<{ KDC_ERR_PREAUTH_REQUIRED }>(
                        sname.clone(),
                        realm.clone(),
                        &preauth_salt_hint,
                        self.clock_offset,
                    )
                })?,
                self.clock_offset,
                &preauth_salt_hint,
            )?;
        }

        let reply_hint = self.as_rep_salt_hint.clone().unwrap_or(default_hint);

        Ok(AsReply {
            key: cipher_suite.key_generator().generate_key_from_password(
                &creds.password,
                self.as_rep_encryption_salt.as_deref().unwrap_or(&creds.salt).as_bytes(),
            ),
            padata: (!self.omit_as_rep_etype_info2 && !matches!(reply_hint, SaltHint::Absent))
                .then(|| reply_hint.padata()),
            cname: username.0,
        })
    }

    /// Authenticates the client by the PA-PK-AS-REQ signed with its smart card.
    #[cfg(feature = "scard")]
    #[expect(clippy::too_many_arguments, reason = "many arguments are acceptable in test helpers")]
    fn pkinit_reply(
        &self,
        pkinit: &Pkinit,
        encoded_req_body: &[u8],
        kdc_options: &KerberosFlags,
        cname: PrincipalName,
        sname: &PrincipalName,
        realm: &Realm,
        padata: Option<Asn1SequenceOf<PaData>>,
        cipher_suite: &CipherSuite,
    ) -> Result<AsReply, KrbError> {
        let make_err = |error_code, padata| {
            Self::make_err_with_padata(error_code, sname.clone(), realm.clone(), padata, self.clock_offset)
        };

        let pa_pk_as_req = padata
            .into_iter()
            .flat_map(|padata| padata.0)
            .find(|pa_data| pa_data.padata_type.0.0 == PA_PK_AS_REQ)
            .ok_or_else(|| make_err(pkinit.preauth_required_error, Some(vec![pkinit_hint()])))?;

        let reply = pkinit
            .exchange(
                &pa_pk_as_req.padata_data.0.0,
                encoded_req_body,
                &cname,
                cipher_suite,
                OffsetDateTime::now_utc() + self.clock_offset,
            )
            .map_err(|error_code| make_err(error_code, None))?;

        Ok(AsReply {
            key: reply.reply_key,
            padata: Some(vec![reply.pa_data]),
            cname: if kdc_options.is_set(CANONICALIZE_OPTION) {
                canonical_name(&cname)
            } else {
                cname
            },
        })
    }

    /// Performs AS exchange according to the RFC.
    ///
    /// https://www.rfc-editor.org/rfc/rfc4120#section-3.1
    pub(crate) fn as_exchange(&self, as_req: AsReq) -> Result<AsRep, KrbError> {
        (self.validators.as_req)(&as_req);

        #[cfg(feature = "scard")]
        let encoded_req_body = picky_asn1_der::to_vec(&as_req.0.req_body.0).unwrap();

        let KdcReq {
            pvno: _,
            msg_type: _,
            padata,
            req_body,
        } = as_req.0;
        let KdcReqBody {
            kdc_options,
            cname,
            realm,
            sname,
            from: _,
            till: _,
            rtime: _,
            nonce,
            etype: _,
            addresses: _,
            enc_authorization_data: _,
            additional_tickets: _,
        } = req_body.0;

        let sname = sname.0.expect("sname must present in AsReq").0;
        let service_key = self
            .keys
            .get(&UserName(sname.clone()))
            .expect("service's key must present in KDC database");
        let realm = realm.0;
        let cname = cname.0.expect("cname is missing in AsReq").0;
        let padata = padata.0.map(|padata| padata.0);
        let (user_cipher_suite, user_etype) = if self.aes128_user_key {
            (CipherSuite::Aes128CtsHmacSha196, AES128_ENC_TYPE)
        } else {
            (CipherSuite::Aes256CtsHmacSha196, AES256_ENC_TYPE)
        };

        #[cfg(feature = "scard")]
        let reply = if let Some(pkinit) = &self.pkinit {
            self.pkinit_reply(
                pkinit,
                &encoded_req_body,
                &kdc_options.0,
                cname,
                &sname,
                &realm,
                padata,
                &user_cipher_suite,
            )?
        } else {
            self.password_reply(cname, &sname, &realm, padata, &user_cipher_suite)?
        };
        #[cfg(not(feature = "scard"))]
        let reply = self.password_reply(cname, &sname, &realm, padata, &user_cipher_suite)?;
        let AsReply {
            key: initial_key,
            padata: reply_padata,
            cname,
        } = reply;

        if self.reject_valid_preauth_with_skew {
            return Err(Self::make_err::<{ KRB_AP_ERR_SKEW }>(
                sname,
                realm,
                None,
                self.clock_offset,
            ));
        }

        let cipher_suite = CipherSuite::Aes256CtsHmacSha196;

        let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
        let mut session_key = vec![0; cipher_suite.key_generator().key_size()];
        rng.fill_bytes(&mut session_key);
        LogCapture::record_secret("TGT session key", &session_key);

        let auth_time = OffsetDateTime::now_utc();
        let end_time = auth_time + Duration::days(1);
        let realm = Realm::from(IA5String::from_string(self.realm.clone()).unwrap());

        let mut nonce = nonce.0;
        if self.wrong_as_rep_nonce {
            *nonce.0.last_mut().expect("the nonce is not empty") ^= 1;
        }

        let enc_kdc_rep_part = EncKdcRepPart {
            key: ExplicitContextTag0::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![AES256_ENC_TYPE])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(session_key.to_vec())),
            }),
            last_req: ExplicitContextTag1::from(LastReq::from(vec![LastReqInner {
                lr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                lr_value: ExplicitContextTag1::from(KerberosTime::from(GeneralizedTime::from(
                    auth_time - Duration::hours(1),
                ))),
            }])),
            // RFC 4120 3.1.3: the KDC copies the nonce of the request.
            nonce: ExplicitContextTag2::from(nonce),
            key_expiration: Optional::from(None),
            flags: ExplicitContextTag4::from(kdc_options.0.clone()),
            auth_time: ExplicitContextTag5::from(KerberosTime::from(GeneralizedTime::from(auth_time))),
            start_time: Optional::from(None),
            end_time: ExplicitContextTag7::from(KerberosTime::from(GeneralizedTime::from(end_time))),
            renew_till: Optional::from(None),
            srealm: ExplicitContextTag9::from(realm.clone()),
            sname: ExplicitContextTag10::from(sname.clone()),
            caddr: Optional::from(None),
            encrypted_pa_data: Optional::from(None),
        };
        let as_rep_enc_part = if self.tgs_rep_enc_part_in_as_rep {
            picky_asn1_der::to_vec(&EncTgsRepPart::from(enc_kdc_rep_part))
        } else {
            picky_asn1_der::to_vec(&EncAsRepPart::from(enc_kdc_rep_part))
        }
        .unwrap();
        let as_rep_enc_data = user_cipher_suite
            .encryptor(&initial_key, AS_REP_ENC)
            .unwrap()
            .encrypt(&as_rep_enc_part)
            .unwrap();

        Ok(AsRep::from(KdcRep {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![KERBEROS_VERSION])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![AS_REP_MSG_TYPE])),
            padata: Optional::from(reply_padata.map(|padata| ExplicitContextTag2::from(Asn1SequenceOf::from(padata)))),
            crealm: ExplicitContextTag3::from(realm.clone()),
            cname: ExplicitContextTag4::from(cname.clone()),
            ticket: ExplicitContextTag5::from(Self::make_ticket(
                realm,
                AES256_ENC_TYPE,
                session_key,
                service_key,
                kdc_options.0,
                sname,
                cname,
            )),
            enc_part: ExplicitContextTag6::from(EncryptedData {
                etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![user_etype])),
                kvno: Optional::from(None),
                cipher: ExplicitContextTag2::from(OctetStringAsn1::from(as_rep_enc_data)),
            }),
        }))
    }

    fn tgs_preauth(
        &self,
        sname: PrincipalName,
        realm: Realm,
        pa_datas: &Asn1SequenceOf<PaData>,
    ) -> Result<(Vec<u8>, PrincipalName, NonZeroU32), KrbError> {
        macro_rules! err_preauth {
            (failed) => {
                Self::make_err::<{ KDC_ERR_PREAUTH_FAILED }>(sname.clone(), realm.clone(), None, self.clock_offset)
            };
            (required) => {
                Self::make_err::<{ KDC_ERR_PREAUTH_REQUIRED }>(sname.clone(), realm.clone(), None, self.clock_offset)
            };
        }

        let ap_req: ApReq = picky_asn1_der::from_bytes(
            &pa_datas
                .0
                .iter()
                .find(|pa_data| pa_data.padata_type.0.0 == PA_TGS_REQ_TYPE)
                .ok_or_else(|| err_preauth!(required))?
                .padata_data
                .0
                .0,
        )
        .map_err(|_| err_preauth!(failed))?;

        let ApReqInner {
            pvno: _,
            msg_type: _,
            ap_options: _,
            ticket,
            authenticator,
        } = ap_req.0;
        let TicketInner {
            sname: ticket_sname,
            enc_part: ticket_enc_data,
            ..
        } = ticket.0.0;

        let cipher_suite =
            CipherSuite::try_from(ticket_enc_data.etype.0.0.as_slice()).map_err(|_| err_preauth!(failed))?;

        let service_key = self
            .keys
            .get(&UserName(ticket_sname.0))
            .expect("service's key must present in KDC database");
        let ticket_enc_part: EncTicketPart = picky_asn1_der::from_bytes(
            &cipher_suite
                .decryptor(service_key, TICKET_REP)
                .unwrap()
                .decrypt(&ticket_enc_data.cipher.0.0)
                .expect("TGS REQ - TGT Ticket decryption should not fail"),
        )
        .expect("TGT Ticket enc part decoding should not fail");

        let EncTicketPartInner { key, cname, .. } = ticket_enc_part.0;
        let session_key = key.0.key_value.0.0;

        let authenticator_enc_data = authenticator.0;
        let cipher_suite =
            CipherSuite::try_from(authenticator_enc_data.etype.0.0.as_slice()).map_err(|_| err_preauth!(failed))?;

        let authenticator: Authenticator = picky_asn1_der::from_bytes(
            &cipher_suite
                .decryptor(&session_key, TGS_REQ_PA_DATA_AP_REQ_AUTHENTICATOR)
                .unwrap()
                .decrypt(&authenticator_enc_data.cipher.0.0)
                .expect("TGS REQ - Authenticator decryption should no fail"),
        )
        .expect("Authenticator decoding should not fail");

        if self.clock_offset != Duration::ZERO {
            let client_time = OffsetDateTime::try_from(authenticator.0.ctime.0.0.clone()).unwrap();
            let kdc_time = OffsetDateTime::now_utc() + self.clock_offset;
            if (client_time - kdc_time).abs() > MAX_TIME_SKEW {
                return Err(Self::make_err::<{ KRB_AP_ERR_SKEW }>(
                    sname,
                    realm,
                    None,
                    self.clock_offset,
                ));
            }
        }

        Ok(if let Some(key) = authenticator.0.subkey.0 {
            (key.0.key_value.0.0, cname.0, TGS_REP_ENC_SUB_KEY)
        } else {
            (session_key, cname.0, TGS_REP_ENC_SESSION_KEY)
        })
    }

    /// Performs TGS exchange according to the RFC.
    ///
    /// https://www.rfc-editor.org/rfc/rfc4120#section-3.3
    pub(crate) fn tgs_exchange(&self, tgs_req: TgsReq) -> Result<TgsRep, KrbError> {
        (self.validators.tgs_req)(&tgs_req);

        let KdcReq {
            pvno: _,
            msg_type: _,
            padata,
            req_body,
        } = tgs_req.0;
        let KdcReqBody {
            kdc_options,
            cname: _,
            realm: _,
            sname,
            from: _,
            till: _,
            rtime: _,
            nonce,
            etype: _,
            addresses: _,
            enc_authorization_data: _,
            additional_tickets,
        } = req_body.0;

        let sname = sname.0.expect("sname must present in TgsReq").0;
        let realm = Realm::from(IA5String::from_string(self.realm.clone()).unwrap());
        let (initial_key, cname, tgs_rep_key_usage) = self.tgs_preauth(
            sname.clone(),
            realm.clone(),
            &padata
                .0
                .ok_or_else(|| {
                    Self::make_err::<{ KDC_ERR_PREAUTH_REQUIRED }>(
                        sname.clone(),
                        realm.clone(),
                        None,
                        self.clock_offset,
                    )
                })?
                .0,
        )?;

        let ticket_enc_key = if let Some(tgt_ticket) = additional_tickets.0 {
            let TicketInner { sname, enc_part, .. } = tgt_ticket
                .0
                .0
                .into_iter()
                .next()
                .expect("array of additional tickets must not be empty")
                .0;
            let key = self
                .keys
                .get(&UserName(sname.0))
                .expect("service's key must present in KDC database");
            let EncryptedData {
                etype,
                cipher: ticket_enc_data,
                kvno: _,
            } = enc_part.0;

            let cipher_suite = CipherSuite::try_from(etype.0.0.as_slice()).expect("ticket etype should be valid");

            let ticket_enc_part: EncTicketPart = picky_asn1_der::from_bytes(
                &cipher_suite
                    .decryptor(key, TICKET_REP)
                    .unwrap()
                    .decrypt(&ticket_enc_data.0.0)
                    .unwrap(),
            )
            .expect("TGT Ticket enc part decoding should not fail");
            ticket_enc_part.0.key.0.key_value.0.0
        } else {
            self.keys
                .get(&UserName(sname.clone()))
                .expect("service's key must present in KDC database")
                .to_vec()
        };

        // The reply is encrypted with the key of the TGT, the service ticket session key has its own type.
        let cipher_suite = CipherSuite::Aes256CtsHmacSha196;
        let session_key_suite = self
            .service_session_key_type
            .clone()
            .unwrap_or(CipherSuite::Aes256CtsHmacSha196);
        let session_key_type = u8::from(&session_key_suite);

        let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
        let mut session_key = vec![0; session_key_suite.key_generator().key_size()];
        rng.fill_bytes(&mut session_key);
        LogCapture::record_secret("service ticket session key", &session_key);

        let auth_time = OffsetDateTime::now_utc();
        let end_time = auth_time + Duration::days(1);

        let tgs_rep_enc_part = EncTgsRepPart::from(EncKdcRepPart {
            key: ExplicitContextTag0::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![session_key_type])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(session_key.to_vec())),
            }),
            last_req: ExplicitContextTag1::from(LastReq::from(vec![LastReqInner {
                lr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                lr_value: ExplicitContextTag1::from(KerberosTime::from(GeneralizedTime::from(
                    auth_time - Duration::hours(1),
                ))),
            }])),
            // RFC 4120 3.3.3: the KDC copies the nonce of the request.
            nonce: ExplicitContextTag2::from(nonce.0),
            key_expiration: Optional::from(None),
            flags: ExplicitContextTag4::from(kdc_options.0.clone()),
            auth_time: ExplicitContextTag5::from(KerberosTime::from(GeneralizedTime::from(auth_time))),
            start_time: Optional::from(None),
            end_time: ExplicitContextTag7::from(KerberosTime::from(GeneralizedTime::from(end_time))),
            renew_till: Optional::from(None),
            srealm: ExplicitContextTag9::from(realm.clone()),
            sname: ExplicitContextTag10::from(sname.clone()),
            caddr: Optional::from(None),
            encrypted_pa_data: Optional::from(None),
        });
        let tgs_rep_enc_data = cipher_suite
            .encryptor(&initial_key, tgs_rep_key_usage)
            .unwrap()
            .encrypt(&picky_asn1_der::to_vec(&tgs_rep_enc_part).unwrap())
            .unwrap();

        Ok(TgsRep::from(KdcRep {
            pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![KERBEROS_VERSION])),
            msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![TGS_REP_MSG_TYPE])),
            padata: Optional::from(None),
            crealm: ExplicitContextTag3::from(realm.clone()),
            cname: ExplicitContextTag4::from(cname.clone()),
            ticket: ExplicitContextTag5::from(Self::make_ticket(
                realm,
                session_key_type,
                session_key,
                &ticket_enc_key,
                kdc_options.0,
                sname,
                cname,
            )),
            enc_part: ExplicitContextTag6::from(EncryptedData {
                etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![AES256_ENC_TYPE])),
                kvno: Optional::from(None),
                cipher: ExplicitContextTag2::from(OctetStringAsn1::from(tgs_rep_enc_data)),
            }),
        }))
    }

    /// Dispatches the raw AS-REQ or TGS-REQ message to the corresponding method and performs the exchange.
    pub(crate) fn exchange(&self, data: &[u8]) -> Result<Vec<u8>, sspi::Error> {
        Ok(if let Ok(as_req) = picky_asn1_der::from_bytes(data) {
            match self.as_exchange(as_req) {
                Ok(as_rep) => picky_asn1_der::to_vec(&as_rep)?,
                Err(krb_err) => picky_asn1_der::to_vec(&krb_err)?,
            }
        } else if let Ok(tgs_req) = picky_asn1_der::from_bytes(data) {
            match self.tgs_exchange(tgs_req) {
                Ok(tgs_rep) => picky_asn1_der::to_vec(&tgs_rep)?,
                Err(krb_err) => picky_asn1_der::to_vec(&krb_err)?,
            }
        } else {
            panic!("Invalid KDC message: {:?}", data);
        })
    }
}

/// Replaces the user principal name with the account name, as Active Directory does for the `canonicalize` option.
///
/// [Name Canonicalization](https://www.rfc-editor.org/rfc/rfc6806#section-6)
#[cfg(feature = "scard")]
fn canonical_name(cname: &PrincipalName) -> PrincipalName {
    let upn = cname.name_string.0.0[0].0.as_utf8();
    let account_name = upn.rsplit_once('@').map_or(upn, |(account_name, _)| account_name);

    PrincipalName {
        name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![NT_PRINCIPAL])),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(vec![KerberosStringAsn1::from(
            IA5String::from_string(account_name.to_owned()).unwrap(),
        )])),
    }
}
