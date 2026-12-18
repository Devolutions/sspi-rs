use std::num::NonZeroU32;

use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::wrapper::{Asn1SequenceOf, IntegerAsn1, OctetStringAsn1};
use picky_asn1_der::{from_bytes, to_vec};
use picky_krb::constants::error_codes::KDC_ERR_PREAUTH_REQUIRED;
use picky_krb::constants::key_usages::TGS_REP_ENC_SUB_KEY;
use picky_krb::constants::types::{PA_ETYPE_INFO2_TYPE, PA_TGS_REQ_TYPE};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{EtypeInfo2, KerberosTime, KrbResult, PaData, PaEncTsEnc, Ticket};
use picky_krb::messages::{ApReq, AsRep, KdcRep, KdcReqBody, KrbError, TgsRep, TgsReq};
use picky_krb_fast::constants::key_usages::{
    KEY_USAGE_ENC_CHALLENGE_CLIENT, KEY_USAGE_ENC_CHALLENGE_KDC, KEY_USAGE_FAST_ENC, KEY_USAGE_FAST_FINISHED,
    KEY_USAGE_FAST_REP, KEY_USAGE_FAST_REQ_CHKSUM,
};
use picky_krb_fast::constants::types::{
    FX_FAST_ARMOR_AP_REQUEST, PA_ENCRYPTED_CHALLENGE, PA_FX_COOKIE, PA_FX_ERROR, PA_FX_FAST,
};
use picky_krb_fast::crypto::{CipherSuite as Suite, KerberosCryptoError};
use picky_krb_fast::data_types::{Checksum, EncryptedData, PaData as FastPa};
use picky_krb_fast::fast::{
    FastOptions, KrbFastArmor, KrbFastArmoredReq, KrbFastReq, KrbFastResponse, PaFxFastReply, PaFxFastRequest,
};
use rand::rngs::{StdRng, SysRng};
use rand_core::SeedableRng;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::extractors::{SessionKey, default_salt, extract_checked_session_key, extract_checked_tgs_key_with_usage};
use super::generators::{
    EncKey, encode_pac_request_pa_data, generate_as_req, generate_nonce, nonce_to_asn1, u32_to_asn1,
};
use super::kdc::decode_kdc_reply;
use crate::generator::YieldPointLocal;
use crate::kerberos::config::ArmorProvider;
use crate::kerberos::utils::serialize_message;
use crate::kerberos::{EncryptionParams, TGT_SERVICE_NAME};
use crate::utils::generate_random_symmetric_key;
use crate::{Error, ErrorKind, Kerberos};

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorKind::InvalidToken, message)
}

fn crypto(error: KerberosCryptoError) -> Error {
    Error::new(ErrorKind::MessageAltered, format!("FAST cryptography failed: {error}"))
}

#[derive(Clone, Debug)]
struct Key {
    suite: Suite,
    bytes: SecretSlice<u8>,
}

impl Key {
    fn new(key: EncKey) -> crate::Result<Self> {
        let suite = Suite::try_from(usize::from(key.key_type)).map_err(crypto)?;
        if key.key_value.expose_secret().len() != suite.key_generator().key_size() {
            return Err(invalid("invalid FAST key length"));
        }
        Ok(Self {
            suite,
            bytes: key.key_value,
        })
    }

    fn combine(&self, other: &Self, first: &[u8], second: &[u8]) -> crate::Result<Self> {
        let bytes = self
            .suite
            .cf2(
                self.bytes.expose_secret(),
                &other.suite,
                other.bytes.expose_secret(),
                first,
                second,
            )
            .map_err(crypto)?;
        Ok(Self {
            suite: self.suite.clone(),
            bytes: bytes.into(),
        })
    }

    fn encrypt(&self, usage: NonZeroU32, data: &[u8]) -> crate::Result<EncryptedData> {
        let cipher = self
            .suite
            .encryptor(self.bytes.expose_secret(), usage)
            .map_err(crypto)?
            .encrypt(data)
            .map_err(crypto)?;
        Ok(EncryptedData {
            etype: IntegerAsn1(vec![u8::from(&self.suite)]).into(),
            kvno: None.into(),
            cipher: OctetStringAsn1(cipher).into(),
        })
    }

    fn decrypt<T: serde::de::DeserializeOwned>(&self, usage: NonZeroU32, data: &EncryptedData) -> crate::Result<T> {
        if data.etype.0.0 != [u8::from(&self.suite)] {
            return Err(invalid("unexpected FAST encryption type"));
        }
        let plaintext = Zeroizing::new(
            self.suite
                .decryptor(self.bytes.expose_secret(), usage)
                .map_err(crypto)?
                .decrypt(&data.cipher.0.0)
                .map_err(crypto)?,
        );
        Ok(from_bytes(&plaintext)?)
    }

    fn checksum(&self, usage: NonZeroU32, data: &[u8]) -> crate::Result<Checksum> {
        let mac = self
            .suite
            .hasher(self.bytes.expose_secret(), usage)
            .map_err(crypto)?
            .checksum(data);
        Ok(Checksum {
            cksumtype: u32_to_asn1(self.suite.checksum_type().into()).into(),
            checksum: OctetStringAsn1(mac.to_vec()).into(),
        })
    }

    fn request(
        &self,
        body: &KdcReqBody,
        padata: Vec<FastPa>,
        armor: Option<ApReq>,
        binding: &[u8],
    ) -> crate::Result<PaData> {
        let armor = armor
            .map(|ap| -> crate::Result<_> {
                Ok(KrbFastArmor {
                    armor_type: IntegerAsn1(FX_FAST_ARMOR_AP_REQUEST.to_vec()).into(),
                    armor_value: OctetStringAsn1(to_vec(&ap)?).into(),
                }
                .into())
            })
            .transpose()?;
        let inner = KrbFastReq {
            fast_options: FastOptions::from(BitString::with_bytes(vec![0; 4])).into(),
            padata: Asn1SequenceOf(padata).into(),
            // The public client still uses the 0.13 KDC-REQ-BODY type.
            req_body: from_bytes::<picky_krb_fast::messages::KdcReqBody>(&to_vec(body)?)?.into(),
        };
        let request = PaFxFastRequest::from(KrbFastArmoredReq {
            armor: armor.into(),
            req_checksum: self.checksum(KEY_USAGE_FAST_REQ_CHKSUM, binding)?.into(),
            enc_fast_req: self.encrypt(KEY_USAGE_FAST_ENC, &to_vec(&inner)?)?.into(),
        });
        Ok(PaData {
            padata_type: IntegerAsn1(PA_FX_FAST.to_vec()).into(),
            padata_data: OctetStringAsn1(to_vec(&request)?).into(),
        })
    }

    fn response(&self, padata: &[PaData], nonce: &IntegerAsn1) -> crate::Result<KrbFastResponse> {
        let mut replies = padata.iter().filter(|pa| pa.padata_type.0.0 == PA_FX_FAST);
        let pa = replies.next().ok_or_else(|| invalid("missing PA-FX-FAST reply"))?;
        if replies.next().is_some() {
            return Err(invalid("duplicate PA-FX-FAST reply"));
        }
        let reply: PaFxFastReply = from_bytes(&pa.padata_data.0.0)?;
        let response: KrbFastResponse = self.decrypt(KEY_USAGE_FAST_REP, &reply.0.enc_fast_rep.0)?;
        if &response.nonce.0 != nonce {
            return Err(invalid("FAST response nonce does not match the request"));
        }
        Ok(response)
    }

    fn error(&self, outer: KrbError, nonce: &IntegerAsn1) -> crate::Result<(KrbError, Vec<FastPa>)> {
        let data = outer.0.e_data.0.ok_or_else(|| invalid("unarmored KDC error"))?;
        let methods: Asn1SequenceOf<PaData> = from_bytes(&data.0.0)?;
        let reply = self.response(&methods.0, nonce)?;
        if reply.finished.0.is_some() || reply.strengthen_key.0.is_some() {
            return Err(invalid("unexpected success fields in FAST error"));
        }
        let error = unique(&reply.padata.0.0, &PA_FX_ERROR)?.ok_or_else(|| invalid("missing PA-FX-ERROR"))?;
        let error: KrbError = from_bytes(&error.padata_data.0.0)?;
        if error.0.e_data.0.is_some() || error.0.pvno.0.0 != [5] || error.0.msg_type.0.0 != [30] {
            return Err(invalid("invalid PA-FX-ERROR"));
        }
        Ok((error, reply.padata.0.0))
    }

    fn finish(
        &self,
        rep: &KdcRep,
        nonce: &IntegerAsn1,
        base: &Key,
        challenge: bool,
    ) -> crate::Result<(Key, time::Duration)> {
        let pa = rep.padata.0.as_ref().ok_or_else(|| invalid("unarmored KDC reply"))?;
        let response = self.response(&pa.0.0, nonce)?;
        let methods = &response.padata.0.0;
        if unique(methods, &PA_FX_ERROR)?.is_some() {
            return Err(invalid("unexpected PA-FX-ERROR in successful reply"));
        }
        let finished = response.finished.0.ok_or_else(|| invalid("missing FAST finished"))?.0;
        if finished.cname.0.name_string != rep.cname.0.name_string || finished.crealm.0 != rep.crealm.0 {
            return Err(invalid("FAST finished client does not match the reply"));
        }
        let expected = self.checksum(KEY_USAGE_FAST_FINISHED, &to_vec(&rep.ticket.0)?)?;
        let actual = finished.ticket_checksum.0;
        if actual.cksumtype != expected.cksumtype
            || !crate::rcg::constant_time_eq(&actual.checksum.0.0, &expected.checksum.0.0)
        {
            return Err(invalid("invalid FAST finished ticket checksum"));
        }
        if challenge {
            let pa =
                unique(methods, &PA_ENCRYPTED_CHALLENGE)?.ok_or_else(|| invalid("missing KDC encrypted challenge"))?;
            let key = self.combine(base, b"kdcchallengearmor", b"challengelongterm")?;
            let _: PaEncTsEnc = key.decrypt(KEY_USAGE_ENC_CHALLENGE_KDC, &from_bytes(&pa.padata_data.0.0)?)?;
        }
        let key = response
            .strengthen_key
            .0
            .ok_or_else(|| invalid("missing FAST strengthen-key"))?
            .0;
        let secret = SecretSlice::from(key.key_value.0.0);
        if key.key_type.0.0 != [u8::from(&base.suite)]
            || key.key_type.0 != rep.enc_part.0.etype.0
            || secret.expose_secret().len() != base.suite.key_generator().key_size()
        {
            return Err(invalid("FAST reply key encryption type mismatch"));
        }
        let strengthened = Key {
            suite: base.suite.clone(),
            bytes: secret,
        }
        .combine(base, b"strengthenkey", b"replykey")?;
        let time =
            OffsetDateTime::try_from(finished.timestamp.0.0).map_err(|_| invalid("invalid FAST finished time"))?;
        let usec = finished.usec.0.as_signed_bytes_be();
        if usec.is_empty() || 3 < usec.len() || usec[0] & 0x80 != 0 {
            return Err(invalid("invalid FAST finished microseconds"));
        }
        let micros = usec.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        let clock_offset = time
            .replace_microsecond(micros)
            .map_err(|_| invalid("invalid FAST finished microseconds"))?
            - OffsetDateTime::now_utc();
        Ok((strengthened, clock_offset))
    }
}

fn unique<'a>(methods: &'a [FastPa], kind: &[u8]) -> crate::Result<Option<&'a FastPa>> {
    let mut items = methods.iter().filter(|pa| pa.padata_type.0.0 == kind);
    let first = items.next();
    if items.next().is_some() {
        return Err(invalid("duplicate FAST pre-authentication data"));
    }
    Ok(first)
}

fn inner_pa(pa: PaData) -> FastPa {
    FastPa {
        padata_type: pa.padata_type,
        padata_data: pa.padata_data,
    }
}

fn check_tgt(ticket: &Ticket, realm: &str) -> crate::Result<()> {
    let names = &ticket.0.sname.0.name_string.0.0;
    if !matches!(names.as_slice(), [service, target] if service.0.as_utf8() == TGT_SERVICE_NAME && target.0.as_utf8() == realm)
        || ticket.0.realm.0.0.as_utf8() != realm
    {
        return Err(invalid("FAST requires a TGT for the requested realm"));
    }
    Ok(())
}

fn ticket_armor(cipher: &CipherSuite, session: &SecretSlice<u8>, rng: &mut StdRng) -> crate::Result<(Key, EncKey)> {
    let suite = Suite::try_from(usize::from(cipher.clone())).map_err(crypto)?;
    let subkey = EncKey {
        key_value: generate_random_symmetric_key(cipher, rng).into(),
        key_type: cipher.clone(),
    };
    let bytes = suite
        .cf2(
            subkey.key_value.expose_secret(),
            &suite,
            session.expose_secret(),
            b"subkeyarmor",
            b"ticketarmor",
        )
        .map_err(crypto)?;
    Ok((
        Key {
            suite,
            bytes: bytes.into(),
        },
        subkey,
    ))
}

#[cfg(any(feature = "scard", test))]
struct HostTgt {
    reply: AsRep,
    session: SessionKey,
}

#[cfg(any(feature = "scard", test))]
impl HostTgt {
    #[cfg(feature = "scard")]
    async fn acquire(
        client: &Kerberos,
        yield_point: &mut YieldPointLocal,
        card: crate::SmartCardIdentityBuffers,
        realm: &str,
    ) -> crate::Result<Self> {
        use super::generators::{GenerateAsReqOptions, generate_as_req_kdc_body};
        use super::kdc::as_exchange::{AsExchange, AsExchangeOutput};
        use crate::kerberos::pa_datas::{AsRepSessionKeyExtractor, AsRequestNonces};
        use crate::pk_init::KeyAgreement;
        use crate::{ClientRequestFlags, CredentialsBuffers, KerberosConfig};

        // UNTESTED: Verify that a real system card signs the host request without exporting its private key
        // and that an untrusted KDC certificate stops logon before any user request.
        let username = card.username.to_string();
        let (name, domain) = username
            .rsplit_once('@')
            .ok_or_else(|| invalid("FAST host principal requires a realm"))?;
        if name.is_empty() || !domain.eq_ignore_ascii_case(realm) {
            return Err(invalid("FAST host principal must belong to the requested realm"));
        }
        let mut host = Kerberos::new_client_from_config(KerberosConfig::new(
            client.config.kdc_resolution.clone(),
            client.config.client_computer_name.clone(),
        ))?;
        host.realm = Some(realm.to_owned());
        let mut rng = StdRng::try_from_rng(&mut SysRng)?;
        let nonce = generate_nonce(&mut rng);
        let body = generate_as_req_kdc_body(&GenerateAsReqOptions {
            realm,
            username: name,
            cname_type: picky_krb::constants::types::NT_PRINCIPAL,
            snames: &[TGT_SERVICE_NAME, realm],
            nonce,
            hostname: &client.config.client_computer_name,
            context_requirements: ClientRequestFlags::empty(),
        })?;
        let mut agreement = KeyAgreement::for_certificate(&(&card.certificate).into(), &mut rng)?;
        let ca_cert = card.ca_cert.clone();
        let creds = CredentialsBuffers::SmartCard(card);
        let nonces = AsRequestNonces {
            kdc_req: nonce,
            pk_authenticator: nonce,
        };
        let mut exchange = AsExchange::new(body, nonces, SecretString::default(), Vec::new(), agreement.clone());
        let mut response = Vec::new();
        let reply = loop {
            match exchange.step(&mut host, &creds, &response)? {
                AsExchangeOutput::SendRequest(req) => {
                    response = host.send(yield_point, &serialize_message(&req)?).await?
                }
                AsExchangeOutput::Done(rep, _, _) => break rep,
            }
        };
        let (session, service_realm) = AsRepSessionKeyExtractor::SmartCard {
            key_agreement: &mut agreement,
            enc_params: &mut host.encryption_params,
            ca_cert: ca_cert.as_ref(),
            enforce_ca_cert: true,
            now: OffsetDateTime::now_utc(),
            nonces,
        }
        .session_key(&reply)?;
        if service_realm.0.as_utf8() != realm
            || reply.0.crealm.0.0.as_utf8() != realm
            || !matches!(reply.0.cname.0.name_string.0.0.as_slice(), [host] if host.0.as_utf8().eq_ignore_ascii_case(name))
        {
            return Err(invalid("unexpected FAST host AS identity"));
        }
        check_tgt(&reply.0.ticket.0, realm)?;
        Ok(Self { reply, session })
    }

    fn armor(&self, rng: &mut StdRng, now: OffsetDateTime) -> crate::Result<(ApReq, Key)> {
        use super::generators::{GenerateAuthenticatorOptions, generate_ap_req, generate_authenticator_at};
        use crate::kerberos::flags::ApOptions;

        let mut params = EncryptionParams::default_for_client();
        params.encryption_type = Some(self.session.cipher_suite.clone());
        let (armor, subkey) = ticket_armor(&self.session.cipher_suite, &self.session.key, rng)?;
        let authenticator = generate_authenticator_at(
            GenerateAuthenticatorOptions {
                kdc_rep: &self.reply.0,
                seq_num: None,
                sub_key: Some(subkey),
                checksum: None,
                channel_bindings: None,
                extensions: Vec::new(),
            },
            now,
        )?;
        let ap = generate_ap_req(
            self.reply.0.ticket.0.clone(),
            &self.session.key,
            &authenticator,
            &params,
            ApOptions::empty(),
        )?;
        Ok((ap, armor))
    }
}

fn password_key(body: &KdcReqBody, methods: &[FastPa], password: &SecretString) -> crate::Result<Key> {
    let info = unique(methods, &PA_ETYPE_INFO2_TYPE)?.ok_or_else(|| invalid("missing FAST encryption type hint"))?;
    let entries: EtypeInfo2 = from_bytes(&info.padata_data.0.0)?;
    let (entry, suite) = entries
        .0
        .iter()
        .filter(|entry| body.etype.0.0.contains(&entry.etype.0))
        .find_map(|entry| {
            Suite::try_from(entry.etype.0.0.as_slice())
                .ok()
                .map(|suite| (entry, suite))
        })
        .ok_or_else(|| invalid("no supported FAST password encryption type"))?;
    if let Some(params) = &entry.s2kparams.0
        && params.0.0 != 4096u32.to_be_bytes()
    {
        return Err(Error::new(
            ErrorKind::UnsupportedPreAuth,
            "unsupported FAST string-to-key parameters",
        ));
    }
    let name = body
        .cname
        .0
        .as_ref()
        .ok_or_else(|| invalid("missing FAST client name"))?;
    let salt = entry.salt.0.as_ref().map_or_else(
        || default_salt(body.realm.0.0.as_utf8(), &name.0),
        |salt| salt.0.to_string(),
    );
    let key = suite
        .key_generator()
        .generate_key_from_password(password.expose_secret().as_bytes(), salt.as_bytes());
    Ok(Key {
        suite,
        bytes: key.into(),
    })
}

pub(super) async fn as_exchange(
    client: &mut Kerberos,
    yield_point: &mut YieldPointLocal,
    provider: ArmorProvider,
    mut body: KdcReqBody,
    password: SecretString,
) -> crate::Result<(AsRep, SessionKey)> {
    if password.expose_secret().starts_with(crate::NTLM_HASH_PREFIX) {
        return Err(Error::new(
            ErrorKind::UnsupportedFunction,
            "FAST requires a password, not an NT hash",
        ));
    }
    let realm = body.realm.0.to_string();
    if realm.is_empty() {
        return Err(invalid("FAST requires a client realm"));
    }
    let mut rng = StdRng::try_from_rng(&mut SysRng)?;
    #[cfg(feature = "scard")]
    let mut host = None;
    let mut hints = Vec::new();
    loop {
        let nonce = generate_nonce(&mut rng);
        body.nonce.0 = nonce_to_asn1(nonce);
        let (ap, armor) = match &provider {
            ArmorProvider::Platform(callback) => {
                // UNTESTED: The platform must authorize the caller and supply fresh armor for each request.
                // Check for denial and subkey reuse when integrating a host provider.
                let (ap, derived) = callback(&realm)?;
                (ap, Key::new(derived)?)
            }
            #[cfg(feature = "scard")]
            ArmorProvider::SystemCard(card) => {
                let tgt = match &host {
                    Some(tgt) => tgt,
                    None => host.insert(HostTgt::acquire(client, yield_point, card.as_ref().clone(), &realm).await?),
                };
                tgt.armor(&mut rng, client.current_kdc_time()?)?
            }
        };
        check_tgt(&ap.0.ticket.0, &realm)?;
        let mut methods = vec![inner_pa(encode_pac_request_pa_data()?)];
        let base = if hints.is_empty() {
            None
        } else {
            let base = password_key(&body, &hints, &password)?;
            let challenge = armor.combine(&base, b"clientchallengearmor", b"challengelongterm")?;
            let now = client.current_kdc_time()?;
            let timestamp = PaEncTsEnc {
                patimestamp: KerberosTime::from(GeneralizedTime::from(now)).into(),
                pausec: Some(u32_to_asn1(now.microsecond()).into()).into(),
            };
            if let Some(cookie) = unique(&hints, &PA_FX_COOKIE)? {
                methods.push(cookie.clone());
            }
            methods.push(FastPa {
                padata_type: IntegerAsn1(PA_ENCRYPTED_CHALLENGE.to_vec()).into(),
                padata_data: OctetStringAsn1(to_vec(
                    &challenge.encrypt(KEY_USAGE_ENC_CHALLENGE_CLIENT, &to_vec(&timestamp)?)?,
                )?)
                .into(),
            });
            Some(base)
        };
        let fast = armor.request(&body, methods, Some(ap), &to_vec(&body)?)?;
        let request = generate_as_req(vec![fast], body.clone());
        let response = client.send(yield_point, &serialize_message(&request)?).await?;
        let result: KrbResult<AsRep> = decode_kdc_reply(
            &response,
            false,
            &mut client.iakerb_cookie,
            &mut client.iakerb_gss_transcript,
        )?;
        match result {
            Err(outer) => {
                let (inner, methods) = armor.error(outer, &body.nonce.0)?;
                if base.is_some() || inner.0.error_code.0 != KDC_ERR_PREAUTH_REQUIRED {
                    return Err(inner.into());
                }
                hints = methods;
            }
            Ok(rep) => {
                let base = base.ok_or_else(|| invalid("FAST requires encrypted challenge pre-authentication"))?;
                let (key, offset) = armor.finish(&rep.0, &body.nonce.0, &base, true)?;
                check_tgt(&rep.0.ticket.0, &realm)?;
                let requested = &body
                    .cname
                    .0
                    .as_ref()
                    .ok_or_else(|| invalid("missing FAST client name"))?
                    .0;
                let returned = &rep.0.cname.0.name_string.0.0;
                let matches_upn = matches!((requested.name_string.0.0.as_slice(), returned.as_slice()), ([upn], [user])
                    if upn.0.as_utf8().rsplit_once('@').is_some_and(|(name, domain)|
                        name.eq_ignore_ascii_case(user.0.as_utf8()) && domain.eq_ignore_ascii_case(&realm)));
                if &requested.name_string.0.0 != returned && !matches_upn {
                    return Err(invalid("FAST client does not match the AS request"));
                }
                let mut params = EncryptionParams::default_for_client();
                params.encryption_type = Some(CipherSuite::try_from(usize::from(key.suite))?);
                let (session, service_realm) =
                    extract_checked_session_key(&rep, key.bytes.expose_secret(), &params, nonce)?;
                if service_realm.0.as_utf8() != realm || rep.0.crealm.0.0.as_utf8() != realm {
                    return Err(invalid("unexpected FAST AS reply realm"));
                }
                client.clock_offset = offset;
                return Ok((rep, session));
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct TgsArmor {
    armor: Key,
    subkey: Key,
}

impl TgsArmor {
    pub(super) fn new(
        params: &EncryptionParams,
        session: &SecretSlice<u8>,
        rng: &mut StdRng,
    ) -> crate::Result<(Self, EncKey)> {
        let cipher = params
            .encryption_type
            .as_ref()
            .ok_or_else(|| invalid("missing TGT key type"))?;
        let (armor, sub) = ticket_armor(cipher, session, rng)?;
        let subkey = Key {
            suite: armor.suite.clone(),
            bytes: sub.key_value.clone(),
        };
        Ok((Self { armor, subkey }, sub))
    }

    pub(super) fn request(&self, mut req: TgsReq) -> crate::Result<TgsReq> {
        let methods = &mut req
            .0
            .padata
            .0
            .as_mut()
            .ok_or_else(|| invalid("missing PA-TGS-REQ"))?
            .0
            .0;
        let (ap, inner) = methods.split_first().ok_or_else(|| invalid("missing PA-TGS-REQ"))?;
        if ap.padata_type.0.0 != PA_TGS_REQ_TYPE {
            return Err(invalid("expected PA-TGS-REQ first"));
        }
        let fast = self.armor.request(
            &req.0.req_body.0,
            inner.iter().cloned().map(inner_pa).collect(),
            None,
            &ap.padata_data.0.0,
        )?;
        methods.truncate(1);
        methods.push(fast);
        Ok(req)
    }

    pub(super) fn reply(
        self,
        client: &mut Kerberos,
        result: KrbResult<TgsRep>,
        nonce: &IntegerAsn1,
        tgt: &KdcRep,
    ) -> crate::Result<(TgsRep, SessionKey)> {
        let rep = match result {
            Ok(rep) => rep,
            Err(error) => return Err(self.armor.error(error, nonce)?.0.into()),
        };
        if rep.0.cname.0 != tgt.cname.0 || rep.0.crealm.0 != tgt.crealm.0 {
            return Err(invalid("FAST TGS client does not match the TGT"));
        }
        let (key, offset) = self.armor.finish(&rep.0, nonce, &self.subkey, false)?;
        let session = extract_checked_tgs_key_with_usage(&rep, &key.bytes, nonce, TGS_REP_ENC_SUB_KEY)?;
        client.clock_offset = offset;
        Ok((rep, session))
    }
}

#[cfg(test)]
mod tests;
