use std::sync::{Arc, Mutex};

use picky_krb::data_types::Authenticator;
use picky_krb::gss_api::{ApplicationTag0, GssApiNegInit};
use picky_krb::messages::{AsReq, KdcProxyMessage};
use picky_krb_fast::data_types::EncryptionKey;
use picky_krb_fast::fast::{KrbFastArmoredRep, KrbFastFinished};
use rstest::rstest;

use super::*;
use crate::credssp::{ClientMode, ClientState, CredSspClient, CredSspMode, TsRequest};
use crate::generator::{GeneratorState, NetworkRequest};
use crate::kerberos::client::extractors::as_rep_regressions::{encrypted_tgs_rep_with_key, hint, preauth_error};
use crate::{AuthIdentity, KerberosConfig, NegotiateConfig, Username};

const REALM: &str = "HOME.EXAMPLE";
const HOST_KEY: [u8; 32] = [0x77; 32];
const PROXY: &str = "https://kdc.example/KdcProxy";
const AES: CipherSuite = CipherSuite::Aes256CtsHmacSha196;
const SUITE: Suite = Suite::Aes256CtsHmacSha196;

fn client() -> CredSspClient {
    let (template, _) = encrypted_tgs_rep_with_key(vec![1], REALM, &["krbtgt", REALM], &["krbtgt", REALM], REALM, &AES);
    let mut reply = AsRep::from(template.0);
    reply.0.msg_type.0 = IntegerAsn1(vec![11]);
    reply.0.cname.0.name_string.0.0[0].0 =
        picky_asn1::restricted_string::IA5String::from_string("host$".into()).unwrap();
    let host = HostTgt {
        reply,
        session: SessionKey {
            key: HOST_KEY.to_vec().into(),
            cipher_suite: AES,
        },
    };
    let rng = Mutex::new(StdRng::seed_from_u64(17));
    let config = KerberosConfig::new_with_kdc_url(PROXY, "host".into()).with_fast_armor(Arc::new(move |realm| {
        assert_eq!(realm, REALM);
        let (ap, armor) = host.armor(&mut rng.lock().unwrap(), OffsetDateTime::UNIX_EPOCH)?;
        Ok((
            ap,
            EncKey {
                key_type: AES,
                key_value: armor.bytes,
            },
        ))
    }));
    configured_client(config, "test password")
}

fn configured_client(config: KerberosConfig, password: &str) -> CredSspClient {
    CredSspClient::new(
        vec![1],
        AuthIdentity {
            username: Username::new_upn("alice", REALM).unwrap(),
            password: password.to_owned().into(),
        }
        .into(),
        CredSspMode::WithCredentials,
        ClientMode::Negotiate(NegotiateConfig::new(Box::new(config), None, "host".into())),
        "host/server.example".into(),
    )
    .unwrap()
}

// oracle: mutant retrying an unavailable armor provider with an ordinary Kerberos or NTLM exchange.
#[test]
fn provider_failure_ends_credssp_before_any_network_request() {
    let config = KerberosConfig::new_with_kdc_url(PROXY, "host".into()).with_fast_armor(Arc::new(|_| {
        Err(Error::new(ErrorKind::NoCredentials, "host identity unavailable"))
    }));
    let mut client = configured_client(config, "test password");
    let mut generator = client.process(TsRequest::default());
    let GeneratorState::Completed(Err(err)) = generator.start() else {
        panic!("expected a terminal provider error");
    };
    assert_eq!(err.error_type, ErrorKind::NoCredentials);
}

// oracle: mutant treating a tagged NT hash as the Kerberos password.
#[test]
fn tagged_hash_is_rejected_before_requesting_armor() {
    let config = KerberosConfig::new_with_kdc_url(PROXY, "host".into())
        .with_fast_armor(Arc::new(|_| panic!("unexpected armor request")));
    let mut client = configured_client(config, "$NTLM$:00000000000000000000000000000000");
    let mut generator = client.process(TsRequest::default());
    let GeneratorState::Completed(Err(err)) = generator.start() else {
        panic!("expected a terminal credential error");
    };
    assert_eq!(err.error_type, ErrorKind::UnsupportedFunction);
}

fn request<T: serde::de::DeserializeOwned>(network: NetworkRequest) -> T {
    assert_eq!(network.url.as_str(), PROXY);
    let proxy: KdcProxyMessage = from_bytes(&network.data).unwrap();
    from_bytes(&proxy.kerb_message.0.0[4..]).unwrap()
}

// oracle: spec RFC 6113 sections 5.4.1.1 and 5.4.2, checked by a synthetic KDC using RFC 4120 key usages.
fn read_as(req: &AsReq) -> (Vec<u8>, KrbFastReq) {
    let pa = &req.0.padata.0.as_ref().unwrap().0.0;
    assert_eq!(pa.len(), 1);
    assert_eq!(pa[0].padata_type.0.0, [0, 136]);
    let fast: PaFxFastRequest = from_bytes(&pa[0].padata_data.0.0).unwrap();
    let armor = &fast.0.armor.0.as_ref().unwrap().0;
    assert_eq!(armor.armor_type.0.0, [1]);
    let ap: ApReq = from_bytes(&armor.armor_value.0.0).unwrap();
    let auth: Authenticator = from_bytes(
        &AES.cipher()
            .decrypt(&HOST_KEY, 11, &ap.0.authenticator.0.cipher.0.0)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(auth.0.cname.0.name_string.0.0[0].0.as_utf8(), "host$");
    let sub = auth.0.subkey.0.unwrap().0.key_value.0.0;
    let suite = Suite::Aes256CtsHmacSha196;
    let key = suite
        .cf2(&sub, &suite, &HOST_KEY, b"subkeyarmor", b"ticketarmor")
        .unwrap();
    let body = to_vec(&req.0.req_body.0).unwrap();
    let checksum = AES.cipher().checksum_type().hasher().checksum(&key, 50, &body).unwrap();
    assert_eq!(fast.0.req_checksum.0.checksum.0.0, checksum);
    let inner: KrbFastReq = from_bytes(
        &AES.cipher()
            .decrypt(&key, 51, &fast.0.enc_fast_req.0.cipher.0.0)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(to_vec(&inner.req_body.0).unwrap(), body);
    (key, inner)
}

// oracle: spec RFC 6113 §5.4.4 and the client's required integrity policy.
#[test]
fn credssp_starts_with_armored_as_and_rejects_unarmored_errors() {
    let mut client = client();
    let mut generator = client.process(TsRequest::default());
    let GeneratorState::Suspended(network) = generator.start() else {
        panic!("expected an armored KKDCP request");
    };
    let (_, inner) = read_as(&request(network));
    assert_eq!(
        inner.req_body.0.cname.0.unwrap().0.name_string.0.0[0].0.as_utf8(),
        "alice@HOME.EXAMPLE"
    );
    let error = preauth_error(None);
    let GeneratorState::Completed(Err(err)) = generator.resume(Ok(proxy(&error))) else {
        panic!("an unarmored error must not trigger pre-authentication or NTLM");
    };
    assert!(err.description.contains("unarmored KDC error"));
}

// oracle: spec RFC 6113 §5.4.3, local policy requiring PA-FX-FAST-REPLY.
#[test]
fn rejects_as_success_when_fast_is_stripped() {
    let mut client = client();
    let mut generator = client.process(TsRequest::default());
    let GeneratorState::Suspended(first) = generator.start() else {
        panic!("missing first AS request");
    };
    let GeneratorState::Suspended(second) = generator.resume(Ok(preauth(request(first)))) else {
        panic!("missing encrypted challenge");
    };
    let wrapped: KdcProxyMessage = from_bytes(&as_reply(request(second), |_| {})).unwrap();
    let mut reply: AsRep = from_bytes(&wrapped.kerb_message.0.0[4..]).unwrap();
    reply.0.padata.0 = None;
    let GeneratorState::Completed(Err(err)) = generator.resume(Ok(proxy(&reply))) else {
        panic!("expected a terminal unarmored reply error");
    };
    assert!(err.description.contains("unarmored KDC reply"));
}

fn proxy(message: &impl serde::Serialize) -> Vec<u8> {
    to_vec(&KdcProxyMessage {
        kerb_message: OctetStringAsn1(serialize_message(message).unwrap()).into(),
        target_domain: None.into(),
        dclocator_hint: None.into(),
    })
    .unwrap()
}

fn encrypted(key: &[u8], usage: i32, data: &impl serde::Serialize) -> EncryptedData {
    EncryptedData {
        etype: IntegerAsn1(vec![18]).into(),
        kvno: None.into(),
        cipher: OctetStringAsn1(AES.cipher().encrypt(key, usage, &to_vec(data).unwrap()).unwrap()).into(),
    }
}

fn seal(key: &[u8], response: &KrbFastResponse) -> Asn1SequenceOf<PaData> {
    let reply = PaFxFastReply::from(KrbFastArmoredRep {
        enc_fast_rep: encrypted(key, 52, response).into(),
    });
    Asn1SequenceOf(vec![PaData {
        padata_type: IntegerAsn1(vec![0, 136]).into(),
        padata_data: OctetStringAsn1(to_vec(&reply).unwrap()).into(),
    }])
}

fn method(kind: u8, bytes: Vec<u8>) -> FastPa {
    FastPa {
        padata_type: IntegerAsn1(vec![0, kind]).into(),
        padata_data: OctetStringAsn1(bytes).into(),
    }
}

fn preauth(request: AsReq) -> Vec<u8> {
    let (key, _) = read_as(&request);
    let methods = vec![
        method(137, to_vec(&preauth_error(None)).unwrap()),
        method(133, vec![5, 4, 3]),
        inner_pa(hint(Some(Some("test salt"))).0.remove(0)),
    ];
    let response = KrbFastResponse {
        padata: Asn1SequenceOf(methods).into(),
        strengthen_key: None.into(),
        finished: None.into(),
        nonce: request.0.req_body.0.nonce.0.into(),
    };
    let mut outer = preauth_error(Some(seal(&key, &response)));
    // oracle: spec RFC 6113 section 5.4.4, the unprotected outer policy error must be ignored.
    outer.0.error_code.0 = 12;
    proxy(&outer)
}

struct Reply {
    rep: KdcRep,
    fast: KrbFastResponse,
}

// oracle: spec RFC 6113 sections 5.4.3 and 5.4.6, with independent key usages and labels on the KDC side.
fn issue(armor: &[u8], base: &[u8], nonce: IntegerAsn1, names: &[&str], usage: i32) -> Reply {
    let (template, old) = encrypted_tgs_rep_with_key(nonce.0.clone(), REALM, names, names, REALM, &AES);
    let mut rep = template.0;
    let plain = AES
        .cipher()
        .decrypt(old.expose_secret(), 8, &rep.enc_part.0.cipher.0.0)
        .unwrap();
    let key = SUITE
        .cf2(&[0x61; 32], &SUITE, base, b"strengthenkey", b"replykey")
        .unwrap();
    rep.enc_part.0.cipher.0.0 = AES.cipher().encrypt(&key, usage, &plain).unwrap();
    let checksum = AES
        .cipher()
        .checksum_type()
        .hasher()
        .checksum(armor, 53, &to_vec(&rep.ticket.0).unwrap())
        .unwrap();
    let finished = KrbFastFinished {
        timestamp: KerberosTime::from(GeneralizedTime::from(OffsetDateTime::UNIX_EPOCH)).into(),
        usec: IntegerAsn1(vec![1]).into(),
        crealm: rep.crealm.0.clone().into(),
        cname: from_bytes::<picky_krb_fast::data_types::PrincipalName>(&to_vec(&rep.cname.0).unwrap())
            .unwrap()
            .into(),
        ticket_checksum: Checksum {
            cksumtype: IntegerAsn1(vec![16]).into(),
            checksum: OctetStringAsn1(checksum).into(),
        }
        .into(),
    };
    let fast = KrbFastResponse {
        padata: Asn1SequenceOf(Vec::new()).into(),
        strengthen_key: Some(
            EncryptionKey {
                key_type: IntegerAsn1(vec![18]).into(),
                key_value: OctetStringAsn1(vec![0x61; 32]).into(),
            }
            .into(),
        )
        .into(),
        finished: Some(finished.into()).into(),
        nonce: nonce.into(),
    };
    Reply { rep, fast }
}

fn as_reply(req: AsReq, mutate: fn(&mut KrbFastResponse)) -> Vec<u8> {
    let (armor, inner) = read_as(&req);
    let methods = &inner.padata.0.0;
    assert!(
        methods
            .iter()
            .any(|pa| pa.padata_type.0.0 == [0, 133] && pa.padata_data.0.0 == [5, 4, 3])
    );
    let challenge = methods.iter().find(|pa| pa.padata_type.0.0 == [0, 138]).unwrap();
    let enc: EncryptedData = from_bytes(&challenge.padata_data.0.0).unwrap();
    let base = AES
        .cipher()
        .generate_key_from_password(b"test password", b"test salt")
        .unwrap();
    let client = SUITE
        .cf2(&armor, &SUITE, &base, b"clientchallengearmor", b"challengelongterm")
        .unwrap();
    let _: PaEncTsEnc = from_bytes(&AES.cipher().decrypt(&client, 54, &enc.cipher.0.0).unwrap()).unwrap();
    let kdc = SUITE
        .cf2(&armor, &SUITE, &base, b"kdcchallengearmor", b"challengelongterm")
        .unwrap();
    let time = PaEncTsEnc {
        patimestamp: KerberosTime::from(GeneralizedTime::from(OffsetDateTime::UNIX_EPOCH)).into(),
        pausec: None.into(),
    };
    let mut issued = issue(&armor, &base, req.0.req_body.0.nonce.0, &["krbtgt", REALM], 3);
    issued.rep.msg_type.0 = IntegerAsn1(vec![11]);
    issued
        .fast
        .padata
        .0
        .0
        .push(method(138, to_vec(&encrypted(&kdc, 55, &time)).unwrap()));
    mutate(&mut issued.fast);
    issued.rep.padata.0 = Some(seal(&armor, &issued.fast).into());
    proxy(&AsRep::from(issued.rep))
}

fn tgs_reply(req: TgsReq, mutate: fn(&mut KrbFastResponse)) -> Vec<u8> {
    let methods = req.0.padata.0.unwrap().0.0;
    assert_eq!(methods.len(), 2);
    assert_eq!(methods[0].padata_type.0.0, [1]);
    assert_eq!(methods[1].padata_type.0.0, [0, 136]);
    let binding = &methods[0].padata_data.0.0;
    let ap: ApReq = from_bytes(binding).unwrap();
    let session = [0x3d; 32];
    let auth: Authenticator = from_bytes(
        &AES.cipher()
            .decrypt(&session, 7, &ap.0.authenticator.0.cipher.0.0)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(auth.0.cname.0.name_string.0.0[0].0.as_utf8(), "alice");
    assert_eq!(OffsetDateTime::try_from(auth.0.ctime.0.0).unwrap().year(), 1970);
    let subkey = auth.0.subkey.0.unwrap().0.key_value.0.0;
    let armor = SUITE
        .cf2(&subkey, &SUITE, &session, b"subkeyarmor", b"ticketarmor")
        .unwrap();
    let fast: PaFxFastRequest = from_bytes(&methods[1].padata_data.0.0).unwrap();
    assert!(fast.0.armor.0.is_none());
    let checksum = AES
        .cipher()
        .checksum_type()
        .hasher()
        .checksum(&armor, 50, binding)
        .unwrap();
    assert_eq!(fast.0.req_checksum.0.checksum.0.0, checksum);
    let inner: KrbFastReq = from_bytes(
        &AES.cipher()
            .decrypt(&armor, 51, &fast.0.enc_fast_req.0.cipher.0.0)
            .unwrap(),
    )
    .unwrap();
    assert!(inner.padata.0.0.iter().all(|pa| pa.padata_type.0.0 != [1]));
    assert_eq!(to_vec(&inner.req_body.0).unwrap(), to_vec(&req.0.req_body.0).unwrap());
    let mut issued = issue(
        &armor,
        &subkey,
        req.0.req_body.0.nonce.0,
        &["host", "server.example"],
        9,
    );
    mutate(&mut issued.fast);
    issued.rep.padata.0 = Some(seal(&armor, &issued.fast).into());
    proxy(&TgsRep::from(issued.rep))
}

fn exchange(change_as: fn(&mut KrbFastResponse), change_tgs: fn(&mut KrbFastResponse)) -> crate::Result<ClientState> {
    let mut client = client();
    let mut generator = client.process(TsRequest::default());
    let GeneratorState::Suspended(first) = generator.start() else {
        panic!("missing first AS request")
    };
    let GeneratorState::Suspended(second) = generator.resume(Ok(preauth(request(first)))) else {
        panic!("missing encrypted challenge")
    };
    let tgs = match generator.resume(Ok(as_reply(request(second), change_as))) {
        GeneratorState::Suspended(network) => network,
        GeneratorState::Completed(result) => return result,
    };
    let GeneratorState::Completed(result) = generator.resume(Ok(tgs_reply(request(tgs), change_tgs))) else {
        panic!("unexpected fourth KDC request");
    };
    result
}

// oracle: spec RFC 6113 §5.4.2, §5.4.3 and §5.4.6, RFC 4121 §4.1 and RFC 4120 §3.2.2.
#[test]
fn credssp_gets_a_service_token_after_two_armored_as_requests_and_implicit_tgs() {
    let ClientState::ReplyNeeded(reply) = exchange(|_| {}, |_| {}).unwrap() else {
        panic!("missing negotiation token")
    };
    let token: ApplicationTag0<GssApiNegInit> = from_bytes(&reply.nego_tokens.unwrap()).unwrap();
    let init = token.0.neg_token_init.0;
    let ap: ApReq = crate::kerberos::messages::decode_krb_message(&init.mech_token.0.unwrap().0.0, [1, 0]).unwrap();
    let service = &ap.0.ticket.0.0.sname.0.name_string.0.0;
    assert!(
        matches!(service.as_slice(), [name, host] if name.0.as_utf8() == "host" && host.0.as_utf8() == "server.example")
    );
    // oracle: mutant advertising NTLM even though fallback is disabled.
    for mech in &init.mech_types.0.unwrap().0.0 {
        let oid: String = (&mech.0).into();
        assert!(matches!(oid.as_str(), "1.2.840.113554.1.2.2" | "1.2.840.48018.1.2.2"));
    }
}

// oracle: spec RFC 6113 §5.4.3 and §5.4.6.
#[rstest]
#[case::missing_challenge(|r: &mut KrbFastResponse| r.padata.0.0.clear())]
#[case::corrupt_challenge(|r: &mut KrbFastResponse| *r.padata.0.0[0].padata_data.0.0.last_mut().unwrap() ^= 1)]
#[case::missing_strengthen_key(|r: &mut KrbFastResponse| r.strengthen_key.0 = None)]
#[case::missing_finished(|r: &mut KrbFastResponse| r.finished.0 = None)]
#[case::ticket_checksum(|r: &mut KrbFastResponse| r.finished.0.as_mut().unwrap().0.ticket_checksum.0.checksum.0.0[0] ^= 1)]
#[case::client_name(|r: &mut KrbFastResponse| r.finished.0.as_mut().unwrap().0.cname.0.name_string.0.0.clear())]
#[case::nonce(|r: &mut KrbFastResponse| *r.nonce.0.0.last_mut().unwrap() ^= 1)]
fn rejects_invalid_armored_as_replies(#[case] mutate: fn(&mut KrbFastResponse)) {
    assert!(exchange(mutate, |_| {}).is_err());
}

// oracle: spec RFC 6113 §5.4.3.
#[test]
fn rejects_tgs_without_strengthen_key() {
    let Err(error) = exchange(|_| {}, |r| r.strengthen_key.0 = None) else {
        panic!("accepted unstrengthened TGS")
    };
    assert!(error.description.contains("missing FAST strengthen-key"));
}
