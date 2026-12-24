use picky::oids;
use picky_krb::gss_api::MechType;

use super::{Negotiate, NegotiateConfig, NegotiateState, NegotiatedProtocol};
use crate::ntlm::NtlmConfig;
use crate::{ErrorKind, KerberosConfig};

const COMPUTER_NAME: &str = "DESKTOP-3D83IAN.example.com";

fn client(protocol_config: NegotiateProtocolConfig, package_list: Option<&str>) -> Negotiate {
    let config = match protocol_config {
        NegotiateProtocolConfig::Kerberos => NegotiateConfig::new(
            Box::new(KerberosConfig::new(
                crate::KdcResolution::KdcUrl(None),
                COMPUTER_NAME.to_owned(),
            )),
            package_list.map(str::to_owned),
            COMPUTER_NAME.to_owned(),
        ),
        NegotiateProtocolConfig::Ntlm => NegotiateConfig::new(
            Box::new(NtlmConfig::new(COMPUTER_NAME.to_owned())),
            package_list.map(str::to_owned),
            COMPUTER_NAME.to_owned(),
        ),
    };

    Negotiate::new_client(config).unwrap()
}

#[derive(Clone, Copy)]
enum NegotiateProtocolConfig {
    Kerberos,
    Ntlm,
}

fn remote_guard_client(protocol_config: NegotiateProtocolConfig) -> Negotiate {
    let mut negotiate = client(protocol_config, Some("kerberos,ntlm"));
    negotiate.enable_remote_guard().unwrap();
    negotiate
}

fn ntlm_mech() -> MechType {
    MechType::from(oids::ntlm_ssp())
}

#[test]
fn remote_guard_restricts_the_client_to_kerberos() {
    for protocol_config in [NegotiateProtocolConfig::Kerberos, NegotiateProtocolConfig::Ntlm] {
        let mut negotiate = remote_guard_client(protocol_config);

        assert!(negotiate.is_remote_guard());
        assert!(matches!(&negotiate.protocol, NegotiatedProtocol::Kerberos(kerberos) if kerberos.is_remote_guard()));
        assert!(negotiate.package_list.kerberos);
        assert!(!negotiate.package_list.ntlm);
        assert!(!negotiate.package_list.pku2u);

        assert!(!negotiate.can_downgrade_ntlm());
        assert!(!negotiate.fallback_to_ntlm());
        negotiate.check_target_name_for_ntlm_downgrade("TERMSRV/192.168.1.2");
        assert!(negotiate.protocol.is_kerberos());

        // Enabling it twice is harmless.
        negotiate.enable_remote_guard().unwrap();
        assert!(negotiate.protocol.is_kerberos());
    }
}

#[test]
fn remote_guard_cannot_be_enabled_for_incompatible_contexts() {
    let mut server = Negotiate::new_server(
        NegotiateConfig::new(
            Box::new(NtlmConfig::new(COMPUTER_NAME.to_owned())),
            None,
            COMPUTER_NAME.to_owned(),
        ),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        server.enable_remote_guard().unwrap_err().error_type,
        ErrorKind::UnsupportedFunction
    );
    assert!(!server.is_remote_guard());

    let mut no_kerberos = client(NegotiateProtocolConfig::Ntlm, Some("ntlm,!kerberos"));
    assert_eq!(
        no_kerberos.enable_remote_guard().unwrap_err().error_type,
        ErrorKind::InvalidParameter
    );
    assert!(!no_kerberos.is_remote_guard());
    assert!(no_kerberos.package_list.ntlm);

    for state in [
        NegotiateState::InProgress,
        NegotiateState::VerifyMic,
        NegotiateState::Ok,
    ] {
        let mut started = client(NegotiateProtocolConfig::Kerberos, None);
        started.state = state;
        assert_eq!(
            started.enable_remote_guard().unwrap_err().error_type,
            ErrorKind::OutOfSequence
        );
        assert!(!started.is_remote_guard());
        assert!(started.package_list.ntlm);
    }
}

#[test]
fn remote_guard_rejects_server_selected_ntlm() {
    let mut negotiate = remote_guard_client(NegotiateProtocolConfig::Kerberos);
    negotiate.mech_types =
        picky_asn1_der::to_vec(&super::generators::generate_mech_type_list(true, false, false).unwrap()).unwrap();

    let error = negotiate
        .negotiate_protocol_by_mech_type(&ntlm_mech(), None)
        .unwrap_err();
    assert_eq!(error.error_type, ErrorKind::InvalidToken);
    assert!(negotiate.protocol.is_kerberos());
    assert!(negotiate.package_list.kerberos);

    for mech in [oids::ms_krb5(), oids::krb5()] {
        negotiate
            .negotiate_protocol_by_mech_type(&MechType::from(mech), None)
            .unwrap();
        assert!(matches!(&negotiate.protocol, NegotiatedProtocol::Kerberos(kerberos) if kerberos.is_remote_guard()));
    }
}

#[test]
fn ntlm_selection_is_unchanged_without_remote_guard() {
    let mut negotiate = client(NegotiateProtocolConfig::Kerberos, None);
    negotiate.mech_types =
        picky_asn1_der::to_vec(&super::generators::generate_mech_type_list(true, false, true).unwrap()).unwrap();
    assert!(negotiate.can_downgrade_ntlm());

    negotiate.negotiate_protocol_by_mech_type(&ntlm_mech(), None).unwrap();
    assert!(matches!(negotiate.protocol, NegotiatedProtocol::Ntlm(_)));
    assert!(!negotiate.package_list.kerberos);
    assert!(negotiate.mic_needed);

    // The MIC requirement of remote credential guard does not apply.
    negotiate.mic_verified = false;
    negotiate.check_remote_guard_mic().unwrap();
}

#[test]
fn remote_guard_requires_a_verified_mech_list_mic() {
    let mut negotiate = remote_guard_client(NegotiateProtocolConfig::Kerberos);

    assert_eq!(
        negotiate.check_remote_guard_mic().unwrap_err().error_type,
        ErrorKind::MessageAltered
    );

    // A missing MIC is not a verified MIC.
    negotiate.verify_mic_token(None).unwrap();
    assert_eq!(
        negotiate.check_remote_guard_mic().unwrap_err().error_type,
        ErrorKind::MessageAltered
    );

    negotiate.mic_verified = true;
    negotiate.check_remote_guard_mic().unwrap();
}

#[test]
fn remote_guard_session_requires_an_established_remote_guard_context() {
    let mut regular = client(NegotiateProtocolConfig::Kerberos, None);
    regular.state = NegotiateState::Ok;
    assert_eq!(
        regular.take_remote_guard_session().unwrap_err().error_type,
        ErrorKind::UnsupportedFunction
    );

    let mut negotiate = remote_guard_client(NegotiateProtocolConfig::Kerberos);
    for state in [
        NegotiateState::Initial,
        NegotiateState::InProgress,
        NegotiateState::VerifyMic,
    ] {
        negotiate.state = state;
        assert_eq!(
            negotiate.take_remote_guard_session().unwrap_err().error_type,
            ErrorKind::OutOfSequence
        );
    }

    // The Negotiate exchange finished, but the Kerberos context did not.
    negotiate.state = NegotiateState::Ok;
    assert_eq!(
        negotiate.take_remote_guard_session().unwrap_err().error_type,
        ErrorKind::OutOfSequence
    );
}

mod final_token_without_mech_list_mic {
    use picky_krb::gss_api::MechTypeList;

    use super::*;
    use crate::{
        AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials, CredentialsBuffers,
        DataRepresentation, Result, SecurityBuffer, SecurityStatus, Sspi as _, SspiImpl, Username,
    };

    /// `negTokenResp { negState: accept-completed }` without `mechListMIC`, as Windows ends an LDAP `GSS-SPNEGO`
    /// bind with NTLM over TLS.
    const ACCEPT_COMPLETED_WITHOUT_MIC: [u8; 9] = [0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00];

    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// An NTLM CHALLENGE message (MS-NLMP 2.2.1.2) for domain `LAB`, server `DC`.
    fn ntlm_challenge() -> Vec<u8> {
        let mut target_info = Vec::new();
        for (av_id, value) in [
            (2_u16, utf16("LAB")),
            (1, utf16("DC")),
            (4, utf16("lab.test")),
            (3, utf16("dc.lab.test")),
            (7, 133_000_000_000_000_000_u64.to_le_bytes().to_vec()),
            (0, Vec::new()),
        ] {
            target_info.extend_from_slice(&av_id.to_le_bytes());
            target_info.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
            target_info.extend_from_slice(&value);
        }

        let target_name = utf16("LAB");
        // UNICODE, REQUEST_TARGET, NTLM, ALWAYS_SIGN, TARGET_TYPE_DOMAIN, EXTENDED_SESSIONSECURITY, TARGET_INFO,
        // VERSION, 128, KEY_EXCH, 56.
        let flags: u32 = 0xe281_8205;
        let fields = |len: usize, offset: usize| {
            let len = u16::try_from(len).unwrap().to_le_bytes();
            [len.as_slice(), &len, &u32::try_from(offset).unwrap().to_le_bytes()].concat()
        };

        let mut message = b"NTLMSSP\0".to_vec();
        message.extend_from_slice(&2_u32.to_le_bytes());
        message.extend_from_slice(&fields(target_name.len(), 56));
        message.extend_from_slice(&flags.to_le_bytes());
        message.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]); // server challenge
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(&fields(target_info.len(), 56 + target_name.len()));
        message.extend_from_slice(&[10, 0, 0x7c, 0x4f, 0, 0, 0, 15]);
        message.extend_from_slice(&target_name);
        message.extend_from_slice(&target_info);
        message
    }

    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if let Ok(len) = u8::try_from(contents.len())
            && len < 0x80
        {
            out.push(len);
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
        }
        out.extend_from_slice(contents);
        out
    }

    /// `negTokenResp { negState: accept-incomplete, supportedMech: NTLMSSP, responseToken: CHALLENGE }` (RFC 4178).
    fn accept_incomplete_with_challenge() -> Vec<u8> {
        let ntlmssp_oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
        let mut fields = der(0xa0, &der(0x0a, &[1]));
        fields.extend(der(0xa1, &der(0x06, &ntlmssp_oid)));
        fields.extend(der(0xa2, &der(0x04, &ntlm_challenge())));
        der(0xa1, &der(0x30, &fields))
    }

    /// An NTLM-only client, with no integrity or confidentiality requested: TLS protects the messages.
    fn ntlm_client() -> (Negotiate, Option<CredentialsBuffers>) {
        let mut negotiate = client(NegotiateProtocolConfig::Ntlm, Some("ntlm"));
        let identity = AuthIdentity {
            username: Username::new("alice", Some("LAB")).unwrap(),
            password: "password".to_owned().into(),
        };
        let credentials = negotiate
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&Credentials::AuthIdentity(identity))
            .execute(&mut negotiate)
            .unwrap()
            .credentials_handle;

        (negotiate, credentials)
    }

    fn step(
        negotiate: &mut Negotiate,
        credentials: &mut Option<CredentialsBuffers>,
        server_token: Option<Vec<u8>>,
    ) -> Result<SecurityStatus> {
        step_to("ldap/dc.lab.test", negotiate, credentials, server_token)
    }

    fn step_to(
        target_name: &str,
        negotiate: &mut Negotiate,
        credentials: &mut Option<CredentialsBuffers>,
        server_token: Option<Vec<u8>>,
    ) -> Result<SecurityStatus> {
        let mut input: Vec<_> = server_token
            .map(|token| SecurityBuffer::new(token, BufferType::Token))
            .into_iter()
            .collect();
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let mut builder = negotiate
            .initialize_security_context()
            .with_credentials_handle(credentials)
            .with_context_requirements(ClientRequestFlags::MUTUAL_AUTH)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(target_name)
            .with_input(&mut input)
            .with_output(&mut output);

        SspiImpl::initialize_security_context_impl(negotiate, &mut builder)?
            .resolve_to_result()
            .map(|result| result.status)
    }

    #[test]
    fn completes_when_the_first_mechanism_was_selected() {
        let (mut negotiate, mut credentials) = ntlm_client();

        step(&mut negotiate, &mut credentials, None).unwrap();
        let status = step(
            &mut negotiate,
            &mut credentials,
            Some(accept_incomplete_with_challenge()),
        )
        .unwrap();
        assert_eq!(status, SecurityStatus::ContinueNeeded);
        let status = step(
            &mut negotiate,
            &mut credentials,
            Some(ACCEPT_COMPLETED_WITHOUT_MIC.to_vec()),
        )
        .unwrap();

        assert_eq!(status, SecurityStatus::Ok);
        assert!(matches!(negotiate.state, NegotiateState::Ok));
    }

    #[test]
    fn is_rejected_when_another_mechanism_was_preferred() {
        let (mut negotiate, mut credentials) = ntlm_client();

        step(&mut negotiate, &mut credentials, None).unwrap();
        // As if Kerberos had been offered first: the server's choice of NTLM then needs its mechListMIC.
        let offered = MechTypeList::from(vec![MechType::from(oids::ms_krb5()), ntlm_mech()]);
        negotiate.mech_types = picky_asn1_der::to_vec(&offered).unwrap();
        let status = step(
            &mut negotiate,
            &mut credentials,
            Some(accept_incomplete_with_challenge()),
        )
        .unwrap();
        assert_eq!(status, SecurityStatus::ContinueNeeded);
        let error = step(
            &mut negotiate,
            &mut credentials,
            Some(ACCEPT_COMPLETED_WITHOUT_MIC.to_vec()),
        )
        .unwrap_err();

        assert_eq!(error.error_type, ErrorKind::DowngradeDetected);
        assert!(!matches!(negotiate.state, NegotiateState::Ok));
    }

    #[test]
    fn refuses_target_name_with_null() {
        let (mut negotiate, mut credentials) = ntlm_client();

        let error = step_to("ldap/dc\0.lab.test", &mut negotiate, &mut credentials, None).unwrap_err();

        assert_eq!(error.error_type, ErrorKind::InvalidParameter);
    }
}

// oracle: mutant the name of the caller is not lost when Negotiate replaces NTLM
#[test]
fn kerberos_that_negotiate_creates_knows_the_kdc_host_name() {
    let kdc_host_name = Some("kdc.example.com".to_owned());
    let config = NegotiateConfig::new(
        Box::new(NtlmConfig::new("client".to_owned())),
        Some("kerberos,!ntlm".to_owned()),
        "client".to_owned(),
    )
    .with_kdc_host_name(kdc_host_name.clone());

    let negotiate = Negotiate::new_client(config).unwrap();

    let NegotiatedProtocol::Kerberos(kerberos) = negotiate.negotiated_protocol() else {
        panic!("expected Kerberos");
    };
    assert_eq!(kerberos.config().kdc_host_name, kdc_host_name);
}
