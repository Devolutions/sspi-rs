use secrecy::{SecretBox, SecretString};
use sspi::builders::{AcquireCredentialsHandle, WithoutCredentialUse};
use sspi::credssp::SspiContext;
use sspi::log_capture::LogCapture;
use sspi::ntlm::NtlmConfig;
use sspi::{
    AcquireCredentialsHandleResult, AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials,
    CredentialsBuffers, DataRepresentation, InitializeSecurityContextResult, Negotiate, NegotiateConfig,
    SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi, Username, Utf16Password,
};

use crate::client_server::{
    NT_HASH_OF_RANDOM_PASSWORD, TARGET_NAME, random_password, test_encryption, test_rpc_request_encryption,
    test_stream_buffer_encryption,
};

const CLIENT_COMPUTER_NAME: &str = "DESKTOP-IHPPQ95.example.com";

fn run_spnego_ntlm(target_name: Option<&str>, username: &str, password: &str, mic_expected: bool) {
    run_spnego_ntlm_with(target_name, username, password, mic_expected, None);
}

/// `client_password` is the password of the client, if it is not `password`.
fn run_spnego_ntlm_with(
    target_name: Option<&str>,
    username: &str,
    password: &str,
    mic_expected: bool,
    client_password: Option<Utf16Password>,
) {
    let capture = LogCapture::start(tracing::Level::TRACE);
    if !password.is_empty() {
        LogCapture::record_secret("password", password.as_bytes());
    }

    let ntlm_config = NtlmConfig {
        client_computer_name: Some(CLIENT_COMPUTER_NAME.to_owned()),
    };
    let credentials = Credentials::AuthIdentity(AuthIdentity {
        username: Username::parse(username).unwrap(),
        password: SecretString::from(password),
    });

    let mut client = SspiContext::Negotiate(
        Negotiate::new_client(NegotiateConfig::new(
            Box::new(ntlm_config.clone()),
            Some(String::from("ntlm,!kerberos")),
            CLIENT_COMPUTER_NAME.into(),
        ))
        .unwrap(),
    );
    let mut server = SspiContext::Negotiate(
        Negotiate::new_server(
            NegotiateConfig::new(
                Box::new(ntlm_config),
                Some(String::from("ntlm,!kerberos")),
                "WIN-956CQOSSJTF.example.com".into(),
            ),
            vec![credentials.to_auth_identity().unwrap()],
        )
        .unwrap(),
    );

    let builder = AcquireCredentialsHandle::<'_, _, _, WithoutCredentialUse>::new();
    let AcquireCredentialsHandleResult {
        credentials_handle: mut client_credentials_handle,
        ..
    } = builder
        .with_auth_data(&credentials)
        .with_credential_use(CredentialUse::Outbound)
        .execute(&mut client)
        .unwrap();

    // As a caller gives a password that is not valid text.
    if let Some(password) = client_password {
        let identity = client_credentials_handle
            .as_mut()
            .and_then(CredentialsBuffers::as_mut_auth_identity);
        identity.unwrap().password = SecretBox::new(Box::new(password));
    }

    let builder = AcquireCredentialsHandle::<'_, _, _, WithoutCredentialUse>::new();
    let AcquireCredentialsHandleResult {
        credentials_handle: mut server_credentials_handle,
        ..
    } = builder
        .with_auth_data(&credentials)
        .with_credential_use(CredentialUse::Inbound)
        .execute(&mut server)
        .unwrap();

    let mut input_token = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let mut output_token = [SecurityBuffer::new(Vec::new(), BufferType::Token)];

    for _ in 0..4 {
        let mut builder = client
            .initialize_security_context()
            .with_credentials_handle(&mut client_credentials_handle)
            .with_context_requirements(
                ClientRequestFlags::MUTUAL_AUTH
                    | ClientRequestFlags::USE_SESSION_KEY
                    | ClientRequestFlags::INTEGRITY
                    | ClientRequestFlags::CONFIDENTIALITY,
            )
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input_token)
            .with_output(&mut output_token);
        builder.target_name = target_name;
        let InitializeSecurityContextResult { status, .. } =
            client.initialize_security_context_sync(&mut builder).unwrap();

        input_token[0].buffer.clear();

        if !output_token[0].buffer.is_empty() {
            let builder = server
                .accept_security_context()
                .with_credentials_handle(&mut server_credentials_handle)
                .with_context_requirements(ServerRequestFlags::empty())
                .with_target_data_representation(DataRepresentation::Native)
                .with_input(&mut output_token)
                .with_output(&mut input_token);
            server.accept_security_context_sync(builder).unwrap();

            output_token[0].buffer.clear();
        }

        if status == SecurityStatus::Ok {
            let negotiate_client = match &client {
                SspiContext::Negotiate(negotiate) => negotiate,
                _ => unreachable!(),
            };
            assert_eq!(negotiate_client.mic_needed(), mic_expected);

            let negotiate_server = match &server {
                SspiContext::Negotiate(negotiate) => negotiate,
                _ => unreachable!(),
            };
            assert_eq!(negotiate_server.mic_needed(), mic_expected);

            test_encryption(&mut client, &mut server);
            test_stream_buffer_encryption(&mut client, &mut server);
            test_rpc_request_encryption(&mut client, &mut server);

            capture.assert_no_secrets();
            return;
        }
    }

    panic!("SPNEGO authentication should not exceed 4 steps")
}

#[test]
fn spnego_ntlm_password_with_lone_surrogates() {
    run_spnego_ntlm_with(
        Some(TARGET_NAME),
        "service$",
        NT_HASH_OF_RANDOM_PASSWORD,
        true,
        Some(random_password()),
    );
}

#[test]
fn spnego_ntlm_client_server() {
    run_spnego_ntlm(Some(TARGET_NAME), "test_user@example.com", "test_password", true);
}

#[test]
fn spnego_ntlm_guest_logon() {
    run_spnego_ntlm(Some(TARGET_NAME), "/GUEST", "", false);
}

#[test]
fn spnego_ntlm_without_target_name() {
    run_spnego_ntlm(None, "test_user@example.com", "test_password", true);
}
