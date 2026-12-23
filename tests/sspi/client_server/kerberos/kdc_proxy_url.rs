//! The URL of a KDC proxy can hold a credential, so nothing prints more than its scheme, host and port.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread;

use sspi::credssp::SspiContext;
use sspi::generator::NetworkRequest;
use sspi::log_capture::LogCapture;
use sspi::network_client::NetworkClient;
use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use sspi::{
    BufferType, ClientRequestFlags, CredentialsBuffers, DataRepresentation, Error, ErrorKind, KdcResolution, Kerberos,
    KerberosConfig, Result, SecurityBuffer, Sspi as _, SspiImpl as _,
};
use url::Url;

use super::init_krb_environment;
use super::kdc::CLIENT_COMPUTER_NAME;

const TOKEN: &str = "made-up-kdc-proxy-token";

/// Logs the requests, as a network client of an application may do.
struct LoggingNetworkClient;

impl NetworkClient for LoggingNetworkClient {
    fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
        tracing::trace!(?request, "Sending");
        ReqwestNetworkClient.send(request)
    }
}

/// Answers one HTTP request, or closes its port when there is no answer to give.
fn start_proxy(response: Option<&'static str>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();

    if let Some(response) = response {
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 4096];
            // The body of the request comes after its headers, and an unread one would reset the connection.
            loop {
                let len = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..len]);
                let headers_len = request.windows(4).position(|window| window == b"\r\n\r\n");
                if len == 0 || headers_len.is_some_and(|len| request.len() >= len + 4 + body_len(&request[..len])) {
                    break;
                }
            }
            stream.write_all(response.as_bytes()).unwrap();
        });
    }

    addr
}

fn body_len(headers: &[u8]) -> usize {
    std::str::from_utf8(headers)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap())
}

fn authenticate(client: &mut SspiContext) -> Error {
    let environment = init_krb_environment();
    let mut credentials = Some(CredentialsBuffers::try_from(environment.credentials).unwrap());
    let mut input = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let mut builder = client
        .initialize_security_context()
        .with_credentials_handle(&mut credentials)
        .with_context_requirements(ClientRequestFlags::MUTUAL_AUTH)
        .with_target_data_representation(DataRepresentation::Native)
        .with_target_name(&environment.target_name)
        .with_input(&mut input)
        .with_output(&mut output);

    client
        .initialize_security_context_impl(&mut builder)
        .unwrap()
        .resolve_with_client(&LoggingNetworkClient)
        .expect_err("the proxy gives no reply of a KDC")
}

// oracle: the token is only in the URL that the test configures
#[test]
fn kdc_proxy_token_is_not_logged_or_reported() {
    for response in [
        None,
        Some("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        Some("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\ncut"),
    ] {
        let addr = start_proxy(response);
        let url = Url::parse(&format!(
            "http://user:{TOKEN}@{addr}/KdcProxy/{TOKEN}?token={TOKEN}#{TOKEN}"
        ))
        .unwrap();
        let config = KerberosConfig::new(KdcResolution::KdcUrl(Some(url.clone())), CLIENT_COMPUTER_NAME.into());
        let mut client = SspiContext::Kerberos(Kerberos::new_client_from_config(config.clone()).unwrap());

        let capture = LogCapture::start(tracing::Level::TRACE);
        LogCapture::record_secret("KDC proxy token", TOKEN.as_bytes());

        let error = authenticate(&mut client);
        assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);

        let SspiContext::Kerberos(kerberos) = &client else {
            unreachable!("the context is a Kerberos one");
        };
        assert_eq!(kerberos.get_kdc().unwrap().1, url);

        for printed in [
            error.to_string(),
            format!("{error:?}"),
            format!("{config:?}"),
            format!("{client:?}"),
        ] {
            assert!(!printed.contains(TOKEN), "{printed}");
        }

        // The host is still there to tell which KDC failed.
        assert!(capture.output().contains(&format!("kdc=http://{addr}")));
        capture.assert_no_secrets();
    }
}
