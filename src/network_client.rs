use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;

use crate::Result;
use crate::generator::NetworkRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkProtocol {
    Tcp,
    Udp,
    Http,
    Https,
}

impl NetworkProtocol {
    pub const ALL: &'static [Self] = &[Self::Tcp, Self::Udp, Self::Http, Self::Https];

    pub(crate) fn from_url_scheme(scheme: &str) -> Option<Self> {
        match scheme {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "http" => Some(Self::Http),
            "https" => Some(Self::Https),
            _ => None,
        }
    }
}

/// Represents an abstract asynchronous network client.
///
/// This trait is primarily used for implementing network clients for WASM target
/// and in other cases where a synchronous network client is not an option.
pub trait AsyncNetworkClient: Send + Sync {
    /// Send request to the server and return the response.
    ///
    /// URL scheme is guaranteed to be the same as specified by `protocol` argument.
    /// `sspi-rs` will call this method only if `NetworkClient::is_protocol_supported`
    /// returned true prior to the call, so unsupported `protocol` values could be marked as `unreachable!`.
    fn send<'a>(
        &'a mut self,
        network_request: &'a NetworkRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + 'a>>;
}

pub trait NetworkClient: Send + Sync {
    /// Send request to the server and return the response. URL scheme is guaranteed to be
    /// the same as specified by `protocol` argument. `sspi-rs` will call this method only if
    /// `NetworkClient::is_protocol_supported` returned true prior to the call, so unsupported
    /// `protocol` values could be marked as `unreachable!`.
    fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>>;
}

#[cfg(feature = "network_client")]
pub mod reqwest_network_client {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs, UdpSocket};
    use std::time::Duration;

    use byteorder::{BigEndian, ReadBytesExt};
    use url::Url;

    use super::{NetworkClient, NetworkProtocol};
    use crate::generator::NetworkRequest;
    use crate::{Error, ErrorKind, Result};

    // Per-KDC connection timeout. MIT krb5 defaults to 3s; Windows uses 5s.
    const KDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, Default)]
    pub struct ReqwestNetworkClient;

    impl ReqwestNetworkClient {
        fn send_tcp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let addr = format!("{}:{}", url.host_str().unwrap_or_default(), url.port().unwrap_or(88));
            let addrs = addr
                .to_socket_addrs()
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;
            let mut last_err = Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                "no KDC addresses to connect to".to_owned(),
            );
            let mut connected = None;
            for addr in addrs {
                debug!(%addr, "attempting KDC TCP connect");
                match TcpStream::connect_timeout(&addr, KDC_CONNECT_TIMEOUT) {
                    Ok(s) => {
                        debug!(%addr, "KDC TCP connect succeeded");
                        connected = Some(s);
                        break;
                    }
                    Err(e) => {
                        debug!(%addr, error = %e, "KDC TCP connect failed");
                        last_err = Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}"));
                    }
                }
            }
            let mut stream = connected.ok_or(last_err)?;

            stream
                .write(data)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            let len = stream
                .read_u32::<BigEndian>()
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            let frame_len = usize::try_from(len)?
                .checked_add(4)
                .ok_or_else(|| Error::new(ErrorKind::NoAuthenticatingAuthority, "KDC TCP response length overflow"))?;
            let mut buf = vec![0; frame_len];
            buf[0..4].copy_from_slice(&(len.to_be_bytes()));

            stream
                .read_exact(&mut buf[4..])
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            Ok(buf)
        }

        fn send_udp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let port =
                portpicker::pick_unused_port().ok_or_else(|| Error::new(ErrorKind::InternalError, "No free ports"))?;
            let udp_socket = UdpSocket::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
            udp_socket
                .set_read_timeout(Some(KDC_CONNECT_TIMEOUT))
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            let addr = format!("{}:{}", url.host_str().unwrap_or_default(), url.port().unwrap_or(88));
            udp_socket
                .send_to(data, addr)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            // 48 000 bytes: default maximum token len in Windows
            let mut buf = vec![0; 0xbb80];

            let n = udp_socket
                .recv(&mut buf)
                .map_err(|e| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{e:?}")))?;

            let mut reply_buf = Vec::with_capacity(n + 4);
            reply_buf.extend_from_slice(&(u32::try_from(n)?).to_be_bytes());
            reply_buf.extend_from_slice(&buf[0..n]);

            Ok(reply_buf)
        }

        /// A scoped KDC proxy must not redirect a request to a different endpoint.
        pub fn send_without_redirects(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
            match request.protocol {
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    self.send_http(&request.url, &request.data, reqwest::redirect::Policy::none())
                }
                NetworkProtocol::Tcp | NetworkProtocol::Udp => self.send(request),
            }
        }

        fn send_http(&self, url: &Url, data: &[u8], redirects: reqwest::redirect::Policy) -> Result<Vec<u8>> {
            crate::rustls::install_default_crypto_provider_if_necessary().map_err(|()| {
                Error::new(
                    ErrorKind::SecurityPackageNotFound,
                    "failed to install the default crypto provider for TLS",
                )
            })?;

            let client = crate::rustls::load_native_certs(reqwest::blocking::ClientBuilder::new())?
                .redirect(redirects)
                .build()
                .map_err(|e| {
                    let mut msg = String::from("failed to build reqwest client: ");
                    crate::utils::write_error_chain(&mut msg, &e).expect("writing to a String is infallible");
                    Error::new(ErrorKind::NoAuthenticatingAuthority, msg)
                })?;

            // The proxy URL may contain a token in its path, so report the stage and status without the URL.
            let response = client.post(url.clone()).body(data.to_vec()).send().map_err(|err| {
                let mut cause = std::error::Error::source(&err);
                while let Some(source) = cause {
                    if matches!(
                        source.downcast_ref::<rustls::Error>(),
                        Some(rustls::Error::InvalidCertificate(_))
                    ) {
                        return Error::new(ErrorKind::CertificateUnknown, "KDC proxy certificate validation failed");
                    }
                    cause = match source
                        .downcast_ref::<std::io::Error>()
                        .and_then(std::io::Error::get_ref)
                    {
                        Some(inner) => Some(inner),
                        None => source.source(),
                    };
                }
                let message = if err.is_timeout() {
                    "KDC proxy request timed out"
                } else if err.is_connect() {
                    "failed to connect to the KDC proxy"
                } else {
                    "failed to send the KDC proxy request"
                };
                Error::new(ErrorKind::NoAuthenticatingAuthority, message)
            })?;

            let status = response.status();
            if !status.is_success() {
                return Err(Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("KDC proxy returned HTTP {status}"),
                ));
            }

            let body = response.bytes().map_err(|_| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("failed to read the KDC proxy response (HTTP {status})"),
                )
            })?;

            // The type bytes::Bytes has a special From implementation for Vec<u8>.
            let body = Vec::from(body);

            Ok(body)
        }
    }

    impl NetworkClient for ReqwestNetworkClient {
        fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
            match request.protocol {
                NetworkProtocol::Tcp => self.send_tcp(&request.url, &request.data),
                NetworkProtocol::Udp => self.send_udp(&request.url, &request.data),
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    self.send_http(&request.url, &request.data, reqwest::redirect::Policy::default())
                }
            }
        }
    }

    #[cfg(all(test, not(miri)))]
    mod tests {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        use super::{ErrorKind, NetworkProtocol, NetworkRequest, ReqwestNetworkClient, Url};

        // oracle: mutant a redirect is followed or treated as a Kerberos reply, or a failure leaks the proxy URL.
        #[test]
        fn scoped_proxy_reports_http_status_without_redirecting_or_echoing_the_url() {
            for status in [302, 401, 403, 500] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                let url = Url::parse(&format!("http://{addr}/kdc/private-path?token=private-query")).unwrap();
                let server = std::thread::spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    drop(listener);
                    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    for line in BufReader::new(&stream).lines() {
                        if line.unwrap().is_empty() {
                            break;
                        }
                    }
                    write!(
                        stream,
                        "HTTP/1.1 {status} Test\r\nLocation: /redirect\r\nContent-Length: 0\r\n\r\n"
                    )
                    .unwrap();
                });
                let request = NetworkRequest {
                    protocol: NetworkProtocol::Http,
                    url,
                    data: Vec::new(),
                };
                let error = ReqwestNetworkClient.send_without_redirects(&request).unwrap_err();
                assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
                assert!(error.description.contains(&format!("HTTP {status}")));
                assert!(!error.description.contains("private-"));
                server.join().unwrap();
            }
        }
    }
}
