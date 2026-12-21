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
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
    use std::time::{Duration, Instant};

    use picky_krb::constants::error_codes::KRB_ERR_RESPONSE_TOO_BIG;
    use picky_krb::messages::KrbError;
    use url::Url;

    use super::{NetworkClient, NetworkProtocol};
    use crate::generator::NetworkRequest;
    use crate::{Error, ErrorKind, Result};

    // Per-KDC connection timeout. MIT krb5 defaults to 3s; Windows uses 5s.
    const KDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

    // Time for a whole request and its reply once connected, as the HTTP client has by default.
    const KDC_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

    // Largest reply of a KDC, without its length. MIT krb5 has the same limit.
    const MAX_KDC_REPLY_LEN: usize = 1024 * 1024;

    // What a KDC proxy may add around the reply of the KDC.
    const MAX_KDC_PROXY_OVERHEAD: usize = 1024;

    fn no_authority(error: impl std::fmt::Debug) -> Error {
        Error::new(ErrorKind::NoAuthenticatingAuthority, format!("{error:?}"))
    }

    fn kdc_addresses(url: &Url) -> Result<impl Iterator<Item = SocketAddr> + use<>> {
        (format!("{}:{}", url.host_str().unwrap_or_default(), url.port().unwrap_or(88)))
            .to_socket_addrs()
            .map_err(no_authority)
    }

    /// Returns the time that is left before `deadline`, or an error when there is none.
    fn remaining(deadline: Instant) -> io::Result<Duration> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }

        Ok(remaining)
    }

    /// A TCP stream on which everything has to be done before a deadline.
    struct DeadlineStream {
        stream: TcpStream,
        deadline: Instant,
    }

    impl Read for DeadlineStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stream.set_read_timeout(Some(remaining(self.deadline)?))?;
            self.stream.read(buf)
        }
    }

    impl Write for DeadlineStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(Some(remaining(self.deadline)?))?;
            self.stream.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    /// Sends a message with its length, and reads the reply with its length.
    fn exchange(stream: &mut (impl Read + Write), data: &[u8]) -> Result<Vec<u8>> {
        stream.write_all(data).map_err(no_authority)?;

        let mut len = [0; 4];
        stream.read_exact(&mut len).map_err(no_authority)?;

        let reply_len = usize::try_from(u32::from_be_bytes(len))?;
        if reply_len > MAX_KDC_REPLY_LEN {
            return Err(Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                format!("the KDC reply has {reply_len} bytes, more than the maximum of {MAX_KDC_REPLY_LEN}"),
            ));
        }

        let mut reply = vec![0; len.len() + reply_len];
        reply[..len.len()].copy_from_slice(&len);
        stream.read_exact(&mut reply[len.len()..]).map_err(no_authority)?;

        Ok(reply)
    }

    /// Reads the reply of a KDC proxy.
    fn read_proxy_reply(reader: impl Read) -> Result<Vec<u8>> {
        let max_len = MAX_KDC_REPLY_LEN + MAX_KDC_PROXY_OVERHEAD;
        let mut body = Vec::new();

        reader
            .take(u64::try_from(max_len)? + 1)
            .read_to_end(&mut body)
            .map_err(|_| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    "failed to read the KDC proxy response",
                )
            })?;

        if body.len() > max_len {
            return Err(Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                format!("the KDC Proxy reply has more than the maximum of {max_len} bytes"),
            ));
        }

        Ok(body)
    }

    /// Returns a UDP socket that exchanges datagrams with `addr` only.
    fn connect_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        let socket = match addr {
            SocketAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)),
        }?;
        socket.connect(addr)?;

        Ok(socket)
    }

    /// Whether the KDC answers that its reply does not fit in a datagram.
    fn is_response_too_big(reply: &[u8]) -> bool {
        picky_asn1_der::from_bytes::<KrbError>(reply)
            .is_ok_and(|error| error.0.error_code.0 == KRB_ERR_RESPONSE_TOO_BIG)
    }

    /// Exchanges datagrams with the KDC, then does it again over TCP when the reply is too large for a datagram, as
    /// [RFC 4120 7.2.1](https://www.rfc-editor.org/rfc/rfc4120#section-7.2.1) asks. Both are done before `deadline`.
    fn exchange_udp(socket: &UdpSocket, data: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        let timeout = remaining(deadline).map_err(no_authority)?.min(KDC_CONNECT_TIMEOUT);
        socket.set_read_timeout(Some(timeout)).map_err(no_authority)?;
        socket.send(data).map_err(no_authority)?;

        // No datagram is larger.
        let mut buf = vec![0; usize::from(u16::MAX)];
        let n = socket.recv(&mut buf).map_err(no_authority)?;
        let reply = &buf[..n];

        if is_response_too_big(reply) {
            // The same KDC, on the same port.
            let addr = socket.peer_addr().map_err(no_authority)?;
            debug!(%addr, "the KDC reply is too big for UDP, retrying over TCP");
            let timeout = remaining(deadline).map_err(no_authority)?.min(KDC_CONNECT_TIMEOUT);
            let stream = TcpStream::connect_timeout(&addr, timeout).map_err(no_authority)?;

            return exchange(&mut DeadlineStream { stream, deadline }, &with_len(data)?);
        }

        with_len(reply)
    }

    /// Returns the message with its length, as TCP carries it.
    fn with_len(message: &[u8]) -> Result<Vec<u8>> {
        let mut framed = Vec::with_capacity(4 + message.len());
        framed.extend_from_slice(&u32::try_from(message.len())?.to_be_bytes());
        framed.extend_from_slice(message);

        Ok(framed)
    }

    #[derive(Debug, Clone, Default)]
    pub struct ReqwestNetworkClient;

    impl ReqwestNetworkClient {
        fn send_tcp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let addrs = kdc_addresses(url)?;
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
                        last_err = no_authority(e);
                    }
                }
            }
            let stream = connected.ok_or(last_err)?;

            let deadline = Instant::now() + KDC_EXCHANGE_TIMEOUT;
            exchange(&mut DeadlineStream { stream, deadline }, data)
        }

        fn send_udp(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            let mut last_err = Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                "no KDC addresses to send to".to_owned(),
            );
            let mut connected = None;
            for addr in kdc_addresses(url)? {
                match connect_udp(addr) {
                    Ok(socket) => {
                        connected = Some(socket);
                        break;
                    }
                    Err(e) => last_err = no_authority(e),
                }
            }
            let socket = connected.ok_or(last_err)?;

            exchange_udp(&socket, data, Instant::now() + KDC_EXCHANGE_TIMEOUT)
        }

        fn send_http(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            crate::rustls::install_default_crypto_provider_if_necessary().map_err(|()| {
                Error::new(
                    ErrorKind::SecurityPackageNotFound,
                    "failed to install the default crypto provider for TLS",
                )
            })?;

            let client = crate::rustls::load_native_certs(reqwest::blocking::ClientBuilder::new())?
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| {
                    let mut msg = String::from("failed to build reqwest client: ");
                    crate::utils::write_error_chain(&mut msg, &e).expect("writing to a String is infallible");
                    Error::new(ErrorKind::NoAuthenticatingAuthority, msg)
                })?;

            let response = client.post(url.clone()).body(data.to_vec()).send().map_err(|err| {
                // The proxy URL can contain a token, so never include the underlying error in the message.
                let mut cause = String::new();
                crate::utils::write_error_chain(&mut cause, &err.without_url())
                    .expect("writing to a String is infallible");
                if cause.to_ascii_lowercase().contains("certificate") {
                    Error::new(ErrorKind::CertificateUnknown, "KDC proxy certificate validation failed")
                } else {
                    Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        "failed to send the KDC proxy request",
                    )
                }
            })?;

            let status = response.status();
            if !status.is_success() {
                return Err(Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("KDC proxy returned HTTP {status}"),
                ));
            }

            read_proxy_reply(response)
        }
    }

    impl NetworkClient for ReqwestNetworkClient {
        fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
            match request.protocol {
                NetworkProtocol::Tcp => self.send_tcp(&request.url, &request.data),
                NetworkProtocol::Udp => self.send_udp(&request.url, &request.data),
                NetworkProtocol::Http | NetworkProtocol::Https => self.send_http(&request.url, &request.data),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io::Cursor;
        use std::net::TcpListener;
        use std::thread;

        use picky_asn1::date::GeneralizedTime;
        use picky_asn1::restricted_string::IA5String;
        use picky_asn1::wrapper::{
            Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag4, ExplicitContextTag5,
            ExplicitContextTag6, ExplicitContextTag9, ExplicitContextTag10, IntegerAsn1, Optional,
        };
        use picky_krb::constants::error_codes::KDC_ERR_PREAUTH_REQUIRED;
        use picky_krb::data_types::{KerberosStringAsn1, KerberosTime, Microseconds, PrincipalName};
        use picky_krb::messages::KrbErrorInner;
        use time::OffsetDateTime;

        use super::*;

        /// Takes a few bytes of each write, and gives its reply.
        struct Peer {
            request: Vec<u8>,
            reply: Cursor<Vec<u8>>,
        }

        impl Peer {
            fn new(reply: Vec<u8>) -> Self {
                Self {
                    request: Vec::new(),
                    reply: Cursor::new(reply),
                }
            }
        }

        impl Read for Peer {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reply.read(buf)
            }
        }

        impl Write for Peer {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let len = buf.len().min(3);
                self.request.extend_from_slice(&buf[..len]);
                Ok(len)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        fn framed(len: usize) -> Vec<u8> {
            let mut reply = u32::try_from(len).unwrap().to_be_bytes().to_vec();
            reply.resize(4 + len, 7);
            reply
        }

        #[test]
        fn the_whole_request_is_sent() {
            let mut peer = Peer::new(framed(5));

            assert_eq!(exchange(&mut peer, b"a longer request").unwrap(), framed(5));
            assert_eq!(peer.request, b"a longer request");
        }

        #[test]
        fn replies_have_a_maximum_size() {
            let largest = framed(MAX_KDC_REPLY_LEN);
            assert_eq!(exchange(&mut Peer::new(largest.clone()), b"").unwrap(), largest);

            let error = exchange(&mut Peer::new(framed(MAX_KDC_REPLY_LEN + 1)), b"").unwrap_err();
            assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
            assert!(error.description.contains("maximum"));
        }

        #[test]
        fn proxy_replies_have_a_maximum_size() {
            let max_len = MAX_KDC_REPLY_LEN + MAX_KDC_PROXY_OVERHEAD;
            assert_eq!(read_proxy_reply(&vec![7; max_len][..]).unwrap().len(), max_len);

            let error = read_proxy_reply(io::repeat(7)).unwrap_err();
            assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
        }

        #[test]
        fn the_deadline_covers_the_whole_exchange() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut kdc, _) = listener.accept().unwrap();
            // Every byte arrives in time, but never the last one.
            thread::spawn(move || {
                let mut bytes = 1000_u32.to_be_bytes().into_iter().chain(std::iter::repeat(7));
                while kdc.write_all(&[bytes.next().unwrap()]).is_ok() {
                    thread::sleep(Duration::from_millis(50));
                }
            });

            let deadline = Instant::now() + Duration::from_millis(300);
            let mut stream = DeadlineStream { stream, deadline };
            let error = exchange(&mut stream, b"request").unwrap_err();
            assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
        }

        fn krb_error(error_code: u32) -> Vec<u8> {
            let string = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());
            picky_asn1_der::to_vec(&KrbError::from(KrbErrorInner {
                pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
                msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![30])),
                ctime: Optional::from(None),
                cusec: Optional::from(None),
                stime: ExplicitContextTag4::from(KerberosTime::from(GeneralizedTime::from(OffsetDateTime::now_utc()))),
                susec: ExplicitContextTag5::from(Microseconds::from(vec![0])),
                error_code: ExplicitContextTag6::from(error_code),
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
                e_data: Optional::from(None),
            }))
            .unwrap()
        }

        /// A KDC on one port for both transports.
        fn bind_kdc() -> (UdpSocket, TcpListener) {
            // The port that UDP gets may be taken for TCP.
            for _ in 0..50 {
                let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()) {
                    return (udp, tcp);
                }
            }
            panic!("no port is free for both UDP and TCP");
        }

        /// Answers one datagram after `delay`, and returns it.
        fn answer_datagram(kdc: &UdpSocket, reply: &[u8], delay: Duration) -> Vec<u8> {
            let mut request = [0; 64];
            let (len, client) = kdc.recv_from(&mut request).unwrap();
            thread::sleep(delay);
            kdc.send_to(reply, client).unwrap();
            request[..len].to_vec()
        }

        #[test]
        fn a_reply_too_big_for_udp_is_asked_for_over_tcp() {
            let (udp, tcp) = bind_kdc();
            let url = Url::parse(&format!("udp://{}", udp.local_addr().unwrap())).unwrap();
            // Larger than any datagram.
            let large = framed(100_000);
            let reply = large.clone();
            let server = thread::spawn(move || {
                let datagram = answer_datagram(&udp, &krb_error(KRB_ERR_RESPONSE_TOO_BIG), Duration::ZERO);
                let (mut stream, _) = tcp.accept().unwrap();
                let mut request = [0; 11];
                stream.read_exact(&mut request).unwrap();
                stream.write_all(&reply).unwrap();
                (datagram, request)
            });

            assert_eq!(ReqwestNetworkClient.send_udp(&url, b"request").unwrap(), large);
            let (datagram, request) = server.join().unwrap();
            assert_eq!(datagram, b"request");
            assert_eq!(&request, b"\0\0\0\x07request");
        }

        #[test]
        fn other_errors_are_not_asked_for_over_tcp() {
            let (udp, tcp) = bind_kdc();
            let url = Url::parse(&format!("udp://{}", udp.local_addr().unwrap())).unwrap();
            let error = krb_error(KDC_ERR_PREAUTH_REQUIRED);
            let reply = error.clone();
            let server = thread::spawn(move || answer_datagram(&udp, &reply, Duration::ZERO));

            assert_eq!(
                ReqwestNetworkClient.send_udp(&url, b"request").unwrap(),
                with_len(&error).unwrap()
            );
            server.join().unwrap();
            tcp.set_nonblocking(true).unwrap();
            assert_eq!(tcp.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }

        #[test]
        fn one_deadline_covers_udp_and_tcp() {
            const TIMEOUT: Duration = Duration::from_millis(1500);
            const DELAY: Duration = Duration::from_millis(1000);

            let (udp, tcp) = bind_kdc();
            let socket = connect_udp(udp.local_addr().unwrap()).unwrap();
            // Each reply comes in less than the timeout, but not both.
            let server = thread::spawn(move || {
                answer_datagram(&udp, &krb_error(KRB_ERR_RESPONSE_TOO_BIG), DELAY);
                let (mut stream, _) = tcp.accept().unwrap();
                thread::sleep(DELAY);
                // The client may have closed the connection.
                let _ = stream.write_all(&framed(5));
            });

            let error = exchange_udp(&socket, b"request", Instant::now() + TIMEOUT).unwrap_err();
            assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
            server.join().unwrap();
        }

        #[test]
        fn datagrams_reach_every_kind_of_address() {
            for ip in [Ipv4Addr::LOCALHOST.into(), std::net::IpAddr::from(Ipv6Addr::LOCALHOST)] {
                // Not every machine has IPv6.
                let Ok(kdc) = UdpSocket::bind((ip, 0)) else { continue };
                let url = Url::parse(&format!("udp://{}", kdc.local_addr().unwrap())).unwrap();
                let server = thread::spawn(move || {
                    let mut request = [0; 16];
                    let (len, client) = kdc.recv_from(&mut request).unwrap();
                    kdc.send_to(b"reply", client).unwrap();
                    request[..len].to_vec()
                });

                let reply = ReqwestNetworkClient.send_udp(&url, b"request").unwrap();
                assert_eq!(reply, b"\0\0\0\x05reply");
                assert_eq!(server.join().unwrap(), b"request");
            }
        }
    }

    #[cfg(all(test, not(miri)))]
    mod proxy_status_tests {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        use super::{ErrorKind, NetworkClient, NetworkProtocol, NetworkRequest, ReqwestNetworkClient, Url};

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
                let error = ReqwestNetworkClient.send(&request).unwrap_err();
                assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
                assert!(error.description.contains(&format!("HTTP {status}")));
                assert!(!error.description.contains("private-"));
                server.join().unwrap();
            }
        }
    }
}
