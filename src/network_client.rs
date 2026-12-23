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

    /// A TCP stream on which everything has to be done before a deadline.
    struct DeadlineStream {
        stream: TcpStream,
        deadline: Instant,
    }

    impl DeadlineStream {
        fn new(stream: TcpStream, timeout: Duration) -> Self {
            Self {
                stream,
                deadline: Instant::now() + timeout,
            }
        }

        fn remaining(&self) -> io::Result<Duration> {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }

            Ok(remaining)
        }
    }

    impl Read for DeadlineStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stream.set_read_timeout(Some(self.remaining()?))?;
            self.stream.read(buf)
        }
    }

    impl Write for DeadlineStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(Some(self.remaining()?))?;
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
            .map_err(|err| {
                Error::new(
                    ErrorKind::NoAuthenticatingAuthority,
                    format!("Unable to read the response data from the KDC Proxy: {err:?}"),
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

            exchange(&mut DeadlineStream::new(stream, KDC_EXCHANGE_TIMEOUT), data)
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
            let udp_socket = connected.ok_or(last_err)?;

            udp_socket
                .set_read_timeout(Some(KDC_CONNECT_TIMEOUT))
                .map_err(no_authority)?;
            udp_socket.send(data).map_err(no_authority)?;

            // No datagram is larger.
            let mut buf = vec![0; usize::from(u16::MAX)];
            let n = udp_socket.recv(&mut buf).map_err(no_authority)?;

            let mut reply_buf = Vec::with_capacity(n + 4);
            reply_buf.extend_from_slice(&(u32::try_from(n)?).to_be_bytes());
            reply_buf.extend_from_slice(&buf[0..n]);

            Ok(reply_buf)
        }

        fn send_http(&self, url: &Url, data: &[u8]) -> Result<Vec<u8>> {
            crate::rustls::install_default_crypto_provider_if_necessary().map_err(|()| {
                Error::new(
                    ErrorKind::SecurityPackageNotFound,
                    "failed to install the default crypto provider for TLS",
                )
            })?;

            let client = crate::rustls::load_native_certs(reqwest::blocking::ClientBuilder::new())?
                .build()
                .map_err(|e| {
                    let mut msg = String::from("failed to build reqwest client: ");
                    crate::utils::write_error_chain(&mut msg, &e).expect("writing to a String is infallible");
                    Error::new(ErrorKind::NoAuthenticatingAuthority, msg)
                })?;

            let response = client
                .post(url.clone())
                .body(data.to_vec())
                .send()
                .map_err(|err| match err {
                    err if err.to_string().to_lowercase().contains("certificate") => Error::new(
                        ErrorKind::CertificateUnknown,
                        format!("Invalid certificate data: {err:?}"),
                    ),
                    _ => Error::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        format!("Unable to send the data to the KDC Proxy: {err:?}"),
                    ),
                })?
                .error_for_status()
                .map_err(|err| Error::new(ErrorKind::NoAuthenticatingAuthority, format!("KDC Proxy: {err}")))?;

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

            let mut stream = DeadlineStream::new(stream, Duration::from_millis(300));
            let error = exchange(&mut stream, b"request").unwrap_err();
            assert_eq!(error.error_type, ErrorKind::NoAuthenticatingAuthority);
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
}
