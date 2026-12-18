use std::future::Future;
use std::io::{Error as IoError, ErrorKind};
use std::net::IpAddr;
use std::pin::Pin;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use url::{Host, Url};

/// Callback that resolves a logical target RPC destination (for example `tcp://dc.example.com:135`)
/// into the actual connection URL (`tcp://`, `ws://`, or `wss://`), including any auth query parameters.
///
/// We need a callback because the dynamic RPC port is only learned after querying the Endpoint Mapper on port 135.
pub type ResolveDpapiConnectionUrlFn =
    dyn Fn(TcpEndpoint) -> Pin<Box<dyn Future<Output = std::io::Result<ResolvedConnectionUrl>>>>;

/// Default port for RPC communication.
pub const DEFAULT_RPC_PORT: u16 = 135;

/// Maximum length in bytes of a DPAPI connection URL accepted by native transports (`http::Uri` max is `u16::MAX - 1`).
pub const MAX_CONNECTION_URL_LEN: usize = 65_534;

const TCP_SCHEME: &str = "tcp";

/// An error returned while building [`ConnectOptions`].
#[derive(Debug, Error)]
pub enum Error {
    /// The RPC server (destination) URL is invalid.
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),

    /// Failed to parse URL.
    #[error(transparent)]
    UrlParse(#[from] url::ParseError),
}

pub(crate) type Result<T> = core::result::Result<T, Error>;

/// A TCP destination with an explicit host and port.
#[derive(Clone)]
pub struct TcpEndpoint(Url);

impl TcpEndpoint {
    /// Returns the validated destination without allowing its URL to be changed.
    pub fn as_url(&self) -> &Url {
        &self.0
    }
}

impl TryFrom<Url> for TcpEndpoint {
    type Error = Error;

    fn try_from(url: Url) -> Result<Self> {
        if url.scheme() != TCP_SCHEME || url.host().is_none() || url.port().is_none() {
            return Err(Error::InvalidUrl("expected a TCP host and port"));
        }
        if !url.path().is_empty()
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::InvalidUrl(
                "TCP endpoints cannot contain credentials, a path, query or fragment",
            ));
        }
        if url.as_str().len() > MAX_CONNECTION_URL_LEN {
            return Err(Error::InvalidUrl("TCP endpoint exceeds the connection URL limit"));
        }
        Ok(Self(url))
    }
}

/// The dial URL and its log-safe form are always derived together.
pub struct WebSocketEndpoint {
    url: SecretString,
    redacted: String,
}

impl WebSocketEndpoint {
    /// Returns the original URL, including authentication parameters.
    pub fn url(&self) -> &SecretString {
        &self.url
    }

    /// Returns the URL without user information or query parameters.
    pub fn redacted(&self) -> &str {
        &self.redacted
    }
}

/// Validated DPAPI connection URL produced by [`ResolveDpapiConnectionUrlFn`].
pub enum ResolvedConnectionUrl {
    /// Direct or locally forwarded TCP connection.
    Tcp(TcpEndpoint),
    /// WebSocket tunnel.
    WebSocket(WebSocketEndpoint),
}

impl ResolvedConnectionUrl {
    /// Checks a WebSocket URL assembled by a Rust caller.
    pub fn websocket(url: Url) -> std::io::Result<Self> {
        validate_websocket_uri(url.as_str())?;
        Ok(Self::from_websocket(SecretString::from(url.as_str()), url))
    }

    fn from_websocket(raw: SecretString, mut url: Url) -> Self {
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_query(None);
        Self::WebSocket(WebSocketEndpoint {
            url: raw,
            redacted: url.into(),
        })
    }
}

impl ExposeSecret<str> for ResolvedConnectionUrl {
    fn expose_secret(&self) -> &str {
        match self {
            Self::Tcp(endpoint) => endpoint.as_url().as_str(),
            Self::WebSocket(endpoint) => endpoint.url().expose_secret(),
        }
    }
}

/// Target server connection options.
pub struct ConnectOptions {
    destination: TcpEndpoint,
    resolve_dpapi_connection_url: Box<ResolveDpapiConnectionUrlFn>,
}

/// Returns a [`ResolveDpapiConnectionUrlFn`] that connects directly to each RPC destination over TCP.
pub fn direct_tcp_resolver() -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(|destination| Box::pin(std::future::ready(Ok(ResolvedConnectionUrl::Tcp(destination)))))
}

/// Validates that `raw` is a `tcp://`, `ws://`, or `wss://` DPAPI connection URL suitable for dialing verbatim.
///
/// Errors never include the raw URL so query tokens cannot leak into logs.
pub fn parse_connection_url(raw: SecretString) -> std::io::Result<ResolvedConnectionUrl> {
    let raw_str = raw.expose_secret();
    if raw_str.starts_with("tcp://") {
        check_url_text(raw_str).map_err(|err| IoError::new(ErrorKind::InvalidData, err))?;
        let url = Url::parse(raw_str).map_err(|err| IoError::new(ErrorKind::InvalidData, err))?;
        return TcpEndpoint::try_from(url)
            .map(ResolvedConnectionUrl::Tcp)
            .map_err(|err| IoError::new(ErrorKind::InvalidData, err));
    }

    let url = parse_websocket_url(raw_str)?;
    Ok(ResolvedConnectionUrl::from_websocket(raw, url))
}

/// Checks a WebSocket base URL before a caller appends a session path and query.
pub fn parse_websocket_url(raw: &str) -> std::io::Result<Url> {
    validate_websocket_uri(raw)?;
    Url::parse(raw).map_err(|err| IoError::new(ErrorKind::InvalidData, err))
}

fn check_url_text(raw_str: &str) -> Result<()> {
    if raw_str.len() > MAX_CONNECTION_URL_LEN {
        return Err(Error::InvalidUrl("DPAPI connection URL exceeds the length limit"));
    }

    // Reject whitespace, control characters, and non-ASCII bytes before `Url::parse` can silently strip or rewrite them,
    // ensuring the validated string matches what `http::Uri` / WebSocket clients accept verbatim.
    if raw_str.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Error::InvalidUrl(
            "DPAPI connection URL contains whitespace, control, or non-ASCII characters",
        ));
    }
    Ok(())
}

fn validate_websocket_uri(raw_str: &str) -> std::io::Result<()> {
    check_url_text(raw_str).map_err(|err| IoError::new(ErrorKind::InvalidData, err))?;
    if !raw_str.starts_with("ws://") && !raw_str.starts_with("wss://") {
        return Err(IoError::new(ErrorKind::InvalidData, "expected a ws:// or wss:// URL"));
    }

    // Tungstenite parses the original URI, not the normalized URL used for redaction.
    if raw_str.contains(['\\', '#']) || raw_str.parse::<http::Uri>().is_err() {
        return Err(IoError::new(ErrorKind::InvalidData, "invalid WebSocket URI"));
    }
    Ok(())
}

impl ConnectOptions {
    /// Constructs a new [ConnectOptions] object.
    ///
    /// Parameters:
    /// * `destination` - logical target RPC server address.
    /// * `resolve_dpapi_connection_url` - callback resolving each RPC destination to the actual `tcp://`, `ws://`, or `wss://` endpoint.
    ///
    /// Returns an error if the provided destination URL is not valid.
    pub fn new(destination: &str, resolve_dpapi_connection_url: Box<ResolveDpapiConnectionUrlFn>) -> Result<Self> {
        check_url_text(destination)?;
        let mut destination = Url::parse(&if destination.contains("://") {
            destination.to_owned()
        } else if let Ok(ip_attempt) = destination.parse::<IpAddr>() {
            // Ensure IPv6 addresses are wrapped with []
            let ip_str_valid = match ip_attempt {
                IpAddr::V4(ipv4_addr) => Host::Ipv4::<String>(ipv4_addr).to_string(),
                IpAddr::V6(ipv6_addr) => Host::Ipv6::<String>(ipv6_addr).to_string(),
            };
            format!("tcp://{ip_str_valid}")
        } else {
            format!("tcp://{destination}")
        })?;

        if destination.port().is_none() {
            destination
                .set_port(Some(DEFAULT_RPC_PORT))
                .map_err(|()| Error::InvalidUrl("target server URL cannot have a port"))?;
        }

        Ok(Self {
            destination: destination.try_into()?,
            resolve_dpapi_connection_url,
        })
    }

    /// Returns the logical target RPC server destination URL.
    pub fn destination(&self) -> &Url {
        self.destination.as_url()
    }

    /// Sets the new port for the logical destination RPC server.
    pub fn set_destination_port(&mut self, new_port: u16) -> Result<()> {
        let mut destination = self.destination.as_url().clone();
        destination
            .set_port(Some(new_port))
            .map_err(|()| Error::InvalidUrl("target server URL cannot have a port"))?;
        self.destination = destination.try_into()?;
        Ok(())
    }

    /// Resolves the current logical destination to a validated endpoint.
    pub async fn resolve_connection_url(&self) -> std::io::Result<ResolvedConnectionUrl> {
        (self.resolve_dpapi_connection_url)(self.destination.clone()).await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use secrecy::{ExposeSecret, SecretString};

    use super::{
        ConnectOptions, MAX_CONNECTION_URL_LEN, ResolvedConnectionUrl, direct_tcp_resolver, parse_connection_url,
    };

    // oracle: mutant the second RPC connection reuses the first endpoint or updates the forwarded host's port.
    #[test]
    fn port_change_resolves_the_new_logical_destination() {
        let destinations = Rc::new(RefCell::new(Vec::new()));
        let calls = Rc::clone(&destinations);
        let mut options = ConnectOptions::new(
            "dc.example.test",
            Box::new(move |destination| {
                calls.borrow_mut().push(destination.as_url().to_string());
                let port = 40000 + calls.borrow().len();
                Box::pin(std::future::ready(parse_connection_url(SecretString::from(format!(
                    "tcp://127.0.0.1:{port}"
                )))))
            }),
        )
        .unwrap();
        let resolve = |options: &ConnectOptions| {
            let mut future = std::pin::pin!(options.resolve_connection_url());
            let Poll::Ready(Ok(ResolvedConnectionUrl::Tcp(url))) =
                future.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("expected the synchronous resolver to return a TCP endpoint");
            };
            url
        };
        assert_eq!(resolve(&options).as_url().as_str(), "tcp://127.0.0.1:40001");
        options.set_destination_port(50123).unwrap();
        assert_eq!(resolve(&options).as_url().as_str(), "tcp://127.0.0.1:40002");
        assert_eq!(
            *destinations.borrow(),
            ["tcp://dc.example.test:135", "tcp://dc.example.test:50123"]
        );
    }

    #[test]
    fn parse_connection_url_accepts_tcp_ws_and_wss_and_redacts_secrets() {
        for raw in [
            "tcp://dc01.example.com:135",
            "tcp://127.0.0.1:50231",
            "tcp://[::1]:50231",
        ] {
            let ResolvedConnectionUrl::Tcp(endpoint) = parse_connection_url(SecretString::from(raw)).unwrap() else {
                panic!("expected TCP");
            };
            assert_eq!(endpoint.as_url().as_str(), raw);
        }

        let wss = SecretString::from("wss://user:pass@gw.example.com:7171/jet/fwd/tcp/123?token=super-secret");
        match parse_connection_url(wss).expect("valid wss URL") {
            ResolvedConnectionUrl::WebSocket(endpoint) => {
                assert_eq!(
                    endpoint.url().expose_secret(),
                    "wss://user:pass@gw.example.com:7171/jet/fwd/tcp/123?token=super-secret"
                );
                assert_eq!(endpoint.redacted(), "wss://gw.example.com:7171/jet/fwd/tcp/123");
            }
            ResolvedConnectionUrl::Tcp(_) => panic!("expected WebSocket variant"),
        }

        let ws = SecretString::from("ws://[::1]:7171/jet/fwd/tcp/456?token=another-secret");
        match parse_connection_url(ws).expect("valid ws URL") {
            ResolvedConnectionUrl::WebSocket(endpoint) => {
                assert_eq!(endpoint.redacted(), "ws://[::1]:7171/jet/fwd/tcp/456");
            }
            ResolvedConnectionUrl::Tcp(_) => panic!("expected WebSocket variant"),
        }
    }

    // oracle: mutant an already parsed URL skips the checks applied to a resolver's raw output.
    #[test]
    fn constructed_endpoints_cannot_skip_validation() {
        for bad in [
            "tcp://dc.example.test",
            "tcp://dc.example.test:135/path",
            "ws://gw.example.test:80",
        ] {
            assert!(super::TcpEndpoint::try_from(url::Url::parse(bad).unwrap()).is_err());
        }
        for bad in [
            "tcp://dc.example.test:135",
            "wss://gw.example.test/#fragment",
            "https://gw.example.test/",
        ] {
            assert!(ResolvedConnectionUrl::websocket(url::Url::parse(bad).unwrap()).is_err());
        }
    }

    #[test]
    fn parse_connection_url_rejects_invalid_inputs_without_leaking_token() {
        let oversized_prefix = "wss://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret";
        let oversized = format!(
            "{oversized_prefix}{}",
            "a".repeat(MAX_CONNECTION_URL_LEN + 1 - oversized_prefix.len())
        );

        for bad in [
            "https://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret",
            "http://gw.example.com:7171/?token=super-secret",
            "tcp://dc.example.com",
            "tcp://dc.example.com:135/extra",
            "tcp://dc.example.com:135?token=super-secret",
            "tcp://dc.example.com:135#frag",
            "tcp://user:super-secret@dc.example.com:135",
            "TCP://dc.example.com:135",
            " wss://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret",
            "wss://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret\n",
            "wss://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret#frag",
            "wss:gw.example.com:7171/jet/fwd/tcp/1?token=super-secret",
            "WSS://gw.example.com:7171/jet/fwd/tcp/1?token=super-secret",
            "not a url ?token=super-secret",
            &oversized,
        ] {
            let err = parse_connection_url(SecretString::from(bad))
                .err()
                .expect("must reject invalid connection URL");
            assert!(!err.to_string().contains("super-secret"));
        }
    }

    // oracle: mutant a malformed logical destination reaches a resolver that would replace it with a valid endpoint.
    #[test]
    fn connect_options_rejects_invalid_destinations_before_resolution() {
        for bad in [
            "file:///etc/passwd",
            "http://dc.example.com",
            "tcp:///no-host",
            "tcp://user@dc.example.com:135",
            "tcp://dc.exa\nmple.com:135",
            "dc.example.com:135/path",
            "dc.example.com:135?query",
        ] {
            assert!(
                ConnectOptions::new(bad, direct_tcp_resolver()).is_err(),
                "expected error for {bad}"
            );
        }
    }
}
