use std::future::Future;
use std::io::{Error as IoError, ErrorKind};
use std::net::IpAddr;
use std::pin::Pin;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use url::{Host, Url};
use uuid::Uuid;

/// Callback that resolves a logical target RPC destination (for example `tcp://dc.example.com:135`)
/// into the actual connection URL (`tcp://`, `ws://`, or `wss://`), including any auth query parameters.
///
/// We need a callback because the dynamic RPC port is only learned after querying the Endpoint Mapper on port 135.
pub type ResolveDpapiConnectionUrlFn = dyn Fn(Url) -> Pin<Box<dyn Future<Output = std::io::Result<SecretString>>>>;

/// Default port for RPC communication.
pub const DEFAULT_RPC_PORT: u16 = 135;

/// Maximum length in bytes of a DPAPI connection URL accepted by native transports (`http::Uri` max is `u16::MAX - 1`).
pub const MAX_CONNECTION_URL_LEN: usize = 65_534;

const WSS_SCHEME: &str = "wss";
const WS_SCHEME: &str = "ws";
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

/// Validated DPAPI connection URL produced by [`ResolveDpapiConnectionUrlFn`].
pub enum ResolvedConnectionUrl {
    /// Direct or locally-forwarded TCP connection (`tcp://host:port`).
    Tcp(Url),

    /// Tunneled WebSocket connection (`ws://` or `wss://`).
    WebSocket {
        /// Full tunnel URL, which may carry an authentication token.
        url: SecretString,
        /// Copy stripped of credentials and query parameters for safe logging.
        redacted: String,
    },
}

impl ResolvedConnectionUrl {
    /// Converts this validated connection URL back into a [`SecretString`].
    pub fn into_secret_string(self) -> SecretString {
        match self {
            Self::Tcp(url) => SecretString::from(String::from(url)),
            Self::WebSocket { url, .. } => url,
        }
    }
}

/// Type that represents a function for obtaining the session token.
///
/// We need it because we don't know the destination address in advance.
///
/// Parameters:
/// * `Uuid` is the session id.
/// * `Url` is the destination of the proxied connection.
pub type GetSessionTokenFn = dyn Fn(Uuid, Url) -> Pin<Box<dyn Future<Output = std::io::Result<SecretString>>>>;

/// Target server connection options.
pub enum ConnectOptions {
    /// Regular TCP connection. Contains target RPC server address.
    Tcp(Url),

    /// Tunneled connection via Devolutions Gateway using a WebSocket.
    WsTunnel {
        /// Devolutions Gateway address.
        proxy: Url,
        /// Target RPC server address.
        destination: Url,
        /// Callback for obtaining proxy session token.
        get_session_token: Box<GetSessionTokenFn>,
    },
}

/// Proxy connection options.
pub struct ProxyOptions {
    /// Devolutions Gateway address.
    pub proxy: Url,
    /// Callback for obtaining proxy session token.
    pub get_session_token: Box<GetSessionTokenFn>,
}

/// Returns a [`ResolveDpapiConnectionUrlFn`] that connects directly to each RPC destination over TCP.
pub fn direct_tcp_resolver() -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(|destination: Url| Box::pin(async move { Ok(SecretString::from(destination.as_str())) }))
}

/// Validates that `raw` is a `tcp://`, `ws://`, or `wss://` DPAPI connection URL suitable for dialing verbatim.
///
/// Errors never include the raw URL so query tokens cannot leak into logs.
pub fn parse_connection_url(raw: SecretString) -> std::io::Result<ResolvedConnectionUrl> {
    let raw_str = raw.expose_secret();

    if raw_str.len() > MAX_CONNECTION_URL_LEN {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            format!("DPAPI connection URL exceeds maximum length of {MAX_CONNECTION_URL_LEN} bytes"),
        ));
    }

    // Reject whitespace, control characters, and non-ASCII bytes before `Url::parse` can silently strip or rewrite them,
    // ensuring the validated string matches what `http::Uri` / WebSocket clients accept verbatim.
    if raw_str.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "DPAPI connection URL contains whitespace, control, or non-ASCII characters",
        ));
    }

    if raw_str.starts_with("tcp://") {
        let url = Url::parse(raw_str)
            .map_err(|err| IoError::new(ErrorKind::InvalidData, format!("invalid TCP connection URL: {err}")))?;

        if url.scheme() != TCP_SCHEME || url.host().is_none() || url.port().is_none() {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                "TCP connection URL must include a host and port",
            ));
        }

        if !url.path().is_empty()
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(IoError::new(
                ErrorKind::InvalidData,
                "TCP connection URL must not contain credentials, path, query, or fragment",
            ));
        }

        return Ok(ResolvedConnectionUrl::Tcp(url));
    }

    let Some(rest) = raw_str.strip_prefix("ws://").or_else(|| raw_str.strip_prefix("wss://")) else {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "DPAPI connection URL must start with tcp://, ws://, or wss://",
        ));
    };

    // URL parsing normalizes extra slashes, but the WebSocket client uses the original authority.
    if rest.starts_with('/') || rest.contains('\\') {
        return Err(IoError::new(ErrorKind::InvalidData, "invalid WebSocket authority"));
    }

    let mut url = Url::parse(raw_str)
        .map_err(|err| IoError::new(ErrorKind::InvalidData, format!("invalid WS connection URL: {err}")))?;

    if !matches!(url.scheme(), WS_SCHEME | WSS_SCHEME) || url.host().is_none() {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            format!("unsupported WS connection URL scheme: {}", url.scheme()),
        ));
    }

    if url.fragment().is_some() {
        return Err(IoError::new(
            ErrorKind::InvalidData,
            "WS connection URL must not contain a fragment",
        ));
    }

    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);

    Ok(ResolvedConnectionUrl::WebSocket {
        url: raw,
        redacted: url.into(),
    })
}

impl ConnectOptions {
    /// Constructs a new [ConnectOptions] object.
    ///
    /// Parameters:
    /// * `destination` - target RPC server URL.
    /// * `proxy_options` - proxying options.
    ///
    /// Returns an error if the provided URLs are not valid.
    pub fn new(destination: &str, proxy_options: Option<ProxyOptions>) -> Result<Self> {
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

        if destination.scheme().is_empty() {
            destination.set_scheme(TCP_SCHEME).expect("TCP_SCHEME value is valid");
        }
        if destination.scheme() != TCP_SCHEME || destination.host().is_none() {
            return Err(Error::InvalidUrl("target server URL scheme or host is invalid"));
        }
        if destination.port().is_none() {
            destination
                .set_port(Some(DEFAULT_RPC_PORT))
                .map_err(|()| Error::InvalidUrl("target server URL cannot have a port"))?;
        }

        if let Some(ProxyOptions {
            proxy,
            get_session_token,
        }) = proxy_options
        {
            match (proxy.scheme(), destination.scheme()) {
                (WS_SCHEME | WSS_SCHEME, TCP_SCHEME) => (),
                _ => {
                    return Err(Error::InvalidUrl(
                        "WS proxy or target server URL scheme is invalid or unsupported",
                    ));
                }
            }

            Ok(ConnectOptions::WsTunnel {
                proxy,
                destination,
                get_session_token,
            })
        } else {
            if destination.scheme() != TCP_SCHEME {
                return Err(Error::InvalidUrl(
                    "WS proxy or target server URL scheme is invalid or unsupported",
                ));
            }

            Ok(ConnectOptions::Tcp(destination))
        }
    }

    /// Sets the new port for the destination RPC server.
    pub fn set_destination_port(&mut self, new_port: u16) {
        match self {
            Self::Tcp(addr) => addr.set_port(Some(new_port)),
            Self::WsTunnel {
                destination: tcp_addr, ..
            } => tcp_addr.set_port(Some(new_port)),
        }
        .expect("URL isn't `cannot-be-a-base`, so it should not fail");
    }
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret, SecretString};

    use super::{ConnectOptions, MAX_CONNECTION_URL_LEN, ResolvedConnectionUrl, parse_connection_url};

    #[test]
    fn parse_connection_url_accepts_tcp_ws_and_wss_and_redacts_secrets() {
        match parse_connection_url(SecretString::from("tcp://dc01.example.com:135")).expect("valid tcp URL") {
            ResolvedConnectionUrl::Tcp(url) => assert_eq!(url.as_str(), "tcp://dc01.example.com:135"),
            ResolvedConnectionUrl::WebSocket { .. } => panic!("expected TCP variant"),
        }

        match parse_connection_url(SecretString::from("tcp://127.0.0.1:50231")).expect("valid forwarded tcp URL") {
            ResolvedConnectionUrl::Tcp(url) => assert_eq!(url.as_str(), "tcp://127.0.0.1:50231"),
            ResolvedConnectionUrl::WebSocket { .. } => panic!("expected TCP variant"),
        }

        match parse_connection_url(SecretString::from("tcp://[::1]:50231")).expect("valid IPv6 tcp URL") {
            ResolvedConnectionUrl::Tcp(url) => assert_eq!(url.as_str(), "tcp://[::1]:50231"),
            ResolvedConnectionUrl::WebSocket { .. } => panic!("expected TCP variant"),
        }

        let wss = SecretString::from("wss://user:pass@gw.example.com:7171/jet/fwd/tcp/123?token=super-secret");
        match parse_connection_url(wss).expect("valid wss URL") {
            ResolvedConnectionUrl::WebSocket { url, redacted } => {
                assert_eq!(
                    url.expose_secret(),
                    "wss://user:pass@gw.example.com:7171/jet/fwd/tcp/123?token=super-secret"
                );
                assert_eq!(redacted, "wss://gw.example.com:7171/jet/fwd/tcp/123");
            }
            ResolvedConnectionUrl::Tcp(_) => panic!("expected WebSocket variant"),
        }

        let ws = SecretString::from("ws://[::1]:7171/jet/fwd/tcp/456?token=another-secret");
        match parse_connection_url(ws).expect("valid ws URL") {
            ResolvedConnectionUrl::WebSocket { redacted, .. } => {
                assert_eq!(redacted, "ws://[::1]:7171/jet/fwd/tcp/456");
            }
            ResolvedConnectionUrl::Tcp(_) => panic!("expected WebSocket variant"),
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

    #[test]
    fn connect_options_rejects_non_tcp_or_hostless_urls_without_panicking() {
        for bad in ["file:///etc/passwd", "http://dc.example.com", "tcp:///no-host"] {
            assert!(ConnectOptions::new(bad, None).is_err(), "expected error for {bad}");
        }
    }
}
