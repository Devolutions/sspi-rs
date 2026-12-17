use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use secrecy::SecretString;
use thiserror::Error;
use url::{Host, Url};
use uuid::Uuid;

/// Type that represents a function for obtaining the session token.
///
/// We need it because we don't know the destination address in advance.
///
/// Parameters:
/// * `Uuid` is the session id.
/// * `Url` is the destination of the proxied connection.
pub type GetSessionTokenFn = dyn Fn(Uuid, Url) -> Pin<Box<dyn Future<Output = std::io::Result<SecretString>>>>;

/// Type that represents a function for obtaining a complete authenticated WebSocket tunnel URL
/// (`ws://` or `wss://`) for a target RPC destination (for example `tcp://dc01.example.com:135`).
///
/// Unlike [`GetSessionTokenFn`], the server chooses the session ID and full URL layout.
pub type GetTunnelUrlFn = dyn Fn(Url) -> Pin<Box<dyn Future<Output = std::io::Result<SecretString>>>>;

/// Default port for RPC communication.
pub const DEFAULT_RPC_PORT: u16 = 135;

const WSS_SCHEME: &str = "wss";
const WS_SCHEME: &str = "ws";
const TCP_SCHEME: &str = "tcp";

/// An error returned
#[derive(Debug, Error)]
pub enum Error {
    /// The RPC server (destination) or proxy URL is invalid.
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),

    /// Failed to parse URL.
    #[error(transparent)]
    UrlParse(#[from] url::ParseError),
}

pub(crate) type Result<T> = core::result::Result<T, Error>;

/// Parses and validates a WebSocket tunnel URL, requiring a `ws` or `wss` scheme.
pub fn parse_ws_tunnel_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    match url.scheme() {
        WS_SCHEME | WSS_SCHEME => Ok(url),
        _ => Err(Error::InvalidUrl("WebSocket tunnel URL scheme must be ws or wss")),
    }
}

/// Target server connection options.
pub enum ConnectOptions {
    /// Regular TCP connection. Contains target RPC server address.
    Tcp(Url),

    /// Tunneled connection via Devolutions Gateway using a base WebSocket URL and a client-chosen session ID.
    WsTunnel {
        /// Devolutions Gateway address.
        proxy: Url,
        /// Target RPC server address.
        destination: Url,
        /// Callback for obtaining proxy session token.
        get_session_token: Box<GetSessionTokenFn>,
    },

    /// Tunneled connection whose complete authenticated WebSocket URL is returned per destination by a callback.
    WsUrl {
        /// Target RPC server address passed to `get_tunnel_url`.
        destination: Url,
        /// Callback returning the full `ws://` or `wss://` tunnel URL.
        get_tunnel_url: Box<GetTunnelUrlFn>,
    },
}

/// Proxy connection options.
pub enum ProxyOptions {
    /// Devolutions Gateway base URL with a callback that mints a token for a client-chosen session ID.
    SessionToken {
        /// Devolutions Gateway address.
        proxy: Url,
        /// Callback for obtaining proxy session token.
        get_session_token: Box<GetSessionTokenFn>,
    },
    /// Callback that returns a complete authenticated `ws://` or `wss://` tunnel URL per destination.
    TunnelUrl {
        /// Callback returning the full `ws://` or `wss://` tunnel URL.
        get_tunnel_url: Box<GetTunnelUrlFn>,
    },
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
        if destination.port().is_none() {
            destination
                .set_port(Some(DEFAULT_RPC_PORT))
                .expect("URL isn't `cannot-be-a-base`, so it should not fail");
        }

        if destination.scheme() != TCP_SCHEME {
            return Err(Error::InvalidUrl(
                "WS proxy or target server URL scheme is invalid or unsupported",
            ));
        }

        match proxy_options {
            Some(ProxyOptions::SessionToken {
                proxy,
                get_session_token,
            }) => {
                if !matches!(proxy.scheme(), WS_SCHEME | WSS_SCHEME) {
                    return Err(Error::InvalidUrl(
                        "WS proxy or target server URL scheme is invalid or unsupported",
                    ));
                }

                Ok(ConnectOptions::WsTunnel {
                    proxy,
                    destination,
                    get_session_token,
                })
            }
            Some(ProxyOptions::TunnelUrl { get_tunnel_url }) => Ok(ConnectOptions::WsUrl {
                destination,
                get_tunnel_url,
            }),
            None => Ok(ConnectOptions::Tcp(destination)),
        }
    }

    /// Sets the new port for the destination RPC server.
    pub fn set_destination_port(&mut self, new_port: u16) {
        match self {
            Self::Tcp(addr) | Self::WsTunnel { destination: addr, .. } | Self::WsUrl { destination: addr, .. } => {
                addr.set_port(Some(new_port))
            }
        }
        .expect("URL isn't `cannot-be-a-base`, so it should not fail");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_url_proxy_options_build_ws_url_and_update_port() {
        let provider: Box<GetTunnelUrlFn> = Box::new(|_dest| {
            Box::pin(async { Ok(SecretString::from("wss://gw.example:7171/jet/fwd/tcp/id?token=t")) })
        });
        let mut opts = ConnectOptions::new(
            "dc01.example.com",
            Some(ProxyOptions::TunnelUrl {
                get_tunnel_url: provider,
            }),
        )
        .expect("valid destination");

        match &opts {
            ConnectOptions::WsUrl { destination, .. } => {
                assert_eq!(destination.as_str(), "tcp://dc01.example.com:135");
            }
            _ => panic!("expected ConnectOptions::WsUrl"),
        }

        opts.set_destination_port(50123);

        match &opts {
            ConnectOptions::WsUrl { destination, .. } => {
                assert_eq!(destination.as_str(), "tcp://dc01.example.com:50123");
            }
            _ => panic!("expected ConnectOptions::WsUrl"),
        }
    }

    #[test]
    fn parse_ws_tunnel_url_accepts_ws_and_wss_and_rejects_others() {
        assert!(parse_ws_tunnel_url("ws://gw.example:7171/jet/fwd/tcp/1?token=a").is_ok());
        assert!(parse_ws_tunnel_url("wss://gw.example:7171/jet/fwd/tcp/1?token=a").is_ok());
        assert!(matches!(
            parse_ws_tunnel_url("https://gw.example:7171/jet/fwd/tcp/1"),
            Err(Error::InvalidUrl(_))
        ));
        assert!(matches!(
            parse_ws_tunnel_url("tcp://dc01.example.com:135"),
            Err(Error::InvalidUrl(_))
        ));
    }
}
