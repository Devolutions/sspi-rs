#[macro_use]
extern crate tracing;

use std::io::{Error, ErrorKind};
use std::net::SocketAddr;

use dpapi_transport::{ConnectOptions, ResolvedConnectionUrl, Stream, Transport, WebSocketEndpoint};
use secrecy::ExposeSecret;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::Bytes;
use url::Url;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin {}

impl<T> AsyncReadWrite for T where T: AsyncRead + AsyncWrite + Unpin + 'static {}

pub type ErasedReadWrite = Box<dyn AsyncReadWrite>;

pub struct TokioStream<S> {
    stream: S,
}

impl<S> TokioStream<S> {
    pub fn new(stream: S) -> Self {
        Self { stream }
    }
}

impl<S> Stream for TokioStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn read_vec(&mut self, length: usize) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0; length];
        self.read_exact(&mut buf).await?;

        Ok(buf)
    }

    async fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), Error> {
        use tokio::io::AsyncReadExt as _;

        while !buf.is_empty() {
            let bytes_read = Box::pin(async { self.stream.read(buf).await }).await?;
            buf = &mut buf[bytes_read..];

            if bytes_read == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }

        Ok(())
    }

    async fn write_all(&mut self, buf: &[u8]) -> Result<(), Error> {
        use tokio::io::AsyncWriteExt as _;

        Box::pin(async {
            self.stream.write_all(buf).await?;
            self.stream.flush().await?;

            Ok(())
        })
        .await
    }
}

pub struct NativeTransport;

impl NativeTransport {
    /// Connects to the RPC server via a validated WebSocket tunnel.
    #[instrument(skip(endpoint), err)]
    async fn ws_connect(endpoint: WebSocketEndpoint) -> Result<TokioStream<ErasedReadWrite>, Error> {
        let redacted_url = endpoint.redacted();
        debug!(proxy = %redacted_url, "Establishing WS connection");

        let (ws, _) = tokio_tungstenite::connect_async(endpoint.url().expose_secret())
            .await
            .map_err(|err| {
                let err_msg = match &err {
                    tungstenite::Error::Url(tungstenite::error::UrlError::UnableToConnect(_)) => {
                        format!("unable to connect to {redacted_url}")
                    }
                    _ => err.to_string(),
                };
                error!(proxy = %redacted_url, error = %err_msg, "Failed to establish WS connection.");
                Error::other(err_msg)
            })?;

        {
            use futures_util::{SinkExt as _, StreamExt as _, future};

            let ws_compat = ws
                .filter_map(|item| {
                    future::ready(
                        item.map(|msg| match msg {
                            tungstenite::Message::Text(data) => {
                                Some(transport::WsReadMsg::Payload(data.as_bytes().to_vec()))
                            }
                            tungstenite::Message::Binary(data) => Some(transport::WsReadMsg::Payload(data.to_vec())),
                            tungstenite::Message::Ping(_) | tungstenite::Message::Pong(_) => None,
                            tungstenite::Message::Close(_) => Some(transport::WsReadMsg::Close),
                            tungstenite::Message::Frame(_) => {
                                unreachable!("raw frames are never returned when reading")
                            }
                        })
                        .transpose(),
                    )
                })
                .with(|item: Vec<u8>| {
                    future::ready(Ok::<_, tungstenite::Error>(tungstenite::Message::Binary(Bytes::from(
                        item,
                    ))))
                });

            Ok(TokioStream::new(Box::new(transport::WsStream::new(ws_compat))))
        }
    }
}

fn url_to_socket_addr(url: &Url) -> Result<SocketAddr, Error> {
    url.socket_addrs(|| None)?
        .first()
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "cannot convert destination URL to socket address",
            )
        })
        .copied()
}

impl Transport for NativeTransport {
    type Stream = TokioStream<ErasedReadWrite>;

    #[instrument(skip(connection_options), err)]
    async fn connect(connection_options: &ConnectOptions) -> Result<Self::Stream, Error> {
        match connection_options.resolve_connection_url().await? {
            ResolvedConnectionUrl::Tcp(endpoint) => {
                let addr = endpoint.as_url();
                debug!(endpoint = %addr, "Establishing TCP connection");
                let stream: TokioStream<ErasedReadWrite> =
                    TokioStream::new(Box::new(TcpStream::connect(url_to_socket_addr(addr)?).await?));
                Ok(stream)
            }
            ResolvedConnectionUrl::WebSocket(endpoint) => Self::ws_connect(endpoint).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use dpapi_transport::{MAX_CONNECTION_URL_LEN, ResolvedConnectionUrl, parse_connection_url};
    use secrecy::{ExposeSecret, SecretString};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    // oracle: reference tungstenite's IntoClientRequest checks the unmodified WebSocket URI.
    #[test]
    fn websocket_validation_matches_the_dialer_before_normalization() {
        for raw in [
            "ws:///gw.example.test/tunnel",
            "wss:///gw.example.test/tunnel?token=secret",
            "wss://gw.example.test/<tunnel>",
            "wss://%67w.example.test/tunnel",
        ] {
            assert!(raw.into_client_request().is_err());
            assert!(parse_connection_url(SecretString::from(raw)).is_err());
        }

        let raw = "wss://user%40example:p%40ss@gw.example.test/tunnel?token=test";
        assert!(raw.into_client_request().is_ok());
        let ResolvedConnectionUrl::WebSocket(endpoint) = parse_connection_url(SecretString::from(raw)).unwrap() else {
            panic!("expected WebSocket");
        };
        assert_eq!(endpoint.url().expose_secret(), raw);
        assert_eq!(endpoint.redacted(), "wss://gw.example.test/tunnel");
    }

    #[test]
    fn max_connection_url_len_matches_tungstenite_uri_limit() {
        let prefix = "wss://gw.example.com:7171/jet/fwd/tcp/1?token=";
        let at_limit = SecretString::from(format!("{prefix}{}", "a".repeat(MAX_CONNECTION_URL_LEN - prefix.len())));
        assert_eq!(at_limit.expose_secret().len(), MAX_CONNECTION_URL_LEN);

        assert!(matches!(
            parse_connection_url(at_limit.clone()).expect("max-length URL passes validation"),
            ResolvedConnectionUrl::WebSocket(_)
        ));
        at_limit
            .expose_secret()
            .into_client_request()
            .expect("max-length URL passes tungstenite IntoClientRequest");

        let over_limit = SecretString::from(format!("{}a", at_limit.expose_secret()));
        assert!(parse_connection_url(over_limit.clone()).is_err());
        assert!(over_limit.expose_secret().into_client_request().is_err());
    }
}
