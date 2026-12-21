use std::future::Future;
use std::pin::Pin;

use dpapi::sspi::network_client::AsyncNetworkClient;
use dpapi::sspi::{Error, ErrorKind, NetworkProtocol, NetworkRequest, Result};

#[derive(Debug)]
pub(crate) struct WasmNetworkClient;

impl AsyncNetworkClient for WasmNetworkClient {
    fn send<'a>(
        &'a mut self,
        network_request: &'a NetworkRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + 'a>> {
        Box::pin(async move {
            match &network_request.protocol {
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    let body = js_sys::Uint8Array::from(&network_request.data[..]);

                    let response = gloo_net::http::Request::post(network_request.url.as_str())
                        .redirect(web_sys::RequestRedirect::Error)
                        .header("keep-alive", "true")
                        .body(body)
                        .map_err(|_| {
                            Error::new(
                                ErrorKind::NoAuthenticatingAuthority,
                                "failed to build the KDC proxy request",
                            )
                        })?
                        .send()
                        .await
                        .map_err(|err| match err {
                            err if err.to_string().to_lowercase().contains("certificate") => {
                                Error::new(ErrorKind::CertificateUnknown, "KDC proxy certificate validation failed")
                            }
                            _ => Error::new(
                                ErrorKind::NoAuthenticatingAuthority,
                                "failed to send the KDC proxy request",
                            ),
                        })?;

                    if !response.ok() {
                        return Err(Error::new(
                            ErrorKind::NoAuthenticatingAuthority,
                            format!("KDC proxy returned HTTP {}", response.status()),
                        ));
                    }

                    let body = response.binary().await.map_err(|_| {
                        Error::new(
                            ErrorKind::NoAuthenticatingAuthority,
                            "failed to read the KDC proxy response",
                        )
                    })?;

                    Ok(body)
                }
                unsupported => Err(Error::new(
                    ErrorKind::ApplicationProtocolMismatch,
                    format!("unsupported protocol: {unsupported:?}"),
                )),
            }
        })
    }
}
