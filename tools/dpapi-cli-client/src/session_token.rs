use std::env;
use std::io::{Error, ErrorKind};

use dpapi_transport::{ResolveDpapiConnectionUrlFn, ResolvedConnectionUrl};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

#[derive(Serialize)]
struct ForwardRequest<'dst> {
    pub validity_duration: Option<u64>,
    pub dst_hst: &'dst str,
    pub jet_ap: Option<&'static str>,
    pub jet_aid: Option<Uuid>,
    pub jet_rec: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

/// Builds a [`ResolveDpapiConnectionUrlFn`] that obtains session tokens from the
/// [tokengen server](https://github.com/Devolutions/devolutions-gateway/tree/master/tools/tokengen)
/// and formats the Devolutions Gateway WebSocket tunnel URL.
pub fn resolve_dpapi_connection_url_fn(proxy: Url) -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(move |destination| {
        let mut ws_url = proxy.clone();

        Box::pin(async move {
            let raw_connection_url = env::var("DG_CONNECTION_URL")
                .map_err(|err| Error::new(ErrorKind::InvalidInput, format!("missing DG_CONNECTION_URL: {err}")))?;
            let connection_url = Url::parse(&raw_connection_url)
                .map_err(|err| Error::new(ErrorKind::InvalidInput, format!("invalid DG_CONNECTION_URL: {err}")))?;

            let session_id = Uuid::new_v4();
            let TokenResponse { token } = Client::new()
                .post(connection_url)
                .json(&ForwardRequest {
                    validity_duration: Some(60 * 60),
                    dst_hst: destination.as_url().as_str(),
                    jet_ap: Some("unknown"),
                    jet_aid: Some(session_id),
                    jet_rec: false,
                })
                .send()
                .await
                .map_err(Error::other)?
                .error_for_status()
                .map_err(Error::other)?
                .json()
                .await
                .map_err(Error::other)?;

            ws_url
                .path_segments_mut()
                .map_err(|()| Error::other("proxy URL cannot be a base"))?
                .pop_if_empty()
                .push(&session_id.to_string());
            ws_url.query_pairs_mut().append_pair("token", &token);

            ResolvedConnectionUrl::websocket(ws_url)
        })
    })
}
