use std::io::Error;

use dpapi_transport::{ResolveDpapiConnectionUrlFn, ResolvedConnectionUrl};
use url::Url;
use uuid::Uuid;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Wraps a JS session-token callback and base proxy URL into a [`ResolveDpapiConnectionUrlFn`].
pub(crate) fn session_token_fn(
    proxy_url: Url,
    get_session_token: js_sys::Function,
) -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(move |destination| {
        let proxy_url = proxy_url.clone();
        let get_session_token = get_session_token.clone();
        Box::pin(async move {
            let session_id = Uuid::new_v4();
            let js_session_id = JsValue::from_str(&session_id.to_string());
            let destination = JsValue::from_str(destination.as_url().as_str());

            let promise = get_session_token
                .call2(&JsValue::NULL, &js_session_id, &destination)
                .map_err(|err| Error::other(format!("failed to obtain the session token: {:?}", err)))?
                .dyn_into::<js_sys::Promise>()
                .map_err(|err| Error::other(format!("failed to obtain the session token: {:?}", err)))?;

            let session_token = JsFuture::from(promise)
                .await
                .map_err(|err| Error::other(format!("failed to obtain the session token: {:?}", err)))?;

            let token = session_token
                .as_string()
                .ok_or_else(|| Error::other("obtained session token is not a String"))?;

            let mut ws_url = proxy_url;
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
