use std::future::Future;
use std::pin::Pin;

use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use sspi::network_client::{AsyncNetworkClient, NetworkClient};
use sspi::{Error, ErrorKind, NetworkRequest, Result};

use crate::network_client::HostRequest;

#[derive(Debug)]
pub(super) struct SyncNetworkClient;

impl AsyncNetworkClient for SyncNetworkClient {
    fn send<'a>(&'a mut self, request: &'a NetworkRequest) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + 'a>> {
        // The callback runs on the thread that called the DPAPI function, as its contract requires.
        // Blocking the runtime is fine: it runs nothing but this call.
        if let Some(host_request) = HostRequest::new(request) {
            return Box::pin(async move { host_request.send() });
        }

        let request = request.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || ReqwestNetworkClient.send(&request))
                .await
                .map_err(|err| Error::new(ErrorKind::InternalError, err))?
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{c_char, c_void};
    use std::ptr::null_mut;
    use std::thread::{self, ThreadId};

    use sspi::NetworkProtocol;

    use super::*;
    use crate::network_client::{CALLBACK_TESTS, RustSspiSetHttpCallback, WriteResponse};

    unsafe extern "system" fn record_thread(
        user_data: *mut c_void,
        _url: *const c_char,
        body: *const u8,
        body_len: usize,
        write: WriteResponse,
        response_ctx: *mut c_void,
    ) -> i32 {
        // SAFETY: `user_data` is the variable registered by the test, which nothing else uses meanwhile.
        unsafe { *user_data.cast::<Option<ThreadId>>() = Some(thread::current().id()) };
        // SAFETY: arguments are valid per the `HttpCallback` contract.
        unsafe { write(response_ctx, body, body_len) };
        0
    }

    // oracle: the `HttpCallback` contract: the callback runs on the thread that called the exported function.
    #[test]
    fn an_https_request_goes_through_the_host_callback_on_the_calling_thread() {
        let _guard = CALLBACK_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let mut called_on: Option<ThreadId> = None;
        // SAFETY: `record_thread` follows the callback contract and `called_on` outlives the registration.
        unsafe { RustSspiSetHttpCallback(Some(record_thread), (&raw mut called_on).cast()) };

        let request = NetworkRequest {
            protocol: NetworkProtocol::Https,
            url: "https://kdc.test/KdcProxy".parse().expect("valid URL"),
            data: b"abc".to_vec(),
        };
        let response = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime builds")
            .block_on(SyncNetworkClient.send(&request));

        // SAFETY: clearing the registration has no preconditions.
        unsafe { RustSspiSetHttpCallback(None, null_mut()) };

        assert_eq!(response.expect("the callback succeeds"), b"abc");
        assert_eq!(called_on, Some(thread::current().id()));
    }
}
