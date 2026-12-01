use std::ffi::{CString, c_char, c_void};
use std::sync::Mutex;

use sspi::generator::NetworkRequest;
use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use sspi::network_client::{NetworkClient, NetworkProtocol};
use sspi::{Error, ErrorKind, Result};

/// Appends `len` bytes at `data` to the response buffer identified by `response_ctx`.
///
/// May be called any number of times during one [`HttpCallback`] invocation.
pub type WriteResponse = unsafe extern "system" fn(response_ctx: *mut c_void, data: *const u8, len: usize);

/// Sends one HTTP(S) request on behalf of sspi-rs.
///
/// `url` is a NUL-terminated UTF-8 string and `body` is the POST body.
/// The callback must hand the response body to `write_response` and return 0, or return non-zero on failure.
/// It runs on the thread that called the SSPI function and may block, for example to ask the user to trust a certificate.
pub type HttpCallback = unsafe extern "system" fn(
    user_data: *mut c_void,
    url: *const c_char,
    body: *const u8,
    body_len: usize,
    write_response: WriteResponse,
    response_ctx: *mut c_void,
) -> i32;

#[derive(Clone, Copy)]
struct Registration {
    callback: HttpCallback,
    user_data: *mut c_void,
}

// SAFETY: `user_data` is opaque to us and only handed back to the host callback, which owns its thread-safety.
unsafe impl Send for Registration {}

static HTTP_CALLBACK: Mutex<Option<Registration>> = Mutex::new(None);

/// Registers (or, when `callback` is null, clears) the process-wide HTTP(S) transport.
///
/// When set, all `http://` and `https://` requests, such as Kerberos KDC proxy calls, go through it
/// instead of the built-in client, so the host application controls TLS and certificate trust.
/// `user_data` is passed back to the callback unchanged and must stay valid while it is registered.
/// TCP and UDP requests are unaffected.
#[unsafe(no_mangle)]
pub extern "system" fn RustSspiSetHttpCallback(callback: Option<HttpCallback>, user_data: *mut c_void) {
    let registration = callback.map(|callback| Registration { callback, user_data });

    *HTTP_CALLBACK.lock().unwrap_or_else(|e| e.into_inner()) = registration;
}

unsafe extern "system" fn write_response(response_ctx: *mut c_void, data: *const u8, len: usize) {
    if data.is_null() || len == 0 {
        return;
    }

    // SAFETY: `response_ctx` is the `Vec<u8>` passed by `HostNetworkClient::send`, which outlives the callback.
    let response = unsafe { &mut *response_ctx.cast::<Vec<u8>>() };
    // SAFETY: the callback contract guarantees `data` points to `len` readable bytes.
    response.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
}

/// Network client that prefers the host-registered HTTP callback and otherwise behaves like [`ReqwestNetworkClient`].
pub(crate) struct HostNetworkClient;

impl NetworkClient for HostNetworkClient {
    fn send(&self, request: &NetworkRequest) -> Result<Vec<u8>> {
        let registration = *HTTP_CALLBACK.lock().unwrap_or_else(|e| e.into_inner());

        let Some(Registration { callback, user_data }) = registration else {
            return ReqwestNetworkClient.send(request);
        };

        if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
            return ReqwestNetworkClient.send(request);
        }

        let url = CString::new(request.url.as_str())
            .map_err(|e| Error::new(ErrorKind::InvalidParameter, format!("invalid request URL: {e}")))?;
        let mut response = Vec::new();

        // SAFETY:
        // - `url` is a valid NUL-terminated string and `request.data` is a valid buffer for the duration of the call.
        // - `response` outlives the call, and `write_response` is the matching sink for it.
        let status = unsafe {
            callback(
                user_data,
                url.as_ptr(),
                request.data.as_ptr(),
                request.data.len(),
                write_response,
                (&raw mut response).cast(),
            )
        };

        if status != 0 {
            return Err(Error::new(
                ErrorKind::NoAuthenticatingAuthority,
                format!("the host HTTP callback failed with status {status}"),
            ));
        }

        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "system" fn echo_upper(
        _user_data: *mut c_void,
        url: *const c_char,
        body: *const u8,
        body_len: usize,
        write: WriteResponse,
        response_ctx: *mut c_void,
    ) -> i32 {
        // SAFETY: arguments are valid per the `HttpCallback` contract.
        let (url, body) = unsafe {
            (
                std::ffi::CStr::from_ptr(url),
                std::slice::from_raw_parts(body, body_len),
            )
        };
        if url.to_bytes() == b"https://fail.test/" {
            return 7;
        }
        let mut out = url.to_bytes().to_vec();
        out.extend(body.to_ascii_uppercase());
        // Written in two chunks to exercise appending.
        // SAFETY: `write` and `response_ctx` come from the caller and the slices are valid.
        unsafe {
            write(response_ctx, out.as_ptr(), 4);
            write(response_ctx, out.as_ptr().add(4), out.len() - 4);
        }
        0
    }

    fn request(url: &str) -> NetworkRequest {
        NetworkRequest {
            protocol: NetworkProtocol::Https,
            url: url.parse().unwrap(),
            data: b"abc".to_vec(),
        }
    }

    #[test]
    fn registered_callback_serves_https_and_reports_failure() {
        RustSspiSetHttpCallback(Some(echo_upper), std::ptr::null_mut());

        let ok = HostNetworkClient.send(&request("https://kdc.test/proxy"));
        let failed = HostNetworkClient.send(&request("https://fail.test/"));

        RustSspiSetHttpCallback(None, std::ptr::null_mut());

        assert_eq!(ok.unwrap(), b"https://kdc.test/proxyABC");
        assert!(failed.is_err());
    }
}
