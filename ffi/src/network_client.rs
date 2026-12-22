use std::ffi::{CString, c_char, c_void};
use std::sync::Mutex;

use sspi::generator::NetworkRequest;
use sspi::network_client::reqwest_network_client::ReqwestNetworkClient;
use sspi::network_client::{NetworkClient, NetworkProtocol};
use sspi::{Error, ErrorKind, Result};

/// Appends `len` bytes at `data` to the response buffer identified by `response_ctx`.
///
/// May be called any number of times during one [`HttpCallback`] invocation.
/// Calls must be serialized and must all return before the callback returns.
pub type WriteResponse = unsafe extern "system" fn(response_ctx: *mut c_void, data: *const u8, len: usize);

/// Sends one HTTP(S) request on behalf of sspi-rs.
///
/// `url` is a NUL-terminated UTF-8 string and `body` is the POST body.
/// Both are borrowed and valid only until the callback returns, so copy them before deferring any work.
/// The callback hands the response body to `write_response` and returns 0 on success.
/// It must return non-zero on a transport failure and on an HTTP 4xx or 5xx status, which sspi-rs cannot decode as a reply.
/// It runs on the thread that called the SSPI function and may block, for example to ask the user to trust a certificate.
/// The SSPI context lock is held meanwhile, so it must not call, or wait for another thread that calls, an SSPI function on the same context.
/// Several SSPI calls can run at once, so it can be invoked concurrently from different threads.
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
/// When set, `http://` and `https://` requests made by SSPI functions, such as Kerberos KDC proxy calls, go through it.
/// The host application then controls TLS, certificate trust and any trust prompt.
/// Requests made by DPAPI functions go through it too.
/// TCP and UDP requests are unaffected.
///
/// The callback signature is `int callback(void* user_data, const char* url, const uint8_t* body, size_t body_len, write_response, void* response_ctx)`.
/// `url` is a NUL-terminated UTF-8 string and `body` is the POST body.
/// Both are borrowed and valid only until the callback returns, so copy them before deferring any work.
/// The callback passes the response body to `write_response(response_ctx, data, len)` and returns 0 on success.
/// Writes must be serialized and must all return before the callback returns, because `response_ctx` is invalid afterwards.
/// It returns non-zero on a transport failure and on an HTTP 4xx or 5xx status.
/// It runs on the thread that called the SSPI function and may block, for example to ask the user to trust a certificate.
/// The SSPI context lock is held meanwhile, so it must not call, or wait for another thread that calls, an SSPI function on the same context.
/// Several SSPI calls can run at once, so it can be invoked concurrently from different threads.
///
/// # Safety
///
/// - `callback` must follow the [`HttpCallback`] contract.
/// - `callback` and `user_data` must stay valid, and `callback` must be thread-safe, until every SSPI call that started before unregistering has returned.
///   Clearing the registration does not wait for in-flight calls.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RustSspiSetHttpCallback(callback: Option<HttpCallback>, user_data: *mut c_void) {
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
        match HostRequest::new(request) {
            Some(host_request) => host_request.send(),
            None => ReqwestNetworkClient.send(request),
        }
    }
}

/// A request for the host-registered HTTP callback.
pub(crate) struct HostRequest<'a> {
    registration: Registration,
    request: &'a NetworkRequest,
}

impl<'a> HostRequest<'a> {
    /// Returns `None` when no callback is registered or `request` is not for HTTP(S).
    pub(crate) fn new(request: &'a NetworkRequest) -> Option<Self> {
        let registration = (*HTTP_CALLBACK.lock().unwrap_or_else(|e| e.into_inner()))?;

        matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https)
            .then_some(Self { registration, request })
    }

    /// Invokes the callback on the current thread.
    pub(crate) fn send(self) -> Result<Vec<u8>> {
        let Self {
            registration: Registration { callback, user_data },
            request,
        } = self;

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

/// Held by each test that registers a callback, because the registration is process-wide.
#[cfg(test)]
pub(crate) static CALLBACK_TESTS: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    unsafe extern "system" fn echo_upper(
        user_data: *mut c_void,
        url: *const c_char,
        body: *const u8,
        body_len: usize,
        write: WriteResponse,
        response_ctx: *mut c_void,
    ) -> i32 {
        // SAFETY: `user_data` is the `AtomicUsize` registered by the test.
        let calls = unsafe { &*user_data.cast::<AtomicUsize>() };
        calls.fetch_add(1, Ordering::SeqCst);

        // SAFETY: arguments are valid per the `HttpCallback` contract.
        let (url, body) = unsafe { (CStr::from_ptr(url), std::slice::from_raw_parts(body, body_len)) };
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

    // oracle: hand-written from the `HttpCallback` contract: the URL and body reach the callback, chunks are concatenated in order, the registered `user_data` is passed back, and a non-zero status is reported as `NoAuthenticatingAuthority` with that status.
    #[test]
    fn registered_callback_serves_https_and_reports_failure() {
        let _guard = CALLBACK_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let calls = AtomicUsize::new(0);
        // SAFETY: `echo_upper` follows the callback contract and `calls` outlives the registration.
        unsafe { RustSspiSetHttpCallback(Some(echo_upper), (&raw const calls).cast_mut().cast()) };

        let ok = HostNetworkClient.send(&request("https://kdc.test/proxy"));
        let failed = HostNetworkClient.send(&request("https://fail.test/"));

        // SAFETY: clearing the registration has no preconditions.
        unsafe { RustSspiSetHttpCallback(None, std::ptr::null_mut()) };

        assert_eq!(ok.unwrap(), b"https://kdc.test/proxyABC");
        let failed = failed.unwrap_err();
        assert_eq!(failed.error_type, ErrorKind::NoAuthenticatingAuthority);
        assert!(failed.description.contains("status 7"), "{failed:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
