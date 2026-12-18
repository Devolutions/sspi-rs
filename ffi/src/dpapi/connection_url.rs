use std::ffi::CString;
use std::io::{Error, ErrorKind};
use std::str;

use dpapi_transport::{ResolveDpapiConnectionUrlFn, parse_connection_url};
use ffi_types::common::LpVoid;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice, SecretString};

use super::{NTE_BUFFER_TOO_SMALL, ResolveDpapiConnectionUrlFn as CResolveDpapiConnectionUrlFn};

/// Size of the URL buffer passed to the first callback call.
const INITIAL_URL_CAPACITY: u32 = 2048;

/// Largest URL buffer the callback can request, matching `dpapi_transport::MAX_CONNECTION_URL_LEN` (65534 bytes).
const MAX_URL_CAPACITY: u32 = 65_534;

/// Wraps a C DPAPI connection-URL resolver callback and its opaque `user_data` pointer
/// into a Rust closure for [`dpapi_transport`].
///
/// The callback is called once with an [`INITIAL_URL_CAPACITY`]-byte buffer.
/// If it returns [`NTE_BUFFER_TOO_SMALL`], it is called once more with a buffer of the size it requested in `url_len`,
/// up to [`MAX_URL_CAPACITY`] bytes.
///
/// # Safety
///
/// `resolve_connection_url` must be safe to call with `user_data` and valid parameters,
/// and `user_data` must remain valid for the duration of the DPAPI FFI call.
pub(super) unsafe fn resolve_dpapi_connection_url_fn(
    resolve_connection_url: CResolveDpapiConnectionUrlFn,
    user_data: LpVoid,
) -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(move |destination| {
        Box::pin(async move {
            let destination = CString::new(destination.as_url().as_str())
                .map_err(|err| Error::new(ErrorKind::InvalidData, format!("invalid destination url: {err:?}")))?;

            // SAFETY: As per safety preconditions, the C function pointer is safe to call with `user_data` and valid parameters.
            let (mut status, mut url_buf, mut url_len) =
                unsafe { call_resolver(resolve_connection_url, user_data, &destination, INITIAL_URL_CAPACITY) };

            if status == NTE_BUFFER_TOO_SMALL {
                if !(INITIAL_URL_CAPACITY < url_len && url_len <= MAX_URL_CAPACITY) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("requested connection URL buffer size {url_len} is out of range"),
                    ));
                }

                (status, url_buf, url_len) =
                    // SAFETY: As per safety preconditions, the C function pointer is safe to call with `user_data` and valid parameters.
                    unsafe { call_resolver(resolve_connection_url, user_data, &destination, url_len) };
            }

            if status != 0 {
                return Err(Error::other(format!(
                    "failed to resolve DPAPI connection URL. error code {status:#x?}"
                )));
            }

            let url_len = usize::try_from(url_len).map_err(|err| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid connection URL length: {err:?}"),
                )
            })?;
            let Some(url_bytes) = url_buf.expose_secret().get(..url_len) else {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "connection URL length exceeds the buffer size",
                ));
            };

            let url = str::from_utf8(url_bytes).map(SecretString::from).map_err(|err| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("connection URL must be UTF-8 valid data but it is not: {err:?}"),
                )
            })?;
            parse_connection_url(url)
        })
    })
}

/// Calls the DPAPI connection-URL resolver callback with a zeroed buffer of `capacity` bytes.
///
/// Returns the callback status, the buffer, and the `url_len` value the callback wrote.
///
/// # Safety
///
/// `resolve_connection_url` must be safe to call with `user_data` and valid parameters.
unsafe fn call_resolver(
    resolve_connection_url: CResolveDpapiConnectionUrlFn,
    user_data: LpVoid,
    destination: &CString,
    capacity: u32,
) -> (u32, SecretSlice<u8>, u32) {
    // UNTESTED: The buffer is a `SecretSlice` so the connection URL (which may carry an auth token) is zeroed when dropped,
    // on every return path. Keep it wrapped when changing how the buffer is allocated or returned.
    let mut url_buf = SecretSlice::from(vec![0; usize::try_from(capacity).expect("u32 fits into usize")]);
    let mut url_len = capacity;

    // SAFETY:
    // As per safety preconditions, the C function pointer is safe to be called with `user_data` and valid parameters.
    //
    // * destination is created (and validated) using `CString`.
    // * url_buf is a slice of `url_len` bytes.
    // * url_len is a local variable.
    let status = unsafe {
        resolve_connection_url(
            user_data,
            destination.as_ptr().cast(),
            url_buf.expose_secret_mut().as_mut_ptr(),
            &mut url_len,
        )
    };

    (status, url_buf, url_len)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::ptr::null_mut;
    use std::slice::from_raw_parts_mut;

    use dpapi_transport::{ConnectOptions, MAX_CONNECTION_URL_LEN};
    use ffi_types::{Dword, LpByte, LpCStr, LpDword, LpVoid};
    use tokio::runtime::Builder;

    use super::*;

    thread_local! {
        static CONNECTION_URL: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    /// Follows the callback contract: writes [CONNECTION_URL] if it fits, otherwise requests a buffer of its size.
    unsafe extern "system" fn connection_url_provider(
        _user_data: LpVoid,
        _destination: LpCStr,
        url_buf: LpByte,
        url_len: LpDword,
    ) -> u32 {
        CALLS.set(CALLS.get() + 1);

        CONNECTION_URL.with_borrow(|url| {
            let required = Dword::try_from(url.len()).expect("URL length fits into u32");

            // SAFETY: `url_len` is a valid pointer as per the callback contract.
            let capacity = unsafe { *url_len };
            if capacity < required {
                // SAFETY: `url_len` is a valid pointer as per the callback contract.
                unsafe { *url_len = required };

                return NTE_BUFFER_TOO_SMALL;
            }

            // SAFETY: `url_buf` is valid for writes of `capacity` bytes as per the callback contract.
            unsafe { from_raw_parts_mut(url_buf, url.len()) }.copy_from_slice(url);
            // SAFETY: `url_len` is a valid pointer as per the callback contract.
            unsafe { *url_len = required };

            0
        })
    }

    /// Returns the URL obtained through `provider` and the number of callback calls.
    fn run_provider(provider: CResolveDpapiConnectionUrlFn, user_data: LpVoid) -> (std::io::Result<String>, usize) {
        CALLS.set(0);

        // SAFETY: `provider` is safe to call with `user_data` and valid parameters.
        let resolve_url = unsafe { resolve_dpapi_connection_url_fn(provider, user_data) };
        let options = ConnectOptions::new("dc.example.com", resolve_url).unwrap();
        let result = Builder::new_current_thread()
            .build()
            .expect("runtime builds")
            .block_on(options.resolve_connection_url())
            .map(|url| url.expose_secret().to_owned());

        (result, CALLS.get())
    }

    /// Returns the URL obtained through [connection_url_provider] and the number of callback calls.
    fn resolve_connection_url(url: Vec<u8>) -> (std::io::Result<String>, usize) {
        CONNECTION_URL.set(url);
        run_provider(connection_url_provider, null_mut())
    }

    /// Builds a valid `wss://` tunnel URL of exact byte length `total_len`.
    fn wss_url_of_len(total_len: usize, fill: char) -> String {
        let prefix = "wss://gw.example.com:7171/jet/fwd/tcp/1?token=";
        let pad = total_len.checked_sub(prefix.len()).expect("length fits prefix");
        format!("{prefix}{}", fill.to_string().repeat(pad))
    }

    /// Largest URL the exported `ResolveDpapiConnectionUrlFn` documentation lets the callback request: 65534 bytes.
    const DOCUMENTED_MAX_URL_LEN: usize = 65_534;

    // oracle: mutant the first call does not pass a buffer of `INITIAL_URL_CAPACITY` bytes, or calls the callback again
    // although the URL fit.
    #[test]
    fn url_within_capacity_is_returned_after_one_call() {
        let url = wss_url_of_len(100, 'a');

        let (result, calls) = resolve_connection_url(url.clone().into_bytes());

        assert_eq!(result.expect("URL is obtained"), url);
        assert_eq!(calls, 1);
    }

    // oracle: mutant the adapter rejects or rewrites a DNS, IPv4 or IPv6 endpoint, or retries a successful call.
    #[test]
    fn tcp_url_is_accepted_after_one_call() {
        for tcp_url in ["tcp://dc.example.com:135", "tcp://127.0.0.1:50231", "tcp://[::1]:50231"] {
            let (result, calls) = resolve_connection_url(tcp_url.as_bytes().to_vec());

            assert_eq!(result.expect("TCP URL is accepted"), tcp_url);
            assert_eq!(calls, 1);
        }
    }

    // oracle: mutant the adapter drops the caller's context or invokes it twice for a URL that fits.
    #[test]
    fn user_data_is_forwarded_to_callback() {
        struct Context {
            resolved: &'static [u8],
            seen: usize,
        }

        unsafe extern "system" fn context_provider(
            user_data: LpVoid,
            _destination: LpCStr,
            url_buf: LpByte,
            url_len: LpDword,
        ) -> u32 {
            // SAFETY: `user_data` points to `Context` for the duration of `run_provider`.
            let ctx = unsafe { &mut *user_data.cast::<Context>() };
            ctx.seen += 1;

            let required = Dword::try_from(ctx.resolved.len()).unwrap();
            // SAFETY: `url_buf` and `url_len` follow the callback contract.
            unsafe { from_raw_parts_mut(url_buf, ctx.resolved.len()) }.copy_from_slice(ctx.resolved);
            // SAFETY: `url_len` is valid as per the callback contract.
            unsafe { *url_len = required };
            0
        }

        let mut ctx = Context {
            resolved: b"tcp://127.0.0.1:50231",
            seen: 0,
        };
        let (result, _) = run_provider(context_provider, std::ptr::from_mut(&mut ctx).cast());

        assert_eq!(result.expect("resolved via user_data"), "tcp://127.0.0.1:50231");
        assert_eq!(ctx.seen, 1);
    }

    // oracle: mutant the callback is not called a second time with the buffer size it requested.
    #[test]
    fn url_larger_than_initial_buffer_is_returned_after_retry() {
        let url = wss_url_of_len(3000, 'b');

        let (result, calls) = resolve_connection_url(url.clone().into_bytes());

        assert_eq!(result.expect("URL is obtained"), url);
        assert_eq!(calls, 2);
    }

    // oracle: mutant `MAX_URL_CAPACITY` is below the limit that the `ResolveDpapiConnectionUrlFn` documentation states.
    #[test]
    fn url_of_documented_maximum_length_is_returned_after_retry() {
        assert_eq!(usize::try_from(MAX_URL_CAPACITY).unwrap(), MAX_CONNECTION_URL_LEN);
        assert_eq!(DOCUMENTED_MAX_URL_LEN, MAX_CONNECTION_URL_LEN);
        let url = wss_url_of_len(DOCUMENTED_MAX_URL_LEN, 'c');

        let (result, calls) = resolve_connection_url(url.clone().into_bytes());

        assert_eq!(result.expect("URL is obtained"), url);
        assert_eq!(calls, 2);
    }

    // oracle: mutant `MAX_URL_CAPACITY` is above the limit that the `ResolveDpapiConnectionUrlFn` documentation states,
    // or an oversized request is retried.
    #[test]
    fn url_larger_than_documented_maximum_is_rejected_without_retry() {
        let url = wss_url_of_len(DOCUMENTED_MAX_URL_LEN + 1, 'd');

        let (result, calls) = resolve_connection_url(url.into_bytes());

        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    // oracle: mutant the adapter accepts or retries a non-RPC scheme, malformed WebSocket URL or non-host:port TCP URL.
    #[test]
    fn unsupported_or_malformed_url_is_rejected() {
        for bad in [
            "https://gw.example.com:7171/jet/fwd/tcp/1?token=secret",
            "wss://gw.example.com:7171/jet/fwd/tcp/1?token=secret#frag",
            " wss://gw.example.com:7171/jet/fwd/tcp/1?token=secret",
            "tcp://dc.example.com",
            "tcp://dc.example.com:135?token=secret",
            "not a url",
        ] {
            let (result, calls) = resolve_connection_url(bad.as_bytes().to_vec());

            assert!(result.is_err(), "expected rejection for {bad:?}");
            assert_eq!(calls, 1);
        }
    }

    // oracle: mutant invalid UTF-8 is silently replaced or treated as a request for a larger buffer.
    #[test]
    fn non_utf8_url_is_rejected() {
        let (result, calls) = resolve_connection_url(b"wss://gw.example.test/\xff".to_vec());

        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    // oracle: mutant a second NTE_BUFFER_TOO_SMALL succeeds or causes a third callback.
    #[test]
    fn second_buffer_too_small_fails_without_third_call() {
        unsafe extern "system" fn always_too_small(
            _user_data: LpVoid,
            _dest: LpCStr,
            _buf: LpByte,
            url_len: LpDword,
        ) -> u32 {
            CALLS.set(CALLS.get() + 1);
            // SAFETY: `url_len` is a valid pointer as per the callback contract.
            unsafe { *url_len = INITIAL_URL_CAPACITY + 512 };
            NTE_BUFFER_TOO_SMALL
        }

        let (result, calls) = run_provider(always_too_small, null_mut());

        assert!(result.is_err());
        assert_eq!(calls, 2);
    }

    // oracle: mutant the adapter clamps a reported length to the buffer size and accepts the truncated URL.
    #[test]
    fn returned_length_exceeding_capacity_is_rejected() {
        unsafe extern "system" fn bogus_len(user_data: LpVoid, dest: LpCStr, buf: LpByte, url_len: LpDword) -> u32 {
            // SAFETY: The callback forwards the same pointers and capacity it received.
            let status = unsafe { connection_url_provider(user_data, dest, buf, url_len) };
            if status != 0 {
                return status;
            }
            // SAFETY: The caller provides a writable length slot.
            unsafe { *url_len += 1 };
            0
        }

        CONNECTION_URL.set(wss_url_of_len(usize::try_from(INITIAL_URL_CAPACITY).unwrap(), 'e').into_bytes());
        let (result, calls) = run_provider(bogus_len, null_mut());

        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    // oracle: mutant the adapter ignores a failure status when the callback supplied a valid URL, or retries it.
    #[test]
    fn callback_error_code_is_rejected_without_retry() {
        unsafe extern "system" fn failing_provider(
            user_data: LpVoid,
            dest: LpCStr,
            buf: LpByte,
            url_len: LpDword,
        ) -> u32 {
            // SAFETY: The callback forwards the same pointers and capacity it received.
            unsafe { connection_url_provider(user_data, dest, buf, url_len) };
            0x8007_0005
        }

        CONNECTION_URL.set(b"tcp://dc.example.com:135".to_vec());
        let (result, calls) = run_provider(failing_provider, null_mut());

        assert_eq!(result.unwrap_err().kind(), ErrorKind::Other);
        assert_eq!(calls, 1);
    }
}
