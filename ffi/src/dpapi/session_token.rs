use std::ffi::CString;
use std::io::{Error, ErrorKind};
use std::str;

use dpapi_transport::{GetSessionTokenFn, GetTunnelUrlFn};
use ffi_types::Uuid as CUuid;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice, SecretString};
use url::Url;
use uuid::Uuid;

use super::{GetSessionTokenFn as CGetSessionTokenFn, GetTunnelUrlFn as CGetTunnelUrlFn, NTE_BUFFER_TOO_SMALL};

/// Size of the token buffer passed to the first callback call.
const INITIAL_TOKEN_CAPACITY: u32 = 2048;

/// Largest token buffer the callback can request, which bounds the allocation a misbehaving callback can cause.
const MAX_TOKEN_CAPACITY: u32 = 65_536;

fn read_callback_utf8(
    label: &str,
    mut invoke: impl FnMut(&mut [u8], &mut u32) -> u32,
) -> std::io::Result<SecretString> {
    let run_once = |capacity: u32, invoke: &mut dyn FnMut(&mut [u8], &mut u32) -> u32| {
        // UNTESTED: The buffer is a `SecretSlice` so tokens and URLs carrying tokens are zeroed on drop.
        // Keep it wrapped when changing how the buffer is allocated or returned.
        let mut buf = SecretSlice::from(vec![0; usize::try_from(capacity).expect("u32 fits into usize")]);
        let mut len = capacity;
        let status = invoke(buf.expose_secret_mut(), &mut len);
        (status, buf, len)
    };

    let (mut status, mut buf, mut len) = run_once(INITIAL_TOKEN_CAPACITY, &mut invoke);

    if status == NTE_BUFFER_TOO_SMALL {
        if !(INITIAL_TOKEN_CAPACITY < len && len <= MAX_TOKEN_CAPACITY) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("requested {label} buffer size {len} is out of range"),
            ));
        }

        (status, buf, len) = run_once(len, &mut invoke);
    }

    if status != 0 {
        return Err(Error::other(format!(
            "failed to get the {label}. error code {status:#x?}"
        )));
    }

    let len = usize::try_from(len)
        .map_err(|err| Error::new(ErrorKind::InvalidData, format!("invalid {label} length: {err:?}")))?;
    let Some(bytes) = buf.expose_secret().get(..len) else {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{label} length exceeds the buffer size"),
        ));
    };

    str::from_utf8(bytes).map(SecretString::from).map_err(|err| {
        Error::new(
            ErrorKind::InvalidData,
            format!("{label} must be UTF-8 valid data but it is not: {err:?}"),
        )
    })
}

/// This function wraps a C-function into a Rust closure which we can pass into the Rust API.
///
/// The callback is called once with a [INITIAL_TOKEN_CAPACITY]-byte buffer.
/// If it returns [NTE_BUFFER_TOO_SMALL], it is called once more with a buffer of the size it requested in `token_len`,
/// up to [MAX_TOKEN_CAPACITY] bytes.
///
/// # Safety
///
/// The C function pointer must be safe to call provided parameters are valid.
pub(super) unsafe fn session_token_fn(get_session_token: CGetSessionTokenFn) -> Box<GetSessionTokenFn> {
    Box::new(move |session_id: Uuid, destination: Url| {
        Box::pin(async move {
            let (data1, data2, data3, data4) = session_id.as_fields();

            let session_id = CUuid {
                data1,
                data2,
                data3,
                data4: *data4,
            };

            let destination = CString::new(destination.as_str())
                .map_err(|err| Error::new(ErrorKind::InvalidData, format!("invalid destination url: {err:?}")))?;

            read_callback_utf8("session token", |buf, len| {
                // SAFETY:
                // - `session_id` is a valid reference.
                // - `destination` is a valid NUL-terminated CString.
                // - `buf` has `*len` writable bytes and `len` is a valid mutable pointer.
                // - `get_session_token` is safe to call with valid parameters per caller preconditions.
                unsafe { get_session_token(&session_id, destination.as_ptr().cast(), buf.as_mut_ptr(), len) }
            })
        })
    })
}

/// Wraps a C [`CGetTunnelUrlFn`] callback into a Rust [`GetTunnelUrlFn`] closure.
///
/// Uses the same buffer-sizing and retry contract as [`session_token_fn`]: first called with
/// [`INITIAL_TOKEN_CAPACITY`] bytes and retried once on [`NTE_BUFFER_TOO_SMALL`] up to [`MAX_TOKEN_CAPACITY`] bytes.
///
/// # Safety
///
/// The C function pointer must be safe to call provided parameters are valid.
pub(super) unsafe fn tunnel_url_fn(get_tunnel_url: CGetTunnelUrlFn) -> Box<GetTunnelUrlFn> {
    Box::new(move |destination: Url| {
        Box::pin(async move {
            let destination = CString::new(destination.as_str())
                .map_err(|err| Error::new(ErrorKind::InvalidData, format!("invalid destination url: {err:?}")))?;

            read_callback_utf8("tunnel url", |buf, len| {
                // SAFETY:
                // - `destination` is a valid NUL-terminated CString.
                // - `buf` has `*len` writable bytes and `len` is a valid mutable pointer.
                // - `get_tunnel_url` is safe to call with valid parameters per caller preconditions.
                unsafe { get_tunnel_url(destination.as_ptr().cast(), buf.as_mut_ptr(), len) }
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::slice::from_raw_parts_mut;

    use ffi_types::{Dword, LpByte, LpCStr, LpCUuid, LpDword};
    use tokio::runtime::Builder;

    use super::*;

    thread_local! {
        static TOKEN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    /// Follows the callback contract: writes [TOKEN] if it fits, otherwise requests a buffer of its size.
    unsafe extern "system" fn token_provider(
        _session_id: LpCUuid,
        _destination: LpCStr,
        token_buf: LpByte,
        token_len: LpDword,
    ) -> u32 {
        CALLS.set(CALLS.get() + 1);

        TOKEN.with_borrow(|token| {
            let required = Dword::try_from(token.len()).expect("token length fits into u32");

            // SAFETY: `token_len` is a valid pointer as per the callback contract.
            let capacity = unsafe { *token_len };
            if capacity < required {
                // SAFETY: `token_len` is a valid pointer as per the callback contract.
                unsafe { *token_len = required };

                return NTE_BUFFER_TOO_SMALL;
            }

            // SAFETY: `token_buf` is valid for writes of `capacity` bytes as per the callback contract.
            unsafe { from_raw_parts_mut(token_buf, token.len()) }.copy_from_slice(token);
            // SAFETY: `token_len` is a valid pointer as per the callback contract.
            unsafe { *token_len = required };

            0
        })
    }

    /// Returns the token obtained through [token_provider] and the number of callback calls.
    fn get_token(token: Vec<u8>) -> (std::io::Result<String>, usize) {
        TOKEN.set(token);
        CALLS.set(0);

        // SAFETY: `token_provider` is safe to call with valid parameters.
        let get_session_token = unsafe { session_token_fn(token_provider) };
        let result = Builder::new_current_thread()
            .build()
            .expect("runtime builds")
            .block_on(get_session_token(
                Uuid::nil(),
                Url::parse("tcp://dc.example.com:135").expect("valid URL"),
            ))
            .map(|token| token.expose_secret().to_owned());

        (result, CALLS.get())
    }

    /// Largest token the exported `GetSessionTokenFn` documentation lets the callback request: 65536 bytes.
    const DOCUMENTED_MAX_TOKEN_LEN: usize = 65_536;

    // oracle: mutant the first call does not pass a buffer of `INITIAL_TOKEN_CAPACITY` bytes, or calls the callback again
    // although the token fit.
    #[test]
    fn token_within_capacity_is_returned_after_one_call() {
        let token = "a".repeat(100);

        let (result, calls) = get_token(token.clone().into_bytes());

        assert_eq!(result.expect("token is obtained"), token);
        assert_eq!(calls, 1);
    }

    // oracle: mutant the callback is not called a second time with the buffer size it requested.
    #[test]
    fn token_larger_than_initial_buffer_is_returned_after_retry() {
        let token = "b".repeat(3000);

        let (result, calls) = get_token(token.clone().into_bytes());

        assert_eq!(result.expect("token is obtained"), token);
        assert_eq!(calls, 2);
    }

    // oracle: mutant `MAX_TOKEN_CAPACITY` is below the limit that the `GetSessionTokenFn` documentation states.
    #[test]
    fn token_of_documented_maximum_length_is_returned_after_retry() {
        let token = "c".repeat(DOCUMENTED_MAX_TOKEN_LEN);

        let (result, calls) = get_token(token.clone().into_bytes());

        assert_eq!(result.expect("token is obtained"), token);
        assert_eq!(calls, 2);
    }

    // oracle: mutant `MAX_TOKEN_CAPACITY` is above the limit that the `GetSessionTokenFn` documentation states,
    // or an oversized request is retried.
    #[test]
    fn token_larger_than_documented_maximum_is_rejected_without_retry() {
        let token = vec![b'd'; DOCUMENTED_MAX_TOKEN_LEN + 1];

        let (result, calls) = get_token(token);

        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    unsafe extern "system" fn tunnel_url_provider(destination: LpCStr, url_buf: LpByte, url_len: LpDword) -> u32 {
        // SAFETY: Reuse the exact buffer-sizing contract of `token_provider`.
        unsafe { token_provider(std::ptr::null(), destination, url_buf, url_len) }
    }

    #[test]
    fn tunnel_url_callback_supports_retry_and_rejects_oversized_buffers() {
        let large_url = format!("wss://gw.example.com:7171/jet/fwd/tcp/id?token={}", "x".repeat(3000));
        TOKEN.set(large_url.clone().into_bytes());
        CALLS.set(0);

        // SAFETY: `tunnel_url_provider` satisfies the callback contract.
        let callback = unsafe { tunnel_url_fn(tunnel_url_provider) };
        let runtime = Builder::new_current_thread().build().expect("runtime builds");
        let got = runtime
            .block_on(callback(Url::parse("tcp://dc.example.com:135").expect("valid URL")))
            .expect("tunnel URL obtained after retry");
        assert_eq!(got.expose_secret(), large_url);
        assert_eq!(CALLS.get(), 2);

        TOKEN.set(vec![b'y'; DOCUMENTED_MAX_TOKEN_LEN + 1]);
        CALLS.set(0);
        let oversized = runtime.block_on(callback(Url::parse("tcp://dc.example.com:135").expect("valid URL")));
        assert!(oversized.is_err());
        assert_eq!(CALLS.get(), 1);
    }
}
