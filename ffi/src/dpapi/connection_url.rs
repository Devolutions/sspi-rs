use std::ffi::CString;
use std::io::{Error, ErrorKind};
use std::str;

use dpapi_transport::{ResolveDpapiConnectionUrlFn, ResolvedConnectionUrl};
use ffi_types::Uuid as CUuid;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice, SecretString};
use url::Url;
use uuid::Uuid;

use super::{GetSessionTokenFn as CGetSessionTokenFn, NTE_BUFFER_TOO_SMALL};

type GetSessionTokenFn = dyn Fn(Uuid, Url) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<SecretString>>>>;

pub(super) fn proxy_resolver(proxy: Url, get_token: Box<GetSessionTokenFn>) -> Box<ResolveDpapiConnectionUrlFn> {
    Box::new(move |destination| {
        let session_id = Uuid::new_v4();
        let token = get_token(session_id, destination.as_url().clone());
        let mut url = proxy.clone();
        Box::pin(async move {
            let token = token.await?;
            url.path_segments_mut()
                .map_err(|()| Error::other("proxy URL cannot be a base"))?
                .pop_if_empty()
                .push(&session_id.to_string());
            url.query_pairs_mut().append_pair("token", token.expose_secret());
            ResolvedConnectionUrl::websocket(url)
        })
    })
}

/// Size of the token buffer passed to the first callback call.
const INITIAL_TOKEN_CAPACITY: u32 = 2048;

/// Largest token buffer the callback can request, which bounds the allocation a misbehaving callback can cause.
const MAX_TOKEN_CAPACITY: u32 = 65_536;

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

            // SAFETY: As per safety preconditions, the C function pointer is safe to be called with valid parameters.
            let (mut status, mut token_buf, mut token_len) =
                unsafe { call_get_session_token(get_session_token, &session_id, &destination, INITIAL_TOKEN_CAPACITY) };

            if status == NTE_BUFFER_TOO_SMALL {
                if !(INITIAL_TOKEN_CAPACITY < token_len && token_len <= MAX_TOKEN_CAPACITY) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("requested session token buffer size {token_len} is out of range"),
                    ));
                }

                (status, token_buf, token_len) =
                    // SAFETY: As per safety preconditions, the C function pointer is safe to be called with valid parameters.
                    unsafe { call_get_session_token(get_session_token, &session_id, &destination, token_len) };
            }

            if status != 0 {
                return Err(Error::other(format!(
                    "failed to get the session token. error code {status:#x?}"
                )));
            }

            let token_len = usize::try_from(token_len)
                .map_err(|err| Error::new(ErrorKind::InvalidData, format!("invalid token length: {err:?}")))?;
            let Some(token_bytes) = token_buf.expose_secret().get(..token_len) else {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "token length exceeds the buffer size",
                ));
            };

            str::from_utf8(token_bytes).map(SecretString::from).map_err(|err| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("session token must be UTF-8 valid data but it is not: {err:?}"),
                )
            })
        })
    })
}

/// Calls the session token callback with a zeroed buffer of `capacity` bytes.
///
/// Returns the callback status, the buffer, and the `token_len` value the callback wrote.
///
/// # Safety
///
/// The C function pointer must be safe to call provided parameters are valid.
unsafe fn call_get_session_token(
    get_session_token: CGetSessionTokenFn,
    session_id: &CUuid,
    destination: &CString,
    capacity: u32,
) -> (u32, SecretSlice<u8>, u32) {
    // UNTESTED: The buffer is a `SecretSlice` so the session token is zeroed when it is dropped, on every return path.
    // Keep it wrapped when changing how the buffer is allocated or returned.
    let mut token_buf = SecretSlice::from(vec![0; usize::try_from(capacity).expect("u32 fits into usize")]);
    let mut token_len = capacity;

    // SAFETY:
    // As per safety preconditions, the C function pointer is safe to be called with valid parameters.
    //
    // * session_id is a valid reference.
    // * destination is created (and validated) using `CString`.
    // * token_buf is a slice of `token_len` bytes.
    // * token_len is a local variable.
    let status = unsafe {
        get_session_token(
            session_id,
            destination.as_ptr().cast(),
            token_buf.expose_secret_mut().as_mut_ptr(),
            &mut token_len,
        )
    };

    (status, token_buf, token_len)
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
}
