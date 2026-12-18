#[macro_use]
mod macros;
mod api;
mod connection_url;
mod network_client;
mod output;

use std::ffi::CStr;
use std::ptr::null_mut;
use std::slice::from_raw_parts;

use dpapi::rpc::auth::AuthError;
use dpapi::{Authentication, CryptProtectSecretArgs, CryptUnprotectSecretArgs, Error};
use dpapi_native_transport::NativeTransport;
use ffi_types::common::{Dword, LpByte, LpCByte, LpCStr, LpCUuid, LpDword, LpVoid};
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use sspi::{KdcResolution, KerberosConfig};
use tokio::runtime::Builder;
use url::Url;
use uuid::Uuid;

use self::api::{n_crypt_protect_secret, n_crypt_unprotect_secret};

// https://learn.microsoft.com/en-us/windows/win32/api/ncryptprotect/nf-ncryptprotect-ncryptprotectsecret#return-value
const ERROR_SUCCESS: u32 = 0;
const NTE_INVALID_PARAMETER: u32 = 0x80090027;
const NTE_BUFFER_TOO_SMALL: u32 = 0x80090028;
const NTE_INTERNAL_ERROR: u32 = 0x8009002d;
const NTE_NO_MEMORY: u32 = 0x8009000e;
const HRESULT_ERROR_ACCESS_DENIED: u32 = 0x80070005;

/// Returns `status` if it is a failure HRESULT, or [NTE_INTERNAL_ERROR] otherwise.
///
/// Error codes from the domain or KDC are untrusted, and one without the severity bit set would make a failed call
/// look successful to a caller checking `FAILED(status)` or `status != ERROR_SUCCESS`.
fn failure_status(status: u32) -> u32 {
    const HRESULT_SEVERITY_ERROR: u32 = 0x8000_0000;

    if status & HRESULT_SEVERITY_ERROR == 0 {
        error!(status, "Error status is not a failure HRESULT");

        NTE_INTERNAL_ERROR
    } else {
        status
    }
}

/// Callback that resolves a logical target RPC destination (for example `tcp://dc.example.com:135`)
/// into the actual connection URL (`tcp://`, `ws://`, or `wss://`), including any auth query parameters.
///
/// We need a callback because the dynamic RPC port is only learned after querying the Endpoint Mapper on port 135.
///
/// Parameters:
/// * `user_data` is the opaque pointer passed to [DpapiProtectSecret] or [DpapiUnprotectSecret].
/// * `destination` is the null-terminated UTF-8 logical destination of the RPC connection.
/// * `url_buf` is the connection URL buffer, allocated by the caller.
/// * `url_len` is the connection URL length in bytes.
///   On input, it is the buffer size in bytes.
///   On output, it is the length of the UTF-8 connection URL written to the buffer, without a null terminator.
///
/// Returns 0 on success.
/// When the URL does not fit, the callback sets `url_len` to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
/// It is then called once more for the same destination with a buffer of that size, up to 65534 bytes;
/// on that retry the callback must write the same URL obtained on the first call.
/// Any other value is a failure.
type ResolveDpapiConnectionUrlFn = unsafe extern "system" fn(LpVoid, LpCStr, LpByte, LpDword) -> u32;

fn parse_authentication(mode: Dword, has_kdc: bool) -> Result<Authentication, u32> {
    match mode {
        0 => Ok(Authentication::Negotiate),
        1 => Ok(Authentication::Kerberos),
        2 if !has_kdc => Ok(Authentication::Ntlm),
        _ => Err(NTE_INVALID_PARAMETER),
    }
}

/// # Safety
///
/// A non-null pointer must remain readable and unchanged through the terminating NUL during the copy.
unsafe fn copy_kdc_proxy_url(kdc_proxy_url: LpCStr) -> Result<SecretString, u32> {
    if kdc_proxy_url.is_null() {
        return Ok(SecretString::default());
    }

    // SAFETY: The caller provides a readable C string and we checked for null above.
    unsafe { CStr::from_ptr(kdc_proxy_url.cast()) }
        .to_str()
        .map(SecretString::from)
        .map_err(|_| NTE_INVALID_PARAMETER)
}

fn parse_kerberos_config(
    kdc_proxy_url: &str,
    client_computer_name: Option<&str>,
) -> Result<Option<KerberosConfig>, u32> {
    if kdc_proxy_url.is_empty() {
        return Ok(None);
    }

    let url = Url::parse(kdc_proxy_url).map_err(|_| NTE_INVALID_PARAMETER)?;
    if !matches!(url.scheme(), "http" | "https" | "tcp") || url.host().is_none() {
        return Err(NTE_INVALID_PARAMETER);
    }

    let host = match client_computer_name {
        Some(name) => name.to_owned(),
        None => whoami::hostname().map_err(|_| NTE_INTERNAL_ERROR)?,
    };

    Ok(Some(KerberosConfig::new(KdcResolution::KdcUrl(Some(url)), host)))
}

/// Encrypts the secret using the DPAPI.
///
/// This function simulated the `NCryptProtectSecret` function. Encryption requires making RPCs call to the domain.
///
/// Note:
/// - Do not use the IP address for target server hostname.
/// - The `username` can be specified in FQDN (DOMAIN\username) or UPN (username@domain) format.
///
/// # Safety
///
/// Input parameters must meet the following requirements:
///
/// * `secret` must be a non-null, properly-aligned pointer to the secret buffer, valid for reads of `secret_len` bytes.
/// * `sid` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the SID.
/// * `root_key` must be a valid pointer to the root key UUID, which does not need to be aligned. This parameter is optional and can be NULL.
/// * `server` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the target server hostname.
/// * `username` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the username.
/// * `password` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the user's password.
/// * `computer_name` must be a pointer to a valid, null-terminated UTF-8 C string representing the client's computer name.
///   This parameter can be NULL. If it's NULL, the current computer name will be used.
/// * `resolve_dpapi_connection_url_fn` must be non-NULL and safe to call with `resolve_dpapi_connection_url_user_data`
///   and valid parameters. It receives the logical target destination URL (for example `tcp://dc.example.com:135`)
///   and writes the actual UTF-8 `tcp://`, `ws://`, or `wss://` connection URL into the caller-allocated buffer
///   without a null terminator.
///   It receives the buffer size in its `url_len` parameter and must not write past it.
///   When the URL does not fit, it sets `url_len` to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
///   It is then called once more for the same destination with a buffer of that size, up to 65534 bytes;
///   on that retry the callback must write the same URL obtained on the first call.
/// * `resolve_dpapi_connection_url_user_data` is an opaque pointer forwarded verbatim to
///   `resolve_dpapi_connection_url_fn` for the duration of this call. It may be NULL if the callback does not use it.
/// * `kdc_proxy_url` must be NULL or a valid, null-terminated UTF-8 KDC proxy URL (`http`, `https`, or `tcp`).
/// * `authentication` selects Negotiate (0), Kerberos only (1), or NTLM only without a KDC URL (2).
/// * `blob` must be a non-null, properly-aligned pointer to the output buffer containing DPAPI blob, valid for reads of `blob_len` bytes.
///   The caller is responsible for freeing the memory using the [DpapiFree] function.
/// * `blob_len` must be a non-null, valid pointer to the length of the output `blob` buffer.
///
/// On failure, `*blob` is set to NULL and `*blob_len` to 0 whenever both pointers are non-null.
///
/// MSDN:
/// * [NCryptProtectSecret function (`ncryptprotect.h`)](https://learn.microsoft.com/en-us/windows/win32/api/ncryptprotect/nf-ncryptprotect-ncryptprotectsecret).
#[instrument(skip_all)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DpapiProtectSecret(
    secret: LpCByte,
    secret_len: Dword,
    sid: LpCStr,
    root_key: LpCUuid,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    resolve_dpapi_connection_url_fn: Option<ResolveDpapiConnectionUrlFn>,
    resolve_dpapi_connection_url_user_data: LpVoid,
    kdc_proxy_url: LpCStr,
    authentication: Dword,
    blob: *mut LpByte,
    blob_len: *mut Dword,
) -> u32 {
    catch_panic! {
        check_null!(blob);
        check_null!(blob_len);

        // Every error path below leaves the outputs defined, so a caller that frees them on failure stays sound.
        // SAFETY: `blob` is guaranteed to be non-null due to the prior check.
        unsafe {
            *blob = null_mut();
        }
        // SAFETY: `blob_len` is guaranteed to be non-null due to the prior check.
        unsafe {
            *blob_len = 0;
        }

        check_null!(secret);
        check_null!(sid);
        check_null!(server);
        check_null!(username);
        check_null!(password);

        let Some(resolve_fn) = resolve_dpapi_connection_url_fn else {
            error!("resolve_dpapi_connection_url_fn is NULL");
            return NTE_INVALID_PARAMETER;
        };

        try_execute!(sspi::install_default_crypto_provider_if_necessary().map_err(|_| "failed to initialize default crypto provider"), NTE_INTERNAL_ERROR);

        // UNTESTED: The secret copy is wrapped in `SecretSlice` before any fallible step, so it is zeroed on every return path.
        // Keep it wrapped from the moment it is copied when reordering the parameter parsing below.
        let secret: SecretSlice<u8> =
            // SAFETY:
            // - `secret` is non-null and properly-aligned.
            // - The memory region `secret` points to is valid for reads of `secret_len` elements.
            unsafe { from_raw_parts(secret, try_execute!(secret_len.try_into(), NTE_INVALID_PARAMETER)) }.to_owned().into();
        let sid = try_execute!(
            // SAFETY:
            // - `sid` is guaranteed to be non-null due to the prior check.
            // - The memory region `sid` contains a valid null-terminator at the end of string.
            // - The memory region `sid` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(sid.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        )
        .to_owned();
        let root_key_id = if !root_key.is_null() {
            // SAFETY:
            // - `root_key` is guaranteed to be non-null due to the prior check.
            // - `root_key` points to a valid UUID, which callers may place at an unaligned address in a packed structure.
            let id = unsafe { root_key.read_unaligned() };
            let root_key = Uuid::from_fields(id.data1, id.data2, id.data3, &id.data4);

            Some(root_key)
        } else {
            None
        };
        let server = try_execute!(
            // SAFETY:
            // - `server` is guaranteed to be non-null due to the prior check.
            // - The memory region `server` contains a valid null-terminator at the end of string.
            // - The memory region `server` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(server.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        );
        let username = try_execute!(
            // SAFETY:
            // - `username` is guaranteed to be non-null due to the prior check.
            // - The memory region `username` contains a valid null-terminator at the end of string.
            // - The memory region `username` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(username.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        );
        // UNTESTED: The password copy is wrapped in `SecretString` at once, so it is zeroed on every return path.
        let password: SecretString = try_execute!(
            // SAFETY:
            // - `password` is guaranteed to be non-null due to the prior check.
            // - The memory region `password` contains a valid null-terminator at the end of string.
            // - The memory region `password` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(password.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        )
        .to_owned()
        .into();
        let client_computer_name = if !computer_name.is_null() {
            Some(
                try_execute!(
                    // SAFETY:
                    // - `computer_name` is guaranteed to be non-null due to the prior check.
                    // - The memory region `computer_name` contains a valid null-terminator at the end of string.
                    // - The memory region `computer_name` points to is valid for reads of bytes up to and including null-terminator.
                    unsafe { CStr::from_ptr(computer_name.cast()) }.to_str(),
                    NTE_INVALID_PARAMETER
                )
                .to_owned(),
            )
        } else {
            None
        };

        // SAFETY: The C function pointer and `user_data` meet the caller contract for the duration of this call.
        let resolve_dpapi_connection_url = unsafe {
            connection_url::resolve_dpapi_connection_url_fn(resolve_fn, resolve_dpapi_connection_url_user_data)
        };
        // SAFETY: `kdc_proxy_url` meets the precondition per caller contract.
        let kerberos_config = match unsafe { copy_kdc_proxy_url(kdc_proxy_url) }
            .and_then(|url| parse_kerberos_config(url.expose_secret(), client_computer_name.as_deref()))
        {
            Ok(config) => config,
            Err(status) => return status,
        };
        let authentication = match parse_authentication(authentication, kerberos_config.is_some()) {
            Ok(mode) => mode,
            Err(status) => return status,
        };
        let mut network_client = network_client::SyncNetworkClient;

        let runtime  = try_execute!(Builder::new_current_thread().enable_all().build(), NTE_INTERNAL_ERROR);
        let blob_data = try_execute!(
            runtime.block_on(n_crypt_protect_secret::<NativeTransport>(
                CryptProtectSecretArgs {
                    authentication,
                    data: secret,
                    sid,
                    root_key_id,
                    server,
                    resolve_dpapi_connection_url,
                    username,
                    password,
                    client_computer_name,
                    network_client: &mut network_client,
                    kerberos_config,
                }
            )),
            NTE_INTERNAL_ERROR
        );

        if blob_data.is_empty() {
            error!("Output DPAPI blob is empty");
            return NTE_INTERNAL_ERROR;
        }
        // Converted before the allocation, so no error path after it leaves `*blob` pointing to the allocation.
        let blob_data_len = try_execute!(blob_data.len().try_into(), NTE_INTERNAL_ERROR);

        let blob_buf = output::allocate(blob_data.as_ref());
        if blob_buf.is_null() {
            error!("Failed to allocate memory for the output DPAPI blob: blob buf pointer is NULL");
            return NTE_NO_MEMORY;
        }

        // SAFETY: `blob` is guaranteed to be non-null due to the prior check.
        unsafe {
            *blob = blob_buf;
        }

        // SAFETY: `blob_len` is guaranteed to be non-null due to the prior check.
        unsafe {
            *blob_len = blob_data_len;
        }

        ERROR_SUCCESS
    }
}

/// Decrypt the DPAPI blob.
///
/// This function simulated the `NCryptUnprotectSecret` function. Decryption requires making RPC calls to the domain.
///
/// Note:
/// - Do not use the IP address for target server hostname.
/// - The `username` can be specified in FQDN (DOMAIN\username) or UPN (username@domain) format.
///
/// # Safety
///
/// Input parameters must meet the following requirements:
///
/// * `blob` must be a non-null, properly-aligned pointer to the DPAPI blob buffer, valid for reads of `blob_len` bytes.
/// * `server` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the target server hostname.
/// * `username` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the username.
/// * `password` must be a non-null pointer to a valid, null-terminated UTF-8 C string representing the user's password.
/// * `computer_name` must be a pointer to a valid, null-terminated UTF-8 C string representing the client's computer name.
///   This parameter can be NULL. If it's NULL, the current computer name will be used.
/// * `resolve_dpapi_connection_url_fn` must be non-NULL and safe to call with `resolve_dpapi_connection_url_user_data`
///   and valid parameters. It receives the logical target destination URL (for example `tcp://dc.example.com:135`)
///   and writes the actual UTF-8 `tcp://`, `ws://`, or `wss://` connection URL into the caller-allocated buffer
///   without a null terminator.
///   It receives the buffer size in its `url_len` parameter and must not write past it.
///   When the URL does not fit, it sets `url_len` to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
///   It is then called once more for the same destination with a buffer of that size, up to 65534 bytes;
///   on that retry the callback must write the same URL obtained on the first call.
/// * `resolve_dpapi_connection_url_user_data` is an opaque pointer forwarded verbatim to
///   `resolve_dpapi_connection_url_fn` for the duration of this call. It may be NULL if the callback does not use it.
/// * `kdc_proxy_url` must be NULL or a valid, null-terminated UTF-8 KDC proxy URL (`http`, `https`, or `tcp`).
/// * `authentication` selects Negotiate (0), Kerberos only (1), or NTLM only without a KDC URL (2).
/// * `secret` must be a non-null, properly-aligned pointer to the output buffer containing decrypted secret, valid for reads of `secret_len` bytes.
///   The caller is responsible for freeing the memory using the [DpapiFree] function.
/// * `secret_len` must be a non-null, valid pointer to the length of the output `secret` buffer.
///
/// On failure, `*secret` is set to NULL and `*secret_len` to 0 whenever both pointers are non-null.
///
/// MSDN:
/// * [NCryptUnprotectSecret function (ncryptprotect.h)](https://learn.microsoft.com/en-us/windows/win32/api/ncryptprotect/nf-ncryptprotect-ncryptunprotectsecret).
///
/// These error codes an be returned, in addition to the MS ones:
/// * 0x80090340 SEC_E_KDC_INVALID_REQUEST: Kerberos authentication failed
/// * 0x80070005: Access to the decryption key was denied
#[instrument(skip_all)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DpapiUnprotectSecret(
    blob: LpCByte,
    blob_len: Dword,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    resolve_dpapi_connection_url_fn: Option<ResolveDpapiConnectionUrlFn>,
    resolve_dpapi_connection_url_user_data: LpVoid,
    kdc_proxy_url: LpCStr,
    authentication: Dword,
    secret: *mut LpByte,
    secret_len: *mut Dword,
) -> u32 {
    catch_panic! {
        check_null!(secret);
        check_null!(secret_len);

        // Every error path below leaves the outputs defined, so a caller that frees them on failure stays sound.
        // SAFETY: `secret` is guaranteed to be non-null due to the prior check.
        unsafe {
            *secret = null_mut();
        }
        // SAFETY: `secret_len` is guaranteed to be non-null due to the prior check.
        unsafe {
            *secret_len = 0;
        }

        check_null!(blob);
        check_null!(server);
        check_null!(username);
        check_null!(password);

        let Some(resolve_fn) = resolve_dpapi_connection_url_fn else {
            error!("resolve_dpapi_connection_url_fn is NULL");
            return NTE_INVALID_PARAMETER;
        };

        try_execute!(sspi::install_default_crypto_provider_if_necessary().map_err(|_| "failed to initialize default crypto provider"), NTE_INTERNAL_ERROR);

        // SAFETY:
        // - `blob` is non-null and properly-aligned.
        // - The memory region `blob` points to is valid for reads of `blob_len` elements.
        let blob = unsafe { from_raw_parts(blob, try_execute!(blob_len.try_into(), NTE_INVALID_PARAMETER)) };
        let server = try_execute!(
            // SAFETY:
            // - `server` is guaranteed to be non-null due to the prior check.
            // - The memory region `server` contains a valid null-terminator at the end of string.
            // - The memory region `server` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(server.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        );
        let username = try_execute!(
            // SAFETY:
            // - `username` is guaranteed to be non-null due to the prior check.
            // - The memory region `username` contains a valid null-terminator at the end of string.
            // - The memory region `username` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(username.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        );
        // UNTESTED: The password copy is wrapped in `SecretString` at once, so it is zeroed on every return path.
        let password: SecretString = try_execute!(
            // SAFETY:
            // - `password` is guaranteed to be non-null due to the prior check.
            // - The memory region `password` contains a valid null-terminator at the end of string.
            // - The memory region `password` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(password.cast()) }.to_str(),
            NTE_INVALID_PARAMETER
        )
        .to_owned()
        .into();
        let client_computer_name = if !computer_name.is_null() {
            Some(
                try_execute!(
                    // SAFETY:
                    // - `computer_name` is guaranteed to be non-null due to the prior check.
                    // - The memory region `computer_name` contains a valid null-terminator at the end of string.
                    // - The memory region `computer_name` points to is valid for reads of bytes up to and including null-terminator.
                    unsafe { CStr::from_ptr(computer_name.cast()) }.to_str(),
                    NTE_INVALID_PARAMETER
                )
                .to_owned(),
            )
        } else {
            None
        };

        // SAFETY: The C function pointer and `user_data` meet the caller contract for the duration of this call.
        let resolve_dpapi_connection_url = unsafe {
            connection_url::resolve_dpapi_connection_url_fn(resolve_fn, resolve_dpapi_connection_url_user_data)
        };
        // SAFETY: `kdc_proxy_url` meets the precondition per caller contract.
        let kerberos_config = match unsafe { copy_kdc_proxy_url(kdc_proxy_url) }
            .and_then(|url| parse_kerberos_config(url.expose_secret(), client_computer_name.as_deref()))
        {
            Ok(config) => config,
            Err(status) => return status,
        };
        let authentication = match parse_authentication(authentication, kerberos_config.is_some()) {
            Ok(mode) => mode,
            Err(status) => return status,
        };
        let mut network_client = network_client::SyncNetworkClient;

        let runtime  = try_execute!(Builder::new_current_thread().enable_all().build(), NTE_INTERNAL_ERROR);
        let secret_data_result = runtime.block_on(n_crypt_unprotect_secret::<NativeTransport>(
                CryptUnprotectSecretArgs {
                    authentication,
                    blob,
                    server,
                    resolve_dpapi_connection_url,
                    username,
                    password,
                    client_computer_name,
                    kerberos_config,
                    network_client: &mut network_client
                }));

        let secret_data = match secret_data_result {
            Ok(secret_data) => secret_data,
            Err(Error::Auth(AuthError::Sspi(sspi_error))) => {
                error!(error = %sspi_error, "Authentication failed");
                return failure_status(u32::from(sspi_error.error_type));
            },
            Err(Error::Gkdi(dpapi::gkdi::GkdiError::BadHresult(hresult))) => {
                error!(hresult, "GetKey call failed");
                return failure_status(hresult);
            },
            Err(Error::Gkdi(dpapi::gkdi::GkdiError::IsNotAuthorized)) => { return HRESULT_ERROR_ACCESS_DENIED },
            Err(err) => {
                error!(%err, "an error occurred");
                return NTE_INTERNAL_ERROR
            }
        };

        if secret_data.expose_secret().is_empty() {
            error!("Decrypted secret is empty.");
            return NTE_INTERNAL_ERROR;
        }
        // Converted before the allocation, so no error path after it leaves `*secret` pointing to the allocation.
        let secret_data_len = try_execute!(secret_data.expose_secret().len().try_into(), NTE_INTERNAL_ERROR);

        let secret_buf = output::allocate(secret_data.expose_secret());
        if secret_buf.is_null() {
            error!("Failed to allocate memory for the output DPAPI blob: blob buf pointer is NULL.");
            return NTE_NO_MEMORY;
        }

        // SAFETY: `secret` is guaranteed to be non-null due to the prior check.
        unsafe {
            *secret = secret_buf;
        }

        // SAFETY: `secret_len` is guaranteed to be non-null due to the prior check.
        unsafe {
            *secret_len = secret_data_len;
        }

        ERROR_SUCCESS
    }
}

/// Frees the memory allocated by [DpapiProtectSecret] and [DpapiUnprotectSecret] functions.
///
/// Passing NULL does nothing and returns `ERROR_SUCCESS`, as `LocalFree` does for the outputs of the Windows functions,
/// so a caller can free the outputs after a failure, which sets them to NULL.
///
/// # Safety
///
/// `buf` must be NULL or a valid pointer to the memory allocated by the [DpapiProtectSecret] or
/// [DpapiUnprotectSecret] functions.
#[instrument(skip_all)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DpapiFree(buf: LpCByte) -> u32 {
    catch_panic! {
        if buf.is_null() {
            return ERROR_SUCCESS;
        }

        // The buffer is wiped before it is freed, because it can hold a decrypted secret; see the `output` module.
        //
        // SAFETY: `buf` was returned by the `DpapiProtectSecret` or `DpapiUnprotectSecret` functions and is not freed yet.
        unsafe { output::free(buf.cast_mut()) };

        ERROR_SUCCESS
    }
}

#[cfg(test)]
#[expect(
    clippy::undocumented_unsafe_blocks,
    reason = "undocumented unsafe is acceptable in tests"
)]
mod tests {
    //! These tests simulate `DpapiProtectSecret`, `DpapiUnprotectSecret`, and `DpapiFree` function calls.
    //! Run them under [Miri](https://github.com/rust-lang/miri): `cargo +nightly miri test`.
    //!
    //! They check only the FFI layer, not the correctness of the DPAPI functions.

    use std::ptr::{NonNull, null, null_mut};

    use super::*;

    /// Protects and unprotects a secret using the supplied connection-URL resolver callback.
    fn protect_unprotect_round_trip(
        resolve_fn: ResolveDpapiConnectionUrlFn,
        user_data: LpVoid,
        kdc_proxy_url: *const u8,
        authentication: Dword,
    ) {
        let secret = b"secret-to-encrypt";
        let secret_len: u32 = secret.len().try_into().expect("secret length must fit into u32");
        let sid = "S-1-5-21-1485435871-894665558-560847465-1104\0";
        let server = "win-956cqossjtf.tbt.com\0";
        let username = "t2@tbt.com\0";
        let password = "qqqQQQ111!!!\0";
        let mut blob: LpByte = null_mut();
        let mut blob_len = 0;

        let result = unsafe {
            DpapiProtectSecret(
                secret.as_ptr(),
                secret_len,
                sid.as_ptr(),
                null(),
                server.as_ptr(),
                username.as_ptr(),
                password.as_ptr(),
                null(),
                Some(resolve_fn),
                user_data,
                kdc_proxy_url,
                authentication,
                &mut blob,
                &mut blob_len,
            )
        };

        assert_eq!(result, ERROR_SUCCESS);
        assert!(!blob.is_null());
        assert!(blob_len > 0);

        let mut decrypted_secret: LpByte = null_mut();
        let mut secret_len = 0;

        let result = unsafe {
            DpapiUnprotectSecret(
                blob,
                blob_len,
                server.as_ptr(),
                username.as_ptr(),
                password.as_ptr(),
                null(),
                Some(resolve_fn),
                user_data,
                kdc_proxy_url,
                authentication,
                &mut decrypted_secret,
                &mut secret_len,
            )
        };

        assert_eq!(result, ERROR_SUCCESS);
        assert!(!decrypted_secret.is_null());
        assert!(secret_len > 0);

        unsafe { DpapiFree(blob) };
        unsafe { DpapiFree(decrypted_secret) };
    }

    /// Calls `DpapiUnprotectSecret` with outputs pre-set to garbage and returns the status and outputs.
    fn unprotect_failing_with_hresult(hresult: u32) -> (u32, LpByte, Dword) {
        let blob = b"DPAPI_blob";
        let blob_len: u32 = blob.len().try_into().expect("blob length must fit into u32");
        let mut secret: LpByte = NonNull::dangling().as_ptr();
        let mut secret_len = Dword::MAX;

        api::fail_next_call_with_hresult(hresult);
        let status = unsafe {
            DpapiUnprotectSecret(
                blob.as_ptr(),
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                Some(api::resolve_direct_tcp),
                null_mut(),
                null(),
                0,
                &mut secret,
                &mut secret_len,
            )
        };

        (status, secret, secret_len)
    }

    // oracle: spec MS-ERREF §2.1 HRESULT
    #[test]
    fn unprotect_secret_never_reports_success_for_server_success_hresult() {
        for (name, hresult) in [("S_OK", 0), ("S_FALSE", 1)] {
            let (status, secret, secret_len) = unprotect_failing_with_hresult(hresult);

            assert!(status & 0x8000_0000 != 0, "{name}: status {status:#x} is not a failure");
            assert!(secret.is_null(), "{name}: secret is not NULL");
            assert_eq!(secret_len, 0, "{name}: secret length is not 0");
        }
    }

    #[test]
    fn protect_secret_clears_outputs_on_error() {
        let secret = b"secret-to-encrypt";
        let secret_len: u32 = secret.len().try_into().expect("secret length must fit into u32");
        let mut blob: LpByte = NonNull::dangling().as_ptr();
        let mut blob_len = Dword::MAX;

        api::fail_next_call_with_hresult(HRESULT_ERROR_ACCESS_DENIED);
        let status = unsafe {
            DpapiProtectSecret(
                secret.as_ptr(),
                secret_len,
                c"S-1-5-21-1485435871-894665558-560847465-1104".as_ptr().cast(),
                null(),
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                Some(api::resolve_direct_tcp),
                null_mut(),
                null(),
                0,
                &mut blob,
                &mut blob_len,
            )
        };

        assert_ne!(status, ERROR_SUCCESS);
        assert!(blob.is_null());
        assert_eq!(blob_len, 0);
    }

    #[test]
    fn protect_secret_clears_outputs_when_an_input_is_null() {
        let secret = b"secret-to-encrypt";
        let secret_len: u32 = secret.len().try_into().expect("secret length must fit into u32");
        let mut blob: LpByte = NonNull::dangling().as_ptr();
        let mut blob_len = Dword::MAX;

        let status = unsafe {
            DpapiProtectSecret(
                secret.as_ptr(),
                secret_len,
                null(),
                null(),
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                Some(api::resolve_direct_tcp),
                null_mut(),
                null(),
                0,
                &mut blob,
                &mut blob_len,
            )
        };

        // oracle: NCryptProtectSecret documentation, NTE_INVALID_PARAMETER: "One or more parameters are not valid."
        assert_eq!(status, NTE_INVALID_PARAMETER);
        assert!(blob.is_null());
        assert_eq!(blob_len, 0);
    }

    #[test]
    fn unprotect_secret_clears_outputs_when_an_input_is_null() {
        let mut secret: LpByte = NonNull::dangling().as_ptr();
        let mut secret_len = Dword::MAX;

        let status = unsafe {
            DpapiUnprotectSecret(
                null(),
                0,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                Some(api::resolve_direct_tcp),
                null_mut(),
                null(),
                0,
                &mut secret,
                &mut secret_len,
            )
        };

        // oracle: NCryptUnprotectSecret documentation, NTE_INVALID_PARAMETER: "One or more parameters are not valid."
        assert_eq!(status, NTE_INVALID_PARAMETER);
        assert!(secret.is_null());
        assert_eq!(secret_len, 0);
    }

    // oracle: mutant either export ignores the selected mechanism or swaps the two restricted modes.
    #[test]
    fn both_exports_forward_the_selected_authentication() {
        let _ = api::take_authentications();
        for (mode, expected) in [
            (0, Authentication::Negotiate),
            (1, Authentication::Kerberos),
            (2, Authentication::Ntlm),
        ] {
            protect_unprotect_round_trip(api::resolve_direct_tcp, null_mut(), null(), mode);
            assert_eq!(api::take_authentications(), [expected, expected]);
        }
    }

    // oracle: mutant either export accepts invalid options, returns the wrong status or leaves stale outputs.
    #[test]
    fn invalid_options_clear_both_exports_outputs() {
        assert_invalid_options(None, 0, null());
        assert_invalid_options(Some(api::resolve_direct_tcp), 3, null());
        assert_invalid_options(
            Some(api::resolve_direct_tcp),
            2,
            c"https://gateway.example.test/kdc".as_ptr().cast(),
        );
    }

    fn assert_invalid_options(resolver: Option<ResolveDpapiConnectionUrlFn>, mode: Dword, kdc: LpCStr) {
        let secret = b"secret-to-encrypt";
        let secret_len: u32 = secret.len().try_into().expect("secret length must fit into u32");
        let mut blob: LpByte = NonNull::dangling().as_ptr();
        let mut blob_len = Dword::MAX;

        let protect_status = unsafe {
            DpapiProtectSecret(
                secret.as_ptr(),
                secret_len,
                c"S-1-5-21-1485435871-894665558-560847465-1104".as_ptr().cast(),
                null(),
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                resolver,
                null_mut(),
                kdc,
                mode,
                &mut blob,
                &mut blob_len,
            )
        };
        assert_eq!(protect_status, NTE_INVALID_PARAMETER);
        assert!(blob.is_null());
        assert_eq!(blob_len, 0);

        let mut decrypted: LpByte = NonNull::dangling().as_ptr();
        let mut decrypted_len = Dword::MAX;
        let unprotect_status = unsafe {
            DpapiUnprotectSecret(
                secret.as_ptr(),
                secret_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                resolver,
                null_mut(),
                kdc,
                mode,
                &mut decrypted,
                &mut decrypted_len,
            )
        };
        assert_eq!(unprotect_status, NTE_INVALID_PARAMETER);
        assert!(decrypted.is_null());
        assert_eq!(decrypted_len, 0);
    }

    #[test]
    fn free_accepts_null() {
        // oracle: LocalFree documentation: "If the hMem parameter is NULL, LocalFree ignores the parameter".
        assert_eq!(unsafe { DpapiFree(null()) }, ERROR_SUCCESS);
    }

    #[test]
    fn protect_secret_accepts_unaligned_root_key() {
        let secret = b"secret-to-encrypt";
        let secret_len: u32 = secret.len().try_into().expect("secret length must fit into u32");
        let root_key = ffi_types::Uuid {
            data1: 0x0102_0304,
            data2: 0x0506,
            data3: 0x0708,
            data4: [9, 10, 11, 12, 13, 14, 15, 16],
        };
        // The GUID is placed one byte past an aligned address, as in a packed caller structure.
        #[repr(C, align(4))]
        struct AlignedBuf([u8; size_of::<ffi_types::Uuid>() + 1]);
        let mut root_key_buf = AlignedBuf([0; size_of::<ffi_types::Uuid>() + 1]);
        let unaligned_root_key = root_key_buf.0[1..].as_mut_ptr().cast::<ffi_types::Uuid>();
        unsafe { unaligned_root_key.write_unaligned(root_key) };
        let mut blob: LpByte = null_mut();
        let mut blob_len = 0;

        let status = unsafe {
            DpapiProtectSecret(
                secret.as_ptr(),
                secret_len,
                c"S-1-5-21-1485435871-894665558-560847465-1104".as_ptr().cast(),
                unaligned_root_key,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                Some(api::resolve_direct_tcp),
                null_mut(),
                null(),
                0,
                &mut blob,
                &mut blob_len,
            )
        };

        assert_eq!(status, ERROR_SUCCESS);
        unsafe { DpapiFree(blob) };
    }

    #[test]
    fn test_dpapi_protect_secret_direct_tcp() {
        let _ = api::take_kdc_urls();
        let _ = api::take_resolved_endpoints();
        protect_unprotect_round_trip(api::resolve_direct_tcp, null_mut(), null(), 0);
        assert_eq!(api::take_kdc_urls(), vec![None, None]);
        assert_eq!(
            api::take_resolved_endpoints(),
            vec![
                (
                    "tcp://win-956cqossjtf.tbt.com:135".to_owned(),
                    "tcp://win-956cqossjtf.tbt.com:135".to_owned(),
                ),
                (
                    "tcp://win-956cqossjtf.tbt.com:50123".to_owned(),
                    "tcp://win-956cqossjtf.tbt.com:50123".to_owned(),
                ),
                (
                    "tcp://win-956cqossjtf.tbt.com:135".to_owned(),
                    "tcp://win-956cqossjtf.tbt.com:135".to_owned(),
                ),
                (
                    "tcp://win-956cqossjtf.tbt.com:50123".to_owned(),
                    "tcp://win-956cqossjtf.tbt.com:50123".to_owned(),
                ),
            ]
        );
    }

    #[test]
    fn test_dpapi_protect_secret_ws_tunnel_with_user_data() {
        let _ = api::take_resolved_endpoints();
        let mut call_count: usize = 0;
        protect_unprotect_round_trip(
            api::resolve_ws_tunnel,
            std::ptr::from_mut(&mut call_count).cast(),
            null(),
            0,
        );
        assert_eq!(call_count, 4);
        let endpoints = api::take_resolved_endpoints();
        assert_eq!(endpoints.len(), 4);
        assert_eq!(endpoints[0].0, "tcp://win-956cqossjtf.tbt.com:135");
        assert!(endpoints[0].1.starts_with("wss://dg.tbt.com:7171/jet/fwd/tcp/"));
        assert_eq!(endpoints[1].0, "tcp://win-956cqossjtf.tbt.com:50123");
        assert!(endpoints[1].1.starts_with("wss://dg.tbt.com:7171/jet/fwd/tcp/"));
    }

    // oracle: mutant the parser reads the caller's buffer after the copy or accepts a lossy UTF-8 conversion.
    #[test]
    fn kdc_proxy_url_is_owned_before_parsing() {
        let mut input = b"https://gw.example.test/kdc\0".to_vec();
        let copy = unsafe { copy_kdc_proxy_url(input.as_ptr()) }.unwrap();
        input.fill(0);
        assert_eq!(copy.expose_secret(), "https://gw.example.test/kdc");
        assert_eq!(
            unsafe { copy_kdc_proxy_url(c"\xff".as_ptr().cast()) }.unwrap_err(),
            NTE_INVALID_PARAMETER
        );
    }

    #[test]
    fn kdc_proxy_url_is_forwarded_and_validated() {
        assert!(parse_kerberos_config("", None).unwrap().is_none());
        let _ = api::take_kdc_urls();
        let kdc_url = c"https://gw.example.com:7171/jet/KdcProxy/test-token";
        protect_unprotect_round_trip(api::resolve_direct_tcp, null_mut(), kdc_url.as_ptr().cast(), 0);
        assert_eq!(
            api::take_kdc_urls(),
            vec![
                Some("https://gw.example.com:7171/jet/KdcProxy/test-token".to_owned()),
                Some("https://gw.example.com:7171/jet/KdcProxy/test-token".to_owned()),
            ]
        );

        let blob = b"DPAPI_blob";
        let blob_len: u32 = blob.len().try_into().expect("blob length must fit into u32");
        for bad in [
            c"not a url",
            c"ws://gw.example.com/jet/KdcProxy/t",
            c"ftp://gw.example.com",
            c"udp://dc.example.com:88",
            c"tcp:dc.example.com",
        ] {
            let mut secret: LpByte = NonNull::dangling().as_ptr();
            let mut secret_len = Dword::MAX;
            let status = unsafe {
                DpapiUnprotectSecret(
                    blob.as_ptr(),
                    blob_len,
                    c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                    c"t2@tbt.com".as_ptr().cast(),
                    c"qqqQQQ111!!!".as_ptr().cast(),
                    null(),
                    Some(api::resolve_direct_tcp),
                    null_mut(),
                    bad.as_ptr().cast(),
                    0,
                    &mut secret,
                    &mut secret_len,
                )
            };
            assert_eq!(status, NTE_INVALID_PARAMETER);
            assert!(secret.is_null());
            assert_eq!(secret_len, 0);
        }
    }
}
