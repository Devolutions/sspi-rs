#[macro_use]
mod macros;
mod api;
mod network_client;
mod output;
mod session_token;

use std::ffi::CStr;
use std::ptr::{null, null_mut};
use std::slice::from_raw_parts;

use dpapi::rpc::auth::AuthError;
use dpapi::{CryptProtectSecretArgs, CryptUnprotectSecretArgs, Error};
use dpapi_native_transport::NativeTransport;
use dpapi_transport::ProxyOptions;
use ffi_types::common::{Dword, LpByte, LpCByte, LpCStr, LpCUuid, LpDword};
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

/// Type that represents a function for obtaining the session token.
///
/// We need it because we don't know the destination address in advance.
///
/// Parameters:
/// * `LpCUuid` is the session id.
/// * `LpCStr` is the destination of the proxied connection.
/// * `LpByte` is the session token buffer, allocated by the caller.
/// * `LpDword` is the session token length.
///   On input, it is the buffer size in bytes.
///   On output, it is the length of the UTF-8 session token written to the buffer, without a null terminator.
///
/// Returns 0 on success.
/// When the token does not fit, the callback sets the length to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
/// It is then called once more with a buffer of that size, up to 65536 bytes.
/// Any other value is a failure.
type GetSessionTokenFn = unsafe extern "system" fn(LpCUuid, LpCStr, LpByte, LpDword) -> u32;

/// Callback that returns a complete authenticated WebSocket tunnel URL (`ws://` or `wss://`) for a destination.
///
/// Unlike [`GetSessionTokenFn`], no client-chosen session ID is passed; the server selects the session ID and full URL.
///
/// Parameters:
/// * `LpCStr` is the target destination (for example `tcp://dc01.example.com:135`).
/// * `LpByte` is the UTF-8 tunnel URL buffer, allocated by the caller.
/// * `LpDword` is the URL length in bytes (input: buffer capacity; output: written length without a null terminator).
///
/// Returns 0 on success. When the URL does not fit, sets `*url_len` to the required length and returns
/// `NTE_BUFFER_TOO_SMALL` (`0x80090028`); it is then called once more with a buffer of that size, up to 65536 bytes.
type GetTunnelUrlFn = unsafe extern "system" fn(LpCStr, LpByte, LpDword) -> u32;

/// Extended options for [`DpapiProtectSecretEx`] and [`DpapiUnprotectSecretEx`].
///
/// Zero-initialize the struct and set `struct_size` to `size_of::<DpapiOptions>()`.
#[repr(C)]
pub struct DpapiOptions {
    /// Size of this struct in bytes (`size_of::<DpapiOptions>()`), checked for ABI compatibility.
    pub struct_size: Dword,
    /// Optional null-terminated UTF-8 KDC proxy URL (for example `https://gw.example.com:7171/jet/KdcProxy/<token>`).
    /// Pass NULL or an empty string to use default KDC resolution.
    pub kdc_proxy_url: LpCStr,
    /// Optional callback returning a complete `ws://` or `wss://` tunnel URL per RPC destination.
    /// Mutually exclusive with `proxy_url` / `get_session_token_fn`.
    pub get_tunnel_url_fn: Option<GetTunnelUrlFn>,
}

const DPAPI_OPTIONS_V1_SIZE: usize = std::mem::offset_of!(DpapiOptions, get_tunnel_url_fn);

struct ParsedOptions {
    kerberos_config: Option<KerberosConfig>,
    get_tunnel_url_fn: Option<GetTunnelUrlFn>,
}

/// Parses optional [`DpapiOptions`] into validated Rust settings.
///
/// Accepts both v1 (`struct_size == offset_of!(DpapiOptions, get_tunnel_url_fn)`) and full `size_of::<DpapiOptions>()`.
///
/// # Safety
///
/// `options` must be NULL or point to a valid, properly-aligned struct of at least `struct_size` bytes whose
/// non-null string fields point to valid, null-terminated UTF-8 C strings.
unsafe fn parse_dpapi_options(
    options: *const DpapiOptions,
    client_computer_name: Option<&str>,
) -> Result<ParsedOptions, u32> {
    if options.is_null() {
        return Ok(ParsedOptions {
            kerberos_config: None,
            get_tunnel_url_fn: None,
        });
    }

    // SAFETY: Caller guarantees `options` points to at least `size_of::<Dword>()` readable bytes at `struct_size`.
    let struct_size_ptr = unsafe { &raw const (*options).struct_size };
    // SAFETY: `struct_size_ptr` is valid, properly aligned, and readable.
    let struct_size = unsafe { struct_size_ptr.read() };
    let v1_size = Dword::try_from(DPAPI_OPTIONS_V1_SIZE).map_err(|_| NTE_INTERNAL_ERROR)?;
    let full_size = Dword::try_from(size_of::<DpapiOptions>()).map_err(|_| NTE_INTERNAL_ERROR)?;

    if struct_size != v1_size && struct_size != full_size {
        return Err(NTE_INVALID_PARAMETER);
    }

    // SAFETY: `struct_size >= v1_size` guarantees `kdc_proxy_url` is within the caller's struct.
    let kdc_proxy_url_ptr = unsafe { &raw const (*options).kdc_proxy_url };
    // SAFETY: `kdc_proxy_url_ptr` is valid, properly aligned, and readable.
    let kdc_proxy_url = unsafe { kdc_proxy_url_ptr.read() };

    let kerberos_config = if !kdc_proxy_url.is_null() {
        // SAFETY: Caller guarantees non-null `kdc_proxy_url` is a valid, null-terminated UTF-8 C string.
        let kdc_url_str = unsafe { CStr::from_ptr(kdc_proxy_url.cast()) }
            .to_str()
            .map_err(|_| NTE_INVALID_PARAMETER)?;

        if kdc_url_str.is_empty() {
            None
        } else {
            let kdc_url = Url::parse(kdc_url_str).map_err(|_| NTE_INVALID_PARAMETER)?;
            if !matches!(kdc_url.scheme(), "http" | "https" | "tcp" | "udp") {
                return Err(NTE_INVALID_PARAMETER);
            }

            let host = match client_computer_name {
                Some(name) => name.to_owned(),
                None => whoami::hostname().map_err(|_| NTE_INTERNAL_ERROR)?,
            };

            Some(KerberosConfig::new(KdcResolution::KdcUrl(Some(kdc_url)), host))
        }
    } else {
        None
    };

    let get_tunnel_url_fn = if struct_size == full_size {
        // SAFETY: `struct_size == full_size` guarantees `get_tunnel_url_fn` is within the caller's struct.
        let get_tunnel_url_ptr = unsafe { &raw const (*options).get_tunnel_url_fn };
        // SAFETY: `get_tunnel_url_ptr` is valid, properly aligned, and readable.
        unsafe { get_tunnel_url_ptr.read() }
    } else {
        None
    };

    Ok(ParsedOptions {
        kerberos_config,
        get_tunnel_url_fn,
    })
}

/// Builds validated [`ProxyOptions`] from either the legacy `(proxy_url, get_session_token_fn)` pair or
/// `get_tunnel_url_fn`, rejecting ambiguous calls that provide both.
///
/// # Safety
///
/// Non-null `proxy_url` must be a valid NUL-terminated UTF-8 C string, and any provided callback function pointer
/// must be safe to call per its FFI contract.
unsafe fn build_proxy_options(
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    get_tunnel_url_fn: Option<GetTunnelUrlFn>,
) -> Result<Option<ProxyOptions>, u32> {
    if let Some(get_tunnel_url_fn) = get_tunnel_url_fn {
        if !proxy_url.is_null() || get_session_token_fn.is_some() {
            return Err(NTE_INVALID_PARAMETER);
        }

        info!("Tunnel URL callback provided. Proceeding with server-assigned tunnel connection.");
        return Ok(Some(ProxyOptions::TunnelUrl {
            // SAFETY: Caller guarantees `get_tunnel_url_fn` is safe to invoke with valid parameters.
            get_tunnel_url: unsafe { session_token::tunnel_url_fn(get_tunnel_url_fn) },
        }));
    }

    if let (false, Some(get_session_token_fn)) = (proxy_url.is_null(), get_session_token_fn) {
        info!("Proxy parameters are not empty. Proceeding with tunnelled connection.");

        // SAFETY: `proxy_url` was checked non-null and points to a valid NUL-terminated UTF-8 C string.
        let proxy_url_str = unsafe { CStr::from_ptr(proxy_url.cast()) }
            .to_str()
            .map_err(|_| NTE_INVALID_PARAMETER)?;
        let parsed_proxy = Url::parse(proxy_url_str).map_err(|_| NTE_INVALID_PARAMETER)?;

        return Ok(Some(ProxyOptions::SessionToken {
            proxy: parsed_proxy,
            // SAFETY: Caller guarantees `get_session_token_fn` is safe to invoke with valid parameters.
            get_session_token: unsafe { session_token::session_token_fn(get_session_token_fn) },
        }));
    }

    info!("Proxy parameters are empty. Proceeding with direct connection.");
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
unsafe fn protect_secret_impl(
    secret: LpCByte,
    secret_len: Dword,
    sid: LpCStr,
    root_key: LpCUuid,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    options: *const DpapiOptions,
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

        // SAFETY: `options` meets the `parse_dpapi_options` precondition per the caller contract.
        let parsed_options = match unsafe { parse_dpapi_options(options, client_computer_name.as_deref()) } {
            Ok(parsed) => parsed,
            Err(status) => return status,
        };

        // SAFETY: Proxy parameters and callbacks meet the `build_proxy_options` preconditions per the caller contract.
        let proxy = match unsafe {
            build_proxy_options(proxy_url, get_session_token_fn, parsed_options.get_tunnel_url_fn)
        } {
            Ok(proxy) => proxy,
            Err(status) => return status,
        };
        let mut network_client = network_client::SyncNetworkClient;

        let runtime  = try_execute!(Builder::new_current_thread().enable_all().build(), NTE_INTERNAL_ERROR);
        let blob_data = try_execute!(
            runtime.block_on(n_crypt_protect_secret::<NativeTransport>(
                CryptProtectSecretArgs {
                    data: secret,
                    sid,
                    root_key_id,
                    server,
                    proxy,
                    username,
                    password,
                    client_computer_name,
                    network_client: &mut network_client,
                    kerberos_config: parsed_options.kerberos_config,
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

#[allow(clippy::too_many_arguments)]
unsafe fn unprotect_secret_impl(
    blob: LpCByte,
    blob_len: Dword,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    options: *const DpapiOptions,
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

        // SAFETY: `options` meets the `parse_dpapi_options` precondition per the caller contract.
        let parsed_options = match unsafe { parse_dpapi_options(options, client_computer_name.as_deref()) } {
            Ok(parsed) => parsed,
            Err(status) => return status,
        };

        // SAFETY: Proxy parameters and callbacks meet the `build_proxy_options` preconditions per the caller contract.
        let proxy = match unsafe {
            build_proxy_options(proxy_url, get_session_token_fn, parsed_options.get_tunnel_url_fn)
        } {
            Ok(proxy) => proxy,
            Err(status) => return status,
        };
        let mut network_client = network_client::SyncNetworkClient;

        let runtime  = try_execute!(Builder::new_current_thread().enable_all().build(), NTE_INTERNAL_ERROR);
        let secret_data_result = runtime.block_on(n_crypt_unprotect_secret::<NativeTransport>(
                CryptUnprotectSecretArgs {
                    blob,
                    server,
                    proxy,
                    username,
                    password,
                    client_computer_name,
                    kerberos_config: parsed_options.kerberos_config,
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
/// * `proxy_url` must be a valid pointer to a null-terminated UTF-8 C string representing the proxy address.
///   This parameter can be NULL.
/// * `get_session_token_fn` must be safe to call provided parameters are valid.
///   It receives the buffer size in its `token_len` parameter and must not write past it.
///   When the token does not fit, it sets `token_len` to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
///   It is then called once more with a buffer of that size, up to 65536 bytes.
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
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    blob: *mut LpByte,
    blob_len: *mut Dword,
) -> u32 {
    // SAFETY: Caller guarantees all pointer and callback preconditions match `protect_secret_impl`.
    unsafe {
        protect_secret_impl(
            secret,
            secret_len,
            sid,
            root_key,
            server,
            username,
            password,
            computer_name,
            proxy_url,
            get_session_token_fn,
            null(),
            blob,
            blob_len,
        )
    }
}

/// Extended variant of [`DpapiProtectSecret`] that accepts optional [`DpapiOptions`] (such as a per-call KDC proxy URL).
///
/// # Safety
///
/// All preconditions of [`DpapiProtectSecret`] apply. Additionally, `options` must be NULL or point to a valid,
/// properly-aligned [`DpapiOptions`] with `struct_size == size_of::<DpapiOptions>()` and valid UTF-8 C strings for any
/// non-null string fields.
#[instrument(skip_all)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DpapiProtectSecretEx(
    secret: LpCByte,
    secret_len: Dword,
    sid: LpCStr,
    root_key: LpCUuid,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    options: *const DpapiOptions,
    blob: *mut LpByte,
    blob_len: *mut Dword,
) -> u32 {
    // SAFETY: Caller guarantees all pointer, options, and callback preconditions match `protect_secret_impl`.
    unsafe {
        protect_secret_impl(
            secret,
            secret_len,
            sid,
            root_key,
            server,
            username,
            password,
            computer_name,
            proxy_url,
            get_session_token_fn,
            options,
            blob,
            blob_len,
        )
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
/// * `proxy_url` must be a valid pointer to a null-terminated UTF-8 C string representing the proxy address.
///   This parameter can be NULL.
/// * `get_session_token_fn` must be safe to call provided parameters are valid.
///   It receives the buffer size in its `token_len` parameter and must not write past it.
///   When the token does not fit, it sets `token_len` to the size it needs and returns `NTE_BUFFER_TOO_SMALL` (`0x80090028`).
///   It is then called once more with a buffer of that size, up to 65536 bytes.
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
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    secret: *mut LpByte,
    secret_len: *mut Dword,
) -> u32 {
    // SAFETY: Caller guarantees all pointer and callback preconditions match `unprotect_secret_impl`.
    unsafe {
        unprotect_secret_impl(
            blob,
            blob_len,
            server,
            username,
            password,
            computer_name,
            proxy_url,
            get_session_token_fn,
            null(),
            secret,
            secret_len,
        )
    }
}

/// Extended variant of [`DpapiUnprotectSecret`] that accepts optional [`DpapiOptions`] (such as a per-call KDC proxy URL).
///
/// # Safety
///
/// All preconditions of [`DpapiUnprotectSecret`] apply. Additionally, `options` must be NULL or point to a valid,
/// properly-aligned [`DpapiOptions`] with `struct_size == size_of::<DpapiOptions>()` and valid UTF-8 C strings for any
/// non-null string fields.
#[instrument(skip_all)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DpapiUnprotectSecretEx(
    blob: LpCByte,
    blob_len: Dword,
    server: LpCStr,
    username: LpCStr,
    password: LpCStr,
    computer_name: LpCStr,
    proxy_url: LpCStr,
    get_session_token_fn: Option<GetSessionTokenFn>,
    options: *const DpapiOptions,
    secret: *mut LpByte,
    secret_len: *mut Dword,
) -> u32 {
    // SAFETY: Caller guarantees all pointer, options, and callback preconditions match `unprotect_secret_impl`.
    unsafe {
        unprotect_secret_impl(
            blob,
            blob_len,
            server,
            username,
            password,
            computer_name,
            proxy_url,
            get_session_token_fn,
            options,
            secret,
            secret_len,
        )
    }
}

/// Frees the memory allocated by [DpapiProtectSecret], [DpapiProtectSecretEx], [DpapiUnprotectSecret], and
/// [DpapiUnprotectSecretEx] functions.
///
/// Passing NULL does nothing and returns `ERROR_SUCCESS`, as `LocalFree` does for the outputs of the Windows functions,
/// so a caller can free the outputs after a failure, which sets them to NULL.
///
/// # Safety
///
/// `buf` must be NULL or a valid pointer to the memory allocated by the [DpapiProtectSecret], [DpapiProtectSecretEx],
/// [DpapiUnprotectSecret], or [DpapiUnprotectSecretEx] functions.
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

    /// Protects and unprotects a secret. A null `proxy_url` with no token callback means no proxy.
    fn protect_unprotect_round_trip(proxy_url: *const u8, get_session_token: Option<GetSessionTokenFn>) {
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
                proxy_url,
                get_session_token,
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
                proxy_url,
                get_session_token,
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
                null(),
                None,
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
                null(),
                None,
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
                null(),
                None,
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
                null(),
                None,
                &mut secret,
                &mut secret_len,
            )
        };

        // oracle: NCryptUnprotectSecret documentation, NTE_INVALID_PARAMETER: "One or more parameters are not valid."
        assert_eq!(status, NTE_INVALID_PARAMETER);
        assert!(secret.is_null());
        assert_eq!(secret_len, 0);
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
                null(),
                None,
                &mut blob,
                &mut blob_len,
            )
        };

        assert_eq!(status, ERROR_SUCCESS);
        unsafe { DpapiFree(blob) };
    }

    #[test]
    fn test_dpapi_protect_secret() {
        protect_unprotect_round_trip(null(), None);
    }

    #[test]
    fn test_dpapi_protect_secret_proxied() {
        let proxy_url = "ws://dg.tbt.com:7171/\0";

        protect_unprotect_round_trip(proxy_url.as_ptr(), Some(api::get_session_token));
    }

    #[test]
    fn protect_and_unprotect_ex_forward_kdc_proxy_url() {
        let secret = b"secret-to-encrypt";
        let secret_len = Dword::try_from(secret.len()).expect("secret length fits into u32");
        let kdc_url = c"https://gw.example.com:7171/jet/KdcProxy/test-token";
        let options = DpapiOptions {
            struct_size: Dword::try_from(size_of::<DpapiOptions>()).expect("options size fits into u32"),
            kdc_proxy_url: kdc_url.as_ptr().cast(),
            get_tunnel_url_fn: None,
        };
        let mut blob: LpByte = null_mut();
        let mut blob_len = 0;

        let protect_status = unsafe {
            DpapiProtectSecretEx(
                secret.as_ptr(),
                secret_len,
                c"S-1-5-21-1485435871-894665558-560847465-1104".as_ptr().cast(),
                null(),
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                c"WORKSTATION".as_ptr().cast(),
                null(),
                None,
                &options,
                &mut blob,
                &mut blob_len,
            )
        };
        assert_eq!(protect_status, ERROR_SUCCESS);
        assert_eq!(
            api::take_last_kdc_url().as_deref(),
            Some("https://gw.example.com:7171/jet/KdcProxy/test-token")
        );

        let mut decrypted: LpByte = null_mut();
        let mut decrypted_len = 0;
        let unprotect_status = unsafe {
            DpapiUnprotectSecretEx(
                blob,
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                c"WORKSTATION".as_ptr().cast(),
                null(),
                None,
                &options,
                &mut decrypted,
                &mut decrypted_len,
            )
        };
        assert_eq!(unprotect_status, ERROR_SUCCESS);
        assert_eq!(
            api::take_last_kdc_url().as_deref(),
            Some("https://gw.example.com:7171/jet/KdcProxy/test-token")
        );

        unsafe { DpapiFree(blob) };
        unsafe { DpapiFree(decrypted) };
    }

    #[test]
    fn unprotect_ex_accepts_null_options_and_empty_kdc_proxy_url() {
        let blob = b"DPAPI_blob";
        let blob_len = Dword::try_from(blob.len()).expect("blob length fits into u32");

        let empty_opts = DpapiOptions {
            struct_size: Dword::try_from(size_of::<DpapiOptions>()).expect("options size fits into u32"),
            kdc_proxy_url: c"".as_ptr().cast(),
            get_tunnel_url_fn: None,
        };

        for options in [null(), &raw const empty_opts] {
            let mut secret: LpByte = null_mut();
            let mut secret_len = 0;
            let status = unsafe {
                DpapiUnprotectSecretEx(
                    blob.as_ptr(),
                    blob_len,
                    c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                    c"t2@tbt.com".as_ptr().cast(),
                    c"qqqQQQ111!!!".as_ptr().cast(),
                    null(),
                    null(),
                    None,
                    options,
                    &mut secret,
                    &mut secret_len,
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            assert_eq!(api::take_last_kdc_url(), None);
            unsafe { DpapiFree(secret) };
        }
    }

    #[test]
    fn unprotect_ex_rejects_bad_kdc_proxy_url_and_clears_outputs() {
        let blob = b"DPAPI_blob";
        let blob_len = Dword::try_from(blob.len()).expect("blob length fits into u32");

        for bad in [
            c"not a url",
            c"ws://gw.example.com/jet/KdcProxy/t",
            c"ftp://gw.example.com",
        ] {
            let options = DpapiOptions {
                struct_size: Dword::try_from(size_of::<DpapiOptions>()).expect("options size fits into u32"),
                kdc_proxy_url: bad.as_ptr().cast(),
                get_tunnel_url_fn: None,
            };
            let mut secret: LpByte = NonNull::dangling().as_ptr();
            let mut secret_len = Dword::MAX;

            let status = unsafe {
                DpapiUnprotectSecretEx(
                    blob.as_ptr(),
                    blob_len,
                    c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                    c"t2@tbt.com".as_ptr().cast(),
                    c"qqqQQQ111!!!".as_ptr().cast(),
                    c"WORKSTATION".as_ptr().cast(),
                    null(),
                    None,
                    &options,
                    &mut secret,
                    &mut secret_len,
                )
            };
            assert_eq!(status, NTE_INVALID_PARAMETER);
            assert!(secret.is_null());
            assert_eq!(secret_len, 0);
        }
    }

    #[test]
    fn unprotect_ex_rejects_wrong_options_struct_size_and_clears_outputs() {
        let blob = b"DPAPI_blob";
        let blob_len = Dword::try_from(blob.len()).expect("blob length fits into u32");
        let options = DpapiOptions {
            struct_size: 0,
            kdc_proxy_url: null(),
            get_tunnel_url_fn: None,
        };
        let mut secret: LpByte = NonNull::dangling().as_ptr();
        let mut secret_len = Dword::MAX;

        let status = unsafe {
            DpapiUnprotectSecretEx(
                blob.as_ptr(),
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                null(),
                None,
                &options,
                &mut secret,
                &mut secret_len,
            )
        };
        assert_eq!(status, NTE_INVALID_PARAMETER);
        assert!(secret.is_null());
        assert_eq!(secret_len, 0);
    }

    #[test]
    fn protect_and_unprotect_ex_use_tunnel_url_callback() {
        let secret = b"secret-to-encrypt";
        let secret_len = Dword::try_from(secret.len()).expect("secret length fits into u32");
        let options = DpapiOptions {
            struct_size: Dword::try_from(size_of::<DpapiOptions>()).expect("options size fits into u32"),
            kdc_proxy_url: null(),
            get_tunnel_url_fn: Some(api::get_tunnel_url),
        };
        let mut blob: LpByte = null_mut();
        let mut blob_len = 0;

        let protect_status = unsafe {
            DpapiProtectSecretEx(
                secret.as_ptr(),
                secret_len,
                c"S-1-5-21-1485435871-894665558-560847465-1104".as_ptr().cast(),
                null(),
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                null(),
                None,
                &options,
                &mut blob,
                &mut blob_len,
            )
        };
        assert_eq!(protect_status, ERROR_SUCCESS);
        assert_eq!(
            api::take_last_tunnel_url().as_deref(),
            Some("wss://dg.tbt.com:7171/jet/fwd/tcp/11111111-2222-3333-4444-555555555555?token=server-assigned-jwt")
        );

        let mut decrypted: LpByte = null_mut();
        let mut decrypted_len = 0;
        let unprotect_status = unsafe {
            DpapiUnprotectSecretEx(
                blob,
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                null(),
                None,
                &options,
                &mut decrypted,
                &mut decrypted_len,
            )
        };
        assert_eq!(unprotect_status, ERROR_SUCCESS);
        assert_eq!(
            api::take_last_tunnel_url().as_deref(),
            Some("wss://dg.tbt.com:7171/jet/fwd/tcp/11111111-2222-3333-4444-555555555555?token=server-assigned-jwt")
        );

        unsafe { DpapiFree(blob) };
        unsafe { DpapiFree(decrypted) };
    }

    #[test]
    fn unprotect_ex_accepts_v1_options_struct_size() {
        #[repr(C)]
        struct DpapiOptionsV1 {
            struct_size: Dword,
            kdc_proxy_url: LpCStr,
        }

        let v1_size = Dword::try_from(size_of::<DpapiOptionsV1>()).expect("v1 size fits into u32");
        assert_eq!(
            usize::try_from(v1_size).expect("u32 fits into usize"),
            DPAPI_OPTIONS_V1_SIZE
        );

        let kdc_url = c"https://gw.example.com:7171/jet/KdcProxy/v1-token";
        let options_v1 = DpapiOptionsV1 {
            struct_size: v1_size,
            kdc_proxy_url: kdc_url.as_ptr().cast(),
        };
        let blob = b"DPAPI_blob";
        let blob_len = Dword::try_from(blob.len()).expect("blob length fits into u32");
        let mut secret: LpByte = null_mut();
        let mut secret_len = 0;

        let status = unsafe {
            DpapiUnprotectSecretEx(
                blob.as_ptr(),
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                c"WORKSTATION".as_ptr().cast(),
                null(),
                None,
                (&raw const options_v1).cast::<DpapiOptions>(),
                &mut secret,
                &mut secret_len,
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
        assert_eq!(
            api::take_last_kdc_url().as_deref(),
            Some("https://gw.example.com:7171/jet/KdcProxy/v1-token")
        );
        assert_eq!(api::take_last_tunnel_url(), None);
        unsafe { DpapiFree(secret) };
    }

    #[test]
    fn unprotect_ex_rejects_conflicting_proxy_url_and_tunnel_url_callback() {
        let blob = b"DPAPI_blob";
        let blob_len = Dword::try_from(blob.len()).expect("blob length fits into u32");
        let options = DpapiOptions {
            struct_size: Dword::try_from(size_of::<DpapiOptions>()).expect("options size fits into u32"),
            kdc_proxy_url: null(),
            get_tunnel_url_fn: Some(api::get_tunnel_url),
        };
        let mut secret: LpByte = NonNull::dangling().as_ptr();
        let mut secret_len = Dword::MAX;

        let status = unsafe {
            DpapiUnprotectSecretEx(
                blob.as_ptr(),
                blob_len,
                c"win-956cqossjtf.tbt.com".as_ptr().cast(),
                c"t2@tbt.com".as_ptr().cast(),
                c"qqqQQQ111!!!".as_ptr().cast(),
                null(),
                c"ws://dg.tbt.com:7171/".as_ptr().cast(),
                Some(api::get_session_token),
                &options,
                &mut secret,
                &mut secret_len,
            )
        };
        assert_eq!(status, NTE_INVALID_PARAMETER);
        assert!(secret.is_null());
        assert_eq!(secret_len, 0);
    }
}
