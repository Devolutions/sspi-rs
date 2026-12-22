use std::ptr::{self, copy_nonoverlapping};
use std::slice::from_raw_parts;

#[cfg(feature = "tsssp")]
pub use ffi_types::sspi::{CredSspCred, CredSspSubmitType};
pub use ffi_types::sspi::{
    SEC_WINNT_AUTH_IDENTITY_ANSI, SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_VERSION,
    SEC_WINNT_AUTH_IDENTITY_VERSION_2, SecWinntAuthIdentityA, SecWinntAuthIdentityEx2, SecWinntAuthIdentityExA,
    SecWinntAuthIdentityExW, SecWinntAuthIdentityW,
};
use ffi_types::sspi::{SecWChar, SecurityStatus};
use libc::c_void;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice};
use sspi::utf16string::ZeroizedUtf16String;
use sspi::{AuthIdentityBuffers, CredentialsBuffers, Error, ErrorKind, NonEmpty, Result, Utf16String, Utf16StringExt};
#[cfg(feature = "scard")]
use sspi::{SmartCardIdentityBuffers, SmartCardType};
#[cfg(windows)]
use symbol_rename_macro::rename_symbol;
#[cfg(all(feature = "scard", target_os = "windows"))]
use windows::Win32::Security::Credentials::CredIsMarshaledCredentialW;
#[cfg(feature = "tsssp")]
use windows::Win32::Security::Credentials::{CREDUI_INFOW, CredUIPromptForWindowsCredentialsW};

use crate::utils::{credentials_str_into_bytes, into_raw_ptr};

/// Environment variable name for specifying PKCS11 module path.
pub const PKCS11_MODULE_PATH_ENV: &str = "SSPI_PKCS11_MODULE_PATH";

/// Path to the PEM file with the CA certificate used to verify the KDC certificate.
#[cfg(feature = "scard")]
pub const SCARD_CA_CERT_PATH_ENV: &str = "SSPI_SCARD_CA_CERT_PATH";

/// The CA certificate used to verify the KDC certificate.
///
/// *Note.* The variable value should be one-line base64 string containing ASN1 DER certificate data.
/// It takes precedence over [SCARD_CA_CERT_PATH_ENV].
#[cfg(feature = "scard")]
pub const SCARD_CA_CERT_DATA_ENV: &str = "SSPI_SCARD_CA_CERT_DATA";

/// Environment variable that makes the KDC certificate verification of the smart card logon mandatory.
///
/// It is read when a Kerberos or Negotiate context is created, and only `1` or `true` (case-insensitive) enable it.
pub(crate) const SCARD_ENFORCE_CA_ENV: &str = "SSPI_SCARD_ENFORCE_CA";

/// Returns auth identity version and flags.
///
/// # Safety
///
/// The `p_auth_data` must a non-null pointer to one of the following structures:
/// [`SecWinntAuthIdentityExW`], [`SecWinntAuthIdentityEx2`], or [`SecWinntAuthIdentityW`].
///
/// The specific structure is determined by casting the `p_auth_data` to `u32` to extract the version.
/// - If the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION`], then `p_auth_data` must point to a [`SecWinntAuthIdentityExW`].
/// - Else, if the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION_2`], then `p_auth_data` must point to a [`SecWinntAuthIdentityEx2`].
/// - Else, `p_auth_data` must point to a [`SecWinntAuthIdentityW`].
pub unsafe fn get_auth_data_identity_version_and_flags(p_auth_data: *const c_void) -> (u32, u32) {
    // SAFETY: `p_auth_data` is non-null due to the function's safety requirement.
    let auth_version = unsafe { *p_auth_data.cast::<u32>() };
    if auth_version == SEC_WINNT_AUTH_IDENTITY_VERSION {
        let auth_data = p_auth_data.cast::<SecWinntAuthIdentityExW>();
        // SAFETY:
        // - `auth_data` is non-null because it was cast from a non-null `p_auth_data`.
        // - `auth_data` points to a valid `SecWinntAuthIdentityExW`.
        (auth_version, unsafe { (*auth_data).flags })
    } else if auth_version == SEC_WINNT_AUTH_IDENTITY_VERSION_2 {
        let auth_data = p_auth_data.cast::<SecWinntAuthIdentityEx2>();
        // SAFETY:
        // - `auth_data` is non-null because it was cast from a non-null `p_auth_data`.
        // - `auth_data` points to a valid `SecWinntAuthIdentityEx2`.
        (auth_version, unsafe { (*auth_data).flags })
    } else {
        // SEC_WINNT_AUTH_IDENTITY
        let auth_data = p_auth_data.cast::<SecWinntAuthIdentityW>();
        // SAFETY:
        // - `auth_data` is non-null because it was cast from a non-null `p_auth_data`.
        // - `auth_data` points to a valid `SecWinntAuthIdentityW`.
        (auth_version, unsafe { (*auth_data).flags })
    }
}

/// Owns the packed credentials buffer returned by `CredUIPromptForWindowsCredentialsW`.
///
/// The buffer holds the user's password, so it is wiped before it is freed with `CoTaskMemFree`, as the function
/// documentation requires.
///
/// UNTESTED: the buffer must be wiped and freed on every path, including unpacking errors.
/// Otherwise, the plaintext password leaks and stays in process memory.
/// When changing the prompt code, keep the buffer in this guard until unpacking is done.
#[cfg(feature = "tsssp")]
struct PromptedCredentials {
    buffer: *mut c_void,
    len: u32,
}

#[cfg(feature = "tsssp")]
impl Drop for PromptedCredentials {
    fn drop(&mut self) {
        use windows::Win32::System::Com::CoTaskMemFree;

        let buffer = self.buffer.cast::<u8>();
        // `u32` always fits in `usize` on Windows targets.
        let len = usize::try_from(self.len).unwrap_or_default();
        for i in 0..len {
            // SAFETY: `CredUIPromptForWindowsCredentialsW` returned `buffer` with room for `len` bytes.
            let byte = unsafe { buffer.add(i) };
            // SAFETY: `byte` lies within the buffer.
            // A volatile write keeps the compiler from eliding the wipe of memory that is freed next.
            unsafe { ptr::write_volatile(byte, 0) };
        }

        // SAFETY: `CredUIPromptForWindowsCredentialsW` allocates the buffer with `CoTaskMemAlloc`.
        unsafe { CoTaskMemFree(Some(self.buffer.cast_const())) };
    }
}

/// The only one purpose of this function is to handle CredSSP credentials passed into the AcquireCredentialsHandle function.
///
/// # Safety
///
/// * The user must ensure that `p_auth_data` must be non-null and point to the valid [CredSspCred] structure.
#[cfg(feature = "tsssp")]
unsafe fn credssp_auth_data_to_identity_buffers(p_auth_data: *const c_void) -> Result<CredentialsBuffers> {
    use std::ptr::null_mut;

    use sspi::{U16CString, U16CStringExt};
    use windows::Win32::Foundation::{ERROR_SUCCESS, HWND};
    use windows::Win32::Graphics::Gdi::HBITMAP;
    use windows::Win32::Security::Credentials::CREDUIWIN_FLAGS;
    use windows::core::PCWSTR;

    // SAFETY:
    // - `p_auth_data` is non-null due to the function's safety requirement.
    // - `p_auth_data` points to a valid `CredSspCred`.
    let credssp_cred = unsafe { p_auth_data.cast::<CredSspCred>().as_ref() }.unwrap();

    if credssp_cred.submit_type == CredSspSubmitType::CredsspSubmitBufferBothOld {
        if credssp_cred.p_spnego_cred.is_null() {
            // When logging on using the saved (remembered) credentials, the mstsc sets the submit_type to CredSspSubmitType::CredsspSubmitBufferBothOld
            // and p_spnego_cred to NULL. Then the inner security package should use saved credentials in the Credentials Manager for the authentication.
            // But, unfortunately, we are unable to read those credentials because they are accessible only for Microsoft's security packages.
            //
            // [CRED_TYPE_DOMAIN_PASSWORD](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw)
            // The NTLM, Kerberos, and Negotiate authentication packages will automatically use this credential when connecting to the named target.
            // More info: https://blog.gentilkiwi.com/tag/cred_type_domain_password
            //
            // In this case, we just asked the user to re-enter the credentials.
            let message = U16CString::from_str("We're unable to load saved credentials")
                .expect("str does not contain nul")
                .to_bytes_with_nul();

            let caption = U16CString::from_str("Enter credentials")
                .expect("str does not contain nul")
                .to_bytes_with_nul();

            let cred_ui_info = CREDUI_INFOW {
                cbSize: size_of::<CREDUI_INFOW>().try_into()?,
                hwndParent: HWND::default(),
                pszMessageText: PCWSTR::from_raw(message.as_ptr().cast()),
                pszCaptionText: PCWSTR::from_raw(caption.as_ptr().cast()),
                hbmBanner: HBITMAP::default(),
            };
            let mut auth_package_count = 0;
            let mut out_buffer_size = 1024;
            let mut out_buffer = null_mut();

            // SAFETY:
            // - All non-null values are allocated by Rust inside the current function.
            // - All other (null and zero) values are allowed according to the function documentation.
            let result = unsafe {
                CredUIPromptForWindowsCredentialsW(
                    Some(&cred_ui_info),
                    0,
                    &mut auth_package_count,
                    None,
                    0,
                    &mut out_buffer,
                    &mut out_buffer_size,
                    None,
                    CREDUIWIN_FLAGS(0),
                )
            };

            if result != ERROR_SUCCESS.0 {
                return Err(Error::new(
                    ErrorKind::NoCredentials,
                    format!("Can not get user credentials: {result:0x?}"),
                ));
            }

            let out_buffer = PromptedCredentials {
                buffer: out_buffer,
                len: out_buffer_size,
            };

            // SAFETY:
            // `out_buffer` and `out_buffer_size` are initialized and valid because the result of
            // `CredUIPromptForWindowsCredentialsW` function is guaranteed to be successful due to the prior check.
            unsafe { unpack_sec_winnt_auth_identity_ex2_w_sized(out_buffer.buffer, out_buffer.len) }
        } else {
            // When we try to pass the plain password in the `ClearTextPassword` .rdp file property,
            // the CredSSP credentials will have the type `CredsspSubmitBufferBothOld` and
            // will be packed in the `SEC_WINNT_AUTH_IDENTITY_W` structure.
            //
            // Additional info:
            // * [ClearTextPassword](https://github.com/Devolutions/MsRdpEx/blob/a7978812cb31e363f4b536316bd59e1573e69384/README.md#extended-rdp-file-options)
            //
            // SAFETY:
            // - `credssp.p_spngeo_cred` is guaranteed to be non-null due to the prior check.
            // - `credssp_cred.p_spnego_cred` points to a valid and correct data.
            unsafe { auth_data_to_identity_buffers_w(credssp_cred.p_spnego_cred, &mut None) }
        }
    } else {
        if credssp_cred.p_spnego_cred.is_null() {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "CredSspCred's field p_spnego_cred cannot be null",
            ));
        }
        // SAFETY:
        // - `credssp.p_spngeo_cred` is guaranteed to be non-null due to the prior check.
        // - `credssp_cred.p_spnego_cred` points to a valid and correct data.
        unsafe { unpack_sec_winnt_auth_identity_ex2_w(credssp_cred.p_spnego_cred) }
    }
}

/// This function determines what format credentials have: ASCII or UNICODE,
/// and then calls an appropriate raw credentials handler function.
/// Why do we need such a function:
/// Actually, on Linux FreeRDP can pass UNICODE credentials into the AcquireCredentialsHandleA function.
/// So, we need to be able to handle any credentials format in the AcquireCredentialsHandleA/W functions.
///
/// # Safety
///
/// The `p_auth_data` must a non-null pointer to one of the following structures:
/// [`CredSspCred`], [`SecWinntAuthIdentityExW`], [`SecWinntAuthIdentityEx2`], or [`SecWinntAuthIdentityW`].
///
/// If the `_security_package_name` is [`CREDSSP_PKG_NAME`](sspi::credssp::sspi_cred_ssp::PKG_NAME),
/// then `p_auth_data` must point to a [`CredSspCred`].
/// Else, the specific structure is determined by casting the `p_auth_data` to `u32` to extract the version.
/// - If the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION`], then `p_auth_data` must point to a [`SecWinntAuthIdentityExW`].
/// - Else, if the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION_2`], then `p_auth_data` must point to a [`SecWinntAuthIdentityEx2`].
/// - Else, `p_auth_data` must point to a [`SecWinntAuthIdentityW`].
pub unsafe fn auth_data_to_identity_buffers(
    _security_package_name: &str,
    p_auth_data: *const c_void,
    package_list: &mut Option<String>,
) -> Result<CredentialsBuffers> {
    if p_auth_data.is_null() {
        return Err(Error::new(ErrorKind::InvalidParameter, "p_auth_data cannot be null"));
    }

    #[cfg(feature = "tsssp")]
    if _security_package_name == sspi::credssp::sspi_cred_ssp::PKG_NAME {
        // SAFETY:
        // - `p_auth_data` is guaranteed to be non-null due to the prior check.
        // - `p_auth_data` points to a valid `CredSspCred` structure.
        return unsafe { credssp_auth_data_to_identity_buffers(p_auth_data) };
    }

    // SAFETY: `p_auth_data` is non-null pointer to a valid variant of `SecWinntAuthIdentity` structure.
    let (_, auth_flags) = unsafe { get_auth_data_identity_version_and_flags(p_auth_data) };

    if (auth_flags & SEC_WINNT_AUTH_IDENTITY_ANSI) != 0 {
        // SAFETY:
        // `p_auth_data` is a valid pointer to the correct variant of `SecWinntAuthIdentityExA` or `SecWinntAuthIdentityA`
        // structure, depending on the `auth_version`.
        unsafe { auth_data_to_identity_buffers_a(p_auth_data, package_list) }
    } else {
        // SAFETY:
        // `p_auth_data` is a valid pointer to the correct variant of `SecWinntAuthIdentityExW` or `SecWinntAuthIdentityW`
        // structure, depending on the `auth_version`.
        unsafe { auth_data_to_identity_buffers_w(p_auth_data, package_list) }
    }
}

/// # Safety
///
/// The `p_auth_data` must be a valid pointer to one of the following structures:
/// [`SecWinntAuthIdentityExA`] or [`SecWinntAuthIdentityA`].
///
/// The specific structure is determined by casting the `p_auth_data` to `u32` to extract the version.
/// - If the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION`], then `p_auth_data` must point to a [`SecWinntAuthIdentityExA`].
/// - Else, `p_auth_data` must point to a [`SecWinntAuthIdentityA`].
pub unsafe fn auth_data_to_identity_buffers_a(
    p_auth_data: *const c_void,
    package_list: &mut Option<String>,
) -> Result<CredentialsBuffers> {
    if p_auth_data.is_null() {
        return Err(Error::new(ErrorKind::InvalidParameter, "p_auth_data cannot be null"));
    }

    // SAFETY:
    // - `p_auth_data` is guaranteed to be non-null due to the prior check.
    // - `p_auth_data` points to a correct variant of `SecWinntAuthIdentityExA` or `SecWinntAuthIdentityA`
    //   structure, depending on the `auth_version`.
    let (auth_version, _) = unsafe { get_auth_data_identity_version_and_flags(p_auth_data) };

    if auth_version == SEC_WINNT_AUTH_IDENTITY_VERSION {
        let auth_data = p_auth_data.cast::<SecWinntAuthIdentityExA>();
        // SAFETY: `auth_data` is convertible to a reference because it was cast from `p_auth_data`
        // that points to a valid `SecWinntAuthIdentityExA` structure.
        let auth_data = unsafe { auth_data.as_ref() }.expect("auth_data pointer should not be null");

        if !auth_data.package_list.is_null() && auth_data.package_list_length > 0 {
            let package_list_length = auth_data.package_list_length.try_into()?;
            *package_list = Some(
                // SAFETY: `auth_data.package_list` is a non-null pointer to a valid buffer valid for reads of `auth_data.package_list_length` bytes.
                String::from_utf8_lossy(unsafe { from_raw_parts(auth_data.package_list.cast(), package_list_length) })
                    .to_string(),
            );
        }

        let user_length = auth_data.user_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let username_data = unsafe { credentials_str_into_bytes(auth_data.user, user_length) };
        let user = Utf16String::from_utf8_bytes(username_data.expose_secret())?.to_bytes_le();

        let domain_length = auth_data.domain_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let domain_data = unsafe { credentials_str_into_bytes(auth_data.domain, domain_length) };
        let domain = Utf16String::from_utf8_bytes(domain_data.expose_secret())?.to_bytes_le();

        let password_length = auth_data.password_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let password_data: SecretSlice<u8> = unsafe { credentials_str_into_bytes(auth_data.password, password_length) };
        let password = password_to_utf16le(&password_data)?;

        // Try to collect credentials for the emulated/system-provided smart card.
        #[cfg(feature = "scard")]
        if let Some(scard_creds) = try_collect_smart_card_creds(user.clone(), domain.clone(), password.clone())? {
            return Ok(CredentialsBuffers::SmartCard(scard_creds));
        }

        Ok(CredentialsBuffers::AuthIdentity(AuthIdentityBuffers {
            user: Utf16String::from_bytes_le(user)?,
            domain: Utf16String::from_bytes_le(domain)?,
            password: SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le(password.expose_secret())?)),
        }))
    } else {
        let auth_data = p_auth_data.cast::<SecWinntAuthIdentityA>();

        // SAFETY: `auth_data` is convertible to a reference because it was cast from `p_auth_data`
        // that points to a valid `SecWinntAuthIdentityA` structure.
        let auth_data = unsafe { auth_data.as_ref() }.expect("auth_data pointer should not be null");

        let user_length = auth_data.user_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let username_data = unsafe { credentials_str_into_bytes(auth_data.user, user_length) };
        let user = Utf16String::from_utf8_bytes(username_data.expose_secret())?.to_bytes_le();

        let domain_length = auth_data.domain_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let domain_data = unsafe { credentials_str_into_bytes(auth_data.domain, domain_length) };
        let domain = Utf16String::from_utf8_bytes(domain_data.expose_secret())?.to_bytes_le();

        let password_length = auth_data.password_length.try_into()?;
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        let password_data: SecretSlice<u8> = unsafe { credentials_str_into_bytes(auth_data.password, password_length) };
        let password = password_to_utf16le(&password_data)?;

        // Try to collect credentials for the emulated/system-provided smart card.
        #[cfg(feature = "scard")]
        if let Some(scard_creds) = try_collect_smart_card_creds(user.clone(), domain.clone(), password.clone())? {
            return Ok(CredentialsBuffers::SmartCard(scard_creds));
        }

        Ok(CredentialsBuffers::AuthIdentity(AuthIdentityBuffers {
            user: Utf16String::from_bytes_le(user)?,
            domain: Utf16String::from_bytes_le(domain)?,
            password: SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le(password.expose_secret())?)),
        }))
    }
}

/// # Safety
///
/// The `p_auth_data` must be a valid pointer to one of the following structures:
/// [`SecWinntAuthIdentityExW`] or [`SecWinntAuthIdentityW`].
///
/// The specific structure is determined by casting the `p_auth_data` to `u32` to extract the version.
/// - If the version is [`SEC_WINNT_AUTH_IDENTITY_VERSION`], then `p_auth_data` must point to a [`SecWinntAuthIdentityExW`].
/// - Else, `p_auth_data` must point to a [`SecWinntAuthIdentityW`].
pub unsafe fn auth_data_to_identity_buffers_w(
    p_auth_data: *const c_void,
    package_list: &mut Option<String>,
) -> Result<CredentialsBuffers> {
    if p_auth_data.is_null() {
        return Err(Error::new(ErrorKind::InvalidParameter, "p_auth_data cannot be null"));
    }

    // SAFETY:
    // - `p_auth_data` is guaranteed to be non-null due to the prior check.
    // - `p_auth_data` points to a correct variant of `SecWinntAuthIdentityExW` or `SecWinntAuthIdentityW`
    //   structure, depending on the `auth_version`.
    let (auth_version, _) = unsafe { get_auth_data_identity_version_and_flags(p_auth_data) };

    let (user, user_len, domain, domain_len, password, password_len) =
        if auth_version == SEC_WINNT_AUTH_IDENTITY_VERSION {
            let auth_data = p_auth_data.cast::<SecWinntAuthIdentityExW>();
            // SAFETY: `auth_data` is not null. We've checked this above.
            let auth_data = unsafe { auth_data.as_ref() }.expect("auth_data pointer should not be null");

            if !auth_data.package_list.is_null() && auth_data.package_list_length > 0 {
                let package_list_length = auth_data.package_list_length.try_into()?;

                // SAFETY: `package_list` is not null due to a prior check.
                let package_list_data = unsafe { from_raw_parts(auth_data.package_list, package_list_length) };
                *package_list = Some(String::from_utf16(package_list_data)?);
            }

            (
                auth_data.user,
                auth_data.user_length,
                auth_data.domain,
                auth_data.domain_length,
                auth_data.password,
                auth_data.password_length,
            )
        } else {
            let auth_data = p_auth_data.cast::<SecWinntAuthIdentityW>();
            // SAFETY: `auth_data` is not null. We've checked this above.
            let auth_data = unsafe { auth_data.as_ref() }.expect("auth_data pointer should not be null");

            (
                auth_data.user,
                auth_data.user_length,
                auth_data.domain,
                auth_data.domain_length,
                auth_data.password,
                auth_data.password_length,
            )
        };

    // SAFETY:
    // - Credentials pointers can be NULL.
    // - If credentials are not NULL, then the caller is responsible for the data validity.
    let user = unsafe { credentials_str_into_bytes(user.cast(), usize::try_from(user_len)? * 2) }
        .expose_secret()
        .to_vec();
    // SAFETY:
    // - Credentials pointers can be NULL.
    // - If credentials are not NULL, then the caller is responsible for the data validity.
    let domain = unsafe { credentials_str_into_bytes(domain.cast(), usize::try_from(domain_len)? * 2) }
        .expose_secret()
        .to_vec();
    let password: SecretSlice<u8> =
        // SAFETY:
        // - Credentials pointers can be NULL.
        // - If credentials are not NULL, then the caller is responsible for the data validity.
        unsafe { credentials_str_into_bytes(password.cast(), usize::try_from(password_len)? * 2) };

    let mut username = user.clone();
    username.extend_from_slice(&[0, 0]);
    #[cfg(all(feature = "scard", target_os = "windows"))]
    if !user.is_empty()
    // SAFETY: `username` is a null-terminated wide string.
        && unsafe { CredIsMarshaledCredentialW(windows::core::PCWSTR::from_raw(username.as_ptr().cast())) }.into()
    {
        return handle_smart_card_creds(user, password);
    }

    // Try to collect credentials for the emulated/system-provided smart card.
    #[cfg(feature = "scard")]
    if let Some(scard_creds) = try_collect_smart_card_creds(user.clone(), domain.clone(), password.clone())? {
        return Ok(CredentialsBuffers::SmartCard(scard_creds));
    }

    Ok(CredentialsBuffers::AuthIdentity(AuthIdentityBuffers {
        user: Utf16String::from_bytes_le(user)?,
        domain: Utf16String::from_bytes_le(domain)?,
        password: SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le(password.expose_secret())?)),
    }))
}

/// The environment variable that selects the smart card type.
#[cfg(feature = "scard")]
const SCARD_TYPE_ENV: &str = "SSPI_SCARD_TYPE";

/// Converts a UTF-8 password to UTF-16LE without leaving unzeroized copies behind.
fn password_to_utf16le(password: &SecretSlice<u8>) -> Result<SecretSlice<u8>> {
    // Validation borrows the secret, so it makes no copy.
    let password = std::str::from_utf8(password.expose_secret()).map_err(Error::from)?;

    // UNTESTED: The output is allocated once with its final size and kept in `SecretSlice` before it is filled,
    // so no reallocation frees an unzeroed copy of a prefix of the secret.
    // Keep the size exact and every intermediate buffer in a secret type when changing the encoding.
    let mut utf16 = SecretSlice::from(vec![0_u8; password.encode_utf16().count() * size_of::<u16>()]);
    let (code_units, _) = utf16.expose_secret_mut().as_chunks_mut::<{ size_of::<u16>() }>();
    for (dst, code_unit) in code_units.iter_mut().zip(password.encode_utf16()) {
        *dst = code_unit.to_le_bytes();
    }

    Ok(utf16)
}

/// Collects smart card credentials only if the smart card type is selected explicitly.
///
/// Returns `Ok(None)` when `SSPI_SCARD_TYPE` is not set, so the caller falls back to password logon.
/// Once the smart card type is selected, a collection failure is an error.
/// The password is never used as a PIN fallback.
#[cfg(feature = "scard")]
fn try_collect_smart_card_creds(
    username: Vec<u8>,
    domain: Vec<u8>,
    pin: SecretSlice<u8>,
) -> Result<Option<SmartCardIdentityBuffers>> {
    if std::env::var_os(SCARD_TYPE_ENV).is_none() {
        return Ok(None);
    }

    collect_smart_card_creds(username, domain, pin).map(Some)
}

/// Collects smart card logon credentials and the optional KDC CA certificate from the environment.
///
/// An unreadable or malformed CA certificate is an error.
/// Logging on without the requested KDC verification is unsafe.
/// The CA certificate is shared by the emulated and system-provided smart cards.
#[cfg(feature = "scard")]
fn collect_smart_card_creds(
    username: Vec<u8>,
    domain: Vec<u8>,
    pin: SecretSlice<u8>,
) -> Result<SmartCardIdentityBuffers> {
    let mut credentials = collect_smart_card_logon_creds(username, domain, pin)?;
    credentials.ca_cert = ca_cert_from_env()?;

    Ok(credentials)
}

/// Reads the optional KDC CA certificate from the environment.
///
/// Reads the [SCARD_ENFORCE_CA_ENV] environment variable.
pub(crate) fn enforce_kdc_ca_cert_from_env() -> bool {
    std::env::var(SCARD_ENFORCE_CA_ENV).is_ok_and(|value| enforce_kdc_ca_cert_from_value(&value))
}

/// Only an explicit truthy value enables the requirement.
fn enforce_kdc_ca_cert_from_value(value: &str) -> bool {
    let value = value.trim();

    value == "1" || value.eq_ignore_ascii_case("true")
}

/// See [SCARD_CA_CERT_DATA_ENV] and [SCARD_CA_CERT_PATH_ENV].
#[cfg(feature = "scard")]
fn ca_cert_from_env() -> Result<Option<sspi::CertificateRaw>> {
    let data = read(SCARD_CA_CERT_DATA_ENV)?;
    let path = if data.is_none() {
        read(SCARD_CA_CERT_PATH_ENV)?
    } else {
        None
    };

    return ca_cert_from_values(data.as_deref(), path.as_deref());

    fn read(name: &str) -> Result<Option<String>> {
        match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(Error::new(
                ErrorKind::InvalidParameter,
                format!("{name} env variable contains invalid unicode data"),
            )),
        }
    }
}

/// Parses the optional KDC CA certificate.
///
/// `data` is a one-line base64 string with ASN1 DER certificate data.
/// Surrounding whitespace is ignored.
/// `path` is a path to a PEM certificate file.
/// `data` wins if both are set.
/// A value that is set but cannot be read or parsed is an error.
#[cfg(feature = "scard")]
fn ca_cert_from_values(data: Option<&str>, path: Option<&str>) -> Result<Option<sspi::CertificateRaw>> {
    let invalid = |err: &dyn std::fmt::Display| {
        Error::new(
            ErrorKind::InvalidParameter,
            format!(
                "failed to read the CA certificate from {SCARD_CA_CERT_DATA_ENV} or {SCARD_CA_CERT_PATH_ENV}: {err}"
            ),
        )
    };

    let cert = if let Some(data) = data {
        use base64::Engine;

        let der = base64::engine::general_purpose::STANDARD
            .decode(data.trim())
            .map_err(|err| invalid(&err))?;

        picky::x509::Cert::from_der(&der).map_err(|err| invalid(&err))?
    } else if let Some(path) = path {
        let pem = std::fs::read_to_string(path).map_err(|err| invalid(&err))?;

        picky::x509::Cert::from_pem_str(&pem).map_err(|err| invalid(&err))?
    } else {
        return Ok(None);
    };

    let der = cert.to_der().map_err(|err| invalid(&err))?;

    Ok(Some(sspi::CertificateRaw::try_from(der).map_err(|err| invalid(&err))?))
}

#[cfg(all(test, feature = "scard"))]
mod ca_cert_tests {
    use super::ca_cert_from_values;

    const LAB_CERT_PEM: &str = include_str!("../../../test_assets/kdc_cert.cer");
    const LAB_CERT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../test_assets/kdc_cert.cer");
    const OTHER_CERT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../test_assets/pw11.cer");

    /// The one-line base64 DER form of the lab certificate, which is its PEM body without the line breaks.
    fn lab_cert_base64() -> String {
        LAB_CERT_PEM.lines().filter(|line| !line.starts_with("-----")).collect()
    }

    fn lab_cert_der() -> Vec<u8> {
        picky::x509::Cert::from_pem_str(LAB_CERT_PEM).unwrap().to_der().unwrap()
    }

    fn der(values: (Option<&str>, Option<&str>)) -> Vec<u8> {
        ca_cert_from_values(values.0, values.1).unwrap().unwrap().into()
    }

    #[test]
    fn data_value_is_read_as_one_line_base64_der() {
        assert_eq!(der((Some(&lab_cert_base64()), None)), lab_cert_der());
    }

    #[test]
    fn data_value_with_surrounding_whitespace_is_accepted() {
        let data = format!("\n  {}\r\n", lab_cert_base64());

        assert_eq!(der((Some(&data), None)), lab_cert_der());
    }

    #[test]
    fn path_value_is_read_as_a_pem_file() {
        assert_eq!(der((None, Some(LAB_CERT_PATH))), lab_cert_der());
    }

    #[test]
    fn data_value_wins_over_path_value() {
        assert_eq!(der((Some(&lab_cert_base64()), Some(OTHER_CERT_PATH))), lab_cert_der());
    }

    #[test]
    fn malformed_data_value_is_an_error_even_if_the_path_is_valid() {
        assert!(ca_cert_from_values(Some("not base64 der"), Some(LAB_CERT_PATH)).is_err());
    }

    #[test]
    fn data_value_that_is_base64_but_not_a_certificate_is_an_error() {
        assert!(ca_cert_from_values(Some("AAAA"), Some(LAB_CERT_PATH)).is_err());
    }
}

/// Collects credentials for smart card logon.
///
/// Provided username, domain, and password (PIN code) **must be UTF-16 encoded**.
/// * If the username is in FQDN (username@domain) format, then domain parameter is ignored.
/// * If the provided credentials are separate username and domain name parameters, then they will be converted to FQDN.
///
/// This function can collect either emulated or system-provided smart card credentials:
/// * If the user wants to use system-provided scard, then the SSPI_PKCS11_MODULE_PATH=<path> and SSPI_SCARD_TYPE=system
///   environment variables must be set.
/// * If the user wants to use emulated scard, then the SSPI_SCARD_TYPE=emulated and [winscard]-related environment variables must be set.
#[cfg(feature = "scard")]
fn collect_smart_card_logon_creds(
    mut username: Vec<u8>,
    mut domain: Vec<u8>,
    pin: SecretSlice<u8>,
) -> Result<SmartCardIdentityBuffers> {
    use std::env;

    use sspi::{U16CString, U16CStringExt, Utf16String, Utf16StringExt};

    const SCARD_EMULATED: &str = "emulated";
    const SCARD_SYSTEM_PROVIDED: &str = "system";

    username = U16CString::from_bytes_le_truncate(&username)?.to_bytes();
    // The PIN is truncated at the first NUL terminator and is zeroized on drop on every path.
    let pin: SecretBox<ZeroizedUtf16String> = SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le_truncate(
        pin.expose_secret(),
    )?));

    if !username.contains(&b'@') {
        username.extend_from_slice(&[b'@', 0]);

        domain = U16CString::from_bytes_le_truncate(&domain)?.to_bytes();
        username.extend_from_slice(&domain);
    }

    let scard_type = env::var(SCARD_TYPE_ENV).map_err(|err| {
        let message = match err {
            env::VarError::NotPresent => format!("failed to collect smart card credentials: {SCARD_TYPE_ENV} env variable is not present. Process with password-based logon"),
            env::VarError::NotUnicode(_) => format!("failed to collect smart card credentials: {SCARD_TYPE_ENV} env variable contains invalid unicode data. Process with password-based logon"),
        };

        Error::new(ErrorKind::NoCredentials, message)
    })?;

    info!("Trying to collect {} smart card credentials...", scard_type);

    match scard_type.as_str() {
        SCARD_EMULATED => {
            use winscard::{SmartCardInfo, card_identity};

            let SmartCardInfo {
                container_name,
                pin: scard_pin,
                auth_cert_der,
                auth_pk_pem,
                auth_pk,
                reader,
            } = SmartCardInfo::try_from_env()?;

            // `card_identity` fails for the keys the emulated smart card cannot work with, so such credentials are
            // rejected here instead of during the logon.
            let identity = card_identity(auth_pk.expose_secret())?;

            info!("Emulated smart card credentials have been collected. Process with scard-based logon.");

            Ok(SmartCardIdentityBuffers {
                username: Utf16String::from_bytes_le(username)?,
                certificate: auth_cert_der.clone().try_into()?,
                ca_cert: None,
                card_name: NonEmpty::new(identity.name.into()),
                reader_name: reader.name.as_ref().into(),
                container_name: NonEmpty::new(container_name.as_ref().into()),
                csp_name: identity.provider_name.into(),
                pin,
                private_key_pem: NonEmpty::new(ZeroizedUtf16String(auth_pk_pem.expose_secret().into()))
                    .map(|v| SecretBox::new(Box::new(v))),
                scard_type: SmartCardType::Emulated { scard_pin },
            })
        }
        SCARD_SYSTEM_PROVIDED => {
            use crate::sspi::scard_cert::{SystemSmartCardInfo, smart_card_info};

            let pkcs11_module = env::var(PKCS11_MODULE_PATH_ENV).map_err(|err| {
                let message = match err {
                    env::VarError::NotPresent => format!("failed to collect system smart card credentials: {PKCS11_MODULE_PATH_ENV} env variable is not present. Process with password-based logon"),
                    env::VarError::NotUnicode(_) => format!("failed to collect system smart card credentials: {PKCS11_MODULE_PATH_ENV} env variable contains invalid unicode data. Process with password-based logon"),
                };

                Error::new(ErrorKind::NoCredentials, message)
            })?;

            let SystemSmartCardInfo {
                reader_name,
                csp_name,
                certificate,
                container_name,
                card_name,
            } = smart_card_info(&username, pkcs11_module.as_ref())?;

            info!("System-provided smart card credentials have been collected. Process with scard-based logon.");

            let card_name = match card_name {
                Some(value) => NonEmpty::new(Utf16String::from_bytes_le(value)?),
                None => None,
            };

            let container_name = match container_name {
                Some(value) => NonEmpty::new(Utf16String::from_bytes_le(value)?),
                None => None,
            };

            Ok(SmartCardIdentityBuffers {
                username: Utf16String::from_bytes_le(username)?,
                certificate: certificate.try_into()?,
                ca_cert: None,
                card_name,
                reader_name: Utf16String::from_bytes_le(reader_name)?,
                container_name,
                csp_name: Utf16String::from_bytes_le(csp_name)?,
                pin,
                private_key_pem: None,
                scard_type: SmartCardType::SystemProvided {
                    pkcs11_module_path: pkcs11_module.into(),
                },
            })
        }
        scard_type => Err(Error::new(
            ErrorKind::NoCredentials,
            format!(
                "failed to collect smart card credentials: unsupported scard type: {scard_type}. Process with password-based logon"
            ),
        )),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn unpack_sec_winnt_auth_identity_ex2_a(_p_auth_data: *const c_void) -> Result<AuthIdentityBuffers> {
    Err(Error::new(
        ErrorKind::UnsupportedFunction,
        "SecWinntIdentityEx2 is not supported on non Windows systems",
    ))
}

/// This function calculated the size of the credentials represented by the `SEC_WINNT_AUTH_IDENTITY_EX2`
/// structure.
///
/// # Safety
///
/// * The `p_auth_data` pointer must be not null and point to the valid credentials represented
///   by the [`SEC_WINNT_AUTH_IDENTITY_EX2`](SecWinntAuthIdentityEx2) structure.
#[cfg(target_os = "windows")]
unsafe fn get_sec_winnt_auth_identity_ex2_size(p_auth_data: *const c_void) -> Result<u32> {
    // https://learn.microsoft.com/en-us/windows/win32/api/sspi/ns-sspi-sec_winnt_auth_identity_ex2
    // https://github.com/FreeRDP/FreeRDP/blob/master/winpr/libwinpr/sspi/sspi_winpr.c#L473

    // SAFETY: Username length is placed after the first 8 bytes, according to the documentation.
    let user_len_ptr = unsafe { (p_auth_data.cast::<u16>()).add(4) };
    if user_len_ptr.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "invalid credentials: username length pointer is null",
        ));
    }
    // SAFETY: `user_len_ptr` is guaranteed to be non-null due to the prior check.
    let user_buffer_len = u32::from(unsafe { *user_len_ptr });

    // SAFETY: Domain length is placed after 16 bytes from the username length, according to the documentation.
    let domain_len_ptr = unsafe { user_len_ptr.add(8) };
    if domain_len_ptr.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "invalid credentials: domain length pointer is null",
        ));
    }
    // SAFETY: `domain_len_ptr` is guaranteed to be non-null due to the prior check.
    let domain_buffer_len = u32::from(unsafe { *domain_len_ptr });

    // SAFETY: Packet credentials length is placed after 16 bytes from the domain length
    let creds_len_ptr = unsafe { domain_len_ptr.add(8) };
    if creds_len_ptr.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "invalid credentials: creds length pointer is null",
        ));
    }
    // SAFETY: `creds_len_ptr` is guaranteed to be non-null due to the prior check.
    let creds_buffer_len = u32::from(unsafe { *creds_len_ptr });

    // The resulting size is equal to the header size + buffers size.
    Ok(64 /* size of the SEC_WINNT_AUTH_IDENTITY_EX2 */ + user_buffer_len + domain_buffer_len + creds_buffer_len)
}

/// # Safety
///
/// * The `p_auth_data` pointer must be not null and point to the valid credentials represented
///   by the [`SEC_WINNT_AUTH_IDENTITY_EX2`](SecWinntAuthIdentityEx2) structure.
#[cfg(target_os = "windows")]
pub unsafe fn unpack_sec_winnt_auth_identity_ex2_a(p_auth_data: *const c_void) -> Result<CredentialsBuffers> {
    use sspi::Utf16String;
    use sspi::credssp::NStatusCode;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::Security::Credentials::{CRED_PACK_PROTECTED_CREDENTIALS, CredUnPackAuthenticationBufferA};
    use windows::core::{HRESULT, PSTR};

    if p_auth_data.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "Cannot unpack credentials: p_auth_data is null",
        ));
    }

    // SAFETY: `p_auth_data` is guaranteed to be non-null due to the prior check.
    let auth_data_len = unsafe { get_sec_winnt_auth_identity_ex2_size(p_auth_data) }?;

    let mut username_len = 0;
    let mut domain_len = 0;
    let mut password_len = 0;

    // The first call is just to query the username, domain, and password lengths.
    // SAFETY: FFI call with no outstanding preconditions.
    let result = unsafe {
        CredUnPackAuthenticationBufferA(
            CRED_PACK_PROTECTED_CREDENTIALS,
            p_auth_data,
            auth_data_len,
            None,
            &mut username_len,
            None,
            Some(&mut domain_len),
            None,
            &mut password_len,
        )
    };

    match result {
        Ok(()) => {
            return Err(Error {
                error_type: ErrorKind::InternalError,
                description: "CredUnPackAuthenticationBufferA succeded when expected to fail".into(),
                nstatus: None,
            });
        }
        Err(error) if error.code() != HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {
            return Err(Error {
                error_type: ErrorKind::InternalError,
                description: "CredUnPackAuthenticationBufferA failed with wrong error code".into(),
                nstatus: NStatusCode::try_from(error.code()).ok(),
            });
        }
        Err(_) => (),
    };

    let mut username = vec![0_u8; username_len.try_into()?];
    let mut domain = vec![0_u8; domain_len.try_into()?];
    let mut password = SecretBox::new(Box::new(vec![0_u8; password_len.try_into()?]));

    // Knowing the actual sizes, we can unpack credentials into prepared buffers.
    //
    // SAFETY: FFI call with no outstanding preconditions.
    let result = unsafe {
        CredUnPackAuthenticationBufferA(
            CRED_PACK_PROTECTED_CREDENTIALS,
            p_auth_data,
            auth_data_len,
            Some(PSTR::from_raw(username.as_mut_ptr().cast())),
            &mut username_len,
            Some(PSTR::from_raw(domain.as_mut_ptr().cast())),
            Some(&mut domain_len),
            Some(PSTR::from_raw(password.expose_secret_mut().as_mut_ptr().cast())),
            &mut password_len,
        )
    };

    if let Err(error) = result {
        return Err(Error {
            error_type: ErrorKind::WrongCredentialHandle,
            description: "cannot unpack credentials".into(),
            nstatus: NStatusCode::try_from(error.code()).ok(),
        });
    }

    let mut auth_identity_buffers = AuthIdentityBuffers::default();

    // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
    // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
    // So, username data is a C string and we need to delete the NULL terminator.
    username.pop();
    let username = str::from_utf8(&username)?;

    if domain_len == 0 {
        // Sometimes username can be formatted as `DOMAIN\username`.
        if let Some((domain, user)) = username.split_once('\\') {
            auth_identity_buffers.domain = Utf16String::from_str(domain);
            auth_identity_buffers.user = Utf16String::from_str(user);
        } else {
            auth_identity_buffers.user = Utf16String::from_str(username);
        }
    } else {
        auth_identity_buffers.user = Utf16String::from_str(username);
        // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
        // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
        // So, domain data is a C string and we need to delete the NULL terminator.
        domain.pop();
        auth_identity_buffers.domain = Utf16String::from_str(std::str::from_utf8(&domain)?);
    }

    // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
    // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
    // So, password data is a C string and we need to delete the NULL terminator.
    password.expose_secret_mut().pop();
    let password = str::from_utf8(password.expose_secret())?;
    auth_identity_buffers.password = SecretBox::new(Box::new(ZeroizedUtf16String(Utf16String::from_str(password))));

    Ok(CredentialsBuffers::AuthIdentity(auth_identity_buffers))
}

#[cfg(not(target_os = "windows"))]
pub fn unpack_sec_winnt_auth_identity_ex2_w(_p_auth_data: *const c_void) -> Result<CredentialsBuffers> {
    Err(Error::new(
        ErrorKind::UnsupportedFunction,
        "SecWinntIdentityEx2 is not supported on non Windows systems",
    ))
}

#[cfg(all(feature = "scard", target_os = "windows"))]
#[instrument(level = "trace", ret)]
fn handle_smart_card_creds(mut username: Vec<u8>, password: SecretSlice<u8>) -> Result<CredentialsBuffers> {
    use std::ptr::null_mut;

    use sspi::credssp::NStatusCode;
    use windows::Win32::Security::Credentials::{
        CERT_CREDENTIAL_INFO, CRED_MARSHAL_TYPE, CertCredential, CredFree, CredUnmarshalCredentialW,
    };
    use windows::core::PCWSTR;

    use crate::sspi::win_scard_cert::{SmartCardInfo, extract_certificate_by_thumbprint, finalize_smart_card_info};

    let mut cred_type = CRED_MARSHAL_TYPE(0);
    let mut credential = null_mut();

    // Win API expects the C string as the first input parameter.
    // So, we need add the NULL terminator.
    username.extend_from_slice(&[0, 0]);

    // SAFETY: `username` is a null-terminated C String because we've extended it with null-terminator above.
    let result = unsafe {
        CredUnmarshalCredentialW(
            PCWSTR::from_raw(username.as_ptr().cast()),
            &mut cred_type,
            &mut credential,
        )
    };

    if let Err(error) = result {
        return Err(Error {
            error_type: ErrorKind::NoCredentials,
            description: "cannot unmarshal smart card credentials".into(),
            nstatus: NStatusCode::try_from(error.code()).ok(),
        });
    }

    /// Owns the credential allocated by `CredUnmarshalCredentialW` and releases it with `CredFree`.
    ///
    /// UNTESTED: the credential must be freed on every path, including the wrong credential type.
    /// Otherwise, every marshaled certificate logon leaks it.
    struct UnmarshaledCredential(*mut c_void);

    impl Drop for UnmarshaledCredential {
        fn drop(&mut self) {
            // SAFETY: The pointer was allocated by a successful `CredUnmarshalCredentialW` call and is freed only here.
            unsafe { CredFree(self.0.cast_const()) };
        }
    }

    let credential = UnmarshaledCredential(credential);

    if cred_type != CertCredential {
        return Err(Error::new(
            ErrorKind::NoCredentials,
            "Unmarshalled smart card credentials is not CRED_MARSHAL_TYPE::CertCredential",
        ));
    }

    // SAFETY:
    // - The `CredUnmarshalCredentialW` function result is guaranteed to be success due to prior check.
    // - `cred_type` is guaranteed to be `CertCredential` due to prior check.
    // Therefore, `credential` holds a valid pointer to the `CERT_CREDENTIAL_INFO` structure.
    let cert_thumbprint = unsafe { (*credential.0.cast::<CERT_CREDENTIAL_INFO>()).rgbHashOfCert };
    drop(credential);

    let (raw_certificate, certificate) = extract_certificate_by_thumbprint(cert_thumbprint.as_ref())?;

    let username = crate::sspi::scard_cert::extract_upn_from_certificate(&certificate)?;
    let username = Utf16String::from_str(&username).to_bytes_le();
    let SmartCardInfo {
        key_container_name,
        reader_name,
        certificate: _,
        csp_name,
    } = finalize_smart_card_info(&certificate.tbs_certificate.serial_number.0)?;

    let creds = CredentialsBuffers::SmartCard(SmartCardIdentityBuffers {
        certificate: raw_certificate.try_into()?,
        ca_cert: ca_cert_from_env()?,
        reader_name: reader_name.into(),
        pin: SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le(password.expose_secret())?)),
        username: Utf16String::from_bytes_le(username)?,
        card_name: None,
        container_name: NonEmpty::new(key_container_name.into()),
        csp_name: csp_name.into(),
        private_key_pem: None,
        scard_type: SmartCardType::WindowsNative,
    });

    Ok(creds)
}

/// Unpacks raw credentials.
///
/// # Safety
///
/// * The `p_auth_data` must not be null and point to the valid packed credentials. For more details,
///   see the `pAuthBuffer` pointer requirements: [CredUnPackAuthenticationBufferW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credunpackauthenticationbufferw).
#[cfg(feature = "tsssp")]
#[instrument(level = "trace", ret)]
pub unsafe fn unpack_sec_winnt_auth_identity_ex2_w(p_auth_data: *const c_void) -> Result<CredentialsBuffers> {
    if p_auth_data.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "Cannot unpack credentials: p_auth_data is null",
        ));
    }

    // SAFETY:
    // - `p_auth_data` is guaranteed to be non-null due to the prior check.
    // - `p_auth_data` points to the valid credentials represented by the SEC_WINNT_AUTH_IDENTITY_EX2 structure.
    let auth_data_len = unsafe { get_sec_winnt_auth_identity_ex2_size(p_auth_data) }?;

    // SAFETY:
    // - `p_auth_data` is guaranteed to be non-null due to the prior check.
    // - `p_auth_data` points to the valid packed credentials.
    unsafe { unpack_sec_winnt_auth_identity_ex2_w_sized(p_auth_data, auth_data_len) }
}

/// Unpacks raw credentials when the `auth_data` length is known.
///
/// # Safety
///
/// * The `p_auth_data` must not be null and point to the valid packed credentials. For more details,
///   see the `pAuthBuffer` pointer requirements: [CredUnPackAuthenticationBufferW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credunpackauthenticationbufferw).
#[cfg(feature = "tsssp")]
#[instrument(level = "trace", ret)]
pub unsafe fn unpack_sec_winnt_auth_identity_ex2_w_sized(
    p_auth_data: *const c_void,
    auth_data_len: u32,
) -> Result<CredentialsBuffers> {
    use sspi::credssp::NStatusCode;
    use sspi::{U16CString, U16CStringExt, Utf16String, Utf16StringExt};
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::Security::Credentials::{CRED_PACK_PROTECTED_CREDENTIALS, CredUnPackAuthenticationBufferW};
    use windows::core::{HRESULT, PWSTR};

    if p_auth_data.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "Cannot unpack credentials: p_auth_data is null",
        ));
    }

    let mut username_len = 0;
    let mut domain_len = 0;
    let mut password_len = 0;

    // The first call is just to query the username, domain, and password lengths.
    // Note: all null values are allowed by the documentation.
    //
    // SAFETY: `p_auth_data` is guaranteed to be non-null due to the prior check.
    let result = unsafe {
        CredUnPackAuthenticationBufferW(
            CRED_PACK_PROTECTED_CREDENTIALS,
            p_auth_data,
            auth_data_len,
            None,
            &mut username_len,
            None,
            Some(&mut domain_len),
            None,
            &mut password_len,
        )
    };

    match result {
        Ok(()) => {
            return Err(Error {
                error_type: ErrorKind::InternalError,
                description: "CredUnPackAuthenticationBufferW succeded when expected to fail".into(),
                nstatus: None,
            });
        }
        Err(error) if error.code() != HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {
            return Err(Error {
                error_type: ErrorKind::InternalError,
                description: "CredUnPackAuthenticationBufferW failed with wrong error code".into(),
                nstatus: NStatusCode::try_from(error.code()).ok(),
            });
        }
        Err(_) => (),
    };

    let mut username = vec![0_u8; usize::try_from(username_len)? * 2];
    let mut domain = vec![0_u8; usize::try_from(domain_len)? * 2];
    let mut password = SecretBox::new(Box::new(vec![0_u8; usize::try_from(password_len)? * 2]));

    // SAFETY: `p_auth_data` is guaranteed to be non-null due to the prior check.
    let result = unsafe {
        CredUnPackAuthenticationBufferW(
            CRED_PACK_PROTECTED_CREDENTIALS,
            p_auth_data,
            auth_data_len,
            Some(PWSTR::from_raw(username.as_mut_ptr().cast())),
            &mut username_len,
            Some(PWSTR::from_raw(domain.as_mut_ptr().cast())),
            Some(&mut domain_len),
            Some(PWSTR::from_raw(password.expose_secret_mut().as_mut_ptr().cast())),
            &mut password_len,
        )
    };

    if result.is_err() {
        return Err(Error::new(
            ErrorKind::WrongCredentialHandle,
            "Cannot unpack credentials",
        ));
    }

    // Only marshaled smart card creds starts with '@' char.
    #[cfg(feature = "scard")]
    if !username.is_empty()
        // SAFETY: `username` is a Rust-allocated buffer which data has been written by the `CredUnPackAuthenticationBufferW` function.
        && unsafe { CredIsMarshaledCredentialW(windows::core::PCWSTR::from_raw(username.as_ptr().cast())) }.into()
    {
        // The `handle_smart_card_creds` function expects credentials in a form of raw wide strings without NULL-terminator bytes.
        // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
        // So, password data is a wide C string and we need to delete the NULL terminator.
        // UNTESTED: an empty password (zero length, no terminator) must not underflow, which would panic and abort.
        let new_len = password.expose_secret().len().saturating_sub(2);
        let truncated = SecretSlice::from(password.expose_secret().get(..new_len).unwrap_or_default().to_vec());

        return handle_smart_card_creds(username, truncated);
    }

    let mut auth_identity_buffers = AuthIdentityBuffers::default();

    // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
    // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
    // So, username data is a wide C string and we need to delete the NULL terminator.
    username = U16CString::from_bytes_le_truncate(&username)?.to_bytes();
    auth_identity_buffers.user = Utf16String::from_bytes_le(username)?;

    if domain_len == 0 {
        // Sometimes username can be formatted as `DOMAIN\username`.
        if let Some((domain, user)) = auth_identity_buffers.user.to_string().split_once('\\') {
            auth_identity_buffers.domain = Utf16String::from_str(domain);
            auth_identity_buffers.user = Utf16String::from_str(user);
        }
    } else {
        // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
        // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
        // So, domain data is a wide C string and we need to delete the NULL terminator.
        domain = U16CString::from_bytes_le_truncate(&domain)?.to_bytes();
        auth_identity_buffers.domain = Utf16String::from_bytes_le(domain)?;
    }

    // Try to collect credentials for the emulated smart card.
    #[cfg(feature = "scard")]
    if let Some(scard_creds) = try_collect_smart_card_creds(
        auth_identity_buffers.user.to_bytes_le(),
        auth_identity_buffers.domain.to_bytes_le(),
        SecretSlice::from(password.expose_secret().clone()),
    )? {
        return Ok(CredentialsBuffers::SmartCard(scard_creds));
    }

    // In the `auth_identity_buffers` structure we hold credentials as raw wide string without NULL-terminator bytes.
    // The `CredUnPackAuthenticationBufferW` function always returns credentials as strings.
    // So, password data is a wide C string and we need to delete the NULL terminator.
    auth_identity_buffers.password = SecretBox::new(Box::new(ZeroizedUtf16String::from_bytes_le_truncate(
        password.expose_secret(),
    )?));

    Ok(CredentialsBuffers::AuthIdentity(auth_identity_buffers))
}

/// Encodes a set of three credential strings as an authentication identity structure.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-sspiencodestringsasauthidentity)
///
/// # Safety
///
/// - `psz_user_name` must be a non-null pointer to a valid, null-terminated C string representing the username.
/// - `psz_domain_name` must be a non-null pointer to a valid, null-terminated C string representing the domain name.
/// - `psz_packed_credentials_string` must be a non-null pointer to a valid, null-terminated C string
///   representing the packed credentials string.
/// - `pp_auth_identity` must be valid for writes.
#[allow(clippy::missing_safety_doc)]
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_SspiEncodeStringsAsAuthIdentity"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SspiEncodeStringsAsAuthIdentity(
    psz_user_name: *const SecWChar,
    psz_domain_name: *const SecWChar,
    psz_packed_credentials_string: *const SecWChar,
    pp_auth_identity: *mut *mut c_void,
) -> SecurityStatus {
    use sspi::U16CStr;

    catch_panic! {
        check_null!(pp_auth_identity);
        check_null!(psz_user_name);
        check_null!(psz_domain_name);
        check_null!(psz_packed_credentials_string);

        // SAFETY:
        // - `psz_user_name` is guaranteed to be non-null due to the prior check.
        // - The memory region `psz_user_name` contains a valid null-terminator at the end of string.
        // - The memory region `psz_user_name` points to is valid for reads of bytes up to and including null-terminator.
        let user_length = unsafe { U16CStr::from_ptr_str(psz_user_name) }.len();
        // SAFETY:
        // - `psz_domain_name` is guaranteed to be non-null due to the prior check.
        // - The memory region `psz_domain_name` contains a valid null-terminator at the end of string.
        // - The memory region `psz_domain_name` points to is valid for reads of bytes up to and including null-terminator.
        let domain_length = unsafe { U16CStr::from_ptr_str(psz_domain_name) }.len();
        // SAFETY:
        // - `psz_packed_credentials_string` is guaranteed to be non-null due to the prior check.
        // - The memory region `psz_packed_credentials_string` contains a valid null-terminator at the end of string.
        // - The memory region `psz_packed_credentials_string` points to is valid for reads of bytes up to and including null-terminator.
        let password_length = unsafe { U16CStr::from_ptr_str(psz_packed_credentials_string) }.len();

        if user_length == 0 || domain_length == 0 || password_length == 0 {
            return ErrorKind::InvalidParameter.to_u32().unwrap();
        }

        // SAFETY: `psz_user_name` is valid for reads of `user_length` code units plus the null-terminator.
        let user = unsafe { duplicate_wide_c_string(psz_user_name, user_length) };
        if user.is_null() {
            return ErrorKind::InsufficientMemory.to_u32().unwrap();
        }

        // SAFETY: `psz_domain_name` is valid for reads of `domain_length` code units plus the null-terminator.
        let domain = unsafe { duplicate_wide_c_string(psz_domain_name, domain_length) };
        if domain.is_null() {
            // SAFETY: `user` was allocated with `malloc` and is not referenced anywhere else.
            unsafe { libc::free(user.cast()) };

            return ErrorKind::InsufficientMemory.to_u32().unwrap();
        }

        // SAFETY: `psz_packed_credentials_string` is valid for reads of `password_length` code units plus the null-terminator.
        let password = unsafe { duplicate_wide_c_string(psz_packed_credentials_string, password_length) };
        if password.is_null() {
            // SAFETY: `user` was allocated with `malloc` and is not referenced anywhere else.
            unsafe { libc::free(user.cast()) };
            // SAFETY: `domain` was allocated with `malloc` and is not referenced anywhere else.
            unsafe { libc::free(domain.cast()) };

            return ErrorKind::InsufficientMemory.to_u32().unwrap();
        }

        let auth_identity = SecWinntAuthIdentityW {
            user,
            user_length: user_length.try_into().unwrap(),
            domain,
            domain_length: domain_length.try_into().unwrap(),
            password,
            password_length: password_length.try_into().unwrap(),
            flags: 0,
        };

        let auth_identity_ptr = into_raw_ptr(auth_identity).cast::<c_void>();
        // SAFETY: `pp_auth_identity` is guaranteed to be non-null due to the prior check.
        unsafe { *pp_auth_identity = auth_identity_ptr; }

        0
    }
}

/// Copies a wide C string of `len` code units into a new `malloc` allocation that ends with a null-terminator.
///
/// Returns a null pointer when the allocation fails.
///
/// # Safety
///
/// `src` must be valid for reads of `len` code units.
unsafe fn duplicate_wide_c_string(src: *const SecWChar, len: usize) -> *mut SecWChar {
    let Some(size) = len
        .checked_add(1 /* null-terminator */)
        .and_then(|units| units.checked_mul(size_of::<SecWChar>()))
    else {
        return ptr::null_mut();
    };

    // SAFETY: `malloc` has no preconditions.
    let dst = unsafe { libc::malloc(size) }.cast::<SecWChar>();
    if dst.is_null() {
        return dst;
    }

    // SAFETY:
    // - `src` is valid for reads of `len` code units, per the safety preconditions.
    // - `dst` is non-null and valid for writes of `len + 1` code units due to the allocation size.
    unsafe { copy_nonoverlapping(src, dst, len) };

    // SAFETY: `dst` is valid for writes of `len + 1` code units due to the allocation size.
    let terminator = unsafe { dst.add(len) };
    // SAFETY: `terminator` points to the last code unit of the allocation.
    unsafe { terminator.write(0) };

    dst
}

/// Frees the memory allocated for the specified identity structure.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-sspifreeauthidentity)
///
/// # Safety
///
/// The `auth_data` must be a valid pointer to the identity structure allocated by an SSPI function.
#[allow(clippy::missing_safety_doc)]
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_SspiFreeAuthIdentity"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SspiFreeAuthIdentity(auth_data: *mut c_void) -> SecurityStatus {
    catch_panic! {
        if auth_data.is_null() {
            return 0;
        }

        let auth_data = auth_data.cast::<SecWinntAuthIdentityW>();
        // SAFETY: The pointer is not null: checked above.
        // The user have to ensure that the data behind this pointer is valid.
        let auth_data = unsafe { auth_data.as_mut() }.expect("auth_data pointer should not be null");

        // SAFETY: `auth_data` was allocated by us.
        unsafe { libc::free(auth_data.user.cast::<c_void>().cast_mut()); }

        // SAFETY: `auth_data` was allocated by us.
        unsafe { libc::free(auth_data.domain.cast::<c_void>().cast_mut()); }

        let password = auth_data.password.cast_mut();
        if !password.is_null() {
            let password_length = try_execute!(usize::try_from(auth_data.password_length), ErrorKind::InvalidParameter);
            for i in 0..password_length {
                // SAFETY: `password` was allocated by us with room for `password_length` code units.
                let code_unit = unsafe { password.add(i) };
                // SAFETY: `code_unit` lies within the password allocation.
                // A volatile write keeps the compiler from eliding the wipe of memory that is freed next.
                unsafe { ptr::write_volatile(code_unit, 0) };
            }
        }

        // SAFETY: `auth_data` was allocated by us.
        unsafe { libc::free(password.cast::<c_void>()); }

        // SAFETY:
        // - `auth_data` is guaranteed to be non-null.
        // - We create and allocate `SecWinntAuthIdentityW` using `Box::into_raw`.
        //   Thus, it is safe to deallocate them using `Box::from_raw`.
        let _auth_data: Box<SecWinntAuthIdentityW> = unsafe { Box::from_raw(auth_data) };

        0
    }
}

#[cfg(test)]
#[expect(
    clippy::undocumented_unsafe_blocks,
    reason = "undocumented unsafe is acceptable in tests"
)]
mod tests {
    use std::ptr::{self, null, null_mut};
    use std::slice::from_raw_parts;

    use libc::c_void;
    use num_traits::ToPrimitive;
    use secrecy::{ExposeSecret, SecretSlice};
    use sspi::ErrorKind;

    use super::{SecWinntAuthIdentityW, SspiEncodeStringsAsAuthIdentity, SspiFreeAuthIdentity, password_to_utf16le};

    fn get_user_credentials() -> ([u16; 5], [u16; 5], [u16; 7]) {
        // (user, pass, domain)
        (
            [0x75, 0x73, 0x65, 0x72, 0],
            [0x70, 0x61, 0x73, 0x73, 0],
            [0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0],
        )
    }

    #[test]
    fn sspi_encode_strings_as_auth_identity() {
        let (username, password, domain) = get_user_credentials();
        let mut identity = null_mut::<c_void>();

        let status = unsafe {
            SspiEncodeStringsAsAuthIdentity(username.as_ptr(), domain.as_ptr(), password.as_ptr(), &mut identity)
        };

        assert_eq!(status, 0);
        assert!(!identity.is_null());

        let identity = identity.cast::<SecWinntAuthIdentityW>();
        let identity = unsafe { identity.as_mut() }.expect("identity is not null");

        // Each pointer is valid for the length stored next to it.
        let utf16_to_string = |ptr: *const u16, len: u32| {
            String::from_utf16(unsafe { from_raw_parts(ptr, len.try_into().expect("length should fit into usize")) })
                .expect("value is a correct utf-16 string")
        };

        assert_eq!("user", utf16_to_string(identity.user, identity.user_length));
        assert_eq!("pass", utf16_to_string(identity.password, identity.password_length));
        assert_eq!("domain", utf16_to_string(identity.domain, identity.domain_length));

        let auth_data = ptr::from_mut(identity).cast();
        let status = unsafe { SspiFreeAuthIdentity(auth_data) };

        assert_eq!(status, 0);
    }

    /// Also run it under [Miri](https://github.com/rust-lang/miri): `cargo +nightly miri test`.
    #[test]
    fn sspi_encode_strings_as_auth_identity_null_terminates_strings() {
        let (username, password, domain) = get_user_credentials();
        let mut identity = null_mut::<c_void>();

        let status = unsafe {
            SspiEncodeStringsAsAuthIdentity(username.as_ptr(), domain.as_ptr(), password.as_ptr(), &mut identity)
        };
        assert_eq!(status, 0);

        let encoded = unsafe { identity.cast::<SecWinntAuthIdentityW>().as_ref() }.expect("identity is not null");
        let code_unit_after = |ptr: *const u16, len: u32| {
            let after = unsafe { ptr.add(len.try_into().unwrap()) };
            unsafe { after.read() }
        };

        // oracle: spec Microsoft Learn SEC_WINNT_AUTH_IDENTITY_W structure: the strings are LPWSTR, which callers
        // may read up to a null-terminator.
        assert_eq!(code_unit_after(encoded.user, encoded.user_length), 0);
        assert_eq!(code_unit_after(encoded.domain, encoded.domain_length), 0);
        assert_eq!(code_unit_after(encoded.password, encoded.password_length), 0);

        let status = unsafe { SspiFreeAuthIdentity(identity) };
        assert_eq!(status, 0);
    }

    #[test]
    #[expect(
        clippy::non_ascii_literal,
        reason = "the password must contain characters that take more than one byte in UTF-8"
    )]
    fn password_is_reencoded_as_utf16_le() {
        let password = "Grüße";
        let utf8 = SecretSlice::from(password.as_bytes().to_vec());

        let utf16 = password_to_utf16le(&utf8).unwrap();

        // oracle: reference Rust standard library `str::encode_utf16`.
        let expected = password.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(utf16.expose_secret(), expected);
    }

    #[test]
    fn sspi_encode_strings_as_auth_identity_on_null() {
        let mut identity = null_mut::<c_void>();

        unsafe {
            let status = SspiEncodeStringsAsAuthIdentity(null(), null(), null(), &mut identity);

            assert_eq!(status, ErrorKind::InvalidParameter.to_u32().unwrap());
            assert!(identity.is_null());
        }
    }

    #[test]
    fn sspi_encode_strings_as_auth_identity_on_empty_creds() {
        let username = [0];
        let password = [0];
        let domain = [0];
        let mut identity = null_mut::<c_void>();

        unsafe {
            let status =
                SspiEncodeStringsAsAuthIdentity(username.as_ptr(), domain.as_ptr(), password.as_ptr(), &mut identity);

            assert_eq!(status, ErrorKind::InvalidParameter.to_u32().unwrap());
            assert!(identity.is_null());
        }
    }

    #[test]
    fn sspi_free_auth_identity() {
        let (username, password, domain) = get_user_credentials();
        let mut identity = null_mut::<c_void>();

        let status = unsafe {
            SspiEncodeStringsAsAuthIdentity(username.as_ptr(), domain.as_ptr(), password.as_ptr(), &mut identity)
        };
        assert_eq!(status, 0);

        let status = unsafe { SspiFreeAuthIdentity(identity) };
        assert_eq!(status, 0);
    }

    #[test]
    fn sspi_free_auth_identity_on_null() {
        unsafe {
            let status = SspiFreeAuthIdentity(null_mut::<c_void>());

            assert_eq!(status, 0);
        }
    }
}

#[cfg(test)]
mod enforce_kdc_ca_cert_tests {
    use super::enforce_kdc_ca_cert_from_value;

    // oracle: mutant only the explicit values 1 and true enable the requirement, so that a flag like 0 does not
    #[test]
    fn only_explicit_values_enable_the_kdc_ca_requirement() {
        for (value, expected) in [
            ("1", true),
            ("true", true),
            ("TRUE", true),
            (" True ", true),
            ("0", false),
            ("false", false),
            ("", false),
            ("yes", false),
        ] {
            assert_eq!(enforce_kdc_ca_cert_from_value(value), expected, "value {value:?}");
        }
    }
}
