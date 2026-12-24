use std::fmt;
use std::mem::size_of;
use std::ptr::NonNull;
use std::slice::from_raw_parts;

use ffi_types::sspi::SecWChar;
pub use ffi_types::sspi::{
    SecPkgCredentialsKdcProxySettingsW, SecPkgCredentialsKdcUrlA, SecPkgCredentialsKdcUrlW,
    SecPkgCredentialsKerberosServiceKeyW, SecPkgCredentialsNtlmNamesW,
};
use libc::c_void;
use secrecy::{SecretSlice, SecretString};
use sspi::credssp::NtlmDelegation;
use sspi::ntlm::NtlmNames;
use sspi::{Error, ErrorKind, Result, U16CString};

use super::utils::hostname;

/// The `Debug` output leaves the proxy server out, because its URL can hold a credential.
#[derive(Clone)]
pub struct KdcProxySettings {
    pub proxy_server: String,
    #[allow(dead_code)]
    pub client_tls_cred: Option<SecretString>,
}

impl fmt::Debug for KdcProxySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KdcProxySettings").finish_non_exhaustive()
    }
}

/// The `Debug` output tells only whether there is a KDC URL, because the URL can hold a credential.
#[derive(Default, Clone)]
pub struct CredentialsAttributes {
    pub package_list: Option<String>,
    pub kdc_url: Option<String>,
    pub kdc_proxy_settings: Option<KdcProxySettings>,
    pub workstation: Option<String>,
    pub ntlm_names: NtlmNames,
    /// Whether CredSSP gives the credentials to a server that did not authenticate with Kerberos.
    pub ntlm_delegation: NtlmDelegation,
    /// The keys an acceptor decrypts service tickets with, in the order they were added.
    pub kerberos_service_keys: Vec<KerberosServiceKey>,
}

impl fmt::Debug for CredentialsAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsAttributes")
            .field("package_list", &self.package_list)
            .field("has_kdc_url", &self.kdc_url.is_some())
            .field("kdc_proxy_settings", &self.kdc_proxy_settings)
            .field("workstation", &self.workstation)
            .field("ntlm_names", &self.ntlm_names)
            .field("ntlm_delegation", &self.ntlm_delegation)
            .field("kerberos_service_keys", &self.kerberos_service_keys)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct KerberosServiceKey {
    /// The components of the service principal name.
    pub service_name: Vec<String>,
    pub key: SecretSlice<u8>,
}

impl CredentialsAttributes {
    pub fn new() -> Self {
        CredentialsAttributes::default()
    }

    pub fn new_with_package_list(package_list: Option<String>) -> Self {
        CredentialsAttributes {
            package_list,
            ..Default::default()
        }
    }

    pub fn kdc_url(&self) -> Option<String> {
        if let Some(kdc_url) = &self.kdc_url {
            Some(kdc_url.to_string())
        } else {
            self.kdc_proxy_settings
                .as_ref()
                .map(|kdc_proxy_settings| kdc_proxy_settings.proxy_server.to_string())
        }
    }

    pub fn hostname(&self) -> Result<String> {
        if let Some(hostname) = self.workstation.as_ref() {
            Ok(hostname.clone())
        } else {
            hostname()
        }
    }
}

/// Copies the [KerberosServiceKey] out of its C structure.
///
/// # Safety
///
/// - `service_principal_name` must be null or a valid pointer to a null-terminated string.
/// - `key` must be null or valid for reads of `key_length` bytes.
pub unsafe fn extract_kerberos_service_key(
    service_key: &SecPkgCredentialsKerberosServiceKeyW,
) -> Result<KerberosServiceKey> {
    let SecPkgCredentialsKerberosServiceKeyW {
        service_principal_name,
        key,
        key_length,
    } = service_key;

    // SAFETY: Per the safety preconditions.
    let service_principal_name = unsafe { copy_optional_string(*service_principal_name) }?
        .ok_or_else(|| Error::new(ErrorKind::InvalidParameter, "the service principal name cannot be null"))?;
    let service_name: Vec<String> = service_principal_name.split('/').map(str::to_owned).collect();
    if service_name.iter().any(String::is_empty) {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "the service principal name is not valid",
        ));
    }

    // The keys of AES128-CTS-HMAC-SHA1-96 and AES256-CTS-HMAC-SHA1-96.
    if key.is_null() || !matches!(key_length, 16 | 32) {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "the service key must have 16 or 32 bytes",
        ));
    }
    // SAFETY: `key` is non-null due to the prior check, and valid for reads of `key_length` bytes per the safety preconditions.
    let key = unsafe { from_raw_parts(*key, usize::try_from(*key_length)?) };

    Ok(KerberosServiceKey {
        service_name,
        key: SecretSlice::from(key.to_vec()),
    })
}

/// Copies the [NtlmNames] out of their C structure.
///
/// # Safety
///
/// Each field must be null or a valid pointer to a null-terminated string.
pub unsafe fn extract_ntlm_names(names: &SecPkgCredentialsNtlmNamesW) -> Result<NtlmNames> {
    let mut ntlm_names = NtlmNames::default();

    // SAFETY: Per the safety preconditions.
    ntlm_names.workstation = unsafe { copy_optional_string(names.workstation) }?;
    // SAFETY: Per the safety preconditions.
    ntlm_names.netbios_domain_name = unsafe { copy_optional_string(names.netbios_domain_name) }?;
    // SAFETY: Per the safety preconditions.
    ntlm_names.netbios_computer_name = unsafe { copy_optional_string(names.netbios_computer_name) }?;
    // SAFETY: Per the safety preconditions.
    ntlm_names.dns_domain_name = unsafe { copy_optional_string(names.dns_domain_name) }?;
    // SAFETY: Per the safety preconditions.
    ntlm_names.dns_computer_name = unsafe { copy_optional_string(names.dns_computer_name) }?;

    Ok(ntlm_names)
}

/// Copies the string `value` points to, or returns `None` when it is null.
///
/// # Safety
///
/// `value` must be null or a valid pointer to a null-terminated string.
unsafe fn copy_optional_string(value: *const SecWChar) -> Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }

    // SAFETY: `value` is non-null due to the prior check, and points to a null-terminated string per the safety preconditions.
    Ok(Some(unsafe { U16CString::from_ptr_str(value) }.to_string()?))
}

/// Extracts [KdcProxySettings].
///
/// # Safety
///
/// * The pointer value must be [SecPkgCredentialsKdcProxySettingsW].
///   The fields `proxy_server_offset`, `proxy_server_length`, `client_tls_cred_offset` and `client_tls_cred_length` must contain valid values.
/// * The proxy server and client TLS credentials (if any) values must be placed right after the [SecPkgCredentialsKdcProxySettingsW] value.
pub unsafe fn extract_kdc_proxy_settings(p_buffer: NonNull<c_void>) -> Result<KdcProxySettings> {
    let p_buffer = p_buffer.as_ptr();

    // SAFETY:
    // - `p_buffer` is guaranteed to be non-null due to the `NonNull` wrapper.
    // - `p_buffer` points to a valid `SecPkgCredentialsKdcProxySettingsW` structure.
    let kdc_proxy_settings = unsafe {
        p_buffer
            .cast::<SecPkgCredentialsKdcProxySettingsW>()
            .as_ref()
            .expect("p_buffer must not be null")
    };

    let SecPkgCredentialsKdcProxySettingsW {
        proxy_server_offset,
        proxy_server_length,
        client_tls_cred_offset,
        client_tls_cred_length,
        ..
    } = kdc_proxy_settings;

    // SAFETY:
    // - `p_buffer` is guaranteed to be non-null due to the `NonNull` wrapper.
    // - `proxy_server_offset` is valid.
    // - The proxy server is placed in the memory at the offset `proxy_server_offset`.
    let proxy_server_ptr = unsafe { p_buffer.add(usize::from(*proxy_server_offset)) }.cast::<u16>();

    if proxy_server_ptr.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "proxy_server_ptr cannot be null",
        ));
    }

    // SAFETY:
    // - `proxy_server_ptr` is guaranteed to be non-null due to the prior check.
    // - `proxy_server_length` is valid.
    let proxy_server = String::from_utf16(unsafe {
        from_raw_parts(
            proxy_server_ptr,
            usize::from(*proxy_server_length) / size_of::<SecWChar>(),
        )
    })?;

    let client_tls_cred = if *client_tls_cred_offset != 0 && *client_tls_cred_length != 0 {
        // SAFETY:
        // - `p_buffer` is guaranteed to be non-null due to the `NonNull` wrapper.
        // - `client_tls_cred_offset` is valid.
        // - The client TLS if placed in the memory at the offset `client_tls_cred_offset`.
        let client_tls_cred_ptr = unsafe { p_buffer.add(usize::from(*client_tls_cred_offset)) }.cast::<u16>();
        if client_tls_cred_ptr.is_null() {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "client_tls_cred_ptr cannot be null",
            ));
        }

        // SAFETY:
        // - `client_tls_cred_ptr` is guaranteed to be non-null due to the prior check.
        // - `client_tls_cred_length` is valid.
        let client_tls_cred_data = unsafe { from_raw_parts(client_tls_cred_ptr, usize::from(*client_tls_cred_length)) };

        let client_tls_cred = String::from_utf16(client_tls_cred_data)?;

        Some(SecretString::from(client_tls_cred))
    } else {
        None
    };

    Ok(KdcProxySettings {
        proxy_server,
        client_tls_cred,
    })
}
