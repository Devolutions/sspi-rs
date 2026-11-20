#[cfg(test)]
#[expect(
    clippy::undocumented_unsafe_blocks,
    reason = "undocumented unsafe is acceptable in tests"
)]
mod tests;

use std::mem::size_of;
use std::ptr::NonNull;
use std::slice::from_raw_parts;

use ffi_types::sspi::SecWChar;
pub use ffi_types::sspi::{SecPkgCredentialsKdcProxySettingsW, SecPkgCredentialsKdcUrlA, SecPkgCredentialsKdcUrlW};
use libc::c_void;
use secrecy::SecretString;
use sspi::{Error, ErrorKind, Result};

use super::utils::hostname;

#[derive(Debug, Clone)]
pub struct KdcProxySettings {
    pub proxy_server: String,
    #[allow(dead_code)]
    pub client_tls_cred: Option<SecretString>,
}

#[derive(Default, Debug, Clone)]
pub struct CredentialsAttributes {
    pub package_list: Option<String>,
    pub kdc_url: Option<String>,
    pub kdc_proxy_settings: Option<KdcProxySettings>,
    pub workstation: Option<String>,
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

/// Extracts [KdcProxySettings] from a [SecPkgCredentialsKdcProxySettingsW] buffer.
///
/// The proxy server and client TLS credential are UTF-16 strings located by byte offsets and byte lengths
/// relative to the start of the buffer, and each must lie after the header and within the `cb_buffer` bytes.
///
/// # Safety
///
/// `p_buffer` must be valid for reads of `cb_buffer` bytes.
pub unsafe fn extract_kdc_proxy_settings(p_buffer: NonNull<c_void>, cb_buffer: u32) -> Result<KdcProxySettings> {
    let buffer_len = usize::try_from(cb_buffer)?;
    if buffer_len < KDC_PROXY_SETTINGS_HEADER_SIZE {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "KDC proxy settings buffer is smaller than its header",
        ));
    }

    // SAFETY: `p_buffer` is non-null and valid for reads of `cb_buffer` bytes, per the safety preconditions.
    let buffer = unsafe { from_raw_parts(p_buffer.as_ptr().cast::<u8>(), buffer_len) };

    // SAFETY:
    // - `buffer` holds at least `KDC_PROXY_SETTINGS_HEADER_SIZE` bytes due to the prior check.
    // - `read_unaligned` places no alignment requirement on the caller's buffer.
    // - Any bit pattern is a valid `SecPkgCredentialsKdcProxySettingsW` because all its fields are integers.
    let SecPkgCredentialsKdcProxySettingsW {
        proxy_server_offset,
        proxy_server_length,
        client_tls_cred_offset,
        client_tls_cred_length,
        ..
    } = unsafe {
        buffer
            .as_ptr()
            .cast::<SecPkgCredentialsKdcProxySettingsW>()
            .read_unaligned()
    };

    let proxy_server = read_utf16_string(buffer, proxy_server_offset, proxy_server_length)?;

    let client_tls_cred = if client_tls_cred_offset != 0 && client_tls_cred_length != 0 {
        Some(SecretString::from(read_utf16_string(
            buffer,
            client_tls_cred_offset,
            client_tls_cred_length,
        )?))
    } else {
        None
    };

    return Ok(KdcProxySettings {
        proxy_server,
        client_tls_cred,
    });

    /// Decodes the UTF-16 string that starts at byte `offset` of `buffer` and spans `length` bytes.
    fn read_utf16_string(buffer: &[u8], offset: u16, length: u16) -> Result<String> {
        let offset = usize::from(offset);
        let length = usize::from(length);

        if offset < KDC_PROXY_SETTINGS_HEADER_SIZE {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "KDC proxy settings string overlaps the header",
            ));
        }
        if offset % size_of::<SecWChar>() != 0 || length % size_of::<SecWChar>() != 0 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "KDC proxy settings string is not aligned to UTF-16 code units",
            ));
        }

        let bytes = buffer.get(offset..offset + length).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidParameter,
                "KDC proxy settings string exceeds the buffer",
            )
        })?;

        // Decoding byte pairs places no `u16` alignment requirement on the caller's buffer.
        // The remainder is empty because `length` is even.
        let (code_units, _) = bytes.as_chunks::<{ size_of::<SecWChar>() }>();
        let chars = || char::decode_utf16(code_units.iter().map(|&code_unit| u16::from_ne_bytes(code_unit)));

        // The first pass validates the string and computes its exact UTF-8 length.
        let utf8_len = chars()
            .try_fold(0_usize, |len, c| c.map(|c| len + c.len_utf8()))
            .map_err(|_| {
                Error::new(
                    ErrorKind::InvalidParameter,
                    "KDC proxy settings string is not valid UTF-16",
                )
            })?;

        // UNTESTED: The string can hold a secret such as `ClientTlsCred`, so it is decoded without leaving copies behind.
        // It is allocated once with its final size, so pushing never reallocates and frees a copy of a prefix.
        // Keep any intermediate buffer in a secret type and never let the string outgrow its capacity when changing the decoding.
        let mut decoded = String::with_capacity(utf8_len);
        decoded.extend(chars().map_while(core::result::Result::ok));

        Ok(decoded)
    }
}

/// Size of the `SEC_PKG_CREDENTIALS_KDC_PROXY_SETTINGS` header that precedes the strings.
const KDC_PROXY_SETTINGS_HEADER_SIZE: usize = 4 /* Version */
    + 4 /* Flags */
    + 2 /* ProxyServerOffset */
    + 2 /* ProxyServerLength */
    + 2 /* ClientTlsCredOffset */
    + 2 /* ClientTlsCredLength */;
const _: () = assert!(size_of::<SecPkgCredentialsKdcProxySettingsW>() == KDC_PROXY_SETTINGS_HEADER_SIZE);
