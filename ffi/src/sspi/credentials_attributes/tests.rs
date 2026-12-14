use std::ptr::{self, null, null_mut};

use libc::c_void;
use num_traits::ToPrimitive;
use secrecy::ExposeSecret;
use sspi::ErrorKind;

use crate::sspi::common::FreeCredentialsHandle;
use crate::sspi::sec_handle::{AcquireCredentialsHandleW, SecHandle, SetCredentialsAttributesW, credentials_by_handle};
use crate::sspi::sec_winnt_auth_identity::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SecWinntAuthIdentityW};

const SECPKG_CRED_ATTR_KDC_PROXY_SETTINGS: u32 = 3;
const SECPKG_CRED_OUTBOUND: u32 = 2;
const HEADER_SIZE: u16 = 16;

fn acquire_ntlm_credentials_handle() -> SecHandle {
    let pkg_name = "NTLM\0".encode_utf16().collect::<Vec<_>>();
    let user = "user".encode_utf16().collect::<Vec<_>>();
    let domain = "domain".encode_utf16().collect::<Vec<_>>();
    let password = "password".encode_utf16().collect::<Vec<_>>();

    let credentials = SecWinntAuthIdentityW {
        user: user.as_ptr(),
        user_length: user.len().try_into().expect("user length is a valid u32"),
        domain: domain.as_ptr(),
        domain_length: domain.len().try_into().expect("domain length is a valid u32"),
        password: password.as_ptr(),
        password_length: password.len().try_into().expect("password length is a valid u32"),
        flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
    };

    let mut cred_handle = SecHandle {
        dw_lower: 0,
        dw_upper: 0,
    };
    let status = unsafe {
        AcquireCredentialsHandleW(
            null_mut(),
            pkg_name.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            null::<c_void>(),
            ptr::from_ref(&credentials).cast(),
            None,
            null::<c_void>(),
            &mut cred_handle,
            null_mut(),
        )
    };
    assert_eq!(status, 0);

    cred_handle
}

/// Builds a `SEC_PKG_CREDENTIALS_KDC_PROXY_SETTINGS` header followed by `payload`.
fn kdc_proxy_settings(offsets_and_lengths: [u16; 4], payload: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(&1u32.to_ne_bytes()); // Version
    buffer.extend_from_slice(&0u32.to_ne_bytes()); // Flags
    for field in offsets_and_lengths {
        buffer.extend_from_slice(&field.to_ne_bytes());
    }
    buffer.extend_from_slice(payload);
    buffer
}

fn utf16_bytes(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_ne_bytes).collect()
}

fn set_kdc_proxy_settings(cred_handle: &mut SecHandle, buffer: &mut [u8], cb_buffer: u32) -> u32 {
    unsafe {
        SetCredentialsAttributesW(
            cred_handle,
            SECPKG_CRED_ATTR_KDC_PROXY_SETTINGS,
            buffer.as_mut_ptr().cast(),
            cb_buffer,
        )
    }
}

/// Also run it under [Miri](https://github.com/rust-lang/miri): `cargo +nightly miri test`.
#[test]
fn kdc_proxy_settings_string_beyond_cb_buffer_is_rejected() {
    // The proxy server string lies past the `cbBuffer` bytes the caller declared.
    let proxy_server = utf16_bytes(&"A".repeat(32));
    let proxy_server_length = u16::try_from(proxy_server.len()).unwrap();
    let mut buffer = kdc_proxy_settings([HEADER_SIZE, proxy_server_length, 0, 0], &proxy_server);
    let mut cred_handle = acquire_ntlm_credentials_handle();

    let status = set_kdc_proxy_settings(&mut cred_handle, &mut buffer, u32::from(HEADER_SIZE));

    // oracle: spec Microsoft Learn SetCredentialsAttributesW function §Parameters: `cbBuffer` is the size
    // of `pBuffer`.
    assert_eq!(status, ErrorKind::InvalidParameter.to_u32().unwrap());
    assert_eq!(unsafe { FreeCredentialsHandle(&mut cred_handle) }, 0);
}

/// Also run it under [Miri](https://github.com/rust-lang/miri): `cargo +nightly miri test`.
#[test]
fn kdc_proxy_settings_odd_offset_is_rejected() {
    let mut payload = vec![0];
    payload.extend(utf16_bytes("proxy"));
    let mut buffer = kdc_proxy_settings([HEADER_SIZE + 1, 10, 0, 0], &payload);
    let cb_buffer = u32::try_from(buffer.len()).unwrap();
    let mut cred_handle = acquire_ntlm_credentials_handle();

    let status = set_kdc_proxy_settings(&mut cred_handle, &mut buffer, cb_buffer);

    // oracle: spec Microsoft Learn SEC_PKG_CREDENTIALS_KDC_PROXY_SETTINGS_W structure: the strings are WCHAR arrays,
    // which cannot start inside a code unit.
    assert_eq!(status, ErrorKind::InvalidParameter.to_u32().unwrap());
    assert_eq!(unsafe { FreeCredentialsHandle(&mut cred_handle) }, 0);
}

/// Also run it under [Miri](https://github.com/rust-lang/miri): `cargo +nightly miri test`.
#[test]
fn kdc_proxy_settings_lengths_are_in_bytes() {
    let proxy_server = utf16_bytes("https://proxy");
    let client_tls_cred = utf16_bytes("tls");
    let proxy_server_length = u16::try_from(proxy_server.len()).unwrap();
    let client_tls_cred_offset = HEADER_SIZE + proxy_server_length;
    let client_tls_cred_length = u16::try_from(client_tls_cred.len()).unwrap();
    let mut buffer = kdc_proxy_settings(
        [
            HEADER_SIZE,
            proxy_server_length,
            client_tls_cred_offset,
            client_tls_cred_length,
        ],
        &[proxy_server, client_tls_cred].concat(),
    );
    let cb_buffer = u32::try_from(buffer.len()).unwrap();
    let mut cred_handle = acquire_ntlm_credentials_handle();

    let status = set_kdc_proxy_settings(&mut cred_handle, &mut buffer, cb_buffer);

    assert_eq!(status, 0);
    let credentials = credentials_by_handle(cred_handle.dw_lower)
        .unwrap()
        .expect("credentials are registered");
    let settings = credentials
        .attributes
        .kdc_proxy_settings
        .expect("KDC proxy settings are set");
    // oracle: spec Microsoft Learn SEC_PKG_CREDENTIALS_KDC_PROXY_SETTINGS_W structure: `ProxyServerLength` and
    // `ClientTlsCredLength` are byte counts.
    assert_eq!(settings.proxy_server, "https://proxy");
    assert_eq!(
        settings.client_tls_cred.as_ref().map(|secret| secret.expose_secret()),
        Some("tls")
    );
    assert_eq!(unsafe { FreeCredentialsHandle(&mut cred_handle) }, 0);
}

/// Decodes a KDC proxy settings buffer whose only string is the proxy server.
fn set_proxy_server(proxy_server: &[u8]) -> (u32, SecHandle) {
    let proxy_server_length = u16::try_from(proxy_server.len()).unwrap();
    let mut buffer = kdc_proxy_settings([HEADER_SIZE, proxy_server_length, 0, 0], proxy_server);
    let cb_buffer = u32::try_from(buffer.len()).unwrap();
    let mut cred_handle = acquire_ntlm_credentials_handle();

    let status = set_kdc_proxy_settings(&mut cred_handle, &mut buffer, cb_buffer);

    (status, cred_handle)
}

#[test]
#[expect(
    clippy::non_ascii_literal,
    reason = "the string must contain characters that take two, three and four bytes in UTF-8"
)]
fn kdc_proxy_settings_string_with_non_ascii_characters_is_decoded() {
    let proxy_server = "prøxy-€-😀";
    let (status, mut cred_handle) = set_proxy_server(&utf16_bytes(proxy_server));

    assert_eq!(status, 0);
    let credentials = credentials_by_handle(cred_handle.dw_lower)
        .unwrap()
        .expect("credentials are registered");
    let settings = credentials
        .attributes
        .kdc_proxy_settings
        .expect("KDC proxy settings are set");
    // oracle: reference Rust standard library `str::encode_utf16` of the input string.
    assert_eq!(settings.proxy_server, proxy_server);
    assert_eq!(unsafe { FreeCredentialsHandle(&mut cred_handle) }, 0);
}

#[test]
fn kdc_proxy_settings_unpaired_surrogate_is_rejected() {
    // A high surrogate followed by a regular character is not valid UTF-16.
    let proxy_server = [0xD800_u16, u16::from(b'a')]
        .into_iter()
        .flat_map(u16::to_ne_bytes)
        .collect::<Vec<_>>();

    let (status, mut cred_handle) = set_proxy_server(&proxy_server);

    // oracle: spec RFC 2781 §2.2: a high surrogate must be followed by a low surrogate.
    assert_eq!(status, ErrorKind::InvalidParameter.to_u32().unwrap());
    assert_eq!(unsafe { FreeCredentialsHandle(&mut cred_handle) }, 0);
}
