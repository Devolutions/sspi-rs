use std::num::NonZeroU32;

use picky_krb::constants::key_usages::{ACCEPTOR_SEAL, INITIATOR_SEAL};
use picky_krb::crypto::CipherSuite;

use secrecy::{ExposeSecret, SecretSlice};

#[derive(Debug, Clone)]
pub struct EncryptionParams {
    pub encryption_type: Option<CipherSuite>,
    pub session_key: Option<SecretSlice<u8>>,
    pub sub_session_key: Option<SecretSlice<u8>>,
    pub sspi_encrypt_key_usage: NonZeroU32,
    pub sspi_decrypt_key_usage: NonZeroU32,
    /// EC field of the Kerberos Wrap token.
    ///
    /// Related documentation:
    /// * [RFC 4121: EC Field](https://www.rfc-editor.org/rfc/rfc4121#section-4.2.3).
    /// * [3.4.5.4.1 Kerberos Binding of GSS_WrapEx()](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/e94b3acd-8415-4d0d-9786-749d0c39d550).
    ///
    /// This value is different during RDP and RPC authentication.
    /// We negotiate it during the authentication process.
    pub ec: u16,
}

impl EncryptionParams {
    pub fn default_for_client() -> Self {
        Self {
            encryption_type: None,
            session_key: None,
            sub_session_key: None,
            sspi_encrypt_key_usage: INITIATOR_SEAL,
            sspi_decrypt_key_usage: ACCEPTOR_SEAL,
            ec: 0,
        }
    }

    pub fn default_for_server() -> Self {
        Self {
            encryption_type: None,
            session_key: None,
            sub_session_key: None,
            sspi_encrypt_key_usage: ACCEPTOR_SEAL,
            sspi_decrypt_key_usage: INITIATOR_SEAL,
            ec: 0,
        }
    }

    /// Returns the AES cipher suite whose key length matches the active key: the sub-session key if set, otherwise the session key.
    ///
    /// Returns `None` if neither key is set or the key length matches no AES suite.
    pub fn active_key_cipher_suite(&self) -> Option<CipherSuite> {
        let key = self.sub_session_key.as_ref().or(self.session_key.as_ref())?;

        // The supported AES enctypes have distinct key lengths, so the active key
        // remains authoritative when an AP subkey differs from the ticket enctype.
        match key.expose_secret().len() {
            16 => Some(CipherSuite::Aes128CtsHmacSha196),
            32 => Some(CipherSuite::Aes256CtsHmacSha196),
            _ => None,
        }
    }
}
