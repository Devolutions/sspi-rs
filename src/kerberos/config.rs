use std::fmt::Debug;
use std::str::FromStr;

use url::Url;

use crate::kdc::detect_kdc_url;
use crate::kerberos::ServerProperties;
use crate::negotiate::{NegotiatedProtocol, ProtocolConfig};
use crate::{Kerberos, Result};

#[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
type ArmorCallback =
    dyn Fn(&str) -> Result<(picky_krb::messages::ApReq, super::client::generators::EncKey)> + Send + Sync;

#[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
#[derive(Clone)]
pub(super) enum ArmorProvider {
    Platform(std::sync::Arc<ArmorCallback>),
    #[cfg(feature = "scard")]
    SystemCard(std::sync::Arc<crate::SmartCardIdentityBuffers>),
}

#[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
impl Debug for ArmorProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ArmorProvider([REDACTED])")
    }
}

/// Strategy for resolving the KDC to use for Kerberos authentication.
#[derive(Clone, Debug)]
pub enum KdcResolution {
    /// Use IAKerb extension to proxy KDC communication through the server to the LocalKDC.
    IAKerb,
    /// KDC URL
    ///
    /// Depending on the scheme it is expected to be either:
    /// - a (Kerberos) KDC address (e.g.: tcp://domain:88, udp://domain:88), or
    /// - a KDC _Proxy_ URL (e.g.: <https://gateway.devolutions.net/jet/KdcProxy?token=…>)
    ///
    /// That is, when the scheme is `http` or `https`, the KDC Proxy Protocol ([KKDCP]) will be
    /// used on top of the Kerberos protocol, wrapping the messages.
    /// Otherwise, the scheme must be either `tcp` or `udp`, and the KDC protocol will be used
    /// in order to communicate with the KDC server directly.
    ///
    /// [KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/5bcebb8d-b747-4ee5-9453-428aec1c5c38
    KdcUrl(Option<Url>),
}

/// Kerberos client configuration.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct KerberosConfig {
    /// Strategy for resolving the KDC to use for Kerberos authentication.
    pub kdc_resolution: KdcResolution,
    /// Computer name, or "workstation name", of the client machine performing the authentication attempt
    ///
    /// This is also referred to as the "Source Workstation", i.e.: the name of the computer attempting to logon.
    pub client_computer_name: String,
    /// Requires the KDC certificate of a smart card logon to be verified.
    ///
    /// If it is set, the logon fails when the KDC certificate does not chain up to the configured CA certificate,
    /// or to the system trust store if no CA certificate is configured.
    /// If it is not set, the logon continues with a warning when the system trust store does not vouch for the
    /// KDC certificate. A configured CA certificate is always enforced.
    pub enforce_kdc_ca_cert: bool,
    #[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
    pub(super) armor: Option<ArmorProvider>,
}

impl ProtocolConfig for KerberosConfig {
    fn new_instance(&self) -> Result<NegotiatedProtocol> {
        Ok(NegotiatedProtocol::Kerberos(Kerberos::new_client_from_config(
            self.clone(),
        )?))
    }

    fn box_clone(&self) -> Box<dyn ProtocolConfig> {
        Box::new(self.clone())
    }
}

pub fn parse_kdc_url(kdc_url: &str) -> Option<Url> {
    if !kdc_url.contains("://") {
        Url::from_str(&format!("tcp://{kdc_url}")).ok()
    } else {
        Url::from_str(kdc_url).ok()
    }
}

impl KerberosConfig {
    /// Creates a configuration that does not enforce the KDC certificate verification.
    pub fn new(kdc_resolution: KdcResolution, client_computer_name: String) -> Self {
        Self {
            kdc_resolution,
            client_computer_name,
            enforce_kdc_ca_cert: false,
            #[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
            armor: None,
        }
    }

    pub fn new_with_kdc_url(kdc_url: &str, client_computer_name: String) -> Self {
        let kdc_url = parse_kdc_url(kdc_url);

        Self::new(KdcResolution::KdcUrl(kdc_url), client_computer_name)
    }

    pub fn new_with_iakerb(client_computer_name: String) -> Self {
        Self::new(KdcResolution::IAKerb, client_computer_name)
    }

    /// Sets [`KerberosConfig::enforce_kdc_ca_cert`].
    #[must_use]
    pub fn with_enforce_kdc_ca_cert(mut self, enforce_kdc_ca_cert: bool) -> Self {
        self.enforce_kdc_ca_cert = enforce_kdc_ca_cert;
        self
    }

    /// Requires FAST for password logon and each subsequent ticket request on a trusted native host.
    ///
    /// For each AS request, return a fresh AP-REQ and its derived armor key (see [Ticket-Based Armors]).
    /// Never return the host TGT session key or authenticator subkey.
    /// The provider must keep host credentials local and authorize use of the host identity.
    /// An unavailable provider or an unprotected reply ends the exchange without fallback.
    ///
    /// [Ticket-Based Armors]: https://www.rfc-editor.org/rfc/rfc6113.html#section-5.4.1.1
    #[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
    #[must_use]
    pub fn with_fast_armor(mut self, provider: std::sync::Arc<ArmorCallback>) -> Self {
        self.armor = Some(ArmorProvider::Platform(provider));
        self
    }

    /// Obtains armor from a local system smart card using PKINIT with mandatory KDC trust checks.
    ///
    /// Use a separate host principal in `name@REALM` form in the user's realm.
    /// Emulated cards and caller-supplied private keys are not supported.
    #[cfg(all(feature = "fast", feature = "scard", not(target_arch = "wasm32")))]
    pub fn with_fast_system_card(mut self, identity: crate::SmartCardIdentity) -> Result<Self> {
        if identity.private_key.is_some() || matches!(identity.scard_type, crate::SmartCardType::Emulated { .. }) {
            return Err(crate::Error::new(
                crate::ErrorKind::InvalidParameter,
                "FAST armor requires a system card without an exported private key",
            ));
        }
        self.armor = Some(ArmorProvider::SystemCard(std::sync::Arc::new(identity.try_into()?)));
        Ok(self)
    }

    pub(crate) fn requires_fast(&self) -> bool {
        #[cfg(all(feature = "fast", not(target_arch = "wasm32")))]
        return self.armor.is_some();
        #[cfg(not(all(feature = "fast", not(target_arch = "wasm32"))))]
        false
    }

    pub fn get_kdc_url(self, domain: &str) -> Option<Url> {
        match self.kdc_resolution {
            KdcResolution::IAKerb => None,
            KdcResolution::KdcUrl(kdc_url) => {
                if let Some(kdc_url) = kdc_url {
                    Some(kdc_url)
                } else {
                    detect_kdc_url(domain)
                }
            }
        }
    }
}

/// Kerberos server configuration.
#[derive(Clone, Debug)]
pub struct KerberosServerConfig {
    /// General Kerberos configuration.
    pub kerberos_config: KerberosConfig,
    /// Kerberos server specific parameters.
    pub server_properties: ServerProperties,
}

impl ProtocolConfig for KerberosServerConfig {
    fn new_instance(&self) -> Result<NegotiatedProtocol> {
        Ok(NegotiatedProtocol::Kerberos(Kerberos::new_server_from_config(
            self.kerberos_config.clone(),
            self.server_properties.clone(),
        )?))
    }

    fn box_clone(&self) -> Box<dyn ProtocolConfig> {
        Box::new(self.clone())
    }
}
