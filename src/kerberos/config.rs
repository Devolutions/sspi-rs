use std::fmt;
use std::str::FromStr;

use url::Url;

use crate::kdc::detect_kdc_url;
use crate::kerberos::ServerProperties;
use crate::negotiate::{NegotiatedProtocol, ProtocolConfig};
use crate::utils::UrlHost;
use crate::{Kerberos, Result};

/// Strategy for resolving the KDC to use for Kerberos authentication.
///
/// The `Debug` output has only the scheme, host and port of the URL, because the rest can hold a credential.
#[derive(Clone)]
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
    /// A configured proxy also gets the requests for the realms of referrals: no KDC is looked up locally.
    ///
    /// [KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/5bcebb8d-b747-4ee5-9453-428aec1c5c38
    KdcUrl(Option<Url>),
}

impl fmt::Debug for KdcResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IAKerb => f.write_str("IAKerb"),
            Self::KdcUrl(kdc_url) => f.debug_tuple("KdcUrl").field(&kdc_url.as_ref().map(UrlHost)).finish(),
        }
    }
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
    /// Has no effect: the KDC certificate of a smart card logon is always verified.
    ///
    /// The certificate must chain up to the CA certificate of the smart card identity, or to the system trust store if
    /// the identity has none.
    /// It must also be the certificate of a KDC of the realm, or name the host of a configured KDC.
    pub enforce_kdc_ca_cert: bool,
    /// The host name of the KDC, for a client that cannot tell it from a KDC URL.
    ///
    /// The certificate of a domain controller may be one for any server, instead of one for a KDC of the realm.
    /// A smart card logon accepts such a certificate only if it names the host of the KDC.
    /// The client knows this host from a `tcp` or `udp` KDC URL, but not behind a KDC proxy, with IAKerb, or if DNS names
    /// the KDC.
    /// If it is set, it is used instead of the host of the KDC URL.
    pub kdc_host_name: Option<String>,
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
    pub fn new(kdc_resolution: KdcResolution, client_computer_name: String) -> Self {
        Self {
            kdc_resolution,
            client_computer_name,
            enforce_kdc_ca_cert: false,
            kdc_host_name: None,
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

    /// Sets [`KerberosConfig::kdc_host_name`].
    #[must_use]
    pub fn with_kdc_host_name(mut self, kdc_host_name: Option<String>) -> Self {
        self.kdc_host_name = kdc_host_name;
        self
    }

    /// Returns the names of the hosts that are configured as KDCs of `realm`.
    ///
    /// It is [`KerberosConfig::kdc_host_name`] alone if it is set.
    /// The host of a KDC proxy is not one of them, and neither is a host that was found in DNS.
    #[cfg(feature = "scard")]
    pub(crate) fn kdc_host_names(&self, realm: &str) -> Vec<String> {
        if let Some(kdc_host_name) = &self.kdc_host_name {
            return vec![kdc_host_name.clone()];
        }

        let urls = match &self.kdc_resolution {
            KdcResolution::IAKerb => Vec::new(),
            KdcResolution::KdcUrl(Some(kdc_url)) => vec![kdc_url.clone()],
            KdcResolution::KdcUrl(None) => crate::kdc::configured_kdc_urls(realm),
        };

        urls.iter()
            .filter(|url| matches!(url.scheme(), "tcp" | "udp"))
            .filter_map(Url::host_str)
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn enforced_kdc_proxy(&self) -> Option<&Url> {
        match &self.kdc_resolution {
            KdcResolution::KdcUrl(Some(url)) if matches!(url.scheme(), "http" | "https") => Some(url),
            _ => None,
        }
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

#[cfg(all(test, feature = "scard"))]
mod tests {
    use rstest::rstest;

    use super::KerberosConfig;

    // oracle: MS-KKDCP §1.3: a proxy relays the messages, it is not the KDC
    #[rstest]
    #[case::tcp("tcp://kdc.example.com:88", &["kdc.example.com"])]
    #[case::udp("udp://kdc.example.com", &["kdc.example.com"])]
    #[case::no_scheme("kdc.example.com", &["kdc.example.com"])]
    #[case::proxy("https://gateway.example.com/KdcProxy", &[])]
    #[case::proxy_without_tls("http://gateway.example.com/KdcProxy", &[])]
    fn only_a_kdc_gives_its_host_name(#[case] kdc_url: &str, #[case] expected: &[&str]) {
        let config = KerberosConfig::new_with_kdc_url(kdc_url, "client".to_owned());

        assert_eq!(config.kdc_host_names("EXAMPLE.COM"), expected);
    }

    #[rstest]
    #[case::proxy("https://gateway.example.com/KdcProxy")]
    #[case::kdc_with_an_alias("tcp://alias.example.com")]
    fn host_name_of_the_caller_is_used_instead_of_the_url(#[case] kdc_url: &str) {
        let config = KerberosConfig::new_with_kdc_url(kdc_url, "client".to_owned())
            .with_kdc_host_name(Some("kdc.example.com".to_owned()));

        assert_eq!(config.kdc_host_names("EXAMPLE.COM"), ["kdc.example.com"]);
    }

    #[test]
    fn iakerb_has_no_host_name() {
        let config = KerberosConfig::new_with_iakerb("client".to_owned());

        assert!(config.kdc_host_names("EXAMPLE.COM").is_empty());
    }
}
