use crate::negotiate::ProtocolConfig;
use crate::{NegotiatedProtocol, Ntlm, Result};

#[derive(Debug, Clone, Default)]
pub struct NtlmConfig {
    /// Computer name, or "workstation name", of the client machine performing the authentication attempt
    ///
    /// This is also referred to as the "Source Workstation".
    pub client_computer_name: Option<String>,
}

/// The names an NTLM context puts in its messages, all absent by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NtlmNames {
    /// `Workstation` of the client's AUTHENTICATE message ([MS-NLMP] 2.2.1.3).
    ///
    /// [MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4
    pub workstation: Option<String>,
    /// `MsvAvNbDomainName` of the server's CHALLENGE message.
    pub netbios_domain_name: Option<String>,
    /// `MsvAvNbComputerName` of the server's CHALLENGE message.
    pub netbios_computer_name: Option<String>,
    /// `MsvAvDnsDomainName` of the server's CHALLENGE message.
    pub dns_domain_name: Option<String>,
    /// `MsvAvDnsComputerName` of the server's CHALLENGE message.
    pub dns_computer_name: Option<String>,
}

impl NtlmConfig {
    pub fn new(client_machine_name: String) -> Self {
        Self {
            client_computer_name: Some(client_machine_name),
        }
    }
}

impl ProtocolConfig for NtlmConfig {
    fn new_instance(&self) -> Result<NegotiatedProtocol> {
        Ok(NegotiatedProtocol::Ntlm(Ntlm::with_config(Clone::clone(self))))
    }

    fn box_clone(&self) -> Box<dyn ProtocolConfig> {
        Box::new(Clone::clone(self))
    }
}
