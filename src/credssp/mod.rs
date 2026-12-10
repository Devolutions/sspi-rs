mod ts_request;

pub use ts_request::{NStatusCode, TsRequest, read_ts_credentials, write_ts_credentials};

/// Credential delegation policy for a CredSSP client.
///
/// Used by [`CredSspClient`] and, with the `tsssp` feature, `SspiCredSsp::new_client_with_mode`.
/// The RDP connector must separately negotiate the corresponding mode and reject an unsupported server;
/// selecting a mode here does not negotiate RDP capabilities.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum CredSspMode {
    /// Delegates the supplied password or smart-card credentials after server binding validation.
    WithCredentials,
    /// Restricted Admin: authenticates normally, then sends empty `TSPasswordCreds`, regardless of
    /// the credential source used for authentication.
    ///
    /// No password, smart-card PIN, or RCG credential is delegated, and no RDPEAR session is created.
    /// This does not require Kerberos-only negotiation. The connector must request
    /// `RESTRICTED_ADMIN_MODE_REQUIRED` and require `RESTRICTED_ADMIN_MODE_SUPPORTED` in the RDP
    /// negotiation ([2.2.1.1.1 RDP Negotiation Request (RDP_NEG_REQ)]).
    ///
    /// [2.2.1.1.1 RDP Negotiation Request (RDP_NEG_REQ)]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    CredentialLess,
    /// Remote Credential Guard (MS-CSSP [2.2.1.2.3 TSRemoteGuardCreds]).
    ///
    /// The client authenticates with Kerberos only and sends `TSRemoteGuardCreds` instead of reusable
    /// credentials: a `KERB_TICKET_LOGON` with a service ticket for the target computer account and a forwarded
    /// TGT whose session key is replaced by an opaque handle. The server then redirects Kerberos operations back
    /// to the client over MS-RDPEAR, which uses the [`RemoteGuardSession`](crate::rcg::RemoteGuardSession)
    /// returned by [`CredSspClient::take_remote_guard_session`].
    ///
    /// Requires [`ClientMode::Negotiate`] with Kerberos enabled. NTLM is never negotiated or used as a fallback,
    /// and the server's `mechListMIC` is mandatory. Replay and sequence detection are requested for the
    /// continuing protection context (MS-KILE [3.2.5.2 Authenticator Checksum Flags]).
    ///
    /// Initial Windows desktop logon and fresh-logon redirected NTLMv2 authentication have been observed
    /// in a strict-TLS IronRDP integration. Outbound Kerberos and reconnect support remain unverified
    /// or unsupported. See [`crate::rcg`] for the bounded results and key-release policy.
    ///
    /// The RDP connector must request `REDIRECTED_AUTHENTICATION_MODE_REQUIRED` and require
    /// `REDIRECTED_AUTHENTICATION_MODE_SUPPORTED`; this client does not negotiate RDP capabilities.
    ///
    /// [2.2.1.2.3 TSRemoteGuardCreds]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cssp/7ef8229c-44ea-4c1b-867f-00369b882b38
    /// [3.2.5.2 Authenticator Checksum Flags]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/387806fc-ed78-445e-afd8-c5639fe4a90a
    RemoteGuard,
}

#[cfg(feature = "credssp")]
mod protocol;
#[cfg(feature = "tsssp")]
pub use protocol::sspi_cred_ssp;
#[cfg(feature = "credssp")]
pub use protocol::*;
