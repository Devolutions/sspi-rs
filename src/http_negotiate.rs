//! The server side of the `Negotiate` scheme of HTTP ([RFC 4559], [MS-N2HT]), without I/O.
//!
//! [`HttpNegotiateAcceptor`] takes the `Authorization` header of a request and gives the `WWW-Authenticate` header of
//! the response, and the client once it is authenticated. It works with any web server.
//!
//! Only Kerberos is supported, in SPNEGO or alone. A client that offers NTLM only gets an error that says so.
//! User-to-user Kerberos is not supported either, as the server would need to ask the KDC for a ticket.
//!
//! [RFC 4559]: https://www.rfc-editor.org/rfc/rfc4559
//! [MS-N2HT]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-n2ht/

use std::fmt;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use picky::oids;

use crate::credssp::SspiContext;
use crate::kerberos::{ClientIdentity, ClientPrincipal, TicketName};
use crate::negotiate::extractors::decode_initial_neg_init;
use crate::{
    BufferType, CredentialsBuffers, DataRepresentation, Error, ErrorKind, Kerberos, KerberosServerConfig, Negotiate,
    NegotiateConfig, Result, SecurityBuffer, SecurityStatus, ServerRequestFlags, Sspi as _, SspiImpl,
};

/// The name of the scheme, and the value of the `WWW-Authenticate` header that asks for a login.
pub const NEGOTIATE: &str = "Negotiate";

/// The largest token that is decoded, in bytes. Windows makes tokens of up to 48000 bytes unless it is configured for
/// larger ones.
const MAX_TOKEN_LEN: usize = 64 * 1024;
const MAX_ENCODED_TOKEN_LEN: usize = MAX_TOKEN_LEN.div_ceil(3) * 4;

/// Base64 with or without padding: some clients leave it out.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The first bytes of an NTLM message.
const NTLM_SIGNATURE: &[u8] = b"NTLMSSP\0";

/// Authenticates the client of **one connection**.
///
/// Make one for each connection, from clones of the same [`KerberosServerConfig`]: they share the cache that refuses
/// an authenticator seen before.
///
/// A login takes one request in most cases, and several ones when the client and the server have to agree on the
/// mechanism. The requests of a login are bound together only by the connection. So:
///
/// * Do not use this behind a reverse proxy, or over HTTP/2 or HTTP/3 through an intermediary, that puts the requests
///   of several clients on one connection. A client could then end the login of another one, or use its identity.
/// * Drop the acceptor with its connection: what [`client`](Self::client) gives must not outlive it.
///
/// Use it over TLS and with [`with_channel_binding`](Self::with_channel_binding) where possible: `Negotiate` protects
/// the login and not the requests.
///
/// ```
/// use sspi::http_negotiate::{HttpNegotiateAcceptor, HttpNegotiateResponse, NEGOTIATE};
///
/// /// Gives the status of the response and its `WWW-Authenticate` header.
/// fn respond(acceptor: &mut HttpNegotiateAcceptor, authorization: Option<&str>) -> (u16, Option<String>) {
///     match acceptor.process(authorization) {
///         Ok(HttpNegotiateResponse::Challenge { www_authenticate }) => (401, Some(www_authenticate)),
///         Ok(HttpNegotiateResponse::Authenticated { www_authenticate }) => {
///             let client = acceptor.client().expect("the client is authenticated");
///             let user = client.identity().map(|identity| identity.user_sid().to_string());
///             // Decide here what the client may do, from the SIDs and not from the names.
///             let is_allowed = user.as_deref() == Some("S-1-5-21-1-2-3-1105");
///             (if is_allowed { 200 } else { 403 }, www_authenticate)
///         }
///         // Log the error. The client may try again.
///         Err(_) => (401, Some(NEGOTIATE.to_owned())),
///     }
/// }
/// ```
pub struct HttpNegotiateAcceptor {
    config: KerberosServerConfig,
    channel_binding: Option<ChannelBinding>,
    accepts_missing_identity: bool,
    accepts_other_names: bool,
    /// The login that needs another request.
    context: Option<SspiContext>,
    client: Option<HttpClient>,
}

#[derive(Clone)]
struct ChannelBinding {
    /// A `SEC_CHANNEL_BINDINGS`.
    data: Vec<u8>,
    check: ChannelBindingCheck,
}

/// What to do with a client that sends no channel binding. A wrong one is always refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelBindingCheck {
    /// The client is accepted, unless it announced that it supports channel bindings.
    /// A login that was made for another server and relayed to this one can then succeed.
    WhenSent,
    /// The client is refused. Some clients cannot send one.
    Required,
}

/// What to answer to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpNegotiateResponse {
    /// Answer with the status 401 and this `WWW-Authenticate` header, and keep the connection open.
    Challenge { www_authenticate: String },
    /// The client is authenticated: see [`HttpNegotiateAcceptor::client`].
    ///
    /// Put this `WWW-Authenticate` header, if there is one, in the response, whatever its status is: the client checks
    /// with it that it talks to the right server.
    Authenticated { www_authenticate: Option<String> },
}

/// A client that is authenticated. It is not authorized to anything yet.
#[derive(Debug, Clone)]
pub struct HttpClient {
    principal: ClientPrincipal,
    identity: Option<ClientIdentity>,
    is_channel_bound: bool,
}

impl HttpClient {
    /// The name of the client, as in its ticket.
    ///
    /// It is for display. Authorize on the SIDs of [`identity`](Self::identity): see [`ClientPrincipal`].
    pub fn principal(&self) -> &ClientPrincipal {
        &self.principal
    }

    /// The SIDs of the account and of its groups.
    ///
    /// `None` only if the ticket has no PAC, which takes [`HttpNegotiateAcceptor::accept_missing_identity`].
    /// A client whose PAC failed a check is not authenticated.
    pub fn identity(&self) -> Option<&ClientIdentity> {
        self.identity.as_ref()
    }

    /// Whether the login is bound to the TLS connection.
    pub fn is_channel_bound(&self) -> bool {
        self.is_channel_bound
    }
}

impl fmt::Debug for HttpNegotiateAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpNegotiateAcceptor")
            .field("in_progress", &self.context.is_some())
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl HttpNegotiateAcceptor {
    /// Creates the acceptor of a new connection.
    ///
    /// The configuration has the names of the service (`HTTP/web.example.com`) and their keys.
    /// Its `user`, which is for user-to-user Kerberos, is not used.
    pub fn new(mut config: KerberosServerConfig) -> Self {
        config.server_properties.user = None;
        Self {
            config,
            channel_binding: None,
            accepts_missing_identity: false,
            accepts_other_names: false,
            context: None,
            client: None,
        }
    }

    /// Accepts a client whose ticket has no PAC, with no [`HttpClient::identity`]. Without this, its login fails.
    ///
    /// It is for a realm whose KDC makes no PAC. In such a realm, authorize on [`HttpClient::principal`].
    /// Active Directory leaves the PAC out for an account of a service that is configured so.
    pub fn accept_missing_identity(mut self) -> Self {
        self.accepts_missing_identity = true;
        self
    }

    /// Accepts a client whose ticket has a name that is not one of its account ([`TicketName::Other`]).
    /// Without this, its login fails.
    ///
    /// The name can be the one of another account, so [`HttpClient::principal`] must not be used to authorize.
    /// Some clients of Linux need this, when a user logs on with a `userPrincipalName` without its suffix that is not the
    /// `sAMAccountName`.
    pub fn accept_other_names(mut self) -> Self {
        self.accepts_other_names = true;
        self
    }

    /// Checks that the client made the login for the TLS connection of this server.
    ///
    /// `application_data` is the prefix `tls-server-end-point:` and the hash of the certificate of the server
    /// ([RFC 5929] 4).
    ///
    /// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929#section-4
    pub fn with_channel_binding(mut self, application_data: &[u8], check: ChannelBindingCheck) -> Result<Self> {
        const HEADER_LEN: u32 = 32;

        // No addresses, then the length and the offset of the application data.
        let mut data = vec![0; 24];
        data.extend(u32::try_from(application_data.len())?.to_le_bytes());
        data.extend(HEADER_LEN.to_le_bytes());
        data.extend(application_data);
        self.channel_binding = Some(ChannelBinding { data, check });
        Ok(self)
    }

    /// The client that the last call of [`process`](Self::process) authenticated.
    ///
    /// Most clients send no `Authorization` header in the next requests of the connection if the response has
    /// `Persistent-Auth: true` (MS-N2HT 2.2.2). A server that sends it takes the client from here for a request without
    /// this header, and does not call [`process`](Self::process) for it.
    pub fn client(&self) -> Option<&HttpClient> {
        self.client.as_ref()
    }

    /// Processes the value of the `Authorization` header of a request, or `None` if the request has none.
    ///
    /// Without the header, or with another scheme, the response asks for a login, and a login in progress is given up.
    ///
    /// After an error, answer with the status 401 and [`NEGOTIATE`] in the `WWW-Authenticate` header.
    /// Do not send the text of the error to the client. The next request starts a new login.
    pub fn process(&mut self, authorization: Option<&str>) -> Result<HttpNegotiateResponse> {
        self.client = None;
        let context = self.context.take();

        let Some(token) = authorization.and_then(negotiate_token) else {
            return Ok(HttpNegotiateResponse::Challenge {
                www_authenticate: NEGOTIATE.to_owned(),
            });
        };
        let token = decode_token(token)?;
        let mut context = match context {
            Some(context) => context,
            None => self.new_context(&token)?,
        };

        let (status, token) = self.accept(&mut context, token)?;
        let header = |token: Vec<u8>| format!("{NEGOTIATE} {}", BASE64.encode(token));
        if status == SecurityStatus::ContinueNeeded {
            self.context = Some(context);
            return Ok(HttpNegotiateResponse::Challenge {
                www_authenticate: header(token),
            });
        }
        if status != SecurityStatus::Ok {
            return Err(Error::new(
                ErrorKind::InternalError,
                format!("unexpected status of the login: {status:?}"),
            ));
        }

        self.client = Some(self.authenticated_client(&context)?);
        Ok(HttpNegotiateResponse::Authenticated {
            www_authenticate: (!token.is_empty()).then(|| header(token)),
        })
    }

    /// Chooses between SPNEGO and Kerberos alone from the first token.
    fn new_context(&self, token: &[u8]) -> Result<SspiContext> {
        let ntlm_only = || {
            Error::new(
                ErrorKind::UnsupportedFunction,
                "the client offers no Kerberos login, and NTLM is not supported",
            )
        };
        if token.starts_with(NTLM_SIGNATURE) {
            return Err(ntlm_only());
        }

        if is_kerberos_token(token) {
            return Ok(SspiContext::Kerberos(Kerberos::new_server_from_config(
                self.config.kerberos_config.clone(),
                self.config.server_properties.clone(),
            )?));
        }

        let (_, mech_types) = decode_initial_neg_init(token)?;
        if !mech_types
            .0
            .iter()
            .any(|mech_type| mech_type.0 == oids::ms_krb5() || mech_type.0 == oids::krb5())
        {
            return Err(ntlm_only());
        }
        Ok(SspiContext::Negotiate(Negotiate::new_server_authorizing_externally(
            NegotiateConfig::new(
                Box::new(self.config.clone()),
                Some("kerberos,!ntlm,!pku2u".to_owned()),
                self.config.kerberos_config.client_computer_name.clone(),
            ),
        )?))
    }

    fn accept(&self, context: &mut SspiContext, token: Vec<u8>) -> Result<(SecurityStatus, Vec<u8>)> {
        let mut credentials: Option<CredentialsBuffers> = None;
        let mut input = vec![SecurityBuffer::new(token, BufferType::Token)];
        if let Some(ChannelBinding { data, .. }) = &self.channel_binding {
            input.push(SecurityBuffer::new(data.clone(), BufferType::ChannelBindings));
        }
        let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let builder = context
            .accept_security_context()
            .with_credentials_handle(&mut credentials)
            .with_context_requirements(ServerRequestFlags::MUTUAL_AUTH)
            .with_target_data_representation(DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        // It fails if a request to a KDC is needed, which only user-to-user Kerberos does.
        let status = SspiImpl::accept_security_context_impl(context, builder)?
            .resolve_to_result()?
            .status;
        let [output] = output;
        Ok((status, output.buffer))
    }

    fn authenticated_client(&self, context: &SspiContext) -> Result<HttpClient> {
        let principal = context
            .client_principal()
            .ok_or_else(|| Error::new(ErrorKind::InternalError, "the login has no client"))?
            .clone();
        let identity = context.client_identity()?.cloned();
        let refused = |description: &'static str| Err(Error::new(ErrorKind::LogonDenied, description));
        match &identity {
            None if !self.accepts_missing_identity => {
                return refused("the ticket has no PAC, and the identity of the client is required");
            }
            Some(identity) if identity.ticket_name() == TicketName::Other && !self.accepts_other_names => {
                return refused("the name of the ticket is not one of the account of its PAC");
            }
            _ => {}
        }

        let sent = context
            .initiator_request()
            .is_some_and(|request| request.channel_bindings);
        let is_channel_bound = match &self.channel_binding {
            Some(ChannelBinding { check, .. }) if !sent && *check == ChannelBindingCheck::Required => {
                return Err(Error::new(
                    ErrorKind::BadBindings,
                    "the client sent no channel binding, and one is required",
                ));
            }
            Some(_) => sent,
            None => false,
        };
        Ok(HttpClient {
            principal,
            identity,
            is_channel_bound,
        })
    }
}

/// The token of the `Negotiate` scheme. `None` is for another scheme.
fn negotiate_token(authorization: &str) -> Option<&str> {
    let authorization = authorization.trim_matches([' ', '\t']);
    let (scheme, token) = authorization.split_once(' ').unwrap_or((authorization, ""));
    scheme
        .eq_ignore_ascii_case(NEGOTIATE)
        .then(|| token.trim_start_matches(' '))
}

fn decode_token(token: &str) -> Result<Vec<u8>> {
    if token.is_empty() || token.len() > MAX_ENCODED_TOKEN_LEN {
        return Err(Error::new(
            ErrorKind::InvalidToken,
            "the Authorization header has no token or a too long one",
        ));
    }
    BASE64.decode(token).map_err(|error| {
        Error::new(
            ErrorKind::InvalidToken,
            format!("invalid base64 in the header: {error}"),
        )
    })
}

/// Whether the token is one of Kerberos without SPNEGO: `[APPLICATION 0]`, its length, and the OID of Kerberos.
fn is_kerberos_token(token: &[u8]) -> bool {
    // 1.2.840.113554.1.2.2
    const KERBEROS: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    let [0x60, len, rest @ ..] = token else {
        return false;
    };
    let len_of_len = if *len < 0x80 { 0 } else { usize::from(*len & 0x7F) };
    rest.get(len_of_len..).is_some_and(|rest| rest.starts_with(KERBEROS))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::token("Negotiate YII=", Some("YII="))]
    #[case::case_of_the_scheme("nEGOTIATE YII=", Some("YII="))]
    #[case::more_spaces(" Negotiate   YII= ", Some("YII="))]
    #[case::no_token("Negotiate", Some(""))]
    #[case::another_scheme("Basic YTpi", None)]
    #[case::longer_scheme("Negotiate2 YII=", None)]
    #[case::empty("", None)]
    fn token_of_the_header(#[case] header: &str, #[case] expected: Option<&str>) {
        assert_eq!(negotiate_token(header), expected);
    }

    #[test]
    fn padding_is_not_needed() {
        assert_eq!(decode_token("YQ").unwrap(), decode_token("YQ==").unwrap());
    }

    #[test]
    fn length_of_the_token_is_limited() {
        assert_eq!(
            decode_token(&"A".repeat(MAX_TOKEN_LEN / 3 * 4)).unwrap().len(),
            MAX_TOKEN_LEN / 3 * 3
        );
        let error = decode_token(&"A".repeat(MAX_ENCODED_TOKEN_LEN + 1)).unwrap_err();
        assert_eq!(error.error_type, ErrorKind::InvalidToken);
    }

    #[rstest]
    #[case::short_length(&[0x60, 0x20, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01], true)]
    #[case::long_length(
        &[0x60, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01],
        true
    )]
    #[case::spnego(&[0x60, 0x20, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02], false)]
    #[case::length_out_of_range(&[0x60, 0xFF], false)]
    #[case::empty(&[], false)]
    fn kerberos_without_spnego(#[case] token: &[u8], #[case] expected: bool) {
        assert_eq!(is_kerberos_token(token), expected);
    }
}
