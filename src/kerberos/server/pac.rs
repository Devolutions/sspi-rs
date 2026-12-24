//! The privilege attribute certificate of a service ticket ([MS-PAC]).
//!
//! [MS-PAC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/

use std::collections::HashSet;
use std::fmt;

use picky_krb::crypto::{ChecksumSuite, CipherSuite};
use picky_krb::data_types::{AuthorizationData, AuthorizationDataInner, EncTicketPart};
use secrecy::{ExposeSecret as _, SecretSlice};
use time::OffsetDateTime;

use super::AD_IF_RELEVANT;
use crate::crypto::constant_time_eq;
use crate::utils::trim_leading_zeros;
use crate::{Error, ErrorKind, Result};

/// `AD-WIN2K-PAC` ([RFC 4120] 7.5.4).
///
/// [RFC 4120]: https://www.rfc-editor.org/rfc/rfc4120#section-7.5.4
const AD_WIN2K_PAC: u8 = 128;

/// `KERB_NON_KERB_CKSUM_SALT` ([MS-KILE] 3.1.5.9).
///
/// [MS-KILE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/
const PAC_CHECKSUM_KEY_USAGE: i32 = 17;

// Types of signatures (MS-PAC 2.8).
const HMAC_SHA1_96_AES128: u32 = 15;
const HMAC_SHA1_96_AES256: u32 = 16;
const HMAC_MD5: u32 = 0xFFFF_FF76;
/// `hmac-sha256-128-aes128` and `hmac-sha384-192-aes256` ([RFC 8009] 8).
///
/// [RFC 8009]: https://www.rfc-editor.org/rfc/rfc8009#section-8
const HMAC_SHA256_128_AES128: u32 = 19;
const HMAC_SHA384_192_AES256: u32 = 20;

// `ulType` (MS-PAC 2.4).
const LOGON_INFO: u32 = 1;
const SERVER_CHECKSUM: u32 = 6;
const KDC_CHECKSUM: u32 = 7;
const CLIENT_INFO: u32 = 10;
const UPN_DNS_INFO: u32 = 12;

/// The size of a `PAC_INFO_BUFFER` (MS-PAC 2.4).
const INFO_BUFFER_LEN: usize = 16;
/// The buffers start at a multiple of this (MS-PAC 2.3).
const BUFFER_ALIGNMENT: usize = 8;

// `UserFlags` (MS-PAC 2.5).
const HAS_EXTRA_SIDS: u32 = 0x20;
const HAS_RESOURCE_GROUPS: u32 = 0x200;

/// `SE_GROUP_ENABLED` (MS-PAC 2.2.1).
const GROUP_ENABLED: u32 = 0x4;

// `Flags` of `UPN_DNS_INFO` (MS-PAC 2.10).
const NO_UPN_ATTRIBUTE: u32 = 0x1;
const HAS_SAM_NAME_AND_SID: u32 = 0x2;

/// The most sub-authorities of a SID ([MS-DTYP] 2.4.2.2).
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
const MAX_SUB_AUTHORITIES: usize = 15;

/// 1601-01-01, the origin of `FILETIME`, in seconds before 1970-01-01.
const FILETIME_EPOCH_OFFSET: i64 = 11_644_473_600;
const FILETIME_UNITS_PER_SECOND: i64 = 10_000_000;

fn invalid(description: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidToken, format!("PAC: {}", description.into()))
}

/// A security identifier. It is written as `S-1-5-21-1-2-3-500`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid {
    authority: u64,
    sub_authorities: Vec<u32>,
}

impl Sid {
    /// The identifier authority: 5 for the accounts and groups of Windows.
    pub fn authority(&self) -> u64 {
        self.authority
    }

    pub fn sub_authorities(&self) -> &[u32] {
        &self.sub_authorities
    }

    /// The SID of the account `rid` of the domain with this SID.
    fn account(&self, rid: u32) -> Result<Self> {
        if self.sub_authorities.len() >= MAX_SUB_AUTHORITIES {
            return Err(invalid("the SID of the domain is too long"));
        }
        let mut sid = self.clone();
        sid.sub_authorities.push(rid);
        Ok(sid)
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let [revision, count] = reader.array()?;
        let count = usize::from(count);
        if revision != 1 || count > MAX_SUB_AUTHORITIES {
            return Err(invalid("invalid SID"));
        }
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&reader.array::<6>()?);
        Ok(Self {
            authority: u64::from_be_bytes(authority),
            sub_authorities: (0..count).map(|_| reader.u32()).collect::<Result<_>>()?,
        })
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // [MS-DTYP] 2.4.2.1: an authority of 2^32 and more is in hexadecimal.
        if self.authority < 1 << 32 {
            write!(f, "S-1-{}", self.authority)?;
        } else {
            write!(f, "S-1-0x{:012x}", self.authority)?;
        }
        self.sub_authorities.iter().try_for_each(|value| write!(f, "-{value}"))
    }
}

/// Who logged on and the groups of this account, from the PAC that Active Directory puts in its tickets.
///
/// The PAC has the SIDs of the groups and not their names.
///
/// It passed the checks that a service can make on its own: the signature with the key of the service, and the name and
/// the time of the logon against those of the ticket.
/// The signatures of the KDC, of the ticket and the extended one of the KDC need the key of the `krbtgt` account,
/// which only a domain controller has, so they are not checked.
/// Whoever has the key of the service can thus make a ticket with any identity.
///
/// Authorize on the SIDs. The names are for display: an account can be renamed, and those who manage an account choose
/// its user principal name. See [`ticket_name`](Self::ticket_name) for the name of the ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    user_sid: Sid,
    group_sids: Vec<Sid>,
    disabled_group_sids: Vec<Sid>,
    ticket_name: TicketName,
    account_name: String,
    domain_name: String,
    upn: Option<String>,
    is_upn_constructed: bool,
    dns_domain_name: Option<String>,
    pac: Vec<u8>,
}

/// How the name in a ticket, which is the one of [`ClientPrincipal`](super::ClientPrincipal), relates to the account of
/// its PAC.
///
/// A domain controller finds an account by its `sAMAccountName` or by its `userPrincipalName`, and the ticket can have
/// the name that the client asked with.
/// The names are compared without regard to case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketName {
    /// The `sAMAccountName` of the account, alone or followed by its domain: `alice` or `alice@example.com`.
    Account,
    /// The `userPrincipalName` of the account: a whole one with its suffix, such as `alice.smith@example.com`, or the one
    /// of a service without its suffix, such as `HTTP/web.example.com`.
    ///
    /// Those who manage the account choose this name, which can look like the one of another account.
    UserPrincipalName,
    /// Another name. It says nothing about the account, and another account can have it as its `sAMAccountName`.
    ///
    /// It can be a `userPrincipalName` without its suffix: a client that asks for `alice.smith` gets a ticket with this
    /// name if no account has it as its `sAMAccountName`.
    Other,
}

/// Leaves out the PAC, as its signature is made with the key of the service.
impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("user_sid", &self.user_sid)
            .field("group_sids", &self.group_sids)
            .field("disabled_group_sids", &self.disabled_group_sids)
            .field("ticket_name", &self.ticket_name)
            .field("account_name", &self.account_name)
            .field("domain_name", &self.domain_name)
            .field("upn", &self.upn)
            .field("is_upn_constructed", &self.is_upn_constructed)
            .field("dns_domain_name", &self.dns_domain_name)
            .finish_non_exhaustive()
    }
}

impl ClientIdentity {
    /// The SID of the account: the value to authorize on.
    pub fn user_sid(&self) -> &Sid {
        &self.user_sid
    }

    /// The SIDs of the enabled groups, each one once: the primary group, the other groups of the domain of the account,
    /// those of other domains and well-known ones, and the local groups of the domain of the service.
    ///
    /// The local groups of the computer of the service are not among them, nor are those that Windows adds to every token,
    /// such as `S-1-5-11` (Authenticated Users).
    ///
    /// A rule that denies a group should also look at [`disabled_group_sids`](Self::disabled_group_sids).
    pub fn group_sids(&self) -> &[Sid] {
        &self.group_sids
    }

    /// The SIDs of the groups of the account that are not enabled (no `SE_GROUP_ENABLED`), without those that
    /// [`group_sids`](Self::group_sids) has.
    ///
    /// They must not allow anything.
    pub fn disabled_group_sids(&self) -> &[Sid] {
        &self.disabled_group_sids
    }

    /// Whether the name in the ticket is one of this account.
    pub fn ticket_name(&self) -> TicketName {
        self.ticket_name
    }

    /// The `sAMAccountName` of the account, for display.
    pub fn account_name(&self) -> &str {
        &self.account_name
    }

    /// The NetBIOS name of the domain of the account.
    pub fn domain_name(&self) -> &str {
        &self.domain_name
    }

    /// The user principal name, for display: those who manage the account choose it.
    pub fn upn(&self) -> Option<&str> {
        self.upn.as_deref()
    }

    /// Whether the account has no `userPrincipalName`, so that [`upn`](Self::upn) is made of its name and its domain.
    pub fn is_upn_constructed(&self) -> bool {
        self.is_upn_constructed
    }

    /// The DNS name of the domain of the account.
    pub fn dns_domain_name(&self) -> Option<&str> {
        self.dns_domain_name.as_deref()
    }

    /// The whole PAC, for what is not in this structure.
    ///
    /// Do not log it: its signature is made with the key of the service.
    pub fn pac(&self) -> &[u8] {
        &self.pac
    }
}

/// What the ticket of a client says of its identity.
#[derive(Debug, Clone, Default)]
pub(crate) enum TicketPac {
    #[default]
    Absent,
    /// It failed a check, for this reason.
    Refused(String),
    Checked(Box<ClientIdentity>),
}

impl TicketPac {
    /// Reads and checks the PAC of a ticket that `key` has decrypted.
    ///
    /// `cipher_suite` is the encryption type of the ticket.
    pub(super) fn from_ticket(ticket: &EncTicketPart, key: &SecretSlice<u8>, cipher_suite: &CipherSuite) -> Self {
        let result = find_pac(ticket).and_then(|pac| pac.map(|pac| check(pac, ticket, key, cipher_suite)).transpose());
        match result {
            Ok(None) => Self::Absent,
            Ok(Some(identity)) => Self::Checked(Box::new(identity)),
            Err(error) => {
                warn!(%error, "the PAC of the ticket is refused");
                Self::Refused(error.description)
            }
        }
    }

    pub(crate) fn identity(&self) -> Result<Option<&ClientIdentity>> {
        match self {
            Self::Absent => Ok(None),
            Self::Refused(description) => Err(Error::new(ErrorKind::InvalidToken, description.clone())),
            Self::Checked(identity) => Ok(Some(identity)),
        }
    }
}

/// The PAC in the authorization data of the ticket, directly or in `AD-IF-RELEVANT`.
fn find_pac(ticket: &EncTicketPart) -> Result<Option<Vec<u8>>> {
    fn has_type(entry: &AuthorizationDataInner, ad_type: u8) -> bool {
        trim_leading_zeros(&entry.ad_type.0.0) == [ad_type]
    }

    let Some(authorization_data) = &ticket.0.authorization_data.0 else {
        return Ok(None);
    };
    let mut pac = None;
    let mut add = |entry: &AuthorizationDataInner| {
        if has_type(entry, AD_WIN2K_PAC) && pac.replace(entry.ad_data.0.0.clone()).is_some() {
            return Err(invalid("the ticket has more than one"));
        }
        Ok(())
    };
    for entry in &authorization_data.0.0 {
        add(entry)?;
        // One level only: Windows does not nest it further.
        if has_type(entry, AD_IF_RELEVANT) {
            let inner: AuthorizationData = picky_asn1_der::from_bytes(&entry.ad_data.0.0)
                .map_err(|error| invalid(format!("invalid authorization data: {error}")))?;
            inner.0.iter().try_for_each(&mut add)?;
        }
    }
    Ok(pac)
}

fn check(
    pac: Vec<u8>,
    ticket: &EncTicketPart,
    key: &SecretSlice<u8>,
    cipher_suite: &CipherSuite,
) -> Result<ClientIdentity> {
    let buffers = Buffers::parse(&pac)?;
    check_server_signature(&pac, &buffers, key, cipher_suite)?;
    let ticket_name = check_client(buffers.get(&pac, CLIENT_INFO, "client information")?, ticket)?;

    let logon_info = LogonInfo::read(buffers.get(&pac, LOGON_INFO, "logon information")?)?;
    let sids = logon_info.sids()?;

    let mut identity = ClientIdentity {
        user_sid: sids.user,
        group_sids: sids.groups,
        disabled_group_sids: sids.disabled_groups,
        ticket_name: TicketName::Other,
        account_name: logon_info.account_name,
        domain_name: logon_info.domain_name,
        upn: None,
        is_upn_constructed: false,
        dns_domain_name: None,
        pac: Vec::new(),
    };
    if let Some(range) = buffers.find(UPN_DNS_INFO) {
        read_upn_dns_info(&pac[range], &mut identity)?;
    }
    identity.ticket_name = identity.relation_to(&ticket_name);
    identity.pac = pac;
    Ok(identity)
}

/// The type of each buffer, and where it is.
///
/// Every range is within the PAC and after the table of the buffers, starts at a multiple of eight, and has no byte of
/// another one.
struct Buffers(Vec<(u32, std::ops::Range<usize>)>);

impl Buffers {
    fn parse(pac: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(pac);
        let count = usize::try_from(reader.u32()?).map_err(|_| invalid("too many buffers"))?;
        if reader.u32()? != 0 {
            return Err(invalid("unknown version"));
        }
        if count > reader.remaining() / INFO_BUFFER_LEN {
            return Err(invalid("too many buffers"));
        }
        let buffers = (0..count)
            .map(|_| {
                let buffer_type = reader.u32()?;
                let len = usize::try_from(reader.u32()?).ok();
                let start = usize::try_from(reader.u64()?).ok();
                let range = start
                    .zip(len)
                    .and_then(|(start, len)| Some(start..start.checked_add(len)?))
                    .filter(|range| range.end <= pac.len())
                    .ok_or_else(|| invalid("a buffer is out of range"))?;
                if !range.start.is_multiple_of(BUFFER_ALIGNMENT) {
                    return Err(invalid("a buffer is not aligned"));
                }
                Ok((buffer_type, range))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut ranges: Vec<_> = buffers
            .iter()
            .map(|(_, range)| range)
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_by_key(|range| range.start);
        let mut end = reader.position;
        for range in ranges {
            if range.start < end {
                return Err(invalid("two buffers overlap"));
            }
            end = range.end;
        }
        Ok(Self(buffers))
    }

    /// The first buffer of the type: the others must be ignored (MS-PAC 2.4), as must unknown types.
    fn find(&self, buffer_type: u32) -> Option<std::ops::Range<usize>> {
        self.0
            .iter()
            .find(|(found, _)| *found == buffer_type)
            .map(|(_, range)| range.clone())
    }

    fn get<'a>(&self, pac: &'a [u8], buffer_type: u32, name: &str) -> Result<&'a [u8]> {
        self.find(buffer_type)
            .map(|range| &pac[range])
            .ok_or_else(|| invalid(format!("no {name}")))
    }

    /// Where the signature is, without its type and what follows it, and its type.
    fn signature(&self, pac: &[u8], buffer_type: u32, name: &str) -> Result<(u32, std::ops::Range<usize>)> {
        let range = self
            .find(buffer_type)
            .ok_or_else(|| invalid(format!("no {name} signature")))?;
        let signature_type = Reader::new(&pac[range.clone()]).u32()?;
        let len = signature_len(signature_type)
            .ok_or_else(|| invalid(format!("the {name} signature has the unknown type {signature_type:#x}")))?;
        let signature = range.start + size_of::<u32>()..range.start + size_of::<u32>() + len;
        if signature.end > range.end {
            return Err(invalid(format!("the {name} signature is too short")));
        }
        Ok((signature_type, signature))
    }
}

/// The size of a signature of this type: MS-PAC 2.8, and RFC 8009 for the last two.
fn signature_len(signature_type: u32) -> Option<usize> {
    match signature_type {
        HMAC_SHA1_96_AES128 | HMAC_SHA1_96_AES256 => Some(12),
        HMAC_MD5 | HMAC_SHA256_128_AES128 => Some(16),
        HMAC_SHA384_192_AES256 => Some(24),
        _ => None,
    }
}

/// MS-PAC 2.8.4: the signature is over the PAC with zeros for this signature and for the one of the KDC.
fn check_server_signature(
    pac: &[u8],
    buffers: &Buffers,
    key: &SecretSlice<u8>,
    cipher_suite: &CipherSuite,
) -> Result<()> {
    let (signature_type, server) = buffers.signature(pac, SERVER_CHECKSUM, "server")?;
    let (_, kdc) = buffers.signature(pac, KDC_CHECKSUM, "KDC")?;

    // The type is the one of the key. Another one could be weaker.
    let checksum_suite = cipher_suite.cipher().checksum_type();
    if matches!(checksum_suite, ChecksumSuite::HmacSha1Des3Kd) || signature_type != u32::from(&checksum_suite) {
        return Err(invalid("the server signature is not of the type of the service key"));
    }

    let mut signed = pac.to_vec();
    signed[server.clone()].fill(0);
    signed[kdc].fill(0);
    let expected = checksum_suite
        .hasher()
        .checksum(key.expose_secret(), PAC_CHECKSUM_KEY_USAGE, &signed)?;
    if !constant_time_eq(&expected, &pac[server]) {
        return Err(invalid("the server signature is wrong"));
    }
    Ok(())
}

/// MS-PAC 2.7: the name and the time of the first logon are those of the ticket. Gives the name.
fn check_client(client_info: &[u8], ticket: &EncTicketPart) -> Result<String> {
    let mut reader = Reader::new(client_info);
    let logon_time = reader.u64()?;
    let name_len = usize::from(reader.u16()?);
    let name = utf16(reader.bytes(name_len)?)?;

    let ticket_name = ticket
        .0
        .cname
        .name_string
        .0
        .0
        .iter()
        .map(|component| component.to_string())
        .collect::<Vec<_>>()
        .join("/");
    if name != ticket_name {
        return Err(invalid("it is not of the client of the ticket"));
    }

    let ticket_time = OffsetDateTime::try_from(ticket.0.auth_time.0.0.clone())
        .map_err(|error| invalid(format!("the time of the ticket is not valid: {error}")))?;
    let ticket_time = (ticket_time.unix_timestamp() + FILETIME_EPOCH_OFFSET)
        .checked_mul(FILETIME_UNITS_PER_SECOND)
        .and_then(|time| u64::try_from(time).ok());
    if Some(logon_time) != ticket_time {
        return Err(invalid("it is not of the logon of the ticket"));
    }
    Ok(name)
}

impl ClientIdentity {
    /// How `name`, the components of the name of the ticket with `/` between them, relates to the account.
    fn relation_to(&self, name: &str) -> TicketName {
        let is_domain = |domain: &str| {
            [Some(self.domain_name.as_str()), self.dns_domain_name()]
                .into_iter()
                .flatten()
                .any(|known| is_same_name(domain, known))
        };
        let (user, domain) = match name.rsplit_once('@') {
            Some((user, domain)) => (user, Some(domain)),
            None => (name, None),
        };
        if !user.is_empty() && is_same_name(user, &self.account_name) && domain.is_none_or(is_domain) {
            return TicketName::Account;
        }

        let is_upn = self.upn().is_some_and(|upn| match domain {
            Some(_) => is_same_name(name, upn),
            // A `sAMAccountName` has no `/`, so this is the name of no other account.
            None if name.contains('/') => upn
                .rsplit_once('@')
                .is_some_and(|(service, domain)| is_same_name(name, service) && is_domain(domain)),
            None => false,
        });
        if is_upn {
            TicketName::UserPrincipalName
        } else {
            TicketName::Other
        }
    }
}

/// Compares without regard to case. A character of ASCII is never the same as one outside of it.
fn is_same_name(a: &str, b: &str) -> bool {
    let is_same = |(a, b): (char, char)| {
        a.eq_ignore_ascii_case(&b) || (!a.is_ascii() && !b.is_ascii() && a.to_lowercase().eq(b.to_lowercase()))
    };
    a.chars().count() == b.chars().count() && a.chars().zip(b.chars()).all(is_same)
}

/// The members of `KERB_VALIDATION_INFO` (MS-PAC 2.5) that an identity takes.
struct LogonInfo {
    account_name: String,
    domain_name: String,
    domain_sid: Option<Sid>,
    user_id: u32,
    primary_group_id: u32,
    /// Relative to the SID of the domain, with their attributes.
    groups: Vec<(u32, u32)>,
    extra_sids: Vec<(Sid, u32)>,
    resource_domain_sid: Option<Sid>,
    resource_groups: Vec<(u32, u32)>,
}

struct LogonSids {
    user: Sid,
    groups: Vec<Sid>,
    disabled_groups: Vec<Sid>,
}

impl LogonInfo {
    /// Reads the NDR encoding of a pointer to the structure ([MS-RPCE] 2.2.6: type serialization version 1).
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
    fn read(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        // The version, little-endian integers, the size of this header and a filler.
        if reader.array()? != [0x01, 0x10, 0x08, 0x00] {
            return Err(invalid("unknown encoding of the logon information"));
        }
        reader.bytes(4)?;
        let len = usize::try_from(reader.u32()?).map_err(|_| invalid("the logon information is too long"))?;
        reader.bytes(4)?;
        let mut reader = Reader::new(reader.bytes(len)?);

        if reader.u32()? == 0 {
            return Err(invalid("no logon information"));
        }
        // Six times, from `LogonTime` to `PasswordMustChange`.
        reader.bytes(6 * 8)?;
        // From `EffectiveName` to `HomeDirectoryDrive`.
        let mut names = Vec::with_capacity(6);
        for _ in 0..6 {
            names.push(UnicodeString::read(&mut reader)?);
        }
        // `LogonCount` and `BadPasswordCount`.
        reader.bytes(4)?;
        let user_id = reader.u32()?;
        let primary_group_id = reader.u32()?;
        let group_count = reader.u32()?;
        let groups = reader.u32()?;
        let user_flags = reader.u32()?;
        // `UserSessionKey`.
        reader.bytes(16)?;
        let logon_server = UnicodeString::read(&mut reader)?;
        let domain_name = UnicodeString::read(&mut reader)?;
        let domain_sid = reader.u32()?;
        // `Reserved1`, `UserAccountControl`, `SubAuthStatus`, two times, `FailedILogonCount` and `Reserved3`.
        reader.bytes(8 + 4 + 4 + 2 * 8 + 4 + 4)?;
        let extra_sid_count = reader.u32()?;
        let extra_sids = reader.u32()?;
        let resource_domain_sid = reader.u32()?;
        let resource_group_count = reader.u32()?;
        let resource_groups = reader.u32()?;

        // What the pointers of the structure refer to follows it, in the same order.
        let account_name = names[0].read_value(&mut reader)?;
        for name in &names[1..] {
            name.read_value(&mut reader)?;
        }
        let groups = read_groups(&mut reader, groups, group_count)?;
        logon_server.read_value(&mut reader)?;
        let domain_name = domain_name.read_value(&mut reader)?;
        let domain_sid = read_sid(&mut reader, domain_sid)?;
        let extra_sids = read_extra_sids(&mut reader, extra_sids, extra_sid_count)?;
        let resource_domain_sid = read_sid(&mut reader, resource_domain_sid)?;
        let resource_groups = read_groups(&mut reader, resource_groups, resource_group_count)?;

        Ok(Self {
            account_name,
            domain_name,
            domain_sid,
            user_id,
            primary_group_id,
            groups,
            // These members have a meaning only with their flag.
            extra_sids: if user_flags & HAS_EXTRA_SIDS != 0 {
                extra_sids
            } else {
                Vec::new()
            },
            resource_domain_sid,
            resource_groups: if user_flags & HAS_RESOURCE_GROUPS != 0 {
                resource_groups
            } else {
                Vec::new()
            },
        })
    }

    /// The SID of the account and those of its groups, each one once.
    fn sids(&self) -> Result<LogonSids> {
        let domain = self
            .domain_sid
            .as_ref()
            .ok_or_else(|| invalid("no SID of the domain of the account"))?;
        let mut extra_sids = self.extra_sids.as_slice();
        let user_sid = if self.user_id != 0 {
            domain.account(self.user_id)?
        } else {
            // MS-PAC 2.5: the first one is then the SID of the account.
            let (first, others) = extra_sids
                .split_first()
                .ok_or_else(|| invalid("no SID of the account"))?;
            extra_sids = others;
            first.0.clone()
        };

        let mut all = Vec::new();
        if self.primary_group_id != 0 {
            all.push((domain.account(self.primary_group_id)?, GROUP_ENABLED));
        }
        for (rid, attributes) in &self.groups {
            all.push((domain.account(*rid)?, *attributes));
        }
        all.extend_from_slice(extra_sids);
        if !self.resource_groups.is_empty() {
            let domain = self
                .resource_domain_sid
                .as_ref()
                .ok_or_else(|| invalid("no SID of the domain of the resource groups"))?;
            for (rid, attributes) in &self.resource_groups {
                all.push((domain.account(*rid)?, *attributes));
            }
        }

        // The enabled ones first: a group that is in two lists is enabled if one of them says so.
        let (enabled, disabled): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|(_, attributes)| attributes & GROUP_ENABLED != 0);
        let mut seen = HashSet::new();
        let mut unique = |groups: Vec<(Sid, u32)>| {
            groups
                .into_iter()
                .map(|(sid, _)| sid)
                .filter(|sid| seen.insert(sid.clone()))
                .collect::<Vec<_>>()
        };
        Ok(LogonSids {
            user: user_sid,
            groups: unique(enabled),
            disabled_groups: unique(disabled),
        })
    }
}

/// The fixed part of an `RPC_UNICODE_STRING`.
struct UnicodeString {
    /// In bytes.
    len: u16,
    max_len: u16,
    pointer: u32,
}

impl UnicodeString {
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            len: reader.u16()?,
            max_len: reader.u16()?,
            pointer: reader.u32()?,
        })
    }

    /// Reads the characters, if the string is not null.
    fn read_value(&self, reader: &mut Reader<'_>) -> Result<String> {
        if self.pointer == 0 {
            return if self.len == 0 {
                Ok(String::new())
            } else {
                Err(invalid("a string has a length and no characters"))
            };
        }
        reader.align()?;
        let max_count = reader.u32()?;
        let offset = reader.u32()?;
        let count = reader.u32()?;
        if !self.len.is_multiple_of(2)
            || max_count != u32::from(self.max_len / 2)
            || offset != 0
            || count != u32::from(self.len / 2)
        {
            return Err(invalid("the lengths of a string do not agree"));
        }
        utf16(reader.bytes(usize::from(self.len))?)
    }
}

/// Reads the number of elements of an array that a pointer refers to, which must be `count`.
///
/// `None` is for a null pointer. The array has at least `count * element_len` bytes.
fn read_count(reader: &mut Reader<'_>, pointer: u32, count: u32, element_len: usize) -> Result<Option<usize>> {
    if pointer == 0 {
        return if count == 0 {
            Ok(None)
        } else {
            Err(invalid("a list has a length and no elements"))
        };
    }
    reader.align()?;
    let count = usize::try_from(count).map_err(|_| invalid("a list is too long"))?;
    if usize::try_from(reader.u32()?).ok() != Some(count) {
        return Err(invalid("the lengths of a list do not agree"));
    }
    if count > reader.remaining() / element_len {
        return Err(invalid("a list is too long"));
    }
    Ok(Some(count))
}

/// Reads an array of `GROUP_MEMBERSHIP` (MS-PAC 2.2.2).
fn read_groups(reader: &mut Reader<'_>, pointer: u32, count: u32) -> Result<Vec<(u32, u32)>> {
    let count = read_count(reader, pointer, count, 8)?.unwrap_or(0);
    (0..count).map(|_| Ok((reader.u32()?, reader.u32()?))).collect()
}

/// Reads an array of `KERB_SID_AND_ATTRIBUTES` (MS-PAC 2.2.1).
fn read_extra_sids(reader: &mut Reader<'_>, pointer: u32, count: u32) -> Result<Vec<(Sid, u32)>> {
    let count = read_count(reader, pointer, count, 8)?.unwrap_or(0);
    let entries = (0..count)
        .map(|_| Ok((reader.u32()?, reader.u32()?)))
        .collect::<Result<Vec<_>>>()?;
    entries
        .into_iter()
        .map(|(sid, attributes)| {
            let sid = read_sid(reader, sid)?.ok_or_else(|| invalid("a SID is null"))?;
            Ok((sid, attributes))
        })
        .collect()
}

/// Reads the `RPC_SID` that a pointer refers to.
fn read_sid(reader: &mut Reader<'_>, pointer: u32) -> Result<Option<Sid>> {
    if pointer == 0 {
        return Ok(None);
    }
    reader.align()?;
    let count = reader.u32()?;
    let sid = Sid::read(reader)?;
    if usize::try_from(count).ok() != Some(sid.sub_authorities.len()) {
        return Err(invalid("the lengths of a SID do not agree"));
    }
    Ok(Some(sid))
}

/// Reads `UPN_DNS_INFO` (MS-PAC 2.10).
fn read_upn_dns_info(data: &[u8], identity: &mut ClientIdentity) -> Result<()> {
    fn field<'a>(data: &'a [u8], reader: &mut Reader<'_>) -> Result<&'a [u8]> {
        let len = usize::from(reader.u16()?);
        let offset = usize::from(reader.u16()?);
        data.get(offset..offset + len)
            .ok_or_else(|| invalid("a name is out of range"))
    }
    fn name(value: &[u8]) -> Result<Option<String>> {
        utf16(value).map(|value| (!value.is_empty()).then_some(value))
    }

    let mut reader = Reader::new(data);
    let upn = field(data, &mut reader)?;
    let dns_domain_name = field(data, &mut reader)?;
    let flags = reader.u32()?;
    if flags & HAS_SAM_NAME_AND_SID != 0 {
        let account_name = field(data, &mut reader)?;
        let sid = field(data, &mut reader)?;
        if utf16(account_name)? != identity.account_name || Sid::read(&mut Reader::new(sid))? != identity.user_sid {
            return Err(invalid("it has two different accounts"));
        }
    }

    identity.upn = name(upn)?;
    identity.dns_domain_name = name(dns_domain_name)?;
    identity.is_upn_constructed = flags & NO_UPN_ATTRIBUTE != 0;
    Ok(())
}

fn utf16(value: &[u8]) -> Result<String> {
    let (units, rest) = value.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(invalid("a name has half a character"));
    }
    char::decode_utf16(units.iter().map(|unit| u16::from_le_bytes(*unit)))
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| invalid("a name is not valid UTF-16"))
}

/// Reads little-endian values, and never past the end.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let bytes = self.data[self.position..]
            .get(..len)
            .ok_or_else(|| invalid("it is too short"))?;
        self.position += len;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut array = [0; N];
        array.copy_from_slice(self.bytes(N)?);
        Ok(array)
    }

    fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }

    /// Skips to a multiple of four, where NDR puts what a pointer refers to.
    fn align(&mut self) -> Result<()> {
        self.bytes(self.position.next_multiple_of(4) - self.position)
            .map(|_| ())
    }
}

#[cfg(test)]
pub(crate) mod test_data {
    use super::*;

    /// A PAC as a domain controller makes it, with invented names and SIDs.
    pub(crate) struct TestPac {
        key: Vec<u8>,
        checksum_suite: ChecksumSuite,
        pub(crate) client_name: String,
        /// A `FILETIME`.
        pub(crate) client_time: u64,
        pub(crate) account_name: String,
        pub(crate) domain_sid: Vec<u32>,
        pub(crate) user_id: u32,
        pub(crate) groups: Vec<(u32, u32)>,
        pub(crate) user_flags: u32,
        pub(crate) extra_sids: Vec<(Vec<u32>, u32)>,
        pub(crate) resource_groups: Vec<(u32, u32)>,
        /// The SID in `UPN_DNS_INFO`.
        pub(crate) upn_sid: Vec<u32>,
        /// Buffers of other types, before the signatures.
        pub(crate) others: Vec<(u32, Vec<u8>)>,
        pub(crate) signature_type: Option<u32>,
        pub(crate) kdc_signature_type: u32,
        pub(crate) upn: String,
        /// `Flags` of `UPN_DNS_INFO`, besides the one for the account.
        pub(crate) upn_flags: u32,
    }

    pub(crate) const DOMAIN: [u32; 4] = [21, 1, 2, 3];

    impl TestPac {
        pub(crate) fn new(name: &str, auth_time: OffsetDateTime, key: &[u8], cipher_suite: &CipherSuite) -> Self {
            let client_time = (auth_time.unix_timestamp() + FILETIME_EPOCH_OFFSET) * FILETIME_UNITS_PER_SECOND;
            Self {
                key: key.to_vec(),
                checksum_suite: cipher_suite.cipher().checksum_type(),
                client_name: name.to_owned(),
                client_time: client_time.try_into().unwrap(),
                account_name: name.to_owned(),
                domain_sid: DOMAIN.to_vec(),
                user_id: 1105,
                // The primary group is among them.
                groups: vec![(513, 7), (1110, 7), (1111, 0)],
                user_flags: HAS_EXTRA_SIDS | HAS_RESOURCE_GROUPS,
                extra_sids: vec![
                    (vec![21, 7, 8, 9, 1200], 7),
                    (vec![32, 544], 7),
                    (vec![21, 7, 8, 9, 1201], 0),
                ],
                resource_groups: vec![(1300, 0x2000_0007)],
                upn_sid: [DOMAIN.as_slice(), &[1105]].concat(),
                // `PAC_ATTRIBUTES_INFO`, `PAC_REQUESTOR_SID`, the extended signature of the KDC, and an unknown type.
                others: vec![
                    (17, vec![2, 0, 0, 0, 1, 0, 0, 0]),
                    (18, vec![1; 28]),
                    (19, vec![16; 16]),
                    (99, vec![1]),
                ],
                signature_type: None,
                kdc_signature_type: 16,
                upn: "alice@example.com".to_owned(),
                upn_flags: 0,
            }
        }

        pub(crate) fn build(&self) -> Vec<u8> {
            let mut buffers = vec![(LOGON_INFO, self.logon_info())];
            let mut client_info = self.client_time.to_le_bytes().to_vec();
            client_info.extend(u16::try_from(self.client_name.len() * 2).unwrap().to_le_bytes());
            client_info.extend(utf16(&self.client_name));
            buffers.push((CLIENT_INFO, client_info));
            buffers.push((UPN_DNS_INFO, self.upn_dns_info()));
            buffers.extend(self.others.iter().cloned());
            let signature_type = self.signature_type.unwrap_or(u32::from(&self.checksum_suite));
            for (buffer_type, signature_type) in [
                (SERVER_CHECKSUM, signature_type),
                (KDC_CHECKSUM, self.kdc_signature_type),
            ] {
                let mut signature = signature_type.to_le_bytes().to_vec();
                signature.resize(4 + signature_len(signature_type).unwrap_or(12), 0);
                buffers.push((buffer_type, signature));
            }

            let mut pac = u32::try_from(buffers.len()).unwrap().to_le_bytes().to_vec();
            pac.extend([0; 4]);
            let mut offset = pac.len() + buffers.len() * INFO_BUFFER_LEN;
            let mut data = Vec::new();
            for (buffer_type, content) in &buffers {
                pac.extend(buffer_type.to_le_bytes());
                pac.extend(u32::try_from(content.len()).unwrap().to_le_bytes());
                pac.extend(u64::try_from(offset).unwrap().to_le_bytes());
                data.extend(content);
                data.resize(data.len().next_multiple_of(8), 0);
                offset = 8 + buffers.len() * INFO_BUFFER_LEN + data.len();
            }
            pac.extend(data);
            self.sign(&mut pac);
            pac
        }

        /// Signs `pac` as the KDC does. Its own signature is invented, as is the one of the KDC.
        pub(crate) fn sign(&self, pac: &mut [u8]) {
            let buffers = Buffers::parse(pac).unwrap();
            let signature = |buffer_type| {
                let range = buffers.find(buffer_type).unwrap();
                range.start + 4..range.end
            };
            let server = signature(SERVER_CHECKSUM);
            let kdc = signature(KDC_CHECKSUM);
            pac[server.clone()].fill(0);
            pac[kdc.clone()].fill(0);
            let signature = self
                .checksum_suite
                .hasher()
                .checksum(&self.key, PAC_CHECKSUM_KEY_USAGE, pac)
                .unwrap();
            pac[server].copy_from_slice(&signature);
            pac[kdc].fill(0xAA);
        }

        fn logon_info(&self) -> Vec<u8> {
            let mut ndr = Ndr::default();
            ndr.u32(1); // The pointer to the structure.
            ndr.fixed.extend([0; 48]);
            ndr.string(&self.account_name);
            ndr.string("Full name of odd length");
            for _ in 0..4 {
                ndr.string("");
            }
            ndr.u32(0);
            ndr.u32(self.user_id);
            ndr.u32(513);
            ndr.groups(&self.groups);
            ndr.u32(self.user_flags);
            ndr.fixed.extend([0; 16]);
            ndr.string("DC1");
            ndr.string("EXAMPLE");
            ndr.sid(&self.domain_sid);
            ndr.fixed.extend([0; 40]);
            ndr.u32(self.extra_sids.len().try_into().unwrap());
            if self.extra_sids.is_empty() {
                ndr.u32(0);
            } else {
                ndr.u32(1);
                let count = u32::try_from(self.extra_sids.len()).unwrap();
                ndr.pointees.extend(count.to_le_bytes());
                for (_, attributes) in &self.extra_sids {
                    ndr.pointees.extend(1u32.to_le_bytes());
                    ndr.pointees.extend(attributes.to_le_bytes());
                }
                for (sid, _) in &self.extra_sids {
                    ndr.sid_value(sid);
                }
            }
            if self.resource_groups.is_empty() {
                ndr.u32(0);
            } else {
                ndr.sid(&[21, 4, 5, 6]);
            }
            ndr.groups(&self.resource_groups);

            let mut body = ndr.fixed;
            body.extend(ndr.pointees);
            body.resize(body.len().next_multiple_of(8), 0);
            let mut data = vec![0x01, 0x10, 0x08, 0x00, 0xCC, 0xCC, 0xCC, 0xCC];
            data.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
            data.extend([0; 4]);
            data.extend(body);
            data
        }

        fn upn_dns_info(&self) -> Vec<u8> {
            let mut header = Vec::new();
            let mut data = Vec::new();
            let mut field = |header: &mut Vec<u8>, value: Vec<u8>| {
                header.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
                header.extend(u16::try_from(24 + data.len()).unwrap().to_le_bytes());
                data.extend(value);
                data.resize(data.len().next_multiple_of(8), 0);
            };
            field(&mut header, utf16(&self.upn));
            field(&mut header, utf16("EXAMPLE.COM"));
            header.extend((HAS_SAM_NAME_AND_SID | self.upn_flags).to_le_bytes());
            field(&mut header, utf16(&self.account_name));
            field(&mut header, sid(&self.upn_sid));
            header.resize(24, 0);
            header.extend(data);
            header
        }
    }

    /// A structure, and what its pointers refer to.
    #[derive(Default)]
    struct Ndr {
        fixed: Vec<u8>,
        pointees: Vec<u8>,
    }

    impl Ndr {
        fn u32(&mut self, value: u32) {
            self.fixed.extend(value.to_le_bytes());
        }

        fn string(&mut self, value: &str) {
            let len = u16::try_from(value.len() * 2).unwrap();
            // The names have room for a character more, as those of a domain controller sometimes do.
            let max_len = if len == 0 { 0 } else { len + 2 };
            self.fixed.extend(len.to_le_bytes());
            self.fixed.extend(max_len.to_le_bytes());
            self.u32(1);
            self.align();
            for count in [max_len / 2, 0, len / 2] {
                self.pointees.extend(u32::from(count).to_le_bytes());
            }
            self.pointees.extend(utf16(value));
        }

        fn groups(&mut self, groups: &[(u32, u32)]) {
            let count = u32::try_from(groups.len()).unwrap();
            self.u32(count);
            self.u32(u32::from(count != 0));
            if count != 0 {
                self.align();
                self.pointees.extend(count.to_le_bytes());
                for (rid, attributes) in groups {
                    self.pointees.extend(rid.to_le_bytes());
                    self.pointees.extend(attributes.to_le_bytes());
                }
            }
        }

        fn sid(&mut self, value: &[u32]) {
            self.u32(1);
            self.sid_value(value);
        }

        fn sid_value(&mut self, value: &[u32]) {
            self.align();
            self.pointees.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
            self.pointees.extend(sid(value));
        }

        fn align(&mut self) {
            self.pointees.resize(self.pointees.len().next_multiple_of(4), 0);
        }
    }

    fn sid(sub_authorities: &[u32]) -> Vec<u8> {
        let mut bytes = vec![1, u8::try_from(sub_authorities.len()).unwrap(), 0, 0, 0, 0, 0, 5];
        bytes.extend(sub_authorities.iter().flat_map(|value| value.to_le_bytes()));
        bytes
    }

    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
}

#[cfg(test)]
mod tests {
    use picky_asn1::bit_string::BitString;
    use picky_asn1::date::GeneralizedTime;
    use picky_asn1::restricted_string::IA5String;
    use picky_asn1::wrapper::{
        Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2, ExplicitContextTag3,
        ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag7, IntegerAsn1, OctetStringAsn1, Optional,
    };
    use picky_krb::data_types::{
        EncTicketPartInner, EncryptionKey, KerberosFlags, KerberosStringAsn1, KerberosTime, PrincipalName,
        TransitedEncoding,
    };
    use proptest::prelude::*;
    use rstest::rstest;
    use time::Duration;

    use super::test_data::{DOMAIN, TestPac};
    use super::*;

    const KEY: [u8; 32] = [0x11; 32];
    const CIPHER_SUITE: CipherSuite = CipherSuite::Aes256CtsHmacSha196;

    fn auth_time() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    fn ticket(name: &[&str], auth_time: OffsetDateTime) -> EncTicketPart {
        let string = |value: &str| KerberosStringAsn1::from(IA5String::from_string(value.to_owned()).unwrap());
        let time = KerberosTime::from(GeneralizedTime::from(auth_time));
        EncTicketPart::from(EncTicketPartInner {
            flags: ExplicitContextTag0::from(KerberosFlags::from(BitString::with_bytes(vec![0; 4]))),
            key: ExplicitContextTag1::from(EncryptionKey {
                key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![18])),
                key_value: ExplicitContextTag1::from(OctetStringAsn1::from(vec![0; 32])),
            }),
            crealm: ExplicitContextTag2::from(string("EXAMPLE.COM")),
            cname: ExplicitContextTag3::from(PrincipalName {
                name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![1])),
                name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
                    name.iter().map(|value| string(value)).collect::<Vec<_>>(),
                )),
            }),
            transited: ExplicitContextTag4::from(TransitedEncoding {
                tr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
                contents: ExplicitContextTag1::from(OctetStringAsn1::from(Vec::new())),
            }),
            auth_time: ExplicitContextTag5::from(time.clone()),
            starttime: Optional::from(None),
            endtime: ExplicitContextTag7::from(time),
            renew_till: Optional::from(None),
            caddr: Optional::from(None),
            authorization_data: Optional::from(None),
        })
    }

    fn pac() -> TestPac {
        TestPac::new("alice", auth_time(), &KEY, &CIPHER_SUITE)
    }

    fn check_pac(pac: Vec<u8>) -> Result<ClientIdentity> {
        check(
            pac,
            &ticket(&["alice"], auth_time()),
            &SecretSlice::from(KEY.to_vec()),
            &CIPHER_SUITE,
        )
    }

    fn refusal(pac: Vec<u8>) -> String {
        let error = check_pac(pac).unwrap_err();
        assert_eq!(error.error_type, ErrorKind::InvalidToken);
        error.description
    }

    fn groups(identity: &ClientIdentity) -> Vec<String> {
        identity.group_sids().iter().map(Sid::to_string).collect()
    }

    // oracle: MS-PAC 2.5: how the SIDs are made, and 2.2.1: a group without SE_GROUP_ENABLED is not enabled
    #[test]
    fn identity_has_the_account_and_its_enabled_groups() {
        let bytes = pac().build();

        let identity = check_pac(bytes.clone()).unwrap();

        assert_eq!(identity.user_sid().to_string(), "S-1-5-21-1-2-3-1105");
        assert_eq!(
            groups(&identity),
            [
                "S-1-5-21-1-2-3-513",
                "S-1-5-21-1-2-3-1110",
                "S-1-5-21-7-8-9-1200",
                "S-1-5-32-544",
                "S-1-5-21-4-5-6-1300",
            ]
        );
        assert_eq!(
            identity
                .disabled_group_sids()
                .iter()
                .map(Sid::to_string)
                .collect::<Vec<_>>(),
            ["S-1-5-21-1-2-3-1111", "S-1-5-21-7-8-9-1201"]
        );
        assert_eq!(identity.ticket_name(), TicketName::Account);
        assert_eq!(identity.account_name(), "alice");
        assert_eq!(identity.domain_name(), "EXAMPLE");
        assert_eq!(identity.upn(), Some("alice@example.com"));
        assert!(!identity.is_upn_constructed());
        assert_eq!(identity.dns_domain_name(), Some("EXAMPLE.COM"));
        assert_eq!(identity.pac(), bytes);
    }

    // oracle: MS-PAC 2.5: flag D is for `ExtraSids`, and flag H for `ResourceGroupIds`
    #[test]
    fn extra_sids_and_resource_groups_need_their_flags() {
        let mut pac = pac();
        pac.user_flags = 0;

        let identity = check_pac(pac.build()).unwrap();

        assert_eq!(groups(&identity), ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1110"]);
    }

    // oracle: MS-PAC 2.5: if `UserId` is zero, the first of the `ExtraSids` is the SID of the account
    #[test]
    fn account_of_another_authority_is_the_first_extra_sid() {
        let mut pac = pac();
        pac.user_id = 0;
        pac.upn_sid = pac.extra_sids[0].0.clone();

        let identity = check_pac(pac.build()).unwrap();

        assert_eq!(identity.user_sid().to_string(), "S-1-5-21-7-8-9-1200");
        assert!(!groups(&identity).contains(&"S-1-5-21-7-8-9-1200".to_owned()));
    }

    #[test]
    fn account_without_a_sid_is_refused() {
        let mut pac = pac();
        pac.user_id = 0;
        pac.extra_sids.clear();

        assert!(refusal(pac.build()).contains("no SID of the account"));
    }

    #[test]
    fn empty_lists_are_null_pointers() {
        let mut pac = pac();
        pac.groups.clear();
        pac.extra_sids.clear();
        pac.resource_groups.clear();

        assert_eq!(groups(&check_pac(pac.build()).unwrap()), ["S-1-5-21-1-2-3-513"]);
    }

    /// Any change is refused, as the signature is over the whole PAC. The one of the KDC is not checked.
    #[test]
    fn changed_pac_is_refused() {
        let bytes = pac().build();
        let buffers = Buffers::parse(&bytes).unwrap();
        let (_, kdc) = buffers.signature(&bytes, KDC_CHECKSUM, "KDC").unwrap();

        for position in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[position] ^= 1;
            assert_eq!(check_pac(changed).is_ok(), kdc.contains(&position), "byte {position}");
        }
    }

    #[test]
    fn signature_with_another_key_is_refused() {
        let bytes = TestPac::new("alice", auth_time(), &[0x12; 32], &CIPHER_SUITE).build();

        assert!(refusal(bytes).contains("the server signature is wrong"));
    }

    // oracle: MS-PAC 2.8.4: the checksum type corresponds to the key
    #[rstest]
    #[case::aes128(15)]
    #[case::hmac_md5(HMAC_MD5)]
    fn signature_of_another_type_is_refused(#[case] signature_type: u32) {
        let mut pac = pac();
        let mut bytes = pac.build();
        if signature_type == HMAC_MD5 {
            let range = Buffers::parse(&bytes).unwrap().find(SERVER_CHECKSUM).unwrap();
            bytes[range.start..range.start + 4].copy_from_slice(&signature_type.to_le_bytes());
            assert!(refusal(bytes).contains("too short"));
        } else {
            pac.signature_type = Some(signature_type);
            assert!(refusal(pac.build()).contains("not of the type of the service key"));
        }
    }

    // oracle: the sizes are those of MS-PAC 2.8, and of RFC 8009 5 and 8
    #[rstest]
    #[case::hmac_md5(HMAC_MD5, 16)]
    #[case::aes128_sha1(15, 12)]
    #[case::aes256_sha1(16, 12)]
    #[case::aes128_sha256(19, 16)]
    #[case::aes256_sha384(20, 24)]
    fn kdc_signature_has_the_size_of_its_type(#[case] signature_type: u32, #[case] len: usize) {
        let mut pac = pac();
        pac.kdc_signature_type = signature_type;
        let bytes = pac.build();

        assert_eq!(
            Buffers::parse(&bytes).unwrap().find(KDC_CHECKSUM).unwrap().len(),
            4 + len
        );
        check_pac(bytes).unwrap();
    }

    #[test]
    fn signatures_of_an_unknown_type_are_refused() {
        let mut other_server = pac();
        other_server.signature_type = Some(0);
        let mut other_kdc = pac();
        other_kdc.kdc_signature_type = 17;

        for pac in [other_server, other_kdc] {
            assert!(refusal(pac.build()).contains("unknown type"));
        }
    }

    // oracle: MS-PAC 2.3 and 2.4: the buffers follow the table one after the other, on a boundary of 8 bytes
    #[rstest]
    #[case::in_another_buffer(|_: u64, other: u64| other + 8, "overlap")]
    #[case::same_buffer(|_, other| other, "overlap")]
    #[case::in_the_table(|_, _| 8, "overlap")]
    #[case::not_aligned(|own, _| own + 4, "not aligned")]
    fn buffers_are_aligned_and_do_not_overlap(#[case] offset: fn(u64, u64) -> u64, #[case] expected: &str) {
        let pac = pac();
        let mut bytes = pac.build();
        let own = Buffers::parse(&bytes).unwrap().find(CLIENT_INFO).unwrap();
        let other = Buffers::parse(&bytes).unwrap().find(LOGON_INFO).unwrap();
        // The client information is the second buffer.
        let entry = 8 + INFO_BUFFER_LEN;
        let offset = offset(own.start.try_into().unwrap(), other.start.try_into().unwrap());
        bytes[entry + 4..entry + 8].copy_from_slice(&12u32.to_le_bytes());
        bytes[entry + 8..entry + 16].copy_from_slice(&offset.to_le_bytes());

        assert!(refusal(bytes).contains(expected));
    }

    #[test]
    fn empty_buffer_can_be_anywhere() {
        let mut pac = pac();
        pac.others.insert(0, (98, Vec::new()));

        check_pac(pac.build()).unwrap();
    }

    fn ticket_name(name: &str, account_name: &str, upn: &str, upn_flags: u32) -> TicketName {
        let mut pac = TestPac::new(name, auth_time(), &KEY, &CIPHER_SUITE);
        pac.account_name = account_name.to_owned();
        pac.upn = upn.to_owned();
        pac.upn_flags = upn_flags;
        let ticket = ticket(&name.split('/').collect::<Vec<_>>(), auth_time());
        check(pac.build(), &ticket, &SecretSlice::from(KEY.to_vec()), &CIPHER_SUITE)
            .unwrap()
            .ticket_name()
    }

    #[rstest]
    #[case::account("alice", TicketName::Account)]
    #[case::other_case("ALICE", TicketName::Account)]
    #[case::with_the_dns_domain("alice@example.com", TicketName::Account)]
    #[case::with_the_netbios_domain("alice@EXAMPLE", TicketName::Account)]
    #[case::account_of_another_domain("alice@example.net", TicketName::Other)]
    #[case::upn("Alice.Smith@example.net", TicketName::UserPrincipalName)]
    #[case::upn_without_its_suffix("alice.smith", TicketName::Other)]
    #[case::other_suffix("alice.smith@example.com", TicketName::Other)]
    #[case::someone_else("administrator", TicketName::Other)]
    fn name_of_the_ticket_is_compared_with_the_account(#[case] name: &str, #[case] expected: TicketName) {
        assert_eq!(ticket_name(name, "alice", "alice.smith@example.net", 0), expected);
    }

    /// The account `mallory`, whose user principal name is the name of another account.
    #[rstest]
    #[case::without_a_suffix("administrator", "administrator", TicketName::Other)]
    #[case::suffix_left_out("administrator", "administrator@example.com", TicketName::Other)]
    #[case::whole(
        "administrator@example.com",
        "administrator@example.com",
        TicketName::UserPrincipalName
    )]
    fn upn_that_is_the_name_of_another_account(#[case] name: &str, #[case] upn: &str, #[case] expected: TicketName) {
        assert_eq!(ticket_name(name, "mallory", upn, 0), expected);
    }

    #[rstest]
    #[case::service(
        "HTTP/web.example.com",
        "HTTP/web.example.com@EXAMPLE.COM",
        TicketName::UserPrincipalName
    )]
    #[case::other_service("HTTP/web", "HTTP/web.example.com@EXAMPLE.COM", TicketName::Other)]
    #[case::other_domain("HTTP/web.example.com", "HTTP/web.example.com@example.net", TicketName::Other)]
    fn upn_of_a_service(#[case] name: &str, #[case] upn: &str, #[case] expected: TicketName) {
        assert_eq!(ticket_name(name, "svc-web", upn, 0), expected);
    }

    #[test]
    fn constructed_upn_is_the_name_of_the_account() {
        assert_eq!(
            ticket_name("alice@example.com", "alice", "alice@example.com", NO_UPN_ATTRIBUTE),
            TicketName::Account
        );
    }

    #[test]
    fn names_are_the_same_whatever_their_case() {
        assert!(is_same_name("Andr\u{c9}", "andr\u{e9}"));
        assert!(!is_same_name("Andr\u{c9}", "andre"));
        assert!(!is_same_name("alice", "alic"));
        // The Kelvin sign, whose lower case is a letter of ASCII.
        assert!(!is_same_name("\u{212a}elvin", "kelvin"));
    }

    #[test]
    fn group_in_two_lists_is_enabled_if_one_says_so() {
        let mut pac = pac();
        pac.groups = vec![(1110, 0), (1110, 7), (513, 0)];
        pac.extra_sids.clear();
        pac.resource_groups.clear();

        let identity = check_pac(pac.build()).unwrap();

        assert_eq!(groups(&identity), ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1110"]);
        assert!(identity.disabled_group_sids().is_empty());
    }

    #[test]
    fn pac_is_not_in_the_debug_text() {
        let identity = check_pac(pac().build()).unwrap();

        let text = format!("{identity:?} {:?}", TicketPac::Checked(Box::new(identity.clone())));

        assert!(text.contains("alice"));
        // The signature of the KDC in the test data is 0xAA, 170.
        assert!(!text.contains("170"), "{text}");
        assert!(!text.contains("pac:"), "{text}");
    }

    // oracle: MS-PAC 2.7: "It is used to verify that the PAC corresponds to the client of the ticket"
    #[test]
    fn pac_of_another_client_is_refused() {
        let mut pac = pac();
        pac.client_name = "mallory".to_owned();

        assert!(refusal(pac.build()).contains("not of the client"));
    }

    #[test]
    fn pac_of_another_logon_is_refused() {
        let mut pac = pac();
        pac.client_time += u64::try_from(FILETIME_UNITS_PER_SECOND).unwrap();

        assert!(refusal(pac.build()).contains("not of the logon"));
    }

    #[test]
    fn client_name_with_two_components_has_a_slash() {
        let bytes = TestPac::new("http/web.example.com", auth_time(), &KEY, &CIPHER_SUITE).build();
        let ticket = ticket(&["http", "web.example.com"], auth_time());

        check(bytes, &ticket, &SecretSlice::from(KEY.to_vec()), &CIPHER_SUITE).unwrap();
    }

    #[test]
    fn two_different_accounts_are_refused() {
        let mut pac = pac();
        pac.upn_sid = [DOMAIN.as_slice(), &[500]].concat();

        assert!(refusal(pac.build()).contains("two different accounts"));
    }

    #[rstest]
    #[case(LOGON_INFO, "no logon information")]
    #[case(CLIENT_INFO, "no client information")]
    #[case(SERVER_CHECKSUM, "no server signature")]
    #[case(KDC_CHECKSUM, "no KDC signature")]
    fn missing_buffers_are_refused(#[case] missing: u32, #[case] expected: &str) {
        let pac = pac();
        let mut bytes = pac.build();
        let index = Buffers::parse(&bytes)
            .unwrap()
            .0
            .iter()
            .position(|(buffer_type, _)| *buffer_type == missing)
            .unwrap();
        bytes[8 + index * INFO_BUFFER_LEN] = 99;
        if missing != SERVER_CHECKSUM && missing != KDC_CHECKSUM {
            pac.sign(&mut bytes);
        }

        assert!(refusal(bytes).contains(expected));
    }

    // oracle: MS-PAC 2.4: "Additional logon information buffers MUST be ignored"
    #[test]
    fn second_logon_information_is_ignored() {
        let mut other = pac();
        other.user_id = 500;
        let mut pac = pac();
        let other = other.build();
        let range = Buffers::parse(&other).unwrap().find(LOGON_INFO).unwrap();
        pac.others.push((LOGON_INFO, other[range].to_vec()));

        let identity = check_pac(pac.build()).unwrap();

        assert_eq!(identity.user_sid().to_string(), "S-1-5-21-1-2-3-1105");
    }

    #[test]
    fn empty_pac_is_refused() {
        refusal(Vec::new());
    }

    #[test]
    fn number_of_buffers_is_limited_by_the_size() {
        let mut bytes = pac().build();
        bytes[..4].fill(0xFF);

        assert!(refusal(bytes).contains("too many buffers"));
    }

    // oracle: MS-DTYP 2.4.2.1
    #[test]
    fn large_authority_is_in_hexadecimal() {
        let sid = Sid {
            authority: 0x0100_0000_0000,
            sub_authorities: vec![1],
        };

        assert_eq!(sid.to_string(), "S-1-0x010000000000-1");
    }

    /// Lengths and counts that do not agree, in a PAC with a right signature.
    #[test]
    fn signed_pac_with_hostile_values_does_not_panic() {
        let pac = pac();
        let bytes = pac.build();
        let buffers = Buffers::parse(&bytes).unwrap();
        for buffer_type in [LOGON_INFO, CLIENT_INFO, UPN_DNS_INFO] {
            for position in buffers.find(buffer_type).unwrap() {
                for value in [0, 1, 0x7F, 0xFF] {
                    let mut changed = bytes.clone();
                    changed[position] = value;
                    pac.sign(&mut changed);
                    let _ = check_pac(changed);
                }
            }
        }
    }

    proptest! {
        #[test]
        fn any_logon_information_is_read_or_refused(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = LogonInfo::read(&data);
            let mut with_header = vec![0x01, 0x10, 0x08, 0x00, 0, 0, 0, 0];
            with_header.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
            with_header.extend([0; 4]);
            with_header.extend(&data);
            let _ = LogonInfo::read(&with_header);
        }

        #[test]
        fn any_logon_time_agrees_with_the_ticket(seconds in 0i64..4_000_000_000) {
            let time = OffsetDateTime::from_unix_timestamp(seconds).unwrap();
            let bytes = TestPac::new("alice", time, &KEY, &CIPHER_SUITE).build();
            let key = SecretSlice::from(KEY.to_vec());
            prop_assert!(check(bytes.clone(), &ticket(&["alice"], time), &key, &CIPHER_SUITE).is_ok());
            let other = ticket(&["alice"], time + Duration::SECOND);
            prop_assert!(check(bytes, &other, &key, &CIPHER_SUITE).is_err());
        }
    }
}
