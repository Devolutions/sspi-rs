# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.24.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.23.1...sspi-v0.24.0)] - 2026-12-10

### <!-- 1 -->Features

- Honour DNS SRV port and fail over across multiple KDCs ([#698](https://github.com/Devolutions/sspi-rs/issues/698)) ([f43059048a](https://github.com/Devolutions/sspi-rs/commit/f43059048a0cbfe750467fa7f6f886d24ffcf325)) 

  Kerberos clients resolved a single KDC and never failed over: the
  Windows DNS SRV lookup read only the first record and hardcoded port 88,
  krb5.conf parsing kept only the first `kdc =` line of a realm, and every
  message of an exchange re-resolved the KDC independently, so round-robin
  DNS could bounce one authentication between KDCs.
  
  - Honour the DNS SRV port on Windows by walking every record
  `DnsQuery_W` returns, keeping the SRV ones and using their `wPort`.
  - Add `detect_kdc_urls()`, which returns every candidate in resolution
  order (`SSPI_KDC_URL_<REALM>`, krb5.conf, DNS SRV); `detect_kdc_url()`
  keeps returning the first.
  - Read every `kdc =` line of a realm from krb5.conf, one host per line
  as the MIT documentation specifies.
  - Try candidates in order and advance on any send error; any KDC reply,
  including a KRB-ERROR, is returned as-is.
  - Pin the KDC that answered for a realm for the rest of the exchange and
  re-resolve only when it stops answering. A configured KDC URL stays the
  sole candidate for the home realm; referral realms are always resolved.
  
  SRV priority and weight are not applied yet; see #787.

- Ntlm: acceptor authenticates credentials ([#783](https://github.com/Devolutions/sspi-rs/issues/783)) ([fefd5d39a7](https://github.com/Devolutions/sspi-rs/commit/fefd5d39a7709af591e71aa80860a990e35eb792)) 

- System-provided ECDH-based scard logon support ([#781](https://github.com/Devolutions/sspi-rs/issues/781)) ([6d82081224](https://github.com/Devolutions/sspi-rs/commit/6d82081224f4e6d449ad769142bac4284612cd3c)) 

  Hi,
  
  I added a system-provided ECDH-based scard logon support in this PR.
  
  ---------

- [**breaking**] Make `DEBUG` logging safe in production ([#792](https://github.com/Devolutions/sspi-rs/issues/792)) ([2f447436fe](https://github.com/Devolutions/sspi-rs/commit/2f447436fe6ff696aab9284bd18ab5f6410de5c1)) 

  Hi,
  
  I made it safe to enable the `DEBUG` log level in production. Logging at
  the `DEBUG` log level doesn't leak secrets, private keys, passwords, or
  PIN codes.
  
  Notable changes:
  
  * Since we use secrets all over the codebase, I moved the `sspi::Secret`
  type to a separate crate: `crates/secret`. Now `sspi`, `dpapi`,
  `winscard`, and many other crates reuse the same `Secret` type
  implementation.
  
  > [!WARNING]
  > Do not enable `TRACE` log level in production. `TRACE` log level can
  leak unencrypted data.
  
  ---------

- [**breaking**] Kerberos: implement KDC certificate checks ([#794](https://github.com/Devolutions/sspi-rs/issues/794)) ([2cecf7f2da](https://github.com/Devolutions/sspi-rs/commit/2cecf7f2da2e6a18cb4c38fe2cba18f7b9eb3dc2)) 

  Adds KDC certificate validation and verification. Now the KDC
  certificate is checked for:
  
  * valid time period;
  * valid signed data signature;
  * the DH key is not expired;
  * the certificate is verified using the CA cert. You can provide the CA
  cert explicitly or load it from the system store.
  
  ## CA certificate
  
  You can configure the CA certificate requirement using the
  `SSPI_SCARD_ENFORCE_CA` environment variable. If the
  `SSPI_SCARD_ENFORCE_CA` environment variable is set to `1` or `true`,
  the client must provide the CA cert manually via an environment variable
  (`SSPI_SCARD_CA_CERT_DATA` or `SSPI_SCARD_CA_CERT_PATH`) or install it
  in the system store.
  
  If `SSPI_SCARD_ENFORCE_CA` is not set, then the verification is
  optional. `sspi-rs` will verify the KDC certificate using the CA
  certificate if it is present. If it is not present or verification
  fails, then `sspi-rs` will log a warning and continue.

- [**breaking**] Emulated ECDH smart card logon support ([#793](https://github.com/Devolutions/sspi-rs/issues/793)) ([efb9a7d8e3](https://github.com/Devolutions/sspi-rs/commit/efb9a7d8e31a70489b9695a56e4335276b7aded1)) 

  Adds emulated ECDH smart card logon support.
  
  An emulated ECDH smart card is different from an RSA-based one. The
  Windows built-in Smart Card Minidriver does not support ECC. It supports
  only RSA 1024 and RSA 2048. We cannot use the Windows built-in Smart
  Card Minidriver for ECC.
  
  I found another solution: we can use the YubiKey Smart Card Minidriver.
  The implemented approach expects the target machine (only the target
  one) to have the YubiKey Smart Card Minidriver installed
  (https://www.yubico.com/support/download/smart-card-drivers-tools/).
  When our emulated smart card detects an EC private key, it will
  automatically act as a YubiKey smart card.

- [**breaking**] Align exchanges with RFC 4120 ([#795](https://github.com/Devolutions/sspi-rs/issues/795)) ([0d80ea0328](https://github.com/Devolutions/sspi-rs/commit/0d80ea0328aabc1990c7395503b29ef5b74d95b2)) 

  Correct AS and TGS exchange behavior, including ticket encryption, reply
  encryption, ticket flags, and validity times.
  
  Add broad tests for successful and rejected exchanges, plus a fuzz target
  for KDC proxy messages.

- Let the host app supply the HTTP transport ([#807](https://github.com/Devolutions/sspi-rs/issues/807)) ([3853c66b0e](https://github.com/Devolutions/sspi-rs/commit/3853c66b0e301525cc185b8400b0b5562f0fde39)) 

  Adds `RustSspiSetHttpCallback`. When registered, `http://` and
  `https://` requests made during SSPI calls, such as Kerberos KDC proxy
  calls, go through the host application's callback instead of the
  built-in rustls client. The host controls TLS, certificate trust and any
  trust prompt, using its platform HTTP stack. Without a callback, or for
  TCP and UDP, behaviour is unchanged.
  
  This fixes KDC proxy calls on Android, where `rustls-native-certs` has
  no root store, without JNI, an AAR or a Kotlin dependency.

### <!-- 4 -->Bug Fixes

- Handle KDC_ERR_ETYPE_NOSUPP as KDC_ERR_PREAUTH_REQUIRED for smart card AS exchange ([#790](https://github.com/Devolutions/sspi-rs/issues/790)) ([27303f67da](https://github.com/Devolutions/sspi-rs/commit/27303f67da1f336980e453e2d70083e5a9e6c3f7)) 

  ### Problem
  
  The KDC on Windows Server 2016 responds to the initial `AS-REQ` (without
  pre-authentication data) with `KDC_ERR_ETYPE_NOSUPP` instead of expected
  `KDC_ERR_PREAUTH_REQUIRED`.
  
  This error is misleading. If we ignore it and proceed with the next
  `AS-REQ`, including `PA-PK-AS-REQ` and the default salt, the KDC
  successfully processes the request and returns a `AS-REP`.
  
  ### Root cause
  
  This issue was introduced in
  [a738671](https://github.com/Devolutions/sspi-rs/commit/[[a7386712984473147e9d94636859452b98a6fc8f](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f)](https://github.com/Devolutions/sspi-rs/commit/[a7386712984473147e9d94636859452b98a6fc8f](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))#diff-[[83760691e0de5bc289c19ba0b27f220ae2bce10c](https://github.com/Devolutions/sspi-rs/commit/83760691e0de5bc289c19ba0b27f220ae2bce10c)](https://github.com/Devolutions/sspi-rs/commit/[83760691e0de5bc289c19ba0b27f220ae2bce10c](https://github.com/Devolutions/sspi-rs/commit/83760691e0de5bc289c19ba0b27f220ae2bce10c))2d9744ef2da9b2e3b69b9b35R27-R31)
  when IAKERB support was added.
  The change restricted the accepted KDC error codes to
  `KDC_ERR_PREAUTH_REQUIRED`. As a result, any other error code causes the
  failure.
  
  Previously, `KDC_ERR_ETYPE_NOSUPP` was effectively ignored, so this
  behavior did not cause a failure before the IAKERB implementation.
  
  ### Fix
  
  This PR adds workaround to accept `KDC_ERR_ETYPE_NOSUPP` when smart card
  credentials are used, so that Kerberos authentication flow can proceed.

- Keep secrets out of trace logs ([#789](https://github.com/Devolutions/sspi-rs/issues/789)) ([a53632acb1](https://github.com/Devolutions/sspi-rs/commit/a53632acb1bbc75e2e5d0a4260d40195bf09c321)) 

  The password-change request recorded the new password as a span field,
  and logged the KRB_PRIV sub-session key and plaintext, which contains
  the new password.
  The authenticator, which carries the sub-session key, was also recorded
  by `generate_ap_req`, both as a span field and as plaintext.

- Trust the system CA store on iOS for KDC proxy ([#800](https://github.com/Devolutions/sspi-rs/issues/800)) ([0ac2282061](https://github.com/Devolutions/sspi-rs/commit/0ac2282061d32380809caf20ab2c0767277c9803)) 

  `rustls-native-certs` has no iOS loader, so on iOS it falls back to
  reading CA files that do not exist and returns an empty root store.
  Every server certificate is then rejected, so the HTTPS request to a KDC
  proxy fails with `UnknownCA`, and Negotiate falls back to NTLM.
  
  On iOS, build the KDC proxy HTTP client with `rustls-platform-verifier`,
  which verifies certificates through the operating system and honours CAs
  installed through MDM or user profiles. Other targets keep the current
  root loading.
  
  Android has the same empty root store and is not changed here, because
  the platform verifier needs host-app JNI initialization.

- Order SRV KDC candidates by RFC 2782 ([#798](https://github.com/Devolutions/sspi-rs/issues/798)) ([480bd0289f](https://github.com/Devolutions/sspi-rs/commit/480bd0289f3ee551ed5da50d51437fe4f7b8fcd1)) 

  Implements DNS SRV records ordering as recommended in [RFC
  2782](https://www.rfc-editor.org/info/rfc2782/).
  A new records selection algorithm is covered with tests.

- [**breaking**] Make Kerberos implementation RFC 4120 compliant ([#796](https://github.com/Devolutions/sspi-rs/issues/796)) ([c08cb603f5](https://github.com/Devolutions/sspi-rs/commit/c08cb603f518fe99971f751bf2fe75c01317880d)) 

  * Correct selection of encryption type for pa-data and message enc part.
  * Correct selection of encryption key in edge cases.
  * Correct checks of nonces in Kerberos messages and key materials.
  * Improved Kerberos options (ticket flags) handling.
  * More RFC-compliant error codes.
  * One authenticator cache for many acceptor contexts.

- Preserve KDC failover in Negotiate ([#822](https://github.com/Devolutions/sspi-rs/issues/822)) ([2f7ed797b4](https://github.com/Devolutions/sspi-rs/commit/2f7ed797b47074c6ffca8b21d25ee998eca93385)) 

  Negotiate treated the first auto-discovered KDC as an explicit override.
  If that KDC timed out, Kerberos never tried the remaining candidates
  before Negotiate fell back to NTLM.
  
  Pass the ordered home-realm candidates to the existing Kerberos failover
  loop for password and smart-card logon. Reuse the answering KDC when the
  authenticated reply confirms a canonical home realm. Explicit KDC and
  proxy URLs remain pinned.

- [**breaking**] Replace secret crate with secrecy ([#823](https://github.com/Devolutions/sspi-rs/issues/823)) ([b05eb3aa26](https://github.com/Devolutions/sspi-rs/commit/b05eb3aa2610fd8bc2fdc95d92909dd508a679c7)) 

  Published crates (`sspi`, `winscard`, and `kdc`) cannot depend on an
  unpublished workspace crate, and `secret` on crates.io belongs to an
  unrelated package, which blocked crate releases.
  
  Remove `crates/secret` and adopt `secrecy` 0.10 (`SecretString`,
  `SecretSlice<u8>`, and `SecretBox<T>`) across the workspace without
  re-exporting `secrecy`.
  Keep `SecretPrivateKey` in `winscard` (and re-export it from `sspi`
  under `scard`) with redacted `Debug` and `ExposeSecret<PrivateKey>`
  because `picky::key::PrivateKey` does not implement `Zeroize` and
  derives an unredacted `Debug`.
  Drop `PartialEq` and `Eq` on public secret-bearing credential and
  configuration types, matching `secrecy`'s non-equatable design.

- [**breaking**] Upgrade Picky and preserve PKU2U decoding ([#824](https://github.com/Devolutions/sspi-rs/issues/824)) ([9526c8bcbb](https://github.com/Devolutions/sspi-rs/commit/9526c8bcbbd84d5e599a2600909cf1ed545e04c4)) 

### <!-- 6 -->Documentation

- Allow approved intent edits ([#801](https://github.com/Devolutions/sspi-rs/issues/801)) ([46a3b0e671](https://github.com/Devolutions/sspi-rs/commit/46a3b0e671815826a9e14a35787db88cebe25afe)) 

  Allow intent-file edits only when a human has approved the exact text
  and its placement.
  Preserve human control over every other change and require conflicts
  with intent to be resolved by a human.

- Allow upper case acronyms/protocol word to start a sentence ([#769](https://github.com/Devolutions/sspi-rs/issues/769)) ([56d3a6d720](https://github.com/Devolutions/sspi-rs/commit/56d3a6d720ca10ebc1c6cceb5062d6d2215b96e9)) 

- Add Termalin to Projects using sspi-rs ([#817](https://github.com/Devolutions/sspi-rs/issues/817)) ([c2ccdc2d6c](https://github.com/Devolutions/sspi-rs/commit/c2ccdc2d6c0631363c3cd77d5d6bc9e803383473)) 

  Adds Termalin to the "Projects using sspi-rs" list.
  
  Termalin (https://termal.in) is an SSH client for Windows, macOS, Linux,
  iOS and Android that also opens Windows desktops over RDP. Its
  Connector, a small agent that runs next to the desktops on the user's
  network, does the RDP sign-in with `sspi` (CredSSP with NTLM, the same
  way IronRDP's `CredsspSequence` does it). Termalin is also on IronRDP's
  "Who uses IronRDP" list.
  
  Termalin is closed source, like Remote Desktop Manager on the same list.

### <!-- 7 -->Build

- Update reqwest to 0.13 and rustls to 0.23.48 ([#818](https://github.com/Devolutions/sspi-rs/issues/818)) ([c2cdd1518d](https://github.com/Devolutions/sspi-rs/commit/c2cdd1518d2ccc7a6d10d9ae92473f88d95f59a9)) 

  reqwest 0.13 verifies certificates with the platform verifier by default
  and renames the `rustls-tls-no-provider` feature to
  `rustls-no-provider`. The `rustls-tls-native-roots` and
  `rustls-tls-webpki-roots` features no longer exist and are dropped.
  
  This change also includes a build fix for the sspi-ffi tests on Windows.
  `build.rs` was previously emiting `cargo:rustc-link-arg=/DEF:<merged
  .def file>` which cargo applied to every artifact of the package,
  including the test executables. On Windows the MSVC linker produced a
  DLL instead of an exe for the `sspi-ffi` test executable. The sspi-ffi
  build script now passes the module definition file to the cdylib link
  only.
  
  
  Certificates are now verified against the native roots only
  (`tls_certs_only`) on every target except iOS. reqwest 0.13 otherwise
  falls back to the platform verifier, which needs JVM initialization and
  a packaged Kotlin helper on Android and would panic there.
  
  The lock refresh pulls in crypto-bigint 0.7.11, which deprecates
  `BoxedUint::bits`. The dpapi-pdu callers use the identical `bit_width`.

- [**breaking**] Remove the ring TLS backend ([#820](https://github.com/Devolutions/sspi-rs/issues/820)) ([c7d307694d](https://github.com/Devolutions/sspi-rs/commit/c7d307694da505be1dc0804b40696c5639a9539c)) 

  Remove the `ring` feature from `sspi` and `sspi-ffi`. Crates that enable
  it must switch to `aws-lc-rs`, which is the default and now the only
  rustls crypto provider.
  
  The Android native build uses `aws-lc-rs` and installs `bindgen-cli`
  because aws-lc-sys has pregenerated Android bindings for aarch64 only.
  Miri runs without a crypto provider, as `aws-lc-rs` cannot run under it.

### <!-- 99 -->Please Sort

- Let keytab-only acceptor support Kerberos U2U ([#774](https://github.com/Devolutions/sspi-rs/issues/774)) ([4b56701e18](https://github.com/Devolutions/sspi-rs/commit/4b56701e18a8600617ae6c081473e7b997add2e6)) 



## [[0.23.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.23.0...sspi-v0.23.1)] - 2026-10-27

### <!-- 0 -->Security

- Add IAKerb client authentication through a server proxy with `KerberosConfig::new_with_iakerb`, allowing logon without direct KDC access. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))

### <!-- 1 -->Features

- [**breaking**] Add `CredSspMode::RemoteGuard` for Kerberos-only Remote Credential Guard logon using a direct KDC or KDC proxy; update exhaustive matches on `CredSspMode`. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Add `sspi::rcg::RemoteGuardSession` for one-time CredSSP context handoff, message protection, and redirected Kerberos operations; outbound Windows Kerberos authentication remains unverified. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Add opt-in redirected NTLMv2 authentication through `enable_remote_guard_ntlm`; it requires a fresh target logon and remains experimental. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Add `SspiCredSsp::new_client_with_mode` with the `tsssp` feature to select the CredSSP delegation mode explicitly. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Add `CredentialsBuffers::extract_password` to retrieve a password or smart-card PIN, returning an empty secret for keytab credentials. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))
- [**breaking**] Rename `KerberosConfig::new` to `KerberosConfig::new_with_kdc_url`. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))
- [**breaking**] Replace `KerberosConfig::kdc_url` with `kdc_resolution`; use `KdcResolution::KdcUrl(url)` for existing KDC configurations. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))
- [**breaking**] Replace the top-level `KerberosState::TgtExchange`, `Preauthentication`, and `ApExchange` variants with `Client` and `Server` states and add `Failed`. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))
- [**breaking**] Remove `Copy` from `KerberosState`; clone states explicitly where needed. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))
- Update `picky` to `=7.0.0-rc.27`; consumers passing `picky` keys or certificates to `sspi` must use the matching version. ([#751](https://github.com/Devolutions/sspi-rs/issues/751)) ([a738671298](https://github.com/Devolutions/sspi-rs/commit/a7386712984473147e9d94636859452b98a6fc8f))

### <!-- 4 -->Bug Fixes

- Accept a local-machine qualifier before an already-qualified username, such as `.\AzureAD\user@example.com`, including when the domain is supplied separately as `.`. ([#767](https://github.com/Devolutions/sspi-rs/issues/767)) ([d87a57a704](https://github.com/Devolutions/sspi-rs/commit/d87a57a7042cbefd1f794a9c3657b33d3cee8037))
- Accept Windows SPNEGO MIC tokens with sequence number zero on Kerberos clients while retaining checksum validation and acceptor sequence checks. ([#772](https://github.com/Devolutions/sspi-rs/issues/772)) ([08d8622794](https://github.com/Devolutions/sspi-rs/commit/08d862279488dcdd0030050d7047bef85686a57a))
- Reuse the preauthentication salt when an AS-REP omits PA-ETYPE-INFO2, fixing password logons against MIT and Heimdal KDCs. ([#768](https://github.com/Devolutions/sspi-rs/issues/768)) ([cf91195338](https://github.com/Devolutions/sspi-rs/commit/cf91195338f62a8b01ca5024e06f97c150e03225))
- Accept AS-REP encrypted parts tagged `EncTGSRepPart` as well as `EncASRepPart` for MIT KDC compatibility. ([#768](https://github.com/Devolutions/sspi-rs/issues/768)) ([cf91195338](https://github.com/Devolutions/sspi-rs/commit/cf91195338f62a8b01ca5024e06f97c150e03225))
- Preserve explicitly empty salts and use the reply principal's default salt when PA-ETYPE-INFO2 omits the salt field. ([#777](https://github.com/Devolutions/sspi-rs/issues/777)) ([e7ec8e45fd](https://github.com/Devolutions/sspi-rs/commit/e7ec8e45fdd83ef91cd1d90a381892a3557ef8fc))
- Reuse the negotiated preauthentication salt for password changes when the AS-REP omits its salt hint. ([#777](https://github.com/Devolutions/sspi-rs/issues/777)) ([e7ec8e45fd](https://github.com/Devolutions/sspi-rs/commit/e7ec8e45fdd83ef91cd1d90a381892a3557ef8fc))
- Reuse the negotiated preauthentication salt when acquiring a password-backed user-to-user acceptor TGT. ([#777](https://github.com/Devolutions/sspi-rs/issues/777)) ([e7ec8e45fd](https://github.com/Devolutions/sspi-rs/commit/e7ec8e45fdd83ef91cd1d90a381892a3557ef8fc))
- Accept both AS-REP encrypted-part tags in PKU2U session-key extraction. ([#777](https://github.com/Devolutions/sspi-rs/issues/777)) ([e7ec8e45fd](https://github.com/Devolutions/sspi-rs/commit/e7ec8e45fdd83ef91cd1d90a381892a3557ef8fc))
- Require `picky-krb` 0.13.1 or later to fix PKU2U compilation with fresh dependency resolution. ([#786](https://github.com/Devolutions/sspi-rs/issues/786)) ([f740f00451](https://github.com/Devolutions/sspi-rs/commit/f740f004515f6c96f831a6056aab236233f63927))
- Make `CredSspMode::CredentialLess` send empty password credentials for all authentication sources, including smart cards and keytabs. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Forward `SspiCredSsp` credential acquisition and custom identity installation to the inner authentication provider. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))
- Reject changes to the `SspiCredSsp` target name during authentication. ([#778](https://github.com/Devolutions/sspi-rs/issues/778)) ([9b664dd014](https://github.com/Devolutions/sspi-rs/commit/9b664dd0140846fff4f2f21659c8f94d3c05a673))



## [[0.23.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.22.1...sspi-v0.23.0)] - 2026-10-01

### <!-- 1 -->Features

- [**breaking**] Upgrade `winscard` to 0.4, so the public `From<winscard::Error> for sspi::Error` conversion now uses the `winscard` 0.4 error type ([#755](https://github.com/Devolutions/sspi-rs/issues/755)) ([37ebbb8dcd](https://github.com/Devolutions/sspi-rs/commit/37ebbb8dcd07de8bdbacf2662508683213d6590c))

### <!-- 4 -->Bug Fixes

- Encode the Kerberos KDC-REQ nonce as a minimal DER positive 32-bit integer, fixing intermittent `KRB_AP_ERR_MODIFIED` failures from Windows KDCs ([#759](https://github.com/Devolutions/sspi-rs/issues/759)) ([c724a94076](https://github.com/Devolutions/sspi-rs/commit/c724a940763a115f4458195663aba69c49c20b4f))
- Accept AP-REP sequence numbers of any valid DER length, fixing intermittent mutual authentication failures against Windows acceptors ([#759](https://github.com/Devolutions/sspi-rs/issues/759)) ([c724a94076](https://github.com/Devolutions/sspi-rs/commit/c724a940763a115f4458195663aba69c49c20b4f))



## [[0.22.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.22.0...sspi-v0.22.1)] - 2026-09-29

### <!-- 4 -->Bug Fixes

- Preserve the NTLM RC4 sealing state across MIC generation and verification ([#753](https://github.com/Devolutions/sspi-rs/issues/753)) ([5b2b137e13](https://github.com/Devolutions/sspi-rs/commit/5b2b137e13b6839790049727bdb742e967cb1248))

  Generating or verifying a MIC no longer resets the NTLM RC4 sealing
  handles, so a message sealed right after a MIC keeps the correct state.
  CredSSP relies on this: it wraps `pubKeyAuth` after the initiator sends
  its `mechListMIC` but before it verifies the acceptor's MIC, and the
  previous reset dropped the advanced send state, corrupting the next
  wrapped message. Sequence numbers are unchanged.

- Recover from KDC clock skew during the Kerberos AS exchange ([#757](https://github.com/Devolutions/sspi-rs/issues/757)) ([24c9c52352](https://github.com/Devolutions/sspi-rs/commit/24c9c5235204174e8d64b685c7633794a07fcc68))

  When a KDC rejects encrypted AS pre-authentication with
  `KRB_AP_ERR_SKEW`, the client derives the KDC time offset from the
  error's `stime`/`susec` and retries once; a second skew error or any
  other error is returned as before. The offset is applied to password,
  keytab, and smart-card pre-authentication timestamps, and to subsequent
  TGS, AP, and password-change authenticators, so Kerberos logon succeeds
  when the local clock differs from the KDC's.

## [[0.22.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.21.3...sspi-v0.22.0)] - 2026-09-15

### <!-- 1 -->Features

- Add PKU2U acceptor support with configurable additional credentials and trusted client and server certificates ([#733](https://github.com/Devolutions/sspi-rs/issues/733)) ([03ee8d0128](https://github.com/Devolutions/sspi-rs/commit/03ee8d012835d9d46f69a181e3b199427c7b0856))

- Expose `Pku2uCredential` and `Pku2uPrivateKey` for PKU2U authentication configuration ([#733](https://github.com/Devolutions/sspi-rs/issues/733)) ([03ee8d0128](https://github.com/Devolutions/sspi-rs/commit/03ee8d012835d9d46f69a181e3b199427c7b0856))

### <!-- 2 -->Improvements

- [**breaking**] Make `credssp::ts_request::TsRequest::buffer_len()` return `Result<u16>` ([#721](https://github.com/Devolutions/sspi-rs/issues/721)) ([a9dfaec9b0](https://github.com/Devolutions/sspi-rs/commit/a9dfaec9b04ce06a487f6091890f9a1baf620005))

- [**breaking**] Change `kerberos::MAX_SIGNATURE` and `kerberos::SECURITY_TRAILER` to `u8` ([#721](https://github.com/Devolutions/sspi-rs/issues/721)) ([a9dfaec9b0](https://github.com/Devolutions/sspi-rs/commit/a9dfaec9b04ce06a487f6091890f9a1baf620005))

### <!-- 4 -->Bug Fixes

- Preserve peer sequence numbers during Kerberos AP-REP and MIC validation ([#717](https://github.com/Devolutions/sspi-rs/issues/717)) ([6d177082ed](https://github.com/Devolutions/sspi-rs/commit/6d177082edba57563f8be310ca4776673b247d82))

- Accept `@` in down-level account names ([#719](https://github.com/Devolutions/sspi-rs/issues/719)) ([4878c50503](https://github.com/Devolutions/sspi-rs/commit/4878c50503b204bba95def66ca7d45e6d396f898))

- Map `ClientRequestFlags::EXTENDED_ERROR` and `ClientRequestFlags::IDENTIFY` to Kerberos GSS request flags ([#736](https://github.com/Devolutions/sspi-rs/issues/736)) ([0fb18798dd](https://github.com/Devolutions/sspi-rs/commit/0fb18798ddc40c487e0503631b93879c975af398))

- Generate and validate Kerberos MICs using the negotiated AES key size ([#737](https://github.com/Devolutions/sspi-rs/issues/737)) ([7a3de33074](https://github.com/Devolutions/sspi-rs/commit/7a3de330748fd9f8848507765ec2824be5c56f40))

### <!-- 7 -->Build

- [**breaking**] Raise the minimum supported Rust version to 1.93 ([#715](https://github.com/Devolutions/sspi-rs/issues/715)) ([5f85f13a15](https://github.com/Devolutions/sspi-rs/commit/5f85f13a15255cab1185801b64b0437fd9605a3f))



## [[0.21.3](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.21.2...sspi-v0.21.3)] - 2026-07-16

### <!-- 1 -->Features

- Add format-tagged Username::parts view ([#709](https://github.com/Devolutions/sspi-rs/issues/709)) ([80492e4c61](https://github.com/Devolutions/sspi-rs/commit/80492e4c616f7e475391d9b877759b463733fe82)) 

  Add `UsernameParts`, a format-tagged, borrowed view into a `Username`,
  and `Username::parts()` returning it. Each variant only exposes the
  fields that are meaningful for its user name format, so a UPN suffix can
  no longer be mistaken for a NetBIOS domain: the `UserPrincipalName` arm
  has a `suffix` (and the full `upn`) but no "domain" field, while
  `DownLevelLogonName` carries an `Option<netbios_domain>` that models
  accurately the no-separator case. Matching is exhaustive over the two
  Microsoft user name formats.

## [[0.21.2](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.21.1...sspi-v0.21.2)] - 2026-07-15

### <!-- 4 -->Bug Fixes

- Classify UPN keytab principals as NT_ENTERPRISE ([#475](https://github.com/Devolutions/sspi-rs/issues/475)) ([491cf36fea](https://github.com/Devolutions/sspi-rs/commit/491cf36feafb01dac9490842d2472acc3602ffcb)) 

  The keytab credentials branch passed keytab.principal.account_name() to
  get_client_principal_name_type, which strips the @suffix of a UPN. Without
  the @, the principal was misclassified as NT_PRINCIPAL instead of
  NT_ENTERPRISE (MS-KILE 3.3.5.6.1).

- Avoid panic on short SRV record RDATA on macOS ([#706](https://github.com/Devolutions/sspi-rs/issues/706)) ([a4ab1bbf0c](https://github.com/Devolutions/sspi-rs/commit/a4ab1bbf0c1c214e921a3189264885c7c278e909))

## [[0.21.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.21.0...sspi-v0.21.1)] - 2026-06-26

### <!-- 1 -->Features

- Add support for SECPKG_ATTR_NAMES ([#676](https://github.com/Devolutions/sspi-rs/issues/676)) ([be6315d475](https://github.com/Devolutions/sspi-rs/commit/be6315d475d7c4ce4c571220e2cfd7cb0881b7c7)) 

- Add keytab client credentials and standards-compliant SASL/GSSAPI acceptor support ([#681](https://github.com/Devolutions/sspi-rs/issues/681)) ([d95f249622](https://github.com/Devolutions/sspi-rs/commit/d95f2496226d45fd4d02437c0c84afe870d9f510)) 

  Extends the `sspi` Kerberos implementation to interoperate with standards-compliant SASL/GSSAPI (RFC 4752 / RFC 4121) peers by adding keytab-backed client credentials, supporting integrity-only (unsealed) `GSS_Wrap` tokens, and allowing acceptors to validate tickets for multiple configured service principals.

- Support for Kerberos cross realm referral ([#694](https://github.com/Devolutions/sspi-rs/issues/694)) ([797365417f](https://github.com/Devolutions/sspi-rs/commit/797365417f6f75ee175eb0f8eb01d0c0b907d01f)) 

### <!-- 4 -->Bug Fixes

- Ntlm: NTLM_SSP_NEGOTIATE_KEY_EXCH flag usage ([#670](https://github.com/Devolutions/sspi-rs/issues/670)) ([a26a3692b0](https://github.com/Devolutions/sspi-rs/commit/a26a3692b029c5617f75a6dc618e5c7f78d3bc1b)) 

- Package list handling ([#677](https://github.com/Devolutions/sspi-rs/issues/677)) ([ee75161bcd](https://github.com/Devolutions/sspi-rs/commit/ee75161bcdce0998b9173701129c0c7d607e1f17)) 

- Disable `mechListMIC` for NTLM guest logon in negotiate module ([#680](https://github.com/Devolutions/sspi-rs/issues/680)) ([80bdedf387](https://github.com/Devolutions/sspi-rs/commit/80bdedf387da7341b95ff947d3bf68f48a0bc404)) 

- Read channel bindings on the client authenticate step ([#695](https://github.com/Devolutions/sspi-rs/issues/695)) ([82741f6630](https://github.com/Devolutions/sspi-rs/commit/82741f6630c9b6038064caf8f508ac50e9f59738)) 

### <!-- 7 -->Build

- Advance RustCrypto pins to the current rc.18/rc.33/rc.10 cluster ([#692](https://github.com/Devolutions/sspi-rs/issues/692)) ([095e3f341c](https://github.com/Devolutions/sspi-rs/commit/095e3f341c74d57daafb015bfb0226188e9e8e18)) 

- Update RC and crypto dependencies to latest versions ([#699](https://github.com/Devolutions/sspi-rs/issues/699)) ([c5922db0f4](https://github.com/Devolutions/sspi-rs/commit/c5922db0f4921323856a041c5e2987e569e62056)) 

## [[0.21.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.20.1...sspi-v0.21.0)] - 2026-05-06

### <!-- 4 -->Bug Fixes

- [**breaking**] Remove redundant PKCS#1 padding when signing hashes ([#660](https://github.com/Devolutions/sspi-rs/issues/660)) ([9e8a108f02](https://github.com/Devolutions/sspi-rs/commit/9e8a108f02704fdbcab23d0fadb2c0d3f5514c0e)) 



## [[0.20.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.20.0...sspi-v0.20.1)] - 2026-04-29

### <!-- 7 -->Build

- Upgrade picky and RustCrypto dependencies ([#655](https://github.com/Devolutions/sspi-rs/issues/655)) ([26765bbe1f](https://github.com/Devolutions/sspi-rs/commit/26765bbe1f57f490ba1c37703eda8267c3b2dfb6)) 



## [[0.20.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.19.2...sspi-v0.20.0)] - 2026-04-27

### <!-- 4 -->Bug Fixes

- [**breaking**] Remove legacy UTF-16 helpers ([#648](https://github.com/Devolutions/sspi-rs/issues/648)) ([b8f21e1bf3](https://github.com/Devolutions/sspi-rs/commit/b8f21e1bf33eea2f66a1818c3c190bca5be6e568)) 

- Add KDC connect timeout to prevent 75s hang on unreachable KDC ([#647](https://github.com/Devolutions/sspi-rs/issues/647)) ([abb9ffe16d](https://github.com/Devolutions/sspi-rs/commit/abb9ffe16d86941290466c7a53b56d1f0b738f18)) 


## [[0.19.2](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.19.1...sspi-v0.19.2)] - 2026-03-26

### <!-- 4 -->Bug Fixes

- Fall back to NTLM when the target SPN is an IP address ([#637](https://github.com/Devolutions/sspi-rs/issues/637)) ([67dbac66cc](https://github.com/Devolutions/sspi-rs/commit/67dbac66cc98cb4fcec9864f345290e52745122e)) 

## [[0.19.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.19.0...sspi-v0.19.1)] - 2026-03-23

### <!-- 4 -->Bug Fixes

- Improve NTLM fallback ([#627](https://github.com/Devolutions/sspi-rs/issues/627)) ([88bb31796c](https://github.com/Devolutions/sspi-rs/commit/88bb31796c9bfb0d248b6e32eedbd166d8603679)) 

  Improved SPNEGO/Negotiate authentication resilience by introducing
  an explicit Kerberos-first attempt with a controlled fallback to NTLM for
  a defined set of Kerberos failure conditions (per the referenced FreeRDP
  behavior), and updates the Kerberos/SPNEGO token flow to support
  that behavior reliably.

- Handle ISC_REQ_USE_DCE_STYLE and SECBUFFER_READONLY in EncryptMessage ([#629](https://github.com/Devolutions/sspi-rs/issues/629)) ([93e962be78](https://github.com/Devolutions/sspi-rs/commit/93e962be78d6b43bf41e9e30d4935903786602c7)) 

  Adjusts the NTLM SSPI implementation to better interoperate with RPC/FreeRDP over RD Gateway by (a) treating `ISC_REQ_USE_DCE_STYLE` as implying sealing/signing, and (b) allowing `EncryptMessage` to operate in sign-only mode when all `SECBUFFER_DATA` buffers are marked `SECBUFFER_READONLY`.

## [[0.19.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.9...sspi-v0.19.0)] - 2026-03-13

### <!-- 1 -->Features

- [**breaking**] Introduce UTF-16 strings helpers and refactor auth identity types ([#606](https://github.com/Devolutions/sspi-rs/issues/606)) ([1bfee5e545](https://github.com/Devolutions/sspi-rs/commit/1bfee5e545c4a97ae631fe734b3bcf45b4b486f9)) 

## [[0.18.9](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.8...sspi-v0.18.9)] - 2026-03-06

### <!-- 1 -->Features

- Support multiple credential candidates ([#611](https://github.com/Devolutions/sspi-rs/issues/611)) ([2ded76b767](https://github.com/Devolutions/sspi-rs/commit/2ded76b76734110d45de2270d3c782c561fe54d1)) 

  Enable the CredSSP server-side NTLM flow to authenticate against a bounded set of
  concurrently-valid credential candidates for a single user, selecting the one
  the client proves knowledge of.

### <!-- 4 -->Bug Fixes

- Include full error source chain in reqwest client build error ([#621](https://github.com/Devolutions/sspi-rs/issues/621)) ([3ba4886776](https://github.com/Devolutions/sspi-rs/commit/3ba4886776600f06b1a338b06ed4f828bd001588)) 

- Remove NTLM password length heuristic ([#619](https://github.com/Devolutions/sspi-rs/issues/619)) ([c607a229da](https://github.com/Devolutions/sspi-rs/commit/c607a229da8f5fd394f4be4c26fe7e5b90805df7)) 

  `compute_ntlm_v2_hash` treats passwords longer than 512 bytes as
  pre-computed NT hashes and tries to decode them with
  `convert_password_hash`. This silently breaks authentication for any
  plaintext password that exceeds that threshold (e.g. long JWT tokens).

## [[0.18.8](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.7...sspi-v0.18.8)] - 2026-02-26

### <!-- 1 -->Features

- Improve domain->realm mapping in kerberos backend ([#604](https://github.com/Devolutions/sspi-rs/issues/604)) ([50cff70f0e](https://github.com/Devolutions/sspi-rs/commit/50cff70f0e64df4630320883f3846872a68d7e27)) 

### <!-- 4 -->Bug Fixes

- Correct Negotiate (SPNEGO) implementation ([#600](https://github.com/Devolutions/sspi-rs/issues/600)) ([c016e18863](https://github.com/Devolutions/sspi-rs/commit/c016e188633b202c1de7fd84ae1f4f7253fe5dd2)) 

### <!-- 7 -->Build

- Update dependencies

## [[0.18.7](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.6...sspi-v0.18.7)] - 2026-01-16

### <!-- 1 -->Features

- NT Hash Authentication ([#585](https://github.com/Devolutions/sspi-rs/issues/585)) ([21b45e16dc](https://github.com/Devolutions/sspi-rs/commit/21b45e16dcee7171cd9ae70df37cee8cdf41df0e)) 

  Adds support for NT hash (pass-the-hash) authentication,
  allowing authentication using pre-computed NT hashes instead of
  plaintext passwords.

## [[0.18.6](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.5...sspi-v0.18.6)] - 2026-01-05

### <!-- 4 -->Bug Fixes

- Accept variable-length MsvAvSingleHost AvPair ([#580](https://github.com/Devolutions/sspi-rs/issues/580)) ([28f8d74b8c](https://github.com/Devolutions/sspi-rs/commit/28f8d74b8c4f982e047f0bc7738498ac217f6553)) 

  Windows 11 Build 26200+ sends an 80-byte MsvAvSingleHost structure
  instead of the traditional 48 bytes. Per MS-NLMP specification, fields
  after MachineID MUST be ignored on receipt.
  
  This change:
  - Changes SingleHost from fixed [u8; 48] to Vec<u8>
  - Relaxes validation from == 48 to >= 48 bytes
  - Preserves full data for round-trip serialization
  
  Fixes RDP credential injection failures when clients use Windows 11
  Build 26200 or later.

## [[0.18.5](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.4...sspi-v0.18.5)] - 2025-12-11

### <!-- 4 -->Bug Fixes

- Don't use eprintln on unknown packages ([#558](https://github.com/Devolutions/sspi-rs/issues/558)) ([df6181291c](https://github.com/Devolutions/sspi-rs/commit/df6181291ccf6f9fb2a0a59151b43676663b2d74)) 

- Use `String::from_utf16_lossy` over `String::from_utf16` to avoid changing the meaning of some buffers in case of invalid UTF-16 input ([#568](https://github.com/Devolutions/sspi-rs/issues/568)) ([a4889f5b1e](https://github.com/Devolutions/sspi-rs/commit/a4889f5b1e802395b09954f5846d1a6433546281)) 

### <!-- 7 -->Build

- Update dependencies

## [[0.18.4](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.3...sspi-v0.18.4)] - 2025-11-18

### <!-- 7 -->Build

- Exclude cryptoki for WASM ([#545](https://github.com/Devolutions/sspi-rs/issues/545)) ([9e4a84a9ee](https://github.com/Devolutions/sspi-rs/commit/9e4a84a9ee07c81da07e799e3e209094c9045c83)) 

  This fixes builds for the wasm32 target.

## [[0.18.3](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.2...sspi-v0.18.3)] - 2025-11-07

### <!-- 1 -->Features

- Add `NT_ENTERPRISE` support in server-side Kerberos ([#535](https://github.com/Devolutions/sspi-rs/issues/535)) ([40785e3123](https://github.com/Devolutions/sspi-rs/commit/40785e3123e381180ac9a75e99248a0287fc5d71)) 

  This is needed when want to connect using FQDN instead of down-level logon name.

### <!-- 3 -->Revert

- Implement `Default` for `SmartCardType` ([#534](https://github.com/Devolutions/sspi-rs/issues/534)) ([7280f7a67b](https://github.com/Devolutions/sspi-rs/commit/7280f7a67b100719052ade72333d373bf956541f)) 

  It actually does not make sense to implement Default for SmartCardType.
  A user-provided PIN must be set.
  
  Release 0.18.2 was yanked.

### <!-- 4 -->Bug Fixes

- TLS 1.3 support in TSSSP module ([#536](https://github.com/Devolutions/sspi-rs/issues/536)) ([0605cf01f8](https://github.com/Devolutions/sspi-rs/commit/0605cf01f861aca8191e3134fb885bde5eb50506)) 

  * Adds `CipherSuite::TLS13_AES_256_GCM_SHA384` support.
  * Fixes TLS packet header validation: TLS 1.3 uses TLS 1.2 version in the packet header.

- Pin leftover pre-release crypto crates ([#538](https://github.com/Devolutions/sspi-rs/issues/538)) ([6fc91fa977](https://github.com/Devolutions/sspi-rs/commit/6fc91fa977d217b04cdce23e66d56a8a398988e3)) 

  The patch version upgrade is not allowed to bring breaking changes, but
  this rule doesn't work for an `rc` version. So we should pin the `rc`
  versions, to not allow _cargo_ update to a new `rc` automatically.

## [[0.18.2](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.1...sspi-v0.18.2)] - 2025-11-04 (Yanked)

### <!-- 1 -->Features

- Implement `Default` for `SmartCardType` ([#532](https://github.com/Devolutions/sspi-rs/issues/532)) ([3555b377e8](https://github.com/Devolutions/sspi-rs/commit/3555b377e8aeb5a8c376b2ecec9dcb1a2fd79560)) 

## [[0.18.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.18.0...sspi-v0.18.1)] - 2025-10-29

### <!-- 7 -->Build

- Bump hickory-resolver from 0.24.4 to 0.25.2 ([#426](https://github.com/Devolutions/sspi-rs/issues/426)) ([59857e66c2](https://github.com/Devolutions/sspi-rs/commit/59857e66c29e9130af2d24e3c7d79858ce1b55cd)) 

## [[0.18.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.17.0...sspi-v0.18.0)] - 2025-10-14

### <!-- 4 -->Bug Fixes

- DH client default parameters: remove leading zero ([#514](https://github.com/Devolutions/sspi-rs/issues/514)) ([8114b570bc](https://github.com/Devolutions/sspi-rs/commit/8114b570bcfa4320b4972c300705a5e93e762965)) 

- [**breaking**] Async network client returns `!Send` future ([#513](https://github.com/Devolutions/sspi-rs/issues/513)) ([218ddf3e79](https://github.com/Devolutions/sspi-rs/commit/218ddf3e792580caf1f094ff197a3790f61248e5)) 

### <!-- 7 -->Build

- Bump picky to the latest version ([#516](https://github.com/Devolutions/sspi-rs/issues/516)) ([972e04b153](https://github.com/Devolutions/sspi-rs/commit/972e04b15393acf2028ae7fde0f55d104e8a9294)) 

- Bump the patch group across 1 directory with 2 updates ([#519](https://github.com/Devolutions/sspi-rs/issues/519)) ([aaa6e78617](https://github.com/Devolutions/sspi-rs/commit/aaa6e78617b17ee0870c3044f2ac6922c6831017)) 

## [[0.17.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.16.1...sspi-v0.17.0)] - 2025-10-06

### <!-- 1 -->Features

- Data sigining using scard (#491) ([6728fb525c](https://github.com/Devolutions/sspi-rs/commit/6728fb525cedc96b395eed5dc4a8ea357b036b36)) 

### <!-- 4 -->Bug Fixes

- [**breaking**] Move `cert_utils` from `sspi` crate to `ffi` (#507) ([c9337c8f64](https://github.com/Devolutions/sspi-rs/commit/c9337c8f64a6236396242275847989a35db735ac)) 

- [**breaking**] Fix lifetimes in initialize_security_context_impl (#495) ([370951c1b0](https://github.com/Devolutions/sspi-rs/commit/370951c1b017bfef4276185b374345e8b6b1e532)) 

### <!-- 7 -->Build

- Bump the windows crates

- Bump the crypto dependencies (#489) ([1ecba764ec](https://github.com/Devolutions/sspi-rs/commit/1ecba764ec3b04e147ae76d018414afa8bec5f88)) 

## [[0.16.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.16.0...sspi-v0.16.1)] - 2025-08-19

### <!-- 1 -->Features

- Add method to set the channel bindings for a session (#479) ([0c0e225fe7](https://github.com/Devolutions/sspi-rs/commit/0c0e225fe7d7ddffc18ad0176deba207edaf3524)) 

  Setting and sending the CBs is described in Sec. 3.1.5.2.1 of the NTLM spec, admittedly in a slightly confusing way, which may seem to suggest that the bindings are somehow part of the CHALLENGE message, but they are not: knowledge of CBs is strictly local to the client, therefore the client should send them in AUTHENTICATE.

## [[0.16.0](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.14...sspi-v0.16.0)] - 2025-07-07

### <!-- 1 -->Features

- Server-side Kerberos implementation (#440) ([943a297edd](https://github.com/Devolutions/sspi-rs/commit/943a297eddad91bf6dfa02bdb53b422453df0ed9)) 

### <!-- 4 -->Bug Fixes

- Server-side Kerberos fixes (#457) ([27ce28dad5](https://github.com/Devolutions/sspi-rs/commit/27ce28dad5aa490d094b4ea1db5a315ea1478264)) 

- Kerberos server MIC token generation and validation (#464) ([12fbd706a8](https://github.com/Devolutions/sspi-rs/commit/12fbd706a8e807b4e4ea9b6bb39f4bace60afd9a)) 

- Kerberos server WRAP token generation and validation (#463) ([4bbe4071c8](https://github.com/Devolutions/sspi-rs/commit/4bbe4071c80172ee2c85552ef1060a65394a45c0)) 

## [[0.15.14](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.13...sspi-v0.15.14)] - 2025-07-01

### <!-- 7 -->Build

- Update picky-krb to 0.11 (#460) ([5157bee02b](https://github.com/Devolutions/sspi-rs/commit/5157bee02b0383571c726801bda15f0dd9dc7934)) 



## [[0.15.13](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.12...sspi-v0.15.13)] - 2025-06-23

### <!-- 7 -->Build

- Bump windows-sys from 0.59.0 to 0.60.2 in the windows group across 1 directory (#455) ([5744c8b4b3](https://github.com/Devolutions/sspi-rs/commit/5744c8b4b3aa5a47a2a25e9375434333de769002)) 

## [[0.15.12](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.11...sspi-v0.15.12)] - 2025-06-20

### <!-- 4 -->Bug Fixes

- Invalid Kerberos token DER encoding (#453) ([0ec3e687dd](https://github.com/Devolutions/sspi-rs/commit/0ec3e687dd28ff95910c79b4781d538cbffb9a80)) 

  The default behavior of serializing a KrbMessage<T> was accidentally changed.

## [[0.15.11](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.10...sspi-v0.15.11)] - 2025-06-11

### <!-- 4 -->Bug Fixes

- Negotiate attempts KDC detection even when Kerberos is disabled (#447) ([c56132c3f8](https://github.com/Devolutions/sspi-rs/commit/c56132c3f8d3b7e957e64577109158511ee3f4b8)) 

## [[0.15.10](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.9...sspi-v0.15.10)] - 2025-06-10

### <!-- 7 -->Build

- Update picky-krb to 0.10 (#448) ([b8b983d7ae](https://github.com/Devolutions/sspi-rs/commit/b8b983d7aecb8e1c84037d157c2b932668e069b1)) 

## [[0.15.9](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.8...sspi-v0.15.9)] - 2025-06-05

### <!-- 7 -->Build

- Bump windows-registry from 0.4.0 to 0.5.2 in the windows group across 1 directory (#444) ([9a349f7bdc](https://github.com/Devolutions/sspi-rs/commit/9a349f7bdcfe33658af27420af3dd38a88d773ab)) 

## [[0.15.8](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.7...sspi-v0.15.8)] - 2025-06-05

### Build

- Migrate from `winreg` to `windows-registry` crate (#441) ([8631235c8a](https://github.com/Devolutions/sspi-rs/commit/8631235c8a3f93e6f4573142101a25210adb49a5)) 



## [[0.15.7](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.6...sspi-v0.15.7)] - 2025-05-29

### <!-- 4 -->Bug Fixes

- Do not log at info-level return values (#438) ([68d02e410d](https://github.com/Devolutions/sspi-rs/commit/68d02e410dadf0278ed2a109117c71c43920ea4f)) 

## [[0.15.6](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.5...sspi-v0.15.6)] - 2025-05-27

### <!-- 4 -->Bug Fixes

- Lower info-level logs to debug-level (#436) ([665cb1e1dc](https://github.com/Devolutions/sspi-rs/commit/665cb1e1dc148683779e65f66d1408ddaa911bea)) 

## [[0.15.5](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.4...sspi-v0.15.5)] - 2025-04-25

### <!-- 1 -->Features

- Add `query_context_session_key` (#417) ([862657a57c](https://github.com/Devolutions/sspi-rs/commit/862657a57c781e348ef5ccafe540511b19148b44)) 

  This addition is an implementation for the SSP API
  `QueryContextAttributesEx(SECPKG_ATTR_SESSION_KEY)`. It is required for
  protocols such as SMB, and adding it to the `Sspi` trait, enables access
  to it across all the SSP packages implemented.
  
  This adds the option for using Kerberos and Negotiate session keys.

## [[0.15.4](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.3...sspi-v0.15.4)] - 2025-03-24

### <!-- 7 -->Build

- Update dependencies

## [[0.15.3](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.2...sspi-v0.15.3)] - 2025-03-12

### <!-- 4 -->Bug Fixes

- Set correct seq number in MIC token (#390) ([69f03c2933](https://github.com/Devolutions/sspi-rs/commit/69f03c2933c1da106b64a565a757666cd4d94bde)) 

  Fixes Kerberos LDAP auth.
  The problem was in the invalid sequence number in MIC token.

- NTLM RPC auth (#395) ([34d896c9ce](https://github.com/Devolutions/sspi-rs/commit/34d896c9cee7e0b3e0d5ee3c5002c781d9fc8fbf)) 

## [[0.15.2](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.1...sspi-v0.15.2)] - 2025-02-27

### <!-- 1 -->Features

- Support `SECBUFFER_READONLY_WITH_CHECKSUM` flag (#357) ([397fd9502d](https://github.com/Devolutions/sspi-rs/commit/397fd9502dc315e4e8e7c4700b6e789c5e7b44c3)) 

- Add `USE_DCE_STYLE` flag support (#358) ([0f78bccaea](https://github.com/Devolutions/sspi-rs/commit/0f78bccaea7ac5620f83de68d3559f212262c789)) 

### <!-- 4 -->Bug Fixes

- Kerberos authentication and encryption for RPC and RDP (#372) ([442dfc1382](https://github.com/Devolutions/sspi-rs/commit/442dfc1382033f6f81bb4cd021cca7318cce224e)) 

## [[0.15.1](https://github.com/Devolutions/sspi-rs/compare/sspi-v0.15.0...sspi-v0.15.1)] - 2025-02-04

### <!-- 1 -->Features

- Add `make_signature` and `verify_signature` to `Sspi` trait (#343) ([040188a34d](https://github.com/Devolutions/sspi-rs/commit/040188a34d5d7b8607825b25a4eb78c25c6b57cc)) 

### <!-- 4 -->Bug Fixes

- Store session key when using server-side NTLM implementation (#354) ([41d1ca7fed](https://github.com/Devolutions/sspi-rs/commit/41d1ca7fed623759dcc9ff6f28c7558ecfa6fcbd)) 
