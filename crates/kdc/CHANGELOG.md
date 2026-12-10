# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.2.0](https://github.com/Devolutions/sspi-rs/compare/kdc-v0.1.2...kdc-v0.2.0)] - 2026-12-10

### <!-- 1 -->Features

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

- [**breaking**] Align exchanges with RFC 4120 ([#795](https://github.com/Devolutions/sspi-rs/issues/795)) ([0d80ea0328](https://github.com/Devolutions/sspi-rs/commit/0d80ea0328aabc1990c7395503b29ef5b74d95b2)) 

  Correct AS and TGS exchange behavior, including ticket encryption, reply
  encryption, ticket flags, and validity times.
  
  Add broad tests for successful and rejected exchanges, plus a fuzz target
  for KDC proxy messages.

### <!-- 4 -->Bug Fixes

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



## [[0.1.2](https://github.com/Devolutions/sspi-rs/compare/kdc-v0.1.1...kdc-v0.1.2)] - 2026-10-27

### <!-- 4 -->Bug Fixes

- Update the `picky-krb` dependency from 0.12 to 0.13. ([#772](https://github.com/Devolutions/sspi-rs/issues/772)) ([08d8622794](https://github.com/Devolutions/sspi-rs/commit/08d862279488dcdd0030050d7047bef85686a57a))



## [[0.1.1](https://github.com/Devolutions/sspi-rs/compare/kdc-v0.1.0...kdc-v0.1.1)] - 2026-09-29

### <!-- 4 -->Bug Fixes

- Fix the clock-skew check applied to AS-REQ pre-authentication timestamps ([#757](https://github.com/Devolutions/sspi-rs/issues/757)) ([24c9c52352](https://github.com/Devolutions/sspi-rs/commit/24c9c5235204174e8d64b685c7633794a07fcc68))

  The PA-ENC-TIMESTAMP check accepted timestamps arbitrarily far ahead of
  the KDC clock while rejecting any timestamp more than `max_time_skew`
  behind it. Timestamps are now compared against `max_time_skew` in both
  directions.

## [[0.1.0](https://github.com/Devolutions/sspi-rs/releases/tag/kdc-v0.1.0)] - 2025-12-11

### <!-- 1 -->Features

- Add initial KDC implementation ([#541](https://github.com/Devolutions/sspi-rs/issues/541)) ([10ed474fe5](https://github.com/Devolutions/sspi-rs/commit/10ed474fe577583095305dd9ef0d5172321a643f)) 

