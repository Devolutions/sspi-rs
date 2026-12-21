## KDC

[![](https://docs.rs/kdc/badge.svg)](https://docs.rs/kdc/) [![](https://img.shields.io/crates/v/kdc)](https://crates.io/crates/kdc)

A minimal Rust implementation of the KDC (Key Distribution Center).

It answers AS-REQ and TGS-REQ messages wrapped in MS-KKDCP `KdcProxyMessage`s for the users of a `config::KerberosServer`.
It issues service tickets only for the service principal names it is given:

- `handle_kdc_proxy_message(msg, &config, hostname)` issues them for `TERMSRV/<hostname>` only, the service of an RDP server.
- `handle_kdc_proxy_message_for_services(msg, &config, services)` issues them for each listed service principal name, split into its components:

  ```rust,ignore
  let services: &[&[&str]] = &[
      &["TERMSRV", "host.example.com"],
      &["MSSQLSvc", "host.example.com:1433"],
      &["HTTP", "host.example.com"],
  ];
  let reply = kdc::handle_kdc_proxy_message_for_services(msg, &config, services)?;
  ```

Components are compared case-insensitively, and a port or instance name is part of its component.
A TGS-REQ for any other service is answered with `KDC_ERR_S_PRINCIPAL_UNKNOWN`.
Service tickets are encrypted with `KerberosServer::ticket_decryption_key`, or with the session key of the service user's TGT for user-to-user authentication.
