#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![warn(clippy::large_futures)]

mod cli;
mod logging;
mod network_client;
mod session_token;

use std::fs;
use std::io::{Error, Read, Result, Write, stdin, stdout};

use dpapi::{CryptProtectSecretArgs, CryptUnprotectSecretArgs};
use dpapi_native_transport::NativeTransport;
use dpapi_transport::{direct_tcp_resolver, parse_websocket_url};

use crate::cli::{Decrypt, Dpapi, DpapiCmd, Encrypt};

async fn run(data: Dpapi) -> Result<()> {
    logging::init_logging();

    sspi::install_default_crypto_provider_if_necessary()
        .map_err(|_| Error::other("failed to initialize default crypto provider"))?;

    let Dpapi {
        server,
        proxy_address,
        username,
        password,
        computer_name,
        subcommand,
    } = data;

    let resolve_dpapi_connection_url = match proxy_address.as_ref() {
        Some(proxy) => session_token::resolve_dpapi_connection_url_fn(parse_websocket_url(proxy)?),
        None => direct_tcp_resolver(),
    };
    let mut network_client = network_client::SyncNetworkClient;

    match subcommand {
        DpapiCmd::Encrypt(Encrypt { sid, secret }) => {
            let secret = if let Some(secret) = secret {
                secret.into_bytes()
            } else {
                stdin().bytes().collect::<Result<Vec<_>>>()?
            };

            let blob = Box::pin(dpapi::n_crypt_protect_secret::<NativeTransport>(
                CryptProtectSecretArgs {
                    authentication: dpapi::Authentication::Negotiate,
                    data: secret.into(),
                    sid,
                    root_key_id: None,
                    server: &server,
                    resolve_dpapi_connection_url,
                    username: &username,
                    password: password.into(),
                    client_computer_name: computer_name,
                    network_client: &mut network_client,
                    kerberos_config: None,
                },
            ))
            .await
            .unwrap();

            stdout().write_all(&blob)?;
        }
        DpapiCmd::Decrypt(Decrypt { file }) => {
            let blob = if let Some(file) = file {
                fs::read(file)?
            } else {
                stdin().bytes().collect::<Result<Vec<_>>>()?
            };

            let secret = Box::pin(dpapi::n_crypt_unprotect_secret::<NativeTransport>(
                CryptUnprotectSecretArgs {
                    authentication: dpapi::Authentication::Negotiate,
                    blob: &blob,
                    server: &server,
                    resolve_dpapi_connection_url,
                    username: &username,
                    password: password.into(),
                    client_computer_name: computer_name,
                    network_client: &mut network_client,
                    kerberos_config: None,
                },
            ))
            .await
            .unwrap();

            stdout().write_all(secrecy::ExposeSecret::expose_secret(&secret))?;
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    match Dpapi::from_env() {
        Ok(flags) => run(flags).await,
        Err(err) => err.exit(),
    }
}
