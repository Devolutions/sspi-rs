use picky_krb::crypto::CipherSuite;
use picky_krb::messages::KrbPrivMessage;
use rand::rngs::{StdRng, SysRng};
use rand_core::SeedableRng as _;
use url::Url;

use crate::builders::ChangePassword;
use crate::generator::YieldPointLocal;
use crate::kerberos::client::extractors::{
    extract_checked_session_key, extract_encryption_params_from_as_rep_with_salt,
    extract_status_code_from_krb_priv_response, password_key,
};
use crate::kerberos::client::generators::{
    EncKey, GenerateAsPaDataOptions, GenerateAsReqOptions, GenerateAuthenticatorOptions, generate_as_req_kdc_body,
    generate_authenticator_at, generate_krb_priv_request, generate_nonce,
};
use crate::kerberos::client::principal::{get_client_principal_name_type, get_client_principal_realm};
use crate::kerberos::pa_datas::AsReqPaDataOptions;
use crate::kerberos::utils::serialize_message;
use crate::kerberos::{CHANGE_PASSWORD_SERVICE_NAME, DEFAULT_ENCRYPTION_TYPE, KADMIN, server};
use crate::network_client::NetworkProtocol;
use crate::utils::generate_random_symmetric_key;
use secrecy::ExposeSecret;

use crate::{ClientRequestFlags, Error, ErrorKind, Kerberos, Result};

/// [Kerberos Change Password and Set Password Protocols](https://datatracker.ietf.org/doc/html/rfc3244#section-2)
/// "The service accepts requests on UDP port 464 and TCP port 464 as well."
const KPASSWD_PORT: u16 = 464;

#[instrument(level = "debug", ret, fields(state = ?client.state), skip(client, change_password))]
pub async fn change_password<'a>(
    client: &'a mut Kerberos,
    yield_point: &mut YieldPointLocal,
    change_password: ChangePassword<'a>,
) -> Result<()> {
    if client.config.requires_fast() {
        return Err(Error::new(
            ErrorKind::UnsupportedFunction,
            "FAST does not support password changes",
        ));
    }
    if client.is_iakerb() {
        return Err(Error::new(
            ErrorKind::UnsupportedFunction,
            "changing password is not supported with IAKerb.",
        ));
    }

    let username = &change_password.account_name;
    let domain = &change_password.domain_name;
    let password = &change_password.old_password;

    let salt = format!("{domain}{username}");

    let cname_type = get_client_principal_name_type(username, domain);
    let realm = &get_client_principal_realm(username, domain);

    let mut rand = StdRng::try_from_rng(&mut SysRng)?;
    let nonce = generate_nonce(&mut rand);

    let options = GenerateAsReqOptions {
        realm,
        username,
        cname_type,
        snames: &[KADMIN, CHANGE_PASSWORD_SERVICE_NAME],
        nonce,
        hostname: &client.config.client_computer_name,
        context_requirements: ClientRequestFlags::empty(),
    };
    let kdc_req_body = generate_as_req_kdc_body(&options)?;

    let pa_data_options = AsReqPaDataOptions::AuthIdentity(GenerateAsPaDataOptions {
        password,
        salt: salt.into_bytes(),
        enc_params: client.encryption_params.clone(),
        with_pre_auth: false,
    });

    let (as_rep, preauth_salt) =
        server::as_exchange::as_exchange(client, yield_point, &kdc_req_body, pa_data_options).await?;

    debug!("AS exchange finished successfully.");

    let (encryption_type, salt) = extract_encryption_params_from_as_rep_with_salt(&as_rep, &preauth_salt)?;
    debug!(?encryption_type, "Negotiated encryption type");

    client.encryption_params.encryption_type = Some(CipherSuite::try_from(usize::from(encryption_type))?);

    let (session_key, service_realm) = extract_checked_session_key(
        &as_rep,
        &password_key(password.expose_secret(), &salt, &client.encryption_params)?,
        &client.encryption_params,
        nonce,
    )?;
    // UNTESTED: The password-service request must use the KDC that answered for the Negotiate alias.
    // Check the canonical realm and the answering host on the password-service request after an expired-password logon.
    client.finish_home_as_exchange(as_rep.0.crealm.0.0.as_utf8(), service_realm.0.as_utf8());
    // The long-term key encrypted the reply, the session key has its own type.
    // The AP-REQ authenticator and the KRB-PRIV are protected with it.
    client.encryption_params.encryption_type = Some(session_key.cipher_suite);
    let session_key = session_key.key;

    let seq_num = client.next_seq_number();

    let enc_type = client
        .encryption_params
        .encryption_type
        .as_ref()
        .unwrap_or(&DEFAULT_ENCRYPTION_TYPE);
    let authenticator_seb_key = generate_random_symmetric_key(enc_type, &mut rand);

    let now = client.current_kdc_time()?;
    let authenticator = generate_authenticator_at(
        GenerateAuthenticatorOptions {
            kdc_rep: &as_rep.0,
            seq_num: Some(seq_num),
            sub_key: Some(EncKey {
                key_type: enc_type.clone(),
                key_value: authenticator_seb_key.into(),
            }),
            checksum: None,
            channel_bindings: client.channel_bindings.as_ref(),
            extensions: Vec::new(),
        },
        now,
    )?;

    let krb_priv = generate_krb_priv_request(
        as_rep.0.ticket.0,
        &session_key,
        change_password.new_password.expose_secret().as_bytes(),
        &authenticator,
        &client.encryption_params,
        seq_num,
        &client.config.client_computer_name,
    )?;

    if let Some((realm, kdc_url)) = client.get_kdc() {
        let kdc_url = kpasswd_url(kdc_url)?;

        let response = client
            .send_to(yield_point, &realm, kdc_url, &serialize_message(&krb_priv)?)
            .await?;
        trace!(?response, "Change password raw response");

        let Some(response) = response.get(4..) else {
            return Err(Error::new(
                ErrorKind::InternalError,
                "the KDC reply message is too small: expected at least 4 bytes",
            ));
        };

        let krb_priv_response = KrbPrivMessage::deserialize(response).map_err(|err| {
            Error::new(
                ErrorKind::InvalidToken,
                format!("cannot deserialize krb_priv_response: {err:?}"),
            )
        })?;

        let result_status = extract_status_code_from_krb_priv_response(
            &krb_priv_response.krb_priv,
            &authenticator.0.subkey.0.as_ref().unwrap().0.key_value.0.0,
            &client.encryption_params,
        )?;

        if result_status != 0 {
            return Err(Error::new(
                ErrorKind::WrongCredentialHandle,
                format!("unsuccessful krb result code: {result_status}. expected 0"),
            ));
        }
    } else {
        return Err(Error::new(
            ErrorKind::NoAuthenticatingAuthority,
            "no KDC server found".to_owned(),
        ));
    }

    Ok(())
}

/// Returns the URL of the password service that runs next to the KDC at `kdc_url`.
///
/// Only a TCP or UDP address has a port of the service to change.
/// The URL of a KDC proxy names the proxy endpoint, and it is used as is.
fn kpasswd_url(mut kdc_url: Url) -> Result<Url> {
    if matches!(
        NetworkProtocol::from_url_scheme(kdc_url.scheme()),
        Some(NetworkProtocol::Tcp | NetworkProtocol::Udp)
    ) {
        kdc_url
            .set_port(Some(KPASSWD_PORT))
            .map_err(|_| Error::new(ErrorKind::InvalidParameter, "Cannot set port for KDC URL"))?;
    }

    Ok(kdc_url)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use url::Url;

    use super::kpasswd_url;

    // RFC 3244 §2: the password service listens on port 464 of the KDC host, over TCP and UDP.
    #[rstest]
    #[case::tcp("tcp://dc.example.com:88", "tcp://dc.example.com:464")]
    #[case::udp("udp://dc.example.com:88", "udp://dc.example.com:464")]
    // The URL of a KDC proxy names the proxy endpoint, which carries the messages for the services behind it.
    #[case::kdc_proxy("https://proxy.example.com/KdcProxy", "https://proxy.example.com/KdcProxy")]
    #[case::kdc_proxy_with_port("http://proxy.example.com:8080/KdcProxy", "http://proxy.example.com:8080/KdcProxy")]
    fn the_password_service_is_next_to_the_kdc(#[case] kdc_url: &str, #[case] expected: &str) {
        let url = kpasswd_url(Url::parse(kdc_url).unwrap()).unwrap();

        assert_eq!(url, Url::parse(expected).unwrap());
    }
}
