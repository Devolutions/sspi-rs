//! Service names that the TGS exchange issues tickets for, through both entry points.

mod common;

use common::{
    ENC_TKT_IN_SKEY, HOSTNAME, SERVICE_KEY, Tgt, decrypt_tgs_rep_part, decrypt_ticket, flags, kdc_config, principal,
    send_tgs, send_tgs_for_services, tgs_req, tgs_request_for_service, u2u_config,
};
use picky_asn1::wrapper::{Asn1SequenceOf, ExplicitContextTag11, Optional};
use picky_krb::constants::error_codes::KDC_ERR_S_PRINCIPAL_UNKNOWN;
use picky_krb::constants::key_usages::TGS_REP_ENC_SESSION_KEY;
use picky_krb::constants::types::NT_SRV_INST;
use rstest::rstest;

const SQL_SERVICE: &[&str] = &["MSSQLSvc", "gateway.example.com:1433"];
const SERVICES: &[&[&str]] = &[&["TERMSRV", HOSTNAME], SQL_SERVICE, &["ldap", HOSTNAME]];

#[test]
fn listed_service_gets_a_ticket_encrypted_with_the_service_key_that_names_it() {
    // oracle: spec RFC 4120 §3.3.3 - the service ticket is encrypted in the key of the requested server,
    // here the configured ticket decryption key; §5.4.2 - the ticket and the reply name the requested service.
    let tgt = Tgt::valid();

    let rep = send_tgs_for_services(&tgs_request_for_service(&tgt, SQL_SERVICE), &kdc_config(), SERVICES).unwrap_ok();

    let service = principal(NT_SRV_INST, SQL_SERVICE);
    assert_eq!(rep.0.ticket.0.0.sname.0, service);
    let ticket = decrypt_ticket(&rep.0.ticket.0, &SERVICE_KEY);
    let part = decrypt_tgs_rep_part(&rep, &tgt.session_key, TGS_REP_ENC_SESSION_KEY);
    assert_eq!(part.sname.0, service);
    assert_eq!(ticket.key.0.key_value.0.0, part.key.0.key_value.0.0);
}

#[test]
fn listed_service_is_matched_with_a_host_in_another_case() {
    // oracle: mutant the host component is compared case-sensitively
    // Active Directory finds service principal names whatever their case.
    let tgt = Tgt::valid();
    let req = tgs_request_for_service(&tgt, &["MSSQLSvc", "GATEWAY.Example.COM:1433"]);

    send_tgs_for_services(&req, &kdc_config(), SERVICES).unwrap_ok();
}

#[test]
fn user_to_user_ticket_for_a_listed_service_is_encrypted_with_the_service_user_tgt_session_key() {
    // oracle: spec RFC 4120 §3.7 - with the additional TGT of the service, the issued ticket is encrypted
    // using a session key from that TGT, whichever service is requested.
    let tgt = Tgt::valid();
    let mut service_tgt = Tgt::valid();
    service_tgt.session_key = vec![0x55; 32];
    let mut body = tgs_request_for_service(&tgt, SQL_SERVICE).0.req_body.0;
    body.kdc_options.0 = flags(ENC_TKT_IN_SKEY);
    body.additional_tickets = Optional::from(Some(ExplicitContextTag11::from(Asn1SequenceOf::from(vec![
        service_tgt.ticket(),
    ]))));
    let req = tgs_req(Some(vec![tgt.pa_tgs_req(&tgt.session_key, None, &body)]), body);

    let rep = send_tgs_for_services(&req, &u2u_config(), SERVICES).unwrap_ok();

    decrypt_ticket(&rep.0.ticket.0, &service_tgt.session_key);
}

// A service name that is not listed is refused like an unknown server.
// oracle: spec RFC 4120 §5.9.1 - KDC_ERR_S_PRINCIPAL_UNKNOWN, "Server not found in Kerberos database".
#[rstest]
// oracle: mutant the port is not compared
#[case::other_port(&["MSSQLSvc", "gateway.example.com:1434"])]
// oracle: mutant a listed host name without the listed port is accepted
#[case::missing_port(&["MSSQLSvc", HOSTNAME])]
// oracle: mutant any service class is accepted for a listed host
#[case::unlisted_service_class(&["cifs", HOSTNAME])]
// oracle: mutant any host is accepted for a listed service class
#[case::unlisted_host(&["ldap", "other.example.com"])]
fn unlisted_service_is_refused(#[case] sname: &[&str]) {
    let tgt = Tgt::valid();

    let code = send_tgs_for_services(&tgs_request_for_service(&tgt, sname), &kdc_config(), SERVICES).unwrap_err_code();

    assert_eq!(code, KDC_ERR_S_PRINCIPAL_UNKNOWN);
}

#[test]
fn terminal_server_is_refused_when_it_is_not_listed() {
    // oracle: mutant TERMSRV/<hostname> is accepted in addition to the listed services
    let tgt = Tgt::valid();
    let req = tgs_request_for_service(&tgt, &["TERMSRV", HOSTNAME]);

    let code = send_tgs_for_services(&req, &kdc_config(), &[SQL_SERVICE]).unwrap_err_code();

    assert_eq!(code, KDC_ERR_S_PRINCIPAL_UNKNOWN);
}

#[test]
fn hostname_entry_point_accepts_the_terminal_server_with_a_host_in_another_case() {
    // oracle: mutant the hostname entry point compares the host case-sensitively
    let tgt = Tgt::valid();
    let req = tgs_request_for_service(&tgt, &["termsrv", &HOSTNAME.to_uppercase()]);

    let rep = send_tgs(&req, &kdc_config()).unwrap_ok();

    decrypt_ticket(&rep.0.ticket.0, &SERVICE_KEY);
}

#[test]
fn hostname_entry_point_refuses_other_services_of_the_same_host() {
    // oracle: mutant the hostname entry point accepts other service classes for its host
    // oracle: spec RFC 4120 §5.9.1 - KDC_ERR_S_PRINCIPAL_UNKNOWN, "Server not found in Kerberos database".
    let tgt = Tgt::valid();

    for sname in [SQL_SERVICE, &["host", HOSTNAME], &["ldap", HOSTNAME]] {
        let code = send_tgs(&tgs_request_for_service(&tgt, sname), &kdc_config()).unwrap_err_code();

        assert_eq!(code, KDC_ERR_S_PRINCIPAL_UNKNOWN, "{sname:?}");
    }
}
