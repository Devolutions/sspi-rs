use super::*;
use crate::Utf16StringExt;
use crate::auth_identity::AuthIdentityBuffers;
use crate::crypto::compute_md5_channel_bindings_hash;
use crate::ntlm::messages::computations::{compute_message_integrity_check, compute_nt_proof, compute_ntlm_v2_hash};
use crate::ntlm::messages::test::*;
use crate::ntlm::*;

const LOCAL_AUTHENTICATE_MESSAGE: [u8; 312] = [
    0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00, 0x03, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00, 0x5a, 0x00, 0x00,
    0x00, 0xb6, 0x00, 0xb6, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x02, 0x00, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x28,
    0x01, 0x00, 0x00, 0x35, 0x82, 0x88, 0xe2, 0x06, 0x01, 0xb1, 0x1d, 0x00, 0x00, 0x00, 0x0f, 0xec, 0x30, 0xba, 0x0f,
    0x97, 0xba, 0xbd, 0x1e, 0xa6, 0x21, 0x16, 0x5e, 0x92, 0x51, 0xfc, 0xe7, 0x61, 0x00, 0x7f, 0x04, 0x90, 0xe4, 0xe8,
    0xd6, 0xb6, 0x64, 0xbd, 0xaf, 0x3c, 0x47, 0x26, 0x2f, 0xbe, 0x4c, 0xe5, 0x19, 0x6d, 0x0d, 0xd0, 0x4b, 0x3b, 0x90,
    0xde, 0x07, 0x90, 0x05, 0x66, 0x87, 0x79, 0x7b, 0xd4, 0x66, 0xde, 0xc2, 0xf5, 0xc2, 0x70, 0x88, 0x01, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xb4, 0x45, 0xc6, 0x13, 0xd0, 0xd4, 0x01, 0xe5, 0x19, 0x6d, 0x0d, 0xd0, 0x4b,
    0x3b, 0x90, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x08, 0x00, 0x56, 0x00, 0x47, 0x00, 0x50, 0x00, 0x43, 0x00, 0x01,
    0x00, 0x08, 0x00, 0x56, 0x00, 0x47, 0x00, 0x50, 0x00, 0x43, 0x00, 0x04, 0x00, 0x08, 0x00, 0x56, 0x00, 0x47, 0x00,
    0x50, 0x00, 0x43, 0x00, 0x03, 0x00, 0x08, 0x00, 0x56, 0x00, 0x47, 0x00, 0x50, 0x00, 0x43, 0x00, 0x07, 0x00, 0x08,
    0x00, 0x80, 0xb4, 0x45, 0xc6, 0x13, 0xd0, 0xd4, 0x01, 0x06, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09,
    0x00, 0x1e, 0x00, 0x54, 0x00, 0x45, 0x00, 0x52, 0x00, 0x4d, 0x00, 0x53, 0x00, 0x52, 0x00, 0x56, 0x00, 0x2f, 0x00,
    0x30, 0x00, 0x2e, 0x00, 0x30, 0x00, 0x2e, 0x00, 0x30, 0x00, 0x2e, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc2, 0x1d, 0xce, 0x10, 0xc5, 0xd1, 0x95, 0x01,
    0x3f, 0xb1, 0x8c, 0x26, 0x70, 0x9f, 0x50, 0x8b,
];
const LOCAL_MIC: [u8; 16] = [
    0xec, 0x30, 0xba, 0x0f, 0x97, 0xba, 0xbd, 0x1e, 0xa6, 0x21, 0x16, 0x5e, 0x92, 0x51, 0xfc, 0xe7,
];
const LOCAL_ENCRYPTED_RANDOM_SESSION_KEY: [u8; 16] = [
    0xc2, 0x1d, 0xce, 0x10, 0xc5, 0xd1, 0x95, 0x1, 0x3f, 0xb1, 0x8c, 0x26, 0x70, 0x9f, 0x50, 0x8b,
];
const LOCAL_USER_NAME: [u8; 2] = [0x61, 0x00];

const DOMAIN_AUTHENTICATE_MESSAGE: [u8; 570] = [
    0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00, 0x03, 0x00, 0x00, 0x00, 0x18, 0x00, 0x18, 0x00, 0x98, 0x00, 0x00,
    0x00, 0x7a, 0x01, 0x7a, 0x01, 0xb0, 0x00, 0x00, 0x00, 0x16, 0x00, 0x16, 0x00, 0x58, 0x00, 0x00, 0x00, 0x1a, 0x00,
    0x1a, 0x00, 0x6e, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x88, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x2a,
    0x02, 0x00, 0x00, 0x35, 0x82, 0x88, 0xe2, 0x06, 0x01, 0xb0, 0x1d, 0x00, 0x00, 0x00, 0x0f, 0x12, 0x28, 0x00, 0xa0,
    0xb2, 0x29, 0x47, 0x12, 0x1e, 0x8e, 0x54, 0xf8, 0x29, 0xdb, 0x52, 0x1e, 0x41, 0x00, 0x57, 0x00, 0x41, 0x00, 0x4b,
    0x00, 0x45, 0x00, 0x43, 0x00, 0x4f, 0x00, 0x44, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x47, 0x00, 0x41, 0x00, 0x64, 0x00,
    0x6d, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x69, 0x00, 0x73, 0x00, 0x74, 0x00, 0x72, 0x00, 0x61, 0x00, 0x74, 0x00, 0x6f,
    0x00, 0x72, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x44, 0x00, 0x4f, 0x00, 0x57, 0x00, 0x53, 0x00, 0x37, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xf5, 0x61, 0x4e, 0x2f, 0x00, 0xd0, 0x15, 0xb0, 0x70, 0xb0, 0x3e, 0x82, 0x91, 0x5f,
    0xc7, 0x08, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xfd, 0xae, 0x48, 0x07, 0xcb, 0xcb, 0x01, 0xa5,
    0x00, 0x28, 0x29, 0xcd, 0x07, 0xe3, 0xbc, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x16, 0x00, 0x41, 0x00, 0x57, 0x00,
    0x41, 0x00, 0x4b, 0x00, 0x45, 0x00, 0x43, 0x00, 0x4f, 0x00, 0x44, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x47, 0x00, 0x01,
    0x00, 0x10, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x32, 0x00, 0x4b, 0x00, 0x38, 0x00, 0x52, 0x00, 0x32, 0x00,
    0x04, 0x00, 0x24, 0x00, 0x61, 0x00, 0x77, 0x00, 0x61, 0x00, 0x6b, 0x00, 0x65, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x64,
    0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e, 0x00, 0x61, 0x00, 0x74, 0x00, 0x68, 0x00, 0x2e, 0x00, 0x63, 0x00,
    0x78, 0x00, 0x03, 0x00, 0x36, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x32, 0x00, 0x4b, 0x00, 0x38, 0x00, 0x52,
    0x00, 0x32, 0x00, 0x2e, 0x00, 0x61, 0x00, 0x77, 0x00, 0x61, 0x00, 0x6b, 0x00, 0x65, 0x00, 0x63, 0x00, 0x6f, 0x00,
    0x64, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e, 0x00, 0x61, 0x00, 0x74, 0x00, 0x68, 0x00, 0x2e, 0x00, 0x63,
    0x00, 0x78, 0x00, 0x05, 0x00, 0x24, 0x00, 0x61, 0x00, 0x77, 0x00, 0x61, 0x00, 0x6b, 0x00, 0x65, 0x00, 0x63, 0x00,
    0x6f, 0x00, 0x64, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e, 0x00, 0x61, 0x00, 0x74, 0x00, 0x68, 0x00, 0x2e,
    0x00, 0x63, 0x00, 0x78, 0x00, 0x07, 0x00, 0x08, 0x00, 0x20, 0xfd, 0xae, 0x48, 0x07, 0xcb, 0xcb, 0x01, 0x06, 0x00,
    0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x7b, 0xd0, 0x9e, 0x33, 0x06, 0x75, 0xe3, 0x3e, 0x52, 0x7b, 0x4a, 0xc4,
    0x75, 0x5f, 0x9b, 0x98, 0x26, 0x5d, 0xcb, 0x05, 0x6a, 0x6a, 0xcc, 0x0f, 0xb8, 0x4f, 0xab, 0x09, 0x22, 0x30, 0x7a,
    0x5d, 0x0a, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x09, 0x00, 0x2a, 0x00, 0x54, 0x00, 0x45, 0x00, 0x52, 0x00, 0x4d, 0x00, 0x53, 0x00, 0x52, 0x00, 0x56,
    0x00, 0x2f, 0x00, 0x31, 0x00, 0x39, 0x00, 0x32, 0x00, 0x2e, 0x00, 0x31, 0x00, 0x36, 0x00, 0x38, 0x00, 0x2e, 0x00,
    0x31, 0x00, 0x2e, 0x00, 0x31, 0x00, 0x35, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0c, 0x57, 0xc6, 0xb5, 0x0c, 0x14, 0xc1, 0xf0, 0x64, 0xe7, 0xcc, 0x8b, 0xf0, 0x6d, 0x7a, 0x13,
];
const DOMAIN_MIC: [u8; 16] = [
    0x12, 0x28, 0x00, 0xa0, 0xb2, 0x29, 0x47, 0x12, 0x1e, 0x8e, 0x54, 0xf8, 0x29, 0xdb, 0x52, 0x1e,
];
const DOMAIN_USER_NAME: [u8; 26] = [
    0x41, 0x00, 0x64, 0x00, 0x6d, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x69, 0x00, 0x73, 0x00, 0x74, 0x00, 0x72, 0x00, 0x61,
    0x00, 0x74, 0x00, 0x6f, 0x00, 0x72, 0x00,
];
const DOMAIN_DOMAIN_NAME: [u8; 22] = [
    0x41, 0x00, 0x57, 0x00, 0x41, 0x00, 0x4b, 0x00, 0x45, 0x00, 0x43, 0x00, 0x4f, 0x00, 0x44, 0x00, 0x49, 0x00, 0x4e,
    0x00, 0x47, 0x00,
];
const DOMAIN_TARGET_INFO: [u8; 334] = [
    0x02, 0x00, 0x16, 0x00, 0x41, 0x00, 0x57, 0x00, 0x41, 0x00, 0x4b, 0x00, 0x45, 0x00, 0x43, 0x00, 0x4f, 0x00, 0x44,
    0x00, 0x49, 0x00, 0x4e, 0x00, 0x47, 0x00, 0x01, 0x00, 0x10, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x32, 0x00,
    0x4b, 0x00, 0x38, 0x00, 0x52, 0x00, 0x32, 0x00, 0x04, 0x00, 0x24, 0x00, 0x61, 0x00, 0x77, 0x00, 0x61, 0x00, 0x6b,
    0x00, 0x65, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x64, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e, 0x00, 0x61, 0x00,
    0x74, 0x00, 0x68, 0x00, 0x2e, 0x00, 0x63, 0x00, 0x78, 0x00, 0x03, 0x00, 0x36, 0x00, 0x57, 0x00, 0x49, 0x00, 0x4e,
    0x00, 0x32, 0x00, 0x4b, 0x00, 0x38, 0x00, 0x52, 0x00, 0x32, 0x00, 0x2e, 0x00, 0x61, 0x00, 0x77, 0x00, 0x61, 0x00,
    0x6b, 0x00, 0x65, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x64, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e, 0x00, 0x61,
    0x00, 0x74, 0x00, 0x68, 0x00, 0x2e, 0x00, 0x63, 0x00, 0x78, 0x00, 0x05, 0x00, 0x24, 0x00, 0x61, 0x00, 0x77, 0x00,
    0x61, 0x00, 0x6b, 0x00, 0x65, 0x00, 0x63, 0x00, 0x6f, 0x00, 0x64, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x67, 0x00, 0x2e,
    0x00, 0x61, 0x00, 0x74, 0x00, 0x68, 0x00, 0x2e, 0x00, 0x63, 0x00, 0x78, 0x00, 0x07, 0x00, 0x08, 0x00, 0x20, 0xfd,
    0xae, 0x48, 0x07, 0xcb, 0xcb, 0x01, 0x06, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x30, 0x00, 0x30,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x7b, 0xd0, 0x9e, 0x33,
    0x06, 0x75, 0xe3, 0x3e, 0x52, 0x7b, 0x4a, 0xc4, 0x75, 0x5f, 0x9b, 0x98, 0x26, 0x5d, 0xcb, 0x05, 0x6a, 0x6a, 0xcc,
    0x0f, 0xb8, 0x4f, 0xab, 0x09, 0x22, 0x30, 0x7a, 0x5d, 0x0a, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x2a, 0x00, 0x54, 0x00, 0x45, 0x00, 0x52,
    0x00, 0x4d, 0x00, 0x53, 0x00, 0x52, 0x00, 0x56, 0x00, 0x2f, 0x00, 0x31, 0x00, 0x39, 0x00, 0x32, 0x00, 0x2e, 0x00,
    0x31, 0x00, 0x36, 0x00, 0x38, 0x00, 0x2e, 0x00, 0x31, 0x00, 0x2e, 0x00, 0x31, 0x00, 0x35, 0x00, 0x30, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const DOMAIN_CLIENT_CHALLENGE: [u8; 8] = [0xa5, 0x00, 0x28, 0x29, 0xcd, 0x07, 0xe3, 0xbc];

const DOMAIN_ENCRYPTED_SESSION_KEY: [u8; 16] = [
    0x0c, 0x57, 0xc6, 0xb5, 0x0c, 0x14, 0xc1, 0xf0, 0x64, 0xe7, 0xcc, 0x8b, 0xf0, 0x6d, 0x7a, 0x13,
];

#[test]
fn read_negotiate_does_not_fail_with_correct_header() {
    let mut context = Ntlm::new();
    context.state = NtlmState::Negotiate;

    let buff = *LOCAL_NEGOTIATE_MESSAGE;
    read_negotiate(&mut context, buff.as_ref()).unwrap();
}

#[test]
fn read_negotiate_fails_with_incorrect_signature() {
    let mut context = Ntlm::new();
    context.state = NtlmState::Negotiate;

    let mut buff = LOCAL_NEGOTIATE_MESSAGE.to_vec();
    buff[1] += 1;
    assert!(read_negotiate(&mut context, buff.as_slice()).is_err());
}

#[test]
fn read_negotiate_fails_with_incorrect_message_type() {
    let mut context = Ntlm::new();
    context.state = NtlmState::Negotiate;

    let mut buff = LOCAL_NEGOTIATE_MESSAGE.to_vec();
    buff[8] = 2;
    assert!(read_negotiate(&mut context, buff.as_slice()).is_err());
}

#[test]
fn read_negotiate_reads_correct_flags() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Negotiate;

    let expected_flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let buff = *LOCAL_NEGOTIATE_MESSAGE;
    read_negotiate(&mut context, buff.as_ref()).unwrap();

    assert_eq!(expected_flags, context.flags);
}

#[test]
fn read_negotiate_fails_without_needed_flags() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Negotiate;

    let mut buff = *LOCAL_NEGOTIATE_MESSAGE;
    buff[NEGOTIATE_FLAGS_START..NEGOTIATE_FLAGS_START + NEGOTIATE_FLAGS_SIZE]
        .clone_from_slice([0x00; NEGOTIATE_FLAGS_SIZE].as_ref());
    assert!(read_negotiate(&mut context, buff.as_ref()).is_err());
}

#[test]
fn read_negotiate_writes_buffer_to_context() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Negotiate;

    let buff = *LOCAL_NEGOTIATE_MESSAGE;
    read_negotiate(&mut context, buff.as_ref()).unwrap();

    assert_eq!(
        (*LOCAL_NEGOTIATE_MESSAGE).as_ref(),
        context.negotiate_message.unwrap().message.as_slice()
    );
}

#[test]
fn read_negotiate_changes_context_state_on_success() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Negotiate;

    let expected_state = NtlmState::Challenge;

    let buff = *LOCAL_NEGOTIATE_MESSAGE;
    read_negotiate(&mut context, buff.as_ref()).unwrap();

    assert_eq!(expected_state, context.state);
}

#[test]
fn read_negotiate_fails_on_incorrect_state() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Challenge;

    let buff = *LOCAL_NEGOTIATE_MESSAGE;
    assert!(read_negotiate(&mut context, buff.as_ref()).is_err());
}

#[test]
fn write_challenge_writes_correct_signature() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_eq!(NTLM_SIGNATURE, buff[SIGNATURE_START..MESSAGE_TYPE_START]);
}

#[test]
fn write_challenge_writes_correct_message_type() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_eq!(
        CHALLENGE_MESSAGE_TYPE,
        buff[MESSAGE_TYPE_START..CHALLENGE_TARGET_NAME_START]
    );
}

#[test]
fn write_challenge_writes_correct_target_name() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_eq!(
        LOCAL_CHALLENGE_TARGET_NAME_EMPTY,
        buff[CHALLENGE_TARGET_NAME_START..CHALLENGE_FLAGS_START]
    );
}

#[test]
fn write_challenge_writes_correct_flags() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_eq!(
        LOCAL_CHALLENGE_FLAGS.to_le_bytes(),
        buff[CHALLENGE_FLAGS_START..CHALLENGE_SERVER_CHALLENGE_START]
    );

    assert_eq!(NegotiateFlags::from_bits(LOCAL_CHALLENGE_FLAGS).unwrap(), context.flags);
}

#[test]
fn write_challenge_writes_server_challenge() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_ne!(
        [0x00; CHALLENGE_SIZE],
        context.challenge_message.as_ref().unwrap().server_challenge
    );
    assert_eq!(
        context.challenge_message.unwrap().server_challenge,
        buff[CHALLENGE_SERVER_CHALLENGE_START..CHALLENGE_RESERVED_START]
    );
}

#[test]
fn write_challenge_writes_target_info() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert!(!context.challenge_message.as_ref().unwrap().target_info.is_empty());
    assert_eq!(
        context.challenge_message.as_ref().unwrap().target_info,
        buff[CHALLENGE_HEADER_SIZE..].as_ref()
    );
}

// oracle: [MS-NLMP] 2.2.2.1: AvId, AvLen and the name in UTF-16LE, with 2 for the NetBIOS domain, 1 for the NetBIOS
// computer, 4 for the DNS domain and 3 for the DNS computer.
#[test]
fn write_challenge_writes_the_names_of_the_server() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();
    context.set_names(NtlmNames {
        netbios_domain_name: Some("D".to_owned()),
        netbios_computer_name: Some("PC".to_owned()),
        dns_domain_name: Some("d.a".to_owned()),
        dns_computer_name: None,
        ..NtlmNames::default()
    });

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert!(
        buff[CHALLENGE_HEADER_SIZE..]
            .starts_with(b"\x02\0\x02\0D\0\x01\0\x04\0P\0C\0\x04\0\x06\0d\0.\0a\0\x03\0\0\0\x07\0\x08\0")
    );
}

#[test]
fn write_challenge_writes_correct_version() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_eq!(
        LOCAL_CHALLENGE_VERSION,
        buff[CHALLENGE_VERSION_START..CHALLENGE_HEADER_SIZE]
    );
}

#[test]
fn write_challenge_writes_timestamp() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Challenge;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    write_challenge(&mut context, &mut buff).unwrap();

    assert_ne!(0, context.challenge_message.unwrap().timestamp);
}

#[test]
fn write_challenge_fails_on_incorrect_state() {
    let mut context = Ntlm::new();
    context.set_version(LOCAL_CHALLENGE_VERSION);
    context.state = NtlmState::Authenticate;
    context.negotiate_message = Some(NegotiateMessage::new(LOCAL_NEGOTIATE_MESSAGE.to_vec()));
    context.flags = NegotiateFlags::from_bits(LOCAL_NEGOTIATE_FLAGS).unwrap();

    let mut buff = Vec::new();
    assert!(write_challenge(&mut context, &mut buff).is_err());
}

#[test]
fn read_authenticate_fail_with_incorrect_signature() {
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    let mut buffer = LOCAL_AUTHENTICATE_MESSAGE.to_vec();
    buffer[3] = 0x00;
    assert!(read_authenticate(&mut context, buffer.as_slice()).is_err());
}

#[test]
fn read_authenticate_fail_with_incorrect_message_type() {
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    let mut buffer = LOCAL_AUTHENTICATE_MESSAGE.to_vec();
    buffer[8] = 0x02;
    assert!(read_authenticate(&mut context, buffer.as_slice()).is_err());
}

#[test]
fn read_authenticate_local_logon_correct_reads_mic() {
    let buffer = LOCAL_AUTHENTICATE_MESSAGE;
    let expected = LOCAL_MIC;
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(
        expected.as_ref(),
        context.authenticate_message.unwrap().mic.unwrap().value.as_ref()
    );
}

#[test]
fn read_authenticate_local_logon_correct_reads_encrypted_random_session_key() {
    let buffer = LOCAL_AUTHENTICATE_MESSAGE;
    let expected = LOCAL_ENCRYPTED_RANDOM_SESSION_KEY;
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(
        expected.as_ref(),
        context
            .authenticate_message
            .unwrap()
            .encrypted_random_session_key
            .unwrap(),
    );
}

#[test]
fn read_authenticate_local_logon_correct_reads_user_name() {
    let buffer = LOCAL_AUTHENTICATE_MESSAGE;
    let expected = LOCAL_USER_NAME;
    let mut context = Ntlm::new();
    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(expected.as_ref(), context.identity.as_ref().unwrap().user.as_bytes_le());
}

#[test]
fn read_authenticate_domain_logon_correct_reads_mic() {
    let buffer = DOMAIN_AUTHENTICATE_MESSAGE;
    let expected = DOMAIN_MIC;
    let mut context = Ntlm::new();
    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(
        expected.as_ref(),
        context.authenticate_message.unwrap().mic.unwrap().value.as_ref()
    );
}

#[test]
fn read_authenticate_domain_logon_correct_reads_user_name() {
    let buffer = DOMAIN_AUTHENTICATE_MESSAGE;
    let expected = DOMAIN_USER_NAME;
    let mut context = Ntlm::new();
    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(expected.as_ref(), context.identity.as_ref().unwrap().user.as_bytes_le());
}

#[test]
fn read_authenticate_domain_logon_correct_reads_domain_name() {
    let buffer = DOMAIN_AUTHENTICATE_MESSAGE;
    let expected = DOMAIN_DOMAIN_NAME;
    let mut context = Ntlm::new();
    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    read_authenticate(&mut context, buffer.as_ref()).unwrap();

    assert_eq!(
        expected.as_ref(),
        context.identity.as_ref().unwrap().domain.as_bytes_le()
    );
}

#[test]
fn read_authenticate_fails_on_incorrect_state() {
    let buffer = DOMAIN_AUTHENTICATE_MESSAGE;
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Completion;

    assert!(read_authenticate(&mut context, buffer.as_ref()).is_err());
}

#[test]
fn read_authenticate_fails_with_incorrect_encrypted_key_size() {
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    let mut buffer = DOMAIN_AUTHENTICATE_MESSAGE.to_vec();
    let session_key_size_u8: u8 = SESSION_KEY_SIZE
        .try_into()
        .expect("SESSION_KEY_SIZE should fit into u8");
    buffer[AUTHENTICATE_ENCRYPTED_KEY_START..AUTHENTICATE_ENCRYPTED_KEY_START + 4]
        .clone_from_slice([session_key_size_u8 - 1, 0x00, session_key_size_u8 - 1, 0x00].as_ref());
    buffer.pop();

    assert!(read_authenticate(&mut context, buffer.as_slice()).is_err());
}

#[test]
fn read_authenticate_fails_without_key_exchange_flag() {
    let mut context = Ntlm::new();

    context.negotiate_message = Some(NegotiateMessage::new(Vec::new()));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.state = NtlmState::Authenticate;

    let mut buffer = DOMAIN_AUTHENTICATE_MESSAGE.to_vec();
    buffer[AUTHENTICATE_FLAGS_START..AUTHENTICATE_FLAGS_START + NEGOTIATE_FLAGS_SIZE]
        .clone_from_slice([0x35, 0xb2, 0x88, 0xa0].as_ref());

    assert!(read_authenticate(&mut context, buffer.as_slice()).is_err());
}

#[test]
fn complete_authenticate_fails_on_incorrect_state() {
    let mut context = Ntlm::new();

    context.state = NtlmState::Authenticate;

    assert!(complete_authenticate(&mut context).is_err());
}

#[test]
fn complete_authenticate_does_not_fail_on_correct_mic() {
    let mut context = Ntlm::new();

    context.identity = Some(TEST_CREDENTIALS.clone());
    context.allowed_identities = Some(vec![TEST_CREDENTIALS.clone()]);
    context.flags = NegotiateFlags::NTLM_SSP_NEGOTIATE_KEY_EXCH;
    context.state = NtlmState::Completion;
    context.negotiate_message = Some(NegotiateMessage::new(vec![0x01, 0x02, 0x03]));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.authenticate_message = Some(AuthenticateMessage::new(
        DOMAIN_AUTHENTICATE_MESSAGE.to_vec(),
        Some(Mic::new(
            [
                0xcf, 0x40, 0x63, 0x95, 0xcf, 0xe2, 0x50, 0x4d, 0xbb, 0x1f, 0x7b, 0x3e, 0x7, 0xd4, 0xb6, 0x49,
            ],
            64,
        )),
        client_blob(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        nt_proof_for_zeroed_challenge(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        Some(DOMAIN_ENCRYPTED_SESSION_KEY),
    ));

    complete_authenticate(&mut context).unwrap();
}

#[test]
fn complete_authenticate_fails_on_incorrect_challenge_message() {
    let mut context = Ntlm::new();

    context.identity = Some(TEST_CREDENTIALS.clone());
    context.allowed_identities = Some(vec![TEST_CREDENTIALS.clone()]);
    context.flags = NegotiateFlags::NTLM_SSP_NEGOTIATE_KEY_EXCH;
    context.state = NtlmState::Completion;
    context.negotiate_message = Some(NegotiateMessage::new(vec![0x01, 0x02, 0x03]));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x05, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.authenticate_message = Some(AuthenticateMessage::new(
        DOMAIN_AUTHENTICATE_MESSAGE.to_vec(),
        Some(Mic::new(
            [
                0xcf, 0x40, 0x63, 0x95, 0xcf, 0xe2, 0x50, 0x4d, 0xbb, 0x1f, 0x7b, 0x3e, 0x7, 0xd4, 0xb6, 0x49,
            ],
            64,
        )),
        client_blob(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        nt_proof_for_zeroed_challenge(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        Some(DOMAIN_ENCRYPTED_SESSION_KEY),
    ));

    assert!(complete_authenticate(&mut context).is_err());
}

#[test]
fn complete_authenticate_succeeds_with_correct_candidate_among_multiple() {
    let mut context = Ntlm::new();

    let wrong_creds = AuthIdentityBuffers::new(
        TEST_CREDENTIALS.user.clone(),
        TEST_CREDENTIALS.domain.clone(),
        "WrongPassword".into(),
    );

    context.identity = Some(TEST_CREDENTIALS.clone());
    context.allowed_identities = Some(vec![wrong_creds, TEST_CREDENTIALS.clone()]);
    context.flags = NegotiateFlags::NTLM_SSP_NEGOTIATE_KEY_EXCH;
    context.state = NtlmState::Completion;
    context.negotiate_message = Some(NegotiateMessage::new(vec![0x01, 0x02, 0x03]));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.authenticate_message = Some(AuthenticateMessage::new(
        DOMAIN_AUTHENTICATE_MESSAGE.to_vec(),
        Some(Mic::new(
            [
                0xcf, 0x40, 0x63, 0x95, 0xcf, 0xe2, 0x50, 0x4d, 0xbb, 0x1f, 0x7b, 0x3e, 0x7, 0xd4, 0xb6, 0x49,
            ],
            64,
        )),
        client_blob(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        nt_proof_for_zeroed_challenge(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        Some(DOMAIN_ENCRYPTED_SESSION_KEY),
    ));

    complete_authenticate(&mut context).unwrap();
}

#[test]
fn complete_authenticate_fails_when_no_candidate_matches() {
    let mut context = Ntlm::new();

    let wrong_creds_1 = AuthIdentityBuffers::new(
        TEST_CREDENTIALS.user.clone(),
        TEST_CREDENTIALS.domain.clone(),
        "Wrong1".into(),
    );
    let wrong_creds_2 = AuthIdentityBuffers::new(
        TEST_CREDENTIALS.user.clone(),
        TEST_CREDENTIALS.domain.clone(),
        "Wrong2".into(),
    );

    context.identity = Some(TEST_CREDENTIALS.clone());
    context.allowed_identities = Some(vec![wrong_creds_1, wrong_creds_2]);
    context.flags = NegotiateFlags::NTLM_SSP_NEGOTIATE_KEY_EXCH;
    context.state = NtlmState::Completion;
    context.negotiate_message = Some(NegotiateMessage::new(vec![0x01, 0x02, 0x03]));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        [0x00; CHALLENGE_SIZE],
        0,
    ));
    context.authenticate_message = Some(AuthenticateMessage::new(
        DOMAIN_AUTHENTICATE_MESSAGE.to_vec(),
        Some(Mic::new(
            [
                0xcf, 0x40, 0x63, 0x95, 0xcf, 0xe2, 0x50, 0x4d, 0xbb, 0x1f, 0x7b, 0x3e, 0x7, 0xd4, 0xb6, 0x49,
            ],
            64,
        )),
        client_blob(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        nt_proof_for_zeroed_challenge(&DOMAIN_TARGET_INFO, &DOMAIN_CLIENT_CHALLENGE),
        Some(DOMAIN_ENCRYPTED_SESSION_KEY),
    ));

    let err = complete_authenticate(&mut context).unwrap_err();
    assert_eq!(err.error_type, ErrorKind::LogonDenied);
}

/// Server challenge from [MS-NLMP 4.2.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/7fc694c9-397a-446a-bd80-4635000f2c0f).
const SPEC_SERVER_CHALLENGE: [u8; CHALLENGE_SIZE] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const SPEC_CLIENT_CHALLENGE: [u8; CHALLENGE_SIZE] = [0xaa; CHALLENGE_SIZE];
/// `AvPairs` of the NTLMv2 client blob: `NbDomainName` "Domain", `NbComputerName` "Server", the terminator, and the 4 reserved bytes after it.
const SPEC_TARGET_INFO: [u8; 40] = [
    0x02, 0x00, 0x0c, 0x00, 0x44, 0x00, 0x6f, 0x00, 0x6d, 0x00, 0x61, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x01, 0x00, 0x0c,
    0x00, 0x53, 0x00, 0x65, 0x00, 0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00,
];
/// `NTProofStr` for `User`/`Domain`/`Password` over the values above, with a zero timestamp.
const SPEC_NT_PROOF: [u8; HASH_SIZE] = [
    0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c,
];

/// Builds a server context that has received an authenticate message without a MIC.
fn context_with_micless_authenticate(nt_proof: [u8; HASH_SIZE]) -> Ntlm {
    let mut context = Ntlm::new();

    context.identity = Some(TEST_CREDENTIALS.clone());
    context.allowed_identities = Some(vec![TEST_CREDENTIALS.clone()]);
    context.state = NtlmState::Completion;
    context.negotiate_message = Some(NegotiateMessage::new(vec![0x01, 0x02, 0x03]));
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        SPEC_SERVER_CHALLENGE,
        0,
    ));
    context.authenticate_message = Some(AuthenticateMessage::new(
        vec![0x07, 0x08, 0x09],
        None,
        client_blob(&SPEC_TARGET_INFO, &SPEC_CLIENT_CHALLENGE),
        nt_proof,
        None,
    ));

    context
}

// oracle: spec MS-NLMP §4.2.4.1.3 (NTProofStr)
#[test]
fn complete_authenticate_accepts_correct_nt_proof_without_mic() {
    let mut context = context_with_micless_authenticate(SPEC_NT_PROOF);

    complete_authenticate(&mut context).unwrap();

    assert_eq!(context.state, NtlmState::Final);
}

// oracle: regression Devolutions/sspi-rs#172
#[test]
fn complete_authenticate_rejects_wrong_nt_proof_without_mic() {
    // Without a MIC nothing but the NT proof ties the exchange to the password.
    let mut context = context_with_micless_authenticate([0x00; HASH_SIZE]);

    let err = complete_authenticate(&mut context).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::LogonDenied);
    assert_ne!(context.state, NtlmState::Final);
}

// oracle: regression Devolutions/sspi-rs#172
#[test]
fn complete_authenticate_rejects_nt_proof_computed_with_other_password_without_mic() {
    let mut context = context_with_micless_authenticate(SPEC_NT_PROOF);
    context.allowed_identities = Some(vec![AuthIdentityBuffers::new(
        TEST_CREDENTIALS.user.clone(),
        TEST_CREDENTIALS.domain.clone(),
        "WrongPassword".into(),
    )]);

    let err = complete_authenticate(&mut context).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::LogonDenied);
}

// oracle: spec MS-NLMP §4.2.4.1.3 (NTProofStr), whose client blob carries a zero Time
#[test]
fn complete_authenticate_accepts_client_blob_timestamp_that_differs_from_challenge_timestamp() {
    let mut context = context_with_micless_authenticate(SPEC_NT_PROOF);
    context.challenge_message = Some(ChallengeMessage::new(
        vec![0x04, 0x05, 0x06],
        Vec::new(),
        SPEC_SERVER_CHALLENGE,
        133_476_322_467_244_370,
    ));

    complete_authenticate(&mut context).unwrap();

    assert_eq!(context.state, NtlmState::Final);
}

// oracle: spec MS-NLMP §3.3.2 (NTProofStr is computed over temp, which includes the client blob Time)
#[test]
fn complete_authenticate_rejects_altered_client_blob_timestamp() {
    let mut context = context_with_micless_authenticate(SPEC_NT_PROOF);
    // Time is at 8, after the versions and the first two reserved fields.
    context.authenticate_message.as_mut().unwrap().client_blob[8] = 1;

    let err = complete_authenticate(&mut context).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::LogonDenied);
}

/// Runs a real client through the NEGOTIATE and CHALLENGE messages.
/// Returns the server context waiting for the AUTHENTICATE message and the client's AUTHENTICATE message.
fn server_context_and_authenticate_token_from_client() -> (Ntlm, Vec<u8>) {
    server_context_and_authenticate_token_from_client_with(&[])
}

/// Does the same with a server that also puts `extra_av_pairs` before its own.
fn server_context_and_authenticate_token_from_client_with(extra_av_pairs: &[u8]) -> (Ntlm, Vec<u8>) {
    use crate::ntlm::messages::client::{read_challenge, write_authenticate, write_negotiate};

    let mut client = Ntlm::new();
    let mut server = Ntlm::new();
    server.identity = Some(TEST_CREDENTIALS.clone());
    server.allowed_identities = Some(vec![TEST_CREDENTIALS.clone()]);

    client.state = NtlmState::Negotiate;
    server.state = NtlmState::Negotiate;

    let mut negotiate = Vec::new();
    write_negotiate(&mut client, &mut negotiate).unwrap();
    read_negotiate(&mut server, negotiate.as_slice()).unwrap();

    let mut challenge = Vec::new();
    write_challenge(&mut server, &mut challenge).unwrap();
    if !extra_av_pairs.is_empty() {
        // The TargetInfoFields of CHALLENGE_MESSAGE are at 40: length, maximum length and offset.
        let length = usize::from(u16::from_le_bytes([challenge[40], challenge[41]]));
        let offset = usize::try_from(u32::from_le_bytes(challenge[44..48].try_into().unwrap())).unwrap();
        let target_info = [extra_av_pairs, &challenge[offset..offset + length]].concat();
        let new_length = u16::try_from(target_info.len()).unwrap().to_le_bytes();
        let new_offset = u32::try_from(challenge.len()).unwrap().to_le_bytes();
        challenge[40..42].copy_from_slice(&new_length);
        challenge[42..44].copy_from_slice(&new_length);
        challenge[44..48].copy_from_slice(&new_offset);
        challenge.extend_from_slice(&target_info);
        server.challenge_message.as_mut().unwrap().message = challenge.clone();
    }
    read_challenge(&mut client, challenge.as_slice()).unwrap();

    let mut authenticate = Vec::new();
    write_authenticate(&mut client, &TEST_CREDENTIALS, &mut authenticate).unwrap();

    (server, authenticate)
}

// Connects the crate's own client to its own server, so symmetric bugs on both sides would pass.
// oracle: mutant the server rejects, or fails to verify, a MIC that a real client produced
#[test]
fn read_authenticate_accepts_message_with_mic_from_client() {
    let (mut server, authenticate) = server_context_and_authenticate_token_from_client();

    read_authenticate(&mut server, authenticate.as_slice()).unwrap();
    complete_authenticate(&mut server).unwrap();

    assert_eq!(server.state, NtlmState::Final);
}

// A man-in-the-middle must not be able to drop the MIC by clearing a flag that the MIC itself protects.
// oracle: spec MS-NLMP §3.2.5.1.2 (the MIC must be checked when MsvAvFlags announces it)
#[test]
fn authentication_fails_when_target_info_flag_is_cleared_in_authenticate_message() {
    let (mut server, mut authenticate) = server_context_and_authenticate_token_from_client();

    let flags_range = AUTHENTICATE_FLAGS_START..AUTHENTICATE_FLAGS_START + NEGOTIATE_FLAGS_SIZE;
    let flags = u32::from_le_bytes(authenticate[flags_range.clone()].try_into().unwrap());
    assert_ne!(flags & NegotiateFlags::NTLM_SSP_NEGOTIATE_TARGET_INFO.bits(), 0);
    let flags = flags & !NegotiateFlags::NTLM_SSP_NEGOTIATE_TARGET_INFO.bits();
    authenticate[flags_range].copy_from_slice(&flags.to_le_bytes());

    read_authenticate(&mut server, authenticate.as_slice()).unwrap();
    let err = complete_authenticate(&mut server).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::LogonDenied);
    assert_ne!(server.state, NtlmState::Final);
}

#[test]
fn authentication_succeeds_when_the_challenge_has_more_pairs_than_usual() {
    #[rustfmt::skip]
    let extra_av_pairs = [
        0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, // MsvAvFlags
        0x77, 0x00, 0x01, 0x00, 0xff, // not defined
    ];
    let (mut server, authenticate) = server_context_and_authenticate_token_from_client_with(&extra_av_pairs);

    read_authenticate(&mut server, authenticate.as_slice()).unwrap();
    assert!(server.authenticate_message.as_ref().unwrap().mic.is_some());
    complete_authenticate(&mut server).unwrap();

    assert_eq!(server.state, NtlmState::Final);
}

#[test]
fn read_authenticate_fails_with_a_repeated_av_pair() {
    let (mut server, mut authenticate) = server_context_and_authenticate_token_from_client();

    // The four names of the test server, all empty.
    let names = [2, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0];
    let start = authenticate
        .windows(names.len())
        .position(|window| window == names)
        .unwrap();
    authenticate[start] = 1;

    let err = read_authenticate(&mut server, authenticate.as_slice()).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::InvalidToken);
}

/// Lets `alter` change the client blob in `authenticate`, then computes the proof and the MIC again, as a client that
/// sent this blob would.
fn authenticate_with_altered_blob(server: &Ntlm, authenticate: &mut [u8], alter: impl FnOnce(&mut [u8])) {
    // NtChallengeResponseFields are at 20: length, maximum length and offset.
    let length = usize::from(u16::from_le_bytes([authenticate[20], authenticate[21]]));
    let start = usize::try_from(u32::from_le_bytes(authenticate[24..28].try_into().unwrap())).unwrap();
    let blob = start + HASH_SIZE..start + length;
    alter(&mut authenticate[blob.clone()]);

    let challenge = server.challenge_message.as_ref().unwrap();
    let hash = compute_ntlm_v2_hash(&TEST_CREDENTIALS).unwrap();
    let old_key = compute_hmac_md5(&hash, &authenticate[start..start + HASH_SIZE]).unwrap();
    let (nt_proof, new_key) = compute_nt_proof(&challenge.server_challenge, &authenticate[blob], &hash).unwrap();
    authenticate[start..start + HASH_SIZE].copy_from_slice(&nt_proof);

    // EncryptedRandomSessionKeyFields are at 52.
    let key_start = usize::try_from(u32::from_le_bytes(authenticate[56..60].try_into().unwrap())).unwrap();
    let key = key_start..key_start + 16;
    let session_key = Rc4::new(&old_key).process(&authenticate[key.clone()]);
    authenticate[key].copy_from_slice(&Rc4::new(&new_key).process(&session_key));

    let mic = AUTHENTICATE_OFFSET;
    authenticate[mic..mic + MESSAGE_INTEGRITY_CHECK_SIZE].fill(0);
    let value = compute_message_integrity_check(
        &server.negotiate_message.as_ref().unwrap().message,
        &challenge.message,
        authenticate,
        &session_key,
    )
    .unwrap();
    authenticate[mic..mic + MESSAGE_INTEGRITY_CHECK_SIZE].copy_from_slice(&value);
}

// oracle: spec MS-NLMP §2.2.2.7 (the reserved fields MUST be ignored on receipt) and §3.3.2 (the proof covers them)
#[test]
fn authentication_succeeds_with_reserved_fields_that_are_not_zero() {
    for reserved in [2..4, 4..8, 24..28] {
        let (mut server, mut authenticate) = server_context_and_authenticate_token_from_client();
        authenticate_with_altered_blob(&server, &mut authenticate, |blob| blob[reserved].fill(0xa5));

        read_authenticate(&mut server, authenticate.as_slice()).unwrap();
        complete_authenticate(&mut server).unwrap();

        assert_eq!(server.state, NtlmState::Final);
    }
}

// oracle: spec MS-NLMP §3.3.2 (the proof covers every byte of the client blob)
#[test]
fn authentication_fails_when_a_reserved_field_is_altered() {
    let (mut server, mut authenticate) = server_context_and_authenticate_token_from_client();
    let start = usize::try_from(u32::from_le_bytes(authenticate[24..28].try_into().unwrap())).unwrap();
    authenticate[start + HASH_SIZE + 2] = 1;

    read_authenticate(&mut server, authenticate.as_slice()).unwrap();
    let err = complete_authenticate(&mut server).unwrap_err();

    assert_eq!(err.error_type, ErrorKind::LogonDenied);
}

/// Has a client that sends `hash` in `MsvAvChannelBindings` authenticate to a server that has channel bindings.
fn authenticate_with_channel_bindings_hash(hash: impl FnOnce([u8; HASH_SIZE]) -> [u8; HASH_SIZE]) -> crate::Result<()> {
    let bindings = ChannelBindings {
        initiator_addr_type: 0,
        initiator: Vec::new(),
        acceptor_addr_type: 0,
        acceptor: Vec::new(),
        application_data: b"tls-server-end-point:made-up".to_vec(),
    };
    let hash = hash(compute_md5_channel_bindings_hash(&bindings)?);
    let mut pair = vec![0x0a, 0x00, 0x10, 0x00];
    pair.extend_from_slice(&hash);

    let (mut server, mut authenticate) = server_context_and_authenticate_token_from_client();
    server.channel_bindings = Some(bindings);
    // The four empty names and the timestamp come first. The names give their place to a pair of the same length.
    let names = [2, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0];
    authenticate_with_altered_blob(&server, &mut authenticate, |blob| {
        assert_eq!(blob[28..44], names);
        // Without the 4 reserved bytes at the end: the pair is 4 bytes longer than the names.
        let end = blob.len();
        blob.copy_within(44..end - 4, 48);
        blob[28..48].copy_from_slice(&pair);
    });

    read_authenticate(&mut server, authenticate.as_slice())?;
    complete_authenticate(&mut server)?;

    Ok(())
}

// oracle: spec MS-NLMP §2.2.2.1 (an all-zero hash indicates the absence of channel bindings)
#[test]
fn zero_channel_bindings_hash_means_that_there_are_none() {
    authenticate_with_channel_bindings_hash(|_| [0; HASH_SIZE]).unwrap();
}

#[test]
fn channel_bindings_hash_is_compared_with_that_of_the_server() {
    authenticate_with_channel_bindings_hash(|hash| hash).unwrap();

    let err = authenticate_with_channel_bindings_hash(|mut hash| {
        hash[15] ^= 1;
        hash
    })
    .unwrap_err();
    assert_eq!(err.error_type, ErrorKind::BadBindings);
}
