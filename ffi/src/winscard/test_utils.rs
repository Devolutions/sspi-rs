//! Helpers shared by the WinSCard export tests.
//!
//! The emulated PIV smart card compresses its certificate with the C zlib library, which Miri cannot run.
//! The tests use a minimal in-memory smart card instead, so they can run under Miri to detect leaks and
//! out-of-bounds accesses in the exported functions.

use std::borrow::Cow;

use ffi_types::winscard::ScardContext;
use uuid::Uuid;
use winscard::winscard::{
    AttributeId, ControlCode, DeviceTypeId, Icon, Protocol, ProviderId, ReaderAction, ReaderState, ScardConnectData,
    ShareMode, State, Status, TransmitOutData, WinScard, WinScardContext,
};
use winscard::{Error, ErrorKind, WinScardResult};

use crate::winscard::scard_handle::{WinScardContextHandle, register_context};

/// Name of the only reader of the test smart card context.
pub(super) const READER_NAME: &str = "Reader 0";
/// Name of the only card type known to the test smart card context.
pub(super) const CARD_NAME: &str = "Test Card";
/// ATR of the test smart card.
pub(super) const ATR: [u8; 3] = [0x3B, 0x00, 0x00];
/// Cryptographic service provider of [CARD_NAME], returned without a terminator.
pub(super) const CSP_NAME: &str = "Test CSP";
/// Card module of [CARD_NAME], returned with a terminator.
pub(super) const CARD_MODULE_NAME: &str = "test.dll\0";

/// Establishes a smart card context the way `SCardEstablishContext` does, but backed by [TestContext].
///
/// Release the returned context with `SCardReleaseContext`.
pub(super) fn establish_test_context() -> ScardContext {
    register_context(WinScardContextHandle::with_scard_context(Box::new(TestContext))).expect("context registration")
}

fn unsupported<T>() -> WinScardResult<T> {
    Err(Error::new(
        ErrorKind::UnsupportedFeature,
        "not supported by the test smart card",
    ))
}

/// Smart card context with one reader holding a [TestCard].
///
/// It reports the preferred protocols as the active one, so a test can observe which ones it received.
#[derive(Debug)]
struct TestContext;

impl WinScardContext for TestContext {
    fn connect(
        &self,
        _reader_name: &str,
        _share_mode: ShareMode,
        protocol: Option<Protocol>,
    ) -> WinScardResult<ScardConnectData> {
        Ok(ScardConnectData {
            handle: Box::new(TestCard),
            protocol: protocol.unwrap_or_default(),
        })
    }

    fn list_readers(&self) -> WinScardResult<Vec<Cow<'_, str>>> {
        Ok(vec![Cow::Borrowed(READER_NAME)])
    }

    fn list_cards(
        &self,
        _atr: Option<&[u8]>,
        _required_interfaces: Option<&[Uuid]>,
    ) -> WinScardResult<Vec<Cow<'_, str>>> {
        Ok(vec![Cow::Borrowed(CARD_NAME)])
    }

    fn device_type_id(&self, _reader_name: &str) -> WinScardResult<DeviceTypeId> {
        unsupported()
    }

    fn reader_icon(&self, _reader_name: &str) -> WinScardResult<Icon<'_>> {
        unsupported()
    }

    fn is_valid(&self) -> bool {
        true
    }

    fn read_cache(&self, _card_id: Uuid, _freshness_counter: u32, _key: &str) -> WinScardResult<Cow<'_, [u8]>> {
        unsupported()
    }

    fn write_cache(
        &mut self,
        _card_id: Uuid,
        _freshness_counter: u32,
        _key: String,
        _value: Vec<u8>,
    ) -> WinScardResult<()> {
        unsupported()
    }

    fn list_reader_groups(&self) -> WinScardResult<Vec<Cow<'_, str>>> {
        unsupported()
    }

    fn cancel(&mut self) -> WinScardResult<()> {
        unsupported()
    }

    fn get_status_change(&mut self, _timeout: u32, _reader_states: &mut [ReaderState<'_>]) -> WinScardResult<()> {
        unsupported()
    }

    fn get_card_type_provider_name(&self, _card_name: &str, provider_id: ProviderId) -> WinScardResult<Cow<'_, str>> {
        match provider_id {
            ProviderId::Csp => Ok(CSP_NAME.into()),
            // Some providers include the terminator in the name.
            ProviderId::CardModule => Ok(CARD_MODULE_NAME.into()),
            ProviderId::Primary | ProviderId::Ksp => unsupported(),
        }
    }
}

/// Smart card that reports [READER_NAME] and [ATR] in its status.
///
/// Reconnecting reports the preferred protocols as the active one, so a test can observe which ones it received.
#[derive(Debug)]
struct TestCard;

impl WinScard for TestCard {
    fn status(&self) -> WinScardResult<Status<'_>> {
        Ok(Status {
            readers: vec![Cow::Borrowed(READER_NAME)],
            state: State::Specific,
            protocol: Protocol::T1,
            atr: ATR.to_vec().into(),
        })
    }

    fn control(&mut self, _code: ControlCode, _input: &[u8]) -> WinScardResult<()> {
        unsupported()
    }

    fn control_with_output(&mut self, _code: ControlCode, _input: &[u8], _output: &mut [u8]) -> WinScardResult<usize> {
        unsupported()
    }

    fn transmit(&mut self, _input_apdu: &[u8]) -> WinScardResult<TransmitOutData> {
        unsupported()
    }

    fn begin_transaction(&mut self) -> WinScardResult<()> {
        unsupported()
    }

    fn end_transaction(&mut self, _disposition: ReaderAction) -> WinScardResult<()> {
        unsupported()
    }

    fn reconnect(
        &mut self,
        _share_mode: ShareMode,
        preferred_protocol: Option<Protocol>,
        _initialization: ReaderAction,
    ) -> WinScardResult<Protocol> {
        Ok(preferred_protocol.unwrap_or_default())
    }

    fn get_attribute(&self, _attribute_id: AttributeId) -> WinScardResult<Cow<'_, [u8]>> {
        unsupported()
    }

    fn set_attribute(&mut self, _attribute_id: AttributeId, _attribute_data: &[u8]) -> WinScardResult<()> {
        unsupported()
    }

    fn disconnect(&mut self, _disposition: ReaderAction) -> WinScardResult<()> {
        Ok(())
    }
}
