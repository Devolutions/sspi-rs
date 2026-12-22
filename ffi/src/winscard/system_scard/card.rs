use std::borrow::Cow;
use std::fmt;
use std::ptr::{null, null_mut};

#[cfg(target_os = "windows")]
use ffi_types::winscard::functions::SCardApiFunctionTable;
#[cfg(target_os = "windows")]
use ffi_types::winscard::{ScardContext, ScardHandle};
use num_traits::ToPrimitive;
use winscard::winscard::{
    AttributeId, ControlCode, Protocol, ReaderAction, ShareMode, Status, TransmitOutData, WinScard,
};
use winscard::{Error, ErrorKind, WinScardResult};

use super::parse_multi_string_owned;
#[cfg(not(target_os = "windows"))]
use crate::winscard::pcsc_lite::functions::PcscLiteApiFunctionTable;
#[cfg(not(target_os = "windows"))]
use crate::winscard::pcsc_lite::{ScardContext, ScardHandle};
use crate::winscard::scard_context::MAX_ATR_LEN;

/// Represents a state of the current `SystemScard`.
#[derive(Copy, Clone, Debug)]
enum HandleState {
    /// The card is not connected or has been disconnected.
    Disconnected,
    /// The card is connected and ready to use.
    Connected(ScardHandle),
}

/// Converts the [ControlCode] into the value expected by the underlying smart card API.
#[cfg(target_os = "windows")]
fn native_control_code(code: ControlCode) -> u32 {
    code
}

/// Converts the [ControlCode] into the value expected by the underlying smart card API.
///
/// See [`crate::winscard::pcsc_lite::win_scard_ctl_code_to_pcsc_lite`].
#[cfg(not(target_os = "windows"))]
fn native_control_code(code: ControlCode) -> crate::winscard::pcsc_lite::Dword {
    // `Dword` is `u32` on macOS and `c_ulong` elsewhere.
    #[allow(clippy::useless_conversion)]
    crate::winscard::pcsc_lite::win_scard_ctl_code_to_pcsc_lite(code).into()
}

/// Converts the preferred protocols into the value expected by the underlying smart card API.
#[cfg(target_os = "windows")]
pub(super) fn native_protocols(_share_mode: ShareMode, protocols: Option<Protocol>) -> u32 {
    protocols.unwrap_or_default().bits()
}

/// Converts the preferred protocols into the value expected by the underlying smart card API.
///
/// See [`crate::winscard::pcsc_lite::win_scard_protocols_to_pcsc_lite`].
#[cfg(not(target_os = "windows"))]
pub(super) fn native_protocols(
    share_mode: ShareMode,
    protocols: Option<Protocol>,
) -> crate::winscard::pcsc_lite::Dword {
    crate::winscard::pcsc_lite::win_scard_protocols_to_pcsc_lite(share_mode, protocols.unwrap_or_default())
}

/// Converts the protocol reported by the underlying smart card API into the [Protocol].
#[cfg(target_os = "windows")]
pub(super) fn protocol_from_native(protocol: u32) -> WinScardResult<Protocol> {
    Protocol::from_bits(protocol).ok_or_else(|| {
        Error::new(
            ErrorKind::InternalError,
            format!("unknown WinSCard protocol: {protocol:#x}"),
        )
    })
}

/// Converts the protocol reported by the underlying smart card API into the [Protocol].
///
/// See [`crate::winscard::pcsc_lite::pcsc_lite_protocol_to_win_scard`].
#[cfg(not(target_os = "windows"))]
pub(super) fn protocol_from_native(protocol: crate::winscard::pcsc_lite::Dword) -> WinScardResult<Protocol> {
    crate::winscard::pcsc_lite::pcsc_lite_protocol_to_win_scard(protocol)
}

/// Returns a pointer to the `SCardControl` input buffer.
///
/// An empty slice has a dangling pointer, so a null pointer is returned instead. Both `WinSCard`
/// and `pcsc-lite` allow `pbSendBuffer` to be null when `cbSendLength` is 0.
fn control_input_ptr(input: &[u8]) -> *const core::ffi::c_void {
    if input.is_empty() {
        null()
    } else {
        input.as_ptr().cast()
    }
}

/// Represents a system-provided smart card.
///
/// _Hint:_ It's **always better** to explicitly disconnect the card using the [SystemScard::disconnect] method.
/// Otherwise, the card will be disconnected automatically on the drop. But in such a case,
/// the user is unable to pass the custom `dwDisposition` parameter in `SCardDisconnect` function.
pub struct SystemScard {
    h_card: HandleState,
    h_card_context: ScardContext,
    active_protocol: Protocol,

    #[cfg(target_os = "windows")]
    api: SCardApiFunctionTable,
    #[cfg(not(target_os = "windows"))]
    api: PcscLiteApiFunctionTable,
}

impl SystemScard {
    /// Creates a new instance of the [SystemScard].
    ///
    /// _Note._ `h_card` and `h_card_context` parameters (handles) must be initialized using
    /// the corresponding methods. `api` is the function table of the library that issued them.
    pub fn new(
        h_card: ScardHandle,
        active_protocol: Protocol,
        h_card_context: ScardContext,
        #[cfg(target_os = "windows")] api: SCardApiFunctionTable,
        #[cfg(not(target_os = "windows"))] api: PcscLiteApiFunctionTable,
    ) -> WinScardResult<Self> {
        if h_card == 0 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "scard handle can not be a zero",
            ));
        }

        if h_card_context == 0 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "scard context handle can not be a zero",
            ));
        }

        Ok(Self {
            h_card: HandleState::Connected(h_card),
            h_card_context,
            active_protocol,
            api,
        })
    }

    fn h_card(&self) -> WinScardResult<ScardHandle> {
        if let HandleState::Connected(handle) = self.h_card {
            Ok(handle)
        } else {
            Err(Error::new(
                ErrorKind::InvalidHandle,
                "smart card is not connected or has been disconnected",
            ))
        }
    }
}

impl Drop for SystemScard {
    fn drop(&mut self) {
        if let HandleState::Connected(handle) = self.h_card
            && let Err(err) = try_execute!(
                // SAFETY: `handle` is valid.
                unsafe { (self.api.SCardDisconnect)(handle, 0) }
            )
        {
            error!(?err, "Failed to disconnect the card");
        }
    }
}

impl fmt::Debug for SystemScard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemScard")
            .field("h_card", &self.h_card)
            .field("h_card_context", &self.h_card_context)
            .finish()
    }
}

impl WinScard for SystemScard {
    #[instrument(ret)]
    fn status(&self) -> WinScardResult<Status<'_>> {
        // macOS PC/SC framework doesn't support `SCARD_AUTOALLOCATE` option, so we use preallocated buffer for reader name.
        let mut reader_name = vec![0; 1024];
        let mut reader_name_len = 1024;

        let mut state = 0;
        let mut protocol = 0;
        // https://learn.microsoft.com/en-us/windows/win32/api/winscard/nf-winscard-scardstatusw
        //
        // Microsoft describes `pbAtr` as a 32-byte buffer, but an ATR can be one byte longer.
        // pcsc-lite and the macOS PC/SC framework fail the whole call when the buffer is too small.
        let mut atr = [0; MAX_ATR_LEN];
        let mut atr_len = MAX_ATR_LEN.try_into()?;

        #[cfg(not(target_os = "windows"))]
        {
            // https://pcsclite.apdu.fr/api/group__API.html#gae49c3c894ad7ac12a5b896bde70d0382
            try_execute!(
                // SAFETY:
                // - `h_card` is set by a previous call to `SCardConnectA`.
                // - `reader_name.as_mut_ptr()` is a valid pointer to a locally allocated `Vec` with size `reader_name_len`.
                // - `&mut reader_name_len` is a valid length for the `reader_name` buffer.
                // - `&mut state` is a properly-aligned, writable pointer to a local variable.
                // - `&mut protocol` is a properly-aligned, writable pointer to a local variable.
                // - `atr.as_mut_ptr()` is a valid pointer to a local array with size `atr_len`.
                // - `&mut atr_len` is a properly-aligned, both readable and writable pointer to a local variable.
                unsafe {
                    (self.api.SCardStatus)(
                        self.h_card()?,
                        reader_name.as_mut_ptr(),
                        &mut reader_name_len,
                        &mut state,
                        &mut protocol,
                        atr.as_mut_ptr(),
                        &mut atr_len,
                    )
                },
                "SCardStatus failed"
            )?;
        }
        #[cfg(target_os = "windows")]
        {
            // https://learn.microsoft.com/en-us/windows/win32/api/winscard/nf-winscard-scardstatusa
            try_execute!(
                // SAFETY:
                // - `h_card` is set by a previous call to `SCardConnectA`.
                // - `reader_name.as_mut_ptr()` is a valid pointer to a locally allocated `Vec` with size `reader_name_len`.
                // - `&mut reader_name_len` is a valid length for the `reader_name` buffer.
                // - `&mut state` is a properly-aligned, writable pointer to a local variable.
                // - `&mut protocol` is a properly-aligned, writable pointer to a local variable.
                // - `atr.as_mut_ptr()` is a valid pointer to a local array with size `atr_len`.
                // - `&mut atr_len` is a properly-aligned, both readable and writable pointer to a local variable.
                unsafe {
                    (self.api.SCardStatusA)(
                        self.h_card()?,
                        reader_name.as_mut_ptr(),
                        &mut reader_name_len,
                        &mut state,
                        &mut protocol,
                        atr.as_mut_ptr(),
                        &mut atr_len,
                    )
                },
                "SCardStatusA failed"
            )?;
        }

        let Some(multi_string_buffer) = reader_name.get(0..reader_name_len.try_into()?) else {
            return Err(Error::new(
                ErrorKind::InternalError,
                "reader name length returned by SCardStatus is out of bounds",
            ));
        };

        let readers = if let Ok(readers) = parse_multi_string_owned(multi_string_buffer) {
            readers
        } else {
            return Err(Error::new(
                ErrorKind::InternalError,
                "returned reader is not valid UTF-8",
            ));
        };

        let Some(atr) = atr.get(0..atr_len.try_into()?) else {
            return Err(Error::new(
                ErrorKind::InternalError,
                "ATR length returned by SCardStatus is out of bounds",
            ));
        };

        let protocol = protocol_from_native(protocol)?;
        let status = Status {
            readers,
            #[cfg(not(target_os = "windows"))]
            state: crate::winscard::pcsc_lite::pcsc_lite_state_to_win_scard(state, protocol),
            #[cfg(target_os = "windows")]
            state: state.try_into()?,
            protocol,
            atr: atr.to_vec().into(),
        };

        Ok(status)
    }

    // TODO: Question: Shouldn't this method be unsafe?
    // What if the `code` will be corresponding to operation with output and
    // user will use this method instead of `control_with_output`? Then safety conditions will be violated.
    fn control(&mut self, code: ControlCode, input: &[u8]) -> WinScardResult<()> {
        let control_code = native_control_code(code);
        let input_ptr = control_input_ptr(input);
        // pcsc-lite dereferences `lpBytesReturned` unconditionally.
        let mut bytes_returned = 0;

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `input_ptr` is null or a valid, readable pointer to a slice of `input.len()` bytes.
            // - `lpOutBuffer` can be null.
            // - `cbOutBufferSize` is 0 because `lpOutBuffer` is null.
            // - `&mut bytes_returned` is a properly-aligned, writable pointer to a local variable.
            unsafe {
                (self.api.SCardControl)(
                    self.h_card()?,
                    control_code,
                    input_ptr,
                    input.len().try_into()?,
                    null_mut(),
                    0,
                    &mut bytes_returned,
                )
            },
            "SCardControl failed"
        )?;

        Ok(())
    }

    fn control_with_output(&mut self, code: ControlCode, input: &[u8], output: &mut [u8]) -> WinScardResult<usize> {
        let control_code = native_control_code(code);
        let input_ptr = control_input_ptr(input);
        let mut receive_len = 0;
        let output_buf_len = output.len().try_into()?;

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `input_ptr` is null or a valid, readable pointer to a slice of `input.len()` bytes.
            // - `output` is a properly-aligned, writable pointer to a valid slice with size of `output_buf_len`.
            // - `output_buf_len` is valid length for `output` buffer.
            // - `&mut receive_len` is a properly-aligned, writable pointer to a local variable.
            unsafe {
                (self.api.SCardControl)(
                    self.h_card()?,
                    control_code,
                    input_ptr,
                    input.len().try_into()?,
                    output.as_mut_ptr().cast(),
                    output_buf_len,
                    &mut receive_len,
                )
            },
            "SCardControl failed"
        )?;

        Ok(receive_len.try_into()?)
    }

    fn transmit(&mut self, input_apdu: &[u8]) -> WinScardResult<TransmitOutData> {
        // The SCardTransmit function doesn't support SCARD_AUTOALLOCATE attribute. So, we need to allocate
        // the buffer for the output APDU by ourselves.
        // The `msclmd.dll` has `I_ClmdCmdExtendedTransmit` and `I_ClmdCmdShortTransmit` functions.
        // The first one uses 65538-bytes long buffer for output APDU, and the second one uses 258-bytes long buffer.
        // We decided to always use the larger one.
        const OUT_APDU_BUF_LEN: usize = 65538;

        let mut output_apdu_len = OUT_APDU_BUF_LEN.try_into()?;
        let mut output_apdu = [0; OUT_APDU_BUF_LEN];

        let send_pci = match self.active_protocol {
            Protocol::T0 => self.api.g_rgSCardT0Pci,
            Protocol::T1 => self.api.g_rgSCardT1Pci,
            Protocol::Raw => self.api.g_rgSCardRawPci,
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!(
                        "failed to extract container name: smart card selected invalid ({:?}) connection protocol",
                        self.active_protocol
                    ),
                ));
            }
        };

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `poi_send_pci` is a properly-aligned, readable pointer to the `ScardIoRequest` structure.
            // - `input_apdu.as_ptr()` is a properly-aligned, readable pointer to a slice.
            // - `input_apdu.len()` is a valid size for `input_apdu` buffer.
            // - `pioRecvPci` can be null.
            // - `output_apdu.as_mut_ptr()` is a properly-aligned, writable pointer to a slice with a size of `output_apdu_len`.
            // - `&mut output_apdu_len` is a properly-aligned, writable pointer to a local variable.
            unsafe {
                (self.api.SCardTransmit)(
                    self.h_card()?,
                    send_pci,
                    input_apdu.as_ptr(),
                    input_apdu.len().try_into()?,
                    // https://pcsclite.apdu.fr/api/group__API.html#ga9a2d77242a271310269065e64633ab99
                    // https://learn.microsoft.com/en-us/windows/win32/api/winscard/nf-winscard-scardtransmit
                    //
                    // pioRecvPci: This parameter can be NULL if no PCI is returned.
                    null_mut(),
                    output_apdu.as_mut_ptr(),
                    &mut output_apdu_len,
                )
            },
            "SCardTransmit failed"
        )?;

        let Some(output_apdu) = output_apdu.get(0..output_apdu_len.try_into()?) else {
            return Err(Error::new(
                ErrorKind::InternalError,
                "output APDU length returned by SCardTransmit is out of bounds",
            ));
        };

        Ok(TransmitOutData {
            output_apdu: output_apdu.to_vec(),
            receive_pci: None,
        })
    }

    fn begin_transaction(&mut self) -> WinScardResult<()> {
        try_execute!(
            // SAFETY: `h_card` is set by a previous call to `SCardConnectA`.
            unsafe { (self.api.SCardBeginTransaction)(self.h_card()?) },
            "SCardBeginTransaction failed"
        )
    }

    fn end_transaction(&mut self, disposition: ReaderAction) -> WinScardResult<()> {
        try_execute!(
            // SAFETY: `h_card` is set by a previous call to `SCardConnectA`.
            unsafe { (self.api.SCardEndTransaction)(self.h_card()?, disposition.into()) },
            "SCardEndTransaction failed"
        )
    }

    fn reconnect(
        &mut self,
        share_mode: ShareMode,
        preferred_protocol: Option<Protocol>,
        initialization: ReaderAction,
    ) -> WinScardResult<Protocol> {
        let dw_preferred_protocols = native_protocols(share_mode, preferred_protocol);
        let mut active_protocol = 0;

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `&mut active_protocol` is a properly-aligned, writable pointer to a local variable.
            unsafe {
                (self.api.SCardReconnect)(
                    self.h_card()?,
                    share_mode.into(),
                    dw_preferred_protocols,
                    initialization.into(),
                    &mut active_protocol,
                )
            },
            "SCardReconnect failed"
        )?;

        let protocol = protocol_from_native(active_protocol);
        // `transmit` selects the send PCI by this protocol.
        // An unknown protocol still replaces the previous one, which the card no longer uses.
        self.active_protocol = protocol.as_ref().copied().unwrap_or_default();

        protocol
    }

    fn get_attribute(&self, attribute_id: AttributeId) -> WinScardResult<Cow<'_, [u8]>> {
        let attr_id = attribute_id
            .to_u32()
            .ok_or_else(|| Error::new(ErrorKind::InternalError, "cannot convert AttributeId -> u32"))?;
        let mut data_len = 0;

        // https://pcsclite.apdu.fr/api/group__API.html#gaacfec51917255b7a25b94c5104961602
        // If this value is NULL, SCardGetAttrib() ignores the buffer length supplied in pcbAttrLen, writes the length of the buffer
        // that would have been returned if this parameter had not been NULL to pcbAttrLen, and returns a success code.
        //
        // https://learn.microsoft.com/en-us/windows/win32/api/winscard/nf-winscard-scardgetattrib
        // If this value is NULL, SCardGetAttrib ignores the buffer length supplied in pcbAttrLen,
        // writes the length of the buffer that would have been returned if this parameter
        // had not been NULL to pcbAttrLen, and returns a success code.
        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `pbAttr` can be null.
            // - `&mut data_len` is a properly-aligned, writable pointer to a local variable.
            unsafe { (self.api.SCardGetAttrib)(self.h_card()?, attr_id.into(), null_mut(), &mut data_len) },
            "SCardGetAttrib failed"
        )?;

        let mut data = vec![0; data_len.try_into()?];

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `data.as_mut_ptr()` is a valid pointer to a locally allocated `Vec` with size `data_len`.
            // - `&mut data_len` is a properly-aligned, both readable and writable pointer to a local variable.
            //   The length is correct because it was set by a previous call to `SCardGetAttrib`.
            unsafe { (self.api.SCardGetAttrib)(self.h_card()?, attr_id.into(), data.as_mut_ptr(), &mut data_len) },
            "SCardGetAttrib failed"
        )?;

        Ok(Cow::Owned(data))
    }

    fn set_attribute(&mut self, attribute_id: AttributeId, attribute_data: &[u8]) -> WinScardResult<()> {
        let attr_id = attribute_id
            .to_u32()
            .ok_or_else(|| Error::new(ErrorKind::InternalError, "cannot convert AttributeId -> u32"))?;

        let len = attribute_data.len().try_into()?;

        try_execute!(
            // SAFETY:
            // - `h_card` is set by a previous call to `SCardConnectA`.
            // - `attribute_data.as_ptr()` is a valid pointer to a valid slice with size of `len`.
            unsafe { (self.api.SCardSetAttrib)(self.h_card()?, attr_id.into(), attribute_data.as_ptr(), len) },
            "SCardSetAttrib failed"
        )
    }

    fn disconnect(&mut self, disposition: ReaderAction) -> WinScardResult<()> {
        try_execute!(
            // SAFETY: `h_card` is set by a previous call to `SCardConnectA`.
            unsafe { (self.api.SCardDisconnect)(self.h_card()?, disposition.into()) },
            "SCardDisconnect failed"
        )?;

        // Mark the current card handle as disconnected.
        self.h_card = HandleState::Disconnected;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ptr::null;

    use super::{control_input_ptr, protocol_from_native};

    #[test]
    fn empty_control_input_is_a_null_pointer() {
        let empty: &[u8] = &[];
        assert_eq!(null(), control_input_ptr(empty));
    }

    #[test]
    fn non_empty_control_input_points_to_the_data() {
        let input = [1_u8, 2, 3];
        assert_eq!(input.as_ptr().cast(), control_input_ptr(&input));
    }

    #[test]
    fn unknown_active_protocol_is_an_error() {
        // `SCARD_PROTOCOL_T15` of pcsc-lite, which Windows does not define.
        // oracle: regression Devolutions/sspi-rs#812
        assert!(protocol_from_native(0x8).is_err());
    }
}

#[cfg(all(test, not(target_os = "windows")))]
mod fake_api_tests {
    use ffi_types::{LpByte, LpStr};
    use rstest::rstest;
    use winscard::ErrorKind;
    use winscard::winscard::{Protocol, ReaderAction, ShareMode, State, WinScard};

    use super::SystemScard;
    use crate::winscard::pcsc_lite::functions::{PcscLiteApiFunctionTable, SCardReconnectFn, SCardStatusFn};
    use crate::winscard::pcsc_lite::{Dword, LpDword, ScardHandle, ScardStatus};
    use crate::winscard::system_scard::test_support::fake_api;

    /// Reports `SCARD_PROTOCOL_T1` (0x2) as the established protocol.
    unsafe extern "system" fn reconnect_with_t1(
        _: ScardHandle,
        _: Dword,
        _: Dword,
        _: Dword,
        active_protocol: LpDword,
    ) -> ScardStatus {
        // SAFETY: `SystemScard::reconnect` provides a pointer to a local variable.
        unsafe { active_protocol.write(0x2) };
        0
    }

    /// Establishes `SCARD_PROTOCOL_RAW` (0x4) and rejects every other request.
    unsafe extern "system" fn reconnect_with_raw(
        _: ScardHandle,
        _: Dword,
        preferred_protocols: Dword,
        _: Dword,
        active_protocol: LpDword,
    ) -> ScardStatus {
        if preferred_protocols != 0x4 {
            return 0x8010_0011; // SCARD_E_INVALID_VALUE
        }

        // SAFETY: `SystemScard::reconnect` provides a pointer to a local variable.
        unsafe { active_protocol.write(preferred_protocols) };
        0
    }

    /// Reports `SCARD_PROTOCOL_T15` (0x8), which has no Windows counterpart.
    unsafe extern "system" fn reconnect_with_t15(
        _: ScardHandle,
        _: Dword,
        _: Dword,
        _: Dword,
        active_protocol: LpDword,
    ) -> ScardStatus {
        // SAFETY: `SystemScard::reconnect` provides a pointer to a local variable.
        unsafe { active_protocol.write(0x8) };
        0
    }

    /// Reports `STATE`, `PROTOCOL` and the ATR length `ATR_LEN` with an empty reader name, and writes no ATR.
    unsafe extern "system" fn status_reporting<const STATE: Dword, const PROTOCOL: Dword, const ATR_LEN: Dword>(
        _: ScardHandle,
        _: LpStr,
        reader_name_len: LpDword,
        state: LpDword,
        protocol: LpDword,
        _: LpByte,
        atr_len: LpDword,
    ) -> ScardStatus {
        // SAFETY: `SystemScard::status` provides a pointer to a local variable.
        unsafe { reader_name_len.write(0) };
        // SAFETY: `SystemScard::status` provides a pointer to a local variable.
        unsafe { state.write(STATE) };
        // SAFETY: `SystemScard::status` provides a pointer to a local variable.
        unsafe { protocol.write(PROTOCOL) };
        // SAFETY: `SystemScard::status` provides a pointer to a local variable.
        unsafe { atr_len.write(ATR_LEN) };
        0
    }

    /// Reports a T=1 card with an ATR of 33 bytes, numbered from 0.
    ///
    /// Like pcsc-lite, copies the part of the ATR that fits, and fails if the buffer is smaller than the ATR.
    unsafe extern "system" fn status_with_33_byte_atr(
        handle: ScardHandle,
        reader_name: LpStr,
        reader_name_len: LpDword,
        state: LpDword,
        protocol: LpDword,
        atr: LpByte,
        atr_len: LpDword,
    ) -> ScardStatus {
        const ATR_LEN: Dword = 33;

        // SAFETY: `SystemScard::status` provides a pointer to a local variable.
        let buffer_len = unsafe { atr_len.read() };

        for (index, byte) in (0..buffer_len.min(ATR_LEN)).zip(0..) {
            let index = usize::try_from(index).expect("ATR length fits in usize");
            // SAFETY: `index` is less than the length of the buffer that `SystemScard::status` provides.
            let destination = unsafe { atr.add(index) };
            // SAFETY: `destination` points into that buffer.
            unsafe { destination.write(byte) };
        }

        if buffer_len < ATR_LEN {
            return 0x8010_0008; // SCARD_E_INSUFFICIENT_BUFFER
        }

        // SAFETY: The arguments are the ones that `SystemScard::status` provides.
        unsafe {
            status_reporting::<0x34, 0x2, ATR_LEN>(handle, reader_name, reader_name_len, state, protocol, atr, atr_len)
        }
    }

    /// Writes `SCARD_PROTOCOL_T1` (0x2) before failing, so a caller that ignores the status picks it up.
    unsafe extern "system" fn failing_reconnect(
        _: ScardHandle,
        _: Dword,
        _: Dword,
        _: Dword,
        active_protocol: LpDword,
    ) -> ScardStatus {
        // SAFETY: `SystemScard::reconnect` provides a pointer to a local variable.
        unsafe { active_protocol.write(0x2) };
        0x8010_000F // SCARD_E_PROTO_MISMATCH
    }

    fn card_connected_with_t0(reconnect: SCardReconnectFn) -> SystemScard {
        let api = PcscLiteApiFunctionTable {
            SCardReconnect: reconnect,
            ..fake_api()
        };

        SystemScard::new(1, Protocol::T0, 1, api).unwrap()
    }

    fn card_with_status(status: SCardStatusFn) -> SystemScard {
        let api = PcscLiteApiFunctionTable {
            SCardStatus: status,
            ..fake_api()
        };

        SystemScard::new(1, Protocol::T1, 1, api).unwrap()
    }

    #[test]
    fn reconnect_updates_the_active_protocol() {
        let mut card = card_connected_with_t0(reconnect_with_t1);

        let protocol = card
            .reconnect(
                ShareMode::Shared,
                Some(Protocol::T0 | Protocol::T1),
                ReaderAction::LeaveCard,
            )
            .unwrap();

        // oracle: spec pcsc-lite API §SCardReconnect: `pdwActiveProtocol` is the established protocol.
        assert_eq!(protocol, Protocol::T1);
        // oracle: regression Devolutions/sspi-rs#810
        assert_eq!(card.active_protocol, Protocol::T1);
    }

    #[test]
    fn failed_reconnect_keeps_the_active_protocol() {
        let mut card = card_connected_with_t0(failing_reconnect);

        card.reconnect(ShareMode::Shared, Some(Protocol::T1), ReaderAction::LeaveCard)
            .unwrap_err();

        // oracle: regression Devolutions/sspi-rs#810: only a successful reconnect updates the active protocol.
        assert_eq!(card.active_protocol, Protocol::T0);
    }

    #[test]
    fn reconnect_translates_the_raw_protocol() {
        let mut card = card_connected_with_t0(reconnect_with_raw);

        let protocol = card
            .reconnect(ShareMode::Direct, Some(Protocol::Raw), ReaderAction::LeaveCard)
            .unwrap();

        // oracle: regression Devolutions/sspi-rs#812
        assert_eq!(protocol, Protocol::Raw);
        assert_eq!(card.active_protocol, Protocol::Raw);
    }

    #[test]
    fn reconnect_with_an_unknown_protocol_clears_the_active_protocol() {
        let mut card = card_connected_with_t0(reconnect_with_t15);

        // oracle: regression Devolutions/sspi-rs#812
        assert!(
            card.reconnect(ShareMode::Shared, Some(Protocol::T1), ReaderAction::LeaveCard)
                .is_err()
        );
        // oracle: spec pcsc-lite API §SCardReconnect: the established protocol replaces the previous one.
        assert_eq!(card.active_protocol, Protocol::UNDEFINED);
    }

    #[test]
    fn status_translates_the_raw_protocol() {
        let card = card_with_status(status_reporting::<0x40 /* SCARD_SPECIFIC */, 0x4, 0>);

        // oracle: regression Devolutions/sspi-rs#812
        assert_eq!(card.status().unwrap().protocol, Protocol::Raw);
    }

    // oracle: regression Devolutions/sspi-rs#811
    #[rstest]
    #[case::absent_after_one_event(status_reporting::<0x0001_0002, 0x0, 0>, State::Absent)]
    #[case::negotiable_with_t1(status_reporting::<0x34, 0x2, 0>, State::Specific)]
    fn status_translates_the_card_state(#[case] status: SCardStatusFn, #[case] expected: State) {
        assert_eq!(card_with_status(status).status().unwrap().state, expected);
    }

    #[test]
    fn status_returns_the_longest_atr_whole() {
        let card = card_with_status(status_with_33_byte_atr);

        let status = card.status().unwrap();

        // oracle: spec ISO/IEC 7816-3 §8.2: at most 32 characters follow TS, so an ATR is at most 33 bytes long.
        assert_eq!(
            status.atr.as_ref(),
            core::array::from_fn::<u8, 33, _>(|i| i.try_into().unwrap())
        );
    }

    #[test]
    fn status_rejects_an_atr_length_out_of_bounds() {
        let card = card_with_status(status_reporting::<0x34, 0x2, 34>);

        let error = card.status().unwrap_err();

        // oracle: regression Devolutions/sspi-rs#809
        assert_eq!(error.error_kind, ErrorKind::InternalError);
    }
}
