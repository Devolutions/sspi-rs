#![cfg(not(target_os = "windows"))]

pub mod functions;

#[cfg(not(target_os = "macos"))]
use core::ffi::{c_long, c_ulong};
use std::ffi::CString;
use std::{env, ptr};

use ffi_types::{LpCStr, LpVoid};
use libc::{RTLD_LAZY, RTLD_LOCAL, dlopen, dlsym};
use winscard::winscard::{CurrentState, ReaderState};
use winscard::{Error, ErrorKind, WinScardResult};

use crate::winscard::pcsc_lite::functions::PcscLiteApiFunctionTable;

// The pcsc-lite structure layouts differ from the Windows ones and between pcsc-lite targets.
//
// pcsc-lite declares `SCARD_IO_REQUEST` and `SCARD_READERSTATE` in `PCSC/pcsclite.h`
// (https://github.com/LudovicRousseau/PCSC/blob/master/src/PCSC/pcsclite.h.in):
//
// - Upstream pcsc-lite declares every `DWORD` field as `unsigned long`, which is 8 bytes on 64-bit Linux,
//   while the Windows `DWORD` is always 4 bytes.
// - Apple's `PCSC.framework` header declares these fields as `uint32_t` instead and wraps both structures
//   in `#pragma pack(1)`, so they have no padding on macOS.
// - `rgbAtr` holds `MAX_ATR_SIZE` (33) bytes, while the Windows `SCARD_READERSTATE` holds 36 bytes.
//
// pcsc-lite indexes the caller's `SCARD_READERSTATE` array with its own element size,
// so any mismatch makes it read `szReader` at wrong offsets and write past each element.
// The `size_of` assertions below pin the expected sizes, so a wrong declaration fails to compile.

/// Maximum ATR size accepted by pcsc-lite (`MAX_ATR_SIZE`).
pub const MAX_ATR_SIZE: usize = 33;

/// [SCARD_IO_REQUEST Struct Reference](https://pcsclite.apdu.fr/api/structSCARD__IO__REQUEST.html)
///
/// Protocol Control Information (PCI).
#[cfg_attr(not(target_os = "macos"), repr(C))]
#[cfg_attr(target_os = "macos", repr(C, packed))]
pub struct ScardIoRequest {
    /// Protocol identifier.
    pub dw_protocol: Dword,
    /// Protocol Control Inf Length.
    pub cb_pci_length: Dword,
}

/// [SCARD_READERSTATE Struct Reference](https://pcsclite.apdu.fr/api/structSCARD__READERSTATE.html)
#[cfg_attr(not(target_os = "macos"), repr(C))]
#[cfg_attr(target_os = "macos", repr(C, packed))]
pub struct ScardReaderState {
    pub sz_reader: LpCStr,
    pub pv_user_data: LpVoid,
    pub dw_current_state: Dword,
    pub dw_event_state: Dword,
    pub cb_atr: Dword,
    pub rgb_atr: [u8; MAX_ATR_SIZE],
}

// Packed: 4 (dwProtocol) + 4 (cbPciLength).
#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<ScardIoRequest>() == 8);
// Packed: 8 (szReader) + 8 (pvUserData) + 4 (dwCurrentState) + 4 (dwEventState) + 4 (cbAtr) + 33 (rgbAtr).
#[cfg(all(target_os = "macos", target_pointer_width = "64"))]
const _: () = assert!(size_of::<ScardReaderState>() == 61);
// 8 (dwProtocol) + 8 (cbPciLength).
#[cfg(all(not(target_os = "macos"), target_pointer_width = "64"))]
const _: () = assert!(size_of::<ScardIoRequest>() == 16);
// 8 (szReader) + 8 (pvUserData) + 8 (dwCurrentState) + 8 (dwEventState) + 8 (cbAtr) + 33 (rgbAtr)
// + 7 (trailing padding to the 8-byte alignment).
#[cfg(all(not(target_os = "macos"), target_pointer_width = "64"))]
const _: () = assert!(size_of::<ScardReaderState>() == 80);
// 4 (dwProtocol) + 4 (cbPciLength).
#[cfg(all(not(target_os = "macos"), target_pointer_width = "32"))]
const _: () = assert!(size_of::<ScardIoRequest>() == 8);
// 4 (szReader) + 4 (pvUserData) + 4 (dwCurrentState) + 4 (dwEventState) + 4 (cbAtr) + 33 (rgbAtr)
// + 3 (trailing padding to the 4-byte alignment).
#[cfg(all(not(target_os = "macos"), target_pointer_width = "32"))]
const _: () = assert!(size_of::<ScardReaderState>() == 56);

impl ScardReaderState {
    /// Builds the pcsc-lite reader state of `reader_state` for the reader named by `sz_reader`.
    ///
    /// ATR bytes beyond [MAX_ATR_SIZE] do not fit pcsc-lite's `rgbAtr` and are dropped.
    pub fn new(sz_reader: LpCStr, reader_state: &ReaderState<'_>) -> Self {
        let mut rgb_atr = [0; MAX_ATR_SIZE];
        let atr_len = copy_atr(&reader_state.atr, reader_state.atr_len, &mut rgb_atr);

        #[allow(
            clippy::useless_conversion,
            reason = "Dword is u32 on macOS but unsigned long on other targets"
        )]
        Self {
            sz_reader,
            pv_user_data: ptr::with_exposed_provenance_mut(reader_state.user_data),
            dw_current_state: reader_state.current_state.bits().into(),
            dw_event_state: reader_state.event_state.bits().into(),
            cb_atr: Dword::try_from(atr_len).expect("MAX_ATR_SIZE fits in Dword"),
            rgb_atr,
        }
    }

    /// Writes the event state and ATR returned by pcsc-lite back to `reader_state`.
    pub fn update(&self, reader_state: &mut ReaderState<'_>) -> WinScardResult<()> {
        // Copy the fields out, because references to fields of a packed structure are not allowed.
        let (dw_event_state, cb_atr, rgb_atr) = (self.dw_event_state, self.cb_atr, self.rgb_atr);

        #[allow(
            clippy::useless_conversion,
            clippy::unnecessary_fallible_conversions,
            reason = "Dword is u32 on macOS but unsigned long on other targets"
        )]
        // The upper 16 bits hold the number of card insertion and removal events, which `CurrentState` does not declare,
        // so unknown bits are kept for the caller instead of being rejected.
        let event_state = u32::try_from(dw_event_state)
            .map(CurrentState::from_bits_retain)
            .map_err(|_| Error::new(ErrorKind::InternalError, "dwEventState does not fit in u32"))?;

        reader_state.event_state = event_state;
        reader_state.atr = [0; 36];
        reader_state.atr_len = copy_atr(&rgb_atr, cb_atr.try_into()?, &mut reader_state.atr);

        Ok(())
    }
}

/// Copies the first `src_len` bytes of `src` into `dst` and returns the number of copied bytes.
///
/// The copy is clamped to both buffer lengths, because the pcsc-lite and Windows ATR buffers differ in size
/// and `src_len` comes from the other side of the API boundary.
fn copy_atr(src: &[u8], src_len: usize, dst: &mut [u8]) -> usize {
    let mut len = 0;
    for (dst, src) in dst.iter_mut().zip(src).take(src_len) {
        *dst = *src;
        len += 1;
    }

    len
}

#[cfg(not(target_os = "macos"))]
pub type ScardStatus = c_long;
#[cfg(target_os = "macos")]
pub type ScardStatus = u32;

#[cfg(target_os = "macos")]
pub type Dword = u32;
#[cfg(not(target_os = "macos"))]
pub type Dword = c_ulong;

pub type LpDword = *mut Dword;

pub const SCARD_AUTOALLOCATE: Dword = Dword::MAX;

/// `hContext` returned by `SCardEstablishContext()`.
///
/// https://pcsclite.apdu.fr/api/pcsclite_8h.html#a22530ffaff18b5d3e32260a5f1ce4abd
#[cfg(target_os = "macos")]
pub type ScardContext = i32;
#[cfg(not(target_os = "macos"))]
pub type ScardContext = c_long;

/// Pointer to the [ScardContext].
pub type LpScardContext = *mut ScardContext;

/// `hCard` returned by `SCardConnect()`.
///
/// https://pcsclite.apdu.fr/api/pcsclite_8h.html#af328aca3e11de737ecd771bcf1f75fb5
#[cfg(target_os = "macos")]
pub type ScardHandle = i32;
#[cfg(not(target_os = "macos"))]
pub type ScardHandle = c_long;

/// Pointer to the [ScardHandle].
pub type LpScardHandle = *mut ScardHandle;

// We have already defined `State` flags in the `winscard` crate but we need a separate one for the pcsc-lite because of
// differences between Windows WinSCard API and pcsc-lite.
//
// https://pcsclite.apdu.fr/api/group__API.html#differences
// > SCardStatus() returns a bit field on pcsc-lite but a enumeration on Windows.
bitflags::bitflags! {
    /// [SCardStatus](https://pcsclite.apdu.fr/api/group__API.html#gae49c3c894ad7ac12a5b896bde70d0382)
    ///
    /// Current state of this reader: is a DWORD possibly OR'd with the following values:
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
    pub struct State: Dword {
        /// There is no card in the reader.
        const Absent = 0x0002;
        /// There is a card in the reader, but it has not been moved into position for use.
        const Present = 0x0004;
        /// There is a card in the reader in position for use. The card is not powered.
        const Swallowed = 0x0008;
        /// Power is being provided to the card, but the reader driver is unaware of the mode of the card.
        const Powered = 0x0010;
        /// The card has been reset and is awaiting PTS negotiation.
        const Negotiable = 0x0020;
        /// The card has been reset and specific communication protocols have been established.
        const Specific = 0x0040;
    }
}

impl From<State> for winscard::winscard::State {
    fn from(value: State) -> Self {
        #[allow(clippy::useless_conversion)]
        let bits: u32 = value.bits().try_into().expect("Card state value should fit in u32");
        if let Ok(state) = Self::try_from(bits) {
            // If the pcsc-lite card state has only one bit set, then we can safely convert it to the Windows WinSCard state.
            state
        } else {
            // If the pcsc-lite card state has more then one bit set, then we just return the `State::Specific` state. The Windows
            // WinSCard usually returns this state for the working inserted smart card. We do the same for the emulated smart cards
            // and for the system scards in the case of state uncertainty.
            Self::Specific
        }
    }
}

/// Path to the `pcsc-lite` library.
///
/// The user can use this environment variable to customize the `pcsc-lite` library loading.
const PCSC_LITE_LIB_PATH_ENV: &str = "PCSC_LITE_LIB_PATH";

/// Windows device type for the smart card IOCTLs.
///
/// `#define FILE_DEVICE_SMARTCARD 0x00000031`
const FILE_DEVICE_SMARTCARD: u32 = 0x0000_0031;

/// Translates a Windows smart card control code into its `pcsc-lite` counterpart.
///
/// Windows encodes `SCARD_CTL_CODE(code)` as `0x00310000 | (code << 2)`, `pcsc-lite` as
/// `0x42000000 + code`. RDP servers always send the Windows encoding.
///
/// Control codes that do not belong to the smart card device type are returned unchanged.
pub fn win_scard_ctl_code_to_pcsc_lite(control_code: u32) -> u32 {
    // `#define DEVICE_TYPE_FROM_CTL_CODE(ctrlCode) (((DWORD)(ctrlCode & 0xFFFF0000)) >> 16)`
    if (control_code >> 16) != FILE_DEVICE_SMARTCARD {
        return control_code;
    }

    // `#define FUNCTION_FROM_CTL_CODE(ctrlCode) ((DWORD)((ctrlCode >> 2) & 0xFFF))`
    0x4200_0000 + ((control_code >> 2) & 0xFFF)
}

cfg_select! {
    target_os = "macos" => {
        /// Libraries that are tried in order when the user does not set [PCSC_LITE_LIB_PATH_ENV].
        ///
        /// System libraries live in the dyld shared cache and do not exist on the disk,
        /// so we cannot check the path existence. `dlopen` resolves it.
        const STD_LIB_CANDIDATES: [&str; 1] = ["/System/Library/Frameworks/PCSC.framework/PCSC"];
    }
    _ => {
        /// Libraries that are tried in order when the user does not set [PCSC_LITE_LIB_PATH_ENV].
        ///
        /// The bare names go first, so the dynamic linker search (`LD_LIBRARY_PATH`, `ld.so.cache`, default and
        /// multiarch directories) keeps the precedence. The remaining paths are not searched by default on some
        /// distributions. Every candidate is passed to `dlopen` instead of just checking that the file exists:
        /// an existing file may still be unloadable (e.g. a 32-bit library on a 64-bit host).
        const STD_LIB_CANDIDATES: [&str; 3] = ["libpcsclite.so.1", "libpcsclite.so", "/usr/local/lib/libpcsclite.so.1"];
    }
}

/// Returns `symbol` if the library exports it, or an error naming the missing symbol.
///
/// A missing symbol must never be transmuted: Rust function pointers are never null, and the first call would crash.
fn required_symbol(symbol: *mut libc::c_void, name: &str) -> WinScardResult<*mut libc::c_void> {
    if symbol.is_null() {
        return Err(Error::new(
            ErrorKind::InternalError,
            format!("pcsc-lite library does not export {name}"),
        ));
    }

    Ok(symbol)
}

pub fn initialize_pcsc_lite_api() -> WinScardResult<PcscLiteApiFunctionTable> {
    let user_selected_lib = env::var(PCSC_LITE_LIB_PATH_ENV).ok();
    let candidates: &[&str] = if let Some(lib_path) = user_selected_lib.as_deref() {
        &[lib_path]
    } else {
        &STD_LIB_CANDIDATES
    };

    let mut handle = ptr::null_mut();
    let mut pcsc_lite_path = "";
    for &candidate in candidates {
        let c_path = CString::new(candidate)?;
        // SAFETY: FFI call with no outstanding preconditions.
        handle = unsafe { dlopen(c_path.as_ptr(), RTLD_LOCAL | RTLD_LAZY) };
        if !handle.is_null() {
            pcsc_lite_path = candidate;
            break;
        }
        debug!(pcsc_lite_path = candidate, "Failed to load pcsc-lite library candidate");
    }
    if handle.is_null() {
        return Err(Error::new(
            ErrorKind::InternalError,
            format!("cannot load pcsc-lite library, tried: {}", candidates.join(", ")),
        ));
    }
    debug!(pcsc_lite_path, "Loaded pcsc-lite library");

    macro_rules! load_sym {
        ($sym_name:literal) => {{
            let sym_name = CString::new($sym_name).expect("CString creation should not fail");

            // SAFETY:
            // - We've checked the `handle` above.
            // - `sym_name` is correct and hardcoded in the code.
            let sym_ptr = unsafe { dlsym(handle, sym_name.as_ptr()) };
            debug!(?sym_ptr, $sym_name);

            sym_ptr
        }};
    }

    macro_rules! transmute_fn {
        ($fn_ptr:expr) => {{
            // SAFETY:
            // - `*mut c_void` and target transmute type are both C pointers. They have the same layout.
            //   Thus, we can safely transmute the C pointer to the C function pointer.
            // - The target transmute type is our defined PCSC-lite C function which is correct.
            //   We are responsible for the function signature correctness.
            unsafe {
                // Not great to silent, but mostly fine in this context.
                #[expect(clippy::missing_transmute_annotations)]
                std::mem::transmute::<*mut libc::c_void, _>($fn_ptr)
            }
        }};
    }

    macro_rules! load_fn {
        ($func_name:literal) => {{
            let fn_ptr = required_symbol(load_sym!($func_name), $func_name)?;
            transmute_fn!(fn_ptr)
        }};
    }

    macro_rules! load_io_request {
        ($req_name:literal) => {{
            let req_name = CString::new($req_name).expect("CString creation should not fail");

            // SAFETY:
            // - We've checked the `handle` above.
            // - `req_name` is correct and hardcoded in the code.
            let io_request_ptr = unsafe { dlsym(handle, req_name.as_ptr()) };
            debug!(?io_request_ptr, $req_name);
            let io_request_ptr = required_symbol(io_request_ptr, $req_name)?;

            // SAFETY:
            // - `*mut c_void` and `*const ScardIoRequest` are both C pointers. They have the same layout.
            //   Thus, we can safely transmute one C pointer to another C pointer.
            // - The `*const ScardIoRequest` type is our defined PCSC-lite C structure and it is correct.
            //   We are responsible for the structure correctness.
            unsafe { std::mem::transmute::<*mut libc::c_void, *const ScardIoRequest>(io_request_ptr) }
        }};
    }

    // `PCSC.framework` exports both the legacy pcsc-lite 1.1.2 `SCardControl` (5 parameters) and
    // `SCardControl132` (7 parameters); its header redirects the former to the latter. A real pcsc-lite
    // build exports only `SCardControl`, with 7 parameters. Since both libraries can be loaded here, and
    // the two `SCardControl` variants are indistinguishable by symbol name, only accept the legacy name
    // from a library the user pointed us at explicitly.
    #[cfg(target_os = "macos")]
    let scard_control = {
        let mut fn_ptr = load_sym!("SCardControl132");

        if fn_ptr.is_null() && user_selected_lib.is_some() {
            fn_ptr = load_sym!("SCardControl");
        }

        if fn_ptr.is_null() {
            return Err(Error::new(
                ErrorKind::InternalError,
                format!("pcsc-lite library does not export SCardControl132: {}", pcsc_lite_path),
            ));
        }

        transmute_fn!(fn_ptr)
    };
    #[cfg(not(target_os = "macos"))]
    let scard_control = load_fn!("SCardControl");

    Ok(PcscLiteApiFunctionTable {
        SCardEstablishContext: load_fn!("SCardEstablishContext"),
        SCardReleaseContext: load_fn!("SCardReleaseContext"),
        SCardConnect: load_fn!("SCardConnect"),
        SCardReconnect: load_fn!("SCardReconnect"),
        SCardDisconnect: load_fn!("SCardDisconnect"),
        SCardBeginTransaction: load_fn!("SCardBeginTransaction"),
        SCardEndTransaction: load_fn!("SCardEndTransaction"),
        SCardStatus: load_fn!("SCardStatus"),
        SCardGetStatusChange: load_fn!("SCardGetStatusChange"),
        SCardControl: scard_control,
        SCardGetAttrib: load_fn!("SCardGetAttrib"),
        SCardSetAttrib: load_fn!("SCardSetAttrib"),
        SCardTransmit: load_fn!("SCardTransmit"),
        SCardListReaders: load_fn!("SCardListReaders"),
        SCardFreeMemory: load_fn!("SCardFreeMemory"),
        SCardListReaderGroups: load_fn!("SCardListReaderGroups"),
        SCardCancel: load_fn!("SCardCancel"),
        SCardIsValidContext: load_fn!("SCardIsValidContext"),

        g_rgSCardT0Pci: load_io_request!("g_rgSCardT0Pci"),
        g_rgSCardT1Pci: load_io_request!("g_rgSCardT1Pci"),
        g_rgSCardRawPci: load_io_request!("g_rgSCardRawPci"),
    })
}

#[cfg(test)]
mod tests {
    use std::ptr;

    use winscard::winscard::{CurrentState, ReaderState};

    use super::{MAX_ATR_SIZE, ScardReaderState, required_symbol, win_scard_ctl_code_to_pcsc_lite};

    fn reader_state(atr_len: usize) -> ReaderState<'static> {
        ReaderState {
            reader_name: "reader".into(),
            user_data: 0,
            current_state: CurrentState::empty(),
            event_state: CurrentState::empty(),
            atr_len,
            atr: core::array::from_fn(|i| u8::try_from(i).expect("index fits in u8")),
        }
    }

    #[test]
    fn reader_state_atr_is_clamped_to_pcsc_lite_max_atr_size() {
        // oracle: pcsc-lite `rgbAtr` holds `MAX_ATR_SIZE` (33) bytes, while the Windows ATR buffer holds 36.
        let state = ScardReaderState::new(ptr::null(), &reader_state(36));

        let (cb_atr, rgb_atr) = (state.cb_atr, state.rgb_atr);
        assert_eq!(MAX_ATR_SIZE, usize::try_from(cb_atr).unwrap());
        assert_eq!(&reader_state(36).atr[..MAX_ATR_SIZE], &rgb_atr[..]);
    }

    #[test]
    fn reader_state_update_clamps_pcsc_lite_atr_length() {
        // oracle: `cbAtr` comes from pcsc-lite and must not make the copy exceed its 33-byte `rgbAtr`.
        let mut state = ScardReaderState::new(ptr::null(), &reader_state(20));
        state.cb_atr = 200;
        let mut updated = reader_state(0);

        state.update(&mut updated).unwrap();

        assert_eq!(MAX_ATR_SIZE, updated.atr_len);
        assert_eq!(&reader_state(36).atr[..20], &updated.atr[..20]);
        assert_eq!([0; 3], updated.atr[MAX_ATR_SIZE..]);
    }

    #[test]
    fn reader_state_update_keeps_event_count() {
        let mut state = ScardReaderState::new(ptr::null(), &reader_state(0));
        // Three card insertion and removal events, `SCARD_STATE_CHANGED` and `SCARD_STATE_PRESENT`.
        state.dw_event_state = 0x0003_0022;
        let mut updated = reader_state(0);

        state.update(&mut updated).unwrap();

        // oracle: pcsc-lite `SCardGetStatusChange` documentation: the upper 16 bits of `dwEventState` hold the event count.
        assert_eq!(updated.event_state.bits(), 0x0003_0022);
    }

    #[test]
    fn get_feature_request_control_code_is_translated() {
        // `#define CM_IOCTL_GET_FEATURE_REQUEST SCARD_CTL_CODE(3400)`
        assert_eq!(0x4200_0D48, win_scard_ctl_code_to_pcsc_lite(0x0031_3520));
    }

    #[test]
    fn smart_card_control_codes_are_translated() {
        // `#define IOCTL_SMARTCARD_POWER SCARD_CTL_CODE(1)`
        assert_eq!(0x4200_0001, win_scard_ctl_code_to_pcsc_lite(0x0031_0004));
        // `#define IOCTL_SMARTCARD_GET_ATTRIBUTE SCARD_CTL_CODE(2)`
        assert_eq!(0x4200_0002, win_scard_ctl_code_to_pcsc_lite(0x0031_0008));
        // `#define IOCTL_SMARTCARD_GET_STATE SCARD_CTL_CODE(14)`
        assert_eq!(0x4200_000E, win_scard_ctl_code_to_pcsc_lite(0x0031_0038));
    }

    #[test]
    fn pcsc_lite_control_codes_are_passed_through() {
        assert_eq!(0x4200_0D48, win_scard_ctl_code_to_pcsc_lite(0x4200_0D48));
        assert_eq!(0x4200_0001, win_scard_ctl_code_to_pcsc_lite(0x4200_0001));
    }

    #[test]
    fn non_smart_card_control_codes_are_passed_through() {
        // `FILE_DEVICE_KEYBOARD`.
        assert_eq!(0x000B_0004, win_scard_ctl_code_to_pcsc_lite(0x000B_0004));
    }

    #[test]
    fn missing_symbol_is_an_error() {
        let err = required_symbol(ptr::null_mut(), "SCardTransmit").unwrap_err();

        assert!(err.description.contains("SCardTransmit"), "{err:?}");
    }

    #[test]
    fn exported_symbol_is_returned() {
        let mut symbol = 0_u8;
        let symbol = ptr::from_mut(&mut symbol).cast::<libc::c_void>();

        assert_eq!(required_symbol(symbol, "SCardTransmit").unwrap(), symbol);
    }
}
