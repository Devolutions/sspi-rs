#![cfg(not(target_os = "windows"))]

pub mod functions;

#[cfg(not(target_os = "macos"))]
use core::ffi::{c_long, c_ulong};
use core::ptr::NonNull;
use std::ffi::{CStr, CString};
use std::{env, ptr};

use ffi_types::{LpCStr, LpVoid};
use libc::{RTLD_LAZY, RTLD_LOCAL, c_void, dlclose, dlopen, dlsym};
use winscard::winscard::{CurrentState, Protocol, ReaderState, ShareMode};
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
    struct State: Dword {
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

/// Translates the card state reported by `pcsc-lite` into its Windows counterpart.
///
/// `pcsc-lite` combines every flag that applies, while Windows reports one state, so the most advanced flag decides.
///
/// `protocol` is the active protocol reported together with the state.
/// `pcsc-lite` keeps a card in the negotiable state after it has negotiated a protocol, while Windows reports
/// the specific state then, and declares the protocol meaningful only in that state.
pub fn pcsc_lite_state_to_win_scard(state: Dword, protocol: Protocol) -> winscard::winscard::State {
    use winscard::winscard::State as WinScardState;

    // The `pcsc-lite` client returns the number of card events in the bits above the low 16.
    // No flag is declared there, so the truncation drops the number.
    let state = State::from_bits_truncate(state);

    if state.contains(State::Specific) {
        WinScardState::Specific
    } else if state.contains(State::Negotiable) {
        if protocol == Protocol::UNDEFINED {
            WinScardState::Negotiable
        } else {
            WinScardState::Specific
        }
    } else if state.contains(State::Powered) {
        WinScardState::Powered
    } else if state.contains(State::Swallowed) {
        WinScardState::Swallowed
    } else if state.contains(State::Present) {
        WinScardState::Present
    } else if state.contains(State::Absent) {
        WinScardState::Absent
    } else {
        WinScardState::Unknown
    }
}

// `PCSC/pcsclite.h` declares these identifiers.
// T=0 and T=1 have the same values on Windows, but RAW is `0x10000` there.
// pcsc-lite also declares `SCARD_PROTOCOL_T15` (`0x8`), which has no Windows counterpart.
const SCARD_PROTOCOL_UNDEFINED: Dword = 0x0;
const SCARD_PROTOCOL_T0: Dword = 0x1;
const SCARD_PROTOCOL_T1: Dword = 0x2;
const SCARD_PROTOCOL_RAW: Dword = 0x4;

/// Translates the active protocol reported by `pcsc-lite` into its Windows counterpart.
///
/// Fails if the value has a bit without a Windows counterpart.
pub fn pcsc_lite_protocol_to_win_scard(protocol: Dword) -> WinScardResult<Protocol> {
    const KNOWN_PROTOCOLS: Dword = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1 | SCARD_PROTOCOL_RAW;

    match protocol {
        SCARD_PROTOCOL_T0 => Ok(Protocol::T0),
        SCARD_PROTOCOL_T1 => Ok(Protocol::T1),
        SCARD_PROTOCOL_RAW => Ok(Protocol::Raw),
        // An active protocol is a single one, so a combination means that none was negotiated.
        // The macOS PC/SC framework returns the requested combination for a direct connection.
        _ if protocol & !KNOWN_PROTOCOLS == 0 => Ok(Protocol::UNDEFINED),
        _ => Err(Error::new(
            ErrorKind::InternalError,
            format!("unknown pcsc-lite protocol: {protocol:#x}"),
        )),
    }
}

/// Translates the preferred protocols into their `pcsc-lite` counterparts.
///
/// RAW is requested only without T=0 and T=1, because pcsc-lite prefers it over them.
///
/// A direct connection may prefer no protocol, but the macOS PC/SC framework rejects 0 for it.
/// It accepts T=0 and T=1 instead, and still negotiates neither.
pub fn win_scard_protocols_to_pcsc_lite(share_mode: ShareMode, protocols: Protocol) -> Dword {
    let mut native = SCARD_PROTOCOL_UNDEFINED;

    if protocols.contains(Protocol::T0) {
        native |= SCARD_PROTOCOL_T0;
    }
    if protocols.contains(Protocol::T1) {
        native |= SCARD_PROTOCOL_T1;
    }
    if native == SCARD_PROTOCOL_UNDEFINED && protocols.contains(Protocol::Raw) {
        native = SCARD_PROTOCOL_RAW;
    }
    if cfg!(target_os = "macos") && share_mode == ShareMode::Direct && native == SCARD_PROTOCOL_UNDEFINED {
        native = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1;
    }

    native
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

pub fn initialize_pcsc_lite_api() -> WinScardResult<PcscLiteApiFunctionTable> {
    let user_selected_lib = env::var(PCSC_LITE_LIB_PATH_ENV).ok();
    load_pcsc_lite_api(user_selected_lib.as_deref())
}

fn load_pcsc_lite_api(user_selected_lib: Option<&str>) -> WinScardResult<PcscLiteApiFunctionTable> {
    let candidates: &[&str] = if let Some(lib_path) = user_selected_lib {
        &[lib_path]
    } else {
        &STD_LIB_CANDIDATES
    };

    for &candidate in candidates {
        let c_path = CString::new(candidate)?;
        // SAFETY: FFI call with no outstanding preconditions.
        let Some(handle) = NonNull::new(unsafe { dlopen(c_path.as_ptr(), RTLD_LOCAL | RTLD_LAZY) }) else {
            debug!(pcsc_lite_path = candidate, "Failed to load pcsc-lite library candidate");
            continue;
        };
        debug!(pcsc_lite_path = candidate, "Loaded pcsc-lite library");

        let api = load_pcsc_lite_symbols(handle, candidate, user_selected_lib.is_some());
        // Keep the library loaded if the table will retain pointers into it.
        if api.is_err() {
            // SAFETY: The handle came from dlopen and no pointers into the library escaped.
            if unsafe { dlclose(handle.as_ptr()) } != 0 {
                warn!(pcsc_lite_path = candidate, "Failed to close pcsc-lite library");
            }
        }
        return api;
    }

    Err(Error::new(
        ErrorKind::InternalError,
        format!("cannot load pcsc-lite library, tried: {}", candidates.join(", ")),
    ))
}

fn load_pcsc_lite_symbols(
    handle: NonNull<c_void>,
    pcsc_lite_path: &str,
    user_selected_lib: bool,
) -> WinScardResult<PcscLiteApiFunctionTable> {
    let lookup_symbol = |symbol: &CStr| {
        // SAFETY: The caller holds the open library handle and the symbol is a NUL-terminated string.
        let pointer = unsafe { dlsym(handle.as_ptr(), symbol.as_ptr()) };
        trace!(?symbol, ?pointer, "Looked up pcsc-lite symbol");
        NonNull::new(pointer)
    };
    let require_symbol = |symbol: &CStr, fallback: Option<&CStr>| {
        lookup_symbol(symbol)
            .or_else(|| fallback.and_then(lookup_symbol))
            .ok_or_else(|| {
                let symbol = symbol.to_string_lossy();
                Error::new(
                    ErrorKind::InternalError,
                    format!("pcsc-lite library does not export {symbol}: {pcsc_lite_path}"),
                )
            })
    };

    macro_rules! load_fn {
        ($symbol:expr, $fallback:expr) => {{
            let pointer = require_symbol($symbol, $fallback)?;
            #[expect(
                clippy::missing_transmute_annotations,
                reason = "the table field supplies the function type"
            )]
            // SAFETY: The lookup returned a non-null pointer, and the PC/SC signature matches the field type.
            unsafe {
                std::mem::transmute::<*mut c_void, _>(pointer.as_ptr())
            }
        }};
        ($symbol:literal) => {
            load_fn!($symbol, None)
        };
    }

    // macOS PCSC.framework exports a five-argument SCardControl and a seven-argument SCardControl132.
    // UNTESTED: Fall back to the seven-argument pcsc-lite SCardControl only for an explicit library on macOS.
    // If this changes, check both library variants to avoid calling the five-argument function with the wrong ABI.
    let (control_symbol, control_fallback) = if cfg!(target_os = "macos") {
        (c"SCardControl132", user_selected_lib.then_some(c"SCardControl"))
    } else {
        (c"SCardControl", None)
    };

    Ok(PcscLiteApiFunctionTable {
        SCardEstablishContext: load_fn!(c"SCardEstablishContext"),
        SCardReleaseContext: load_fn!(c"SCardReleaseContext"),
        SCardConnect: load_fn!(c"SCardConnect"),
        SCardReconnect: load_fn!(c"SCardReconnect"),
        SCardDisconnect: load_fn!(c"SCardDisconnect"),
        SCardBeginTransaction: load_fn!(c"SCardBeginTransaction"),
        SCardEndTransaction: load_fn!(c"SCardEndTransaction"),
        SCardStatus: load_fn!(c"SCardStatus"),
        SCardGetStatusChange: load_fn!(c"SCardGetStatusChange"),
        SCardControl: load_fn!(control_symbol, control_fallback),
        SCardGetAttrib: load_fn!(c"SCardGetAttrib"),
        SCardSetAttrib: load_fn!(c"SCardSetAttrib"),
        SCardTransmit: load_fn!(c"SCardTransmit"),
        SCardListReaders: load_fn!(c"SCardListReaders"),
        SCardListReaderGroups: load_fn!(c"SCardListReaderGroups"),
        SCardCancel: load_fn!(c"SCardCancel"),
        SCardIsValidContext: load_fn!(c"SCardIsValidContext"),

        g_rgSCardT0Pci: require_symbol(c"g_rgSCardT0Pci", None)?.as_ptr().cast(),
        g_rgSCardT1Pci: require_symbol(c"g_rgSCardT1Pci", None)?.as_ptr().cast(),
        g_rgSCardRawPci: require_symbol(c"g_rgSCardRawPci", None)?.as_ptr().cast(),
    })
}

#[cfg(test)]
mod tests {
    #[cfg(target_pointer_width = "64")]
    use std::mem::offset_of;
    use std::ptr;

    use rstest::rstest;
    use winscard::winscard::{CurrentState, Protocol, ReaderState, ShareMode, State};

    use super::{
        Dword, MAX_ATR_SIZE, ScardReaderState, pcsc_lite_protocol_to_win_scard, pcsc_lite_state_to_win_scard,
        win_scard_ctl_code_to_pcsc_lite, win_scard_protocols_to_pcsc_lite,
    };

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

    /// Returns the offsets of `szReader`, `pvUserData`, `dwCurrentState`, `dwEventState`, `cbAtr` and `rgbAtr`.
    #[cfg(target_pointer_width = "64")]
    fn reader_state_field_offsets() -> [usize; 6] {
        [
            offset_of!(ScardReaderState, sz_reader),
            offset_of!(ScardReaderState, pv_user_data),
            offset_of!(ScardReaderState, dw_current_state),
            offset_of!(ScardReaderState, dw_event_state),
            offset_of!(ScardReaderState, cb_atr),
            offset_of!(ScardReaderState, rgb_atr),
        ]
    }

    #[test]
    fn reader_state_atr_is_clamped_to_pcsc_lite_max_atr_size() {
        // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_READERSTATE: `rgbAtr` holds `MAX_ATR_SIZE` (33) bytes.
        let state = ScardReaderState::new(ptr::null(), &reader_state(36));

        let (cb_atr, rgb_atr) = (state.cb_atr, state.rgb_atr);
        assert_eq!(MAX_ATR_SIZE, usize::try_from(cb_atr).unwrap());
        assert_eq!(&reader_state(36).atr[..MAX_ATR_SIZE], &rgb_atr[..]);
    }

    #[test]
    fn reader_state_update_clamps_pcsc_lite_atr_length() {
        // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_READERSTATE: `rgbAtr` holds `MAX_ATR_SIZE` (33) bytes.
        let mut state = ScardReaderState::new(ptr::null(), &reader_state(20));
        state.cb_atr = 200;
        let mut updated = reader_state(0);

        state.update(&mut updated).unwrap();

        assert_eq!(MAX_ATR_SIZE, updated.atr_len);
        assert_eq!(&reader_state(36).atr[..20], &updated.atr[..20]);
        assert_eq!([0; 3], updated.atr[MAX_ATR_SIZE..]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reader_state_array_stride_matches_pcsc_framework() {
        // oracle: spec macOS SDK PCSC.framework/Headers/pcsclite.h §SCARD_READERSTATE_A
        let expected = 8 /* szReader */
            + 8 /* pvUserData */
            + 4 /* dwCurrentState */
            + 4 /* dwEventState */
            + 4 /* cbAtr */
            + 33 /* rgbAtr */;
        assert_eq!(size_of::<ScardReaderState>(), expected);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reader_state_field_offsets_match_pcsc_framework() {
        // oracle: spec macOS SDK PCSC.framework/Headers/pcsclite.h §SCARD_READERSTATE_A
        assert_eq!(reader_state_field_offsets(), [0, 8, 16, 20, 24, 28]);
    }

    #[cfg(all(not(target_os = "macos"), target_pointer_width = "64"))]
    #[test]
    fn reader_state_field_offsets_match_64_bit_pcsc_lite() {
        // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_READERSTATE
        assert_eq!(reader_state_field_offsets(), [0, 8, 16, 24, 32, 40]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_pcsc_loads_without_scard_free_memory() {
        // oracle: reference macOS PCSC.framework exports
        if let Err(error) = super::load_pcsc_lite_api(None) {
            panic!("failed to load the system PC/SC framework: {error}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn explicit_library_missing_required_symbol_returns_error() {
        let path = "/usr/lib/libSystem.B.dylib";
        // oracle: reference macOS libSystem exports and the explicit PC/SC library override
        let Err(error) = super::load_pcsc_lite_api(Some(path)) else {
            panic!("expected an error for a library without PC/SC exports");
        };
        assert_eq!(error.error_kind, winscard::ErrorKind::InternalError);
        assert!(error.description.contains("SCardEstablishContext"), "{error}");
        assert!(error.description.contains(path), "{error}");
    }

    #[test]
    fn reader_state_update_keeps_event_count() {
        let mut state = ScardReaderState::new(ptr::null(), &reader_state(0));
        // Three card insertion and removal events, `SCARD_STATE_CHANGED` and `SCARD_STATE_PRESENT`.
        state.dw_event_state = 0x0003_0022;
        let mut updated = reader_state(0);

        state.update(&mut updated).unwrap();

        // oracle: spec pcsc-lite API documentation §SCardGetStatusChange: the upper 16 bits of `dwEventState` hold
        // the event count.
        assert_eq!(updated.event_state.bits(), 0x0003_0022);
    }

    // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_PROTOCOL_T0: the native protocol identifiers.
    // oracle: spec Microsoft Learn winscard.h §SCardConnectW function: `pdwActiveProtocol` is one established protocol,
    // or `SCARD_PROTOCOL_UNDEFINED` when a direct connection negotiated none.
    #[rstest]
    #[case::undefined(0x0, Protocol::UNDEFINED)]
    #[case::t0(0x1, Protocol::T0)]
    #[case::t1(0x2, Protocol::T1)]
    #[case::raw(0x4, Protocol::Raw)]
    // oracle: reference macOS 27.0.1 PCSC.framework: a direct connection returns the requested T=0 and T=1 bits.
    #[case::not_negotiated(0x3, Protocol::UNDEFINED)]
    fn active_protocol_is_translated(#[case] native: Dword, #[case] expected: Protocol) {
        assert_eq!(pcsc_lite_protocol_to_win_scard(native).unwrap(), expected);
    }

    // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_PROTOCOL_T0: the native protocol identifiers.
    #[rstest]
    #[case::t0(ShareMode::Shared, Protocol::T0, 0x1)]
    #[case::t1(ShareMode::Shared, Protocol::T1, 0x2)]
    #[case::raw(ShareMode::Shared, Protocol::Raw, 0x4)]
    #[case::iso(ShareMode::Shared, Protocol::T0 | Protocol::T1, 0x3)]
    // oracle: reference pcsc-lite src/winscard.c §SCardConnect: a requested RAW wins over T=0 and T=1.
    #[case::iso_with_raw(ShareMode::Shared, Protocol::T0 | Protocol::T1 | Protocol::Raw, 0x3)]
    // oracle: reference macOS 27.0.1 PCSC.framework: a direct connection with 0 fails with `SCARD_E_INVALID_VALUE`, and
    // one with T=0 and T=1 succeeds.
    #[cfg_attr(target_os = "macos", case::none_direct(ShareMode::Direct, Protocol::UNDEFINED, 0x3))]
    // oracle: reference pcsc-lite src/winscard.c §SCardConnect: a direct connection accepts 0.
    #[cfg_attr(
        not(target_os = "macos"),
        case::none_direct(ShareMode::Direct, Protocol::UNDEFINED, 0x0)
    )]
    // oracle: spec Microsoft Learn winscard.h §SCardConnectW function: `dwPreferredProtocols` may be 0 only with
    // `SCARD_SHARE_DIRECT`, so the native library has to see and reject the 0.
    #[case::none_shared(ShareMode::Shared, Protocol::UNDEFINED, 0x0)]
    fn requested_protocols_are_translated(
        #[case] share_mode: ShareMode,
        #[case] requested: Protocol,
        #[case] expected: Dword,
    ) {
        assert_eq!(win_scard_protocols_to_pcsc_lite(share_mode, requested), expected);
    }

    // oracle: spec pcsc-lite src/PCSC/pcsclite.h.in §SCARD_UNKNOWN: the native state flags.
    // oracle: spec Microsoft Learn winscard.h §SCardStatusW function: the state is `SCARD_NEGOTIABLE` while the card
    // awaits PTS negotiation, and `SCARD_SPECIFIC` once a protocol is established.
    #[rstest]
    #[case::none(0x0, Protocol::UNDEFINED, State::Unknown)]
    #[case::unknown(0x1, Protocol::UNDEFINED, State::Unknown)]
    #[case::powered(0x14, Protocol::UNDEFINED, State::Powered)]
    // oracle: reference pcsc-lite src/eventhandler.c: the states that the daemon reports.
    #[case::absent(0x2, Protocol::UNDEFINED, State::Absent)]
    #[case::present(0x4, Protocol::UNDEFINED, State::Present)]
    #[case::swallowed(0x0C, Protocol::UNDEFINED, State::Swallowed)]
    #[case::negotiable(0x34, Protocol::UNDEFINED, State::Negotiable)]
    #[case::negotiable_with_protocol(0x34, Protocol::T0, State::Specific)]
    // oracle: reference macOS 27.0.1 PCSC.framework: shared T=1, shared RAW, and direct connections to a YubiKey.
    #[case::macos_shared_t1(0x54, Protocol::T1, State::Specific)]
    #[case::macos_shared_raw(0x34, Protocol::Raw, State::Specific)]
    #[case::macos_direct(0x4, Protocol::Raw, State::Present)]
    // oracle: reference pcsc-lite src/winscard_clnt.c §SCardStatus: the upper bits hold the event counter.
    #[case::absent_after_events(0x0003_0002, Protocol::UNDEFINED, State::Absent)]
    #[case::present_after_events(0x0003_0004, Protocol::UNDEFINED, State::Present)]
    #[case::negotiable_after_events(0x0003_0034, Protocol::UNDEFINED, State::Negotiable)]
    fn card_state_is_translated(#[case] native: Dword, #[case] protocol: Protocol, #[case] expected: State) {
        assert_eq!(pcsc_lite_state_to_win_scard(native, protocol), expected);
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
}
