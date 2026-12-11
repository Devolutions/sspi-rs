#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::iter::once;
use std::mem::size_of;
use std::ptr::NonNull;
use std::slice::from_raw_parts_mut;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::{fmt, ptr};

use ffi_types::LpCVoid;
use ffi_types::winscard::{LpScardIoRequest, ScardContext, ScardHandle, ScardIoRequest};
use uuid::Uuid;
use winscard::winscard::{AttributeId, IoRequest, Protocol, State, WinScard, WinScardContext};
use winscard::{Error, ErrorKind, WinScardResult};

/// Scard context handle representation.
///
/// Additionally, it holds allocated buffers and created smart card handles.
/// We need them because during the smart card context deletion, we need to free all allcated resources.
pub(super) struct WinScardContextHandle {
    /// Context of the emulated smart card.
    scard_context: Box<dyn WinScardContext>,
    /// Created smart card handles during the API usage.
    scards: Vec<ScardHandle>,
    /// Buffers allocated in our smart card context and not yet freed.
    ///
    /// INVARIANT: Every pointer was returned by `libc::malloc` and has not been freed.
    allocations: Vec<*mut u8>,
}

impl fmt::Debug for WinScardContextHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinScardContextHandle")
            .field("scards", &self.scards)
            .field("allocations", &self.allocations)
            .field("scard_context", &"<scard context obj>")
            .finish()
    }
}

impl WinScardContextHandle {
    /// Creates a new [WinScardContextHandle] based on the provided inner scard context.
    pub(super) fn with_scard_context(scard_context: Box<dyn WinScardContext>) -> Self {
        Self {
            scard_context,
            scards: Vec::new(),
            allocations: Vec::new(),
        }
    }

    /// Returns the shared reference to the inner [WinScardContext].
    pub(super) fn scard_context(&self) -> &dyn WinScardContext {
        self.scard_context.as_ref()
    }

    /// Adds a new [ScardHandle] to the context handles.
    pub(super) fn add_scard(&mut self, scard: ScardHandle) -> WinScardResult<()> {
        if scard == 0 {
            return Err(Error::new(ErrorKind::InvalidHandle, "ScardHandle can not be NULL"));
        }

        self.scards.push(scard);

        Ok(())
    }

    /// Removes the [ScardHandle] from the scard context.
    #[instrument(level = "debug", ret)]
    pub(super) fn remove_scard(&mut self, scard: ScardHandle) -> bool {
        if let Some(index) = self.scards.iter().position(|x| *x == scard) {
            self.scards.remove(index);

            true
        } else {
            false
        }
    }

    /// Allocated a new buffer inside the scard context.
    #[instrument(level = "debug", ret)]
    pub(super) fn allocate_buffer(&mut self, size: usize) -> WinScardResult<*mut u8> {
        // SAFETY: Memory allocation is safe. Moreover, we check for the null value below.
        let buff = unsafe { libc::malloc(size).cast::<u8>() };
        if buff.is_null() {
            return Err(Error::new(ErrorKind::NoMemory, format!("cannot allocate {size} bytes")));
        }
        self.allocations.push(buff);

        Ok(buff)
    }

    /// Deletes the buffer inside the scard context.
    #[instrument(level = "debug", ret)]
    pub(super) fn free_buffer(&mut self, buff: LpCVoid) -> bool {
        if let Some(index) = self.allocations.iter().position(|x| ptr::addr_eq(*x, buff)) {
            let buff = self.allocations.remove(index);

            // SAFETY: `allocations` contains only pointers returned by `libc::malloc` and not yet freed,
            // and `buff` was just removed from it, so it is freed once.
            unsafe { libc::free(buff.cast()) }

            true
        } else {
            false
        }
    }

    /// Returns the icon of the specified reader.
    pub(super) fn get_reader_icon(
        &mut self,
        reader: &str,
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'_>> {
        let reader_icon = self.scard_context.reader_icon(reader)?.as_ref().to_vec();

        self.write_to_out_buf(&reader_icon, buffer_type)
    }

    /// Lists readers.
    #[instrument(level = "debug", ret)]
    pub(super) fn list_readers(&mut self, buffer_type: RequestedBufferType<'_>) -> WinScardResult<OutBuffer<'_>> {
        let readers: Vec<_> = self
            .scard_context()
            .list_readers()?
            .into_iter()
            .map(|i| i.to_string())
            .collect();

        self.write_multi_string(&readers, buffer_type)
    }

    /// Lists readers but the resulting buffers contain wide strings.
    #[instrument(level = "debug", ret)]
    pub(super) fn list_readers_wide(&mut self, buffer_type: RequestedBufferType<'_>) -> WinScardResult<OutBuffer<'_>> {
        let readers: Vec<_> = self
            .scard_context()
            .list_readers()?
            .into_iter()
            .map(|i| i.to_string())
            .collect();

        self.write_multi_string_wide(&readers, buffer_type)
    }

    /// Lists cards.
    #[instrument(level = "debug", ret)]
    pub(super) fn list_cards(
        &mut self,
        atr: Option<&[u8]>,
        required_interfaces: Option<&[Uuid]>,
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'_>> {
        let cards: Vec<_> = self
            .scard_context()
            .list_cards(atr, required_interfaces)?
            .into_iter()
            .map(|i| i.to_string())
            .collect();

        self.write_multi_string(&cards, buffer_type)
    }

    /// Lists readers but the resulting buffers contain wide strings.
    #[instrument(level = "debug", ret)]
    pub(super) fn list_cards_wide(
        &mut self,
        atr: Option<&[u8]>,
        required_interfaces: Option<&[Uuid]>,
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'_>> {
        let cards: Vec<_> = self
            .scard_context()
            .list_cards(atr, required_interfaces)?
            .into_iter()
            .map(|i| i.to_string())
            .collect();

        self.write_multi_string_wide(&cards, buffer_type)
    }

    /// Reads smart card cache.
    #[instrument(level = "debug", ret)]
    pub(super) fn read_cache(
        &mut self,
        card_id: Uuid,
        freshness_counter: u32,
        key: &str,
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'_>> {
        let cached_value = self
            .scard_context()
            .read_cache(card_id, freshness_counter, key)?
            .to_vec();

        self.write_to_out_buf(cached_value.as_ref(), buffer_type)
    }

    /// Converts provided strings to the C-multi-string and saves it.
    #[instrument(level = "debug", ret)]
    pub(super) fn write_multi_string(
        &mut self,
        values: &[String],
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'static>> {
        let data: Vec<_> = values
            .iter()
            .flat_map(|reader| reader.as_bytes().iter().cloned().chain(once(0)))
            .chain(once(0))
            .collect();

        self.write_to_out_buf(&data, buffer_type)
    }

    /// Converts provided strings to the C-multi-string and saves it but the resulting buffers contain
    /// wide strings.
    #[instrument(level = "debug", ret)]
    pub(super) fn write_multi_string_wide(
        &mut self,
        values: &[String],
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'static>> {
        let data: Vec<_> = values
            .iter()
            .flat_map(|reader| reader.encode_utf16().chain(once(0)).flat_map(|i| i.to_le_bytes()))
            .chain([0, 0])
            .collect();

        self.write_to_out_buf(&data, buffer_type)
    }

    /// Saves the provided data in the [OutBuffer] based on the [RequestedBufferType].
    pub(super) fn write_to_out_buf(
        &mut self,
        data: &[u8],
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'static>> {
        Ok(match buffer_type {
            RequestedBufferType::Buf(buf) => {
                let Some(buf) = buf.get_mut(0..data.len()) else {
                    return Err(Error::new(
                        ErrorKind::InsufficientBuffer,
                        format!(
                            "provided buffer is too small to fill the requested attribute into: buffer len: {}, attribute data len: {}.",
                            buf.len(),
                            data.len()
                        ),
                    ));
                };

                buf.copy_from_slice(data);

                OutBuffer::Written(data.len())
            }
            RequestedBufferType::Length => OutBuffer::DataLen(data.len()),
            RequestedBufferType::Allocate => {
                let allocated = self.allocate_buffer(data.len())?;
                // The allocation is uninitialized, so it is filled through the raw pointer before a slice refers to it.
                //
                // SAFETY: `allocated` was just allocated with room for `data.len()` bytes, so it cannot overlap `data`.
                unsafe { allocated.copy_from_nonoverlapping(data.as_ptr(), data.len()) };
                // SAFETY: The `data.len()` bytes at `allocated` are allocated and initialized by the copy above.
                let buf = unsafe { from_raw_parts_mut(allocated, data.len()) };

                OutBuffer::Allocated(buf)
            }
        })
    }
}

impl Drop for WinScardContextHandle {
    fn drop(&mut self) {
        // [SCardReleaseContext](https://learn.microsoft.com/en-us/windows/win32/api/winscard/nf-winscard-scardreleasecontext)
        // ...freeing any resources allocated under that context, including SCARDHANDLE objects
        for scard in &self.scards {
            release_scard(*scard);
        }
        // ...and memory allocated using the SCARD_AUTOALLOCATE length designator.
        for buff in &self.allocations {
            // SAFETY: `allocations` contains only pointers returned by `libc::malloc` and not yet freed.
            unsafe {
                libc::free(buff.cast());
            }
        }
    }
}

/// Represents how and what data the user want to extract.
#[derive(Debug)]
pub(super) enum RequestedBufferType<'data> {
    /// This means the user wants the data filled in the provided buffer.
    Buf(&'data mut [u8]),
    /// The user want to query only the data length.
    Length,
    /// The user wants the data to be allocated by the library and returned from the function.
    Allocate,
}

/// Represent the requested data buffer from the smart card.
///
/// The user can request some data from the smart card. For example, `SCardReadCache` or `SCardGetAttrib` functions.
/// However, buffer handling can be tricky in such situations. The user may want to allocate the memory
/// or ask us to do it. This enum aimed to solve this complexity.
#[derive(Debug)]
pub(super) enum OutBuffer<'data> {
    /// The data has been written into provided buffer by [RequestedBufferType::Buf].
    Written(usize),
    /// The user wants to know the requested data length to allocate the corresponding buffer in the future.
    DataLen(usize),
    /// Allocated buffer.
    ///
    /// The inner buffer is leaked and the user should free it using the `SCardFreeMemory` function.
    Allocated(&'data mut [u8]),
}

/// Represents the smart card status.
///
/// This structure is aimed to represent smart card status data on the FFI layer.
#[derive(Debug)]
pub(super) struct FfiScardStatus<'data> {
    /// List of display names (multi-string) by which the currently connected reader is known.
    pub readers: OutBuffer<'data>,
    /// Buffer that receives the ATR string from the currently inserted card, if available.
    ///
    /// [ATR string](https://learn.microsoft.com/en-us/windows/win32/secgloss/a-gly).
    pub atr: OutBuffer<'data>,
    /// Current state of the smart card in the reader.
    pub state: State,
    /// Current protocol, if any. The returned value is meaningful only if the returned value of pdwState is SCARD_SPECIFICMODE.
    pub protocol: Protocol,
}

/// Scard handle representation.
///
/// It also holds the handle of the smart card context to which it belongs.
pub(super) struct WinScardHandle {
    /// The emulated smart card.
    scard: Box<dyn WinScard>,
    /// Handle of the smart card context to which it belongs.
    context: ScardContext,
}

impl fmt::Debug for WinScardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinScardContextHandle")
            .field("context", &self.context)
            .field("scard", &"<scard obj>")
            .finish()
    }
}

impl WinScardHandle {
    /// Creates a new [WinSCardHandle] based on the provided data.
    pub(super) fn new(scard: Box<dyn WinScard>, context: ScardContext) -> Self {
        Self { scard, context }
    }

    /// Returns the [WinScard] handle.
    pub(super) fn scard(&self) -> &dyn WinScard {
        self.scard.as_ref()
    }

    /// Returns the mutable [WinScard] handle.
    pub(super) fn scard_mut(&mut self) -> &mut dyn WinScard {
        self.scard.as_mut()
    }

    /// Returns mutable reference to the parent [WinScardContextHandle].
    ///
    /// # Safety
    ///
    /// The context of this card handle must not be released while the returned reference is in use.
    pub(super) unsafe fn context<'context>(&self) -> WinScardResult<&'context mut WinScardContextHandle> {
        // SAFETY: The context is not released while the returned reference is in use, per the safety preconditions.
        unsafe { raw_scard_context_handle_to_scard_context_handle(self.context) }
    }

    /// Returns the requested smart card attribute.
    ///
    /// # Safety
    ///
    /// The context of this card handle must not be released during this call.
    #[instrument(level = "debug", ret)]
    pub(super) unsafe fn get_attribute(
        &self,
        attribute_id: AttributeId,
        buffer_type: RequestedBufferType<'_>,
    ) -> WinScardResult<OutBuffer<'_>> {
        let data = self.scard().get_attribute(attribute_id)?;

        // SAFETY: The context is not released during this call, per the safety preconditions.
        unsafe { self.context() }?.write_to_out_buf(data.as_ref(), buffer_type)
    }

    /// Returns smart card status.
    ///
    /// # Safety
    ///
    /// The context of this card handle must not be released during this call.
    #[instrument(level = "debug", ret)]
    pub(super) unsafe fn status(
        &mut self,
        readers_buf_type: RequestedBufferType<'_>,
        atr_but_type: RequestedBufferType<'_>,
    ) -> WinScardResult<FfiScardStatus<'_>> {
        let status = self.scard().status()?;
        let readers: Vec<_> = status.readers.into_iter().map(|r| r.to_string()).collect();
        // SAFETY: The context is not released during this call, per the safety preconditions.
        let context = unsafe { self.context() }?;

        let readers = context.write_multi_string(&readers, readers_buf_type)?;
        let atr = match context.write_to_out_buf(status.atr.as_ref(), atr_but_type) {
            Ok(atr) => atr,
            Err(err) => {
                // The caller does not free the buffers of a failed call.
                if let OutBuffer::Allocated(readers) = readers {
                    context.free_buffer(readers.as_ptr().cast());
                }
                return Err(err);
            }
        };

        Ok(FfiScardStatus {
            readers,
            atr,
            state: status.state,
            protocol: status.protocol,
        })
    }

    /// Returns smart card status but all strings are wide.
    ///
    /// # Safety
    ///
    /// The context of this card handle must not be released during this call.
    #[instrument(level = "debug", ret)]
    pub(super) unsafe fn status_wide(
        &mut self,
        readers_buf_type: RequestedBufferType<'_>,
        atr_but_type: RequestedBufferType<'_>,
    ) -> WinScardResult<FfiScardStatus<'_>> {
        let status = self.scard().status()?;
        let readers: Vec<_> = status.readers.into_iter().map(|r| r.to_string()).collect();
        // SAFETY: The context is not released during this call, per the safety preconditions.
        let context = unsafe { self.context() }?;

        let readers = context.write_multi_string_wide(&readers, readers_buf_type)?;
        let atr = match context.write_to_out_buf(status.atr.as_ref(), atr_but_type) {
            Ok(atr) => atr,
            Err(err) => {
                // The caller does not free the buffers of a failed call.
                if let OutBuffer::Allocated(readers) = readers {
                    context.free_buffer(readers.as_ptr().cast());
                }
                return Err(err);
            }
        };

        Ok(FfiScardStatus {
            readers,
            atr,
            state: status.state,
            protocol: status.protocol,
        })
    }
}

/// The last handle value issued by any [HandleRegistry].
///
/// All registries share it, so a context handle value never equals a card handle value,
/// and a value of the wrong kind fails the lookup instead of resolving to an unrelated object.
static LAST_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Objects handed over to the caller as opaque WinSCard handle values.
///
/// Handle values are never reused, so a released value and a value that was never issued fail the lookup
/// instead of reaching freed or arbitrary memory.
/// Objects are kept behind raw pointers rather than in a `Box`, because moving a `Box` asserts unique access,
/// which would invalidate the references that calls resolved through the registry.
struct HandleRegistry<T> {
    live: HashMap<usize, NonNull<T>>,
}

// SAFETY: The registry owns each object like a `Box` and hands it out only through `unsafe` resolvers.
// `T` itself may not be `Send`, because the `WinScard` traits do not require it: WinSCard callers choose the threads
// that use and release a handle, and the exported functions require that a handle is not released while another call uses it.
unsafe impl<T> Send for HandleRegistry<T> {}

impl<T> HandleRegistry<T> {
    fn new() -> Self {
        Self { live: HashMap::new() }
    }

    /// Takes ownership of `object` and returns its new handle value.
    fn register(&mut self, object: T) -> WinScardResult<usize> {
        let last = LAST_HANDLE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| last.checked_add(1))
            .map_err(|_| Error::new(ErrorKind::InternalError, "smart card handle values are exhausted"))?;
        // `fetch_update` succeeded, so `last + 1` did not overflow.
        let handle = last + 1;
        self.live.insert(handle, NonNull::from(Box::leak(Box::new(object))));

        Ok(handle)
    }

    /// Returns the object registered under `handle`.
    fn get(&self, handle: usize) -> WinScardResult<NonNull<T>> {
        self.live
            .get(&handle)
            .copied()
            .ok_or_else(|| Error::new(ErrorKind::InvalidHandle, "smart card handle is not registered"))
    }

    /// Unregisters `handle` and returns the object to free.
    fn remove(&mut self, handle: usize) -> Option<Box<T>> {
        let object = self.live.remove(&handle)?;

        // SAFETY: `object` comes from `Box::leak` in `register`, and removing it from `live` hands its ownership back once.
        Some(unsafe { Box::from_raw(object.as_ptr()) })
    }
}

static SCARD_CONTEXTS: LazyLock<Mutex<HandleRegistry<WinScardContextHandle>>> =
    LazyLock::new(|| Mutex::new(HandleRegistry::new()));

static SCARD_HANDLES: LazyLock<Mutex<HandleRegistry<WinScardHandle>>> =
    LazyLock::new(|| Mutex::new(HandleRegistry::new()));

/// Locks `registry`, which every operation leaves consistent with a single map call, so a poisoned lock is still usable.
fn lock<T>(registry: &Mutex<HandleRegistry<T>>) -> MutexGuard<'_, HandleRegistry<T>> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Hands `context` over to the caller and returns its handle value.
pub(super) fn register_context(context: WinScardContextHandle) -> WinScardResult<ScardContext> {
    lock(&SCARD_CONTEXTS).register(context)
}

/// Frees the context registered under `context` and its card handles and buffers.
///
/// Returns `false` when nothing is registered under `context`.
pub(super) fn release_context(context: ScardContext) -> bool {
    let removed = lock(&SCARD_CONTEXTS).remove(context);
    // The context is freed here, after the registry lock is released, because freeing it releases its card handles.
    removed.is_some()
}

/// Hands `scard` over to the caller and returns its handle value.
pub(super) fn register_scard(scard: WinScardHandle) -> WinScardResult<ScardHandle> {
    lock(&SCARD_HANDLES).register(scard)
}

/// Frees the card handle registered under `scard`.
///
/// Returns `false` when nothing is registered under `scard`.
pub(super) fn release_scard(scard: ScardHandle) -> bool {
    let removed = lock(&SCARD_HANDLES).remove(scard);
    removed.is_some()
}

/// Resolves the scard handle to the `&mut dyn WinScard`.
///
/// A released or never issued `handle` fails with [`ErrorKind::InvalidHandle`].
///
/// # Safety
///
/// `handle` must not be released while the returned reference is in use.
pub(super) unsafe fn scard_handle_to_winscard<'a>(handle: ScardHandle) -> WinScardResult<&'a mut dyn WinScard> {
    // SAFETY: `handle` is not released while the returned reference is in use, per the safety preconditions.
    let scard = unsafe { raw_scard_handle_to_scard_handle(handle) }?;

    Ok(scard.scard.as_mut())
}

/// Resolves the raw scard handle to the [&mut WinScardHandle].
///
/// A released or never issued `h_card` fails with [`ErrorKind::InvalidHandle`].
///
/// # Safety
///
/// `h_card` must not be released while the returned reference is in use.
pub(super) unsafe fn raw_scard_handle_to_scard_handle<'a>(
    h_card: ScardHandle,
) -> WinScardResult<&'a mut WinScardHandle> {
    let mut h_card_ptr = lock(&SCARD_HANDLES).get(h_card)?;

    // SAFETY: The registry owns the card handle until `h_card` is released, which does not happen while the
    // returned reference is in use, per the safety preconditions.
    Ok(unsafe { h_card_ptr.as_mut() })
}

/// Resolves the raw scard context handle to the [&mut WinScardContextHandle].
///
/// A released or never issued `h_context` fails with [`ErrorKind::InvalidHandle`].
///
/// # Safety
///
/// `h_context` must not be released while the returned reference is in use.
pub(super) unsafe fn raw_scard_context_handle_to_scard_context_handle<'a>(
    h_context: ScardContext,
) -> WinScardResult<&'a mut WinScardContextHandle> {
    let mut h_context_ptr = lock(&SCARD_CONTEXTS).get(h_context)?;

    // SAFETY: The registry owns the context until `h_context` is released, which does not happen while the
    // returned reference is in use, per the safety preconditions.
    Ok(unsafe { h_context_ptr.as_mut() })
}

/// Resolves the raw scard context handle to the `&mut dyn WinScardContext`.
///
/// A released or never issued `handle` fails with [`ErrorKind::InvalidHandle`].
///
/// # Safety
///
/// `handle` must not be released while the returned reference is in use.
pub(super) unsafe fn scard_context_to_winscard_context<'a>(
    handle: ScardContext,
) -> WinScardResult<&'a mut dyn WinScardContext> {
    // SAFETY: `handle` is not released while the returned reference is in use, per the safety preconditions.
    let context = unsafe { raw_scard_context_handle_to_scard_context_handle(handle) }?;

    Ok(context.scard_context.as_mut())
}

/// Copies data from the Rust [IoRequest] to the C `SCARD_IO_REQUEST` ([LpScardIoRequest]).
///
/// [SCARD_IO_REQUEST](https://learn.microsoft.com/en-us/windows/win32/api/winscard/ns-winscard-scard_io_request):
/// "cbPciLength: Length, in bytes, of the SCARD_IO_REQUEST structure plus any following PCI-specific information."
///
/// # Safety
///
/// `scard_io_request` must point to a valid `ScardIoRequest` structure, and the structure together with the PCI bytes
/// that follow it must be valid for writes of `cb_pci_length` bytes.
pub(super) unsafe fn copy_io_request_to_scard_io_request(
    io_request: &IoRequest,
    scard_io_request: LpScardIoRequest,
) -> WinScardResult<()> {
    const HEADER_LEN: usize = 4 /* dwProtocol */ + 4 /* cbPciLength */;
    const _: () = assert!(size_of::<ScardIoRequest>() == HEADER_LEN);

    if scard_io_request.is_null() {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "scard_io_request cannot be null",
        ));
    }

    let pci_info_len = io_request.pci_info.len();
    let required_len = HEADER_LEN
        .checked_add(pci_info_len)
        .ok_or_else(|| Error::new(ErrorKind::InsufficientBuffer, "PCI info is too long"))?;
    // SAFETY: `scard_io_request` is guaranteed to be non-null due to the prior check.
    let cb_pci_length = unsafe { (*scard_io_request).cb_pci_length };
    let available_len = usize::try_from(cb_pci_length)?;

    if !(required_len <= available_len) {
        return Err(Error::new(
            ErrorKind::InsufficientBuffer,
            format!(
                "ScardIoRequest::cb_pci_length is too small: expected at least {required_len} but got {available_len}"
            ),
        ));
    }

    // SAFETY: `scard_io_request` is guaranteed to be non-null due to the prior check.
    unsafe {
        (*scard_io_request).dw_protocol = io_request.protocol.bits();
    }

    // SAFETY: `scard_io_request` is guaranteed to be non-null due to the prior check.
    unsafe {
        (*scard_io_request).cb_pci_length = required_len.try_into()?;
    }

    // SAFETY: `scard_io_request` is a valid non-null pointer to a `ScardIoRequest`, and the PCI data
    // immediately follows the structure in memory.
    let pci_buffer_ptr = unsafe { (scard_io_request.cast::<u8>()).add(HEADER_LEN) };
    // SAFETY: The caller provides `cb_pci_length - HEADER_LEN` writable bytes after the structure,
    // and `pci_info_len` does not exceed that due to the prior check.
    let pci_buffer = unsafe { from_raw_parts_mut(pci_buffer_ptr, pci_info_len) };
    pci_buffer.copy_from_slice(&io_request.pci_info);

    Ok(())
}

#[cfg(test)]
impl WinScardContextHandle {
    /// Returns the number of buffers allocated in this context and not yet freed.
    pub(super) fn allocation_count(&self) -> usize {
        self.allocations.len()
    }
}
