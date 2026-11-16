use std::slice::{from_raw_parts, from_raw_parts_mut};

pub use ffi_types::sspi::{PSecBuffer, PSecBufferDesc, SecBuffer, SecBufferDesc};
use libc::c_char;
use sspi::{Error, ErrorKind, Result, SecurityBuffer, SecurityBufferType};

/// # Safety
///
/// * The input pointer can be null.
/// * If the input pointer is non-null, then it must point to the valid [SecBufferDesc] structure. Moreover,
///   the user have to ensure that the pointer is [convertible to a reference](https://doc.rust-lang.org/std/ptr/index.html#pointer-to-reference-conversion).
pub unsafe fn sec_buffer_desc_to_security_buffers(p_input: PSecBufferDesc) -> Result<Vec<SecurityBuffer>> {
    // SAFETY: `p_input` is either null or a valid pointer to `SecBufferDesc` convertible to a reference.
    if let Some(input) = unsafe { p_input.as_ref() } {
        let p_buffers = input.p_buffers;
        let c_buffers = input.c_buffers;

        let sec_buffers = if p_buffers.is_null() {
            &[]
        } else {
            let c_buffers_usize = c_buffers.try_into()?;
            // SAFETY:
            // - `p_buffers` is guaranteed to be non-null due to the prior check.
            // - The memory region `p_buffers` points to is valid for reads of `c_buffers` elements.
            unsafe { from_raw_parts(p_buffers, c_buffers_usize) }
        };

        // SAFETY: FFI call with no outstanding preconditions.
        Ok(unsafe { p_sec_buffers_to_security_buffers(sec_buffers)? })
    } else {
        Ok(Vec::new())
    }
}

/// # Safety
///
/// The `raw_buffers` must be an array of valid `SecBuffer` structures.
/// Each `SecBuffer` must have a valid `pv_buffer` pointer field that is valid for reads of `cb_buffer` bytes.
#[allow(clippy::useless_conversion)]
pub(crate) unsafe fn p_sec_buffers_to_security_buffers(raw_buffers: &[SecBuffer]) -> Result<Vec<SecurityBuffer>> {
    raw_buffers
        .iter()
        .map(|raw_buffer| {
            Ok(SecurityBuffer {
                buffer: if raw_buffer.pv_buffer.is_null() {
                    Vec::new()
                } else {
                    let cb_buffer_usize = raw_buffer.cb_buffer.try_into()?;
                    // SAFETY:
                    // - `raw_buffer.pv_buffer` is guaranteed to be non-null due to the prior check.
                    // - The memory region `raw_buffer.pv_buffer` points to is valid for reads of `raw_buffer.cb_buffer` elements.
                    unsafe { from_raw_parts(raw_buffer.pv_buffer.cast::<u8>(), cb_buffer_usize) }.to_vec()
                },
                buffer_type: SecurityBufferType::try_from(raw_buffer.buffer_type)
                    .map_err(|err| Error::new(ErrorKind::InvalidToken, err.description))?,
            })
        })
        .collect::<Result<Vec<SecurityBuffer>>>()
}

/// Copies buffers from `from_buffers` to the `c_buffers` security buffers of `to_buffers`.
///
/// If `to_buffers` has fewer buffers than `from_buffers`, the function fails with [`ErrorKind::BufferTooSmall`] and writes nothing.
/// When `allocate` is `false`, a non-null `to_buffers[i].pv_buffer` is a caller-provided buffer of `to_buffers[i].cb_buffer` bytes.
/// If any of them is too small for its data, the function fails with [`ErrorKind::BufferTooSmall`] and writes nothing.
///
/// # Safety
///
/// The `to_buffers` must be a valid pointer to an array of `c_buffers` security buffers.
/// Additionally, if `allocate` is `false`, each non-null `to_buffers[i].pv_buffer` must be a valid pointer for writes of `to_buffers[i].cb_buffer` bytes.
pub(crate) unsafe fn copy_to_c_sec_buffer(
    to_buffers: PSecBuffer,
    c_buffers: u32,
    from_buffers: &[SecurityBuffer],
    allocate: bool,
) -> Result<()> {
    if to_buffers.is_null() {
        return Err(Error::new(ErrorKind::InvalidParameter, "to_buffers cannot be null"));
    }

    let c_buffers = usize::try_from(c_buffers)?;
    if !(from_buffers.len() <= c_buffers) {
        return Err(Error::new(
            ErrorKind::BufferTooSmall,
            format!(
                "{c_buffers} output buffers are too few for {} buffers",
                from_buffers.len()
            ),
        ));
    }

    // SAFETY:
    // - `to_buffers` is guaranteed to be non-null due to the prior check.
    // - The memory region `to_buffers` points to is valid for writes of `c_buffers` elements, which are at least `from_buffers.len()`.
    let to_buffers = unsafe { from_raw_parts_mut(to_buffers, from_buffers.len()) };

    if !allocate {
        for (buffer, to_buffer) in from_buffers.iter().zip(to_buffers.iter()) {
            let capacity = usize::try_from(to_buffer.cb_buffer)?;
            if !to_buffer.pv_buffer.is_null() && !(buffer.buffer.len() <= capacity) {
                return Err(Error::new(
                    ErrorKind::BufferTooSmall,
                    format!(
                        "output buffer of {capacity} bytes is too small for {} bytes",
                        buffer.buffer.len()
                    ),
                ));
            }
        }
    }

    for (buffer, to_buffer) in from_buffers.iter().zip(to_buffers.iter_mut()) {
        let buffer_size = buffer.buffer.len();
        to_buffer.cb_buffer = buffer_size.try_into()?;
        to_buffer.buffer_type = buffer.buffer_type.into();
        if allocate || to_buffer.pv_buffer.is_null() {
            // SAFETY: Memory allocation is safe.
            to_buffer.pv_buffer = unsafe { libc::malloc(buffer_size) }.cast::<c_char>();

            if to_buffer.pv_buffer.is_null() {
                return Err(Error::new(
                    ErrorKind::InsufficientMemory,
                    format!("coudln't allocate {buffer_size} bytes"),
                ));
            }
        }

        let p_buffer = buffer.buffer.as_ptr().cast::<c_char>();
        // SAFETY:
        // - `pv_buffer` is guaranteed to be non-null dues to prior check.
        // - The memory region `pv_buffer` points to is valid for writes of `buffer_size` elements.
        unsafe { p_buffer.copy_to(to_buffer.pv_buffer, buffer_size) }
    }

    Ok(())
}
