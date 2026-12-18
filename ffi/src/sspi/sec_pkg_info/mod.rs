#[cfg(test)]
#[expect(
    clippy::undocumented_unsafe_blocks,
    reason = "undocumented unsafe is acceptable in tests"
)]
mod tests;

use std::ffi::CStr;
use std::mem::size_of;
use std::ptr::copy_nonoverlapping;
use std::slice;

use ffi_types::sspi::SecurityStatus;
pub use ffi_types::sspi::{
    EnumerateSecurityPackagesFnA, EnumerateSecurityPackagesFnW, PSecPkgInfoA, PSecPkgInfoW,
    QuerySecurityPackageInfoFnA, QuerySecurityPackageInfoFnW, SecChar, SecPkgInfoA, SecPkgInfoW, SecWChar,
};
use sspi::{
    Error, ErrorKind, KERBEROS_VERSION, PackageInfo, Result, U16CString, Utf16String, Utf16StringExt,
    enumerate_security_packages,
};
#[cfg(windows)]
use symbol_rename_macro::rename_symbol;

pub struct RawSecPkgInfoW(pub *mut SecPkgInfoW);

impl TryFrom<PackageInfo> for RawSecPkgInfoW {
    type Error = Error;

    fn try_from(pkg_info: PackageInfo) -> Result<Self> {
        allocate_sec_pkg_infos_w(slice::from_ref(&pkg_info)).map(Self)
    }
}

pub struct RawSecPkgInfoA(pub *mut SecPkgInfoA);

impl TryFrom<PackageInfo> for RawSecPkgInfoA {
    type Error = Error;

    fn try_from(pkg_info: PackageInfo) -> Result<Self> {
        allocate_sec_pkg_infos_a(slice::from_ref(&pkg_info)).map(Self)
    }
}

/// Allocates one `malloc` block holding a [`SecPkgInfoW`] array for `packages`, followed by their names and comments.
///
/// The caller releases the block with a single `free`.
fn allocate_sec_pkg_infos_w(packages: &[PackageInfo]) -> Result<*mut SecPkgInfoW> {
    let strings = packages
        .iter()
        .map(|package| {
            (
                Utf16String::from_str(&package.name).into_vec_with_nul(),
                Utf16String::from_str(&package.comment).into_vec_with_nul(),
            )
        })
        .collect::<Vec<_>>();

    let infos_size = size_of::<SecPkgInfoW>() * packages.len();
    let strings_size = strings
        .iter()
        .map(|(name, comment)| (name.len() + comment.len()) * size_of::<SecWChar>())
        .sum::<usize>();

    // SAFETY: `malloc` has no preconditions.
    let raw_packages = unsafe { libc::malloc(infos_size + strings_size) };
    if raw_packages.is_null() {
        return Err(Error::new(
            ErrorKind::InsufficientMemory,
            "cannot allocate security package information",
        ));
    }

    let mut info_ptr = raw_packages.cast::<SecPkgInfoW>();
    // SAFETY: The allocation holds `infos_size` bytes of structures followed by the strings.
    let mut data_ptr = unsafe { raw_packages.add(infos_size) }.cast::<SecWChar>();

    for (package, (name, comment)) in packages.iter().zip(&strings) {
        let name_ptr = data_ptr;
        // SAFETY: The allocation reserves `name.len()` code units at `name_ptr`.
        unsafe { copy_nonoverlapping(name.as_ptr(), name_ptr, name.len()) };

        // SAFETY: The comment follows the name within the allocation.
        let comment_ptr = unsafe { name_ptr.add(name.len()) };
        // SAFETY: The allocation reserves `comment.len()` code units at `comment_ptr`.
        unsafe { copy_nonoverlapping(comment.as_ptr(), comment_ptr, comment.len()) };

        // SAFETY: The next package strings, if any, follow the comment within the allocation.
        data_ptr = unsafe { comment_ptr.add(comment.len()) };

        // SAFETY:
        // - `info_ptr` points to space reserved for one `SecPkgInfoW` and is aligned because `malloc` returns
        //   memory aligned for any fundamental type.
        // - `write` initializes the structure without reading or referencing the uninitialized memory.
        unsafe {
            info_ptr.write(SecPkgInfoW {
                f_capabilities: package.capabilities.bits(),
                w_version: u16::from(KERBEROS_VERSION),
                w_rpc_id: package.rpc_id,
                cb_max_token: package.max_token_len,
                name: name_ptr,
                comment: comment_ptr,
            })
        };

        // SAFETY: The next structure, if any, follows this one within the allocation.
        info_ptr = unsafe { info_ptr.add(1) };
    }

    Ok(raw_packages.cast())
}

/// Allocates one `malloc` block holding a [`SecPkgInfoA`] array for `packages`, followed by their names and comments.
///
/// The caller releases the block with a single `free`.
fn allocate_sec_pkg_infos_a(packages: &[PackageInfo]) -> Result<*mut SecPkgInfoA> {
    let infos_size = size_of::<SecPkgInfoA>() * packages.len();
    let strings_size = packages
        .iter()
        .map(|package| package.name.as_ref().len() + 1 /* null-terminator */ + package.comment.len() + 1 /* null-terminator */)
        .sum::<usize>();

    // SAFETY: `malloc` has no preconditions.
    let raw_packages = unsafe { libc::malloc(infos_size + strings_size) };
    if raw_packages.is_null() {
        return Err(Error::new(
            ErrorKind::InsufficientMemory,
            "cannot allocate security package information",
        ));
    }

    let mut info_ptr = raw_packages.cast::<SecPkgInfoA>();
    // SAFETY: The allocation holds `infos_size` bytes of structures followed by the strings.
    let mut data_ptr = unsafe { raw_packages.add(infos_size) }.cast::<u8>();

    for package in packages {
        let name_ptr = data_ptr;
        // SAFETY: The allocation reserves the name and its null-terminator at `name_ptr`.
        data_ptr = unsafe { write_c_string(name_ptr, package.name.as_ref()) };

        let comment_ptr = data_ptr;
        // SAFETY: The allocation reserves the comment and its null-terminator at `comment_ptr`.
        data_ptr = unsafe { write_c_string(comment_ptr, &package.comment) };

        // SAFETY:
        // - `info_ptr` points to space reserved for one `SecPkgInfoA` and is aligned because `malloc` returns
        //   memory aligned for any fundamental type.
        // - `write` initializes the structure without reading or referencing the uninitialized memory.
        unsafe {
            info_ptr.write(SecPkgInfoA {
                f_capabilities: package.capabilities.bits(),
                w_version: u16::from(KERBEROS_VERSION),
                w_rpc_id: package.rpc_id,
                cb_max_token: package.max_token_len,
                name: name_ptr.cast(),
                comment: comment_ptr.cast(),
            })
        };

        // SAFETY: The next structure, if any, follows this one within the allocation.
        info_ptr = unsafe { info_ptr.add(1) };
    }

    return Ok(raw_packages.cast());

    /// Writes `value` and a null-terminator at `dst` and returns the pointer past the terminator.
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes of `value.len() + 1` bytes.
    unsafe fn write_c_string(dst: *mut u8, value: &str) -> *mut u8 {
        // SAFETY: `dst` is valid for writes of `value.len()` bytes, per the safety preconditions.
        unsafe { copy_nonoverlapping(value.as_ptr(), dst, value.len()) };
        // SAFETY: `dst` is valid for writes of `value.len() + 1` bytes, per the safety preconditions.
        let terminator = unsafe { dst.add(value.len()) };
        // SAFETY: `terminator` is the last byte `dst` is valid for writes of.
        unsafe { terminator.write(0) };
        // SAFETY: The result points one past the written bytes.
        unsafe { terminator.add(1) }
    }
}

pub use ffi_types::sspi::{SecNegoInfoA, SecNegoInfoW};

/// The `EnumerateSecurityPackagesA` function returns an array of `SecPkgInfo` structures that provide
/// information about the `security packages` available to the client.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-enumeratesecuritypackagesa)
///
/// # Safety
///
/// - `pc_packages` must be a pointer that is valid for writes.
/// - `pp_package_info` must be a pointer that is valid for writes.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_EnumerateSecurityPackagesA"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn EnumerateSecurityPackagesA(
    pc_packages: *mut u32,
    pp_package_info: *mut PSecPkgInfoA,
) -> SecurityStatus {
    catch_panic! {
        check_null!(pc_packages);
        check_null!(pp_package_info);

        let packages = try_execute!(enumerate_security_packages());
        let package_count: u32 = try_execute!(packages.len().try_into(), ErrorKind::InvalidParameter);
        let raw_packages = try_execute!(allocate_sec_pkg_infos_a(&packages));

        // UNTESTED: the outputs are written only after the allocation succeeds, so a failed call leaves
        // `*pc_packages` and `*pp_package_info` as the caller set them; no test can make `malloc` fail.
        // Keep every fallible step above these writes.

        // SAFETY: `pc_packages` is guaranteed to be non-null due to the prior check.
        unsafe { *pc_packages = package_count; }
        // SAFETY: `pp_package_info` is guaranteed to be non-null due to the prior check.
        unsafe { *pp_package_info = raw_packages; }

        0
    }
}

/// The `EnumerateSecurityPackagesW` function returns an array of `SecPkgInfo` structures that provide
/// information about the `security packages` available to the client.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-enumeratesecuritypackagesw)
///
/// # Safety
///
/// - `pc_packages` must be a pointer that is valid for writes.
/// - `pp_package_info` must be a pointer that is valid for writes.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_EnumerateSecurityPackagesW"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn EnumerateSecurityPackagesW(
    pc_packages: *mut u32,
    pp_package_info: *mut *mut SecPkgInfoW,
) -> SecurityStatus {
    catch_panic! {
        check_null!(pc_packages);
        check_null!(pp_package_info);

        let packages = try_execute!(enumerate_security_packages());
        let package_count: u32 = try_execute!(packages.len().try_into(), ErrorKind::InvalidParameter);
        let raw_packages = try_execute!(allocate_sec_pkg_infos_w(&packages));

        // UNTESTED: the outputs are written only after the allocation succeeds, so a failed call leaves
        // `*pc_packages` and `*pp_package_info` as the caller set them; no test can make `malloc` fail.
        // Keep every fallible step above these writes.

        // SAFETY: `pc_packages` is guaranteed to be non-null due to the prior check.
        unsafe { *pc_packages = package_count; }
        // SAFETY: `pp_package_info` is guaranteed to be non-null due to the prior check.
        unsafe { *pp_package_info = raw_packages; }

        0
    }
}

/// Retrieves information about a specified `security package`. This information includes the bounds on
/// sizes of authentication information, credentials, and contexts.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-querysecuritypackageinfoa)
///
/// # Safety
///
/// `p_package_name` must be a non-null pointer to a valid, null-terminated C string representing package name.
/// `pp_package_name` must be a pointer that is valid both for reads and writes.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_QuerySecurityPackageInfoA"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn QuerySecurityPackageInfoA(
    p_package_name: *const SecChar,
    pp_package_info: *mut PSecPkgInfoA,
) -> SecurityStatus {
    catch_panic! {
        check_null!(p_package_name);
        check_null!(pp_package_info);

        let pkg_name = try_execute!(
            // SAFETY:
            // - `p_package_name` is guaranteed to be non-null due to the prior check.
            // - The memory region `p_package_name` contains a valid null-terminator at the end of string.
            // - The memory region `p_package_name` points to is valid for reads of bytes up to and including null-terminator.
            unsafe { CStr::from_ptr(p_package_name) }.to_str(),
            ErrorKind::InvalidParameter
        );

        let pkg_info = try_execute!(enumerate_security_packages())
            .into_iter()
            .find(|pkg| pkg.name.as_ref() == pkg_name);
        let pkg_info = try_execute!(pkg_info.ok_or_else(|| Error::new(
            ErrorKind::SecurityPackageNotFound,
            format!("security package '{pkg_name}' not found"),
        )));
        let pkg_info = try_execute!(RawSecPkgInfoA::try_from(pkg_info));
        // SAFETY: `pp_package_info` is guaranteed to be non-null due to the prior check.
        unsafe { *pp_package_info = pkg_info.0; }

        0
    }
}

/// Retrieves information about a specified `security package`. This information includes the bounds on
/// sizes of authentication information, credentials, and contexts.
///
/// [MSDN Reference](https://learn.microsoft.com/en-us/windows/win32/api/sspi/nf-sspi-querysecuritypackageinfow)
///
/// # Safety
///
/// `p_package_name` must be a non-null pointer to a valid, null-terminated C string representing package name
/// and must be properly aligned for `u16`.
/// `pp_package_name` must be a pointer that is valid both for reads and writes.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_QuerySecurityPackageInfoW"))]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn QuerySecurityPackageInfoW(
    p_package_name: *const SecWChar,
    pp_package_info: *mut PSecPkgInfoW,
) -> SecurityStatus {
    catch_panic! {
        check_null!(p_package_name);
        check_null!(pp_package_info);

        let pkg_name = try_execute!(
            // SAFETY:
            // - `p_package_name` is guaranteed to be non-null due to the prior check.
            // - The memory region `p_package_name` points to is properly aligned for `u16` reads
            //   (guaranteed by the Windows SSPI calling convention for `LPCWSTR`).
            // - The memory region `p_package_name` contains a sequence of valid `u16` values
            //   terminated by a null (`0u16`) value.
            // - The memory region `p_package_name` points to is valid for reads of `u16` values
            //   up to and including the null terminator.
            unsafe { U16CString::from_ptr_str(p_package_name) }.to_string().map_err(Error::from)
        );

        let pkg_info = try_execute!(enumerate_security_packages())
            .into_iter()
            .find(|pkg| pkg.name.to_string() == pkg_name);
        let pkg_info = try_execute!(pkg_info.ok_or_else(|| Error::new(
            ErrorKind::SecurityPackageNotFound,
            format!("security package '{pkg_name}' not found"),
        )));
        let pkg_info = try_execute!(RawSecPkgInfoW::try_from(pkg_info));
        // SAFETY: `pp_package_info` is guaranteed to be non-null due to the prior check.
        unsafe { *pp_package_info = pkg_info.0; }

        0
    }
}
