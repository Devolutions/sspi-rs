#![allow(non_snake_case)]

use std::ptr::{self, null};

pub use ffi_types::sspi::{
    AcceptSecurityContextFn, ApplyControlTokenFn, CompleteAuthTokenFn, DecryptMessageFn, DeleteSecurityContextFn,
    EncryptMessageFn, ExportSecurityContextFn, FreeContextBufferFn, FreeCredentialsHandleFn,
    ImpersonateSecurityContextFn, MakeSignatureFn, PSecurityFunctionTableA, PSecurityFunctionTableW,
    QuerySecurityContextTokenFn, RevertSecurityContextFn, SecurityFunctionTableA, SecurityFunctionTableW,
    VerifySignatureFn,
};
use sspi::KERBEROS_VERSION;
#[cfg(windows)]
use symbol_rename_macro::rename_symbol;

use super::common::{
    AcceptSecurityContext, ApplyControlToken, CompleteAuthToken, DecryptMessage, DeleteSecurityContext, EncryptMessage,
    ExportSecurityContext, FreeContextBuffer, FreeCredentialsHandle, ImpersonateSecurityContext, MakeSignature,
    QuerySecurityContextToken, RevertSecurityContext, VerifySignature,
};
use super::sec_handle::{
    AcquireCredentialsHandleA, AcquireCredentialsHandleW, AddCredentialsA, AddCredentialsW, ChangeAccountPasswordA,
    ChangeAccountPasswordW, ImportSecurityContextA, ImportSecurityContextW, InitializeSecurityContextA,
    InitializeSecurityContextW, QueryContextAttributesA, QueryContextAttributesExA, QueryContextAttributesExW,
    QueryContextAttributesW, QueryCredentialsAttributesA, QueryCredentialsAttributesExA, QueryCredentialsAttributesExW,
    QueryCredentialsAttributesW, SetContextAttributesA, SetContextAttributesW, SetCredentialsAttributesA,
    SetCredentialsAttributesW,
};
use super::sec_pkg_info::{
    EnumerateSecurityPackagesA, EnumerateSecurityPackagesW, QuerySecurityPackageInfoA, QuerySecurityPackageInfoW,
};

/// `KERBEROS_VERSION` as the `dwVersion` of the function tables.
#[expect(
    clippy::as_conversions,
    reason = "lossless u8 to u32 widening in a const context, where `From` is unavailable"
)]
const KERBEROS_VERSION_U32: u32 = KERBEROS_VERSION as u32;

/// The table of the exported ANSI SSPI functions.
static SECURITY_FUNCTION_TABLE_A: SecurityFunctionTableA = SecurityFunctionTableA {
    dwVersion: KERBEROS_VERSION_U32,
    EnumerateSecurityPackagesA,
    QueryCredentialsAttributesA,
    AcquireCredentialsHandleA,
    FreeCredentialsHandle,
    Reserved2: null(),
    InitializeSecurityContextA,
    AcceptSecurityContext,
    CompleteAuthToken,
    DeleteSecurityContext,
    ApplyControlToken,
    QueryContextAttributesA,
    ImpersonateSecurityContext,
    RevertSecurityContext,
    MakeSignature,
    VerifySignature,
    FreeContextBuffer,
    QuerySecurityPackageInfoA,
    Reserved3: EncryptMessage,
    Reserved4: DecryptMessage,
    ExportSecurityContext,
    ImportSecurityContextA,
    AddCredentialsA,
    Reserved8: null(),
    QuerySecurityContextToken,
    EncryptMessage,
    DecryptMessage,
    SetContextAttributesA,
    SetCredentialsAttributesA,
    ChangeAccountPasswordA,
    Reserved9: null(),
    QueryContextAttributesExA,
    QueryCredentialsAttributesExA,
};

/// Returns the table of the exported SSPI functions.
///
/// Every call returns the same table, which the caller must not modify or free.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_InitSecurityInterfaceA"))]
#[unsafe(no_mangle)]
pub extern "system" fn InitSecurityInterfaceA() -> PSecurityFunctionTableA {
    crate::logging::setup_logger();

    ptr::from_ref(&SECURITY_FUNCTION_TABLE_A).cast_mut()
}

/// The table of the exported wide SSPI functions.
static SECURITY_FUNCTION_TABLE_W: SecurityFunctionTableW = SecurityFunctionTableW {
    dwVersion: KERBEROS_VERSION_U32,
    EnumerateSecurityPackagesW,
    QueryCredentialsAttributesW,
    AcquireCredentialsHandleW,
    FreeCredentialsHandle,
    Reserved2: null(),
    InitializeSecurityContextW,
    AcceptSecurityContext,
    CompleteAuthToken,
    DeleteSecurityContext,
    ApplyControlToken,
    QueryContextAttributesW,
    ImpersonateSecurityContext,
    RevertSecurityContext,
    MakeSignature,
    VerifySignature,
    FreeContextBuffer,
    QuerySecurityPackageInfoW,
    Reserved3: EncryptMessage,
    Reserved4: DecryptMessage,
    ExportSecurityContext,
    ImportSecurityContextW,
    AddCredentialsW,
    Reserved8: null(),
    QuerySecurityContextToken,
    EncryptMessage,
    DecryptMessage,
    SetContextAttributesW,
    SetCredentialsAttributesW,
    ChangeAccountPasswordW,
    Reserved9: null(),
    QueryContextAttributesExW,
    QueryCredentialsAttributesExW,
};

/// Returns the table of the exported SSPI functions.
///
/// Every call returns the same table, which the caller must not modify or free.
#[instrument(skip_all)]
#[cfg_attr(windows, rename_symbol(to = "Rust_InitSecurityInterfaceW"))]
#[unsafe(no_mangle)]
pub extern "system" fn InitSecurityInterfaceW() -> PSecurityFunctionTableW {
    crate::logging::setup_logger();

    ptr::from_ref(&SECURITY_FUNCTION_TABLE_W).cast_mut()
}

#[cfg(test)]
mod tests {
    use super::{InitSecurityInterfaceA, InitSecurityInterfaceW};

    #[test]
    fn init_security_interface_a_returns_shared_table() {
        // oracle: mutant InitSecurityInterface allocates and leaks a new table per call instead of returning
        // the static table.
        assert_eq!(InitSecurityInterfaceA(), InitSecurityInterfaceA());
    }

    #[test]
    fn init_security_interface_w_returns_shared_table() {
        // oracle: mutant InitSecurityInterface allocates and leaks a new table per call instead of returning
        // the static table.
        assert_eq!(InitSecurityInterfaceW(), InitSecurityInterfaceW());
    }
}
