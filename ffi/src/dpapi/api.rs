#[cfg(not(any(test, miri)))]
mod inner {
    pub(crate) use dpapi::{n_crypt_protect_secret, n_crypt_unprotect_secret};
}

#[cfg(any(test, miri))]
mod inner {
    //! We have FFI wrappers for DPAPI functions from the [dpapi] crate and we want to test them.
    //! The DPAPI implementation is complex and makes calls to the RPC and KDC servers.
    //! Implementing a mock for KDF and RPC servers is too hard and unreasonable. So, we wrote a simple
    //! high-level mock of [n_crypt_protect_secret] and [n_crypt_unprotect_secret] functions.
    //!
    //! **Note**: The goal is to test FFI functions, not the DPAPI implementation correctness.
    //! The FFI tests should not care about returned data correctness but rather check
    //! for memory corruptions and memory leaks.

    use std::cell::{Cell, RefCell};
    use std::ffi::CStr;
    use std::slice::from_raw_parts_mut;

    use dpapi::gkdi::GkdiError;
    use dpapi::{Authentication, CryptProtectSecretArgs, CryptUnprotectSecretArgs, Result};
    use dpapi_transport::Transport;
    use ffi_types::{Dword, LpByte, LpCStr, LpDword, LpVoid};
    use secrecy::{ExposeSecret, SecretSlice};
    use sspi::KdcResolution;
    use url::Url;

    thread_local! {
        static NEXT_HRESULT_ERROR: Cell<Option<u32>> = const { Cell::new(None) };
        static AUTHENTICATIONS: RefCell<Vec<Authentication>> = const { RefCell::new(Vec::new()) };
        static KDC_URLS: RefCell<Vec<Option<String>>> = const { RefCell::new(Vec::new()) };
        static RESOLVED_ENDPOINTS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    }

    /// Makes the next mocked DPAPI call on this thread fail with a GetKey response carrying `hresult`.
    pub(crate) fn fail_next_call_with_hresult(hresult: u32) {
        NEXT_HRESULT_ERROR.set(Some(hresult));
    }

    pub(crate) fn take_authentications() -> Vec<Authentication> {
        AUTHENTICATIONS.with_borrow_mut(std::mem::take)
    }

    /// Returns and clears the KDC URLs passed to mocked DPAPI calls on this thread.
    pub(crate) fn take_kdc_urls() -> Vec<Option<String>> {
        KDC_URLS.with_borrow_mut(std::mem::take)
    }

    /// Returns and clears `(destination, resolved_url)` pairs recorded on this thread.
    pub(crate) fn take_resolved_endpoints() -> Vec<(String, String)> {
        RESOLVED_ENDPOINTS.with_borrow_mut(std::mem::take)
    }

    fn record_kdc_url(kerberos_config: &Option<sspi::KerberosConfig>) {
        let url = kerberos_config.as_ref().and_then(|cfg| match &cfg.kdc_resolution {
            KdcResolution::KdcUrl(url) => url.as_ref().map(|u| u.as_str().to_owned()),
            KdcResolution::IAKerb => None,
        });
        KDC_URLS.with_borrow_mut(|urls| urls.push(url));
    }

    fn take_hresult_error() -> Result<()> {
        match NEXT_HRESULT_ERROR.take() {
            Some(hresult) => Err(GkdiError::BadHresult(hresult).into()),
            None => Ok(()),
        }
    }

    #[allow(clippy::extra_unused_type_parameters)]
    pub(crate) async fn n_crypt_unprotect_secret<T: Transport>(
        args: CryptUnprotectSecretArgs<'_, '_, '_, '_>,
    ) -> Result<SecretSlice<u8>> {
        AUTHENTICATIONS.with_borrow_mut(|modes| modes.push(args.authentication));
        record_kdc_url(&args.kerberos_config);
        take_hresult_error()?;

        for dest in [
            "tcp://win-956cqossjtf.tbt.com:135",
            "tcp://win-956cqossjtf.tbt.com:50123",
        ] {
            let resolved = (args.resolve_dpapi_connection_url)(Url::parse(dest).unwrap().try_into().unwrap())
                .await
                .unwrap();
            RESOLVED_ENDPOINTS
                .with_borrow_mut(|endpoints| endpoints.push((dest.to_owned(), resolved.expose_secret().to_owned())));
        }

        Ok(b"secret-to-encrypt".to_vec().into())
    }

    #[allow(clippy::extra_unused_type_parameters)]
    pub(crate) async fn n_crypt_protect_secret<T: Transport>(
        args: CryptProtectSecretArgs<'_, '_, '_>,
    ) -> Result<Vec<u8>> {
        AUTHENTICATIONS.with_borrow_mut(|modes| modes.push(args.authentication));
        record_kdc_url(&args.kerberos_config);
        take_hresult_error()?;

        for dest in [
            "tcp://win-956cqossjtf.tbt.com:135",
            "tcp://win-956cqossjtf.tbt.com:50123",
        ] {
            let resolved = (args.resolve_dpapi_connection_url)(Url::parse(dest).unwrap().try_into().unwrap())
                .await
                .unwrap();
            RESOLVED_ENDPOINTS
                .with_borrow_mut(|endpoints| endpoints.push((dest.to_owned(), resolved.expose_secret().to_owned())));
        }

        Ok(b"DPAPI_blob".to_vec())
    }

    fn write_url(url: &[u8], url_buf: LpByte, url_len: LpDword) -> u32 {
        let required_len = Dword::try_from(url.len()).unwrap();

        // SAFETY: `url_len` is guaranteed to be non-null due to the prior check.
        let capacity = unsafe { *url_len };
        // SAFETY: `url_len` is guaranteed to be non-null due to the prior check.
        unsafe { *url_len = required_len };

        if capacity < required_len {
            return super::super::NTE_BUFFER_TOO_SMALL;
        }

        // SAFETY:
        // - `url_buf` is non-null due to the prior check.
        // - `url_buf` is valid for writes of `capacity >= required_len` bytes.
        unsafe { from_raw_parts_mut(url_buf, url.len()) }.copy_from_slice(url);

        0
    }

    pub(crate) unsafe extern "system" fn resolve_direct_tcp(
        _user_data: LpVoid,
        destination: LpCStr,
        url_buf: LpByte,
        url_len: LpDword,
    ) -> u32 {
        check_null!(destination);
        check_null!(url_buf);
        check_null!(url_len);

        // SAFETY: `destination` is a valid null-terminated UTF-8 string per callback contract.
        let destination = unsafe { CStr::from_ptr(destination.cast()) }.to_bytes();
        write_url(destination, url_buf, url_len)
    }

    pub(crate) unsafe extern "system" fn resolve_ws_tunnel(
        user_data: LpVoid,
        destination: LpCStr,
        url_buf: LpByte,
        url_len: LpDword,
    ) -> u32 {
        check_null!(destination);
        check_null!(url_buf);
        check_null!(url_len);

        if !user_data.is_null() {
            // SAFETY: Tests passing non-null `user_data` point it to a valid `usize` counter.
            unsafe { *user_data.cast::<usize>() += 1 };
        }

        let tunnel_url = b"wss://dg.tbt.com:7171/jet/fwd/tcp/0cb73f7c-0e09-4b70-a5c3-c20ccb302ab0?token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImN0eSI6IkFTU09DSUFUSU9OIn0.eyJkc3RfaHN0IjoidGNwOi8vMTkyLjE2OC4xLjEwMzoxMzUiLCJleHAiOjE3NDQ1MzQ5NTMsImpldF9haWQiOiIwY2I3M2Y3Yy0wZTA5LTRiNzAtYTVjMy1jMjBjY2IzMDJhYjAiLCJqZXRfYXAiOiJ1bmtub3duIiwiamV0X2NtIjoiZndkIiwiamV0X3JlYyI6Im5vbmUiLCJqdGkiOiJlYmNkNzhmMi0zMTlhLTRlM2UtOGZiOS02MjcyMTIzZTA1YWMiLCJuYmYiOjE3NDQ1MzEzNTN9.BEEaY2Mcm4ubdFBrugen7TEPW2PqxHj9Mi-DdP71C6vJ5YftpxGZns9KS4i_9ayPvpBRTyWW0YhLO1sUdGww6ePID0qP-IEYTY5rJ-pBRwX5eTtU4ci1hgxa2bcGOeWRJtX_Yg_rS49hgxYF1qMJL1CdoZbAx70656ygohQzEyeqOeto_ZpMxz2S_EMJyeXfJI-IgFrBnMvK-6iBLxc9xgc3TmGKdPefoAmlpV24OsyS9AT9U-gqlGpJ-DDAc7ZUvYyeaRG_JnEuBdvydtJyUDAvIvS73kPLAOHJfsOxXzu-izEOdaJQ8nIiSKcN_aKL_mSqSBN02zCiBuWbvAJP8EOlvqzuwRxB_zKpJNwS2fOQFhRd8L4dK034sajh3m485Zg-B5OwcmyPMAbmMpb2vyC9x5Gg9PcWN0ikHkILkNtPngsrt5r4rUTKo7h-KG4gMApfD38fmmIms01h_qh3btSDtf-ok-W8T6Sq0dJS6rhSmjhw5vJQVf_js3eRML1T5NbyGPmk6O9qKvaiGMNNgoVDawTDpCD2Sy9LTZTJajeX2vYkCI11neUkVeOxSCokOekhnVdqQVnWPfME10dtaTgDwBz-nmZg1tWAXcwouZFu2MZPLVH4xM7BqwoY8-Pmvuupr2ctOi8C9DfsKIPXmrbswdBSxKEd28HuZxDB2w8";
        write_url(tunnel_url, url_buf, url_len)
    }
}

pub(crate) use inner::*;
