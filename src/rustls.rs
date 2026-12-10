#![cfg(feature = "__rustls-used")]

/// Call this before using rustls.
#[doc(hidden)]
#[allow(clippy::result_unit_err)]
pub fn install_default_crypto_provider_if_necessary() -> Result<(), ()> {
    #[cfg(any(feature = "aws-lc-rs", feature = "fips"))]
    {
        static INSTALL: std::sync::OnceLock<Result<(), ()>> = std::sync::OnceLock::new();

        let result = INSTALL.get_or_init(|| {
            #[cfg(feature = "fips")]
            {
                if rustls::crypto::CryptoProvider::get_default().is_none() {
                    let provider = rustls::crypto::default_fips_provider();
                    if !provider.fips() {
                        return Err(());
                    }

                    // Another thread may install first, so validate the provider that won below.
                    let _ = provider.install_default();
                }

                rustls::crypto::CryptoProvider::get_default()
                    .is_some_and(|provider| provider.fips())
                    .then_some(())
                    .ok_or(())
            }

            #[cfg(not(feature = "fips"))]
            {
                if rustls::crypto::CryptoProvider::get_default().is_none() {
                    // Another thread may install first; validate that provider below.
                    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
                }

                rustls::crypto::CryptoProvider::get_default().map(|_| ()).ok_or(())
            }
        });

        *result
    }

    #[cfg(not(any(feature = "aws-lc-rs", feature = "fips")))]
    {
        Ok(())
    }
}

/// Configures the client to verify server certificates with the operating system verifier.
///
/// `rustls-native-certs` has no iOS loader and yields an empty root store there.
/// That store rejects every server certificate.
// UNTESTED: system trust on iOS.
// CAs installed by MDM or a user profile must be trusted.
// Rejecting a trusted CA makes Negotiate fall back to NTLM.
// Untrusted and wrong-host certificates must be rejected.
// Accepting one permits KDC proxy impersonation.
// When changing this code, repeat on a device:
// reach `/jet/KdcProxy` through a Gateway, then retry with an untrusted certificate.
#[cfg(all(feature = "network_client", target_os = "ios"))]
pub(crate) fn load_native_certs(
    builder: reqwest::blocking::ClientBuilder,
) -> crate::Result<reqwest::blocking::ClientBuilder> {
    use rustls_platform_verifier::ConfigVerifierExt as _;

    let config = rustls::ClientConfig::with_platform_verifier().map_err(|error| {
        crate::Error::new(
            crate::ErrorKind::NoAuthenticatingAuthority,
            format!("failed to create the platform certificate verifier: {error}"),
        )
    })?;

    Ok(builder.use_preconfigured_tls(config))
}

#[cfg(all(feature = "network_client", not(target_os = "ios")))]
pub(crate) fn load_native_certs(
    builder: reqwest::blocking::ClientBuilder,
) -> crate::Result<reqwest::blocking::ClientBuilder> {
    let result = rustls_native_certs::load_native_certs();

    for error in result.errors {
        debug!(%error, "native root CA certificate loading error");
    }

    let certs = result.certs.iter().filter_map(|cert| {
        // Continue on parsing errors, as native stores often include ancient or syntactically
        // invalid certificates, like root certificates without any X509 extensions.
        // Inspiration: https://github.com/rustls/rustls/blob/633bf4ba9d9521a95f68766d04c22e2b01e68318/rustls/src/anchors.rs#L105-L112
        reqwest::Certificate::from_der(cert)
            .inspect_err(|error| debug!(%error, "failed to parse native certificate"))
            .ok()
    });

    // Trusting only the native roots avoids reqwest's platform verifier,
    // which needs JVM initialization and a packaged Kotlin helper on Android.
    Ok(builder.tls_certs_only(certs))
}

#[cfg(all(test, feature = "fips"))]
mod tests {
    use std::sync::Arc;

    const NON_FIPS_PROVIDER_CHILD: &str = "SSPI_TEST_NON_FIPS_PROVIDER_CHILD";

    #[derive(Debug)]
    struct NonFipsSecureRandom(&'static dyn rustls::crypto::SecureRandom);

    impl rustls::crypto::SecureRandom for NonFipsSecureRandom {
        fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
            self.0.fill(buf)
        }
    }

    #[test]
    fn fips_provider_and_config_report_fips() {
        super::install_default_crypto_provider_if_necessary().unwrap();
        assert!(rustls::crypto::CryptoProvider::get_default().unwrap().fips());

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::default_fips_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(config.fips());
    }

    #[test]
    fn fips_profile_rejects_preinstalled_non_fips_provider() {
        if std::env::var_os(NON_FIPS_PROVIDER_CHILD).is_some() {
            let mut provider = rustls::crypto::default_fips_provider();
            provider.secure_random = Box::leak(Box::new(NonFipsSecureRandom(provider.secure_random)));
            assert!(!provider.fips());
            provider.install_default().unwrap();

            assert_eq!(super::install_default_crypto_provider_if_necessary(), Err(()));
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rustls::tests::fips_profile_rejects_preinstalled_non_fips_provider",
                "--nocapture",
            ])
            .env(NON_FIPS_PROVIDER_CHILD, "1")
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "isolated test process failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn fips_profile_accepts_preinstalled_fips_provider() {
        const PREINSTALLED_FIPS_PROVIDER_CHILD: &str = "SSPI_TEST_PREINSTALLED_FIPS_PROVIDER_CHILD";

        if std::env::var_os(PREINSTALLED_FIPS_PROVIDER_CHILD).is_some() {
            rustls::crypto::default_fips_provider().install_default().unwrap();
            assert_eq!(super::install_default_crypto_provider_if_necessary(), Ok(()));
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rustls::tests::fips_profile_accepts_preinstalled_fips_provider",
                "--nocapture",
            ])
            .env(PREINSTALLED_FIPS_PROVIDER_CHILD, "1")
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "isolated test process failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
