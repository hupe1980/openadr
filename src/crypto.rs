//! Process-wide TLS provider selection.

/// No application provider was installed and the `tls-aws-lc-rs` fallback is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "no rustls crypto provider installed; call CryptoProvider::install_default at startup or enable openadr's tls-aws-lc-rs feature"
)]
pub struct MissingCryptoProvider;

/// Ensure a provider is installed before constructing a TLS transport.
///
/// A provider the application installed is used as it is and never replaced. With the default
/// `tls-aws-lc-rs` feature, aws-lc-rs fills an empty process default, offering the post-quantum
/// hybrid X25519MLKEM768 first. Without it, this returns an actionable error.
pub fn install_crypto_provider()
-> Result<&'static std::sync::Arc<rustls::crypto::CryptoProvider>, MissingCryptoProvider> {
    use rustls::crypto::CryptoProvider;
    #[cfg(feature = "tls-aws-lc-rs")]
    if CryptoProvider::get_default().is_none() {
        // A concurrent installer winning this race also satisfies the postcondition.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    CryptoProvider::get_default().ok_or(MissingCryptoProvider)
}
