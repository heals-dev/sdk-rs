//! The heals TLS profile for Rust: TLS 1.3 only, TLS_AES_256_GCM_SHA384
//! only, mutual TLS with a CA pin.
//!
//! Key exchange prefers ML-KEM-1024 (CNSA 2.0), then P-384. rustls has no
//! P-384 + ML-KEM-1024 hybrid, which is the healer's first choice; with a
//! healer that offers only that hybrid and P-384, the link uses P-384.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::Error;

/// Mutual TLS settings for the link to the healer (see [`client_tls`]).
#[derive(Clone)]
pub struct Tls {
    pub(crate) config: Arc<rustls::ClientConfig>,
    pub(crate) server_name: Option<String>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl Tls {
    /// The name in the healer's certificate, when the healer address is an
    /// IP address or another name.
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }
}

/// The crypto provider with the heals profile.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx_group::MLKEM1024, kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    }
}

/// Loads a client certificate and key (PEM) and the CA (PEM) that pins the
/// healer, with the heals TLS profile.
pub fn client_tls(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<Tls, Error> {
    let tls_err = |what: &str, e: &dyn std::fmt::Display| Error::Tls(format!("{what}: {e}"));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert.as_ref())
        .map_err(|e| tls_err("client certificate", &e))?
        .collect::<Result<_, _>>()
        .map_err(|e| tls_err("client certificate", &e))?;
    let key = PrivateKeyDer::from_pem_file(key.as_ref()).map_err(|e| tls_err("client key", &e))?;
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(ca.as_ref()).map_err(|e| tls_err("CA", &e))? {
        roots
            .add(ca.map_err(|e| tls_err("CA", &e))?)
            .map_err(|e| tls_err("CA", &e))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls("CA: no certificates found".into()));
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls_err("profile", &e))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| tls_err("client certificate", &e))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Tls {
        config: Arc::new(config),
        server_name: None,
    })
}
