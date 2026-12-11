//! The heals TLS profile for Rust: TLS 1.3 only, TLS_AES_256_GCM_SHA384
//! only, mutual TLS with a CA pin and the healer's identity.
//!
//! Key exchange is ML-KEM-1024 only (CNSA 2.0); rustls has no P-384 +
//! ML-KEM-1024 hybrid, and the healer accepts pure ML-KEM-1024. A server that
//! offers neither gets no connection.
//!
//! Beyond the CA chain and the host name, the healer's certificate must carry
//! its identity as a URI SAN ([`HEALER_ID`] unless [`client_tls_for`] names
//! another), so no other certificate from the same CA can pose as the healer.

use std::path::Path;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use x509_parser::extensions::GeneralName;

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
        kx_groups: vec![kx_group::MLKEM1024],
        ..aws_lc_rs::default_provider()
    }
}

/// The identity a healer's certificate carries, as a URI SAN.
pub const HEALER_ID: &str = "spiffe://heals.dev/healer";

/// Loads a client certificate and key (PEM) and the CA (PEM) that pins the
/// healer, with the heals TLS profile. The healer's certificate must chain to
/// the CA, match the host name and carry [`HEALER_ID`] as a URI SAN.
pub fn client_tls(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
) -> Result<Tls, Error> {
    client_tls_for(cert, key, ca, HEALER_ID)
}

/// Like [`client_tls`], requiring `healer_id` instead of [`HEALER_ID`] in the
/// healer's certificate.
pub fn client_tls_for(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
    healer_id: &str,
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
    let provider = Arc::new(provider());
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| tls_err("CA", &e))?;
    let verifier = Arc::new(HealerVerifier {
        webpki,
        id: healer_id.to_string(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls_err("profile", &e))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key)
        .map_err(|e| tls_err("client certificate", &e))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Tls {
        config: Arc::new(config),
        server_name: None,
    })
}

/// The usual chain, host name and signature checks (rustls' WebPKI
/// verifier), and then the healer's identity in the end-entity certificate.
#[derive(Debug)]
struct HealerVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    id: String,
}

impl ServerCertVerifier for HealerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if uris(end_entity).contains(&self.id) {
            Ok(verified)
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// The URI SANs of a DER certificate; none when it can't be parsed.
fn uris(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::URI(u) => Some((*u).to_string()),
            _ => None,
        })
        .collect()
}
