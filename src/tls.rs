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
//!
//! With [`client_tls_with_crl`] the healer's certificate is also checked
//! against a certificate revocation list from its CA, read again at every
//! handshake (sessions are never resumed, so every connection is a full
//! handshake), so a CRL file kept up to date takes effect without a restart:
//! at the next connection, and for a link session already open, within
//! [`crate::MAX_SESSION_AGE`] (one hour), after which the probe reconnects.
//! A CRL that can't be read, isn't from the CA, or is past its next update
//! fails the handshake: a revoked healer is never trusted for want of a
//! fresh list. The file may hold several CRLs (PEM blocks): an intermediate
//! CA the healer presents is checked too, against the CRL of its issuer when
//! the file holds one, so a revoked intermediate is refused.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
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
    build(cert.as_ref(), key.as_ref(), ca.as_ref(), healer_id, None)
}

/// Like [`client_tls_for`], and the healer's certificate must not be listed
/// in the certificate revocation list `crl` (PEM or DER), signed by the CA
/// that issued it. The file is read at every handshake; one that can't be
/// read, isn't signed by that CA, or is past its next update refuses the
/// connection. The file may hold more CRLs (PEM blocks): each intermediate
/// CA in the healer's chain whose issuer has one there must not be listed in
/// it either (an intermediate whose issuer has none there is not checked).
pub fn client_tls_with_crl(
    cert: impl AsRef<Path>,
    key: impl AsRef<Path>,
    ca: impl AsRef<Path>,
    healer_id: &str,
    crl: impl AsRef<Path>,
) -> Result<Tls, Error> {
    let crl = crl.as_ref().to_path_buf();
    // Read once now too, so a wrong path is an error here, not only a
    // refused handshake later.
    read_crls(&crl).map_err(|e| Error::Tls(format!("CRL: {e}")))?;
    build(
        cert.as_ref(),
        key.as_ref(),
        ca.as_ref(),
        healer_id,
        Some(crl),
    )
}

/// The CRLs in a file: PEM blocks, or else one DER CRL.
fn read_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pem: Vec<_> = CertificateRevocationListDer::pem_slice_iter(&raw)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !pem.is_empty() {
        return Ok(pem);
    }
    if raw.first() == Some(&0x30) {
        return Ok(vec![CertificateRevocationListDer::from(raw)]);
    }
    Err(format!("{}: no CRL found", path.display()))
}

fn build(
    cert: &Path,
    key: &Path,
    ca: &Path,
    healer_id: &str,
    crl: Option<PathBuf>,
) -> Result<Tls, Error> {
    let tls_err = |what: &str, e: &dyn std::fmt::Display| Error::Tls(format!("{what}: {e}"));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| tls_err("client certificate", &e))?
        .collect::<Result<_, _>>()
        .map_err(|e| tls_err("client certificate", &e))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| tls_err("client key", &e))?;
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(ca).map_err(|e| tls_err("CA", &e))? {
        roots
            .add(ca.map_err(|e| tls_err("CA", &e))?)
            .map_err(|e| tls_err("CA", &e))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls("CA: no certificates found".into()));
    }
    let provider = Arc::new(provider());
    let roots = Arc::new(roots);
    let webpki = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .map_err(|e| tls_err("CA", &e))?;
    let verifier = Arc::new(HealerVerifier {
        webpki,
        revocation: crl.map(|crl| Revocation {
            crl,
            roots,
            provider: provider.clone(),
        }),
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
    // Every connection is a full handshake: a resumed one skips the
    // certificate checks (chain, identity, expiry and the CRL), so a
    // healer revoked since its first handshake could reconnect on a ticket.
    config.resumption = rustls::client::Resumption::disabled();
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
    revocation: Option<Revocation>,
    id: String,
}

/// What a revocation check needs: the CRL file, read at each handshake.
#[derive(Debug)]
struct Revocation {
    crl: PathBuf,
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl Revocation {
    /// The WebPKI verifiers with the CRLs as they are now, both of which
    /// must accept the chain. The first checks the healer's own
    /// certificate, and a status the CRLs can't give (none from its issuer)
    /// refuses. The second checks the whole chain below the pinned CA, each
    /// certificate against its issuer's CRL when the file holds one: so an
    /// intermediate revoked by the CA above it is refused, and a deployment
    /// that gives only the healer's issuer's CRL still connects. A CRL past
    /// its next update refuses in both.
    fn verifiers(&self) -> Result<[Arc<WebPkiServerVerifier>; 2], rustls::Error> {
        let crls = read_crls(&self.crl).map_err(|e| rustls::Error::General(format!("CRL: {e}")))?;
        let builder = || {
            WebPkiServerVerifier::builder_with_provider(self.roots.clone(), self.provider.clone())
                .with_crls(crls.clone())
                .enforce_revocation_expiration()
        };
        let err =
            |e: rustls::client::VerifierBuilderError| rustls::Error::General(format!("CRL: {e}"));
        Ok([
            builder()
                .only_check_end_entity_revocation()
                .build()
                .map_err(err)?,
            builder()
                .allow_unknown_revocation_status()
                .build()
                .map_err(err)?,
        ])
    }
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
        let verify = |v: &WebPkiServerVerifier| {
            v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        };
        let verified = match &self.revocation {
            Some(r) => {
                let [healer, chain] = r.verifiers()?;
                verify(&healer)?;
                verify(&chain)?
            }
            None => verify(&self.webpki)?,
        };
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
