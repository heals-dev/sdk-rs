//! Mutual TLS with the heals profile against a fake healer.

mod common;

use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P384_SHA384, SanType,
};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

use heals::pb::probe_link_server;
use heals::{Config, Probe, client_tls};

struct Pki {
    dir: tempfile::TempDir,
    ca_pem: String,
    server: (String, String),
}

fn pki() -> Pki {
    pki_with(&[heals::HEALER_ID])
}

/// A CA, a healer certificate for localhost with these URI SANs, and a
/// probe's certificate.
fn pki_with(healer_uris: &[&str]) -> Pki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf = |sans: Vec<SanType>| {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = sans;
        (
            p.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let mut server_sans = vec![SanType::DnsName("localhost".try_into().unwrap())];
    server_sans.extend(
        healer_uris
            .iter()
            .map(|u| SanType::URI((*u).try_into().unwrap())),
    );
    let server = leaf(server_sans);
    let client = leaf(vec![SanType::URI(
        "spiffe://heals.dev/patient/inventory".try_into().unwrap(),
    )]);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ca.crt"), ca.pem()).unwrap();
    std::fs::write(dir.path().join("client.crt"), &client.0).unwrap();
    std::fs::write(dir.path().join("client.key"), &client.1).unwrap();
    Pki {
        dir,
        ca_pem: ca.pem(),
        server,
    }
}

async fn tls_healer(
    p: &Pki,
) -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<heals::pb::ProbeMessage>,
) {
    // The fake healer offers what the real one does for Rust: ML-KEM-1024.
    let _ = heals::tls_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (got_tx, got) = tokio::sync::mpsc::unbounded_channel();
    let healer = common::FakeHealer::for_tests(got_tx);
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(&p.server.0, &p.server.1))
        .client_ca_root(Certificate::from_pem(&p.ca_pem));
    let server = tonic::transport::Server::builder()
        .tls_config(tls)
        .unwrap()
        .add_service(probe_link_server::ProbeLinkServer::new(healer));
    tokio::spawn(
        server.serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    (addr, got)
}

fn files(p: &Pki) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let d = p.dir.path();
    (d.join("client.crt"), d.join("client.key"), d.join("ca.crt"))
}

#[tokio::test]
async fn mutual_tls_with_the_heals_profile() {
    let p = pki();
    let (addr, _got) = tls_healer(&p).await;
    let (cert, key, ca) = files(&p);
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(client_tls(cert, key, ca).unwrap().server_name("localhost"));
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    for _ in 0..200 {
        if probe.status().state == "ready" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never connected over mTLS: {:?}", probe.status());
}

#[tokio::test]
async fn a_healer_from_another_ca_is_never_trusted() {
    let p = pki();
    let other = pki();
    let (addr, _got) = tls_healer(&p).await;
    let (cert, key, _) = files(&p);
    let (_, _, wrong_ca) = files(&other);
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(
        client_tls(cert, key, wrong_ca)
            .unwrap()
            .server_name("localhost"),
    );
    cfg.min_backoff = Duration::from_millis(20);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_ne!(probe.status().state, "ready");
}

#[test]
fn bad_files_are_errors() {
    let p = pki();
    let (cert, key, ca) = files(&p);
    assert!(client_tls("/nonexistent.crt", &key, &ca).is_err());
    assert!(client_tls(&cert, "/nonexistent.key", &ca).is_err());
    let empty = p.dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    assert!(
        matches!(client_tls(&cert, &key, &empty), Err(heals::Error::Tls(m)) if m.contains("no certificates"))
    );
}

#[test]
fn the_profile_is_tls13_aes256_with_ml_kem_1024_only() {
    let p = heals::tls_provider();
    let suites: Vec<_> = p
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    assert_eq!(suites, ["TLS13_AES_256_GCM_SHA384"]);
    let groups: Vec<_> = p
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();
    assert_eq!(groups, ["MLKEM1024"]);
}

/// A server that offers only classical P-384 (CNSA 1.0) gets no connection:
/// the SDK never falls back to a key exchange without ML-KEM-1024.
#[tokio::test]
async fn a_server_without_ml_kem_1024_is_refused() {
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::sync::Arc;

    let p = pki();
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    };
    let certs = vec![CertificateDer::from_pem_slice(p.server.0.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(p.server.1.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (res_tx, mut res) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let _ = res_tx.send(
                acceptor
                    .accept(tcp)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string()),
            );
        }
    });

    let (cert, key, ca) = files(&p);
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(client_tls(cert, key, ca).unwrap().server_name("localhost"));
    cfg.min_backoff = Duration::from_millis(20);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    let first = tokio::time::timeout(Duration::from_secs(5), res.recv())
        .await
        .expect("the probe never tried to connect")
        .unwrap();
    let err = first.expect_err("a P-384-only handshake must fail");
    assert!(
        err.contains("NoKxGroupsInCommon"),
        "unexpected error: {err}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_ne!(probe.status().state, "ready");
}

/// Polls the probe for `ready`, for up to `wait`.
async fn becomes_ready(probe: &Probe, wait: Duration) -> bool {
    let until = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < until {
        if probe.status().state == "ready" {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// The same CA and the right host name are not enough: the healer's
/// certificate must carry its identity, and nothing is sent before that.
#[tokio::test]
async fn a_server_without_the_healer_identity_is_refused() {
    for uris in [vec![], vec!["spiffe://heals.dev/patient/checkout"]] {
        let p = pki_with(&uris);
        let (addr, mut got) = tls_healer(&p).await;
        let (cert, key, ca) = files(&p);
        let mut cfg = Config::new("inventory", addr.to_string());
        cfg.tls = Some(client_tls(cert, key, ca).unwrap().server_name("localhost"));
        cfg.min_backoff = Duration::from_millis(20);
        let probe = Probe::new(cfg).unwrap();
        probe.start();
        assert!(
            !becomes_ready(&probe, Duration::from_millis(600)).await,
            "{uris:?}"
        );
        assert!(
            got.try_recv().is_err(),
            "{uris:?}: a message reached the server"
        );
        probe.stop();
    }
}

#[tokio::test]
async fn another_healer_identity_can_be_required() {
    let p = pki_with(&["spiffe://example.org/healer"]);
    let (addr, _got) = tls_healer(&p).await;
    let (cert, key, ca) = files(&p);

    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(
        client_tls(&cert, &key, &ca)
            .unwrap()
            .server_name("localhost"),
    );
    cfg.min_backoff = Duration::from_millis(20);
    let default_id = Probe::new(cfg).unwrap();
    default_id.start();
    assert!(!becomes_ready(&default_id, Duration::from_millis(400)).await);
    default_id.stop();

    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(
        heals::client_tls_for(&cert, &key, &ca, "spiffe://example.org/healer")
            .unwrap()
            .server_name("localhost"),
    );
    let named = Probe::new(cfg).unwrap();
    named.start();
    assert!(becomes_ready(&named, Duration::from_secs(4)).await);
}

#[tokio::test]
async fn the_host_name_is_still_checked() {
    let p = pki();
    let (addr, _got) = tls_healer(&p).await;
    let (cert, key, ca) = files(&p);
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(
        client_tls(cert, key, ca)
            .unwrap()
            .server_name("elsewhere.example"),
    );
    cfg.min_backoff = Duration::from_millis(20);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    assert!(!becomes_ready(&probe, Duration::from_millis(600)).await);
}
