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
    let server = leaf(vec![SanType::DnsName("localhost".try_into().unwrap())]);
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
fn the_profile_is_tls13_aes256_with_ml_kem_1024_first() {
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
    assert_eq!(groups, ["MLKEM1024", "secp384r1"]);
}
