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
    issuer: Issuer<'static, KeyPair>,
}

/// The healer certificate's serial number.
const HEALER_SERIAL: u64 = 42;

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

    let leaf = |sans: Vec<SanType>, serial: u64| {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = sans;
        p.serial_number = Some(serial.into());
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
    let server = leaf(server_sans, HEALER_SERIAL);
    let client = leaf(
        vec![SanType::URI(
            "spiffe://heals.dev/patient/inventory".try_into().unwrap(),
        )],
        7,
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ca.crt"), ca.pem()).unwrap();
    std::fs::write(dir.path().join("client.crt"), &client.0).unwrap();
    std::fs::write(dir.path().join("client.key"), &client.1).unwrap();
    Pki {
        dir,
        ca_pem: ca.pem(),
        server,
        issuer,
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

/// A CRL from `issuer` revoking `serial` (none with 0), valid until the
/// year `until`.
fn crl(
    issuer: &Issuer<'static, KeyPair>,
    serial: u64,
    until: i32,
) -> rcgen::CertificateRevocationList {
    rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(until, 1, 1),
        crl_number: 1_u64.into(),
        issuing_distribution_point: None,
        revoked_certs: (serial != 0)
            .then(|| rcgen::RevokedCertParams {
                serial_number: serial.into(),
                revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                reason_code: None,
                invalidity_date: None,
            })
            .into_iter()
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
}

/// The probe's TLS for `p` with the CRL in `crl_file`.
fn tls_with_crl(p: &Pki, crl_file: &std::path::Path) -> heals::Tls {
    let (cert, key, ca) = files(p);
    heals::client_tls_with_crl(cert, key, ca, heals::HEALER_ID, crl_file)
        .unwrap()
        .server_name("localhost")
}

/// Whether a probe using `crl_file` gets ready against the healer of `p`.
async fn connects_with_crl(p: &Pki, crl_file: &std::path::Path) -> bool {
    connects_with(p, tls_with_crl(p, crl_file)).await
}

/// Whether a probe with `tls` gets ready against the healer of `p`.
async fn connects_with(p: &Pki, tls: heals::Tls) -> bool {
    let (addr, _got) = tls_healer(p).await;
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(tls);
    cfg.min_backoff = Duration::from_millis(20);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    for _ in 0..40 {
        if probe.status().state == "ready" {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A healer whose certificate its CA has revoked is never trusted; one the
/// CRL doesn't list is, with the CRL as PEM or DER.
#[tokio::test]
async fn a_revoked_healer_is_refused() {
    let p = pki();
    let file = p.dir.path().join("healer.crl");
    std::fs::write(&file, crl(&p.issuer, 0, 2099).der()).unwrap();
    assert!(connects_with_crl(&p, &file).await, "a DER CRL");
    std::fs::write(&file, crl(&p.issuer, 0, 2099).pem().unwrap()).unwrap();
    let tls = tls_with_crl(&p, &file);
    assert!(connects_with(&p, tls.clone()).await, "an unrevoked healer");
    // Read at every handshake: the same settings refuse it once the CRL
    // file lists it.
    std::fs::write(&file, crl(&p.issuer, HEALER_SERIAL, 2099).pem().unwrap()).unwrap();
    assert!(!connects_with(&p, tls).await, "a revoked healer");
}

/// Whether a probe with `tls` gets ready against the healer at `addr`; it
/// is stopped after.
async fn ready_at(addr: std::net::SocketAddr, tls: heals::Tls) -> bool {
    let mut cfg = Config::new("inventory", addr.to_string());
    cfg.tls = Some(tls);
    cfg.min_backoff = Duration::from_millis(20);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    let ready = becomes_ready(&probe, Duration::from_millis(800)).await;
    probe.stop();
    ready
}

/// A reconnect never resumes an earlier TLS session: a resumed handshake
/// skips the certificate checks, the CRL among them, so the same healer
/// (which issues session tickets) and the same settings must refuse the
/// certificate once the CRL lists it.
#[tokio::test]
async fn a_reconnect_does_not_resume_past_a_revocation() {
    let p = pki();
    let file = p.dir.path().join("healer.crl");
    std::fs::write(&file, crl(&p.issuer, 0, 2099).pem().unwrap()).unwrap();
    let tls = tls_with_crl(&p, &file);
    let (addr, _got) = tls_healer(&p).await;
    assert!(ready_at(addr, tls.clone()).await, "an unrevoked healer");
    std::fs::write(&file, crl(&p.issuer, HEALER_SERIAL, 2099).pem().unwrap()).unwrap();
    assert!(
        !ready_at(addr, tls).await,
        "a revoked healer, on a resumed session"
    );
}

/// A CRL past its next update, from another CA, or gone refuses the
/// healer: revocation fails closed.
#[tokio::test]
async fn a_stale_foreign_or_missing_crl_refuses_the_healer() {
    let p = pki();
    let file = p.dir.path().join("healer.crl");
    std::fs::write(&file, crl(&p.issuer, 0, 2021).pem().unwrap()).unwrap();
    assert!(!connects_with_crl(&p, &file).await, "an expired CRL");
    let other = pki();
    std::fs::write(&file, crl(&other.issuer, 0, 2099).pem().unwrap()).unwrap();
    assert!(!connects_with_crl(&p, &file).await, "another CA's CRL");
    let (cert, key, ca) = files(&p);
    assert!(
        heals::client_tls_with_crl(
            &cert,
            &key,
            &ca,
            heals::HEALER_ID,
            p.dir.path().join("none.crl")
        )
        .is_err()
    );
}

/// The intermediate CA's serial number in [`pki_with_intermediate`].
const INTERMEDIATE_SERIAL: u64 = 9;

/// A root CA (pinned), an intermediate CA under it that issues the healer's
/// certificate (the healer presents both), and a probe's certificate; with
/// the root's issuer, for its CRLs. `p.issuer` is the intermediate.
fn pki_with_intermediate() -> (Pki, Issuer<'static, KeyPair>) {
    let mut p = pki();
    let root = p.issuer;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.serial_number = Some(INTERMEDIATE_SERIAL.into());
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "heals intermediate");
    let intermediate = params.signed_by(&key, &root).unwrap();
    let issuer = Issuer::new(params, key);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::URI(heals::HEALER_ID.try_into().unwrap()),
    ];
    leaf.serial_number = Some(HEALER_SERIAL.into());
    let leaf = leaf.signed_by(&leaf_key, &issuer).unwrap();
    p.server = (
        format!("{}{}", leaf.pem(), intermediate.pem()),
        leaf_key.serialize_pem(),
    );
    p.issuer = issuer;
    (p, root)
}

/// With an intermediate CA, the CRL file may hold the root's CRL too: an
/// intermediate the root has revoked is refused, though the intermediate's
/// own CRL doesn't list the healer. Without the root's CRL the intermediate
/// is not checked, and the healer is still checked against its issuer's.
#[tokio::test]
async fn a_revoked_intermediate_ca_is_refused() {
    let (p, root) = pki_with_intermediate();
    let file = p.dir.path().join("healer.crl");
    let both = |revoked: u64| {
        format!(
            "{}{}",
            crl(&p.issuer, 0, 2099).pem().unwrap(),
            crl(&root, revoked, 2099).pem().unwrap()
        )
    };
    std::fs::write(&file, both(0)).unwrap();
    assert!(connects_with_crl(&p, &file).await, "nothing revoked");
    std::fs::write(&file, crl(&p.issuer, 0, 2099).pem().unwrap()).unwrap();
    assert!(
        connects_with_crl(&p, &file).await,
        "the intermediate's CRL alone"
    );
    std::fs::write(&file, both(INTERMEDIATE_SERIAL)).unwrap();
    assert!(
        !connects_with_crl(&p, &file).await,
        "an intermediate the root revoked"
    );
    std::fs::write(&file, crl(&root, 0, 2099).pem().unwrap()).unwrap();
    assert!(
        !connects_with_crl(&p, &file).await,
        "no CRL from the healer's issuer"
    );
    std::fs::write(
        &file,
        format!(
            "{}{}",
            crl(&p.issuer, HEALER_SERIAL, 2099).pem().unwrap(),
            crl(&root, 0, 2099).pem().unwrap()
        ),
    )
    .unwrap();
    assert!(!connects_with_crl(&p, &file).await, "a revoked healer");
}
