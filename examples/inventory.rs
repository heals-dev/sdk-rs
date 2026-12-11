//! inventory: a small service for the heals polyglot playground.
//!
//! `FAULT=stuck_cache` makes the stock cache serve errors: every lookup
//! fails, and the probe reports it. The `flush_cache` remedy clears the stuck
//! cache (reversible: rollback puts the old state back).
//!
//! ```sh
//! PORT=18082 FAULT=stuck_cache HEALS_HEALER=127.0.0.1:7443 \
//!   HEALS_HEALER_KEY=/path/to/healer.pub.json cargo run --example inventory
//! ```
//! With `HEALS_HEALER` unset it runs without a probe. For mutual TLS set
//! `HEALS_TLS_CERT`, `HEALS_TLS_KEY`, `HEALS_TLS_CA` (and
//! `HEALS_TLS_SERVER_NAME` when `HEALS_HEALER` is an IP address).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static STUCK: AtomicBool = AtomicBool::new(false);

fn lookup() -> Result<u32, String> {
    if STUCK.load(Ordering::SeqCst) {
        Err("stock cache: stale entries, every read fails (injected fault)".into())
    } else {
        Ok(42)
    }
}

fn probe() -> Option<Arc<heals::Probe>> {
    let healer = std::env::var("HEALS_HEALER").ok()?;
    let mut cfg = heals::Config::new("inventory", healer);
    if let Ok(key) = std::env::var("HEALS_HEALER_KEY") {
        cfg.healer_keys = vec![key.into()];
    }
    // Mutual TLS: this service's certificate and key, and the CA that pins the healer.
    if let (Ok(cert), Ok(key), Ok(ca)) = (
        std::env::var("HEALS_TLS_CERT"),
        std::env::var("HEALS_TLS_KEY"),
        std::env::var("HEALS_TLS_CA"),
    ) {
        let tls = heals::client_tls(cert, key, ca).expect("heals TLS files");
        cfg.tls = Some(match std::env::var("HEALS_TLS_SERVER_NAME") {
            Ok(name) => tls.server_name(name),
            Err(_) => tls,
        });
    }
    let probe = heals::Probe::new(cfg).expect("heals config");
    probe
        .remedy(
            heals::Remedy::new("flush_cache", "Flush the stock cache.")
                .level(2)
                .apply(|_| async {
                    let was = STUCK.swap(false, Ordering::SeqCst);
                    println!("heals: cache flushed (was stuck: {was})");
                    Ok(heals::undo(was))
                })
                .rollback(|undo| async move {
                    let was = *undo.downcast_ref::<bool>().ok_or("bad undo")?;
                    STUCK.store(was, Ordering::SeqCst);
                    println!("heals: cache restored to stuck={was}");
                    Ok(())
                }),
        )
        .expect("remedy");
    probe.start();
    Some(Arc::new(probe))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    STUCK.store(
        std::env::var("FAULT").as_deref() == Ok("stuck_cache"),
        Ordering::SeqCst,
    );
    let probe = probe();

    // Background traffic: a lookup every 500 ms, failures reported.
    if let Some(p) = probe.clone() {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            loop {
                tick.tick().await;
                if let Err(e) = lookup() {
                    let _ = p.crash("stock-cache", "inventory", &e);
                }
            }
        });
    }

    let port = std::env::var("PORT").unwrap_or_else(|_| "18082".into());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    println!(
        "inventory listening on :{port}, fault={:?}",
        std::env::var("FAULT").ok()
    );
    loop {
        let (mut sock, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (status, body) = if req.starts_with("GET /healthz") {
                ("200 OK", "ok".to_string())
            } else {
                match lookup() {
                    Ok(n) => ("200 OK", format!("{{\"stock\":{n}}}")),
                    Err(e) => ("503 Service Unavailable", e),
                }
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}
