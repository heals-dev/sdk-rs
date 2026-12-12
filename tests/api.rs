//! The public API's checks: misuse is an error, never a surprise later.

use heals::{Config, Error, Probe, Remedy, Reversibility, Signal, undo};

fn ok_remedy(name: &str) -> Remedy {
    Remedy::new(name, "Does a thing.")
        .apply(|_| async { Ok(undo(())) })
        .rollback(|_| async { Ok(()) })
}

#[test]
fn config_needs_a_patient_and_a_healer() {
    assert!(matches!(
        Probe::new(Config::new("", "x:1")),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        Probe::new(Config::new("p", "")),
        Err(Error::Config(_))
    ));
}

#[test]
fn plaintext_only_to_a_loopback_healer() {
    for ok in [
        "127.0.0.1:7443",
        "127.9.9.9:1",
        "[::1]:7443",
        "localhost:7443",
    ] {
        assert!(Probe::new(Config::new("p", ok)).is_ok(), "{ok}");
    }
    for bad in [
        "healer.internal:7443",
        "10.0.0.5:7443",
        "[2001:db8::1]:7443",
        "0.0.0.0:7443",
        "localhost.evil.example:1",
    ] {
        match Probe::new(Config::new("p", bad)) {
            Err(Error::Config(m)) => assert!(m.contains("loopback"), "{bad}: {m}"),
            Err(other) => panic!("{bad}: {other:?}"),
            Ok(_) => panic!("{bad} allowed in plaintext"),
        }
    }
}

#[test]
fn healer_keys_must_be_readable_and_valid() {
    let mut c = Config::new("p", "127.0.0.1:1");
    c.healer_keys = vec!["/nonexistent.pub.json".into()];
    assert!(matches!(Probe::new(c.clone()), Err(Error::Keys(_))));

    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        f.path(),
        r#"{"key_id":"k","algorithm":"rot13","public":"AA=="}"#,
    )
    .unwrap();
    c.healer_keys = vec![f.path().into()];
    assert!(matches!(Probe::new(c.clone()), Err(Error::Keys(m)) if m.contains("rot13")));

    std::fs::write(
        f.path(),
        r#"{"key_id":"","algorithm":"ml-dsa-87","public":"AA=="}"#,
    )
    .unwrap();
    assert!(matches!(Probe::new(c.clone()), Err(Error::Keys(m)) if m.contains("key id")));
    std::fs::write(
        f.path(),
        r#"{"key_id":"k","algorithm":"ml-dsa-87","public":"%%"}"#,
    )
    .unwrap();
    assert!(matches!(Probe::new(c), Err(Error::Keys(m)) if m.contains("public key")));
}

#[test]
fn remedies_are_checked_when_registered() {
    let probe = Probe::new(Config::new("p", "127.0.0.1:1")).unwrap();
    let bad = [
        Remedy::new("", "x").apply(|_| async { Ok(undo(())) }),
        Remedy::new("a", "").apply(|_| async { Ok(undo(())) }),
        Remedy::new("a", "x")
            .level(5)
            .apply(|_| async { Ok(undo(())) })
            .rollback(|_| async { Ok(()) }),
        Remedy::new("a", "x"),
        Remedy::new("a", "x").apply(|_| async { Ok(undo(())) }),
    ];
    for r in bad {
        assert!(matches!(probe.remedy(r), Err(Error::Remedy(_))));
    }
    let fwd = Remedy::new("restart", "x")
        .reversibility(Reversibility::ForwardOnly)
        .apply(|_| async { Ok(undo(())) });
    probe.remedy(fwd).unwrap();
    probe.remedy(ok_remedy("a")).unwrap();
    assert!(matches!(probe.remedy(ok_remedy("a")), Err(Error::Remedy(m)) if m.contains("twice")));
}

#[tokio::test]
async fn signals_need_a_started_probe_and_a_kind_and_source() {
    let probe = Probe::new(Config::new("p", "127.0.0.1:1")).unwrap();
    assert_eq!(
        probe.signal(Signal::new("crash", "w")),
        Err(Error::NotStarted)
    );
    assert_eq!(probe.status().state, "disconnected");
    probe.remedy(ok_remedy("a")).unwrap();
    probe.start();
    probe.start(); // idempotent
    assert!(
        matches!(probe.remedy(ok_remedy("b")), Err(Error::Remedy(m)) if m.contains("before start"))
    );
    assert!(matches!(
        probe.signal(Signal::new("", "w")),
        Err(Error::Signal(_))
    ));
    probe
        .signal(Signal::new("vital", "w").severity(heals::Severity::Warning))
        .unwrap();
    assert_eq!(probe.status().buffered, 1);
    probe.set_kill_switch(true);
    probe.stop();
    assert_eq!(probe.status().state, "disconnected");
    assert!(Error::NotStarted.to_string().contains("start"));
}

/// A signal too big to send is dropped and counted when reported, not kept
/// in the buffer while the healer is unreachable.
#[tokio::test]
async fn an_oversized_signal_is_dropped_when_reported() {
    let probe = Probe::new(Config::new("p", "127.0.0.1:1")).unwrap();
    probe.start();
    let big = "x".repeat(heals::MAX_SIGNAL_BYTES);
    probe
        .signal(Signal::new("log", "w").data("line", big))
        .unwrap();
    // Many small elements too: they are counted, not converted.
    let many = vec![serde_json::Value::Null; 1_000_000];
    probe
        .signal(Signal::new("log", "w").data("list", many))
        .unwrap();
    probe.signal(Signal::new("log", "w")).unwrap();
    let st = probe.status();
    assert_eq!((st.buffered, st.dropped), (1, 2));
}

#[test]
fn errors_say_what_went_wrong() {
    let all = [
        Error::Config("c".into()),
        Error::Keys("k".into()),
        Error::Tls("t".into()),
        Error::Remedy("r".into()),
        Error::Signal("s".into()),
        Error::NotStarted,
    ];
    for e in all {
        assert!(e.to_string().starts_with("heals: "), "{e}");
    }
}

#[tokio::test]
async fn builders_set_what_they_say() {
    let r = Remedy::new("isolate", "Cut it off.")
        .level(3)
        .domain(heals::Domain::Infra)
        .blast_radius(heals::BlastRadius::Node)
        .reversibility(Reversibility::Compensatable)
        .apply(|_| async { Ok(undo(())) })
        .rollback(|_| async { Ok(()) });
    let probe = Probe::new(Config::new("p", "127.0.0.1:1")).unwrap();
    probe.remedy(r).unwrap();
    probe.start();
    let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
    probe
        .signal(Signal::new("log", "api").at(at).data("n", 2))
        .unwrap();
    probe.crash("worker", "orders", &"x".repeat(500)).unwrap();
    assert_eq!(probe.status().buffered, 2);
}
