//! The probe against a fake healer over real gRPC.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use common::{Acks, HealerKey, Step, healer_key, is_batch, is_hello, is_result, start, start_at};
use heals::pb::{self, Outcome, RejectReason, healer_message, probe_message};
use heals::{Config, Probe, Remedy, Signal, undo};

fn config(addr: std::net::SocketAddr) -> Config {
    let mut c = Config::new("inventory", addr.to_string());
    c.flush_every = Duration::from_millis(20);
    c.min_backoff = Duration::from_millis(20);
    c.max_backoff = Duration::from_millis(300);
    c
}

/// Makes the "fussy" remedy's validate refuse.
static FUSSY: AtomicBool = AtomicBool::new(false);

/// A reversible counter remedy, a refusing one, and ones that panic or hang.
fn remedies(probe: &Probe, count: Arc<AtomicI64>) {
    let c1 = count.clone();
    probe
        .remedy(
            Remedy::new("flush_cache", "Flush the stock cache.")
                .level(2)
                .validate(|p| {
                    if p.get("bad") == Some(&serde_json::Value::Bool(true)) {
                        Err("bad".into())
                    } else {
                        Ok(())
                    }
                })
                .apply(move |_| {
                    let c = c1.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok(undo(1_i64))
                    }
                })
                .rollback(move |u| {
                    let c = count.clone();
                    async move {
                        c.fetch_sub(*u.downcast_ref::<i64>().unwrap(), Ordering::SeqCst);
                        Ok(())
                    }
                }),
        )
        .unwrap();
    probe
        .remedy(
            Remedy::new("fussy", "Refuses its params while FUSSY is set.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .validate(|_| {
                    if FUSSY.load(Ordering::SeqCst) {
                        Err("not now".into())
                    } else {
                        Ok(())
                    }
                })
                .apply(|_| async { Ok(undo(())) }),
        )
        .unwrap();
    probe
        .remedy(
            Remedy::new("explode", "Panics.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .apply(|_| async { panic!("remedy blew up") }),
        )
        .unwrap();
    probe
        .remedy(
            Remedy::new("hang", "Never returns.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .apply(|_| async {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(undo(()))
                }),
        )
        .unwrap();
}

async fn ready(probe: &Probe) {
    for _ in 0..200 {
        if probe.status().state == "ready" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("probe never got ready: {:?}", probe.status());
}

async fn wait_pending(probe: &Probe, n: usize) {
    for _ in 0..200 {
        if probe.status().pending == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("pending never became {n}: {:?}", probe.status());
}

fn result(m: pb::ProbeMessage) -> pb::TreatmentResult {
    match m.body {
        Some(probe_message::Body::TreatmentResult(r)) => r,
        other => panic!("not a result: {other:?}"),
    }
}

async fn treat(h: &mut common::Running, env: pb::SignedEnvelope) -> pb::TreatmentResult {
    h.send(healer_message::Body::Treatment(pb::TreatmentRequest {
        envelope: Some(env),
    }))
    .await;
    result(h.next(is_result).await)
}

#[tokio::test]
async fn hello_carries_remedies_and_batches_are_acknowledged() {
    let mut h = start(None, Acks::All).await;
    let probe = Probe::new(config(h.addr)).unwrap();
    remedies(&probe, Arc::new(AtomicI64::new(0)));
    probe.start();

    let hello = match h.next(is_hello).await.body {
        Some(probe_message::Body::Hello(hello)) => hello,
        _ => unreachable!(),
    };
    assert_eq!(hello.probe_kind, "sdk-rs");
    assert_eq!(hello.protocol_version, "1.4");
    let names: Vec<_> = hello.remedies.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["explode", "flush_cache", "fussy", "hang"]);
    ready(&probe).await;

    probe
        .signal(
            Signal::new("crash", "cache")
                .subject("stock")
                .data("reason", "stuck"),
        )
        .unwrap();
    probe.crash("cache", "stock", &"timeout").unwrap();
    let batch = match h.next(is_batch).await.body {
        Some(probe_message::Body::Signals(b)) => b,
        _ => unreachable!(),
    };
    assert_eq!(batch.batch_id, 1);
    let s = &batch.signals[0];
    assert_eq!(
        (s.r#type.as_str(), s.patient.as_str()),
        ("heals.signal.crash", "inventory")
    );
    assert_eq!(
        s.fingerprint,
        heals::fingerprint::of("inventory", "crash", "cache", "stock")
    );
    wait_pending(&probe, 0).await;
    h.stop().await;
}

#[tokio::test]
async fn an_unacknowledged_batch_is_sent_again_after_a_reconnect() {
    let mut h = start(None, Acks::None).await;
    let addr = h.addr;
    let probe = Probe::new(config(addr)).unwrap();
    probe.start();
    ready(&probe).await;

    probe.signal(Signal::new("crash", "cache")).unwrap();
    let first = match h.next(is_batch).await.body {
        Some(probe_message::Body::Signals(b)) => b,
        _ => unreachable!(),
    };
    wait_pending(&probe, 1).await;
    h.stop().await;

    let mut h2 = start(Some(addr), Acks::All).await;
    let again = match h2.next(is_batch).await.body {
        Some(probe_message::Body::Signals(b)) => b,
        _ => unreachable!(),
    };
    assert_eq!(again.batch_id, first.batch_id);
    assert_eq!(again.signals[0].id, first.signals[0].id);
    wait_pending(&probe, 0).await;
    h2.stop().await;
}

#[tokio::test]
async fn a_retry_ack_sends_the_batch_again_at_the_next_heartbeat() {
    let mut h = start(None, Acks::RetryOnce).await;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    ready(&probe).await;
    probe.signal(Signal::new("crash", "cache")).unwrap();
    let a = h.next(is_batch).await;
    let b = h.next(is_batch).await;
    assert_eq!(a, b);
    wait_pending(&probe, 0).await;
    h.stop().await;
}

/// While max_pending batches wait for an ack no new batch is sent: signals
/// wait in the buffer, and no pending batch is given up for a newer one.
#[tokio::test]
async fn pending_is_bounded_and_signals_wait_in_the_buffer() {
    let mut h = start(None, Acks::None).await;
    let mut cfg = config(h.addr);
    cfg.max_pending = 2;
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    ready(&probe).await;
    for _ in 0..2 {
        probe.signal(Signal::new("crash", "cache")).unwrap();
        h.next(is_batch).await;
    }
    wait_pending(&probe, 2).await;
    probe.signal(Signal::new("crash", "cache")).unwrap();
    let more = tokio::time::timeout(Duration::from_millis(400), h.next(is_batch)).await;
    assert!(more.is_err(), "a batch was sent while pending was full");
    let status = probe.status();
    assert_eq!((status.pending, status.buffered), (2, 1));
    h.stop().await;
}

async fn treated_probe(
    extra: impl FnOnce(&mut Config),
) -> (common::Running, Probe, HealerKey, Arc<AtomicI64>) {
    let h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_millis(200);
    extra(&mut cfg);
    let probe = Probe::new(cfg).unwrap();
    let count = Arc::new(AtomicI64::new(0));
    remedies(&probe, count.clone());
    probe.start();
    ready(&probe).await;
    (h, probe, key, count)
}

#[tokio::test]
async fn a_signed_step_runs_and_its_undo_ref_rolls_it_back_once() {
    let (mut h, _probe, key, count) = treated_probe(|_| {}).await;
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.outcome, Outcome::Applied as i32);
    assert_eq!(r.undo_ref.len(), 32);
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let undo = |k: &HealerKey| {
        let mut s = Step::apply("flush_cache");
        s.action = pb::Action::Rollback;
        s.undo_ref = r.undo_ref.clone();
        s.sign(&k.sk)
    };
    let back = treat(&mut h, undo(&key)).await;
    assert_eq!(back.outcome, Outcome::RolledBack as i32);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let again = treat(&mut h, undo(&key)).await;
    assert_eq!(again.reject_reason, RejectReason::InvalidParams as i32);
    h.stop().await;
}

/// A step refused past the session check spends its nonce: sent again in the
/// same session once the refusal no longer holds, it is a replay and doesn't
/// run. One refused at the session check keeps it.
#[tokio::test]
async fn a_refused_step_spends_its_nonce() {
    let (mut h, probe, key, count) = treated_probe(|_| {}).await;
    let replay = |r: pb::TreatmentResult| assert_eq!(r.reject_reason, RejectReason::Replay as i32);

    let killed = Step::apply("flush_cache").sign(&key.sk);
    probe.set_kill_switch(true);
    let r = treat(&mut h, killed.clone()).await;
    assert_eq!(r.reject_reason, RejectReason::KillSwitch as i32);
    probe.set_kill_switch(false);
    replay(treat(&mut h, killed).await);

    // Refused by the remedy's own validate, which runs after admission.
    FUSSY.store(true, Ordering::SeqCst);
    let fussy = Step::apply("fussy").sign(&key.sk);
    let r = treat(&mut h, fussy.clone()).await;
    assert_eq!(r.reject_reason, RejectReason::InvalidParams as i32);
    FUSSY.store(false, Ordering::SeqCst);
    replay(treat(&mut h, fussy).await);

    let mut elsewhere = Step::apply("flush_cache");
    elsewhere.session = Some("another-session".into());
    replay(treat(&mut h, elsewhere.sign(&key.sk)).await);
    elsewhere.session = None;
    let r = treat(&mut h, elsewhere.sign(&key.sk)).await;
    assert_eq!(r.outcome, Outcome::Applied as i32);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    h.stop().await;
}

#[tokio::test]
async fn each_check_refuses_and_nothing_runs() {
    let (mut h, probe, key, count) = treated_probe(|c| c.max_treatments_per_minute = 3).await;
    let other = healer_key(9);
    let refused = |r: pb::TreatmentResult, want: RejectReason| {
        assert_eq!(r.outcome, Outcome::Rejected as i32, "{want:?}");
        assert_eq!(r.reject_reason, want as i32);
    };
    refused(
        treat(&mut h, Step::apply("flush_cache").sign(&other.sk)).await,
        RejectReason::BadSignature,
    );
    let mut s = Step::apply("flush_cache");
    s.patient = "payments".into();
    refused(
        treat(&mut h, s.sign(&key.sk)).await,
        RejectReason::PatientMismatch,
    );
    let mut s = Step::apply("flush_cache");
    s.expires_in = -120;
    refused(treat(&mut h, s.sign(&key.sk)).await, RejectReason::Expired);
    refused(
        treat(&mut h, Step::apply("drop_tables").sign(&key.sk)).await,
        RejectReason::UnknownRemedy,
    );
    let mut s = Step::apply("flush_cache");
    s.params = serde_json::json!({"bad": true});
    refused(
        treat(&mut h, s.sign(&key.sk)).await,
        RejectReason::InvalidParams,
    );
    probe.set_kill_switch(true);
    refused(
        treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await,
        RejectReason::KillSwitch,
    );
    probe.set_kill_switch(false);
    assert_eq!(count.load(Ordering::SeqCst), 0);

    let once = Step::apply("flush_cache").sign(&key.sk);
    assert_eq!(
        treat(&mut h, once.clone()).await.outcome,
        Outcome::Applied as i32
    );
    refused(treat(&mut h, once).await, RejectReason::Replay);
    // The limit of 3 a minute: the step refused by validate, the one
    // applied, and one more.
    treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    refused(
        treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await,
        RejectReason::RateLimited,
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    h.stop().await;
}

#[tokio::test]
async fn a_remedy_that_panics_or_hangs_fails_and_the_probe_carries_on() {
    let (mut h, probe, key, count) = treated_probe(|_| {}).await;
    let r = treat(&mut h, Step::apply("explode").sign(&key.sk)).await;
    assert_eq!(
        (r.outcome, r.detail.as_str()),
        (Outcome::Failed as i32, "remedy panicked")
    );
    let r = treat(&mut h, Step::apply("hang").sign(&key.sk)).await;
    assert_eq!(
        (r.outcome, r.detail.as_str()),
        (Outcome::Failed as i32, "deadline exceeded")
    );
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.outcome, Outcome::Applied as i32);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(probe.status().state, "ready");
    h.stop().await;
}

#[tokio::test]
async fn without_pinned_keys_nothing_runs() {
    let (mut h, _probe, _key, count) = treated_probe(|c| c.healer_keys.clear()).await;
    let key = healer_key(7);
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.reject_reason, RejectReason::BadSignature as i32);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    h.stop().await;
}

async fn send_steps(h: &common::Running, key: &HealerKey, remedy: &str, n: usize) {
    for _ in 0..n {
        h.send(healer_message::Body::Treatment(pb::TreatmentRequest {
            envelope: Some(Step::apply(remedy).sign(&key.sk)),
        }))
        .await;
    }
}

#[tokio::test]
async fn treatments_past_the_bound_are_refused_without_running() {
    let (mut h, _probe, key, _count) = treated_probe(|c| {
        c.remedy_timeout = Duration::from_secs(2);
        c.max_treatments_per_minute = 100;
    })
    .await;
    send_steps(&h, &key, "hang", 10).await;
    // The 6 past the bound are answered at once; the 4 running hang.
    for _ in 0..(10 - heals::MAX_TREATMENTS) {
        let r = tokio::time::timeout(Duration::from_millis(1500), h.next(is_result))
            .await
            .expect("refusals come at once");
        let r = result(r);
        assert_eq!(r.outcome, Outcome::Rejected as i32, "{r:?}");
        assert_eq!(r.reject_reason, RejectReason::RateLimited as i32);
        assert_eq!(r.treatment_id, "t-1", "the refusal names the step");
    }
    // Then the 4 that ran reach their deadline.
    for _ in 0..heals::MAX_TREATMENTS {
        let r = result(h.next(is_result).await);
        assert_eq!(r.outcome, Outcome::Failed as i32, "{r:?}");
    }
    h.stop().await;
}

#[tokio::test]
async fn steps_that_outlive_the_session_free_their_slots() {
    let (h, probe, key, count) = treated_probe(|c| {
        c.remedy_timeout = Duration::from_millis(200);
        c.max_treatments_per_minute = 100;
    })
    .await;
    let addr = h.addr;
    send_steps(&h, &key, "hang", heals::MAX_TREATMENTS).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.stop().await;
    // Steps run one at a time, so the 4 hung ones end after 4 deadlines,
    // with no session to report to.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let mut h = start(Some(addr), Acks::All).await;
    ready(&probe).await;
    send_steps(&h, &key, "flush_cache", heals::MAX_TREATMENTS).await;
    for _ in 0..heals::MAX_TREATMENTS {
        let r = result(h.next(is_result).await);
        assert_eq!(
            r.outcome,
            Outcome::Applied as i32,
            "a slot stayed taken: {r:?}"
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), heals::MAX_TREATMENTS as i64);
    h.stop().await;
}

/// A step still queued (waiting for the one running) when its session ends
/// is refused, never run: its result and undo_ref could no longer reach the
/// healer.
#[tokio::test]
async fn a_queued_step_whose_session_ended_does_not_run() {
    let (h, _probe, key, count) = treated_probe(|c| {
        c.remedy_timeout = Duration::from_millis(300);
        c.max_treatments_per_minute = 100;
    })
    .await;
    send_steps(&h, &key, "hang", 1).await;
    send_steps(&h, &key, "flush_cache", 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.stop().await;
    // Past the hung step's deadline, the queued ones would have run.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "a queued step ran after its session ended"
    );
}

/// stop() then start() empties the nonce store; a step issued before the
/// new start is refused (expired), so a captured step can't run twice.
#[tokio::test]
async fn a_step_from_before_a_restart_is_refused() {
    let (mut h, probe, key, count) = treated_probe(|_| {}).await;
    let env = Step::apply("flush_cache").sign(&key.sk);
    assert_eq!(
        treat(&mut h, env.clone()).await.outcome,
        Outcome::Applied as i32
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(20)).await;
    probe.stop();
    probe.start();
    ready(&probe).await;
    let again = treat(&mut h, env).await;
    assert_eq!(again.reject_reason, RejectReason::Expired as i32);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    h.stop().await;
}

/// Protocol 1.3: a step runs only on the session it was issued for. Another
/// session or none is a replay.
#[tokio::test]
async fn a_step_for_another_session_is_a_replay() {
    let (mut h, _probe, key, count) = treated_probe(|_| {}).await;
    for session in ["s-0", ""] {
        let mut s = Step::apply("flush_cache");
        s.session = Some(session.into());
        let r = treat(&mut h, s.sign(&key.sk)).await;
        assert_eq!(
            r.reject_reason,
            RejectReason::Replay as i32,
            "session {session:?}"
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), 0);
    h.stop().await;
}

/// The audit's case: a step dated ahead of the probe's clock (allowed up to
/// 30 s) runs, then the probe restarts before that time. The new nonce store
/// is older than the step, so only the new session stops it running again.
#[tokio::test]
async fn a_future_dated_step_cant_run_again_after_a_restart() {
    let (mut h, probe, key, count) = treated_probe(|_| {}).await;
    let mut ahead = Step::apply("flush_cache");
    ahead.issued_in = 20;
    ahead.expires_in = 80;
    let env = ahead.sign(&key.sk);
    assert_eq!(
        treat(&mut h, env.clone()).await.outcome,
        Outcome::Applied as i32
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);

    *h.healer.session.lock().unwrap() = "s-2".into();
    probe.stop();
    probe.start();
    ready(&probe).await;
    let again = treat(&mut h, env).await;
    assert_eq!(again.reject_reason, RejectReason::Replay as i32);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    h.stop().await;
}

#[tokio::test]
async fn steps_valid_too_long_or_from_the_future_are_expired() {
    let (mut h, _probe, key, count) = treated_probe(|_| {}).await;
    let mut too_long = Step::apply("flush_cache");
    too_long.expires_in = 600;
    let mut future = Step::apply("flush_cache");
    future.issued_in = 120;
    future.expires_in = 180;
    for s in [too_long, future] {
        let r = treat(&mut h, s.sign(&key.sk)).await;
        assert_eq!(r.reject_reason, RejectReason::Expired as i32);
    }
    assert_eq!(count.load(Ordering::SeqCst), 0);
    h.stop().await;
}

/// The next Hello from the probe, within `secs`.
async fn hello_within(h: &mut common::Running, secs: u64) -> pb::Hello {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match tokio::time::timeout_at(deadline, h.got.recv()).await {
            Ok(Some(pb::ProbeMessage {
                body: Some(probe_message::Body::Hello(hello)),
            })) => return hello,
            Ok(Some(_)) => {}
            _ => panic!("no Hello within {secs} s"),
        }
    }
}

/// A Welcome whose session id isn't for this connection is dropped, and the
/// link reconnects with a fresh nonce.
#[tokio::test]
async fn a_welcome_for_another_connection_is_dropped() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Foreign;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    let first = hello_within(&mut h, 8).await;
    let second = hello_within(&mut h, 8).await;
    assert_eq!(first.probe_nonce.len(), 16);
    assert_ne!(first.probe_nonce, second.probe_nonce);
    assert_ne!(probe.status().state, "ready");
    h.stop().await;
}

/// A healer that never answers Hello holds the link no longer than the
/// Welcome deadline.
#[tokio::test]
async fn no_welcome_in_time_reconnects() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Mute;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    hello_within(&mut h, heals::WELCOME_TIMEOUT.as_secs() + 5).await;
    h.stop().await;
}

/// A message over the receive limit ends the session.
#[tokio::test]
async fn a_message_over_the_receive_limit_ends_the_session() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Huge;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    hello_within(&mut h, 8).await;
    h.stop().await;
}

/// The receive limit is 64 KiB: a 100 KiB message (well under the old
/// 4 MiB) ends the session too.
#[tokio::test]
async fn a_message_over_64_kib_ends_the_session() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Big;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    hello_within(&mut h, 8).await;
    h.stop().await;
}

/// A step that finishes after its session ended can't report to the
/// healer: an applied one is rolled back here.
#[tokio::test]
async fn a_step_applied_after_its_session_ended_is_rolled_back_here() {
    let h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_secs(2);
    let probe = Probe::new(cfg).unwrap();
    let count = Arc::new(AtomicI64::new(0));
    let applied = Arc::new(AtomicI64::new(0));
    let (c1, c2, a) = (count.clone(), count.clone(), applied.clone());
    probe
        .remedy(
            Remedy::new("slow", "Takes 400 ms, then counts one up.")
                .apply(move |_| {
                    let (c, a) = (c1.clone(), a.clone());
                    async move {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        c.fetch_add(1, Ordering::SeqCst);
                        a.fetch_add(1, Ordering::SeqCst);
                        Ok(undo(()))
                    }
                })
                .rollback(move |_| {
                    let c = c2.clone();
                    async move {
                        c.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    }
                }),
        )
        .unwrap();
    probe.start();
    ready(&probe).await;
    send_steps(&h, &key, "slow", 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.stop().await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(applied.load(Ordering::SeqCst), 1, "the step never ran");
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "an applied step whose result was lost stayed applied"
    );
}

/// The kill switch is read again right before the remedy runs: validation
/// may turn it on.
#[tokio::test]
async fn the_kill_switch_is_read_again_before_the_remedy_runs() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    let probe = Arc::new(Probe::new(cfg).unwrap());
    let weak = Arc::downgrade(&probe);
    let ran = Arc::new(AtomicI64::new(0));
    let r = ran.clone();
    probe
        .remedy(
            Remedy::new("flip", "Turns the kill switch on while it is validated.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .validate(move |_| {
                    if let Some(p) = weak.upgrade() {
                        p.set_kill_switch(true);
                    }
                    Ok(())
                })
                .apply(move |_| {
                    let r = r.clone();
                    async move {
                        r.fetch_add(1, Ordering::SeqCst);
                        Ok(undo(()))
                    }
                }),
        )
        .unwrap();
    probe.start();
    ready(&probe).await;
    let res = treat(&mut h, Step::apply("flip").sign(&key.sk)).await;
    assert_eq!(res.reject_reason, RejectReason::KillSwitch as i32);
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    h.stop().await;
}

#[tokio::test]
async fn a_validate_that_hangs_or_panics_refuses_only_that_step() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_millis(200);
    let probe = Probe::new(cfg).unwrap();
    probe
        .remedy(
            Remedy::new("picky", "Its validate hangs or panics when asked to.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .validate(|p| {
                    if p.get("hang").is_some() {
                        // Long past the deadline, but it ends: the test
                        // runtime waits for blocking threads when it stops.
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    if p.get("panic").is_some() {
                        panic!("validate blew up");
                    }
                    Ok(())
                })
                .apply(|_| async { Ok(undo(())) }),
        )
        .unwrap();
    probe.start();
    ready(&probe).await;
    let with = |params: serde_json::Value| {
        let mut s = Step::apply("picky");
        s.params = params;
        s.sign(&key.sk)
    };

    let started = std::time::Instant::now();
    let hung = treat(&mut h, with(serde_json::json!({"hang": true}))).await;
    assert_eq!(hung.reject_reason, RejectReason::InvalidParams as i32);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "waited for the hung validate"
    );

    let panicked = treat(&mut h, with(serde_json::json!({"panic": true}))).await;
    assert_eq!(panicked.reject_reason, RejectReason::InvalidParams as i32);

    let fine = treat(&mut h, with(serde_json::json!({}))).await;
    assert_eq!(fine.outcome, Outcome::Applied as i32);
    h.stop().await;
}

/// A replayed signed step is verified, then refused: past
/// MAX_BAD_SIGNATURES of those in a minute, steps are refused unverified, as
/// for bad signatures, so replaying one captured step can't keep the
/// service verifying.
#[tokio::test]
async fn replays_count_towards_the_unverified_refusal_gate() {
    let (mut h, _probe, key, _count) = treated_probe(|_| {}).await;
    let env = Step::apply("flush_cache").sign(&key.sk);
    assert_eq!(
        treat(&mut h, env.clone()).await.outcome,
        Outcome::Applied as i32
    );
    for _ in 0..heals::MAX_BAD_SIGNATURES {
        let r = treat(&mut h, env.clone()).await;
        assert_eq!(r.reject_reason, RejectReason::Replay as i32, "{r:?}");
    }
    let r = treat(&mut h, env).await;
    assert_eq!(r.reject_reason, RejectReason::RateLimited as i32, "{r:?}");
    h.stop().await;
}

/// A step refused by the remedy's own validate counts against the rate
/// limit: validating is work too.
#[tokio::test]
async fn steps_refused_by_validate_count_against_the_rate_limit() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.max_treatments_per_minute = 2;
    let probe = Probe::new(cfg).unwrap();
    probe
        .remedy(
            Remedy::new("never", "Its validate refuses everything.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .validate(|_| Err("no".into()))
                .apply(|_| async { Ok(undo(())) }),
        )
        .unwrap();
    probe.start();
    ready(&probe).await;
    for _ in 0..2 {
        let r = treat(&mut h, Step::apply("never").sign(&key.sk)).await;
        assert_eq!(r.reject_reason, RejectReason::InvalidParams as i32);
    }
    let r = treat(&mut h, Step::apply("never").sign(&key.sk)).await;
    assert_eq!(r.reject_reason, RejectReason::RateLimited as i32, "{r:?}");
    h.stop().await;
}

/// A rate limit of 0 refuses every step: it is not raised to 1.
#[tokio::test]
async fn a_rate_limit_of_zero_refuses_every_step() {
    let (mut h, _probe, key, count) = treated_probe(|c| c.max_treatments_per_minute = 0).await;
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.reject_reason, RejectReason::RateLimited as i32, "{r:?}");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    h.stop().await;
}

/// Ends the session the probe is in and returns how long until a new one
/// is ready.
async fn drop_session(h: &common::Running, probe: &Probe) -> Duration {
    ready(probe).await;
    let session = probe.status().session;
    h.healer.out.lock().unwrap().take();
    let lost = std::time::Instant::now();
    for _ in 0..1000 {
        let st = probe.status();
        if st.state == "ready" && st.session != session {
            return lost.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("no new session: {:?}", probe.status());
}

/// A session that stayed up for the longest backoff starts the backoff
/// over: a disconnect late in the life of the probe costs the minimum, not
/// the maximum.
#[tokio::test]
async fn the_backoff_starts_over_after_a_session_that_stayed_up() {
    let h = start(None, Acks::All).await;
    let mut cfg = config(h.addr);
    cfg.min_backoff = Duration::from_millis(50);
    cfg.max_backoff = Duration::from_millis(600);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    let mut waited = Duration::ZERO;
    for _ in 0..4 {
        ready(&probe).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        waited = drop_session(&h, &probe).await;
    }
    // Without the restart the last wait would be 400 ms or more.
    assert!(
        waited < Duration::from_millis(350),
        "reconnecting took {waited:?}"
    );
    h.stop().await;
}

/// Sessions the healer ends soon after Welcome don't start the backoff
/// over: the waits double, so such a healer gets no reconnect storm.
#[tokio::test]
async fn sessions_ended_soon_after_welcome_back_off() {
    let h = start(None, Acks::All).await;
    let mut cfg = config(h.addr);
    cfg.min_backoff = Duration::from_millis(50);
    cfg.max_backoff = Duration::from_secs(3);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    let mut total = Duration::ZERO;
    for _ in 0..4 {
        let d = drop_session(&h, &probe).await;
        total += d;
    }
    // 50 + 100 + 200 + 400 ms at least; with a restart after every Welcome,
    // about 4 × 50 ms.
    assert!(total >= Duration::from_millis(750), "{total:?}");
    h.stop().await;
}

/// A healer that goes silent after its Welcome (no acks, no answers to
/// heartbeats) ends the session after IDLE_HEARTBEATS intervals, instead of
/// the link reporting ready forever.
#[tokio::test]
async fn a_silent_healer_ends_the_session() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Silent;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    // The fake healer's heartbeat is 1 s: lost after 3 s, then a new Hello.
    let started = std::time::Instant::now();
    hello_within(&mut h, 8).await;
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(6),
        "{took:?}"
    );
    h.stop().await;
}

/// A backlog that takes many heartbeat intervals to send (a healer that
/// reads slowly) doesn't end a live session: the loop sends one batch per
/// turn, and reads the healer's answers and sends heartbeats between them.
#[tokio::test]
async fn a_long_flush_to_a_slow_healer_keeps_the_session() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Slow;
    let probe = Probe::new(config(h.addr)).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    // 30 batches of 10 signals of 40 KiB, each read 300 ms after the last:
    // about 9 s, three times the 3 s silence check.
    let n = 300;
    for i in 0..n {
        probe
            .signal(Signal::new("crash", "cache").subject(format!("{i}:{}", "x".repeat(40 << 10))))
            .unwrap();
    }
    let started = std::time::Instant::now();
    let (mut signals, mut hellos) = (0, 0);
    while signals < n {
        let left = Duration::from_secs(40).saturating_sub(started.elapsed());
        match tokio::time::timeout(left, h.got.recv()).await {
            Ok(Some(pb::ProbeMessage {
                body: Some(probe_message::Body::Signals(b)),
            })) => signals += b.signals.len(),
            Ok(Some(pb::ProbeMessage {
                body: Some(probe_message::Body::Hello(_)),
            })) => hellos += 1,
            Ok(Some(_)) => {}
            _ => panic!("{signals} of {n} signals after {:?}", started.elapsed()),
        }
    }
    assert!(
        started.elapsed() > Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(hellos, 0, "the session ended during the flush");
    h.stop().await;
}

/// A healer that floods the session (more than
/// MAX_HEALER_MESSAGES_PER_MINUTE messages in a minute) ends it, and the
/// probe waits the longest backoff before it connects again.
#[tokio::test]
async fn a_flood_of_healer_messages_ends_the_session() {
    let mut h = start(None, Acks::All).await;
    let mut cfg = config(h.addr);
    cfg.max_backoff = Duration::from_millis(500);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    let flood = std::time::Instant::now();
    for _ in 0..=heals::MAX_HEALER_MESSAGES_PER_MINUTE {
        let Some(tx) = h.healer.out.lock().unwrap().clone() else {
            break;
        };
        let beat = pb::HealerMessage {
            body: Some(healer_message::Body::Heartbeat(pb::Heartbeat::default())),
        };
        if tx.send(Ok(beat)).await.is_err() {
            break;
        }
    }
    hello_within(&mut h, 8).await;
    assert!(
        flood.elapsed() >= Duration::from_millis(500),
        "reconnected after {:?}",
        flood.elapsed()
    );
    h.stop().await;
}

/// Sends `n` heartbeat answers on the current session; false once the
/// session is gone.
async fn beats(h: &common::Running, n: u32) -> bool {
    for _ in 0..n {
        let Some(tx) = h.healer.out.lock().unwrap().clone() else {
            return false;
        };
        let beat = pb::HealerMessage {
            body: Some(healer_message::Body::Heartbeat(pb::Heartbeat::default())),
        };
        if tx.send(Ok(beat)).await.is_err() {
            return false;
        }
    }
    true
}

/// The limit on the healer's messages holds across sessions: a peer that
/// ends each session before the limit doesn't get a new budget with the
/// next one.
#[tokio::test]
async fn the_healer_message_limit_spans_sessions() {
    let mut h = start(None, Acks::All).await;
    let mut cfg = config(h.addr);
    cfg.min_backoff = Duration::from_millis(20);
    cfg.max_backoff = Duration::from_millis(800);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    let half = heals::MAX_HEALER_MESSAGES_PER_MINUTE / 2 + 1;
    assert!(beats(&h, half).await);
    // The healer ends the session; the probe comes back soon after.
    drop_session(&h, &probe).await;
    hello_within(&mut h, 8).await;
    // Over the limit in the minute: the session ends, and the reconnect
    // waits the longest backoff.
    let flood = std::time::Instant::now();
    beats(&h, half).await;
    hello_within(&mut h, 8).await;
    assert!(
        flood.elapsed() >= Duration::from_millis(800),
        "reconnected after {:?}",
        flood.elapsed()
    );
    h.stop().await;
}

/// A session ends at its age (here shortened), so the probe reconnects
/// with a full handshake, and the CRL and the healer's certificate are
/// checked again, however long the healer keeps the session up.
#[tokio::test]
async fn a_session_ends_at_its_age_and_the_probe_reconnects() {
    let mut h = start(None, Acks::All).await;
    let mut cfg = config(h.addr);
    cfg.max_session_age = Duration::from_millis(400);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    for _ in 0..3 {
        hello_within(&mut h, 8).await;
    }
    h.stop().await;
}

/// A session past its age waits for a step in flight: its result goes out
/// on the session it was issued for, not handed on as undelivered.
#[tokio::test]
async fn a_session_past_its_age_waits_for_its_steps() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_secs(5);
    cfg.max_session_age = Duration::from_millis(300);
    cfg.session_grace = Duration::from_secs(30);
    let probe = Probe::new(cfg).unwrap();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let g = gate.clone();
    probe
        .remedy(
            Remedy::new("gated", "Waits for the test.")
                .reversibility(heals::Reversibility::ForwardOnly)
                .apply(move |_| {
                    let g = g.clone();
                    async move {
                        g.acquire().await.unwrap().forget();
                        Ok(undo(()))
                    }
                }),
        )
        .unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    let session = probe.status().session;
    h.send(healer_message::Body::Treatment(pb::TreatmentRequest {
        envelope: Some(Step::apply("gated").sign(&key.sk)),
    }))
    .await;
    // Well past its age, with the step still running.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(probe.status().session, session, "ended with a step running");
    gate.add_permits(1);
    let r = result(h.next(is_result).await);
    assert_eq!(r.outcome, Outcome::Applied as i32, "{r:?}");
    hello_within(&mut h, 8).await;
    assert_ne!(probe.status().session, session);
    h.stop().await;
}

/// A step that never finishes doesn't hold a session past its age for
/// longer than the grace: then it ends whatever is in flight.
#[tokio::test]
async fn a_hung_step_holds_a_session_past_its_age_only_for_the_grace() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_secs(60);
    cfg.max_session_age = Duration::from_millis(300);
    cfg.session_grace = Duration::from_millis(300);
    let probe = Probe::new(cfg).unwrap();
    remedies(&probe, Arc::new(AtomicI64::new(0)));
    probe.start();
    hello_within(&mut h, 8).await;
    ready(&probe).await;
    h.send(healer_message::Body::Treatment(pb::TreatmentRequest {
        envelope: Some(Step::apply("hang").sign(&key.sk)),
    }))
    .await;
    hello_within(&mut h, 8).await;
    h.stop().await;
}

/// A peer that stops reading, so every send of a flush waits for window it
/// may open just in time, can't hold a session past its age and grace: the
/// bound covers the flush, not only the loop between flushes.
#[tokio::test]
async fn a_stalled_flush_doesnt_hold_a_session_past_its_age() {
    let mut h = start(None, Acks::All).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Stall;
    let mut cfg = config(h.addr);
    cfg.max_session_age = Duration::from_millis(300);
    cfg.session_grace = Duration::from_millis(300);
    let probe = Probe::new(cfg).unwrap();
    probe.start();
    hello_within(&mut h, 8).await;
    *h.healer.welcome.lock().unwrap() = common::WelcomeMode::Normal;
    // Far more than the HTTP/2 window: the first flush stalls.
    let blob = "x".repeat(60 << 10);
    for _ in 0..200 {
        probe
            .signal(Signal::new("crash", "cache").data("blob", blob.clone()))
            .unwrap();
    }
    // Well within the 10 s a single stalled send may take.
    hello_within(&mut h, 4).await;
    h.stop().await;
}

#[tokio::test]
async fn smoke_noop_is_offered_with_the_shared_descriptor_and_does_nothing() {
    let mut h = start(None, Acks::All).await;
    let key = healer_key(9);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    let probe = Probe::new(cfg).unwrap();
    probe.remedy(Remedy::smoke_noop()).unwrap();
    probe.start();

    let hello = match h.next(is_hello).await.body {
        Some(probe_message::Body::Hello(hello)) => hello,
        _ => unreachable!(),
    };
    let d = &hello.remedies[..];
    assert_eq!(d.len(), 1);
    assert_eq!(
        (
            d[0].name.as_str(),
            d[0].level,
            d[0].reversibility,
            d[0].domain,
            d[0].blast_radius
        ),
        (
            "smoke_noop",
            0,
            pb::Reversibility::Reversible as i32,
            pb::Domain::Ops as i32,
            pb::BlastRadius::Process as i32
        )
    );
    assert!(!d[0].description.is_empty());
    ready(&probe).await;

    let mut with_params = Step::apply("smoke_noop");
    with_params.params = serde_json::json!({"x": 1});
    let r = treat(&mut h, with_params.sign(&key.sk)).await;
    assert_eq!(r.reject_reason, RejectReason::InvalidParams as i32);

    let r = treat(&mut h, Step::apply("smoke_noop").sign(&key.sk)).await;
    assert_eq!(r.outcome, Outcome::Applied as i32);
    let mut back = Step::apply("smoke_noop");
    back.action = pb::Action::Rollback;
    back.undo_ref = r.undo_ref.clone();
    let b = treat(&mut h, back.sign(&key.sk)).await;
    assert_eq!(b.outcome, Outcome::RolledBack as i32);
    h.stop().await;
}

// ---- Treatment results after a reconnect (1.4) ------------------------------

/// A probe with the flush_cache remedies, its healer announcing `version`
/// and acknowledging results when `ack_results`.
async fn treated_probe_at(
    version: &str,
    acks: Acks,
    ack_results: bool,
) -> (common::Running, Probe, HealerKey, Arc<AtomicI64>) {
    let h = start_at(None, acks, version, ack_results).await;
    let key = healer_key(7);
    let mut cfg = config(h.addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_millis(200);
    let probe = Probe::new(cfg).unwrap();
    let count = Arc::new(AtomicI64::new(0));
    remedies(&probe, count.clone());
    probe.start();
    ready(&probe).await;
    (h, probe, key, count)
}

fn is_result_or_batch(m: &pb::ProbeMessage) -> bool {
    is_result(m) || is_batch(m)
}

/// Ends the session and waits for the next Hello: what the probe sends
/// after it is the new session's.
async fn reconnect(h: &mut common::Running, probe: &Probe) {
    ready(probe).await;
    h.healer.out.lock().unwrap().take();
    h.next(is_hello).await;
    ready(probe).await;
}

/// Every result names the session its step arrived on, a refusal included,
/// whichever version the healer speaks.
#[tokio::test]
async fn results_name_the_session_their_step_arrived_on() {
    for version in ["1.3", "1.4"] {
        let (mut h, probe, key, _count) = treated_probe_at(version, Acks::All, true).await;
        let session = probe.status().session;
        let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
        assert_eq!(r.outcome, Outcome::Applied as i32);
        assert_eq!(r.session_id, session, "{version}");
        let mut elsewhere = Step::apply("flush_cache");
        elsewhere.session = Some("another-session".into());
        let r = treat(&mut h, elsewhere.sign(&key.sk)).await;
        assert_eq!(r.reject_reason, RejectReason::Replay as i32);
        assert_eq!(r.session_id, session, "{version}: a refusal");
        h.stop().await;
    }
}

/// With a 1.4 healer a result is kept until its ResultAck: after a
/// reconnect it goes again, unchanged, naming the old session, before the
/// pending batches; once acknowledged it doesn't. The step stays applied.
#[tokio::test]
async fn a_kept_result_is_sent_again_after_a_reconnect_before_batches() {
    let (mut h, probe, key, count) = treated_probe_at("1.4", Acks::None, false).await;
    let first = probe.status().session;
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.session_id, first);
    probe.signal(Signal::new("crash", "cache")).unwrap();
    h.next(is_batch).await;
    wait_pending(&probe, 1).await;

    reconnect(&mut h, &probe).await;
    assert_ne!(probe.status().session, first);
    let again = h.next(is_result_or_batch).await;
    assert_eq!(result(again), r, "not the same result, first");
    assert!(is_batch(&h.next(is_result_or_batch).await));

    // Not acknowledged yet: sent once more, and this time acknowledged.
    *h.healer.ack_results.lock().unwrap() = true;
    reconnect(&mut h, &probe).await;
    assert_eq!(result(h.next(is_result_or_batch).await), r);
    // Acknowledged: the next session sends the batch first.
    tokio::time::sleep(Duration::from_millis(100)).await;
    reconnect(&mut h, &probe).await;
    assert!(is_batch(&h.next(is_result_or_batch).await));
    assert_eq!(count.load(Ordering::SeqCst), 1, "the step was rolled back");
    h.stop().await;
}

/// With a 1.4 healer a step that finishes after its session ended is kept,
/// not rolled back, and sent on the next session, naming the one it arrived
/// on.
#[tokio::test]
async fn a_result_finished_while_disconnected_is_sent_on_the_next_session() {
    let h = start_at(None, Acks::All, "1.4", true).await;
    let addr = h.addr;
    let key = healer_key(7);
    let mut cfg = config(addr);
    cfg.healer_keys = vec![key.file.path().to_path_buf()];
    cfg.remedy_timeout = Duration::from_secs(2);
    let probe = Probe::new(cfg).unwrap();
    let count = Arc::new(AtomicI64::new(0));
    let (c1, c2) = (count.clone(), count.clone());
    probe
        .remedy(
            Remedy::new("slow", "Takes 400 ms, then counts one up.")
                .apply(move |_| {
                    let c = c1.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok(undo(()))
                    }
                })
                .rollback(move |_| {
                    let c = c2.clone();
                    async move {
                        c.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    }
                }),
        )
        .unwrap();
    probe.start();
    ready(&probe).await;
    let session = probe.status().session;
    send_steps(&h, &key, "slow", 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.stop().await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(count.load(Ordering::SeqCst), 1, "rolled back, not kept");

    let mut h = start_at(Some(addr), Acks::All, "1.4", true).await;
    let r = result(h.next(is_result).await);
    assert_eq!(r.outcome, Outcome::Applied as i32);
    assert_eq!(r.session_id, session);
    assert_ne!(probe.status().session, session);
    h.stop().await;
}

/// With a 1.3 healer nothing is kept: a result isn't sent again after a
/// reconnect.
#[tokio::test]
async fn nothing_is_kept_for_a_1_3_healer() {
    let (mut h, probe, key, _count) = treated_probe_at("1.3", Acks::None, false).await;
    let r = treat(&mut h, Step::apply("flush_cache").sign(&key.sk)).await;
    assert_eq!(r.outcome, Outcome::Applied as i32);
    probe.signal(Signal::new("crash", "cache")).unwrap();
    h.next(is_batch).await;
    wait_pending(&probe, 1).await;
    reconnect(&mut h, &probe).await;
    assert!(is_batch(&h.next(is_result_or_batch).await));
    h.stop().await;
}
