//! Admits and runs signed treatment steps from the healer, one at a time.
//!
//! A remedy's `validate` runs like the remedy, on a thread of its own within
//! the same deadline: one that hangs or panics refuses only that step
//! (`invalid_params`). Being sync, a hung `validate` keeps its blocking
//! thread until it returns, but no longer holds the executor. An undo is
//! used up when its rollback starts, whatever the outcome. An apply that
//! overruns its deadline is reported FAILED with an undo_ref and keeps
//! running: if it completes, its undo is kept under that ref (or rolled back
//! here, if its result was undelivered).
//!
//! Undo values are bounded: at most [`MAX_UNDO`] are kept, each for at most
//! [`UNDO_TTL`]. Past either bound the oldest is forgotten, and a rollback of
//! a forgotten ref is refused (`invalid_params`, as for any unknown undo_ref).
//!
//! Refusals are logged sampled: the first, then every 100th, with the
//! running count. After [`MAX_BAD_SIGNATURES`] steps within a minute with a
//! bad signature, or refused after it as `patient_mismatch`, `expired` or
//! `replay` (a replayed signed step costs a verification too), every step is
//! refused `rate_limited` without checking its signature, until the minute
//! has passed.
//!
//! A step whose result can't reach the healer (its session ended while it
//! ran) is logged with its outcome and undo_ref, and an applied one is
//! rolled back here at once (see [`Executor::undelivered_all`]).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::Mutex;

use crate::admission::{self, Context, Key, Reason};
use crate::pb::{self, Action, Outcome, SignedEnvelope, TreatmentResult, TreatmentStep};
use crate::remedy::{Params, Remedy, Undo};

/// The most undo values kept; the oldest is forgotten first.
pub const MAX_UNDO: usize = 1000;
/// How long an undo value is kept. The healer rolls back within its settle
/// window, minutes after the apply.
pub const UNDO_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Bad signatures (or patient_mismatch, expired and replay refusals) in a
/// minute past which steps are refused (`rate_limited`) without checking
/// their signature.
pub const MAX_BAD_SIGNATURES: usize = 10;

pub(crate) struct Executor {
    keys: HashMap<String, Key>,
    allowed: Option<Vec<String>>,
    remedies: Arc<HashMap<String, Remedy>>,
    patient: String,
    per_minute: usize,
    timeout: Duration,
    kill: Arc<AtomicBool>,
    clock: Clock,
    /// The monotonic time the executor (its nonce store) was created at.
    /// Steps issued before it are refused, so a restart or stop/start (an
    /// empty store) can't readmit a step. The wall time of that moment is
    /// worked out for each step from the wall clock then (see
    /// [`Executor::store_started_at`]), so a clock that was wrong at start
    /// and corrected since doesn't refuse every step.
    started: Duration,
    /// Shared with the watchers of remedies that overran (see `run`).
    state: Arc<Mutex<State>>,
    /// Steps refused so far, for sampling the refusal log.
    refusals: AtomicU64,
}

/// The clocks the executor goes by: the wall clock, which signed step times
/// are compared with, and a monotonic one for everything it keeps for a
/// while (nonces, the rate windows, undo values). A wall clock stepped
/// either way (NTP, a VM resume) moves only the freshness check, and only
/// while it is wrong: nothing the executor keeps holds a wall time.
#[derive(Clone)]
pub(crate) struct Clock {
    pub(crate) wall: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    pub(crate) mono: Arc<dyn Fn() -> Duration + Send + Sync>,
}

impl Clock {
    pub(crate) fn system() -> Self {
        let base = Instant::now();
        Clock {
            wall: Arc::new(SystemTime::now),
            mono: Arc::new(move || base.elapsed()),
        }
    }
}

/// How long a nonce is kept, in monotonic time: longer than any step can be
/// admissible (issued up to [`admission::SKEW`] ahead, valid for at most
/// [`admission::MAX_LIFETIME`], accepted [`admission::SKEW`] after it
/// expires).
const NONCE_KEPT: Duration =
    Duration::from_secs(admission::MAX_LIFETIME.as_secs() + 2 * admission::SKEW.as_secs());

#[derive(Default)]
struct State {
    /// The nonces of steps seen, with when (monotonic) and the step's
    /// `expires_at`. A nonce is forgotten [`NONCE_KEPT`] after it was seen,
    /// and its step's expiry raises `forgotten_until`: a step that expires
    /// at or before it is a replay, whatever the wall clock says.
    nonces: HashMap<String, Seen>,
    forgotten_until: Option<SystemTime>,
    /// When (monotonic) steps counted towards the rate limit came.
    recent: Vec<Duration>,
    /// When (monotonic) steps were refused for a bad signature, another
    /// patient, expiry or replay, in the last minute.
    bad_signatures: Vec<Duration>,
    /// Bounded by count ([`MAX_UNDO`]) and age ([`UNDO_TTL`]).
    undo: HashMap<String, Kept>,
    /// Counts the changes made here: each apply kept or overrun takes the
    /// next (the `seq` of its undo, or its `Overrun::started`), and each
    /// rollback the healer asked for takes one too. The highest is the
    /// newest change, even once its undo is forgotten: an undo is run here
    /// only on a state no other change has touched since its apply.
    seq: u64,
    /// The undo refs of applies that overran their deadline and may still
    /// complete (see [`Overrun`]).
    late: HashMap<String, Overrun>,
}

/// An apply that overran its deadline and may still complete.
struct Overrun {
    /// Its (FAILED) result was undelivered, so the undo is rolled back here
    /// as it lands instead of kept, unless a newer apply was kept since.
    undelivered: bool,
    /// Its own `State::seq`, taken as it overran: a higher one is newer.
    started: u64,
}

struct Seen {
    at: Duration,
    expires: Option<SystemTime>,
}

struct Kept {
    remedy: String,
    undo: Undo,
    /// When it was kept, monotonic.
    at: Duration,
    seq: u64,
}

impl State {
    /// Keeps the undo value of a new apply, the newest.
    fn keep(&mut self, r: String, remedy: String, undo: Undo, at: Duration) {
        self.seq += 1;
        let seq = self.seq;
        self.keep_as(r, remedy, undo, at, seq);
    }

    /// Keeps an undo value under a given `seq`, without counting a new
    /// apply (for an apply that overran, ordered by when it started),
    /// forgetting the oldest while at [`MAX_UNDO`].
    fn keep_as(&mut self, r: String, remedy: String, undo: Undo, at: Duration, seq: u64) {
        while self.undo.len() >= MAX_UNDO {
            let Some(oldest) = self
                .undo
                .iter()
                .min_by_key(|(_, k)| k.seq)
                .map(|(r, _)| r.clone())
            else {
                break;
            };
            self.undo.remove(&oldest);
        }
        self.undo.insert(
            r,
            Kept {
                remedy,
                undo,
                at,
                seq,
            },
        );
    }
}

impl Executor {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        keys: HashMap<String, Key>,
        allowed: Option<Vec<String>>,
        remedies: Arc<HashMap<String, Remedy>>,
        patient: String,
        per_minute: usize,
        timeout: Duration,
        kill: Arc<AtomicBool>,
    ) -> Self {
        Executor {
            keys,
            allowed,
            remedies,
            patient,
            per_minute,
            timeout,
            kill,
            clock: Clock::system(),
            started: Duration::ZERO,
            state: Arc::new(Mutex::new(State::default())),
            refusals: AtomicU64::new(0),
        }
    }

    /// The same executor going by `clock`, created at its time now.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.started = (clock.mono)();
        self.clock = clock;
        self
    }

    fn mono(&self) -> Duration {
        (self.clock.mono)()
    }

    /// The wall time the executor was created at, by the wall clock now:
    /// the monotonic time since taken from it.
    fn store_started_at(&self, wall: SystemTime) -> SystemTime {
        wall.checked_sub(self.mono().saturating_sub(self.started))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    /// Admits and runs one step for `patient` that arrived on the link session
    /// `session` (`Welcome.session_id`; a step issued for any other session
    /// is a replay); always returns a result.
    ///
    /// `live` says whether that session still is: a step still queued
    /// (waiting for another step to finish) when its session ends is refused
    /// as a replay, without running, since its result and undo_ref could no
    /// longer reach the healer.
    pub(crate) async fn handle(
        &self,
        patient: &str,
        session: &str,
        env: &SignedEnvelope,
        live: impl Fn() -> bool,
    ) -> TreatmentResult {
        let mut guard = self.state.lock().await;
        if !live() {
            self.refused(Reason::Replay, "its session ended");
            return rejected(env, None, Reason::Replay);
        }
        // Step times are compared with the wall clock as it is; whatever is
        // kept goes by the monotonic one (see `Clock`).
        let now = (self.clock.wall)();
        let mono = self.mono();
        prune(&mut guard, mono);
        // A peer that keeps sending bad signatures gets no more verifying.
        if guard.bad_signatures.len() >= MAX_BAD_SIGNATURES {
            self.refused(Reason::RateLimited, "too many bad signatures");
            return rejected(env, None, Reason::RateLimited);
        }

        let mut params: Option<Params> = None;
        let admitted = {
            let st = &*guard;
            let seen = |n: &[u8]| st.nonces.contains_key(&hex::encode(n));
            let registered = |r: &str| self.remedies.contains_key(r);
            let within = |_: &TreatmentStep| st.recent.len() < self.per_minute;
            let mut validate = |s: &TreatmentStep| -> Result<(), String> {
                match Action::try_from(s.action) {
                    // The remedy's own validate runs after admission (it is
                    // the last check), with a deadline: see `validated`.
                    Ok(Action::Apply) => {
                        params = Some(crate::json::from_struct(s.params.as_ref()));
                        Ok(())
                    }
                    Ok(Action::Rollback) => match st.undo.get(&s.undo_ref) {
                        Some(k) if k.remedy == s.remedy => Ok(()),
                        _ => Err("unknown undo_ref".into()),
                    },
                    _ => Err("unknown action".into()),
                }
            };
            admission::admit(
                env,
                Context {
                    keys: &self.keys,
                    allowed_algorithms: self.allowed.as_deref(),
                    patient,
                    now,
                    store_started_at: Some(self.store_started_at(now)),
                    session_id: session,
                    forgotten_until: st.forgotten_until,
                    seen_nonce: &seen,
                    registered: &registered,
                    kill_switch: self.kill.load(Ordering::SeqCst),
                    within_limits: &within,
                    validate: &mut validate,
                },
            )
        };
        // A step refused past the session check spends its nonce as well:
        // sent again later in the session, it is a replay, not a second
        // chance. An admitted one spends it before the remedy's own validate.
        let decoded = match &admitted {
            Ok(s) => Some(s),
            Err(r) => r.step.as_deref(),
        };
        if admission::spends_nonce(&admitted)
            && let Some(s) = decoded
        {
            guard.nonces.insert(
                hex::encode(&s.nonce),
                Seen {
                    at: mono,
                    expires: admission::expires_at(s),
                },
            );
        }
        let step = match admitted {
            Ok(step) => step,
            Err(refusal) => {
                // A replayed signed step (expired, a replay, another
                // patient's) costs a full verification too: it counts like a
                // bad signature, or replaying one would bypass the gate.
                if matches!(
                    refusal.reason,
                    Reason::BadSignature
                        | Reason::PatientMismatch
                        | Reason::Expired
                        | Reason::Replay
                ) {
                    guard.bad_signatures.push(mono);
                }
                self.refused(refusal.reason, "");
                return rejected(env, refusal.step.map(|s| *s), refusal.reason);
            }
        };
        if let (Ok(Action::Apply), Some(check), Some(p)) = (
            Action::try_from(step.action),
            self.remedies[&step.remedy].validate.clone(),
            params.as_ref(),
        ) && let Err(e) = validated(self.timeout, check, p.clone()).await
        {
            // It counts against the rate limit: a refused validate is work
            // (and may hold a blocking thread to its deadline) too.
            guard.recent.push(mono);
            self.refused(Reason::InvalidParams, &crate::logged(&e));
            return rejected(env, Some(step), Reason::InvalidParams);
        }
        guard.recent.push(mono);
        // Validation may have taken a while: the switch is read again right
        // before the remedy (or rollback) runs.
        if self.kill.load(Ordering::SeqCst) {
            self.refused(Reason::KillSwitch, "");
            return rejected(env, Some(step), Reason::KillSwitch);
        }
        // So may the session have ended.
        if !live() {
            self.refused(Reason::Replay, "its session ended");
            return rejected(env, Some(step), Reason::Replay);
        }
        let result = self
            .run(&mut guard, &step, params.unwrap_or_default())
            .await;
        tracing::info!(treatment = %crate::logged(&step.treatment_id), step = step.step_index, remedy = %crate::logged(&step.remedy),
            outcome = ?Outcome::try_from(result.outcome).unwrap_or(Outcome::Unspecified), "heals: treatment step");
        result
    }

    /// Logs a refusal: the first, then every 100th, with the running count,
    /// so a peer can't flood the log with refused steps.
    fn refused(&self, reason: Reason, why: &str) {
        let n = self.refusals.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 || n.is_multiple_of(100) {
            tracing::warn!(reason = reason.as_str(), why, refused = n, patient = %self.patient, "heals: treatment refused");
        }
    }

    /// A result its session ended before it could be sent, with a healer
    /// that doesn't acknowledge results (before protocol 1.4; with one that
    /// does, the link keeps it and sends it on the next session instead).
    /// Such a healer takes a result only on the session the step was issued
    /// for, so it can't be sent on a later one: the healer marks the step
    /// `unknown` and freezes the patient. The result is logged here with its undo_ref, and an
    /// applied step is rolled back at once (with its deadline; the undo is
    /// used up), since the healer can't roll back what it never heard of.
    /// Not with the kill switch on. A step refused before it ran is only
    /// logged at debug.
    ///
    /// A session hands on all its results at once. Their rollbacks run
    /// under one hold of the lock, newest apply first: an undo restores the
    /// state its apply found, so undoing an older step first would let a
    /// newer undo bring its effect back. A step that a newer apply not in
    /// `results` has followed (a step of the next session that got the lock
    /// first) is not rolled back: its undo would overwrite that apply.
    pub(crate) async fn undelivered_all(&self, results: Vec<TreatmentResult>) {
        let mut todo = Vec::new();
        for res in results {
            let outcome = Outcome::try_from(res.outcome).unwrap_or(Outcome::Unspecified);
            if outcome == Outcome::Rejected {
                tracing::debug!(treatment = %crate::logged(&res.treatment_id), step = res.step_index, patient = %self.patient, "heals: refusal not delivered: its session ended");
                continue;
            }
            tracing::warn!(treatment = %crate::logged(&res.treatment_id), step = res.step_index, ?outcome, undo_ref = %res.undo_ref,
                patient = %self.patient, "heals: treatment result not delivered: its session ended");
            if matches!(outcome, Outcome::Applied | Outcome::Failed) && !res.undo_ref.is_empty() {
                todo.push((res, outcome));
            }
        }
        if todo.is_empty() {
            return;
        }
        let mut st = self.state.lock().await;
        let mut kept = Vec::new();
        for (res, outcome) in todo {
            // An apply that overran and may still complete: rolled back as
            // it lands (see `Late::landed`).
            if let Some(overrun) = st.late.get_mut(&res.undo_ref) {
                overrun.undelivered = true;
                tracing::warn!(undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step overran; rolled back here if it completes");
                continue;
            }
            // FAILED outright, or a rollback: nothing to undo. One that
            // overran and has completed since has its undo kept.
            match st.undo.get(&res.undo_ref) {
                Some(k) => kept.push((k.seq, res)),
                None if outcome == Outcome::Failed => {}
                None => {
                    tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                        "heals: undelivered step can't be rolled back here");
                }
            }
        }
        kept.sort_by_key(|k| std::cmp::Reverse(k.0));
        let batch: Vec<u64> = kept.iter().map(|k| k.0).collect();
        // Set once a step of the batch was not rolled back: its effect
        // stays, so no older one is rolled back under it.
        let mut stays = false;
        for (seq, res) in kept {
            if stays {
                tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step not rolled back: a newer one stays applied");
                continue;
            }
            // A change after this one, and not handed on with it (a step of
            // a later session that got the lock first, one that overran, or
            // the healer's rollback of an older step), ran on the state this
            // one left: undoing this one now would overwrite it, and the
            // healer has it as done. Left as it is; the healer marks this
            // step unknown and freezes the patient.
            let newer_in_batch = batch.iter().filter(|&&s| s > seq).count() as u64;
            if st.seq - seq > newer_in_batch {
                tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step not rolled back: a newer step has applied or been rolled back since");
                stays = true;
                continue;
            }
            // So did an apply that started after this one was kept and
            // overran: it may still complete, on the state this one left.
            if st.late.values().any(|o| o.started >= seq) {
                tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step not rolled back: a newer step that overran may still complete");
                stays = true;
                continue;
            }
            // Read after the lock wait: a running step may have held it for
            // its deadline, and the switch may have been turned on meanwhile.
            if self.kill.load(Ordering::SeqCst) {
                tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step not rolled back: the kill switch is on");
                stays = true;
                continue;
            }
            let rollback = st
                .undo
                .get(&res.undo_ref)
                .and_then(|k| self.remedies.get(&k.remedy))
                .and_then(|r| r.rollback.clone());
            let (Some(rb), Some(k)) = (rollback, st.undo.remove(&res.undo_ref)) else {
                tracing::warn!(treatment = %crate::logged(&res.treatment_id), undo_ref = %res.undo_ref, patient = %self.patient,
                    "heals: undelivered step can't be rolled back here");
                stays = true;
                continue;
            };
            match guarded(self.timeout, move || rb(k.undo)).await {
                Ok(()) => {
                    tracing::warn!(treatment = %crate::logged(&res.treatment_id), step = res.step_index, undo_ref = %res.undo_ref,
                    patient = %self.patient, "heals: undelivered step rolled back here")
                }
                Err(e) => {
                    tracing::warn!(treatment = %crate::logged(&res.treatment_id), step = res.step_index, undo_ref = %res.undo_ref,
                    error = %crate::logged(&e), patient = %self.patient, "heals: undelivered step: rollback failed");
                    stays = true;
                }
            }
        }
    }

    async fn run(&self, st: &mut State, s: &TreatmentStep, params: Params) -> TreatmentResult {
        let remedy = &self.remedies[&s.remedy];
        let started = Instant::now();
        let mut res = TreatmentResult {
            treatment_id: s.treatment_id.clone(),
            step_index: s.step_index,
            ..Default::default()
        };
        if Action::try_from(s.action) == Ok(Action::Rollback) {
            res.undo_ref = s.undo_ref.clone();
            let outcome = match &remedy.rollback {
                // Used up as the rollback starts, whatever its outcome: one
                // that fails or overruns can't run a second time.
                Some(rb) => match st.undo.remove(&s.undo_ref) {
                    Some(kept) => {
                        // A change too: an older step undone under a newer
                        // one changes the state the newer one's undo would
                        // restore.
                        st.seq += 1;
                        let rb = rb.clone();
                        guarded(self.timeout, move || rb(kept.undo)).await
                    }
                    None => Err("unknown undo_ref".to_string()),
                },
                None => Err("forward_only".to_string()),
            };
            match outcome {
                Ok(()) => res.outcome = Outcome::RolledBack as i32,
                Err(e) => fail(&mut res, e),
            }
        } else {
            let apply = remedy.apply.clone().expect("checked at registration");
            // The undo ref is chosen up front: an apply that overruns its
            // deadline is reported FAILED with it, and keeps running (it may
            // be past the point of no return, say in spawn_blocking work,
            // which an abort can't stop). If it still completes, its undo is
            // kept under this ref, so the healer can roll it back.
            let r = crate::new_id();
            match within(self.timeout, move || apply(params)).await {
                Ok(undo) => {
                    st.keep(r.clone(), s.remedy.clone(), undo, self.mono());
                    res.outcome = Outcome::Applied as i32;
                    res.undo_ref = r;
                }
                Err(Failure::Overran(task)) if remedy.rollback.is_some() => {
                    // Its own seq: another apply that overruns after it,
                    // with nothing kept between, is still newer.
                    st.seq += 1;
                    let started = st.seq;
                    st.late.insert(
                        r.clone(),
                        Overrun {
                            undelivered: false,
                            started,
                        },
                    );
                    fail(
                        &mut res,
                        format!(
                            "overran deadline; if it still completes, undo_ref {r} rolls it back"
                        ),
                    );
                    res.undo_ref = r.clone();
                    let late = Late {
                        state: self.state.clone(),
                        clock: self.clock.clone(),
                        remedies: self.remedies.clone(),
                        kill: self.kill.clone(),
                        timeout: self.timeout,
                        patient: self.patient.clone(),
                    };
                    let remedy = s.remedy.clone();
                    tokio::spawn(async move {
                        let undo = match task.await {
                            Ok(Ok(undo)) => Some(undo),
                            _ => None,
                        };
                        late.landed(r, remedy, undo).await;
                    });
                }
                Err(Failure::Overran(task)) => {
                    // Nothing to undo it with: stopped where it can be. What
                    // it did before, or handed to spawn_blocking, may stay:
                    // a change, so no older step is rolled back here over it.
                    st.seq += 1;
                    task.abort();
                    fail(&mut res, "deadline exceeded".into());
                }
                Err(Failure::Error(e)) => fail(&mut res, e),
            }
        }
        res.duration_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        res
    }
}

/// Runs a remedy in its own task with a deadline: a panic or an overrun is a
/// failure, never a crash of the service. The remedy's closure is called in
/// that task too, so code before its first await (a panic, or blocking) is
/// covered as well. An overrun is aborted.
async fn guarded<T: Send + 'static>(
    timeout: Duration,
    call: impl FnOnce() -> crate::remedy::BoxFuture<Result<T, crate::remedy::BoxError>> + Send + 'static,
) -> Result<T, String> {
    match within(timeout, call).await {
        Ok(v) => Ok(v),
        Err(Failure::Error(e)) => Err(e),
        Err(Failure::Overran(task)) => {
            task.abort();
            Err("deadline exceeded".into())
        }
    }
}

type Task<T> = tokio::task::JoinHandle<Result<T, crate::remedy::BoxError>>;

/// Why a remedy run by [`within`] gave no value.
enum Failure<T> {
    /// It failed or panicked.
    Error(String),
    /// It is still running past the deadline: its task, which the caller
    /// aborts or watches.
    Overran(Task<T>),
}

/// [`guarded`] without the abort: an overrun hands back the running task.
async fn within<T: Send + 'static>(
    timeout: Duration,
    call: impl FnOnce() -> crate::remedy::BoxFuture<Result<T, crate::remedy::BoxError>> + Send + 'static,
) -> Result<T, Failure<T>> {
    let mut task = tokio::spawn(async move { call().await });
    match tokio::time::timeout(timeout, &mut task).await {
        Ok(Ok(Ok(v))) => Ok(v),
        Ok(Ok(Err(e))) => Err(Failure::Error(shown(&*e))),
        Ok(Err(join)) if join.is_panic() => Err(Failure::Error("remedy panicked".into())),
        Ok(Err(join)) => Err(Failure::Error(join.to_string())),
        Err(_) => Err(Failure::Overran(task)),
    }
}

/// What the watcher of an apply that overran needs of the executor.
struct Late {
    state: Arc<Mutex<State>>,
    clock: Clock,
    remedies: Arc<HashMap<String, Remedy>>,
    kill: Arc<AtomicBool>,
    timeout: Duration,
    patient: String,
}

impl Late {
    /// The apply that overran under `r` has ended, with `undo` if it
    /// completed. Its undo is kept for the healer's rollback; if its result
    /// was undelivered meanwhile, it is rolled back here instead (not with
    /// the kill switch on). Not once anything changed after it started
    /// (another apply kept or overrun, or a rollback the healer asked
    /// for): that ran on the state this one left, and this undo would
    /// overwrite it. The undo is kept, ordered by when this apply started,
    /// so [`Executor::undelivered_all`] sees those changes as newer too.
    async fn landed(self, r: String, remedy: String, undo: Option<Undo>) {
        let mut st = self.state.lock().await;
        let seq = st.seq;
        let Overrun {
            undelivered,
            started,
        } = st.late.remove(&r).unwrap_or(Overrun {
            undelivered: false,
            started: 0,
        });
        let Some(undo) = undo else {
            return;
        };
        if started != seq {
            st.keep_as(
                r.clone(),
                remedy.clone(),
                undo,
                (self.clock.mono)(),
                started,
            );
            if undelivered {
                tracing::warn!(remedy = %crate::logged(&remedy), undo_ref = %r, patient = %self.patient,
                    "heals: undelivered step completed late; not rolled back: a newer step has applied or been rolled back since");
            } else {
                tracing::warn!(remedy = %crate::logged(&remedy), undo_ref = %r, patient = %self.patient,
                    "heals: remedy completed after its deadline; its undo is kept");
            }
            return;
        }
        if !undelivered {
            st.keep_as(
                r.clone(),
                remedy.clone(),
                undo,
                (self.clock.mono)(),
                started,
            );
            tracing::warn!(remedy = %crate::logged(&remedy), undo_ref = %r, patient = %self.patient,
                "heals: remedy completed after its deadline; its undo is kept");
            return;
        }
        let rollback = self.remedies.get(&remedy).and_then(|x| x.rollback.clone());
        match rollback {
            Some(_) if self.kill.load(Ordering::SeqCst) => {
                st.keep_as(r.clone(), remedy, undo, (self.clock.mono)(), started);
                tracing::warn!(undo_ref = %r, patient = %self.patient,
                    "heals: undelivered step completed late; not rolled back: the kill switch is on");
            }
            Some(rb) => {
                let outcome = guarded(self.timeout, move || rb(undo)).await;
                tracing::warn!(undo_ref = %r, patient = %self.patient, ok = outcome.is_ok(),
                    "heals: undelivered step completed late; rolled back here");
            }
            None => {}
        }
    }
}

/// A remedy's error as text. A `Display` that panics still makes a failure,
/// never a lost result.
fn shown(e: &(dyn std::error::Error + Send + Sync)) -> String {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.to_string()))
        .unwrap_or_else(|_| "remedy failed; its error can't be displayed".into())
}

/// Runs a remedy's sync `validate` on a blocking thread with a deadline: a
/// panic, an overrun or an error refuses the step, never a crash or a hang.
async fn validated(
    timeout: Duration,
    check: crate::remedy::ValidateFn,
    params: Params,
) -> Result<(), String> {
    let task = tokio::task::spawn_blocking(move || check(&params));
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(join)) if join.is_panic() => Err("validate panicked".into()),
        Ok(Err(join)) => Err(join.to_string()),
        Err(_) => Err("validate deadline exceeded".into()),
    }
}

/// Marks a result FAILED with `detail` cut to 200 characters. The text may
/// quote what a user of the service sent (a remedy's error), so every NUL
/// becomes U+FFFD first, as in signals: a store can refuse NUL, and the
/// healer must be able to keep the result of a step that ran.
fn fail(res: &mut TreatmentResult, detail: String) {
    res.outcome = Outcome::Failed as i32;
    res.detail = crate::json::no_nul(&detail).chars().take(200).collect();
}

/// The treatment id and step index of an unverified step, to label its
/// refusal: a scan of the payload's top-level fields that reads those two
/// and skips every other one by its wire type, never decoding it (the params
/// Struct above all). A peer without the signing key can make the probe
/// refuse as many steps as it sends, so labelling one must cost no more
/// than reading its bytes once. A payload that can't be scanned labels
/// nothing. Only the first [`LABEL_FIELDS`] fields are read: a step is
/// encoded in field order, so its id and index come first, and a payload of
/// thousands of tiny fields costs no more than one of a few.
pub(crate) fn label(payload: &[u8]) -> (String, u32) {
    use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
    let mut buf = payload;
    let (mut id, mut index) = (String::new(), 0_u32);
    for _ in 0..LABEL_FIELDS {
        if buf.is_empty() {
            break;
        }
        let Ok((tag, wire)) = decode_key(&mut buf) else {
            return Default::default();
        };
        match (tag, wire) {
            (1, WireType::LengthDelimited) => {
                let Some(n) = decode_varint(&mut buf)
                    .ok()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|&n| n <= buf.len())
                else {
                    return Default::default();
                };
                let Ok(text) = std::str::from_utf8(&buf[..n]) else {
                    return Default::default();
                };
                id = text.to_string();
                buf = &buf[n..];
            }
            // As prost reads a uint32: the low 32 bits.
            (2, WireType::Varint) => match decode_varint(&mut buf) {
                Ok(v) => index = v as u32,
                Err(_) => return Default::default(),
            },
            _ => {
                if skip_field(wire, tag, &mut buf, DecodeContext::default()).is_err() {
                    return Default::default();
                }
            }
        }
    }
    (id, index)
}

/// How many top-level fields of an unverified step [`label`] reads.
const LABEL_FIELDS: usize = 32;

pub(crate) fn rejected(
    env: &SignedEnvelope,
    step: Option<TreatmentStep>,
    reason: Reason,
) -> TreatmentResult {
    let (treatment_id, step_index) = match step {
        Some(s) => (s.treatment_id, s.step_index),
        None => label(&env.payload),
    };
    TreatmentResult {
        treatment_id,
        step_index,
        outcome: pb::Outcome::Rejected as i32,
        reject_reason: reason.wire() as i32,
        ..Default::default()
    }
}

/// Forgets what is past its time, by the monotonic clock `mono`. A
/// forgotten nonce raises `forgotten_until` to its step's expiry.
fn prune(st: &mut State, mono: Duration) {
    let mut until = st.forgotten_until;
    st.nonces.retain(|_, seen| {
        let keep = mono.saturating_sub(seen.at) <= NONCE_KEPT;
        if !keep {
            // A step without an expiry can't be admitted; none to raise.
            until = until.max(seen.expires);
        }
        keep
    });
    st.forgotten_until = until;
    let in_last_minute = |t: &Duration| mono.saturating_sub(*t) < Duration::from_secs(60);
    st.recent.retain(in_last_minute);
    st.bad_signatures.retain(in_last_minute);
    st.undo.retain(|_, k| mono.saturating_sub(k.at) < UNDO_TTL);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::remedy::undo;
    use prost::Message;

    fn executor() -> Executor {
        let bump = Remedy::new("bump", "d")
            .apply(|_p| async { Ok(undo(1_u8)) })
            .rollback(|_u| async { Ok(()) });
        Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("bump".to_string(), bump)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        )
    }

    fn apply() -> TreatmentStep {
        TreatmentStep {
            action: Action::Apply as i32,
            remedy: "bump".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn an_undo_is_used_up_when_its_rollback_starts() {
        let stuck = Remedy::new("stuck", "d")
            .apply(|_p| async { Ok(undo(1_u8)) })
            .rollback(|_u| async { Err("stuck".into()) });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("stuck".to_string(), stuck)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        let mut st = State::default();
        let step = TreatmentStep {
            remedy: "stuck".into(),
            ..apply()
        };
        let applied = exec.run(&mut st, &step, Params::default()).await;
        let rollback = TreatmentStep {
            action: Action::Rollback as i32,
            undo_ref: applied.undo_ref.clone(),
            ..step
        };
        let failed = exec.run(&mut st, &rollback, Params::default()).await;
        assert_eq!(failed.outcome, Outcome::Failed as i32);
        // Gone, so validation refuses a second rollback (invalid_params).
        assert!(!st.undo.contains_key(&applied.undo_ref));
    }

    /// Counts warnings, for the log tests.
    pub(crate) struct Warnings(pub(crate) Arc<std::sync::atomic::AtomicUsize>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            if *e.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn reason(r: &TreatmentResult) -> pb::RejectReason {
        pb::RejectReason::try_from(r.reject_reason).unwrap()
    }

    /// Refusals are logged sampled, whatever their number; and past
    /// MAX_BAD_SIGNATURES in a minute a step is refused without verifying.
    #[tokio::test]
    async fn refusals_are_sampled_and_bad_signatures_cut_short() {
        let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _log = tracing::subscriber::set_default(Warnings(warnings.clone()));
        let exec = executor();
        let env = SignedEnvelope {
            key_id: "nobody".into(),
            ..Default::default()
        };
        for _ in 0..MAX_BAD_SIGNATURES {
            let r = exec.handle("p", "s", &env, || true).await;
            assert_eq!(reason(&r), pb::RejectReason::BadSignature);
        }
        let r = exec.handle("p", "s", &env, || true).await;
        assert_eq!(reason(&r), pb::RejectReason::RateLimited);
        for _ in 0..239 {
            exec.handle("p", "s", &env, || true).await;
        }
        // 250 refusals: the 1st, 100th and 200th are logged.
        assert_eq!(warnings.load(Ordering::SeqCst), 3);
        // A minute on, signatures are checked again.
        prune(
            &mut *exec.state.lock().await,
            exec.mono() + Duration::from_secs(61),
        );
        assert!(exec.state.lock().await.bad_signatures.is_empty());
    }

    /// A remedy whose closure panics before its async block (in its
    /// synchronous part) fails like one that panics inside it.
    #[tokio::test]
    async fn a_panic_in_the_synchronous_part_of_a_remedy_fails_the_step() {
        let early = Remedy::new("early", "d").apply(|p: Params| {
            if p.is_empty() {
                panic!("before the async block");
            }
            async { Ok(undo(())) }
        });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("early".to_string(), early)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        let step = TreatmentStep {
            remedy: "early".into(),
            ..apply()
        };
        let res = exec
            .run(&mut State::default(), &step, Params::default())
            .await;
        assert_eq!(res.outcome, Outcome::Failed as i32);
        assert!(res.detail.contains("panicked"), "{}", res.detail);
    }

    /// An apply that overruns its deadline is reported FAILED with an
    /// undo_ref; if it still completes, its undo is kept under that ref, or,
    /// once its result was undelivered, rolled back here as it lands.
    #[tokio::test]
    async fn an_apply_that_overruns_keeps_its_undo_if_it_completes() {
        let count = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let (c1, c2) = (count.clone(), count.clone());
        let slow = Remedy::new("slow", "d")
            .apply(move |_p| {
                let c = c1.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(undo(1_u8))
                }
            })
            .rollback(move |_u| {
                let c = c2.clone();
                async move {
                    c.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                }
            });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("slow".to_string(), slow)])),
            "p".into(),
            6,
            Duration::from_millis(100),
            Arc::new(AtomicBool::new(false)),
        );
        let step = TreatmentStep {
            remedy: "slow".into(),
            ..apply()
        };
        let run = || async {
            let mut st = exec.state.lock().await;
            exec.run(&mut st, &step, Params::default()).await
        };
        let res = run().await;
        assert_eq!(res.outcome, Outcome::Failed as i32);
        assert!(res.detail.contains("overran"), "{}", res.detail);
        assert!(!res.undo_ref.is_empty());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(exec.state.lock().await.undo.contains_key(&res.undo_ref));

        // Undelivered while it still runs: rolled back as it lands.
        let res = run().await;
        exec.undelivered_all(vec![res.clone()]).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "the late apply stayed applied"
        );
        let st = exec.state.lock().await;
        assert!(!st.undo.contains_key(&res.undo_ref) && st.late.is_empty());
    }

    /// Undelivered applied steps a session hands on together are rolled
    /// back newest first, so snapshot undos restore the original state.
    #[tokio::test]
    async fn undelivered_steps_are_rolled_back_newest_first() {
        let state = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let (s1, s2) = (state.clone(), state.clone());
        let set = Remedy::new("set", "d")
            .apply(move |p: Params| {
                let s = s1.clone();
                async move {
                    let to = p["to"].as_i64().unwrap();
                    Ok(undo(s.swap(to, Ordering::SeqCst)))
                }
            })
            .rollback(move |u| {
                let s = s2.clone();
                async move {
                    s.store(*u.downcast_ref::<i64>().unwrap(), Ordering::SeqCst);
                    Ok(())
                }
            });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("set".to_string(), set)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        let step = TreatmentStep {
            remedy: "set".into(),
            ..apply()
        };
        let mut results = Vec::new();
        for to in [1, 2] {
            let mut st = exec.state.lock().await;
            let p = serde_json::json!({ "to": to }).as_object().unwrap().clone();
            results.push(exec.run(&mut st, &step, p).await);
        }
        assert_eq!(state.load(Ordering::SeqCst), 2);
        // Handed on oldest first, as they were queued.
        exec.undelivered_all(results).await;
        assert_eq!(
            state.load(Ordering::SeqCst),
            0,
            "an older step's effect came back"
        );
    }

    /// An executor with "set" (see [`setter`]), "force" (sets 2, no rollback),
    /// "stuck" (sets 4, then hangs; no rollback) and "slow" (reads the value,
    /// waits for `gate`, then sets 3; its undo: the value it read), with a
    /// 20 ms deadline.
    fn setter_and_late(
        gate: Arc<tokio::sync::Semaphore>,
    ) -> (Executor, Arc<std::sync::atomic::AtomicI64>) {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let (base, state) = setter(tx);
        let mut remedies: HashMap<String, Remedy> = (*base.remedies).clone();
        let s = state.clone();
        remedies.insert(
            "force".into(),
            Remedy::new("force", "d")
                .reversibility(crate::Reversibility::ForwardOnly)
                .apply(move |_p| {
                    let s = s.clone();
                    async move { Ok(undo(s.swap(2, Ordering::SeqCst))) }
                }),
        );
        let s = state.clone();
        remedies.insert(
            "stuck".into(),
            Remedy::new("stuck", "d")
                .reversibility(crate::Reversibility::ForwardOnly)
                .apply(move |_p| {
                    let s = s.clone();
                    async move {
                        s.store(4, Ordering::SeqCst);
                        std::future::pending::<()>().await;
                        Ok(undo(0))
                    }
                }),
        );
        let (s, s2) = (state.clone(), state.clone());
        remedies.insert(
            "slow".into(),
            Remedy::new("slow", "d")
                .apply(move |_p| {
                    let (s, g) = (s.clone(), gate.clone());
                    async move {
                        let found = s.load(Ordering::SeqCst);
                        g.acquire().await.unwrap().forget();
                        s.store(3, Ordering::SeqCst);
                        Ok(undo(found))
                    }
                })
                .rollback(move |u| {
                    let s = s2.clone();
                    async move {
                        s.store(*u.downcast_ref::<i64>().unwrap(), Ordering::SeqCst);
                        Ok(())
                    }
                }),
        );
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(remedies),
            "p".into(),
            6,
            Duration::from_millis(20),
            Arc::new(AtomicBool::new(false)),
        );
        (exec, state)
    }

    /// Runs `remedy` (no params) on `exec`; its result.
    async fn run_remedy(exec: &Executor, remedy: &str) -> TreatmentResult {
        let step = TreatmentStep {
            remedy: remedy.into(),
            ..apply()
        };
        let mut st = exec.state.lock().await;
        exec.run(&mut st, &step, Params::default()).await
    }

    /// An undelivered step is not rolled back while an apply that started
    /// after it overran and may still complete: that one runs on the state
    /// this one left, and is rolled back first, as it lands.
    #[tokio::test]
    async fn an_undelivered_step_is_not_rolled_back_under_a_newer_late_apply() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (exec, state) = setter_and_late(gate.clone());
        let x = set(&exec, 1).await;
        let a = run_remedy(&exec, "slow").await;
        assert!(a.detail.contains("overran"), "{}", a.detail);
        exec.undelivered_all(vec![x.clone(), a.clone()]).await;
        assert!(
            exec.state.lock().await.undo.contains_key(&x.undo_ref),
            "rolled back while a newer apply still ran"
        );
        gate.add_permits(1);
        while !exec.state.lock().await.late.is_empty() {
            tokio::task::yield_now().await;
        }
        // A was rolled back as it landed, to the state X left.
        assert_eq!(state.load(Ordering::SeqCst), 1);
    }

    /// Two applies that overrun, with nothing kept between them: when the
    /// older, undelivered, lands while the newer still runs, it is not
    /// rolled back under the newer one; its undo is kept.
    #[tokio::test]
    async fn a_late_undelivered_apply_is_not_rolled_back_under_a_newer_late_one() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (exec, state) = setter_and_late(gate.clone());
        let a = run_remedy(&exec, "slow").await;
        let b = run_remedy(&exec, "slow").await;
        assert!(a.detail.contains("overran") && b.detail.contains("overran"));
        exec.undelivered_all(vec![a.clone()]).await;
        // A lands first (the semaphore is fair); B still runs.
        gate.add_permits(1);
        while exec.state.lock().await.late.len() == 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(state.load(Ordering::SeqCst), 3, "A was undone under B");
        assert!(exec.state.lock().await.undo.contains_key(&a.undo_ref));
        gate.add_permits(1);
        while !exec.state.lock().await.late.is_empty() {
            tokio::task::yield_now().await;
        }
    }

    /// The healer's rollback of an older step X, run after A applied, is a
    /// change too: A undelivered is then not rolled back here, which would
    /// bring X's effect back (A's undo restores the state X left).
    #[tokio::test]
    async fn an_undelivered_step_is_not_rolled_back_after_an_older_one_was() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (exec, state) = setter_and_late(gate.clone());
        let x = set(&exec, 1).await;
        let a = set(&exec, 2).await;
        let rollback = TreatmentStep {
            action: Action::Rollback as i32,
            remedy: "set".into(),
            undo_ref: x.undo_ref.clone(),
            ..Default::default()
        };
        {
            let mut st = exec.state.lock().await;
            let undone = exec.run(&mut st, &rollback, Params::default()).await;
            assert_eq!(undone.outcome, Outcome::RolledBack as i32);
        }
        assert_eq!(state.load(Ordering::SeqCst), 0);
        exec.undelivered_all(vec![a.clone()]).await;
        assert_eq!(state.load(Ordering::SeqCst), 0, "X's effect came back");
        assert!(exec.state.lock().await.undo.contains_key(&a.undo_ref));
        // The same for an apply that overran and lands after the rollback.
        let y = set(&exec, 5).await;
        let late = run_remedy(&exec, "slow").await;
        exec.undelivered_all(vec![late.clone()]).await;
        let rollback = TreatmentStep {
            undo_ref: y.undo_ref.clone(),
            ..rollback
        };
        {
            let mut st = exec.state.lock().await;
            exec.run(&mut st, &rollback, Params::default()).await;
        }
        gate.add_permits(1);
        while !exec.state.lock().await.late.is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(state.load(Ordering::SeqCst), 3, "Y's effect came back");
        assert!(exec.state.lock().await.undo.contains_key(&late.undo_ref));
    }

    /// Once a newer step handed on with it can't be rolled back (forward
    /// only here), an older one is not rolled back under its effect.
    #[tokio::test]
    async fn an_undelivered_step_is_not_rolled_back_under_one_that_stays() {
        let (exec, state) = setter_and_late(Arc::new(tokio::sync::Semaphore::new(0)));
        let x = set(&exec, 1).await;
        let b = run_remedy(&exec, "force").await;
        assert_eq!(b.outcome, Outcome::Applied as i32);
        exec.undelivered_all(vec![x.clone(), b]).await;
        assert_eq!(state.load(Ordering::SeqCst), 2, "B's effect was undone");
        assert!(exec.state.lock().await.undo.contains_key(&x.undo_ref));
    }

    /// A forward-only apply that overran is aborted, but what it did before
    /// stays: an older undelivered step is not rolled back over it.
    #[tokio::test]
    async fn an_undelivered_step_is_not_rolled_back_over_an_aborted_overrun() {
        let (exec, state) = setter_and_late(Arc::new(tokio::sync::Semaphore::new(0)));
        let x = set(&exec, 1).await;
        let f = run_remedy(&exec, "stuck").await;
        assert_eq!(f.outcome, Outcome::Failed as i32);
        assert!(f.undo_ref.is_empty());
        exec.undelivered_all(vec![x.clone(), f]).await;
        assert_eq!(state.load(Ordering::SeqCst), 4, "X was undone over F");
        assert!(exec.state.lock().await.undo.contains_key(&x.undo_ref));
    }

    /// A step of a later session that applies before an undelivered one is
    /// handed on (it got the lock first) is not overwritten by the older
    /// step's local rollback.
    #[tokio::test]
    async fn an_undelivered_step_is_not_rolled_back_over_a_newer_apply() {
        let (restored, _rolled) = tokio::sync::mpsc::unbounded_channel();
        let (exec, state) = setter(restored);
        let a = set(&exec, 1).await;
        let b = set(&exec, 2).await;
        assert_eq!(b.outcome, Outcome::Applied as i32);
        exec.undelivered_all(vec![a.clone()]).await;
        assert_eq!(state.load(Ordering::SeqCst), 2, "B's effect was undone");
        // A's undo is still kept: the healer may roll it back itself.
        assert!(exec.state.lock().await.undo.contains_key(&a.undo_ref));
    }

    /// An apply that overran and lands after a newer apply was kept is never
    /// rolled back here over it: not as it lands once undelivered, and not
    /// when it is handed on as undelivered after it landed.
    #[tokio::test]
    async fn a_late_apply_is_not_rolled_back_over_a_newer_apply() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let rolled = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let (g, r) = (gate.clone(), rolled.clone());
        // Waits for the test to let it complete, long past its deadline.
        let slow = Remedy::new("slow", "d")
            .apply(move |_p| {
                let g = g.clone();
                async move {
                    g.acquire().await.unwrap().forget();
                    Ok(undo(1_u8))
                }
            })
            .rollback(move |_u| {
                let r = r.clone();
                async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            });
        let fast = Remedy::new("fast", "d")
            .apply(|_p| async { Ok(undo(2_u8)) })
            .rollback(|_u| async { Ok(()) });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([
                ("slow".to_string(), slow),
                ("fast".to_string(), fast),
            ])),
            "p".into(),
            6,
            Duration::from_millis(20),
            Arc::new(AtomicBool::new(false)),
        );
        let run = |remedy: &str| {
            let step = TreatmentStep {
                remedy: remedy.into(),
                ..apply()
            };
            let exec = &exec;
            async move {
                let mut st = exec.state.lock().await;
                exec.run(&mut st, &step, Params::default()).await
            }
        };
        let landed = || async {
            while !exec.state.lock().await.late.is_empty() {
                tokio::task::yield_now().await;
            }
        };

        // Undelivered while it runs, and a newer apply kept before it lands.
        let a = run("slow").await;
        assert!(a.detail.contains("overran"), "{}", a.detail);
        assert_eq!(run("fast").await.outcome, Outcome::Applied as i32);
        exec.undelivered_all(vec![a.clone()]).await;
        gate.add_permits(1);
        landed().await;
        assert_eq!(rolled.load(Ordering::SeqCst), 0, "rolled back as it landed");
        assert!(exec.state.lock().await.undo.contains_key(&a.undo_ref));

        // Landed (after a newer apply) before it is handed on.
        let a = run("slow").await;
        assert_eq!(run("fast").await.outcome, Outcome::Applied as i32);
        gate.add_permits(1);
        landed().await;
        exec.undelivered_all(vec![a.clone()]).await;
        assert_eq!(
            rolled.load(Ordering::SeqCst),
            0,
            "rolled back as the newest"
        );
        assert!(exec.state.lock().await.undo.contains_key(&a.undo_ref));
    }

    /// An executor whose "set" remedy sets a value (its undo: the value it
    /// found) and whose rollback restores it, sending each restored value on
    /// `restored`.
    pub(crate) fn setter(
        restored: tokio::sync::mpsc::UnboundedSender<i64>,
    ) -> (Executor, Arc<std::sync::atomic::AtomicI64>) {
        let state = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let (s1, s2) = (state.clone(), state.clone());
        let set = Remedy::new("set", "d")
            .apply(move |p: Params| {
                let s = s1.clone();
                async move {
                    let to = p["to"].as_i64().unwrap();
                    Ok(undo(s.swap(to, Ordering::SeqCst)))
                }
            })
            .rollback(move |u| {
                let (s, restored) = (s2.clone(), restored.clone());
                async move {
                    let v = *u.downcast_ref::<i64>().unwrap();
                    s.store(v, Ordering::SeqCst);
                    let _ = restored.send(v);
                    Ok(())
                }
            });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("set".to_string(), set)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        (exec, state)
    }

    /// Holds the executor as a running step does, until dropped.
    pub(crate) async fn hold(exec: &Executor) -> Box<dyn Send> {
        Box::new(exec.state.clone().lock_owned().await)
    }

    /// Runs the "set" remedy of [`setter`] to `to`; its result.
    pub(crate) async fn set(exec: &Executor, to: i64) -> TreatmentResult {
        let step = TreatmentStep {
            remedy: "set".into(),
            ..apply()
        };
        let mut st = exec.state.lock().await;
        let p = serde_json::json!({ "to": to }).as_object().unwrap().clone();
        exec.run(&mut st, &step, p).await
    }

    /// A refusal is labelled from the payload's id and index alone: params
    /// that would not even decode are skipped, never read.
    #[test]
    fn a_refusal_is_labelled_without_decoding_the_params() {
        let step = TreatmentStep {
            treatment_id: "t-1".into(),
            step_index: 3,
            remedy: "bump".into(),
            ..Default::default()
        };
        let mut payload = step.encode_to_vec();
        assert_eq!(label(&payload), ("t-1".to_string(), 3));
        // params (field 6) holding bytes that are no Struct.
        payload.extend_from_slice(&[0x32, 4, 0xff, 0xff, 0xff, 0xff]);
        let env = SignedEnvelope {
            payload,
            ..Default::default()
        };
        let r = rejected(&env, None, Reason::RateLimited);
        assert_eq!((r.treatment_id.as_str(), r.step_index), ("t-1", 3));
        // Cut short: nothing.
        assert_eq!(label(&[0x0a, 9, b'x']), (String::new(), 0));
    }

    /// Only the first LABEL_FIELDS fields are read: a payload of many tiny
    /// fields is not walked to its end.
    #[test]
    fn a_label_reads_only_the_first_fields() {
        let mut payload = TreatmentStep {
            treatment_id: "t-1".into(),
            step_index: 3,
            ..Default::default()
        }
        .encode_to_vec();
        // 40 unknown varint fields (number 15), then another id.
        for _ in 0..40 {
            payload.extend_from_slice(&[0x78, 1]);
        }
        payload.extend_from_slice(&[0x0a, 4, b'l', b'a', b't', b'e']);
        assert_eq!(label(&payload), ("t-1".to_string(), 3));
    }

    /// A clock a test moves: a wall clock and a monotonic one, both set by
    /// hand.
    pub(crate) struct Manual {
        wall: Arc<std::sync::Mutex<SystemTime>>,
        mono: Arc<std::sync::Mutex<Duration>>,
    }

    impl Manual {
        pub(crate) fn new(wall: SystemTime) -> Self {
            Manual {
                wall: Arc::new(std::sync::Mutex::new(wall)),
                mono: Arc::new(std::sync::Mutex::new(Duration::ZERO)),
            }
        }
        pub(crate) fn clock(&self) -> Clock {
            let (w, m) = (self.wall.clone(), self.mono.clone());
            Clock {
                wall: Arc::new(move || *w.lock().unwrap()),
                mono: Arc::new(move || *m.lock().unwrap()),
            }
        }
        pub(crate) fn set_wall(&self, t: SystemTime) {
            *self.wall.lock().unwrap() = t;
        }
        /// Moves the monotonic clock (and the wall clock with it) on by d.
        pub(crate) fn advance(&self, d: Duration) {
            *self.mono.lock().unwrap() += d;
            *self.wall.lock().unwrap() += d;
        }
    }

    const SIGNER: [u8; 32] = [7; 32];

    /// An executor with a "bump" remedy that admits Ed25519 steps signed
    /// with [`SIGNER`], going by `clock`.
    fn signed_executor(clock: Clock) -> Executor {
        let sk = ed25519_dalek::SigningKey::from_bytes(&SIGNER);
        let key = Key {
            algorithm: admission::ED25519.into(),
            public: sk.verifying_key().to_bytes().to_vec(),
        };
        let bump = Remedy::new("bump", "d")
            .apply(|_p| async { Ok(undo(1_u8)) })
            .rollback(|_u| async { Ok(()) });
        Executor::new(
            HashMap::from([("k".to_string(), key)]),
            Some(vec![admission::ED25519.into()]),
            Arc::new(HashMap::from([("bump".to_string(), bump)])),
            "p".into(),
            100,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        )
        .with_clock(clock)
    }

    /// A signed apply of "bump" for patient "p" on session "s", issued at
    /// `issued` and valid for 10 s.
    fn signed(issued: SystemTime, nonce: u8) -> SignedEnvelope {
        signed_until(issued, (issued + Duration::from_secs(10)).into(), nonce)
    }

    /// As [`signed`], expiring at `expires`.
    fn signed_until(
        issued: SystemTime,
        expires: prost_types::Timestamp,
        nonce: u8,
    ) -> SignedEnvelope {
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&SIGNER);
        let step = TreatmentStep {
            patient: "p".into(),
            session_id: "s".into(),
            nonce: vec![nonce; 16],
            issued_at: Some(issued.into()),
            expires_at: Some(expires),
            ..apply()
        };
        let payload = step.encode_to_vec();
        SignedEnvelope {
            signature: sk.sign(&payload).to_bytes().to_vec(),
            payload,
            key_id: "k".into(),
            algorithm: admission::ED25519.into(),
        }
    }

    /// A signed step whose expires_at is near the largest time a
    /// `SystemTime` holds is refused as expired: adding the clock skew to it
    /// doesn't overflow (and panic).
    #[tokio::test]
    async fn a_step_expiring_at_the_end_of_time_is_refused_not_a_panic() {
        let t0 = SystemTime::now();
        let exec = signed_executor(Manual::new(t0).clock());
        for seconds in [i64::MAX, i64::MAX - 10, 253_402_300_799] {
            let env = signed_until(t0, prost_types::Timestamp { seconds, nanos: 0 }, 1);
            let r = exec.handle("p", "s", &env, || true).await;
            assert_eq!(reason(&r), pb::RejectReason::Expired, "{seconds}: {r:?}");
        }
    }

    /// A step that ran is a replay once its nonce is forgotten, whatever
    /// the wall clock says then: here it is still within the step's times
    /// (a clock stepped back past them would read the same).
    #[tokio::test]
    async fn a_forgotten_nonce_never_readmits_its_step() {
        let t0 = SystemTime::now();
        let clock = Manual::new(t0);
        let exec = signed_executor(clock.clock());
        let env = signed(t0, 1);
        assert_eq!(
            exec.handle("p", "s", &env, || true).await.outcome,
            Outcome::Applied as i32
        );
        clock.advance(NONCE_KEPT + Duration::from_secs(1));
        clock.set_wall(t0);
        prune(&mut *exec.state.lock().await, exec.mono());
        assert!(exec.state.lock().await.nonces.is_empty());
        let again = exec.handle("p", "s", &env, || true).await;
        assert_eq!(reason(&again), pb::RejectReason::Replay, "{again:?}");
    }

    /// One reading of a wall clock stepped far ahead doesn't outlast its
    /// correction: steps handled meanwhile are refused (expired), but once
    /// the clock is right and the minute of their refusals has passed, a
    /// fresh step runs.
    #[tokio::test]
    async fn a_wall_clock_stepped_ahead_and_back_does_not_lock_treatments_out() {
        let t0 = SystemTime::now();
        let clock = Manual::new(t0);
        let exec = signed_executor(clock.clock());
        clock.set_wall(t0 + Duration::from_secs(365 * 24 * 3600));
        for n in 0..MAX_BAD_SIGNATURES as u8 {
            let r = exec.handle("p", "s", &signed(t0, n), || true).await;
            assert_eq!(reason(&r), pb::RejectReason::Expired);
        }
        clock.set_wall(t0);
        clock.advance(Duration::from_secs(61));
        let r = exec
            .handle("p", "s", &signed(t0 + Duration::from_secs(61), 100), || {
                true
            })
            .await;
        assert_eq!(r.outcome, Outcome::Applied as i32, "{r:?}");
    }

    /// A probe started while the wall clock was ahead takes steps once the
    /// clock is corrected: when it started is worked out from the monotonic
    /// time since, not kept as the wrong wall time.
    #[tokio::test]
    async fn a_probe_started_with_the_clock_ahead_takes_steps_once_it_is_corrected() {
        let t0 = SystemTime::now();
        let clock = Manual::new(t0 + Duration::from_secs(3600));
        let exec = signed_executor(clock.clock());
        clock.set_wall(t0);
        clock.advance(Duration::from_secs(5));
        let r = exec
            .handle("p", "s", &signed(t0 + Duration::from_secs(5), 1), || true)
            .await;
        assert_eq!(r.outcome, Outcome::Applied as i32, "{r:?}");
        // A step issued before it started is still refused.
        let r = exec
            .handle("p", "s", &signed(t0 - Duration::from_secs(1), 2), || true)
            .await;
        assert_eq!(reason(&r), pb::RejectReason::Expired);
    }

    /// An error whose Display panics.
    #[derive(Debug)]
    struct Unprintable;

    impl std::fmt::Display for Unprintable {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("can't print this")
        }
    }

    impl std::error::Error for Unprintable {}

    #[tokio::test]
    async fn a_remedy_error_that_cant_be_displayed_still_fails() {
        let odd = Remedy::new("odd", "d").apply(|_p| async { Err(Box::new(Unprintable) as _) });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("odd".to_string(), odd)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        let step = TreatmentStep {
            remedy: "odd".into(),
            ..apply()
        };
        let res = exec
            .run(&mut State::default(), &step, Params::default())
            .await;
        assert_eq!(res.outcome, Outcome::Failed as i32);
        assert!(res.detail.contains("can't be displayed"), "{}", res.detail);
    }

    /// A remedy error's NUL (it may quote what a user sent) never reaches
    /// the result's detail: a store can refuse NUL.
    #[tokio::test]
    async fn a_remedy_errors_nul_is_replaced_in_the_detail() {
        let nul = Remedy::new("nul", "d").apply(|_p| async { Err("bad input: a\0b".into()) });
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("nul".to_string(), nul)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
        );
        let step = TreatmentStep {
            remedy: "nul".into(),
            ..apply()
        };
        let res = exec
            .run(&mut State::default(), &step, Params::default())
            .await;
        assert_eq!(res.outcome, Outcome::Failed as i32);
        assert_eq!(res.detail, "bad input: a\u{FFFD}b");
    }

    /// An applied step whose result never reached the healer is rolled back
    /// here, its undo used up; not with the kill switch on.
    #[tokio::test]
    async fn an_undelivered_applied_step_is_rolled_back_here() {
        let count = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let (c1, c2) = (count.clone(), count.clone());
        let bump = Remedy::new("bump", "d")
            .apply(move |_p| {
                let c = c1.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(undo(1_u8))
                }
            })
            .rollback(move |_u| {
                let c = c2.clone();
                async move {
                    c.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                }
            });
        let kill = Arc::new(AtomicBool::new(false));
        let exec = Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("bump".to_string(), bump)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            kill.clone(),
        );
        let applied = {
            let mut st = exec.state.lock().await;
            exec.run(&mut st, &apply(), Params::default()).await
        };
        assert_eq!(count.load(Ordering::SeqCst), 1);
        exec.undelivered_all(vec![applied.clone()]).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert!(!exec.state.lock().await.undo.contains_key(&applied.undo_ref));
        // Once only: the undo is used up.
        exec.undelivered_all(vec![applied]).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);

        kill.store(true, Ordering::SeqCst);
        let applied = {
            let mut st = exec.state.lock().await;
            exec.run(&mut st, &apply(), Params::default()).await
        };
        exec.undelivered_all(vec![applied]).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// The kill switch is read after the wait for the executor lock: turned
    /// on while another step holds it, no rollback runs.
    #[tokio::test]
    async fn the_kill_switch_is_read_after_the_lock_wait_before_a_local_rollback() {
        let count = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let c = count.clone();
        let bump = Remedy::new("bump", "d")
            .apply(|_p| async { Ok(undo(1_u8)) })
            .rollback(move |_u| {
                let c = c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            });
        let kill = Arc::new(AtomicBool::new(false));
        let exec = Arc::new(Executor::new(
            HashMap::new(),
            None,
            Arc::new(HashMap::from([("bump".to_string(), bump)])),
            "p".into(),
            6,
            Duration::from_secs(1),
            kill.clone(),
        ));
        let mut st = exec.state.lock().await;
        let applied = exec.run(&mut st, &apply(), Params::default()).await;
        // A step holds the lock while the undelivered result waits for it.
        let e = exec.clone();
        let waiting = tokio::spawn(async move { e.undelivered_all(vec![applied]).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        kill.store(true, Ordering::SeqCst);
        drop(st);
        waiting.await.unwrap();
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "rolled back with the kill switch on"
        );
    }

    #[tokio::test]
    async fn undo_values_are_bounded_by_count_and_age() {
        let exec = executor();
        let mut st = State::default();
        let mut refs = Vec::new();
        for _ in 0..=MAX_UNDO {
            let res = exec.run(&mut st, &apply(), Params::default()).await;
            assert_eq!(res.outcome, Outcome::Applied as i32);
            refs.push(res.undo_ref);
        }
        // The oldest was forgotten (a rollback of it is then refused by
        // validation as an unknown undo_ref); the newest is kept.
        assert_eq!(st.undo.len(), MAX_UNDO);
        assert!(!st.undo.contains_key(&refs[0]));
        assert!(st.undo.contains_key(&refs[1]));
        assert!(st.undo.contains_key(&refs[MAX_UNDO]));

        prune(&mut st, exec.mono() + UNDO_TTL - Duration::from_secs(60));
        assert_eq!(st.undo.len(), MAX_UNDO);
        prune(&mut st, exec.mono() + UNDO_TTL);
        assert!(st.undo.is_empty());
    }
}
