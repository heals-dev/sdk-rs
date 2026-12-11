//! Admits and runs signed treatment steps from the healer, one at a time.
//!
//! A remedy's `validate` runs like the remedy, on a thread of its own within
//! the same deadline: one that hangs or panics refuses only that step
//! (`invalid_params`). Being sync, a hung `validate` keeps its blocking
//! thread until it returns, but no longer holds the executor. An undo is
//! used up when its rollback starts, whatever the outcome.
//!
//! Undo values are bounded: at most [`MAX_UNDO`] are kept, each for at most
//! [`UNDO_TTL`]. Past either bound the oldest is forgotten, and a rollback of
//! a forgotten ref is refused (`invalid_params`, as for any unknown undo_ref).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use prost::Message;
use tokio::sync::Mutex;

use crate::admission::{self, Context, Key, Reason};
use crate::pb::{self, Action, Outcome, SignedEnvelope, TreatmentResult, TreatmentStep};
use crate::remedy::{Params, Remedy, Undo};

/// The most undo values kept; the oldest is forgotten first.
pub const MAX_UNDO: usize = 1000;
/// How long an undo value is kept. The healer rolls back within its settle
/// window, minutes after the apply.
pub const UNDO_TTL: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) struct Executor {
    keys: HashMap<String, Key>,
    allowed: Option<Vec<String>>,
    remedies: Arc<HashMap<String, Remedy>>,
    patient: String,
    per_minute: usize,
    timeout: Duration,
    kill: Arc<AtomicBool>,
    /// When the nonce store was created: steps issued before it are refused,
    /// so a restart or stop/start (an empty store) can't readmit a step.
    started: SystemTime,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    nonces: HashMap<String, SystemTime>,
    recent: Vec<SystemTime>,
    /// Bounded by count ([`MAX_UNDO`]) and age ([`UNDO_TTL`]).
    undo: HashMap<String, Kept>,
    /// Order of insertion into `undo`: the lowest is the oldest.
    seq: u64,
}

struct Kept {
    remedy: String,
    undo: Undo,
    at: SystemTime,
    seq: u64,
}

impl State {
    /// Keeps an undo value, forgetting the oldest while at [`MAX_UNDO`].
    fn keep(&mut self, r: String, remedy: String, undo: Undo, at: SystemTime) {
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
        self.seq += 1;
        let seq = self.seq;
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
            started: SystemTime::now(),
            state: Mutex::new(State::default()),
        }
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
            tracing::warn!(reason = Reason::Replay.as_str(), patient = %self.patient, "heals: treatment refused: its session ended");
            return rejected(env, None, Reason::Replay);
        }
        let now = SystemTime::now();
        prune(&mut guard, now);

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
                    store_started_at: Some(self.started),
                    session_id: session,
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
            guard
                .nonces
                .insert(hex::encode(&s.nonce), admission::nonce_expiry(s));
        }
        let step = match admitted {
            Ok(step) => step,
            Err(refusal) => {
                tracing::warn!(reason = refusal.reason.as_str(), patient = %self.patient, "heals: treatment refused");
                return rejected(env, refusal.step.map(|s| *s), refusal.reason);
            }
        };
        if let (Ok(Action::Apply), Some(check), Some(p)) = (
            Action::try_from(step.action),
            self.remedies[&step.remedy].validate.clone(),
            params.as_ref(),
        ) && let Err(e) = validated(self.timeout, check, p.clone()).await
        {
            tracing::warn!(reason = Reason::InvalidParams.as_str(), patient = %self.patient, error = %crate::logged(&e), "heals: treatment refused");
            return rejected(env, Some(step), Reason::InvalidParams);
        }
        guard.recent.push(now);
        // Validation may have taken a while: the switch is read again right
        // before the remedy (or rollback) runs.
        if self.kill.load(Ordering::SeqCst) {
            tracing::warn!(reason = Reason::KillSwitch.as_str(), patient = %self.patient, "heals: treatment refused");
            return rejected(env, Some(step), Reason::KillSwitch);
        }
        // So may the session have ended.
        if !live() {
            tracing::warn!(reason = Reason::Replay.as_str(), patient = %self.patient, "heals: treatment refused: its session ended");
            return rejected(env, Some(step), Reason::Replay);
        }
        let result = self
            .run(&mut guard, &step, params.unwrap_or_default())
            .await;
        tracing::info!(treatment = %crate::logged(&step.treatment_id), step = step.step_index, remedy = %crate::logged(&step.remedy),
            outcome = ?Outcome::try_from(result.outcome).unwrap_or(Outcome::Unspecified), "heals: treatment step");
        result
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
                    Some(kept) => guarded(self.timeout, rb(kept.undo)).await,
                    None => Err("unknown undo_ref".to_string()),
                },
                None => Err("forward_only".to_string()),
            };
            match outcome {
                Ok(()) => res.outcome = Outcome::RolledBack as i32,
                Err(e) => fail(&mut res, e),
            }
        } else {
            let apply = remedy.apply.as_ref().expect("checked at registration");
            match guarded(self.timeout, apply(params)).await {
                Ok(undo) => {
                    let r = crate::new_id();
                    st.keep(r.clone(), s.remedy.clone(), undo, SystemTime::now());
                    res.outcome = Outcome::Applied as i32;
                    res.undo_ref = r;
                }
                Err(e) => fail(&mut res, e),
            }
        }
        res.duration_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        res
    }
}

/// Runs a remedy in its own task with a deadline: a panic or an overrun is a
/// failure, never a crash of the service.
async fn guarded<T: Send + 'static>(
    timeout: Duration,
    fut: crate::remedy::BoxFuture<Result<T, crate::remedy::BoxError>>,
) -> Result<T, String> {
    let mut task = tokio::spawn(fut);
    match tokio::time::timeout(timeout, &mut task).await {
        Ok(Ok(Ok(v))) => Ok(v),
        Ok(Ok(Err(e))) => Err(e.to_string()),
        Ok(Err(join)) if join.is_panic() => Err("remedy panicked".into()),
        Ok(Err(join)) => Err(join.to_string()),
        Err(_) => {
            task.abort();
            Err("deadline exceeded".into())
        }
    }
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

fn fail(res: &mut TreatmentResult, detail: String) {
    res.outcome = Outcome::Failed as i32;
    res.detail = detail.chars().take(200).collect();
}

pub(crate) fn rejected(
    env: &SignedEnvelope,
    step: Option<TreatmentStep>,
    reason: Reason,
) -> TreatmentResult {
    let step =
        step.unwrap_or_else(|| TreatmentStep::decode(env.payload.as_slice()).unwrap_or_default());
    TreatmentResult {
        treatment_id: step.treatment_id,
        step_index: step.step_index,
        outcome: pb::Outcome::Rejected as i32,
        reject_reason: reason.wire() as i32,
        ..Default::default()
    }
}

fn prune(st: &mut State, now: SystemTime) {
    st.nonces.retain(|_, until| *until >= now);
    st.recent.retain(|t| {
        now.duration_since(*t)
            .map(|d| d < Duration::from_secs(60))
            .unwrap_or(true)
    });
    st.undo.retain(|_, k| {
        now.duration_since(k.at)
            .map(|d| d < UNDO_TTL)
            .unwrap_or(true)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remedy::undo;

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

        prune(
            &mut st,
            SystemTime::now() + UNDO_TTL - Duration::from_secs(60),
        );
        assert_eq!(st.undo.len(), MAX_UNDO);
        prune(&mut st, SystemTime::now() + UNDO_TTL);
        assert!(st.undo.is_empty());
    }
}
