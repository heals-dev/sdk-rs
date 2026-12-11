//! Admits and runs signed treatment steps from the healer, one at a time.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use prost::Message;
use tokio::sync::Mutex;

use crate::admission::{self, Context, Key, Reason};
use crate::pb::{self, Action, Outcome, SignedEnvelope, TreatmentResult, TreatmentStep};
use crate::remedy::{Params, Remedy, Undo};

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
    undo: HashMap<String, (String, Undo)>,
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
    pub(crate) async fn handle(
        &self,
        patient: &str,
        session: &str,
        env: &SignedEnvelope,
    ) -> TreatmentResult {
        let mut guard = self.state.lock().await;
        let now = SystemTime::now();
        prune(&mut guard, now);

        let mut params: Option<Params> = None;
        let admitted = {
            let st = &*guard;
            let seen = |n: &[u8]| st.nonces.contains_key(&hex::encode(n));
            let registered = |r: &str| self.remedies.contains_key(r);
            let within = |_: &TreatmentStep| st.recent.len() < self.per_minute;
            let mut validate = |s: &TreatmentStep| -> Result<(), String> {
                let remedy = &self.remedies[&s.remedy];
                match Action::try_from(s.action) {
                    Ok(Action::Apply) => {
                        let p = crate::json::from_struct(s.params.as_ref());
                        let result = remedy.validate.as_ref().map_or(Ok(()), |v| v(&p));
                        params = Some(p);
                        result
                    }
                    Ok(Action::Rollback) => match st.undo.get(&s.undo_ref) {
                        Some((name, _)) if *name == s.remedy => Ok(()),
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
        let step = match admitted {
            Ok(step) => step,
            Err(refusal) => {
                tracing::warn!(reason = refusal.reason.as_str(), patient = %self.patient, "heals: treatment refused");
                return rejected(env, refusal.step.map(|s| *s), refusal.reason);
            }
        };
        guard
            .nonces
            .insert(hex::encode(&step.nonce), admission::nonce_expiry(&step));
        guard.recent.push(now);
        // Validation may have taken a while: the switch is read again right
        // before the remedy (or rollback) runs.
        if self.kill.load(Ordering::SeqCst) {
            tracing::warn!(reason = Reason::KillSwitch.as_str(), patient = %self.patient, "heals: treatment refused");
            return rejected(env, Some(step), Reason::KillSwitch);
        }
        let result = self
            .run(&mut guard, &step, params.unwrap_or_default())
            .await;
        tracing::info!(treatment = %step.treatment_id, step = step.step_index, remedy = %step.remedy,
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
            let undo = st.undo[&s.undo_ref].1.clone();
            let outcome = match &remedy.rollback {
                Some(rb) => guarded(self.timeout, rb(undo)).await,
                None => Err("forward_only".to_string()),
            };
            match outcome {
                Ok(()) => {
                    res.outcome = Outcome::RolledBack as i32;
                    st.undo.remove(&s.undo_ref);
                }
                Err(e) => fail(&mut res, e),
            }
        } else {
            let apply = remedy.apply.as_ref().expect("checked at registration");
            match guarded(self.timeout, apply(params)).await {
                Ok(undo) => {
                    let r = crate::new_id();
                    st.undo.insert(r.clone(), (s.remedy.clone(), undo));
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
}
