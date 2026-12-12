//! The checks a probe runs on a signed treatment step before running
//! anything, in the order every heals probe uses. The first failure wins and
//! nothing runs. Shared conformance vectors pin the behaviour across
//! languages (`tests/data/vectors.json`).
//!
//! bad_signature → patient_mismatch → expired → replay → unknown_remedy →
//! kill_switch → rate_limited → invalid_params

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use prost::Message;

use crate::pb::{RejectReason, SignedEnvelope, TreatmentStep};

/// Why a step was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    BadSignature,
    PatientMismatch,
    Expired,
    Replay,
    UnknownRemedy,
    KillSwitch,
    RateLimited,
    InvalidParams,
}

impl Reason {
    /// The name used in the conformance vectors and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::BadSignature => "bad_signature",
            Reason::PatientMismatch => "patient_mismatch",
            Reason::Expired => "expired",
            Reason::Replay => "replay",
            Reason::UnknownRemedy => "unknown_remedy",
            Reason::KillSwitch => "kill_switch",
            Reason::RateLimited => "rate_limited",
            Reason::InvalidParams => "invalid_params",
        }
    }

    /// Whether a step refused for this reason uses up its nonce, so the same
    /// envelope is a replay from then on: every refusal past the signature,
    /// patient, expiry and session checks. An admitted step always does (see
    /// [`spends_nonce`]).
    pub fn spends_nonce(self) -> bool {
        matches!(
            self,
            Reason::UnknownRemedy
                | Reason::KillSwitch
                | Reason::RateLimited
                | Reason::InvalidParams
        )
    }

    /// The protocol enum.
    pub fn wire(self) -> RejectReason {
        match self {
            Reason::BadSignature => RejectReason::BadSignature,
            Reason::PatientMismatch => RejectReason::PatientMismatch,
            Reason::Expired => RejectReason::Expired,
            Reason::Replay => RejectReason::Replay,
            Reason::UnknownRemedy => RejectReason::UnknownRemedy,
            Reason::KillSwitch => RejectReason::KillSwitch,
            Reason::RateLimited => RejectReason::RateLimited,
            Reason::InvalidParams => RejectReason::InvalidParams,
        }
    }
}

/// A refused step: why, and the step when it could be decoded.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub reason: Reason,
    pub step: Option<Box<TreatmentStep>>,
}

/// Whether [`admit`]'s outcome uses up the step's nonce: an admitted step, or
/// one refused past the session check. A step refused for a passing reason
/// (the kill switch, a rate limit, its params) can't be sent again and run
/// later in the session.
pub fn spends_nonce(outcome: &Result<TreatmentStep, Refusal>) -> bool {
    match outcome {
        Ok(_) => true,
        Err(r) => r.step.is_some() && r.reason.spends_nonce(),
    }
}

/// Algorithm names on the wire.
pub const ML_DSA_87: &str = "ml-dsa-87";
pub const ECDSA_P384: &str = "ecdsa-p384-sha384";
pub const ED25519: &str = "ed25519";

/// CNSA-approved only; Ed25519 must be allowed explicitly.
pub const DEFAULT_ALLOWED: [&str; 2] = [ML_DSA_87, ECDSA_P384];

/// How far clocks may disagree: a step is still accepted this long after
/// `expires_at`, and may be issued this far in the future.
pub const SKEW: Duration = Duration::from_secs(30);

/// The longest a step may be valid, from `issued_at` to `expires_at`. With
/// [`Context::store_started_at`] it keeps every admissible step inside the
/// life of the probe's in-memory nonce store, so a restart can't readmit a
/// step that already ran.
pub const MAX_LIFETIME: Duration = Duration::from_secs(300);

/// A pinned healer key: its algorithm and raw public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub algorithm: String,
    pub public: Vec<u8>,
}

/// The probe's own state, passed in so the checks stay pure.
pub struct Context<'a> {
    pub keys: &'a HashMap<String, Key>,
    /// `None` means [`DEFAULT_ALLOWED`].
    pub allowed_algorithms: Option<&'a [String]>,
    pub patient: &'a str,
    pub now: SystemTime,
    /// When the probe's nonce store was created. A step issued before it is
    /// expired: the store can't know whether it already ran. No skew applies,
    /// so a restart soon after a step was issued can't readmit it. Every
    /// probe sets it; `None` sets no bound.
    pub store_started_at: Option<SystemTime>,
    /// The probe's current session (`Welcome.session_id`). A step issued for
    /// another session, or for none, is a replay: a restart or reconnect
    /// starts a new session, so a captured step can't run again, whatever its
    /// times say (protocol 1.3). Empty admits nothing.
    pub session_id: &'a str,
    /// The latest `expires_at` among the steps whose nonce the probe has
    /// forgotten. A step that expires at or before it is a replay: its nonce
    /// may have been seen and forgotten. Signed times, never the probe's
    /// clock, so no clock step can make a forgotten step new. `None` sets no
    /// bound.
    pub forgotten_until: Option<SystemTime>,
    pub seen_nonce: &'a dyn Fn(&[u8]) -> bool,
    pub registered: &'a dyn Fn(&str) -> bool,
    pub kill_switch: bool,
    pub within_limits: &'a dyn Fn(&TreatmentStep) -> bool,
    pub validate: &'a mut dyn FnMut(&TreatmentStep) -> Result<(), String>,
}

/// Runs every check in order; returns the decoded step when it may run.
pub fn admit(env: &SignedEnvelope, ctx: Context<'_>) -> Result<TreatmentStep, Refusal> {
    let Some(step) = verify(env, ctx.keys, ctx.allowed_algorithms) else {
        return Err(Refusal {
            reason: Reason::BadSignature,
            step: None,
        });
    };
    let reason = if step.patient != ctx.patient {
        Some(Reason::PatientMismatch)
    } else if !fresh(&step, ctx.now, ctx.store_started_at) {
        Some(Reason::Expired)
    } else if ctx.session_id.is_empty()
        || step.session_id != ctx.session_id
        || ctx
            .forgotten_until
            .is_some_and(|until| expires_at(&step).is_none_or(|e| e <= until))
        || (ctx.seen_nonce)(&step.nonce)
    {
        // Another session (or none) is a replay too (protocol 1.3).
        Some(Reason::Replay)
    } else if !(ctx.registered)(&step.remedy) {
        Some(Reason::UnknownRemedy)
    } else if ctx.kill_switch {
        Some(Reason::KillSwitch)
    } else if !(ctx.within_limits)(&step) {
        Some(Reason::RateLimited)
    } else if (ctx.validate)(&step).is_err() {
        Some(Reason::InvalidParams)
    } else {
        None
    };
    match reason {
        Some(reason) => Err(Refusal {
            reason,
            step: Some(Box::new(step)),
        }),
        None => Ok(step),
    }
}

/// Checks the envelope against the pinned keys: it must name the same
/// algorithm as the key it claims, that algorithm must be allowed, and the
/// signature must verify over the payload.
pub fn verify(
    env: &SignedEnvelope,
    keys: &HashMap<String, Key>,
    allowed: Option<&[String]>,
) -> Option<TreatmentStep> {
    let key = keys.get(&env.key_id)?;
    let allowed_ok = match allowed {
        Some(list) => list.contains(&key.algorithm),
        None => DEFAULT_ALLOWED.contains(&key.algorithm.as_str()),
    };
    if env.algorithm != key.algorithm
        || !allowed_ok
        || !signature_valid(key, &env.payload, &env.signature)
    {
        return None;
    }
    TreatmentStep::decode(env.payload.as_slice()).ok()
}

fn signature_valid(key: &Key, payload: &[u8], sig: &[u8]) -> bool {
    match key.algorithm.as_str() {
        ML_DSA_87 => verify_ml_dsa_87(&key.public, payload, sig),
        ECDSA_P384 => verify_ecdsa_p384(&key.public, payload, sig),
        ED25519 => verify_ed25519(&key.public, payload, sig),
        _ => false,
    }
}

fn verify_ml_dsa_87(public: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa87>::try_from(public),
        EncodedSignature::<MlDsa87>::try_from(sig),
    ) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa87>::decode(&sig) else {
        return false;
    };
    // Pure ML-DSA with an empty context, as every heals signer uses.
    VerifyingKey::<MlDsa87>::decode(&pk).verify_with_context(payload, &[], &sig)
}

fn verify_ecdsa_p384(public: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    use p384::ecdsa::signature::Verifier;
    use p384::ecdsa::{Signature, VerifyingKey};
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(public),
        Signature::from_der(sig),
    ) else {
        return false;
    };
    // SHA-384 is P-384's digest.
    vk.verify(payload, &sig).is_ok()
}

fn verify_ed25519(public: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; 32]>::try_from(public),
        ed25519_dalek::Signature::from_slice(sig),
    ) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .is_ok_and(|vk| vk.verify_strict(payload, &sig).is_ok())
}

fn time(ts: &Option<prost_types::Timestamp>) -> Option<SystemTime> {
    ts.and_then(|t| SystemTime::try_from(t).ok())
}

/// The step's `expires_at`, when it has one a `SystemTime` can hold.
pub fn expires_at(step: &TreatmentStep) -> Option<SystemTime> {
    time(&step.expires_at)
}

fn fresh(step: &TreatmentStep, now: SystemTime, store_started: Option<SystemTime>) -> bool {
    let (Some(issued), Some(expires)) = (time(&step.issued_at), time(&step.expires_at)) else {
        return false;
    };
    // Checked: a time from the message plus SKEW may pass the largest
    // SystemTime, and such a step is simply not fresh.
    expires.checked_add(SKEW).is_some_and(|e| now <= e)
        && now.checked_add(SKEW).is_some_and(|n| issued <= n)
        && expires.duration_since(issued).unwrap_or_default() <= MAX_LIFETIME
        && store_started.is_none_or(|started| issued >= started)
}

/// Reads the healer's public key files (the format of HealProtocol.Keys:
/// `{"key_id", "algorithm", "public"}` with base64 keys).
pub fn read_pinned<P: AsRef<Path>>(paths: &[P]) -> Result<HashMap<String, Key>, String> {
    #[derive(serde::Deserialize)]
    struct File {
        key_id: String,
        algorithm: String,
        public: String,
    }
    let mut keys = HashMap::new();
    for path in paths {
        let path = path.as_ref();
        let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let f: File =
            serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        if ![ML_DSA_87, ECDSA_P384, ED25519].contains(&f.algorithm.as_str()) {
            return Err(format!(
                "{}: unknown algorithm {:?}",
                path.display(),
                f.algorithm
            ));
        }
        let public = base64::engine::general_purpose::STANDARD
            .decode(f.public.as_bytes())
            .map_err(|_| format!("{}: bad public key", path.display()))?;
        if f.key_id.is_empty() {
            return Err(format!("{}: missing key id", path.display()));
        }
        keys.insert(
            f.key_id,
            Key {
                algorithm: f.algorithm,
                public,
            },
        );
    }
    Ok(keys)
}
