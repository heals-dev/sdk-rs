//! The shared heals conformance vectors: Rust must compute the same
//! fingerprints, accept exactly the signatures the other implementations
//! accept, and reach the same admission decision for every case.

use std::collections::HashMap;
use std::time::SystemTime;

use base64::Engine as _;
use heals::admission::{self, Context, Key};
use heals::pb::SignedEnvelope;
use prost::Message;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    keys: Vec<VKey>,
    fingerprints: Vec<VFingerprint>,
    admission: Vec<VCase>,
}
#[derive(Deserialize)]
struct VKey {
    key_id: String,
    algorithm: String,
    public_key_hex: String,
}
#[derive(Deserialize)]
#[allow(non_snake_case)]
struct VFingerprint {
    patient: String,
    kind: String,
    source: String,
    subject: String,
    fingerprint: String,
}
#[derive(Deserialize)]
struct VCase {
    name: String,
    envelope_b64: String,
    expect: String,
    signature_valid: bool,
    spends_nonce: bool,
    context: VContext,
}
#[derive(Deserialize)]
struct VContext {
    allowed_algorithms: Vec<String>,
    kill_switch: bool,
    now: String,
    store_started_at: String,
    session_id: String,
    patient: String,
    registered: Vec<String>,
    seen_nonces_hex: Vec<String>,
    valid_params: bool,
    within_limits: bool,
}

fn load() -> Vectors {
    serde_json::from_str(include_str!("data/vectors.json")).expect("vectors.json")
}

fn keys(v: &Vectors) -> HashMap<String, Key> {
    v.keys
        .iter()
        .map(|k| {
            (
                k.key_id.clone(),
                Key {
                    algorithm: k.algorithm.clone(),
                    public: hex::decode(&k.public_key_hex).unwrap(),
                },
            )
        })
        .collect()
}

fn envelope(b64: &str) -> SignedEnvelope {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    SignedEnvelope::decode(raw.as_slice()).unwrap()
}

fn parse_time(s: &str) -> SystemTime {
    // RFC 3339 "YYYY-MM-DDTHH:MM:SSZ", enough for the vectors.
    let ts: prost_types::Timestamp = s.parse().expect("timestamp");
    SystemTime::try_from(ts).unwrap()
}

#[test]
fn fingerprints() {
    let v = load();
    assert!(!v.fingerprints.is_empty());
    for f in &v.fingerprints {
        assert_eq!(
            heals::fingerprint::of(&f.patient, &f.kind, &f.source, &f.subject),
            f.fingerprint,
            "{}/{}",
            f.patient,
            f.source
        );
    }
}

#[test]
fn signatures() {
    let v = load();
    let keys = keys(&v);
    let every: Vec<String> = ["ml-dsa-87", "ecdsa-p384-sha384", "ed25519"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut seen = std::collections::HashSet::new();
    for c in &v.admission {
        let env = envelope(&c.envelope_b64);
        let valid = admission::verify(&env, &keys, Some(&every)).is_some();
        assert_eq!(valid, c.signature_valid, "{}", c.name);
        if valid {
            seen.insert(env.algorithm.clone());
        }
    }
    for alg in &every {
        assert!(seen.contains(alg), "no valid {alg} signature was verified");
    }
}

#[test]
fn admission_order() {
    let v = load();
    let keys = keys(&v);
    for c in &v.admission {
        let cx = &c.context;
        let env = envelope(&c.envelope_b64);
        let seen = |n: &[u8]| cx.seen_nonces_hex.contains(&hex::encode(n));
        let registered = |r: &str| cx.registered.iter().any(|x| x == r);
        let within = |_: &heals::pb::TreatmentStep| cx.within_limits;
        let mut validate = |_: &heals::pb::TreatmentStep| {
            if cx.valid_params {
                Ok(())
            } else {
                Err("invalid".to_string())
            }
        };
        let got = admission::admit(
            &env,
            Context {
                keys: &keys,
                allowed_algorithms: Some(&cx.allowed_algorithms),
                patient: &cx.patient,
                now: parse_time(&cx.now),
                store_started_at: Some(parse_time(&cx.store_started_at)),
                session_id: &cx.session_id,
                forgotten_until: None,
                seen_nonce: &seen,
                registered: &registered,
                kill_switch: cx.kill_switch,
                within_limits: &within,
                validate: &mut validate,
            },
        );
        assert_eq!(
            admission::spends_nonce(&got),
            c.spends_nonce,
            "{}: spends nonce",
            c.name
        );
        let got = match got {
            Ok(_) => "ok",
            Err(refusal) => refusal.reason.as_str(),
        };
        assert_eq!(got, c.expect, "{}", c.name);
    }
}
