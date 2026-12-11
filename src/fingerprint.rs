//! The heals fingerprint: the first 16 hex characters of SHA-256 over
//! patient, kind, source and subject joined by the byte 0x1F. Every heals
//! probe and SDK computes the same value, so repeats become one incident.

use sha2::{Digest, Sha256};

/// The fingerprint of a signal.
pub fn of(patient: &str, kind: &str, source: &str, subject: &str) -> String {
    let joined = [patient, kind, source, subject].join("\u{1f}");
    let sum = Sha256::digest(joined.as_bytes());
    hex::encode(sum)[..16].to_string()
}
