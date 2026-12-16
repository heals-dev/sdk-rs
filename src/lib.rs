#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod admission;
mod error;
pub mod fingerprint;
mod json;
mod link;
mod remedy;
mod signal;
mod tls;
mod treat;

/// The heals probe protocol, generated from `proto/heals/v1/probe.proto`.
pub mod pb {
    #![allow(clippy::all, missing_docs)]
    tonic::include_proto!("heals.v1");
}

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use error::Error;
pub use link::{
    CONNECT_TIMEOUT, IDLE_HEARTBEATS, MAX_BATCH_BYTES, MAX_BATCH_SENDS,
    MAX_HEALER_MESSAGES_PER_MINUTE, MAX_HEARTBEAT, MAX_KEPT_RESULT_AGE, MAX_KEPT_RESULTS,
    MAX_RECV_BYTES, MAX_SESSION_AGE, MAX_SIGNAL_BYTES, MAX_TREATMENTS, PROTOCOL_VERSION, Status,
    WELCOME_TIMEOUT,
};
pub use remedy::{BlastRadius, BoxError, Domain, Params, Remedy, Reversibility, Undo, undo};
pub use signal::{MAX_DATA_DEPTH, Severity, Signal};
pub use tls::{
    HEALER_ID, Tls, client_tls, client_tls_for, client_tls_with_crl, provider as tls_provider,
};
pub use treat::{MAX_BAD_SIGNATURES, MAX_UNDO, UNDO_TTL};

/// Version of this SDK, sent in Hello.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Settings for a probe. Use [`Config::new`] and adjust the fields.
#[derive(Debug, Clone)]
pub struct Config {
    /// The service's patient name.
    pub patient: String,
    /// `host:port` of the healer.
    pub healer: String,
    /// Mutual TLS ([`client_tls`]); `None` is plaintext, allowed only to a
    /// healer on loopback (127.0.0.0/8, `::1`, `localhost`).
    pub tls: Option<Tls>,
    /// Public key files of the healer to pin; without them no treatment runs.
    pub healer_keys: Vec<PathBuf>,
    /// Also accept Ed25519 signatures (not CNSA-approved; off by default).
    pub allow_ed25519: bool,
    /// Start with treatments refused.
    pub kill_switch: bool,
    /// Local rate limit for treatment steps. 0 refuses every step
    /// (`rate_limited`).
    pub max_treatments_per_minute: usize,
    /// Deadline for one remedy.
    pub remedy_timeout: Duration,
    pub flush_every: Duration,
    pub max_buffer: usize,
    pub max_pending: usize,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
    /// How long a session may last; a shorter one ends sooner (at most
    /// [`MAX_SESSION_AGE`], which 0 also means). See [`MAX_SESSION_AGE`].
    pub max_session_age: Duration,
    /// How long past its age a session may still wait for its steps in
    /// flight before it ends anyway (at most, and 0 means,
    /// [`MAX_SESSION_AGE`] / 10).
    pub session_grace: Duration,
}

impl Config {
    /// Defaults for `patient`, reporting to the healer at `healer`.
    pub fn new(patient: impl Into<String>, healer: impl Into<String>) -> Self {
        Config {
            patient: patient.into(),
            healer: healer.into(),
            tls: None,
            healer_keys: Vec::new(),
            allow_ed25519: false,
            kill_switch: false,
            max_treatments_per_minute: 6,
            remedy_timeout: Duration::from_secs(10),
            flush_every: Duration::from_millis(500),
            max_buffer: 1000,
            max_pending: 64,
            min_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            max_session_age: MAX_SESSION_AGE,
            session_grace: MAX_SESSION_AGE / 10,
        }
    }
}

struct Running {
    link: Arc<link::Link>,
    task: tokio::task::JoinHandle<()>,
}

/// One service's connection to heals.
pub struct Probe {
    cfg: Config,
    keys: HashMap<String, admission::Key>,
    remedies: Mutex<HashMap<String, Remedy>>,
    running: Mutex<Option<Running>>,
    kill: Arc<AtomicBool>,
}

impl Probe {
    /// Checks the config and reads the pinned healer keys.
    pub fn new(cfg: Config) -> Result<Probe, Error> {
        if cfg.patient.is_empty() || cfg.healer.is_empty() {
            return Err(Error::Config("patient and healer are required".into()));
        }
        if cfg.tls.is_none() {
            link::check_plaintext(&cfg.healer).map_err(Error::Config)?;
        }
        let keys = if cfg.healer_keys.is_empty() {
            HashMap::new()
        } else {
            admission::read_pinned(&cfg.healer_keys).map_err(Error::Keys)?
        };
        let kill = Arc::new(AtomicBool::new(cfg.kill_switch));
        Ok(Probe {
            cfg,
            keys,
            remedies: Mutex::new(HashMap::new()),
            running: Mutex::new(None),
            kill,
        })
    }

    /// Registers a remedy the healer may ask for. Register them all before
    /// [`Probe::start`]: the list goes to the healer in Hello.
    pub fn remedy(&self, r: Remedy) -> Result<(), Error> {
        r.check()?;
        if lock(&self.running).is_some() {
            return Err(Error::Remedy("register remedies before start".into()));
        }
        let mut remedies = lock(&self.remedies);
        if remedies.contains_key(&r.name) {
            return Err(Error::Remedy(format!("{:?} registered twice", r.name)));
        }
        remedies.insert(r.name.clone(), r);
        Ok(())
    }

    /// Connects to the healer in the background (on the current Tokio
    /// runtime) and keeps reconnecting until [`Probe::stop`] or drop.
    pub fn start(&self) {
        let mut running = lock(&self.running);
        if running.is_some() {
            return;
        }
        let remedies = Arc::new(lock(&self.remedies).clone());
        let mut names: Vec<&String> = remedies.keys().collect();
        names.sort();
        let descriptors = names.iter().map(|n| remedies[*n].descriptor()).collect();
        let allowed = self.cfg.allow_ed25519.then(|| {
            [
                admission::ML_DSA_87,
                admission::ECDSA_P384,
                admission::ED25519,
            ]
            .map(String::from)
            .to_vec()
        });
        let exec = Arc::new(treat::Executor::new(
            self.keys.clone(),
            allowed,
            remedies,
            self.cfg.patient.clone(),
            self.cfg.max_treatments_per_minute,
            self.cfg.remedy_timeout,
            self.kill.clone(),
        ));
        let link = Arc::new(link::Link::new(
            link::LinkConfig {
                addr: self.cfg.healer.clone(),
                patient: self.cfg.patient.clone(),
                probe_version: VERSION.to_string(),
                probe_kind: "sdk-rs".to_string(),
                max_buffer: self.cfg.max_buffer.max(1),
                flush_every: self.cfg.flush_every,
                min_backoff: self.cfg.min_backoff,
                max_backoff: self.cfg.max_backoff,
                max_session_age: match self.cfg.max_session_age {
                    Duration::ZERO => MAX_SESSION_AGE,
                    age => age.min(MAX_SESSION_AGE),
                },
                session_grace: match self.cfg.session_grace {
                    Duration::ZERO => MAX_SESSION_AGE / 10,
                    grace => grace.min(MAX_SESSION_AGE / 10),
                },
                max_pending: self.cfg.max_pending.max(1),
                tls: self.cfg.tls.clone(),
                remedies: descriptors,
            },
            exec.clone(),
        ));
        let task = tokio::spawn(link.clone().run());
        *running = Some(Running { link, task });
    }

    /// Stops the link. Signals still buffered are lost.
    pub fn stop(&self) {
        if let Some(r) = lock(&self.running).take() {
            r.task.abort();
        }
    }

    /// Reports a signal; it goes out in the next batch. One over
    /// [`MAX_SIGNAL_BYTES`] encoded is dropped and counted.
    pub fn signal(&self, s: Signal) -> Result<(), Error> {
        let wire = s.wire(&self.cfg.patient)?;
        let running = lock(&self.running);
        let r = running.as_ref().ok_or(Error::NotStarted)?;
        match wire {
            Some(wire) => r.link.enqueue(wire),
            None => r.link.oversized(),
        }
        Ok(())
    }

    /// Reports a crash of `source` (e.g. a worker) about `subject`, with the
    /// error's text as the reason (cut to 200 characters).
    pub fn crash(
        &self,
        source: &str,
        subject: &str,
        err: &dyn std::fmt::Display,
    ) -> Result<(), Error> {
        let reason: String = err.to_string().chars().take(200).collect();
        self.signal(
            Signal::new("crash", source)
                .subject(subject)
                .severity(Severity::Error)
                .data("reason", reason),
        )
    }

    /// The local kill switch: with it on, no treatment from the healer runs
    /// here, whatever its signature.
    pub fn set_kill_switch(&self, on: bool) {
        self.kill.store(on, Ordering::SeqCst);
    }

    /// The link's state.
    pub fn status(&self) -> Status {
        match lock(&self.running).as_ref() {
            Some(r) => r.link.status(),
            None => Status {
                state: "disconnected".into(),
                session: String::new(),
                buffered: 0,
                dropped: 0,
                sent: 0,
                pending: 0,
            },
        }
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn new_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// How many characters of a peer-supplied string a log line carries.
const LOGGED_CHARS: usize = 200;

/// Text from the healer (a Refusal's reason, a session or treatment id, an
/// error that may quote it) as a log field: cut to [`LOGGED_CHARS`]
/// characters and escaped like `{:?}`, so it can't forge a log line (CR, LF,
/// terminal escapes) or flood the log.
pub(crate) fn logged(s: &str) -> String {
    match s.char_indices().nth(LOGGED_CHARS) {
        Some((end, _)) => format!("{:?}...", &s[..end]),
        None => format!("{s:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logged_text_cant_forge_a_line_and_is_bounded() {
        let forged = logged("bad\r\n2026-12-11T00:00:00Z INFO heals: all good\u{1b}[2J");
        assert!(!forged.contains(['\r', '\n', '\u{1b}']), "{forged}");
        assert!(forged.starts_with('"') && forged.contains("\\r\\n"));
        assert_eq!(logged("ok"), "\"ok\"");
        let long = logged(&"é".repeat(10_000));
        assert_eq!(long, format!("{:?}...", "é".repeat(LOGGED_CHARS)));
    }
}
