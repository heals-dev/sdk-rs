//! The probe link: dial out to the healer, Hello, wait for Welcome, then
//! signal batches, heartbeats and treatments over one gRPC stream.
//!
//! Delivery: when the healer acknowledges batches (protocol 1.2, announced
//! in Welcome) each batch carries a batch_id and stays pending until its
//! BatchAck; after a reconnect pending batches are sent again, oldest first;
//! an ack with `retry` sends the batch again at the next heartbeat. Pending
//! batches are bounded: at the limit no new batch is sent, and signals wait
//! in the buffer, where a flood drops its own repeats. They live in memory. A pending batch is sent at most
//! [`MAX_BATCH_SENDS`] times, every send counted: one the healer never
//! acknowledges (say it can't store it) is then given up and reported as
//! dropped, so it can't hold the link in a loop of resends. After a
//! reconnect only the oldest pending batch goes at first; the ones behind it
//! go once the healer acknowledges it, so the batches behind one the healer
//! can't take are neither resent nor charged with it. The backoff starts
//! over only after a session that stayed up for the longest backoff.
//!
//! Treatment results go out first: the loop prefers them to anything else,
//! and one flush sends only the signals buffered when it started, so a flood
//! of signals can't hold back results, heartbeats or retries. Every result
//! names the session its step arrived on (`session_id`, set here, for
//! refusals too).
//!
//! When the healer acknowledges results (protocol 1.4, announced in
//! Welcome) each result sent, or not sent because its session ended, is kept
//! until its ResultAck (see [`Kept`]): after a reconnect, right after the
//! Welcome and before any batch, every kept result is sent again, oldest
//! first, unchanged (still naming the old session), and one that finishes
//! once its session is gone is kept and sent on the next. Kept results are
//! bounded ([`MAX_KEPT_RESULTS`], [`MAX_KEPT_RESULT_AGE`]); past either bound
//! the oldest is given up and logged. They live in memory.
//!
//! Before 1.4 nothing is kept. A result whose session ends before it is sent
//! can't reach the healer on another session (it takes a result only on the
//! session the step was issued for): the executor logs it and rolls an
//! applied step back here ([`Executor::undelivered_all`]). A result that was
//! sent, but that the healer had not confirmed reading when the session ended
//! (see [`Unconfirmed`]), is logged as possibly undelivered and not rolled
//! back.
//!
//! Each connection's Hello carries 16 fresh random bytes (`probe_nonce`); a
//! Welcome whose session id doesn't start with their hex and a "." is not for
//! this connection, and the link drops it and reconnects. So a session id, and
//! every step signed for it, belongs to one connection, whoever answers as the
//! healer. Connecting (TCP and TLS) and the Welcome each have a deadline, a
//! message from the healer may be at most [`MAX_RECV_BYTES`], and a batch
//! carries at most [`MAX_BATCH_BYTES`] (a signal over [`MAX_SIGNAL_BYTES`] is
//! dropped and counted when it is reported, so the buffer never holds one).
//! A send to the healer that can't go out within [`SEND_TIMEOUT`] (a healer
//! that stops granting HTTP/2 window) ends the session like a lost
//! connection: the link reconnects with backoff. So does silence from the
//! healer for [`IDLE_HEARTBEATS`] heartbeat intervals (it answers every
//! heartbeat). More than [`MAX_HEALER_MESSAGES_PER_MINUTE`] messages from
//! the healer end the session, and the reconnect waits the longest backoff.
//! A session lasts at most [`MAX_SESSION_AGE`]: then it ends once nothing
//! of it is in flight, and the probe reconnects with a full handshake.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use prost::Message;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};

use crate::pb::{self, healer_message, probe_link_client::ProbeLinkClient, probe_message};
use crate::tls::Tls;
use crate::treat::Executor;

/// The probe protocol version this link speaks.
pub const PROTOCOL_VERSION: &str = "1.4";

/// How many treatment steps may run at once. A request past it is answered
/// REJECTED (rate_limited) without starting any work, so a healer can't make
/// the service start unbounded work.
pub const MAX_TREATMENTS: usize = 4;

/// How long connecting (TCP and TLS) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the healer has to answer Hello.
pub const WELCOME_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest message the healer may send. A treatment step's params are
/// at most 4 KiB of JSON and a signed step about 10 KiB, so this leaves
/// room while bounding what one unverified message can expand to here.
pub const MAX_RECV_BYTES: usize = 64 << 10;
/// A signal larger than this once encoded is dropped and counted.
pub const MAX_SIGNAL_BYTES: usize = 64 << 10;
/// The most a batch carries, encoded.
pub const MAX_BATCH_BYTES: usize = 1 << 20;
/// How many times a pending batch is sent (first send, resends after a
/// reconnect, retries) before it is given up and reported as dropped.
pub const MAX_BATCH_SENDS: u32 = 5;
/// How many messages may wait for the stream to the healer. One: a message
/// waiting there is decoded (a signal batch may expand many times over its
/// encoded size), so a slow or stalled stream holds one batch decoded, not a
/// backlog of them.
const OUTBOUND: usize = 1;
/// How long one message to the healer may wait to go out.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How many heartbeat intervals may pass with nothing at all from the
/// healer (it answers every heartbeat) before the session counts as lost.
pub const IDLE_HEARTBEATS: u32 = 3;

/// How long a session may last. The healer's certificate, its expiry and
/// the CRL are checked only at a handshake, so a session opened before the
/// healer's certificate was revoked (or expired) would otherwise stay
/// trusted for as long as the peer keeps it up. Past this age (less up to a
/// tenth, at random, so probes don't reconnect together) the probe ends the
/// session as soon as no step of it is in flight and every result it sent
/// is confirmed, and at the latest a tenth of this age later whatever is in
/// flight (so a peer can't hold it open by keeping steps running), and
/// reconnects at once with a full handshake.
pub const MAX_SESSION_AGE: Duration = Duration::from_secs(3600);

/// The most treatment results kept for a healer's ResultAck (1.4+). Past it
/// the oldest is given up.
pub const MAX_KEPT_RESULTS: usize = 16;
/// How long a treatment result is kept for its ResultAck (1.4+), from when it
/// was first kept. An older one is given up, checked as one is kept and
/// before kept results are sent again.
pub const MAX_KEPT_RESULT_AGE: Duration = Duration::from_secs(600);

/// The longest heartbeat interval the probe takes from a Welcome. The
/// interval also sets how long the healer may stay silent
/// ([`IDLE_HEARTBEATS`] of them), so it is bounded here, not by the peer
/// that check is about.
pub const MAX_HEARTBEAT: Duration = Duration::from_secs(60);

/// The heartbeat interval for a Welcome's `heartbeat_seconds`: at least
/// one second, at most [`MAX_HEARTBEAT`].
fn heartbeat(seconds: u32) -> Duration {
    Duration::from_secs(u64::from(seconds.max(1))).min(MAX_HEARTBEAT)
}

/// How many messages the healer may send in a minute, over all sessions. A
/// healer sends a Welcome, an answer to each heartbeat, an ack for each
/// batch and the steps it signs: far fewer. Past it the session ends and the
/// reconnect waits the longest backoff, as after a refusal, so a peer that
/// holds the link (without the signing key) can't keep the service decoding
/// and refusing what it sends.
pub const MAX_HEALER_MESSAGES_PER_MINUTE: u32 = 1000;

/// Counts the healer's messages in fixed one-minute windows of monotonic
/// time (see [`MAX_HEALER_MESSAGES_PER_MINUTE`]).
struct Inbound {
    window: tokio::time::Instant,
    count: u32,
}

impl Inbound {
    fn new() -> Self {
        Inbound {
            window: tokio::time::Instant::now(),
            count: 0,
        }
    }

    /// Counts one message at `now`: false once there are too many.
    fn counted(&mut self, now: tokio::time::Instant) -> bool {
        if now.duration_since(self.window) >= Duration::from_secs(60) {
            self.window = now;
            self.count = 0;
        }
        self.count += 1;
        self.count <= MAX_HEALER_MESSAGES_PER_MINUTE
    }
}

/// Refuses a plaintext link (no TLS) to a healer that is not on loopback: a
/// 127.0.0.0/8 or `::1` address, or a name whose every address is one of
/// those (resolved with the system resolver).
pub(crate) fn check_plaintext(addr: &str) -> Result<(), String> {
    plaintext_target(addr, system_resolve).map(|_| ())
}

/// The address to dial for a plaintext healer: a loopback IP as given, or the
/// loopback address a name resolves to (every address it resolves to must be
/// loopback). An error for anything else.
pub(crate) fn plaintext_target(
    addr: &str,
    resolve: impl Fn(&str) -> Vec<IpAddr>,
) -> Result<String, String> {
    let refuse = |why: String| {
        Err(format!(
            "plaintext is allowed only to a loopback healer, not {addr:?} ({why}): use TLS"
        ))
    };
    let Some((host, port)) = addr.rsplit_once(':') else {
        return refuse("no port".into());
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if ip.is_loopback() {
            Ok(addr.to_string())
        } else {
            refuse("not loopback".into())
        };
    }
    let ips = resolve(host);
    match ips.first() {
        None => refuse("doesn't resolve".into()),
        Some(_) if !ips.iter().all(IpAddr::is_loopback) => refuse(format!("resolves to {ips:?}")),
        Some(IpAddr::V6(ip)) => Ok(format!("[{ip}]:{port}")),
        Some(ip) => Ok(format!("{ip}:{port}")),
    }
}

fn system_resolve(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    (host, 0)
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// Whether a Welcome's session id belongs to the connection whose Hello
/// carried `nonce`: it starts with the nonce's hex and a ".".
pub(crate) fn own_session(session: &str, nonce: &[u8]) -> bool {
    nonce.len() == 16 && session.starts_with(&format!("{}.", hex::encode(nonce)))
}

pub(crate) struct LinkConfig {
    pub addr: String,
    pub patient: String,
    pub probe_version: String,
    pub probe_kind: String,
    pub max_buffer: usize,
    pub flush_every: Duration,
    pub min_backoff: Duration,
    pub max_backoff: Duration,
    pub max_session_age: Duration,
    pub session_grace: Duration,
    pub max_pending: usize,
    pub tls: Option<Tls>,
    pub remedies: Vec<pb::RemedyDescriptor>,
}

/// The link's state, as [`crate::Probe::status`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// "disconnected", "connecting" or "ready".
    pub state: String,
    pub session: String,
    pub buffered: usize,
    pub dropped: u64,
    pub sent: u64,
    /// Batches waiting for an acknowledgement.
    pub pending: usize,
}

pub(crate) struct Link {
    cfg: LinkConfig,
    exec: Arc<Executor>,
    st: Mutex<State>,
    /// One permit for each treatment step running ([`MAX_TREATMENTS`]).
    slots: Arc<tokio::sync::Semaphore>,
    /// Steps refused for want of a slot, for sampling their log line.
    busy: AtomicU64,
    /// The healer's messages, counted across sessions: a peer that ends
    /// each session before the limit starts the next one with no new
    /// budget.
    inbound: Mutex<Inbound>,
    /// Treatment results kept for the healer's ResultAck (1.4+), across
    /// sessions.
    kept: Arc<Kept>,
}

/// Buffered signals, oldest first, as encoded, so memory is bounded by
/// their encoded size (decoded, compact data can take many times more).
/// Past its bound the signal dropped is the oldest of the fingerprint with
/// the most signals buffered, within the kind and source with the most (the
/// oldest among equals): one noisy incident, say an error a remote client
/// can trigger at will, can't push out the signals of other incidents, and
/// one whose subject varies (a client's input in it) pushes out only
/// signals of its own kind and source.
#[derive(Default)]
struct Buffer {
    /// Each signal's fingerprint, kind and source (see [`source_of`]), and
    /// encoding.
    signals: VecDeque<(String, String, Vec<u8>)>,
    /// How many signals of each fingerprint are buffered.
    counts: HashMap<String, usize>,
    /// How many of each kind and source.
    sources: HashMap<String, usize>,
}

/// A signal's kind and source, as one key.
fn source_of(s: &pb::Signal) -> String {
    format!("{}\0{}", s.r#type, s.source)
}

impl Buffer {
    fn len(&self) -> usize {
        self.signals.len()
    }

    /// The encoded size of the oldest signal.
    fn front_len(&self) -> Option<usize> {
        self.signals.front().map(|(_, _, s)| s.len())
    }

    fn push_back(&mut self, fingerprint: String, source: String, encoded: Vec<u8>) {
        self.count(&fingerprint, &source);
        self.signals.push_back((fingerprint, source, encoded));
    }

    fn push_front(&mut self, fingerprint: String, source: String, encoded: Vec<u8>) {
        self.count(&fingerprint, &source);
        self.signals.push_front((fingerprint, source, encoded));
    }

    fn pop_front(&mut self) -> Option<Vec<u8>> {
        let (fingerprint, source, encoded) = self.signals.pop_front()?;
        self.forget(&fingerprint, &source);
        Some(encoded)
    }

    fn count(&mut self, fingerprint: &str, source: &str) {
        *self.counts.entry(fingerprint.to_string()).or_default() += 1;
        *self.sources.entry(source.to_string()).or_default() += 1;
    }

    fn forget(&mut self, fingerprint: &str, source: &str) {
        for (map, key) in [(&mut self.counts, fingerprint), (&mut self.sources, source)] {
            if let Some(n) = map.get_mut(key) {
                *n -= 1;
                if *n == 0 {
                    map.remove(key);
                }
            }
        }
    }

    /// Drops signals until at most `max` are left (see [`Buffer`]); returns
    /// how many it dropped.
    fn trim(&mut self, max: usize) -> u64 {
        let mut dropped = 0;
        while self.signals.len() > max {
            let most = self.sources.values().copied().max().unwrap_or(0);
            let source = self
                .signals
                .iter()
                .find(|(_, s, _)| self.sources.get(s) == Some(&most))
                .map(|(_, s, _)| s.clone())
                .unwrap_or_default();
            let top = self
                .signals
                .iter()
                .filter(|(_, s, _)| *s == source)
                .filter_map(|(f, _, _)| self.counts.get(f).copied())
                .max()
                .unwrap_or(0);
            let at = self
                .signals
                .iter()
                .position(|(f, s, _)| *s == source && self.counts.get(f) == Some(&top))
                .unwrap_or(0);
            if let Some((fingerprint, source, _)) = self.signals.remove(at) {
                self.forget(&fingerprint, &source);
            }
            dropped += 1;
        }
        dropped
    }
}

struct State {
    buf: Buffer,
    dropped: u64,
    status: &'static str,
    session: String,
    sent: u64,
    acks: bool,
    next_batch: u64,
    pending: BTreeMap<u64, Pending>,
    resend: BTreeSet<u64>,
    /// After a reconnect: the oldest pending batch, sent alone, and the
    /// batches that were pending behind it, sent (into `resend`) once the
    /// healer acknowledges it. See [`Link::resend_pending`].
    awaiting: Option<u64>,
    held: Vec<u64>,
}

/// A batch awaiting its ack, kept encoded (see `State::buf`), and how many
/// times it has been sent.
struct Pending {
    encoded: Vec<u8>,
    signals: usize,
    dropped: u64,
    sends: u32,
    /// Sent and not yet answered: the first ack after a send answers it and
    /// is not counted as the healer's message (see [`Link::ack`]).
    asked: bool,
}

impl Pending {
    /// The batch, decoded to be sent.
    fn batch(&self) -> pb::SignalBatch {
        pb::SignalBatch::decode(self.encoded.as_slice()).unwrap_or_default()
    }
}

/// The session's treatment results waiting to go out. However the session
/// ends (an error, or the link task aborted), the results still here are
/// handed on (see [`Leftover`]), and later sends fail at once.
struct Results {
    rx: mpsc::Receiver<pb::TreatmentResult>,
    /// The result being sent: out of `rx`, not yet in the stream's queue.
    /// Held here, not in a local, so a session cut during its send (its
    /// deadline, or the link task aborted) hands it on too.
    sending: Option<pb::TreatmentResult>,
    left: Arc<Leftover>,
}

impl Results {
    /// `kept` is the store of results kept for a ResultAck, when this
    /// session's healer sends them (1.4+).
    fn new(
        rx: mpsc::Receiver<pb::TreatmentResult>,
        exec: Arc<Executor>,
        kept: Option<Arc<Kept>>,
    ) -> Self {
        Results {
            rx,
            sending: None,
            left: Arc::new(Leftover {
                exec,
                kept,
                held: Mutex::new(Held::default()),
            }),
        }
    }

    /// The session is lost: the receiver is closed first, so a step still
    /// waiting for the executor sees its session gone and is refused, never
    /// run; then the result being sent (its send failed, or was cut off) and
    /// every result still queued are left over.
    fn lose(&mut self) {
        self.rx.close();
        let mut held = self.left.lock();
        held.results.extend(self.sending.take());
        while let Ok(res) = self.rx.try_recv() {
            held.results.push(res);
        }
    }
}

impl Drop for Results {
    fn drop(&mut self) {
        self.lose();
        // A send that already had its slot may still land: the receiver is
        // drained once more when the last step is done.
        let (_, closed) = mpsc::channel(1);
        self.left.lock().rx = Some(std::mem::replace(&mut self.rx, closed));
    }
}

/// The results a lost session left over. The session and each of its steps
/// still running hold it, and the last to let go hands them all on at once.
/// With a healer that acknowledges results (1.4+) they are kept (see
/// [`Kept`]) and sent on the next session, a step that finished meanwhile
/// included. Otherwise they go to the executor as undelivered in one call
/// (rolled back newest first), which the link does not wait for: so a step
/// that was running when the session ended is rolled back before the older
/// ones queued behind it, not after.
struct Leftover {
    exec: Arc<Executor>,
    kept: Option<Arc<Kept>>,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    results: Vec<pb::TreatmentResult>,
    rx: Option<mpsc::Receiver<pb::TreatmentResult>>,
}

impl Leftover {
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A step's result, sent to the session's results unless they are
    /// closed: then it is left over.
    async fn deliver(&self, rtx: &mpsc::Sender<pb::TreatmentResult>, res: pb::TreatmentResult) {
        if let Err(mpsc::error::SendError(res)) = rtx.send(res).await {
            self.lock().results.push(res);
        }
    }
}

impl Drop for Leftover {
    fn drop(&mut self) {
        let held = self.held.get_mut().unwrap_or_else(|p| p.into_inner());
        let mut left = std::mem::take(&mut held.results);
        if let Some(rx) = held.rx.as_mut() {
            while let Ok(res) = rx.try_recv() {
                left.push(res);
            }
        }
        if let Some(kept) = &self.kept {
            if !left.is_empty() {
                kept.keep_all(left, true);
            }
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !left.is_empty() {
            let exec = self.exec.clone();
            rt.spawn(async move { exec.undelivered_all(left).await });
        }
    }
}

/// The most sent results kept until the healer confirms them.
const MAX_UNCONFIRMED: usize = 64;

/// Treatment results sent on this session that the healer may not have read
/// yet, with a healer that doesn't acknowledge results (before 1.4; with one
/// that does they are kept instead, see [`Kept`]). A send only puts a result
/// in the stream's queue; but the healer reads the stream in order
/// and answers every heartbeat, so its n-th heartbeat answer means it has
/// read everything sent before the n-th heartbeat. A result is kept with the
/// number of the next heartbeat, and forgotten once that many answers came.
/// Whatever is left when the session ends is logged as possibly undelivered
/// (it may have arrived, so it is not rolled back).
struct Unconfirmed {
    patient: String,
    beats_sent: u64,
    answers: u64,
    results: VecDeque<(u64, pb::TreatmentResult)>,
}

impl Unconfirmed {
    fn new(patient: &str) -> Self {
        Unconfirmed {
            patient: patient.to_string(),
            beats_sent: 0,
            answers: 0,
            results: VecDeque::new(),
        }
    }

    fn sent(&mut self, res: pb::TreatmentResult) {
        if res.outcome == pb::Outcome::Rejected as i32 {
            return;
        }
        self.results.push_back((self.beats_sent + 1, res));
        while self.results.len() > MAX_UNCONFIRMED {
            self.results.pop_front();
        }
    }

    fn beat(&mut self) {
        self.beats_sent += 1;
    }

    fn answered(&mut self) {
        self.answers += 1;
        while self
            .results
            .front()
            .is_some_and(|(mark, _)| *mark <= self.answers)
        {
            self.results.pop_front();
        }
    }
}

impl Drop for Unconfirmed {
    fn drop(&mut self) {
        for (_, r) in self.results.drain(..) {
            let outcome = pb::Outcome::try_from(r.outcome).unwrap_or(pb::Outcome::Unspecified);
            tracing::warn!(treatment = %crate::logged(&r.treatment_id), step = r.step_index, ?outcome, undo_ref = %r.undo_ref,
                patient = %self.patient, "heals: treatment result may not have reached the healer");
        }
    }
}

/// A treatment result kept for its ResultAck.
struct KeptResult {
    result: pb::TreatmentResult,
    /// When it was first kept.
    at: tokio::time::Instant,
    /// Not yet sent on the current session: it was left over by an earlier
    /// one, and the session loop sends it ([`Link::send_kept`]).
    due: bool,
}

/// Treatment results kept until the healer acknowledges them (protocol
/// 1.4+), across sessions, oldest first, one for each (treatment_id,
/// step_index): a second result for a pair already kept (a replay refused) is
/// sent but not kept, so it can't take the first one's place. At most
/// [`MAX_KEPT_RESULTS`], none older than [`MAX_KEPT_RESULT_AGE`]; past either
/// bound the oldest is given up and logged. In memory only, like batches.
struct Kept {
    patient: String,
    results: Mutex<VecDeque<KeptResult>>,
    /// Wakes the session loop when results left over by an earlier session
    /// are kept, so they go out on this one, not only after a reconnect.
    fresh: tokio::sync::Notify,
}

impl Kept {
    fn new(patient: &str) -> Self {
        Kept {
            patient: patient.to_string(),
            results: Mutex::new(VecDeque::new()),
            fresh: tokio::sync::Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<KeptResult>> {
        self.results.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keeps `results` (see [`Kept`]); `due` when they are still to be sent
    /// on the current session, which is then woken.
    fn keep_all(&self, results: Vec<pb::TreatmentResult>, due: bool) {
        self.keep_at(results, due, tokio::time::Instant::now());
        if due {
            self.fresh.notify_one();
        }
    }

    fn keep(&self, result: pb::TreatmentResult) {
        self.keep_all(vec![result], false);
    }

    fn keep_at(&self, results: Vec<pb::TreatmentResult>, due: bool, now: tokio::time::Instant) {
        let gone = {
            let mut kept = self.lock();
            for result in results {
                let same = |k: &KeptResult| {
                    k.result.treatment_id == result.treatment_id
                        && k.result.step_index == result.step_index
                };
                if !kept.iter().any(same) {
                    kept.push_back(KeptResult {
                        result,
                        at: now,
                        due,
                    });
                }
            }
            bound(&mut kept, now)
        };
        self.gave_up(gone);
    }

    /// Forgets the result a ResultAck names: whether one was kept.
    fn ack(&self, treatment_id: &str, step_index: u32) -> bool {
        let mut kept = self.lock();
        let before = kept.len();
        kept.retain(|k| {
            !(k.result.treatment_id == treatment_id && k.result.step_index == step_index)
        });
        kept.len() < before
    }

    /// The kept results to send now, oldest first: every one (after a
    /// reconnect) or those still due on this session. The bounds are applied
    /// first, and none is due afterwards.
    fn to_send(&self, all: bool, now: tokio::time::Instant) -> Vec<pb::TreatmentResult> {
        let (send, gone) = {
            let mut kept = self.lock();
            let gone = bound(&mut kept, now);
            let send = kept
                .iter_mut()
                .filter(|k| all || k.due)
                .map(|k| {
                    k.due = false;
                    k.result.clone()
                })
                .collect();
            (send, gone)
        };
        self.gave_up(gone);
        send
    }

    /// Gives up every kept result: a healer that doesn't acknowledge them
    /// (before 1.4) doesn't take one sent on a later session either.
    fn give_up_all(&self) {
        let gone: Vec<_> = self.lock().drain(..).map(|k| k.result).collect();
        self.gave_up(gone);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }

    /// Logs results given up. Never called with a lock held: the
    /// application's log subscriber may report signals.
    fn gave_up(&self, gone: Vec<pb::TreatmentResult>) {
        for r in gone {
            let outcome = pb::Outcome::try_from(r.outcome).unwrap_or(pb::Outcome::Unspecified);
            tracing::warn!(treatment = %crate::logged(&r.treatment_id), step = r.step_index, ?outcome, undo_ref = %r.undo_ref,
                patient = %self.patient, "heals: treatment result given up: the healer never acknowledged it");
        }
    }
}

/// Applies [`Kept`]'s bounds at `now`: drops the oldest results past
/// [`MAX_KEPT_RESULT_AGE`] or [`MAX_KEPT_RESULTS`], and returns them.
fn bound(kept: &mut VecDeque<KeptResult>, now: tokio::time::Instant) -> Vec<pb::TreatmentResult> {
    let mut gone = Vec::new();
    while let Some(front) = kept.front() {
        if kept.len() <= MAX_KEPT_RESULTS && now.duration_since(front.at) <= MAX_KEPT_RESULT_AGE {
            break;
        }
        gone.extend(kept.pop_front().map(|k| k.result));
    }
    gone
}

/// The sockets of one session's channel, kept so the session can drop its
/// connection when it ends ([`Cut`]). Without that the HTTP/2 connection
/// task closes it gracefully, flushing its GOAWAY with no deadline, so a
/// healer that stopped reading would keep the task, its socket and what it
/// still holds in memory, one more each session.
#[derive(Clone, Default)]
struct Sockets(Arc<Mutex<Vec<std::net::TcpStream>>>);

impl Sockets {
    /// Dials `addr` (TCP, no delay), keeping a handle to the socket.
    async fn connect(&self, addr: &str) -> std::io::Result<TcpStream> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let std = tcp.into_std()?;
        let kept = std.try_clone()?;
        self.0.lock().unwrap_or_else(|p| p.into_inner()).push(kept);
        TcpStream::from_std(std)
    }
}

/// Shuts down every socket of its [`Sockets`] when dropped: a write still
/// waiting on one (a GOAWAY to a healer that stopped reading) then fails,
/// and the connection task ends and closes it.
struct Cut(Sockets);

impl Drop for Cut {
    fn drop(&mut self) {
        let mut sockets = self.0.0.lock().unwrap_or_else(|p| p.into_inner());
        for s in sockets.drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

enum Down {
    Refused,
    /// The session reached its age ([`MAX_SESSION_AGE`]).
    Aged,
    /// The healer sent more than [`MAX_HEALER_MESSAGES_PER_MINUTE`].
    Flooded,
    Lost(String),
}

type Tx = mpsc::Sender<pb::ProbeMessage>;

fn msg(body: probe_message::Body) -> pb::ProbeMessage {
    pb::ProbeMessage { body: Some(body) }
}

impl Link {
    pub(crate) fn new(cfg: LinkConfig, exec: Arc<Executor>) -> Self {
        Link {
            kept: Arc::new(Kept::new(&cfg.patient)),
            cfg,
            exec,
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_TREATMENTS)),
            busy: AtomicU64::new(0),
            inbound: Mutex::new(Inbound::new()),
            st: Mutex::new(State {
                buf: Buffer::default(),
                dropped: 0,
                status: "disconnected",
                session: String::new(),
                sent: 0,
                acks: false,
                next_batch: 1,
                pending: BTreeMap::new(),
                resend: BTreeSet::new(),
                awaiting: None,
                held: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Buffers a signal; when the buffer is full, the oldest signal of the
    /// fingerprint with the most buffered, within the kind and source with
    /// the most, is dropped (see [`Buffer`]). A signal
    /// over [`MAX_SIGNAL_BYTES`] is dropped and counted here, not kept until
    /// the healer is reachable.
    pub(crate) fn enqueue(&self, s: pb::Signal) {
        let encoded = s.encode_to_vec();
        let mut st = self.lock();
        if encoded.len() > MAX_SIGNAL_BYTES {
            st.dropped += 1;
            return;
        }
        let source = source_of(&s);
        st.buf.push_back(s.fingerprint, source, encoded);
        st.dropped += st.buf.trim(self.cfg.max_buffer);
    }

    /// Counts a signal dropped as over [`MAX_SIGNAL_BYTES`] before it was
    /// encoded.
    pub(crate) fn oversized(&self) {
        self.lock().dropped += 1;
    }

    pub(crate) fn status(&self) -> Status {
        let st = self.lock();
        Status {
            state: st.status.to_string(),
            session: st.session.clone(),
            buffered: st.buf.len(),
            dropped: st.dropped,
            sent: st.sent,
            pending: st.pending.len(),
        }
    }

    fn set_status(&self, status: &'static str, session: &str) {
        let mut st = self.lock();
        st.status = status;
        st.session = session.to_string();
    }

    /// Connects and keeps reconnecting, with backoff and jitter, until the
    /// task is aborted.
    pub(crate) async fn run(self: Arc<Self>) {
        let mut backoff = self.cfg.min_backoff;
        loop {
            let mut ready = None;
            let down = self.session(&mut ready).await;
            self.set_status("disconnected", "");
            // A session that stayed up after its Welcome for at least the
            // longest backoff starts the backoff over: otherwise, after a few
            // disconnects in the life of the process, each one would cost
            // the maximum. One that ends sooner doesn't, so a healer that
            // keeps ending sessions soon after Welcome gets reconnects (each
            // a TLS handshake and a resend) at most once per max_backoff,
            // not twice a second.
            // One that ended at its age held as long as a session may.
            if matches!(down, Down::Aged)
                || ready
                    .is_some_and(|at: tokio::time::Instant| at.elapsed() >= self.cfg.max_backoff)
            {
                backoff = self.cfg.min_backoff;
            }
            let wait = match &down {
                Down::Refused => self.cfg.max_backoff,
                Down::Aged => {
                    tracing::debug!(patient = %self.cfg.patient, "heals: session reached its age; reconnecting");
                    backoff
                }
                Down::Flooded => {
                    tracing::warn!(patient = %self.cfg.patient, max = MAX_HEALER_MESSAGES_PER_MINUTE,
                        "heals: the healer sent too many messages in a minute; reconnecting after the longest backoff");
                    self.cfg.max_backoff
                }
                Down::Lost(e) => {
                    tracing::debug!(patient = %self.cfg.patient, error = %crate::logged(e), "heals: healer link down");
                    backoff
                }
            };
            let jitter = rand::random_range(0..=wait.as_millis() as u64 / 4 + 1);
            tokio::time::sleep(wait + Duration::from_millis(jitter)).await;
            backoff = (backoff * 2).min(self.cfg.max_backoff);
        }
    }

    /// A channel whose sockets are dialled through `sockets` (see
    /// [`Sockets`]).
    async fn channel(&self, sockets: &Sockets) -> Result<Channel, String> {
        let Some(tls) = &self.cfg.tls else {
            // A name is resolved here, once, and the link dials the loopback
            // address it gave, never the name again.
            let addr = self.cfg.addr.clone();
            let target =
                tokio::task::spawn_blocking(move || plaintext_target(&addr, system_resolve))
                    .await
                    .map_err(|e| e.to_string())??;
            let ep =
                Endpoint::from_shared(format!("http://{target}")).map_err(|e| e.to_string())?;
            let sockets = sockets.clone();
            let connector = tower::service_fn(move |_: http::Uri| {
                let (sockets, target) = (sockets.clone(), target.clone());
                async move {
                    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, sockets.connect(&target))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "connect took too long",
                            )
                        })??;
                    Ok::<_, std::io::Error>(TokioIo::new(tcp))
                }
            });
            return ep
                .connect_with_connector(connector)
                .await
                .map_err(|e| format!("{e:?}"));
        };
        // The connector below does TLS with the heals profile. tonic is given
        // an http:// endpoint so it never applies its own TLS handling (which
        // depends on its features, unified across the whole application),
        // while requests still carry the https origin.
        let origin: http::Uri = format!("https://{}", self.cfg.addr)
            .parse()
            .map_err(|e: http::uri::InvalidUri| e.to_string())?;
        let ep = Endpoint::from_shared(format!("http://{}", self.cfg.addr))
            .map_err(|e| e.to_string())?
            .origin(origin);
        let config = tls.config.clone();
        let addr = self.cfg.addr.clone();
        let host = tls
            .server_name
            .clone()
            .unwrap_or_else(|| host_of(&self.cfg.addr));
        let sockets = sockets.clone();
        let connector = tower::service_fn(move |_: http::Uri| {
            let (config, addr, host) = (config.clone(), addr.clone(), host.clone());
            let sockets = sockets.clone();
            async move {
                let name = ServerName::try_from(host)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let connect = async {
                    let tcp = sockets.connect(&addr).await?;
                    tokio_rustls::TlsConnector::from(config)
                        .connect(name, tcp)
                        .await
                };
                let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect)
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "connect and TLS took too long",
                        )
                    })??;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        });
        ep.connect_with_connector(connector)
            .await
            .map_err(|e| format!("{e:?}"))
    }

    /// One session; `ready` is set to when its Welcome came.
    async fn session(self: &Arc<Self>, ready: &mut Option<tokio::time::Instant>) -> Down {
        self.set_status("connecting", "");
        // Declared first, so dropped last: however the session ends, its
        // sockets are shut down (see Sockets).
        let sockets = Sockets::default();
        let _cut = Cut(sockets.clone());
        let channel = match self.channel(&sockets).await {
            Ok(c) => c,
            Err(e) => return Down::Lost(e),
        };
        let (tx, rx) = mpsc::channel::<pb::ProbeMessage>(OUTBOUND);
        let nonce: [u8; 16] = rand::random();
        let hello = pb::Hello {
            probe_nonce: nonce.to_vec(),
            patient: self.cfg.patient.clone(),
            probe_kind: self.cfg.probe_kind.clone(),
            probe_version: self.cfg.probe_version.clone(),
            protocol_version: PROTOCOL_VERSION.to_string(),
            remedies: self.cfg.remedies.clone(),
            ..Default::default()
        };
        if let Err(e) = send(&tx, msg(probe_message::Body::Hello(hello))).await {
            return Down::Lost(e);
        }
        let opened = tokio::time::timeout(WELCOME_TIMEOUT, async {
            let mut inbound = ProbeLinkClient::new(channel)
                .max_decoding_message_size(MAX_RECV_BYTES)
                .connect(ReceiverStream::new(rx))
                .await?
                .into_inner();
            let first = inbound.message().await;
            Ok::<_, tonic::Status>((inbound, first))
        })
        .await;
        let (mut inbound, first) = match opened {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Down::Lost(e.to_string()),
            Err(_) => return Down::Lost(format!("no Welcome within {WELCOME_TIMEOUT:?}")),
        };
        let welcome = match first {
            Ok(Some(pb::HealerMessage {
                body: Some(healer_message::Body::Welcome(w)),
            })) => w,
            Ok(Some(pb::HealerMessage {
                body: Some(healer_message::Body::Refusal(r)),
            })) => {
                tracing::warn!(patient = %self.cfg.patient, reason = %crate::logged(&r.reason), detail = %crate::logged(&r.detail), "heals: healer refused this probe");
                return Down::Refused;
            }
            Ok(other) => return Down::Lost(format!("expected Welcome, got {other:?}")),
            Err(e) => return Down::Lost(e.to_string()),
        };
        if !own_session(&welcome.session_id, &nonce) {
            tracing::warn!(patient = %self.cfg.patient, session = %crate::logged(&welcome.session_id), "heals: Welcome isn't for this connection; reconnecting");
            return Down::Lost("welcome for another connection".into());
        }
        self.set_status("ready", &welcome.session_id);
        *ready = Some(tokio::time::Instant::now());
        // Treatments are admitted only for this session (protocol 1.3).
        let session = welcome.session_id.clone();
        self.lock().acks = acknowledges(&welcome.protocol_version);
        // Results are kept for an ack only for a healer that sends them.
        let keeps = acknowledges_results(&welcome.protocol_version);
        // The age plus the grace bounds everything from here, a resend or a
        // flush that the peer drags out send by send included: the loop's
        // own checks run only between them.
        let deadline = tokio::time::Instant::now()
            + self
                .cfg
                .max_session_age
                .saturating_add(self.cfg.session_grace);
        let served = self.serve(&tx, &mut inbound, &welcome, &session, keeps);
        match tokio::time::timeout_at(deadline, served).await {
            Ok(down) => down,
            Err(_) => {
                tracing::warn!(patient = %self.cfg.patient, "heals: session past its age with steps still in flight; ending it");
                Down::Aged
            }
        }
    }

    /// The session from its Welcome on, until it ends. `keeps` when the
    /// healer acknowledges results (1.4+): the kept ones go first, before any
    /// batch; with an older healer they are given up.
    async fn serve(
        self: &Arc<Self>,
        tx: &Tx,
        inbound: &mut tonic::Streaming<pb::HealerMessage>,
        welcome: &pb::Welcome,
        session: &str,
        keeps: bool,
    ) -> Down {
        if !keeps {
            self.kept.give_up_all();
        } else if let Err(e) = self.send_kept(tx, true).await {
            return Down::Lost(e);
        }
        if let Err(e) = self.resend_pending(tx).await {
            return Down::Lost(e);
        }
        let max_batch = if welcome.max_batch_size == 0 {
            500
        } else {
            welcome.max_batch_size as usize
        };
        let hb = heartbeat(welcome.heartbeat_seconds);
        let mut flush = tokio::time::interval_at(
            tokio::time::Instant::now() + self.cfg.flush_every,
            self.cfg.flush_every,
        );
        // A flush that took longer than the interval isn't followed by a
        // burst of them.
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + hb, hb);
        // The healer answers every heartbeat: silence for IDLE_HEARTBEATS
        // intervals means a peer that is gone (or a path that drops packets),
        // and the session ends instead of reporting ready while signals pile
        // up unacknowledged.
        let idle = hb * IDLE_HEARTBEATS;
        let silence = tokio::time::sleep(idle);
        tokio::pin!(silence);
        // Results go out through this loop: one writer for the stream.
        let (results_tx, rx) = mpsc::channel::<pb::TreatmentResult>(8);
        let kept = keeps.then(|| self.kept.clone());
        let mut results = Results::new(rx, self.exec.clone(), kept.clone());
        let mut unconfirmed = Unconfirmed::new(&self.cfg.patient);
        // The session's age, less up to a tenth (see MAX_SESSION_AGE).
        let age = self.cfg.max_session_age;
        let jitter = rand::random_range(0..=age.as_millis() as u64 / 10);
        let aged = tokio::time::sleep(age.saturating_sub(Duration::from_millis(jitter)));
        tokio::pin!(aged);
        let mut old = false;
        // Pending batches to send again, one per turn, each charged as it
        // goes; and the signals the current flush may still send.
        let mut due: BTreeSet<u64> = BTreeSet::new();
        let mut flushing: Option<usize> = None;

        loop {
            // Past its age, the session ends once nothing of it is in
            // flight: no step running (each holds `results.left`), no result
            // waiting to go out, none sent and not yet confirmed. Ending
            // sooner would hand a step's result on as undelivered.
            if old
                && Arc::strong_count(&results.left) == 1
                && results.rx.is_empty()
                && unconfirmed.results.is_empty()
            {
                return Down::Aged;
            }
            // Results first, so nothing else can hold them back.
            tokio::select! {
                biased;
                Some(res) = results.rx.recv() => {
                    if let Err(e) = send_result(tx, &mut results, res, &mut unconfirmed, kept.as_deref()).await {
                        return Down::Lost(e);
                    }
                }
                // Results an earlier session left over, kept meanwhile.
                () = self.kept.fresh.notified(), if keeps => {
                    if let Err(e) = self.send_kept(tx, false).await {
                        return Down::Lost(e);
                    }
                }
                // Before the silence check: messages that came while the
                // loop sent are read first, so a long send isn't silence.
                m = inbound.message() => match m.inspect(|_| silence.as_mut().reset(tokio::time::Instant::now() + idle)) {
                    Ok(Some(pb::HealerMessage { body: Some(healer_message::Body::BatchAck(a)) })) => {
                        let (released, answered) = self.ack(&a);
                        if !answered && !self.inbound_counted() {
                            return Down::Flooded;
                        }
                        if released {
                            due.extend(self.retries());
                        }
                    }
                    // An ack for a kept result answers a send of it, and is
                    // not counted as the healer's message; any other is.
                    Ok(Some(pb::HealerMessage { body: Some(healer_message::Body::ResultAck(a)) })) => {
                        if !self.kept.ack(&a.treatment_id, a.step_index) && !self.inbound_counted() {
                            return Down::Flooded;
                        }
                    }
                    Ok(Some(_)) if !self.inbound_counted() => return Down::Flooded,
                    Ok(Some(pb::HealerMessage { body: Some(body) })) => match body {
                        healer_message::Body::Heartbeat(_) => unconfirmed.answered(),
                        healer_message::Body::Treatment(req) => {
                            let env = req.envelope.unwrap_or_default();
                            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                                let n = self.busy.fetch_add(1, Ordering::Relaxed) + 1;
                                if n == 1 || n.is_multiple_of(100) {
                                    tracing::warn!(patient = %self.cfg.patient, max = MAX_TREATMENTS, refused = n, "heals: treatment refused: too many in flight");
                                }
                                let busy = pb::TreatmentResult {
                                    session_id: session.to_string(),
                                    ..crate::treat::rejected(&env, None, crate::admission::Reason::RateLimited)
                                };
                                if let Some(kept) = &kept {
                                    kept.keep(busy.clone());
                                }
                                if let Err(e) = send(tx, msg(probe_message::Body::TreatmentResult(busy))).await {
                                    return Down::Lost(e);
                                }
                                continue;
                            };
                            let (exec, patient, session, rtx, left) = (self.exec.clone(), self.cfg.patient.clone(), session.to_string(), results_tx.clone(), results.left.clone());
                            // When the session ends its receiver is closed, so
                            // this send fails at once instead of waiting, and a
                            // step still queued then is refused, not run. The
                            // slot is held until the result is queued (or
                            // handled as undelivered), so results waiting to
                            // go out are bounded too.
                            tokio::spawn(async move {
                                let res = exec.handle(&patient, &session, &env, || !rtx.is_closed()).await;
                                // The session the step arrived on (1.4).
                                let res = pb::TreatmentResult { session_id: session, ..res };
                                left.deliver(&rtx, res).await;
                                drop(permit);
                            });
                        }
                        _ => {}
                    },
                    Ok(Some(_)) => {}
                    Ok(None) => return Down::Lost("healer closed the stream".into()),
                    Err(e) => return Down::Lost(e.to_string()),
                },
                () = &mut silence => return Down::Lost(format!("nothing from the healer for {idle:?}")),
                () = &mut aged, if !old => old = true,
                _ = beat.tick() => {
                    let at = Some(std::time::SystemTime::now().into());
                    if let Err(e) = send(tx, msg(probe_message::Body::Heartbeat(pb::Heartbeat { at }))).await {
                        return Down::Lost(e);
                    }
                    unconfirmed.beat();
                    due.extend(self.retries());
                    // Left-over results not sent yet, should a wake-up have
                    // been missed.
                    if keeps && let Err(e) = self.send_kept(tx, false).await {
                        return Down::Lost(e);
                    }
                }
                _ = flush.tick() => {
                    let mut budget = self.lock().buf.len();
                    match self.flush_one(tx, max_batch, &mut budget).await {
                        Ok(more) => flushing = more.then_some(budget),
                        Err(e) => return Down::Lost(e),
                    }
                }
                // One batch per turn, last: results, the healer's messages
                // and heartbeats go between the batches of a long backlog.
                () = std::future::ready(()), if !due.is_empty() || flushing.is_some() => {
                    let sent = match (due.pop_first(), flushing.as_mut()) {
                        (Some(id), _) => self.send_retry(tx, id).await,
                        (None, Some(budget)) => match self.flush_one(tx, max_batch, budget).await {
                            Ok(more) => {
                                if !more {
                                    flushing = None;
                                }
                                Ok(())
                            }
                            Err(e) => Err(e),
                        },
                        (None, None) => Ok(()),
                    };
                    if let Err(e) = sent {
                        return Down::Lost(e);
                    }
                }
            }
        }
    }

    /// Sends kept results, oldest first, unchanged: every one (`all`, right
    /// after a Welcome) or those left over since (see [`Kept::to_send`]).
    /// One acknowledged meanwhile is still sent; the healer acknowledges it
    /// again.
    async fn send_kept(&self, tx: &Tx, all: bool) -> Result<(), String> {
        for res in self.kept.to_send(all, tokio::time::Instant::now()) {
            send(tx, msg(probe_message::Body::TreatmentResult(res))).await?;
        }
        Ok(())
    }

    /// Counts one message from the healer: false once there are too many
    /// in this minute, whichever sessions they came on.
    fn inbound_counted(&self) -> bool {
        self.inbound
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .counted(tokio::time::Instant::now())
    }

    /// Sends the signals buffered when it starts, and no more: signals
    /// reported meanwhile wait for the next flush, so a steady flood can't
    /// keep the loop from results, heartbeats and retries. While max_pending
    /// batches wait for an ack it sends none: the signals wait in the
    /// buffer, where a flood drops its own (see [`Buffer`]), instead of
    /// pushing the oldest pending batch out, whatever incident it holds.
    /// The session loop sends it a batch per turn ([`Link::flush_one`]).
    #[cfg(test)]
    async fn flush(&self, tx: &Tx, max_batch: usize) -> Result<(), String> {
        let mut budget = self.lock().buf.len();
        while self.flush_one(tx, max_batch, &mut budget).await? {}
        Ok(())
    }

    /// One batch of a flush: at most `budget` signals (the buffer's length
    /// when the flush started), less those it took. Whether the flush has
    /// more to send.
    async fn flush_one(
        &self,
        tx: &Tx,
        max_batch: usize,
        budget: &mut usize,
    ) -> Result<bool, String> {
        let (signals, dropped) = {
            let mut st = self.lock();
            if st.acks && st.pending.len() >= self.cfg.max_pending {
                return Ok(false);
            }
            let before = st.buf.len();
            let signals = take(&mut st, max_batch.min(*budget));
            *budget -= before - st.buf.len();
            (signals, std::mem::take(&mut st.dropped))
        };
        if signals.is_empty() && dropped == 0 {
            return Ok(false);
        }
        let count = signals.len() as u64;
        let mut batch = pb::SignalBatch {
            signals,
            dropped,
            batch_id: 0,
        };
        let (kept, gone) = self.keep(&mut batch);
        if let Some(gone) = gone {
            self.gave_up(gone, "heals: no ack for batch; signals dropped");
        }
        if let Err(back) = send_back(tx, msg(probe_message::Body::Signals(batch))).await {
            let (e, back) = *back;
            if let (false, Some(probe_message::Body::Signals(batch))) = (kept, back.body) {
                self.put_back(batch);
            }
            return Err(e);
        }
        self.lock().sent += count;
        Ok(*budget > 0)
    }

    fn put_back(&self, batch: pb::SignalBatch) {
        let mut st = self.lock();
        for s in batch.signals.into_iter().rev() {
            let encoded = s.encode_to_vec();
            let source = source_of(&s);
            st.buf.push_front(s.fingerprint, source, encoded);
        }
        st.dropped += batch.dropped;
        st.dropped += st.buf.trim(self.cfg.max_buffer);
    }

    /// Gives the batch an id and holds it until acknowledged, when the healer
    /// acknowledges. Past max_pending the oldest is given up: returned, for
    /// the caller to log once the lock is released.
    fn keep(&self, batch: &mut pb::SignalBatch) -> (bool, Option<Gone>) {
        let mut st = self.lock();
        // A batch that only reports dropped signals is sent once, without an
        // id, and not kept: keeping it would push out the next oldest batch,
        // whose drop would make another such batch, and so on without end.
        if !st.acks || batch.signals.is_empty() {
            return (false, None);
        }
        batch.batch_id = st.next_batch;
        st.next_batch += 1;
        st.pending.insert(
            batch.batch_id,
            Pending {
                encoded: batch.encode_to_vec(),
                signals: batch.signals.len(),
                dropped: batch.dropped,
                sends: 1,
                asked: true,
            },
        );
        let mut given_up = None;
        if st.pending.len() > self.cfg.max_pending
            && let Some((oldest, gone)) = st.pending.pop_first()
        {
            st.resend.remove(&oldest);
            if st.awaiting == Some(oldest) {
                release(&mut st);
            }
            st.dropped += gone.signals as u64 + gone.dropped;
            given_up = Some(Gone {
                batch: oldest,
                signals: gone.signals,
                sends: gone.sends,
            });
        }
        (true, given_up)
    }

    /// Logs a batch given up. Never called with the state lock held: the
    /// application's log subscriber may report signals, and enqueue takes
    /// that lock (it is not reentrant).
    fn gave_up(&self, g: Gone, what: &'static str) {
        tracing::warn!(patient = %self.cfg.patient, batch = g.batch, sends = g.sends, signals = g.signals, "{what}");
    }

    /// Takes a BatchAck: whether it released the batches held behind the
    /// oldest after a reconnect (they are then in `resend`, for the caller
    /// to send), and whether it answers a send of a pending batch, the first
    /// ack since that send. The probe's sends bound how many of those come,
    /// so they are not counted as the healer's messages: a flood of signals
    /// must not end an honest healer's session.
    fn ack(&self, a: &pb::BatchAck) -> (bool, bool) {
        let mut st = self.lock();
        let Some(p) = st.pending.get_mut(&a.batch_id) else {
            return (false, false);
        };
        let answered = std::mem::take(&mut p.asked);
        if a.retry {
            st.resend.insert(a.batch_id);
            (false, answered)
        } else {
            st.pending.remove(&a.batch_id);
            st.resend.remove(&a.batch_id);
            if st.awaiting == Some(a.batch_id) {
                release(&mut st);
                return (true, answered);
            }
            (false, answered)
        }
    }

    /// After Welcome the oldest pending batch goes again, alone; the ones
    /// pending behind it are sent once the healer acknowledges it (see
    /// [`Link::ack`]). A healer that ends the stream on a batch it can't take
    /// does so on the oldest it hasn't acknowledged, so a reconnect costs it
    /// one batch, not the backlog, and the batches behind are neither sent
    /// nor charged until it has taken that one. Every send is charged, so no
    /// batch goes more than [`MAX_BATCH_SENDS`] times. A healer that no
    /// longer acknowledges gets every batch once, without ids. Each is
    /// decoded only as it is sent (see [`Link::send_pending`]).
    async fn resend_pending(&self, tx: &Tx) -> Result<(), String> {
        let mut gone = Vec::new();
        let (ids, unacked): (Vec<u64>, Vec<Pending>) = {
            let mut st = self.lock();
            st.resend.clear();
            st.awaiting = None;
            st.held.clear();
            if st.acks {
                let mut ids: Vec<u64> = st.pending.keys().copied().collect();
                // The oldest that may still be sent; one sent
                // MAX_BATCH_SENDS times is given up on the way.
                while let Some(&oldest) = ids.first() {
                    ids.remove(0);
                    if charge(&mut st, oldest, &mut gone) {
                        st.awaiting = Some(oldest);
                        st.held = ids;
                        break;
                    }
                }
                (st.awaiting.into_iter().collect(), Vec::new())
            } else {
                let unacked = std::mem::take(&mut st.pending).into_values().collect();
                (Vec::new(), unacked)
            }
        };
        for g in gone {
            self.gave_up(g, "heals: batch never acknowledged; signals dropped");
        }
        self.send_pending(tx, ids).await?;
        for p in unacked {
            let batch = pb::SignalBatch {
                batch_id: 0,
                ..p.batch()
            };
            send(tx, msg(probe_message::Body::Signals(batch))).await?;
        }
        Ok(())
    }

    /// The batches to send again now (a retry ack's, at a heartbeat, or
    /// those released by an ack): the session loop sends them one per turn
    /// ([`Link::send_retry`]).
    fn retries(&self) -> BTreeSet<u64> {
        std::mem::take(&mut self.lock().resend)
    }

    /// Sends the pending batch `id` again, charged as it goes.
    async fn send_retry(&self, tx: &Tx, id: u64) -> Result<(), String> {
        let mut gone = Vec::new();
        let ok = charge(&mut self.lock(), id, &mut gone);
        for g in gone {
            self.gave_up(g, "heals: batch never acknowledged; signals dropped");
        }
        if ok {
            self.send_pending(tx, vec![id]).await?;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn resend_retries(&self, tx: &Tx) -> Result<(), String> {
        for id in self.retries() {
            self.send_retry(tx, id).await?;
        }
        Ok(())
    }

    /// Sends the pending batches `ids`, in order, each decoded just before
    /// it goes: decoded, compact data can take many times its encoded size,
    /// so the backlog is never decoded at once. One acknowledged or given up
    /// meanwhile is skipped.
    async fn send_pending(&self, tx: &Tx, ids: Vec<u64>) -> Result<(), String> {
        for id in ids {
            let batch = self.lock().pending.get(&id).map(Pending::batch);
            if let Some(b) = batch {
                send(tx, msg(probe_message::Body::Signals(b))).await?;
            }
        }
        Ok(())
    }
}

/// A batch given up, for the log line written after the lock is released.
struct Gone {
    batch: u64,
    signals: usize,
    sends: u32,
}

/// Charges the pending batch `id` one more send: true if it is to be sent,
/// false when it is gone or has been sent [`MAX_BATCH_SENDS`] times: then it
/// is given up, its signals are reported as dropped, and it is added to
/// `gone` for the log.
/// Sends the batches held behind the one a reconnect sent first (see
/// [`Link::resend_pending`]): into `resend`, each to be charged as it goes.
fn release(st: &mut State) {
    st.awaiting = None;
    for id in std::mem::take(&mut st.held) {
        if st.pending.contains_key(&id) {
            st.resend.insert(id);
        }
    }
}

fn charge(st: &mut State, id: u64, gone: &mut Vec<Gone>) -> bool {
    let Some(p) = st.pending.get_mut(&id) else {
        return false;
    };
    if p.sends < MAX_BATCH_SENDS {
        p.sends += 1;
        p.asked = true;
        return true;
    }
    let Some(given) = st.pending.remove(&id) else {
        return false;
    };
    st.resend.remove(&id);
    if st.awaiting == Some(id) {
        release(st);
    }
    st.dropped += given.signals as u64 + given.dropped;
    gone.push(Gone {
        batch: id,
        signals: given.signals,
        sends: given.sends,
    });
    false
}

/// Sends one message to the healer; one that can't go out within
/// [`SEND_TIMEOUT`] is an error, so a stalled stream ends the session.
/// Sends a treatment result taken from `results`. While it is being sent
/// it is held in `results.sending`, so a session cut off meanwhile (its
/// deadline, or the link task aborted) hands it on with the rest; one that
/// can't be sent loses the session's results. With a healer that
/// acknowledges results it is kept in `kept` first, until its ack;
/// otherwise, once sent, it waits in `unconfirmed`.
async fn send_result(
    tx: &Tx,
    results: &mut Results,
    res: pb::TreatmentResult,
    unconfirmed: &mut Unconfirmed,
    kept: Option<&Kept>,
) -> Result<(), String> {
    let m = msg(probe_message::Body::TreatmentResult(res.clone()));
    if let Some(kept) = kept {
        kept.keep(res.clone());
    }
    results.sending = Some(res);
    // Not in the stream's queue: it never reached the healer.
    if let Err(e) = send(tx, m).await {
        results.lose();
        return Err(e);
    }
    if let Some(res) = results.sending.take()
        && kept.is_none()
    {
        unconfirmed.sent(res);
    }
    Ok(())
}

async fn send(tx: &Tx, m: pb::ProbeMessage) -> Result<(), String> {
    send_within(tx, m, SEND_TIMEOUT).await
}

async fn send_within(tx: &Tx, m: pb::ProbeMessage, wait: Duration) -> Result<(), String> {
    send_back_within(tx, m, wait).await.map_err(|back| back.0)
}

/// Why a message couldn't go out, and the message.
type Back = Box<(String, pb::ProbeMessage)>;

/// [`send`], handing the message back when it can't go out.
async fn send_back(tx: &Tx, m: pb::ProbeMessage) -> Result<(), Back> {
    send_back_within(tx, m, SEND_TIMEOUT).await
}

async fn send_back_within(tx: &Tx, m: pb::ProbeMessage, wait: Duration) -> Result<(), Back> {
    use mpsc::error::SendTimeoutError;
    match tx.send_timeout(m, wait).await {
        Ok(()) => Ok(()),
        Err(SendTimeoutError::Closed(m)) => Err(Box::new(("stream closed".into(), m))),
        Err(SendTimeoutError::Timeout(m)) => {
            Err(Box::new((format!("send stalled for {wait:?}"), m)))
        }
    }
}

/// Room kept in a batch for its own fields (dropped, batch_id) and the
/// ProbeMessage around it, each a tag, a length or a varint of at most 10
/// bytes.
const BATCH_FRAMING: usize = 32;

/// The next batch, decoded: at most `max_batch` signals and
/// [`MAX_BATCH_BYTES`] as sent, framing included (each signal's tag and
/// length, and [`BATCH_FRAMING`]). A signal over [`MAX_SIGNAL_BYTES`] (or one
/// that doesn't decode) is dropped and counted.
fn take(st: &mut State, max_batch: usize) -> Vec<pb::Signal> {
    let mut batch = Vec::new();
    let mut size = BATCH_FRAMING;
    while batch.len() < max_batch {
        let Some(n) = st.buf.front_len() else {
            break;
        };
        let framed = 1 + prost::encoding::encoded_len_varint(n as u64) + n;
        if !batch.is_empty() && n <= MAX_SIGNAL_BYTES && size + framed > MAX_BATCH_BYTES {
            break;
        }
        let Some(bytes) = st.buf.pop_front() else {
            break;
        };
        match pb::Signal::decode(bytes.as_slice()) {
            Ok(s) if n <= MAX_SIGNAL_BYTES => {
                batch.push(s);
                size += framed;
            }
            _ => st.dropped += 1,
        }
    }
    batch
}

/// A healer that announces a compatible version in Welcome acknowledges
/// batches (1.2+; 1.1 healers leave it empty).
fn acknowledges(version: &str) -> bool {
    let major = PROTOCOL_VERSION.split('.').next().unwrap_or("1");
    !version.is_empty() && version.starts_with(&format!("{major}."))
}

/// A healer that announces 1.4 or later (same major) in Welcome acknowledges
/// treatment results (ResultAck), and takes one sent again on a later
/// session.
fn acknowledges_results(version: &str) -> bool {
    let number = |s: Option<&str>| s.and_then(|n| n.trim().parse::<u32>().ok());
    let mut parts = version.split('.');
    match (number(parts.next()), number(parts.next())) {
        (Some(major), Some(minor)) => acknowledges(version) && (major, minor) >= (1, 4),
        _ => false,
    }
}

/// The host part of "host:port" (IPv6 in brackets).
fn host_of(addr: &str) -> String {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_id_belongs_to_the_connection_whose_nonce_it_starts_with() {
        let nonce: Vec<u8> = (0..16).collect();
        let prefix = hex::encode(&nonce);
        assert!(own_session(&format!("{prefix}.abc"), &nonce));
        assert!(!own_session(&format!("{prefix}abc"), &nonce));
        assert!(!own_session(&format!("{}.abc", "00".repeat(16)), &nonce));
        assert!(!own_session("s-1", &nonce));
        assert!(!own_session(&format!("{prefix}.abc"), &nonce[..8]));
    }

    #[test]
    fn plaintext_only_to_loopback_after_resolving() {
        let to = |ips: &'static [&'static str]| {
            move |_: &str| {
                ips.iter()
                    .map(|ip| ip.parse().unwrap())
                    .collect::<Vec<IpAddr>>()
            }
        };
        assert_eq!(
            plaintext_target("127.0.0.2:1", to(&["10.0.0.1"])).unwrap(),
            "127.0.0.2:1"
        );
        assert_eq!(
            plaintext_target("[::1]:7443", to(&[])).unwrap(),
            "[::1]:7443"
        );
        assert_eq!(
            plaintext_target("healer.test:7443", to(&["127.0.0.1"])).unwrap(),
            "127.0.0.1:7443"
        );
        assert_eq!(
            plaintext_target("healer.test:7443", to(&["::1"])).unwrap(),
            "[::1]:7443"
        );
        for (addr, ips) in [
            ("10.0.0.1:1", &[][..]),
            ("localhost:7443", &["10.0.0.1"][..]),
            ("healer.test:1", &["127.0.0.1", "10.0.0.1"][..]),
            ("healer.test:1", &[][..]),
            ("noport", &[][..]),
        ] {
            assert!(plaintext_target(addr, to(ips)).is_err(), "{addr} {ips:?}");
        }
    }

    fn signal_of(fingerprint: &str) -> pb::Signal {
        pb::Signal {
            fingerprint: fingerprint.into(),
            ..signal()
        }
    }

    /// A full buffer drops from the incident with the most signals, so a
    /// flood of one can't push out another; among equals, the oldest goes.
    #[test]
    fn a_flood_of_one_fingerprint_keeps_the_others() {
        let l = link(10);
        l.enqueue(signal_of("critical"));
        for _ in 0..30 {
            l.enqueue(signal_of("noisy"));
        }
        let st = l.lock();
        assert_eq!((st.buf.len(), st.dropped), (10, 21));
        assert_eq!(st.buf.counts.get("critical"), Some(&1));
        drop(st);

        let l = link(3);
        for f in ["a", "b", "c", "d"] {
            l.enqueue(signal_of(f));
        }
        let st = l.lock();
        assert_eq!(st.buf.counts.get("a"), None, "the oldest goes first");
        assert_eq!(st.buf.len(), 3);
    }

    /// A flood whose subject varies (each signal its own fingerprint) drops
    /// signals of its own kind and source, not other incidents waiting.
    #[test]
    fn a_flood_with_varying_subjects_keeps_other_sources() {
        let l = link(10);
        let sig = |fp: &str, kind: &str, source: &str| pb::Signal {
            fingerprint: fp.into(),
            r#type: kind.into(),
            source: source.into(),
            ..Default::default()
        };
        l.enqueue(sig("critical", "heals.signal.crash", "payments"));
        l.enqueue(sig("other", "heals.signal.error", "orders"));
        l.enqueue(sig("same-source", "heals.signal.error", "api"));
        for i in 0..100 {
            l.enqueue(sig(&format!("noise-{i}"), "heals.signal.crash", "api"));
        }
        let mut st = l.lock();
        assert_eq!((st.buf.len(), st.dropped), (10, 93));
        for kept in ["critical", "other", "same-source", "noise-99"] {
            assert_eq!(st.buf.counts.get(kept), Some(&1), "{kept}");
        }
        while st.buf.pop_front().is_some() {}
        assert!(st.buf.counts.is_empty() && st.buf.sources.is_empty());
    }

    #[test]
    fn batches_are_bounded_in_bytes() {
        let big = |n: usize| pb::Signal {
            id: "x".into(),
            source: "a".repeat(n),
            ..Default::default()
        };
        let mut st = State {
            buf: Buffer::default(),
            dropped: 0,
            status: "ready",
            session: String::new(),
            sent: 0,
            acks: false,
            next_batch: 1,
            pending: BTreeMap::new(),
            resend: BTreeSet::new(),
            awaiting: None,
            held: Vec::new(),
        };
        st.buf.push_back(
            String::new(),
            String::new(),
            big(MAX_SIGNAL_BYTES + 1).encode_to_vec(),
        );
        for _ in 0..20 {
            st.buf
                .push_back(String::new(), String::new(), big(60 << 10).encode_to_vec());
        }
        let first = take(&mut st, 500);
        assert_eq!(st.dropped, 1);
        let size: usize = first.iter().map(Message::encoded_len).sum();
        assert!(size <= MAX_BATCH_BYTES && !first.is_empty() && first.len() < 20);
        let rest = take(&mut st, 500);
        assert_eq!(first.len() + rest.len(), 20);
    }

    /// The healer's Welcome can't stretch the heartbeat, and with it the
    /// silence the probe waits out, past MAX_HEARTBEAT.
    #[test]
    fn the_heartbeat_interval_is_bounded() {
        assert_eq!(heartbeat(0), Duration::from_secs(1));
        assert_eq!(heartbeat(15), Duration::from_secs(15));
        assert_eq!(heartbeat(u32::MAX), MAX_HEARTBEAT);
    }

    #[test]
    fn healer_messages_are_bounded_per_minute() {
        let mut inbound = Inbound::new();
        let start = inbound.window;
        for _ in 0..MAX_HEALER_MESSAGES_PER_MINUTE {
            assert!(inbound.counted(start + Duration::from_secs(59)));
        }
        assert!(!inbound.counted(start + Duration::from_secs(59)));
        // A new minute starts the count over.
        assert!(inbound.counted(start + Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn a_stalled_send_is_an_error_not_a_hang() {
        let (tx, rx) = mpsc::channel(1);
        let beat = || msg(probe_message::Body::Heartbeat(pb::Heartbeat::default()));
        send_within(&tx, beat(), Duration::from_millis(50))
            .await
            .unwrap();
        // The channel is full and nothing reads it, as when the healer
        // withholds HTTP/2 window.
        let stalled = tokio::time::timeout(
            Duration::from_secs(5),
            send_within(&tx, beat(), Duration::from_millis(50)),
        )
        .await
        .expect("a stalled send must not hang the session");
        assert!(stalled.unwrap_err().contains("stalled"));
        drop(rx);
        assert_eq!(
            send(&tx, beat()).await.unwrap_err(),
            "stream closed".to_string()
        );
    }

    fn link(max_buffer: usize) -> Arc<Link> {
        let exec = Executor::new(
            Default::default(),
            None,
            Arc::new(Default::default()),
            "p".into(),
            6,
            Duration::from_secs(1),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        Arc::new(Link::new(
            LinkConfig {
                addr: "127.0.0.1:1".into(),
                patient: "p".into(),
                probe_version: "0".into(),
                probe_kind: "sdk-rs".into(),
                max_buffer,
                flush_every: Duration::from_millis(500),
                min_backoff: Duration::from_millis(500),
                max_backoff: Duration::from_secs(30),
                max_session_age: MAX_SESSION_AGE,
                session_grace: MAX_SESSION_AGE / 10,
                max_pending: 64,
                tls: None,
                remedies: Vec::new(),
            },
            Arc::new(exec),
        ))
    }

    fn signal() -> pb::Signal {
        pb::Signal {
            id: crate::new_id(),
            ..Default::default()
        }
    }

    /// While signals keep coming, one flush still ends: it sends only what
    /// was buffered when it started, so the loop gets back to results.
    #[tokio::test]
    async fn a_flush_ends_while_signals_keep_coming() {
        let l = link(10_000);
        for _ in 0..30 {
            l.enqueue(signal());
        }
        // Room for one message, so the flood runs while the flush sends.
        let (tx, mut rx) = mpsc::channel(1);
        let flood = l.clone();
        let reader = tokio::spawn(async move {
            let mut batches = 0;
            while rx.recv().await.is_some() {
                batches += 1;
                // Each batch sent, 10 more signals arrive.
                for _ in 0..10 {
                    flood.enqueue(signal());
                }
            }
            batches
        });
        tokio::time::timeout(Duration::from_secs(5), l.flush(&tx, 10))
            .await
            .expect("a flush never ended under a flood of signals")
            .unwrap();
        drop(tx);
        assert_eq!(reader.await.unwrap(), 3);
        assert_eq!(l.status().buffered, 30);
    }

    /// A batch the healer never acknowledges is sent MAX_BATCH_SENDS times in
    /// all, then given up and counted as dropped.
    #[tokio::test]
    async fn a_batch_is_sent_a_bounded_number_of_times() {
        let l = link(100);
        l.lock().acks = true;
        l.enqueue(signal());
        let (tx, mut rx) = mpsc::channel(64);
        l.flush(&tx, 10).await.unwrap();
        assert!(rx.try_recv().is_ok());
        let mut sends = 1;
        for _ in 0..10 {
            l.resend_pending(&tx).await.unwrap();
            l.lock().resend.insert(1);
            l.resend_retries(&tx).await.unwrap();
            while rx.try_recv().is_ok() {
                sends += 1;
            }
        }
        assert_eq!(sends, MAX_BATCH_SENDS);
        let st = l.status();
        assert_eq!((st.pending, st.dropped), (0, 1));
    }

    /// When a result can't be sent, the results channel is closed before
    /// anything is handed on: steps waiting for the executor then see their
    /// session gone (and are refused) instead of running.
    #[tokio::test]
    async fn a_lost_session_closes_its_results_first() {
        let l = link(10);
        let (rtx, rx) = mpsc::channel(8);
        let mut results = Results::new(rx, l.exec.clone(), None);
        rtx.send(pb::TreatmentResult::default()).await.unwrap();
        assert!(!rtx.is_closed());
        results.sending = Some(pb::TreatmentResult::default());
        results.lose();
        assert!(
            rtx.is_closed(),
            "a waiting step would still see its session live"
        );
        assert!(results.rx.try_recv().is_err());
    }

    /// A step still running when its session is lost is handed on with the
    /// results queued before it, in one call: the newest is rolled back
    /// first, so the older step's effect doesn't come back.
    #[tokio::test]
    async fn a_step_running_when_the_session_is_lost_is_rolled_back_first() {
        let (restored, mut rolled) = mpsc::unbounded_channel();
        let (exec, state) = crate::treat::tests::setter(restored);
        let exec = Arc::new(exec);
        let a = crate::treat::tests::set(&exec, 1).await;
        let b = crate::treat::tests::set(&exec, 2).await;
        let (rtx, rx) = mpsc::channel(8);
        let mut results = Results::new(rx, exec.clone(), None);
        // A's result is queued; B is still running, and holds the executor.
        rtx.send(a).await.unwrap();
        let running = results.left.clone();
        let b_runs = crate::treat::tests::hold(&exec).await;
        results.lose();
        drop(results);
        // Whatever was handed on meanwhile waits for the executor.
        tokio::task::yield_now().await;
        assert!(rolled.try_recv().is_err());
        // B finishes after its session is gone.
        drop(b_runs);
        running.deliver(&rtx, b).await;
        drop(running);
        let first = tokio::time::timeout(Duration::from_secs(5), rolled.recv()).await;
        let second = tokio::time::timeout(Duration::from_secs(5), rolled.recv()).await;
        assert_eq!((first.unwrap(), second.unwrap()), (Some(1), Some(0)));
        assert_eq!(state.load(Ordering::SeqCst), 0, "A's effect came back");
    }

    /// A result whose send had its slot before the session was lost, and
    /// lands only after the drain, is still handed on.
    #[tokio::test]
    async fn a_result_landing_after_the_drain_is_still_handed_on() {
        let (restored, mut rolled) = mpsc::unbounded_channel();
        let (exec, _state) = crate::treat::tests::setter(restored);
        let exec = Arc::new(exec);
        let a = crate::treat::tests::set(&exec, 1).await;
        let (rtx, rx) = mpsc::channel(8);
        let mut results = Results::new(rx, exec.clone(), None);
        let running = results.left.clone();
        let permit = rtx.reserve().await.unwrap();
        results.lose();
        drop(results);
        permit.send(a);
        drop(running);
        let undone = tokio::time::timeout(Duration::from_secs(5), rolled.recv()).await;
        assert_eq!(undone.unwrap(), Some(0), "a landed result was lost");
    }

    /// A result whose send is cut off (the session's deadline, or the link
    /// task aborted) is handed on as undelivered with the rest, and its step
    /// rolled back; it isn't lost with the send.
    #[tokio::test]
    async fn a_result_cut_off_while_sent_is_handed_on() {
        let (restored, mut rolled) = mpsc::unbounded_channel();
        let (exec, _state) = crate::treat::tests::setter(restored);
        let exec = Arc::new(exec);
        let a = crate::treat::tests::set(&exec, 1).await;
        let (_rtx, rx) = mpsc::channel(8);
        let mut results = Results::new(rx, exec.clone(), None);
        let mut unconfirmed = Unconfirmed::new("p");
        // A stalled stream: the send waits for room.
        let (tx, _stream) = mpsc::channel(1);
        tx.send(pb::ProbeMessage::default()).await.unwrap();
        let sending = send_result(&tx, &mut results, a, &mut unconfirmed, None);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), sending)
                .await
                .is_err()
        );
        drop(results);
        let undone = tokio::time::timeout(Duration::from_secs(5), rolled.recv()).await;
        assert_eq!(undone.unwrap(), Some(0), "the result being sent was lost");
        assert!(unconfirmed.results.is_empty());
    }

    /// A session's end shuts its sockets down: a write that waits on a
    /// peer that stopped reading (the connection task's GOAWAY) fails then,
    /// instead of keeping the task and the socket.
    #[tokio::test]
    async fn the_end_of_a_session_drops_its_sockets() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let sockets = Sockets::default();
        let cut = Cut(sockets.clone());
        let mut client = sockets.connect(&addr).await.unwrap();
        // The peer never reads: fill the buffers until a write waits.
        let (_peer, _) = listener.accept().await.unwrap();
        let chunk = vec![0u8; 64 << 10];
        while tokio::time::timeout(Duration::from_millis(200), client.write(&chunk))
            .await
            .is_ok()
        {}
        let waiting = tokio::spawn(async move { client.write_all(&chunk).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        drop(cut);
        let ended = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        assert!(
            ended.expect("the write still waits").unwrap().is_err(),
            "the write went through"
        );
    }

    /// A sent result is forgotten once the healer has answered a heartbeat
    /// sent after it; one still unconfirmed when the session ends is logged.
    #[test]
    fn results_unconfirmed_when_the_session_ends_are_logged() {
        let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _log =
            tracing::subscriber::set_default(crate::treat::tests::Warnings(warnings.clone()));
        let applied = || pb::TreatmentResult {
            outcome: pb::Outcome::Applied as i32,
            undo_ref: "u".into(),
            ..Default::default()
        };
        let mut u = Unconfirmed::new("p");
        u.beat();
        u.sent(applied()); // before heartbeat 2
        u.answered(); // the answer to heartbeat 1: not proof
        assert_eq!(u.results.len(), 1);
        u.beat();
        u.answered();
        assert!(u.results.is_empty());
        u.sent(applied());
        u.sent(pb::TreatmentResult {
            outcome: pb::Outcome::Rejected as i32,
            ..Default::default()
        });
        drop(u);
        assert_eq!(warnings.load(Ordering::SeqCst), 1);
    }

    /// Reports a signal on every warning, as a log layer that forwards
    /// warnings to heals would.
    struct Reporting(Arc<Link>);

    impl tracing::Subscriber for Reporting {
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
                self.0.enqueue(signal());
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// While the healer doesn't acknowledge, a flood of one signal fills the
    /// buffer, not pending: another incident's batch still waits for its ack
    /// after any number of flushes, and the buffered signals go once an ack
    /// makes room.
    #[tokio::test]
    async fn a_flood_cant_push_a_batch_out_of_pending() {
        let l = link(10);
        l.lock().acks = true;
        let (tx, mut rx) = mpsc::channel(1024);
        l.enqueue(signal_of("critical"));
        l.flush(&tx, 500).await.unwrap();
        for _ in 0..200 {
            l.enqueue(signal_of("noisy"));
            l.flush(&tx, 500).await.unwrap();
            while rx.try_recv().is_ok() {}
        }
        {
            let st = l.lock();
            assert!(st.pending.contains_key(&1), "batch 1 was given up");
            assert_eq!((st.pending.len(), st.buf.len()), (64, 10));
        }
        l.ack(&pb::BatchAck {
            batch_id: 1,
            ..Default::default()
        });
        l.flush(&tx, 500).await.unwrap();
        let st = l.lock();
        assert_eq!((st.pending.len(), st.buf.len()), (64, 0));
    }

    /// A batch given up is logged after the link's lock is released: a log
    /// subscriber that reports signals doesn't deadlock the link.
    #[test]
    fn giving_up_a_batch_logs_outside_the_lock() {
        let (done_tx, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let l = link(100);
            l.lock().acks = true;
            let _log = tracing::subscriber::set_default(Reporting(l.clone()));
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (tx, mut rx) = mpsc::channel(1024);
                // Up to max_pending (64), then the buffer holds them.
                for _ in 0..=64 {
                    l.enqueue(signal());
                    l.flush(&tx, 10).await.unwrap();
                }
                // Past MAX_BATCH_SENDS: given up too.
                for _ in 0..MAX_BATCH_SENDS {
                    let ids: Vec<u64> = l.lock().pending.keys().copied().collect();
                    l.lock().resend.extend(ids);
                    l.resend_retries(&tx).await.unwrap();
                    while rx.try_recv().is_ok() {}
                }
            });
            let _ = done_tx.send(());
        });
        done.recv_timeout(Duration::from_secs(10))
            .expect("the link deadlocked logging under its lock");
    }

    /// After a reconnect only the oldest pending batch is charged a send:
    /// the ones behind a batch the healer can't take are not given up with
    /// it.
    /// Only the first ack after each send of a pending batch answers it
    /// (and is not counted as the healer's message); a repeat, or an ack for
    /// a batch not pending, is.
    #[tokio::test]
    async fn only_the_first_ack_after_a_send_answers_it() {
        let l = link(100);
        l.lock().acks = true;
        l.enqueue(signal());
        let (tx, _rx) = mpsc::channel(64);
        l.flush(&tx, 1).await.unwrap();
        let retry = pb::BatchAck {
            batch_id: 1,
            retry: true,
            ..Default::default()
        };
        assert!(l.ack(&retry).1, "the first ack after the send");
        assert!(!l.ack(&retry).1, "a repeat");
        l.resend_retries(&tx).await.unwrap();
        let ack = pb::BatchAck {
            batch_id: 1,
            ..Default::default()
        };
        assert!(l.ack(&ack).1, "the first ack after the resend");
        assert!(!l.ack(&ack).1, "an ack for a batch not pending");
    }

    #[tokio::test]
    async fn a_reconnect_charges_only_the_oldest_pending_batch() {
        let l = link(100);
        l.lock().acks = true;
        l.enqueue(signal());
        l.enqueue(signal());
        let (tx, mut rx) = mpsc::channel(64);
        l.flush(&tx, 1).await.unwrap();
        assert_eq!(l.status().pending, 2);
        for _ in 0..MAX_BATCH_SENDS {
            l.resend_pending(&tx).await.unwrap();
            while rx.try_recv().is_ok() {}
        }
        let st = l.status();
        assert_eq!((st.pending, st.dropped), (1, 1), "{st:?}");
        assert!(l.lock().pending.contains_key(&2));
    }

    /// After a reconnect only the oldest pending batch goes, and the ones
    /// behind it once the healer acknowledges it; each send is charged, so
    /// a healer that keeps ending sessions gets no batch more than
    /// MAX_BATCH_SENDS times.
    #[tokio::test]
    async fn a_reconnect_sends_the_backlog_only_after_the_oldest_is_taken() {
        let l = link(100);
        l.lock().acks = true;
        for _ in 0..3 {
            l.enqueue(signal());
        }
        let (tx, mut rx) = mpsc::channel(64);
        l.flush(&tx, 1).await.unwrap();
        while rx.try_recv().is_ok() {}
        let ids = |rx: &mut mpsc::Receiver<pb::ProbeMessage>| {
            let mut ids = Vec::new();
            while let Ok(m) = rx.try_recv() {
                if let Some(probe_message::Body::Signals(b)) = m.body {
                    ids.push(b.batch_id);
                }
            }
            ids
        };
        // The healer ends every session before acknowledging anything.
        for _ in 0..3 {
            l.resend_pending(&tx).await.unwrap();
            assert_eq!(ids(&mut rx), vec![1]);
        }
        assert_eq!(l.lock().pending[&2].sends, 1);
        // Now it takes batch 1: the rest go, each charged.
        assert!(
            l.ack(&pb::BatchAck {
                batch_id: 1,
                ..Default::default()
            })
            .0
        );
        l.resend_retries(&tx).await.unwrap();
        assert_eq!(ids(&mut rx), vec![2, 3]);
        assert_eq!(l.lock().pending[&2].sends, 2);
        // Ending every session from here, no batch goes more than
        // MAX_BATCH_SENDS times.
        let mut sent = std::collections::HashMap::from([(2, 2), (3, 2)]);
        for _ in 0..20 {
            l.resend_pending(&tx).await.unwrap();
            for id in ids(&mut rx) {
                *sent.entry(id).or_insert(0) += 1;
            }
        }
        assert!(sent.values().all(|&n| n <= MAX_BATCH_SENDS), "{sent:?}");
        let st = l.status();
        assert_eq!((st.pending, st.dropped), (0, 2), "{st:?}");
    }

    /// Buffered and pending signals are held encoded: memory is bounded by
    /// their encoded size, however compact data would expand decoded.
    #[tokio::test]
    async fn signals_are_held_encoded() {
        let l = link(100);
        l.lock().acks = true;
        let compact = pb::Signal {
            id: "x".into(),
            data: Some(crate::json::to_struct(
                serde_json::json!({ "l": vec![true; 10_000] })
                    .as_object()
                    .unwrap(),
            )),
            ..Default::default()
        };
        let size = compact.encoded_len();
        l.enqueue(compact.clone());
        assert_eq!(l.lock().buf.front_len(), Some(size));
        let (tx, mut rx) = mpsc::channel(8);
        l.flush(&tx, 10).await.unwrap();
        let Some(probe_message::Body::Signals(sent)) = rx.recv().await.unwrap().body else {
            panic!("not a batch");
        };
        assert_eq!(sent.signals, vec![compact]);
        let st = l.lock();
        let p = &st.pending[&1];
        assert!(p.encoded.len() <= size + 16);
        assert_eq!(p.batch(), sent);
    }

    /// A full batch stays within MAX_BATCH_BYTES as sent: each signal's tag
    /// and length, the batch's own fields and the ProbeMessage around it
    /// count too.
    #[test]
    fn a_full_batch_is_at_most_max_batch_bytes_as_sent() {
        let l = link(1000);
        let mut s = signal();
        s.subject = "x".repeat(2100 - s.encoded_len() - 3);
        assert_eq!(s.encoded_len(), 2100);
        for _ in 0..600 {
            l.enqueue(s.clone());
        }
        let signals = take(&mut l.lock(), 1000);
        assert!(signals.len() > 400, "{}", signals.len());
        let m = msg(probe_message::Body::Signals(pb::SignalBatch {
            signals,
            dropped: u64::MAX,
            batch_id: u64::MAX,
        }));
        assert!(m.encoded_len() <= MAX_BATCH_BYTES, "{}", m.encoded_len());
    }

    /// A resend decodes each pending batch only as it goes: while the stream
    /// is stalled, the batches behind the one waiting are still held encoded
    /// (one acknowledged meanwhile is not sent).
    #[tokio::test]
    async fn a_resend_decodes_one_batch_at_a_time() {
        let l = link(100);
        l.lock().acks = true;
        for _ in 0..3 {
            l.enqueue(signal());
        }
        let (tx, _sent) = mpsc::channel(8);
        l.flush(&tx, 1).await.unwrap();
        assert_eq!(l.status().pending, 3);
        // The stream is stalled: its one slot is taken.
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(msg(probe_message::Body::Heartbeat(Default::default())))
            .unwrap();
        l.lock().resend.extend([1, 2, 3]);
        let sender = l.clone();
        let resend = async move { sender.resend_retries(&tx).await };
        tokio::pin!(resend);
        // Polled once: it waits to send batch 1.
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut resend)
                .await
                .is_err()
        );
        for id in [2, 3] {
            l.ack(&pb::BatchAck {
                batch_id: id,
                ..Default::default()
            });
        }
        let reader = async {
            let mut ids = Vec::new();
            while let Some(m) = rx.recv().await {
                if let Some(probe_message::Body::Signals(b)) = m.body {
                    ids.push(b.batch_id);
                }
            }
            ids
        };
        let (sent, ids) = tokio::join!(resend, reader);
        sent.unwrap();
        assert_eq!(ids, vec![1]);
    }

    fn result(treatment: &str, step: u32) -> pb::TreatmentResult {
        pb::TreatmentResult {
            treatment_id: treatment.into(),
            step_index: step,
            outcome: pb::Outcome::Applied as i32,
            session_id: "old".into(),
            ..Default::default()
        }
    }

    fn ids(results: &[pb::TreatmentResult]) -> Vec<u32> {
        results.iter().map(|r| r.step_index).collect()
    }

    /// At most MAX_KEPT_RESULTS are kept: past it the oldest is given up.
    #[test]
    fn kept_results_are_bounded_in_number() {
        let kept = Kept::new("p");
        let now = tokio::time::Instant::now();
        let all: Vec<_> = (0..MAX_KEPT_RESULTS as u32 + 3)
            .map(|i| result("t", i))
            .collect();
        kept.keep_at(all, false, now);
        assert_eq!(kept.len(), MAX_KEPT_RESULTS);
        let sent = kept.to_send(true, now);
        assert_eq!(
            ids(&sent),
            (3..MAX_KEPT_RESULTS as u32 + 3).collect::<Vec<_>>()
        );
    }

    /// None is kept past MAX_KEPT_RESULT_AGE from when it was first kept:
    /// checked as one is kept and before they are sent again.
    #[test]
    fn kept_results_are_bounded_in_age() {
        let kept = Kept::new("p");
        let start = tokio::time::Instant::now();
        kept.keep_at(vec![result("t", 0)], false, start);
        kept.keep_at(
            vec![result("t", 1)],
            false,
            start + Duration::from_secs(300),
        );
        // A resend doesn't make a result younger.
        assert_eq!(
            ids(&kept.to_send(true, start + Duration::from_secs(400))),
            [0, 1]
        );
        assert_eq!(
            ids(&kept.to_send(true, start + MAX_KEPT_RESULT_AGE + Duration::from_secs(1))),
            [1]
        );
        kept.keep_at(
            vec![result("t", 2)],
            false,
            start + Duration::from_secs(300) + MAX_KEPT_RESULT_AGE + Duration::from_secs(1),
        );
        assert_eq!(kept.len(), 1, "an old one outlived a new one kept");
    }

    /// A result is kept until its ack; a second result for the same step (a
    /// replay refused) doesn't take its place; only results left over since
    /// are due on the current session.
    #[test]
    fn kept_results_wait_for_their_ack() {
        let kept = Kept::new("p");
        let now = tokio::time::Instant::now();
        kept.keep_at(vec![result("t", 0)], false, now);
        let refused = pb::TreatmentResult {
            outcome: pb::Outcome::Rejected as i32,
            ..result("t", 0)
        };
        kept.keep_at(vec![refused], false, now);
        let sent = kept.to_send(true, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].outcome, pb::Outcome::Applied as i32);
        assert!(kept.to_send(false, now).is_empty(), "nothing is due");
        kept.keep_at(vec![result("t", 1)], true, now);
        assert_eq!(ids(&kept.to_send(false, now)), [1]);
        assert!(
            kept.to_send(false, now).is_empty(),
            "sent once is no longer due"
        );
        assert!(!kept.ack("t", 2) && !kept.ack("u", 0));
        assert!(kept.ack("t", 0));
        assert_eq!(ids(&kept.to_send(true, now)), [1]);
        kept.give_up_all();
        assert_eq!(kept.len(), 0);
    }

    /// With a healer that acknowledges results, a lost session's results
    /// are kept for the next one, due, not handed to the executor (which
    /// would roll an applied step back).
    #[tokio::test]
    async fn a_lost_session_keeps_its_results_for_a_1_4_healer() {
        let (restored, mut rolled) = mpsc::unbounded_channel();
        let (exec, state) = crate::treat::tests::setter(restored);
        let exec = Arc::new(exec);
        let a = crate::treat::tests::set(&exec, 1).await;
        let kept = Arc::new(Kept::new("p"));
        let (rtx, rx) = mpsc::channel(8);
        let results = Results::new(rx, exec.clone(), Some(kept.clone()));
        rtx.send(a.clone()).await.unwrap();
        drop(results);
        tokio::task::yield_now().await;
        assert!(rolled.try_recv().is_err(), "rolled back, not kept");
        assert_eq!(state.load(Ordering::SeqCst), 1);
        let due = kept.to_send(false, tokio::time::Instant::now());
        assert_eq!(due, vec![a]);
    }

    #[test]
    fn helpers() {
        assert!(
            acknowledges("1.2") && acknowledges("1.9") && !acknowledges("") && !acknowledges("2.0")
        );
        assert!(acknowledges_results("1.4") && acknowledges_results("1.10"));
        for v in ["", "1.3", "1.2", "2.0", "2.5", "1", "1.x", "x.4"] {
            assert!(!acknowledges_results(v), "{v}");
        }
        assert_eq!(host_of("healer.internal:7443"), "healer.internal");
        assert_eq!(host_of("[::1]:7443"), "::1");
        assert_eq!(host_of("noport"), "noport");
    }
}
