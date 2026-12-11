//! The probe link: dial out to the healer, Hello, wait for Welcome, then
//! signal batches, heartbeats and treatments over one gRPC stream.
//!
//! Delivery: when the healer acknowledges batches (protocol 1.2, announced
//! in Welcome) each batch carries a batch_id and stays pending until its
//! BatchAck; after a reconnect pending batches are sent again, oldest first;
//! an ack with `retry` sends the batch again at the next heartbeat. Pending
//! batches are bounded: past the limit the oldest is given up and reported
//! as dropped. They live in memory.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};

use crate::pb::{self, healer_message, probe_link_client::ProbeLinkClient, probe_message};
use crate::tls::Tls;
use crate::treat::Executor;

/// The probe protocol version this link speaks.
pub const PROTOCOL_VERSION: &str = "1.3";

/// How many treatment steps may run at once. A request past it is answered
/// REJECTED (rate_limited) without starting any work, so a healer can't make
/// the service start unbounded work.
pub const MAX_TREATMENTS: usize = 4;

/// Refuses a plaintext link (no TLS) to a healer that is not on loopback:
/// 127.0.0.0/8, `::1` or `localhost`.
pub(crate) fn check_plaintext(addr: &str) -> Result<(), String> {
    let host = host_of(addr);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        Ok(())
    } else {
        Err(format!(
            "plaintext is allowed only to a loopback healer, not {addr:?}: use TLS"
        ))
    }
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
}

struct State {
    buf: VecDeque<pb::Signal>,
    dropped: u64,
    status: &'static str,
    session: String,
    sent: u64,
    acks: bool,
    next_batch: u64,
    pending: BTreeMap<u64, pb::SignalBatch>,
    resend: BTreeSet<u64>,
}

enum Down {
    Refused,
    Lost(String),
}

type Tx = mpsc::Sender<pb::ProbeMessage>;

fn msg(body: probe_message::Body) -> pb::ProbeMessage {
    pb::ProbeMessage { body: Some(body) }
}

impl Link {
    pub(crate) fn new(cfg: LinkConfig, exec: Arc<Executor>) -> Self {
        Link {
            cfg,
            exec,
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_TREATMENTS)),
            st: Mutex::new(State {
                buf: VecDeque::new(),
                dropped: 0,
                status: "disconnected",
                session: String::new(),
                sent: 0,
                acks: false,
                next_batch: 1,
                pending: BTreeMap::new(),
                resend: BTreeSet::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Buffers a signal, dropping the oldest when the buffer is full.
    pub(crate) fn enqueue(&self, s: pb::Signal) {
        let mut st = self.lock();
        st.buf.push_back(s);
        while st.buf.len() > self.cfg.max_buffer {
            st.buf.pop_front();
            st.dropped += 1;
        }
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
            let down = self.session().await;
            self.set_status("disconnected", "");
            let wait = match &down {
                Down::Refused => self.cfg.max_backoff,
                Down::Lost(e) => {
                    tracing::debug!(patient = %self.cfg.patient, error = %e, "heals: healer link down");
                    backoff
                }
            };
            let jitter = rand::random_range(0..=wait.as_millis() as u64 / 4 + 1);
            tokio::time::sleep(wait + Duration::from_millis(jitter)).await;
            backoff = (backoff * 2).min(self.cfg.max_backoff);
        }
    }

    async fn channel(&self) -> Result<Channel, String> {
        let Some(tls) = &self.cfg.tls else {
            check_plaintext(&self.cfg.addr)?;
            let ep = Endpoint::from_shared(format!("http://{}", self.cfg.addr))
                .map_err(|e| e.to_string())?;
            return ep.connect().await.map_err(|e| e.to_string());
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
        let connector = tower::service_fn(move |_: http::Uri| {
            let (config, addr, host) = (config.clone(), addr.clone(), host.clone());
            async move {
                let name = ServerName::try_from(host)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let tcp = TcpStream::connect(&addr).await?;
                let stream = tokio_rustls::TlsConnector::from(config)
                    .connect(name, tcp)
                    .await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        });
        ep.connect_with_connector(connector)
            .await
            .map_err(|e| format!("{e:?}"))
    }

    async fn session(self: &Arc<Self>) -> Down {
        self.set_status("connecting", "");
        let channel = match self.channel().await {
            Ok(c) => c,
            Err(e) => return Down::Lost(e),
        };
        let (tx, rx) = mpsc::channel::<pb::ProbeMessage>(64);
        let hello = pb::Hello {
            patient: self.cfg.patient.clone(),
            probe_kind: self.cfg.probe_kind.clone(),
            probe_version: self.cfg.probe_version.clone(),
            protocol_version: PROTOCOL_VERSION.to_string(),
            remedies: self.cfg.remedies.clone(),
            ..Default::default()
        };
        if tx
            .send(msg(probe_message::Body::Hello(hello)))
            .await
            .is_err()
        {
            return Down::Lost("stream closed".into());
        }
        let mut inbound = match ProbeLinkClient::new(channel)
            .connect(ReceiverStream::new(rx))
            .await
        {
            Ok(r) => r.into_inner(),
            Err(e) => return Down::Lost(e.to_string()),
        };
        let welcome = match inbound.message().await {
            Ok(Some(pb::HealerMessage {
                body: Some(healer_message::Body::Welcome(w)),
            })) => w,
            Ok(Some(pb::HealerMessage {
                body: Some(healer_message::Body::Refusal(r)),
            })) => {
                tracing::warn!(patient = %self.cfg.patient, reason = %r.reason, detail = %r.detail, "heals: healer refused this probe");
                return Down::Refused;
            }
            Ok(other) => return Down::Lost(format!("expected Welcome, got {other:?}")),
            Err(e) => return Down::Lost(e.to_string()),
        };
        self.set_status("ready", &welcome.session_id);
        // Treatments are admitted only for this session (protocol 1.3).
        let session = welcome.session_id.clone();
        self.lock().acks = acknowledges(&welcome.protocol_version);
        if let Err(e) = self.resend_pending(&tx).await {
            return Down::Lost(e);
        }
        let max_batch = if welcome.max_batch_size == 0 {
            500
        } else {
            welcome.max_batch_size as usize
        };
        let hb = Duration::from_secs(u64::from(welcome.heartbeat_seconds.max(1)));
        let mut flush = tokio::time::interval_at(
            tokio::time::Instant::now() + self.cfg.flush_every,
            self.cfg.flush_every,
        );
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + hb, hb);
        // Results go out through this loop: one writer for the stream.
        let (results_tx, mut results) = mpsc::channel::<pb::TreatmentResult>(8);

        loop {
            tokio::select! {
                m = inbound.message() => match m {
                    Ok(Some(pb::HealerMessage { body: Some(body) })) => match body {
                        healer_message::Body::BatchAck(a) => self.ack(&a),
                        healer_message::Body::Treatment(req) => {
                            let env = req.envelope.unwrap_or_default();
                            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                                tracing::warn!(patient = %self.cfg.patient, max = MAX_TREATMENTS, "heals: treatment refused: too many in flight");
                                let busy = crate::treat::rejected(&env, None, crate::admission::Reason::RateLimited);
                                if tx.send(msg(probe_message::Body::TreatmentResult(busy))).await.is_err() {
                                    return Down::Lost("stream closed".into());
                                }
                                continue;
                            };
                            let (exec, patient, session, rtx) = (self.exec.clone(), self.cfg.patient.clone(), session.clone(), results_tx.clone());
                            // When the session ends its receiver is dropped, so
                            // this send fails at once instead of waiting.
                            tokio::spawn(async move {
                                let res = exec.handle(&patient, &session, &env).await;
                                let _ = rtx.send(res).await;
                                drop(permit);
                            });
                        }
                        _ => {}
                    },
                    Ok(Some(_)) => {}
                    Ok(None) => return Down::Lost("healer closed the stream".into()),
                    Err(e) => return Down::Lost(e.to_string()),
                },
                Some(res) = results.recv() => {
                    if tx.send(msg(probe_message::Body::TreatmentResult(res))).await.is_err() {
                        return Down::Lost("stream closed".into());
                    }
                }
                _ = beat.tick() => {
                    let at = Some(std::time::SystemTime::now().into());
                    if tx.send(msg(probe_message::Body::Heartbeat(pb::Heartbeat { at }))).await.is_err() {
                        return Down::Lost("stream closed".into());
                    }
                    if let Err(e) = self.resend_retries(&tx).await {
                        return Down::Lost(e);
                    }
                }
                _ = flush.tick() => {
                    if let Err(e) = self.flush(&tx, max_batch).await {
                        return Down::Lost(e);
                    }
                }
            }
        }
    }

    async fn flush(&self, tx: &Tx, max_batch: usize) -> Result<(), String> {
        loop {
            let (signals, dropped) = {
                let mut st = self.lock();
                let n = max_batch.min(st.buf.len());
                let signals: Vec<_> = st.buf.drain(..n).collect();
                (signals, std::mem::take(&mut st.dropped))
            };
            if signals.is_empty() && dropped == 0 {
                return Ok(());
            }
            let count = signals.len() as u64;
            let mut batch = pb::SignalBatch {
                signals,
                dropped,
                batch_id: 0,
            };
            let kept = self.keep(&mut batch);
            if tx
                .send(msg(probe_message::Body::Signals(batch.clone())))
                .await
                .is_err()
            {
                if !kept {
                    self.put_back(batch);
                }
                return Err("stream closed".into());
            }
            self.lock().sent += count;
        }
    }

    fn put_back(&self, batch: pb::SignalBatch) {
        let mut st = self.lock();
        for s in batch.signals.into_iter().rev() {
            st.buf.push_front(s);
        }
        st.dropped += batch.dropped;
        while st.buf.len() > self.cfg.max_buffer {
            st.buf.pop_front();
            st.dropped += 1;
        }
    }

    /// Gives the batch an id and holds it until acknowledged, when the healer
    /// acknowledges. Past max_pending the oldest is given up.
    fn keep(&self, batch: &mut pb::SignalBatch) -> bool {
        let mut st = self.lock();
        // A batch that only reports dropped signals is sent once, without an
        // id, and not kept: keeping it would push out the next oldest batch,
        // whose drop would make another such batch, and so on without end.
        if !st.acks || batch.signals.is_empty() {
            return false;
        }
        batch.batch_id = st.next_batch;
        st.next_batch += 1;
        st.pending.insert(batch.batch_id, batch.clone());
        if st.pending.len() > self.cfg.max_pending
            && let Some((oldest, gone)) = st.pending.pop_first()
        {
            st.resend.remove(&oldest);
            st.dropped += gone.signals.len() as u64 + gone.dropped;
            tracing::warn!(patient = %self.cfg.patient, batch = oldest, "heals: no ack for batch; signals dropped");
        }
        true
    }

    fn ack(&self, a: &pb::BatchAck) {
        let mut st = self.lock();
        if !st.pending.contains_key(&a.batch_id) {
            return;
        }
        if a.retry {
            st.resend.insert(a.batch_id);
        } else {
            st.pending.remove(&a.batch_id);
            st.resend.remove(&a.batch_id);
        }
    }

    /// After Welcome every pending batch goes again; a healer that no longer
    /// acknowledges gets them once, without ids.
    async fn resend_pending(&self, tx: &Tx) -> Result<(), String> {
        let batches: Vec<pb::SignalBatch> = {
            let mut st = self.lock();
            st.resend.clear();
            if st.acks {
                st.pending.values().cloned().collect()
            } else {
                std::mem::take(&mut st.pending)
                    .into_values()
                    .map(|b| pb::SignalBatch { batch_id: 0, ..b })
                    .collect()
            }
        };
        send_all(tx, batches).await
    }

    async fn resend_retries(&self, tx: &Tx) -> Result<(), String> {
        let batches: Vec<pb::SignalBatch> = {
            let mut st = self.lock();
            let ids = std::mem::take(&mut st.resend);
            ids.iter()
                .filter_map(|id| st.pending.get(id).cloned())
                .collect()
        };
        send_all(tx, batches).await
    }
}

async fn send_all(tx: &Tx, batches: Vec<pb::SignalBatch>) -> Result<(), String> {
    for b in batches {
        tx.send(msg(probe_message::Body::Signals(b)))
            .await
            .map_err(|_| "stream closed".to_string())?;
    }
    Ok(())
}

/// A healer that announces a compatible version in Welcome acknowledges
/// batches (1.2+; 1.1 healers leave it empty).
fn acknowledges(version: &str) -> bool {
    let major = PROTOCOL_VERSION.split('.').next().unwrap_or("1");
    !version.is_empty() && version.starts_with(&format!("{major}."))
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
    fn helpers() {
        assert!(
            acknowledges("1.2") && acknowledges("1.9") && !acknowledges("") && !acknowledges("2.0")
        );
        assert_eq!(host_of("healer.internal:7443"), "healer.internal");
        assert_eq!(host_of("[::1]:7443"), "::1");
        assert_eq!(host_of("noport"), "noport");
    }
}
