//! A fake heals healer over real gRPC, for the link tests.
#![allow(dead_code)]

use std::cell::RefCell;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use heals::pb::{self, healer_message, probe_link_server, probe_message};
use ml_dsa::signature::{Keypair, Signer};
use ml_dsa::{MlDsa87, SigningKey};
use prost::Message;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};
use tonic::{Request, Response, Status, Streaming};

/// How the fake healer acknowledges batches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Acks {
    All,
    None,
    RetryOnce,
}

type OutTx = mpsc::Sender<Result<pb::HealerMessage, Status>>;

/// How the fake healer answers Hello.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WelcomeMode {
    /// A Welcome for the probe's own connection.
    Normal,
    /// A Welcome whose session id is for another connection.
    Foreign,
    /// No answer at all.
    Mute,
    /// A proper Welcome, then one message over the probe's receive limit.
    Huge,
    /// A proper Welcome, then one message of 100 KiB.
    Big,
    /// A proper Welcome, then nothing at all: no acks, no heartbeats.
    Silent,
    /// A proper Welcome, then the stream is never read again, so the
    /// probe's sends stall once the HTTP/2 window is full.
    Stall,
    /// A proper Welcome; then each batch is read 300 ms after the one
    /// before (a slow path or intake), and everything else answered as
    /// usual.
    Slow,
}

thread_local! {
    /// The session id of the fake healer's last Welcome: the hex of the
    /// probe's nonce, ".", and the healer's `session` suffix. Each test runs
    /// on one thread (tokio's current-thread test runtime), the fake healer
    /// included, so a step that names no session is signed for this one.
    pub static CURRENT_SESSION: RefCell<String> = const { RefCell::new(String::new()) };
}

#[derive(Clone)]
pub struct FakeHealer {
    pub got: mpsc::UnboundedSender<pb::ProbeMessage>,
    acks: Acks,
    retried: Arc<Mutex<bool>>,
    /// The current session's sender, for pushing treatments.
    pub out: Arc<Mutex<Option<OutTx>>>,
    /// The suffix of the next Welcome's session id, after the hex of the
    /// probe's nonce and a "." (protocol 1.3 binds steps to the session).
    pub session: Arc<Mutex<String>>,
    /// How the next Hello is answered.
    pub welcome: Arc<Mutex<WelcomeMode>>,
    /// The protocol version the Welcome announces ("1.3" by default).
    pub version: Arc<Mutex<String>>,
    /// Whether each treatment result is answered with a ResultAck (1.4).
    pub ack_results: Arc<Mutex<bool>>,
}

type Out = Pin<Box<dyn Stream<Item = Result<pb::HealerMessage, Status>> + Send>>;

#[tonic::async_trait]
impl probe_link_server::ProbeLink for FakeHealer {
    type ConnectStream = Out;

    async fn connect(
        &self,
        req: Request<Streaming<pb::ProbeMessage>>,
    ) -> Result<Response<Out>, Status> {
        let mut inbound = req.into_inner();
        let (tx, rx) = mpsc::channel(64);
        // The reader only holds a weak handle: when the test hangs up (drops
        // `out`), the response stream ends, as with a healer going away.
        let weak = tx.downgrade();
        *self.out.lock().unwrap() = Some(tx);
        let me = self.clone();
        tokio::spawn(async move {
            while let Some(Ok(m)) = inbound.next().await {
                let Some(tx) = weak.upgrade() else { break };
                let _ = me.got.send(m.clone());
                if matches!(m.body, Some(probe_message::Body::Signals(_)))
                    && *me.welcome.lock().unwrap() == WelcomeMode::Slow
                {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                match m.body {
                    Some(probe_message::Body::Hello(hello)) => {
                        let mode = *me.welcome.lock().unwrap();
                        if mode == WelcomeMode::Mute {
                            continue;
                        }
                        let mut sid = format!(
                            "{}.{}",
                            hex::encode(&hello.probe_nonce),
                            me.session.lock().unwrap()
                        );
                        if mode == WelcomeMode::Foreign {
                            sid = format!("{}.stolen", "00".repeat(16));
                        }
                        CURRENT_SESSION.with(|c| *c.borrow_mut() = sid.clone());
                        let w = pb::Welcome {
                            session_id: sid,
                            max_batch_size: 10,
                            heartbeat_seconds: 1,
                            protocol_version: me.version.lock().unwrap().clone(),
                            ..Default::default()
                        };
                        let _ = tx
                            .send(Ok(pb::HealerMessage {
                                body: Some(healer_message::Body::Welcome(w)),
                            }))
                            .await;
                        if mode == WelcomeMode::Stall {
                            // Holds the stream (and its sender) without
                            // reading it, until the probe drops it.
                            let _ = tx.closed().await;
                            break;
                        }
                        if mode == WelcomeMode::Huge || mode == WelcomeMode::Big {
                            let size = if mode == WelcomeMode::Big {
                                100 << 10
                            } else {
                                heals::MAX_RECV_BYTES + 1
                            };
                            let q = pb::Query {
                                query_id: "q".into(),
                                name: "x".repeat(size),
                                ..Default::default()
                            };
                            let _ = tx
                                .send(Ok(pb::HealerMessage {
                                    body: Some(healer_message::Body::Query(q)),
                                }))
                                .await;
                        }
                    }
                    _ if *me.welcome.lock().unwrap() == WelcomeMode::Silent => {}
                    // Every heartbeat is answered, as the healer does.
                    Some(probe_message::Body::Heartbeat(_)) => {
                        let _ = tx
                            .send(Ok(pb::HealerMessage {
                                body: Some(healer_message::Body::Heartbeat(
                                    pb::Heartbeat::default(),
                                )),
                            }))
                            .await;
                    }
                    Some(probe_message::Body::TreatmentResult(r))
                        if *me.ack_results.lock().unwrap() =>
                    {
                        let ack = pb::ResultAck {
                            treatment_id: r.treatment_id,
                            step_index: r.step_index,
                        };
                        let _ = tx
                            .send(Ok(pb::HealerMessage {
                                body: Some(healer_message::Body::ResultAck(ack)),
                            }))
                            .await;
                    }
                    Some(probe_message::Body::Signals(b)) if me.acks != Acks::None => {
                        let retry = me.acks == Acks::RetryOnce && {
                            let mut r = me.retried.lock().unwrap();
                            let first = !*r;
                            *r = true;
                            first
                        };
                        let ack = pb::BatchAck {
                            batch_id: b.batch_id,
                            accepted: b.signals.len() as u32,
                            rejected: 0,
                            retry,
                        };
                        let _ = tx
                            .send(Ok(pb::HealerMessage {
                                body: Some(healer_message::Body::BatchAck(ack)),
                            }))
                            .await;
                    }
                    _ => {}
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

impl FakeHealer {
    /// A healer that acknowledges everything.
    pub fn for_tests(got: mpsc::UnboundedSender<pb::ProbeMessage>) -> Self {
        FakeHealer {
            got,
            acks: Acks::All,
            retried: Arc::new(Mutex::new(false)),
            out: Arc::new(Mutex::new(None)),
            session: Arc::new(Mutex::new("s-1".into())),
            welcome: Arc::new(Mutex::new(WelcomeMode::Normal)),
            version: Arc::new(Mutex::new("1.3".into())),
            ack_results: Arc::new(Mutex::new(false)),
        }
    }
}

pub struct Running {
    pub addr: SocketAddr,
    pub got: mpsc::UnboundedReceiver<pb::ProbeMessage>,
    pub healer: FakeHealer,
    stop: Option<oneshot::Sender<()>>,
}

impl Running {
    pub async fn stop(mut self) {
        self.healer.out.lock().unwrap().take();
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// The next message from the probe that matches `want`.
    pub async fn next(&mut self, want: impl Fn(&pb::ProbeMessage) -> bool) -> pb::ProbeMessage {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            match tokio::time::timeout_at(deadline, self.got.recv()).await {
                Ok(Some(m)) if want(&m) => return m,
                Ok(Some(_)) => {}
                _ => panic!("timed out waiting for a message"),
            }
        }
    }

    pub async fn send(&self, body: healer_message::Body) {
        let tx = self.healer.out.lock().unwrap().clone().expect("a session");
        tx.send(Ok(pb::HealerMessage { body: Some(body) }))
            .await
            .unwrap();
    }
}

pub async fn start(addr: Option<SocketAddr>, acks: Acks) -> Running {
    start_at(addr, acks, "1.3", false).await
}

/// [`start`], the Welcome announcing `version`, and each treatment result
/// answered with a ResultAck when `ack_results`.
pub async fn start_at(
    addr: Option<SocketAddr>,
    acks: Acks,
    version: &str,
    ack_results: bool,
) -> Running {
    let listener =
        tokio::net::TcpListener::bind(addr.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
    let addr = listener.local_addr().unwrap();
    let (got_tx, got) = mpsc::unbounded_channel();
    let healer = FakeHealer {
        got: got_tx,
        acks,
        retried: Arc::new(Mutex::new(false)),
        out: Arc::new(Mutex::new(None)),
        session: Arc::new(Mutex::new("s-1".into())),
        welcome: Arc::new(Mutex::new(WelcomeMode::Normal)),
        version: Arc::new(Mutex::new(version.into())),
        ack_results: Arc::new(Mutex::new(ack_results)),
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    let svc = probe_link_server::ProbeLinkServer::new(healer.clone());
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async {
                    let _ = stop_rx.await;
                },
            )
            .await;
    });
    Running {
        addr,
        got,
        healer,
        stop: Some(stop_tx),
    }
}

pub fn is_hello(m: &pb::ProbeMessage) -> bool {
    matches!(m.body, Some(probe_message::Body::Hello(_)))
}
pub fn is_batch(m: &pb::ProbeMessage) -> bool {
    matches!(m.body, Some(probe_message::Body::Signals(_)))
}
pub fn is_result(m: &pb::ProbeMessage) -> bool {
    matches!(m.body, Some(probe_message::Body::TreatmentResult(_)))
}

/// An ML-DSA-87 healer key, and its public half written as a pinned key file.
pub struct HealerKey {
    pub sk: SigningKey<MlDsa87>,
    pub file: tempfile::NamedTempFile,
}

pub fn healer_key(seed: u8) -> HealerKey {
    let sk = SigningKey::<MlDsa87>::from_seed(&[seed; 32].into());
    let public = sk.verifying_key().encode();
    let json = serde_json::json!({
        "key_id": "healer-1",
        "algorithm": "ml-dsa-87",
        "public": base64::engine::general_purpose::STANDARD.encode(public.as_slice()),
    });
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), json.to_string()).unwrap();
    HealerKey { sk, file }
}

pub struct Step {
    pub patient: String,
    pub remedy: String,
    pub action: pb::Action,
    pub undo_ref: String,
    pub params: serde_json::Value,
    pub expires_in: i64,
    /// Seconds after now the step is issued (negative: in the past).
    pub issued_in: i64,
    pub nonce: [u8; 16],
    /// The session the step is issued for; `None` is the fake healer's
    /// current one (`CURRENT_SESSION`).
    pub session: Option<String>,
}

impl Step {
    pub fn apply(remedy: &str) -> Step {
        Step {
            patient: "inventory".into(),
            remedy: remedy.into(),
            action: pb::Action::Apply,
            undo_ref: String::new(),
            params: serde_json::json!({}),
            expires_in: 60,
            issued_in: 0,
            nonce: rand::random(),
            session: None,
        }
    }

    pub fn sign(&self, sk: &SigningKey<MlDsa87>) -> pb::SignedEnvelope {
        let now = SystemTime::now();
        let expires = if self.expires_in >= 0 {
            now + Duration::from_secs(self.expires_in as u64)
        } else {
            now - Duration::from_secs((-self.expires_in) as u64)
        };
        let params = self.params.as_object().cloned().unwrap_or_default();
        let step = pb::TreatmentStep {
            treatment_id: "t-1".into(),
            step_index: 0,
            patient: self.patient.clone(),
            action: self.action as i32,
            remedy: self.remedy.clone(),
            params: Some(prost_types::Struct {
                fields: params
                    .into_iter()
                    .map(|(k, v)| {
                        let kind = match v {
                            serde_json::Value::Bool(b) => prost_types::value::Kind::BoolValue(b),
                            serde_json::Value::Number(n) => {
                                prost_types::value::Kind::NumberValue(n.as_f64().unwrap())
                            }
                            other => prost_types::value::Kind::StringValue(other.to_string()),
                        };
                        (k, prost_types::Value { kind: Some(kind) })
                    })
                    .collect(),
            }),
            undo_ref: self.undo_ref.clone(),
            issued_at: Some(
                if self.issued_in >= 0 {
                    now + Duration::from_secs(self.issued_in as u64)
                } else {
                    now - Duration::from_secs((-self.issued_in) as u64)
                }
                .into(),
            ),
            expires_at: Some(expires.into()),
            nonce: self.nonce.to_vec(),
            session_id: self
                .session
                .clone()
                .unwrap_or_else(|| CURRENT_SESSION.with(|c| c.borrow().clone())),
        };
        let payload = step.encode_to_vec();
        let sig: ml_dsa::Signature<MlDsa87> = sk.sign(&payload);
        pb::SignedEnvelope {
            payload,
            key_id: "healer-1".into(),
            signature: sig.encode().to_vec(),
            algorithm: "ml-dsa-87".into(),
        }
    }
}
