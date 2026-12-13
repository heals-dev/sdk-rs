<img src="assets/rust-logo.svg" alt="Rust" width="64" height="64">

# heals for Rust

The heals probe for Rust services. Register the remedies your service
allows, report what goes wrong, and the healer can run those remedies for
you: signed by the healer, checked here first.

```rust,no_run
use heals::{Config, Probe, Remedy, client_tls, undo};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let mut cfg = Config::new("inventory", "healer.internal:7443");
cfg.tls = Some(client_tls("probe.crt", "probe.key", "ca.crt")?);
cfg.healer_keys = vec!["/etc/heals/healer.pub.json".into()];
let probe = Probe::new(cfg)?;

probe.remedy(
    Remedy::new("flush_cache", "Flush the stock cache.")
        .level(2)
        .apply(|_params| async { Ok(undo(cache::flush())) })
        .rollback(|undo| async move { cache::restore(undo); Ok(()) }),
)?;
probe.start(); // on the current Tokio runtime

// Report what goes wrong; repeats of the same kind, source and subject
// become one incident.
probe.crash("stock-cache", "inventory", &"read failed")?;
# Ok(()) }
# mod cache { pub fn flush() -> bool { true } pub fn restore(_: heals::Undo) {} }
```

- **Dials out.** The service opens no port. Without TLS the probe connects
  only to a healer on loopback: a 127.0.0.0/8 or `::1` address, or a name
  whose every address is loopback (the probe then dials that address);
  `Probe::new` refuses any other address. Connecting (TCP and TLS) and the
  healer's Welcome each have a 10 s deadline, and a message from the healer
  may be at most 64 KiB (`MAX_RECV_BYTES`; a signed step is about 10 KiB),
  so one unverified message can't make the service allocate much. More than
  1000 messages from the healer in a minute (`MAX_HEALER_MESSAGES_PER_MINUTE`,
  counted across sessions, so ending a session doesn't start a new count;
  the first ack after each send of a batch answers the probe's own send and
  isn't counted)
  end the session, and the probe waits the longest backoff before it
  reconnects; a step refused before its signature is checked is labelled
  from its id and index alone, its params never decoded. A message to the healer that
  can't go out within 10 s (a stalled stream) counts as a lost connection:
  the probe reconnects with backoff, which starts over after a session that
  stayed up for at least the longest backoff (`max_backoff`) after the
  healer's Welcome: a healer that keeps ending sessions sooner gets a
  reconnect at most once per `max_backoff`. So does a healer that sends nothing at
  all for 3 heartbeat intervals (`IDLE_HEARTBEATS`; it answers every
  heartbeat; the interval its Welcome sets is taken as at most 60 s,
  `MAX_HEARTBEAT`), so a peer that went silent can't keep the link "ready".
  A session's connection is dropped (its sockets shut down), not closed,
  when it ends, so nothing waits in memory for a healer that stopped
  reading. Text from the healer is logged escaped
  and cut to 200 characters.
- **Reconnect backoff.** After a lost session the probe waits
  `min_backoff` (0.5 s), doubling up to `max_backoff` (30 s), plus up to a
  quarter more at random. The wait starts over at `min_backoff` only after
  a session that stayed up for at least `max_backoff` after its Welcome
  (or that ended at its age): the same rule in every heals SDK, so a
  healer that keeps ending sessions soon after Welcome never gets
  reconnects more often than once per `max_backoff`. After a refusal or a
  flood the wait is `max_backoff`.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes; the probe drops a Welcome whose session id doesn't start with their
  hex, so a step signed for one connection never runs on another, whoever
  answers as the healer.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them, and sent again after a reconnect (protocol 1.2 and later).
  A batch carries at most 1 MiB; a signal over 64 KiB encoded is dropped and
  counted when it is reported, never buffered. When `max_buffer` signals
  wait, the one dropped (and counted) is the oldest of the fingerprint with
  the most buffered, within the kind and source with the most, so a flood
  of one incident can't push out the others, and one whose subject varies
  (a client's input in it) pushes out only signals of its own kind and
  source. Keep a client's input out of the kind and source.
  Buffered signals and pending
  batches are held encoded, so the memory they take is bounded by
  `max_buffer` × 64 KiB and `max_pending` × 1 MiB, however much compact
  data would expand once decoded; a batch is decoded only as it goes out,
  one at a time (one waits for the stream, never a backlog). While
  `max_pending` batches (64 by default) wait for an ack, no new batch is
  sent and signals wait in the buffer, so a flood can't push another
  incident's batch out. A batch is sent at most 5
  times (`MAX_BATCH_SENDS`: the first send, resends after a reconnect,
  retries, every one counted); one the healer never acknowledges is then
  given up and counted as dropped, so it can't keep the link in a loop.
  After a reconnect only the oldest pending batch (the one the healer
  stopped at) is sent at first; the ones behind it follow once the healer
  acknowledges it, so they are neither resent nor given up with it. Treatment results go out
  before anything else, and one flush sends only the signals buffered when
  it started, so a flood of signals can't hold back results or heartbeats.
  A flush or a resend sends one batch at a time, and the healer's messages,
  results and heartbeats are handled between batches, so a backlog that
  takes long to send (a slow path) doesn't make a live healer look silent.
- **Signal text is made safe to store.** NUL becomes U+FFFD in every string
  (kind, source, subject, data keys and values at any depth). Data may nest
  at most 16 levels (`MAX_DATA_DEPTH`; the data object is level 1); deeper
  data is refused with `Error::Signal`.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 only with `allow_ed25519`), this patient, not expired (30 s skew; a step issued more than 30 s in the
  future, valid for more than 300 s, or issued before the probe last started
  is expired too; the start is the wall clock now less the monotonic time
  since, and the rate windows and undo ages go by the monotonic clock, so a
  wall clock stepped ahead and corrected, even at start, refuses steps only
  while it is wrong), issued for this link's session and not replayed (every
  step names the session it was issued for; a restart, stop/start or
  reconnect starts a new one, so a captured step can't run again, and a step
  still queued when its session ends is refused, never run; a nonce is kept
  for 6 minutes of monotonic time, and a step that expires no later than one
  whose nonce was forgotten is a replay, so no wall-clock step can readmit
  it), a
  registered remedy, the kill switch off
  (`probe.set_kill_switch`, which never waits for a running step; it is read
  again right before the remedy runs), within the rate limit (6 a minute; a
  step refused by `validate` counts against it too), and the
  remedy's own `validate`, which runs on a thread of its own within the
  same deadline as the remedy: one that hangs or panics refuses only that
  step (`invalid_params`). A remedy runs in its own task with a deadline
  (10 s): a panic or an overrun is reported as a failure, never a crash of
  your service. An apply that overruns is reported FAILED with an undo_ref
  and keeps running (an abort can't stop `spawn_blocking` work it started);
  if it still completes, its undo is kept under that ref so the healer can
  roll it back, or, when its result never reached the healer, it is rolled
  back here as it lands. It may overlap with the next step, so make such
  work check for cancellation itself. A remedy that can't be undone is
  aborted at its deadline instead; what it did before (or handed to
  `spawn_blocking`) may stay, so it counts as a change too, and no older
  step is rolled back here over it. Undo data stays here, behind a single-use reference, which
  is used up when its rollback starts, so even a rollback that fails or
  overruns never runs twice.
  At most 1000 undo values are kept (`MAX_UNDO`), each for at most 24 hours
  (`UNDO_TTL`); past either bound the oldest is forgotten, and a rollback of a
  forgotten reference is refused (`invalid_params`).
  Steps run one at a time; at most 4 (`MAX_TREATMENTS`) are in flight, and a
  step past that is refused (`rate_limited`) without running. A remedy error
  whose text can't be rendered is still a failure. Refusals are logged
  sampled (the first, then every 100th, with the count). After 10 steps in
  a minute (`MAX_BAD_SIGNATURES`) with a bad signature, or refused after
  verifying it as for another patient, expired or replayed, every step is
  refused (`rate_limited`) without checking its signature, until the minute
  has passed: replaying one captured step can't keep the service verifying.
- **A result that can't be delivered is not lost silently.** The healer
  takes a result only on the session the step was issued for, so when that
  session ends while a step runs, its result can't be sent on a later one:
  the healer marks the step `unknown` and freezes the patient for a person to
  look at. The probe logs the result (treatment, step, outcome, undo_ref)
  as a warning (also one cut off while it was being sent), and rolls an applied step back here at once, with the
  remedy's deadline (the undo is used up), unless the kill switch is on.
  Several such steps of one session are rolled back newest first, so each
  undo restores the state its apply found. A step is not rolled back here
  once a newer one has applied that was not handed on with it (a step of
  the next session that got to run first), or once the healer has rolled
  back another step since it applied: its undo would overwrite that change
  (or bring back the effect the healer undid), so it is logged and left for
  the healer. That holds for a
  step whose remedy overran its deadline and completes later too: it counts
  from when it started, not from when it completed, and while it may still
  complete no older step is rolled back here under it, also one that
  overran before it. Nor is one older
  than a step of the same session that couldn't be rolled back
  (forward-only, or its rollback failed): that step's effect stays. A result that was sent but that
  the healer had not yet confirmed reading when the session ended (the
  protocol has no acknowledgement for results; the healer's answer to a
  heartbeat sent after it counts as one) is logged as possibly undelivered,
  with its undo_ref; it may have arrived, so it is not rolled back.
- **Params arrive as JSON:** a `serde_json` object; numbers are `f64`.
  Remedies are async; do blocking work with `tokio::task::spawn_blocking`
  (it outlives the deadline: see above).

Without `healer_keys` the probe reports signals but runs nothing.

**`heals doctor --smoke`.** To let the healer's operator check the whole
path with a real heal that changes nothing, offer the no-op remedy:

```rust
# let probe = heals::Probe::new(heals::Config::new("inventory", "127.0.0.1:7443")).unwrap();
probe.remedy(heals::Remedy::smoke_noop())?;
# Ok::<(), heals::Error>(())
```

`smoke_noop` has the descriptor every heals probe gives it (level 0,
reversible, domain `Ops`, blast radius `Process`), takes no params, and does
nothing, nor does its undo. The healer proposes it only through its
built-in `heals/smoke` runbook, which only its own smoke signal triggers
(`heals doctor --rpc ... --smoke --patient inventory`).

## TLS

Mutual TLS with the heals profile: TLS 1.3 only, TLS_AES_256_GCM_SHA384
only, the client certificate naming the patient
(`spiffe://heals.dev/patient/<name>`) and the CA pinning the healer. Key
exchange is ML-KEM-1024 only (CNSA 2.0): the healer accepts pure ML-KEM-1024,
and a server that offers no ML-KEM-1024 group gets no connection. The probe
never falls back to classical key exchange.

The healer's identity is checked too: its certificate must carry the URI SAN
`spiffe://heals.dev/healer` (`heals::HEALER_ID`; `client_tls_for` names
another), on top of the CA chain and the host name, so no other certificate
from the same CA can pose as the healer. Nothing is sent before that check.

Revocation: `client_tls` alone has none, so a healer certificate revoked
but not expired is still trusted. `client_tls_with_crl(cert, key, ca,
HEALER_ID, "healer.crl")` also checks the healer's certificate against a
certificate revocation list (PEM or DER) signed by its CA. The file is read
again at every handshake, and every connection is a full handshake (TLS
sessions are never resumed), so replacing it takes effect at the next
connection. A link session lasts at most an hour (`MAX_SESSION_AGE`, less
up to 10 % at random; `max_session_age` shortens it): then the probe ends
it once no step of it is in flight, or at the latest 10 % of the age later
whatever is in flight (`session_grace`), and reconnects at once with a full
handshake, so a healer certificate revoked or expired while a session is
open stops being trusted within the hour, however long the peer keeps the
session up. A CRL that can't be read, is from another CA, or is past its
next update refuses the connection (keep it refreshed before then). The
file may hold more CRLs (PEM blocks): each intermediate CA in the healer's
chain whose issuer has a CRL there is checked against it, so an
intermediate revoked by the CA above it is refused.

## Example

`examples/inventory.rs`: with `FAULT=stuck_cache` every stock lookup fails
and the probe reports it; the reversible `flush_cache` remedy fixes it.

```sh
PORT=18082 FAULT=stuck_cache HEALS_HEALER=127.0.0.1:7443 \
  HEALS_HEALER_KEY=../app/tools/dev/keys/healer.pub.json cargo run --example inventory
```

The healer needs a runbook for it, for example:

```elixir
%{name: "inventory/stuck_cache", patient: "inventory", kind: "crash",
  source: "stock-cache", reason: "The stock cache is stuck: flush it.",
  steps: [%{remedy: "flush_cache", params: %{}}]}
```

## In this repository

| Path | What |
|---|---|
| `src/lib.rs`, `remedy.rs`, `signal.rs` | The public API |
| `src/admission.rs` | The admission checks and pinned key files |
| `src/link.rs`, `src/treat.rs`, `src/tls.rs` | The probe link, the treatment executor, the TLS profile |
| `proto/` | A copy of the protocol; `build.rs` generates the code (needs `protoc`) |
| `tests/data/vectors.json` | The shared conformance vectors every heals probe and SDK must pass |

The protocol is defined in heals-dev/app (`protocol/`); `tools/sync-sdks.sh`
there copies the definition and the vectors into each SDK repository.
`tools/ci.sh` runs the same checks as CI.

Status: first version, protocol 1.3 (the healer serves 1.3 and later). Not published yet.

## Known limits

- Pending batches live in memory: a restart of the service loses them.
- A treatment result is not sent again after a reconnect: the healer
  accepts it only on the session the step was issued for. An applied step
  whose result was lost is rolled back here instead (see above); one that
  can't be rolled back (forward-only, or the kill switch on) stays applied,
  and only the log says so.
- Results have no acknowledgement in the protocol: an applied step whose
  result was sent but lost in transit stays applied; the log names it
  (see above).
