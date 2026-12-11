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
  may be at most 4 MiB (`MAX_RECV_BYTES`). A message to the healer that
  can't go out within 10 s (a stalled stream) counts as a lost connection:
  the probe reconnects with backoff. Text from the healer is logged escaped
  and cut to 200 characters.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes; the probe drops a Welcome whose session id doesn't start with their
  hex, so a step signed for one connection never runs on another, whoever
  answers as the healer.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them, and sent again after a reconnect (protocol 1.2 and later).
  A batch carries at most 1 MiB; a signal over 64 KiB encoded is dropped and
  counted when it is reported, never buffered.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 only with `allow_ed25519`), this patient, not expired (30 s skew; a step issued more than 30 s in the
  future, valid for more than 300 s, or issued before the probe last started
  is expired too), issued for this link's session and not replayed (every
  step names the session it was issued for; a restart, stop/start or
  reconnect starts a new one, so a captured step can't run again, and a step
  still queued when its session ends is refused, never run), a
  registered remedy, the kill switch off
  (`probe.set_kill_switch`, which never waits for a running step; it is read
  again right before the remedy runs), within the rate limit (6 a minute), and the
  remedy's own `validate`, which runs on a thread of its own within the
  same deadline as the remedy: one that hangs or panics refuses only that
  step (`invalid_params`). A remedy runs in its own task with a deadline
  (10 s): a panic or an overrun is reported as a failure, never a crash of
  your service. Undo data stays here, behind a single-use reference, which
  is used up when its rollback starts, so even a rollback that fails or
  overruns never runs twice.
  At most 1000 undo values are kept (`MAX_UNDO`), each for at most 24 hours
  (`UNDO_TTL`); past either bound the oldest is forgotten, and a rollback of a
  forgotten reference is refused (`invalid_params`).
  Steps run one at a time; at most 4 (`MAX_TREATMENTS`) are in flight, and a
  step past that is refused (`rate_limited`) without running.
- **Params arrive as JSON:** a `serde_json` object; numbers are `f64`.
  Remedies are async; do blocking work with `tokio::task::spawn_blocking`.

Without `healer_keys` the probe reports signals but runs nothing.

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

## Trademarks

Rust and the Rust logo are trademarks of the Rust Foundation. The logo above
is the official Rust logo, unmodified, from
[rust-lang/rust-artwork](https://github.com/rust-lang/rust-artwork), used
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This SDK is
not affiliated with or endorsed by the Rust project or the Rust Foundation.
