# erand-sentinel

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

Post-quantum NATS edge tunnel terminator and dual-signature authentication gateway (`PurePqc` FIPS 202/203/204/205 default with opt-in `hybrid` bridge support).

`erand-sentinel` sits in front of an isolated loopback `nats-server` (`127.0.0.1`) so NATS brokers can operate over untrusted WAN links with NIST post-quantum transport confidentiality, forward secrecy, per-validator dual-family post-quantum authentication, and continuous live mid-session revocation teardown.

## What runs today vs. what is designed

**Runs today**, per `tests/sentinel_pqc_suite.rs`: the tunnel and replay cache, signed ephemeral offers
with pinned rotation, end-to-end connections in both auth modes, a connection by the compiled
`erand-nats` component, and rejection of `hybrid` frames unless the bridge is enabled.

**Not published yet:** this crate needs `erand-nats` 0.2.0 and `witan` 0.3.0, which are not on
crates.io. Until then it builds only with those repositories cloned beside it.

**Digest profiles.** The default, `pure-pqc`, uses SHA3-512 and SHAKE-256. A `hybrid` profile keeps the
earlier SHA-2 constructions (`VST2`, `VFS2`, `VAT1`, `SLH-DSA-SHA2-192f`) for migration; it changes
hash-based primitives only, not the key exchange, and is rejected unless the bridge is enabled.

None of this has been independently audited, and there is no CMVP / FIPS 140-3 validation.

## Capabilities

- **Module-LWE Transport (`VST3` `PurePqc` default / opt-in `VST2` `Hybrid` bridge)** — FIPS 203 **`ML-KEM-768`** (`pqc-kem`, `1184`-byte public key, `1088`-byte ciphertext) + FIPS 202 **`SHAKE-256`** KDF (`PurePqc` default, or `HKDF-SHA256` under `hybrid`) + directional **`ChaCha20-Poly1305`** AEAD framing with strict sequence-number monotonicity and per-session frame-budget exhaustion.
- **Forward-Secret Ephemeral Offers (`VFS3` `PurePqc` default / opt-in `VFS2` `Hybrid` bridge)** — Single-use ephemeral `ML-KEM-768` offers signed by all active Sentinel **FIPS 204 `ML-DSA-65`** (`pqc-sig`) identity keys, verified client-side against `PinnedSentinels` with overlap rotation and sticky retirement.
- **Persistent Fail-Closed Replay Defense** — File-backed `BootstrapReplayCache` (`64`-byte `SHA3-512` digests) persists static bootstrap frames with `sync_data()` to block whole-session TCP recording and replay across restarts.
- **Streaming NATS Protocol Sanitizer** — `NatsClientFramer` and `valid_control_line` enforce bounded `CONNECT`, control-line, and `PUB`/`HPUB` payload limits *before* buffer allocation, reject bare-LF / control-character smuggling, block server-only commands (`INFO`, `MSG`, `HMSG`, `+OK`, `-ERR`), and strip smuggled broker credentials (`jwt`, `nkey`, `sig`, `user`, `pass`, `token`).
- **Three Colocated Broker Auth Modes & Continuous Live Revocation**:
  1. **`AuthMode::SourceAssertion`** — Overwrites `CONNECT.name` with a `vsa2|` `ML-DSA-65` signed peer-IP assertion bound to `SHAKE-256(auth_token)` for downstream verification by [`erand-nats`](https://github.com/0x307/erand-nats) (`erand_nats::callout`).
  2. **`AuthMode::Local` (`LocalAuth`)** — Terminates **per-validator dual-family post-quantum authentication** directly at the Sentinel edge (**FIPS 205 `SLH-DSA-SHAKE-192f`** `AETSLH02` `ValidatorConnect` control proof bound to each validator's dedicated `ControlKey` + **FIPS 204 `ML-DSA-65`** `VAT2` Proof-of-Possession and fail-closed revocation check), synthesizes scoped local loopback credentials, and severs open sessions continuously upon live revocation.
  3. **`AuthMode::Managed` (`ManagedAuth`)** — Binds a deployment-owned validator admission hook (`authorize` + `is_admitted`) across the entire tunnel lifetime, re-checking live revocation on every frame and on a `250 ms` background interval so even idle tunnels terminate immediately on revocation.
- **Optional Loopback Broker mTLS (`upstream_tls`)** — Supports TLS-first post-quantum mutual authentication (`pqc-tls`) between Sentinel and the colocated loopback NATS broker.
- **Observability** — Built-in Prometheus `/metrics`, `/healthz`, and `/readyz` HTTP/1.1 endpoints plus longest-prefix-match CIDR overrides (`max_connections_per_ip`, `max_offers_per_ip`).

## Maintainer and Support

Ed Johnson is the named maintainer. This is a best-effort, single-maintainer project. See
[`STABILITY.md`](./STABILITY.md) for the support posture and [`SECURITY.md`](./SECURITY.md) to report a
vulnerability.

## License

Apache-2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
