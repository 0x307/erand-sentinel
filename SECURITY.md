# Security Policy

## Scope and Audit Status

`erand-sentinel` implements a pure post-quantum edge tunnel (`ML-KEM-768` + `ChaCha20-Poly1305`), `ML-DSA-65` signed single-use ephemeral forward-secret offers (`VFS2`), persistent static-bootstrap replay protection, and dual `SLH-DSA-SHA2-192f` + `ML-DSA-65` edge authentication (`LocalAuth`).

This crate has **not** undergone an independent third-party cryptographic audit and holds no CMVP / FIPS 140-3 module validation.

## Security Invariants

- `#![forbid(unsafe_code)]` across the entire crate.
- Zero classical asymmetric dependencies (`X25519`, `Ed25519`, `ECDSA`, `RSA`, `nkeys`) in `Cargo.toml` or `Cargo.lock`.
- `ForwardSecrecy::Required` refuses static `VST2` handshakes and enforces single-use atomic consumption of `VFS2` ephemeral `ML-KEM-768` keys.
- `PinnedSentinels` enforces sticky retirement: once an identity is retired, neither its `node_id`, `ML-KEM-768` key, nor `ML-DSA-65` key can ever be re-pinned.
- `NatsClientFramer` strips all pre-supplied broker auth keys (`jwt`, `nkey`, `sig`, `user`, `pass`, `token`) from incoming client `CONNECT` frames before forwarding to the loopback broker.

## Reporting a vulnerability

Email **security@0x307.com**. Please do not open a public GitHub issue for a suspected
vulnerability. Include the affected version, reproduction steps and impact if known.

Reports are acknowledged within **5 business days**. Security fixes land on the latest
published `0.x` minor; older minors are not backported to.
