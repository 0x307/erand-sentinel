# Changelog

## [0.2.0] - Unreleased

- Dual-signed `VFS3` offers and transcript-bound `VAT3` admission.
- Added a managed admission hook with live revocation.
- Upstream TLS is a feature (`upstream-tls`), on by default.

## [0.1.0] - 2026-12-09

### Added
- Standalone pure post-quantum `erand-sentinel` release with zero classical cryptography anywhere in the crate or dependency graph.
- Pure FIPS 203 `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305` `VST2` tunnel transport and persistent fail-closed `BootstrapReplayCache`.
- `VFS2` `ML-DSA-65` multi-signed single-use ephemeral `ML-KEM-768` forward-secrecy offers and `PinnedSentinels` overlap rotation with sticky retirement.
- `NatsClientFramer` bounded streaming sanitizer, `AuthMode::SourceAssertion` (`vsa2|` `ML-DSA-65`), and `AuthMode::Local` (`SLH-DSA-SHA2-192f` + `ML-DSA-65` `VAT1` dual authentication).
- Prometheus `/metrics`, `/healthz`, `/readyz` HTTP/1.1 listener and CIDR limit overrides.
