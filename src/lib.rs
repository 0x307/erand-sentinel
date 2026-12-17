//! # erand-sentinel
//!
//! Pure post-quantum NATS edge tunnel terminator and dual-signature authentication gateway:
//! - **Unified `erand-nats` FIPS 203 `ML-KEM-768` (`pqc-kem`) + `SHAKE-256` (`VST3` `PurePqc`
//!   default) / opt-in `HKDF-SHA256` (`VST2` `Hybrid` bridge) + `ChaCha20-Poly1305` transport**.
//! - **Forward-secret single-use ephemeral `ML-KEM-768` offers (`VFS3` `PurePqc` `SHA3-512` default
//!   / opt-in `VFS2` `Hybrid` bridge)** signed by active **FIPS 204 `ML-DSA-65`** (`pqc-sig`)
//!   Sentinel identity keys and verified client-side against [`pin::PinnedSentinels`].
//! - **Persistent fail-closed [`tunnel::BootstrapReplayCache`]** (`SHA3-512` 64-byte digests)
//!   blocking whole-session TCP recording and replay attacks across restarts.
//! - **Bounded streaming NATS client wire framer ([`framer::NatsClientFramer`])** scrubbing
//!   smuggled broker credentials (`jwt`, `nkey`, `sig`, `user`, `pass`) and blocking server-only
//!   commands (`INFO`, `MSG`, `HMSG`, `+OK`, `-ERR`).
//! - **Three pure-PQC colocated broker authentication modes:**
//!   1. [`server::AuthMode::SourceAssertion`] — injects an `ML-DSA-65` signed `vsa2|` real
//!      peer-IP assertion into `CONNECT.name` for [`erand_nats::callout`].
//!   2. [`server::AuthMode::Local`] ([`local_auth::LocalAuth`]) — terminates dual per-validator
//!      **`SLH-DSA-SHAKE-192f` (`AETSLH02`) + `ML-DSA-65` (`VAT2`)** Proof-of-Possession directly
//!      at the edge (with opt-in `Hybrid` `SLH-DSA-SHA2-192f` / `VAT1` bridge policy) and
//!      continuously enforces live mid-session revocation teardown.
//!   3. [`server::AuthMode::Managed`] ([`server::ManagedAuth`]) — binds a deployment-owned
//!      per-validator admission & live-revocation policy across the entire tunnel lifetime.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod cidr;
pub mod framer;
pub mod http;
pub mod ip_overrides;
pub mod local_auth;
pub mod metrics;
pub mod offer;
pub use erand_nats::pin;
pub mod server;
pub mod tunnel;

pub use cidr::Cidr;
pub use erand_nats::acl::pop::PopTranscriptBinding;
pub use framer::{
    rewrite_connect_with_vsa2, valid_control_line, ClientFrame, FramerError, FramerLimits,
    NatsClientFramer,
};
pub use ip_overrides::{IpOverrideCfg, IpOverrides};
pub use local_auth::{
    AuthenticatedConnect, LocalAccount, LocalAuth, LocalAuthConfig, LocalAuthError,
};
pub use metrics::SentinelMetrics;
pub use offer::{
    EphemeralStore, Offer, OfferError, VerifiedOffer, OFFER_MAGIC, OFFER_MAGIC_HYBRID,
    OFFER_MAGIC_PQC,
};
pub use pin::{PinError, PinnedKey, PinnedSentinels};
pub use server::{
    dial_forward_secret, dial_forward_secret_v3, dial_forward_secret_with_profile, now_ms,
    read_tunnel_record, start, AuthMode, ForwardSecrecy, Limits, ManagedAuth, RunningSentinel,
    SentinelConfig,
};
pub use tunnel::{
    client_connect_bootstrap, client_connect_bootstrap_with_profile, sentinel_dual_node_id_pqc,
    sentinel_node_id_for, sentinel_node_id_pqc, BootstrapReplayCache, SentinelKey,
    SentinelKeyReplayExt, TunnelError, TunnelLimits, TunnelOpener, TunnelSealer, TunnelSession,
    TUNNEL_MAGIC, TUNNEL_MAGIC_HYBRID, TUNNEL_MAGIC_PQC,
};
#[cfg(feature = "hybrid")]
pub use tunnel::{sentinel_node_id, sentinel_node_id_v2};
pub use witan::{CryptoDigest, CryptoProfile};
