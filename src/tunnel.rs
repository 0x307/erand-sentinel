//! Unified `VST3` (`PurePqc` `SHAKE-256` default) and `VST2` (`Hybrid` `HKDF-SHA256` bridge)
//! Post-Quantum Tunnel Transport (`erand_nats::tunnel` backed by `pqc-kem`) plus server-side
//! persistent [`BootstrapReplayCache`] (`SHA3-512` 64-byte digests).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use witan::profile::{sha3_512_concat, CryptoProfile};

pub use erand_nats::tunnel::*;

/// Replay-checked static `VST3`/`VST2` bootstrap acceptance extension for [`SentinelKey`].
pub trait SentinelKeyReplayExt {
    /// Accepts a static bootstrap frame matching this Sentinel's own [`CryptoProfile`],
    /// enforcing `replay_cache` before deriving directional `ChaCha20-Poly1305` keys.
    fn accept_static_bootstrap(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
        replay_cache: Option<(&BootstrapReplayCache, u64)>,
    ) -> Result<TunnelSession, TunnelError>;

    /// Accepts a static bootstrap frame enforcing an explicit [`CryptoProfile`] and
    /// `accept_hybrid_bridge` policy alongside `replay_cache`.
    fn accept_static_bootstrap_with_policy(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
        replay_cache: Option<(&BootstrapReplayCache, u64)>,
        policy_profile: CryptoProfile,
        accept_hybrid_bridge: bool,
    ) -> Result<TunnelSession, TunnelError>;
}

impl SentinelKeyReplayExt for SentinelKey {
    fn accept_static_bootstrap(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
        replay_cache: Option<(&BootstrapReplayCache, u64)>,
    ) -> Result<TunnelSession, TunnelError> {
        self.accept_static_bootstrap_with_policy(
            bootstrap,
            limits,
            replay_cache,
            self.profile(),
            false,
        )
    }

    fn accept_static_bootstrap_with_policy(
        &self,
        bootstrap: &[u8],
        limits: TunnelLimits,
        replay_cache: Option<(&BootstrapReplayCache, u64)>,
        policy_profile: CryptoProfile,
        accept_hybrid_bridge: bool,
    ) -> Result<TunnelSession, TunnelError> {
        let parsed = ParsedBootstrap::parse(bootstrap)?;
        if parsed.offer_id.is_some() {
            return Err(TunnelError::MalformedBootstrap(
                "ephemeral offer bootstrap passed to static acceptor".into(),
            ));
        }
        if !policy_profile.accepts(parsed.profile, accept_hybrid_bridge) {
            return Err(TunnelError::MalformedBootstrap(format!(
                "bootstrap profile {:?} rejected by Sentinel policy {:?}",
                parsed.profile, policy_profile
            )));
        }
        if let Some((cache, now_ms)) = replay_cache {
            cache.record_or_reject(bootstrap, now_ms)?;
        }
        server_accept_with_kem_and_policy(
            self.kem_keypair(),
            &parsed,
            limits,
            policy_profile,
            accept_hybrid_bridge,
        )
    }
}

/// Bounded, optionally file-persisted fail-closed replay cache for static `VST3`/`VST2` bootstrap frames.
///
/// Static `ML-KEM-768` tunnel handshakes are protected against whole-session TCP recording and
/// replay across Sentinel restarts by hashing `SHA3-512(bootstrap)` (`64` bytes / `128` hex chars)
/// and persisting `(digest, expires_at_ms)` entries to disk with `sync_data()` before acceptance.
#[derive(Debug)]
pub struct BootstrapReplayCache {
    ttl_ms: u64,
    max_entries: usize,
    backing_file: Option<PathBuf>,
    entries: Mutex<HashMap<[u8; 64], u64>>,
}

impl BootstrapReplayCache {
    /// Creates an in-memory bounded bootstrap replay cache.
    pub fn in_memory(ttl_ms: u64, max_entries: usize) -> Self {
        Self {
            ttl_ms,
            max_entries: max_entries.max(1),
            backing_file: None,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Opens (or creates) a persistent file-backed replay cache at `path`, pruning expired entries
    /// relative to `now_ms`. Fails closed if existing lines are corrupted.
    pub fn open_persistent(
        path: impl AsRef<Path>,
        ttl_ms: u64,
        max_entries: usize,
        now_ms: u64,
    ) -> Result<Self, TunnelError> {
        let path = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
            for (idx, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (hex_d, exp_s) = trimmed.split_once(' ').ok_or_else(|| {
                    TunnelError::ReplayCacheUnavailable(format!("corrupt replay log line {idx}"))
                })?;
                let bytes = hex::decode(hex_d).map_err(|_| {
                    TunnelError::ReplayCacheUnavailable(format!("bad hex at line {idx}"))
                })?;
                let digest: [u8; 64] = bytes.try_into().map_err(|_| {
                    TunnelError::ReplayCacheUnavailable(format!("bad digest len at line {idx}"))
                })?;
                let exp: u64 = exp_s.parse().map_err(|_| {
                    TunnelError::ReplayCacheUnavailable(format!("bad expiry at line {idx}"))
                })?;
                if exp > now_ms {
                    map.insert(digest, exp);
                }
            }
        }
        let cache = Self {
            ttl_ms,
            max_entries: max_entries.max(1),
            backing_file: Some(path),
            entries: Mutex::new(map),
        };
        cache.compact(now_ms)?;
        Ok(cache)
    }

    /// Atomically checks and records `bootstrap`, failing closed on replay, capacity exhaustion,
    /// or disk persistence failure.
    pub fn record_or_reject(&self, bootstrap: &[u8], now_ms: u64) -> Result<(), TunnelError> {
        let digest = sha3_512_concat(&[bootstrap]);
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TunnelError::ReplayCacheUnavailable("mutex poisoned".into()))?;

        if guard.get(&digest).is_some_and(|exp| *exp > now_ms) {
            return Err(TunnelError::BootstrapReplay);
        }

        if guard.len() >= self.max_entries {
            guard.retain(|_, exp| *exp > now_ms);
            if guard.len() >= self.max_entries {
                return Err(TunnelError::ReplayCacheUnavailable(
                    "bootstrap replay cache at capacity".into(),
                ));
            }
        }

        let expires_at = now_ms.saturating_add(self.ttl_ms);
        if let Some(path) = &self.backing_file {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
            writeln!(file, "{} {expires_at}", hex::encode(digest))
                .and_then(|()| file.sync_data())
                .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
        }
        guard.insert(digest, expires_at);
        Ok(())
    }

    /// Rewrites the backing file cleanly with only unexpired entries.
    pub fn compact(&self, now_ms: u64) -> Result<(), TunnelError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TunnelError::ReplayCacheUnavailable("mutex poisoned".into()))?;
        guard.retain(|_, exp| *exp > now_ms);
        let Some(path) = &self.backing_file else {
            return Ok(());
        };
        let tmp = path.with_extension("compact.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
            for (d, exp) in guard.iter() {
                writeln!(f, "{} {exp}", hex::encode(d))
                    .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
            }
            f.sync_all()
                .map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
        }
        fs::rename(&tmp, path).map_err(|e| TunnelError::ReplayCacheUnavailable(e.to_string()))?;
        Ok(())
    }
}
