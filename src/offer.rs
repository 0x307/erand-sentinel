//! Unified `VFS2` forward-secret single-use ephemeral `ML-KEM-768` offers (`erand_nats::offer`
//! backed by `pqc-kem`) plus server-side bounded [`EphemeralStore`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use pqc_kem::fips203::MlKem768Keypair;
use rand::rngs::OsRng;
use rand::RngCore;
use witan::CryptoProfile;

use crate::ip_overrides::IpOverrides;
use crate::tunnel::SentinelKey;

pub use erand_nats::offer::*;

struct StoredEphemeral {
    kem: MlKem768Keypair,
    server_challenge: [u8; 32],
    ip: IpAddr,
    expires_at_ms: u64,
}

/// Bounded single-use server store of outstanding `VFS2` ephemeral `ML-KEM-768` keys (`pqc-kem`).
#[derive(Debug)]
pub struct EphemeralStore {
    ttl_ms: u64,
    max_global: usize,
    default_per_ip: usize,
    overrides: IpOverrides,
    inner: Mutex<StoreInner>,
}

#[derive(Default)]
struct StoreInner {
    by_id: HashMap<[u8; 16], StoredEphemeral>,
    per_ip: HashMap<IpAddr, usize>,
}

impl std::fmt::Debug for StoreInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreInner")
            .field("outstanding", &self.by_id.len())
            .finish()
    }
}

impl EphemeralStore {
    /// Creates a bounded ephemeral key store.
    pub fn new(
        ttl_ms: u64,
        max_global: usize,
        default_per_ip: usize,
        overrides: IpOverrides,
    ) -> Self {
        Self {
            ttl_ms,
            max_global: max_global.max(1),
            default_per_ip: default_per_ip.max(1),
            overrides,
            inner: Mutex::new(StoreInner::default()),
        }
    }

    fn prune_locked(inner: &mut StoreInner, now_ms: u64) {
        inner.by_id.retain(|_, v| {
            if v.expires_at_ms > now_ms {
                true
            } else {
                if let Some(c) = inner.per_ip.get_mut(&v.ip) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        inner.per_ip.remove(&v.ip);
                    }
                }
                false
            }
        });
    }

    /// Mints a single-use `pqc-kem` `ML-KEM-768` keypair for `peer_ip` and signs a `PurePqc` (`VFS3`)
    /// [`Offer`] with `signers`.
    pub fn issue(
        &self,
        peer_ip: IpAddr,
        signers: &[&SentinelKey],
        now_ms: u64,
    ) -> Result<Offer, OfferError> {
        self.issue_with_profile(CryptoProfile::PurePqc, peer_ip, signers, now_ms)
    }

    /// Mints a single-use `pqc-kem` `ML-KEM-768` keypair for `peer_ip` and signs an [`Offer`]
    /// (`VFS3` for `PurePqc`, `VFS2` for `Hybrid`) under `profile`.
    pub fn issue_with_profile(
        &self,
        profile: CryptoProfile,
        peer_ip: IpAddr,
        signers: &[&SentinelKey],
        now_ms: u64,
    ) -> Result<Offer, OfferError> {
        let ip_cap = self.overrides.max_offers_for(peer_ip, self.default_per_ip);
        let kem = MlKem768Keypair::generate(&mut OsRng)
            .map_err(|e| OfferError::SigningFailed(e.to_string()))?;
        let pk = kem.public_key().bytes;
        let mut offer_id = [0u8; 16];
        OsRng.fill_bytes(&mut offer_id);
        let expires_at_ms = now_ms.saturating_add(self.ttl_ms);

        let offer =
            Offer::sign_multi_with_profile(profile, signers, offer_id, pk, now_ms, expires_at_ms)?;

        let mut g = self.inner.lock().map_err(|_| OfferError::RateLimited)?;
        Self::prune_locked(&mut g, now_ms);
        if g.by_id.len() >= self.max_global {
            return Err(OfferError::RateLimited);
        }
        let ip_count = g.per_ip.get(&peer_ip).copied().unwrap_or(0);
        if ip_count >= ip_cap {
            return Err(OfferError::RateLimited);
        }
        g.by_id.insert(
            offer_id,
            StoredEphemeral {
                kem,
                server_challenge: offer.server_challenge,
                ip: peer_ip,
                expires_at_ms,
            },
        );
        g.per_ip.insert(peer_ip, ip_count + 1);
        Ok(offer)
    }

    /// Atomically removes and returns the single-use `MlKem768Keypair` for `offer_id`
    /// if it exists and has not expired at `now_ms`.
    pub fn consume(&self, offer_id: &[u8; 16], now_ms: u64) -> Option<MlKem768Keypair> {
        self.consume_with_challenge(offer_id, now_ms)
            .map(|(k, _)| k)
    }

    /// Atomically removes and returns `(MlKem768Keypair, server_challenge)` for `offer_id`
    /// if it exists and has not expired at `now_ms`.
    pub fn consume_with_challenge(
        &self,
        offer_id: &[u8; 16],
        now_ms: u64,
    ) -> Option<(MlKem768Keypair, [u8; 32])> {
        let mut g = self.inner.lock().ok()?;
        let entry = g.by_id.remove(offer_id)?;
        if let Some(c) = g.per_ip.get_mut(&entry.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                g.per_ip.remove(&entry.ip);
            }
        }
        if entry.expires_at_ms <= now_ms {
            return None;
        }
        Some((entry.kem, entry.server_challenge))
    }
}
