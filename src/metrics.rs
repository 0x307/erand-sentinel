//! Lock-free atomic metrics for `erand-sentinel`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Shared Prometheus-renderable operational counters for a running Sentinel.
#[derive(Debug, Default)]
pub struct SentinelMetrics {
    pub connections_accepted: AtomicU64,
    pub connections_active: AtomicU64,
    pub connections_rejected_limit: AtomicU64,
    pub handshakes_succeeded: AtomicU64,
    pub handshakes_failed: AtomicU64,
    pub bootstrap_replays_blocked: AtomicU64,
    pub offers_issued: AtomicU64,
    pub offers_consumed: AtomicU64,
    pub offers_rejected_limit: AtomicU64,
    pub local_auth_accepted: AtomicU64,
    pub local_auth_rejected: AtomicU64,
    pub live_revocations_terminated: AtomicU64,
    pub source_assertions_signed: AtomicU64,
    pub frames_c2s: AtomicU64,
    pub frames_s2c: AtomicU64,
    pub protocol_violations: AtomicU64,
    pub upstream_ready: AtomicBool,
}

impl SentinelMetrics {
    /// Creates a shared zero-initialized metrics instance.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Renders Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let ready = u8::from(self.upstream_ready.load(Ordering::Relaxed));
        format!(
            "# TYPE aethel_sentinel_connections_accepted_total counter\n\
             aethel_sentinel_connections_accepted_total {}\n\
             # TYPE aethel_sentinel_connections_active gauge\n\
             aethel_sentinel_connections_active {}\n\
             # TYPE aethel_sentinel_connections_rejected_limit_total counter\n\
             aethel_sentinel_connections_rejected_limit_total {}\n\
             # TYPE aethel_sentinel_handshakes_succeeded_total counter\n\
             aethel_sentinel_handshakes_succeeded_total {}\n\
             # TYPE aethel_sentinel_handshakes_failed_total counter\n\
             aethel_sentinel_handshakes_failed_total {}\n\
             # TYPE aethel_sentinel_bootstrap_replays_blocked_total counter\n\
             aethel_sentinel_bootstrap_replays_blocked_total {}\n\
             # TYPE aethel_sentinel_offers_issued_total counter\n\
             aethel_sentinel_offers_issued_total {}\n\
             # TYPE aethel_sentinel_offers_consumed_total counter\n\
             aethel_sentinel_offers_consumed_total {}\n\
             # TYPE aethel_sentinel_offers_rejected_limit_total counter\n\
             aethel_sentinel_offers_rejected_limit_total {}\n\
             # TYPE aethel_sentinel_local_auth_accepted_total counter\n\
             aethel_sentinel_local_auth_accepted_total {}\n\
             # TYPE aethel_sentinel_local_auth_rejected_total counter\n\
             aethel_sentinel_local_auth_rejected_total {}\n\
             # TYPE aethel_sentinel_live_revocations_terminated_total counter\n\
             aethel_sentinel_live_revocations_terminated_total {}\n\
             # TYPE aethel_sentinel_source_assertions_signed_total counter\n\
             aethel_sentinel_source_assertions_signed_total {}\n\
             # TYPE aethel_sentinel_frames_c2s_total counter\n\
             aethel_sentinel_frames_c2s_total {}\n\
             # TYPE aethel_sentinel_frames_s2c_total counter\n\
             aethel_sentinel_frames_s2c_total {}\n\
             # TYPE aethel_sentinel_protocol_violations_total counter\n\
             aethel_sentinel_protocol_violations_total {}\n\
             # TYPE aethel_sentinel_ready gauge\n\
             aethel_sentinel_ready {}\n",
            load(&self.connections_accepted),
            load(&self.connections_active),
            load(&self.connections_rejected_limit),
            load(&self.handshakes_succeeded),
            load(&self.handshakes_failed),
            load(&self.bootstrap_replays_blocked),
            load(&self.offers_issued),
            load(&self.offers_consumed),
            load(&self.offers_rejected_limit),
            load(&self.local_auth_accepted),
            load(&self.local_auth_rejected),
            load(&self.live_revocations_terminated),
            load(&self.source_assertions_signed),
            load(&self.frames_c2s),
            load(&self.frames_s2c),
            load(&self.protocol_violations),
            ready,
        )
    }
}
