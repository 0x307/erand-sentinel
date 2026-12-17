//! Async pure-`tokio` `erand-sentinel` edge server and client dialer helpers.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use erand_nats::acl::pop::PopTranscriptBinding;

use crate::framer::{
    extract_info_nonce, rewrite_connect_with_vsa2, valid_control_line, ClientFrame, FramerLimits,
    NatsClientFramer,
};
use crate::http::{bind_http, serve_http};
use crate::ip_overrides::IpOverrides;
use crate::local_auth::LocalAuth;
use crate::metrics::SentinelMetrics;
use crate::offer::{
    EphemeralStore, Offer, VerifiedOffer, MAX_OFFER_WIRE_BYTES, OFFER_MAGIC_HYBRID,
    OFFER_MAGIC_PQC, OFFER_REQUEST_PREFACE_HYBRID, OFFER_REQUEST_PREFACE_PQC,
};
use crate::pin::PinnedSentinels;
use crate::tunnel::{
    client_connect_bootstrap_with_profile, server_accept_with_kem_and_policy, BootstrapReplayCache,
    ParsedBootstrap, SentinelKey, SentinelKeyReplayExt, TunnelLimits, TunnelOpener, TunnelSealer,
    TunnelSession, EPHEMERAL_BOOTSTRAP_LEN, FLAG_EPHEMERAL_OFFER, FLAG_STATIC_KEM,
    STATIC_BOOTSTRAP_LEN, TUNNEL_MAGIC_HYBRID, TUNNEL_MAGIC_PQC,
};
use witan::{CryptoDigest, CryptoProfile};

/// Returns current UNIX epoch milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Forward-secrecy policy for incoming `VST3`/`VST2` tunnel handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardSecrecy {
    /// Only static `VST3`/`VST2` handshakes are accepted (`VFS3`/`VFS2` offer requests are refused).
    Disabled,
    /// Both `VFS3`/`VFS2` ephemeral offers and static `VST3`/`VST2` handshakes are accepted.
    Optional,
    /// Static `VST3`/`VST2` handshakes are refused; clients MUST request and consume a single-use
    /// `VFS3`/`VFS2` ephemeral `ML-KEM-768` offer.
    Required,
}

/// Deployment-owned validator admission hook bound to a tunnel session for its entire lifetime.
///
/// Used both by external deployment policies via [`AuthMode::Managed`] and automatically by
/// [`AuthMode::Local`] ([`LocalAuth`]) to enforce per-validator `SLH-DSA` + `ML-DSA-65` key
/// binding at `CONNECT` time and continuous live revocation teardown throughout the tunnel's life.
pub trait ManagedAuth: std::fmt::Debug + Send + Sync {
    /// Authorizes a client `CONNECT` JSON object and returns the synthesized loopback
    /// `CONNECT ...\r\n` wire frame together with the authenticated credential's [`CryptoDigest`].
    fn authorize(
        &self,
        connect: &str,
        now_ms: u64,
    ) -> Option<(zeroize::Zeroizing<Vec<u8>>, CryptoDigest)>;

    /// Authorizes a client `CONNECT` JSON object with optional upstream `INFO.nonce` context.
    /// Defaults to [`ManagedAuth::authorize`].
    fn authorize_with_nonce(
        &self,
        connect: &str,
        _server_nonce: Option<&str>,
        now_ms: u64,
    ) -> Option<(zeroize::Zeroizing<Vec<u8>>, CryptoDigest)> {
        self.authorize(connect, now_ms)
    }

    /// Authorizes a client `CONNECT` JSON object with optional upstream `INFO.nonce` AND
    /// connection-bound [`PopTranscriptBinding`] (`VFS3` `server_challenge` + `VST3` `KMAC256`
    /// `tunnel_transcript_binding`). Defaults to [`ManagedAuth::authorize_with_nonce`].
    fn authorize_with_tunnel(
        &self,
        connect: &str,
        server_nonce: Option<&str>,
        _binding: Option<PopTranscriptBinding<'_>>,
        now_ms: u64,
    ) -> Option<(zeroize::Zeroizing<Vec<u8>>, CryptoDigest)> {
        self.authorize_with_nonce(connect, server_nonce, now_ms)
    }

    /// Re-evaluates whether `credential_digest` remains valid, unrevoked, unexpired, and backed
    /// by a fresh revocation list at `now_ms`. Returning `false` immediately terminates the tunnel.
    fn is_admitted(&self, credential_digest: &CryptoDigest, now_ms: u64) -> bool;
}

/// How `erand-sentinel` authenticates or annotates client `CONNECT` frames for the colocated broker.
#[derive(Debug, Clone)]
pub enum AuthMode {
    /// Rewrites `CONNECT.name` with a pure-PQC `vsa2|` `ML-DSA-65` source-IP assertion for
    /// downstream verification by `erand_nats::callout`.
    SourceAssertion,
    /// Terminates dual `SLH-DSA` + `ML-DSA-65` (`VAT2`/`VAT1`) authentication directly at the
    /// Sentinel edge, forwards scoped local broker credentials (`user` / `pass`), and continuously
    /// severs open tunnels on live credential revocation.
    Local(Arc<LocalAuth>),
    /// Uses a deployment-supplied [`ManagedAuth`] policy binding validator credentials to the
    /// tunnel for its entire lifetime with continuous live revocation checks.
    Managed(Arc<dyn ManagedAuth>),
}

/// Connection, timeout, offer, and framing limits for a running Sentinel.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub offer_ttl_ms: u64,
    pub max_offers_global: usize,
    pub max_offers_per_ip: usize,
    pub tunnel: TunnelLimits,
    pub framer: FramerLimits,
    pub ip_overrides: IpOverrides,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_connections_per_ip: 16,
            handshake_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(120),
            offer_ttl_ms: 15_000,
            max_offers_global: 4096,
            max_offers_per_ip: 32,
            tunnel: TunnelLimits::default(),
            framer: FramerLimits::default(),
            ip_overrides: IpOverrides::default(),
        }
    }
}

/// Complete configuration for starting an `erand-sentinel` instance.
#[derive(Debug)]
pub struct SentinelConfig {
    /// Public TCP bind address (`0.0.0.0:0` or public edge port).
    pub listen_addr: SocketAddr,
    /// Colocated loopback NATS server address (e.g. `127.0.0.1:4222`).
    pub upstream_nats_addr: SocketAddr,
    /// Optional TLS-first mutual authentication (`ML-DSA-65` / `MLKEM768` or `X25519MLKEM768`) to the colocated loopback broker.
    #[cfg(feature = "upstream-tls")]
    pub upstream_tls: Option<pqc_tls::TlsClientConfig>,
    /// Optional `/metrics`, `/healthz`, `/readyz` HTTP listener bind address.
    pub http_obs_addr: Option<SocketAddr>,
    /// Primary pure-PQC Sentinel identity (`ML-KEM-768` + `ML-DSA-65`).
    pub primary_key: Arc<SentinelKey>,
    /// Additional active `SentinelKey`s co-signing `VFS2` offers during overlap key rotation.
    pub rotation_co_signers: Vec<Arc<SentinelKey>>,
    /// Forward-secrecy enforcement mode.
    pub forward_secrecy: ForwardSecrecy,
    /// Edge authentication / `CONNECT` annotation mode.
    pub auth_mode: AuthMode,
    /// Resource, framing, and CIDR override limits.
    pub limits: Limits,
    /// Static-handshake replay cache (in-memory or persistent file-backed).
    pub replay_cache: Arc<BootstrapReplayCache>,
    /// Active cryptographic profile (`PurePqc` `VST3`/`VFS3` default vs `Hybrid` `VST2`/`VFS2` bridge).
    pub crypto_profile: CryptoProfile,
    /// When `crypto_profile == CryptoProfile::PurePqc`, whether transitional `Hybrid` (`VST2`/`VFS2`)
    /// tunnel handshakes and offer requests are also accepted.
    pub accept_hybrid_bridge: bool,
}

impl SentinelConfig {
    /// Builds a default `SourceAssertion` configuration (`PurePqc` by default, matching
    /// `primary_key.profile()`, with `accept_hybrid_bridge = false`) and an in-memory 5-minute replay cache.
    pub fn new(
        listen_addr: SocketAddr,
        upstream_nats_addr: SocketAddr,
        primary_key: Arc<SentinelKey>,
    ) -> Self {
        let crypto_profile = primary_key.profile();
        Self {
            listen_addr,
            upstream_nats_addr,
            #[cfg(feature = "upstream-tls")]
            upstream_tls: None,
            http_obs_addr: None,
            primary_key,
            rotation_co_signers: Vec::new(),
            forward_secrecy: ForwardSecrecy::Optional,
            auth_mode: AuthMode::SourceAssertion,
            limits: Limits::default(),
            replay_cache: Arc::new(BootstrapReplayCache::in_memory(300_000, 65_536)),
            crypto_profile,
            accept_hybrid_bridge: false,
        }
    }
}

/// Handle to a running `erand-sentinel` server.
#[derive(Debug)]
pub struct RunningSentinel {
    listen_addr: SocketAddr,
    http_obs_addr: Option<SocketAddr>,
    metrics: Arc<SentinelMetrics>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    http_task: Option<JoinHandle<()>>,
}

impl RunningSentinel {
    /// Bound public TCP socket address.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Bound observability HTTP socket address (if enabled).
    pub fn http_obs_addr(&self) -> Option<SocketAddr> {
        self.http_obs_addr
    }

    /// Shared live atomic metrics.
    pub fn metrics(&self) -> &Arc<SentinelMetrics> {
        &self.metrics
    }

    /// Gracefully stops the listener and observability tasks.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        let _ = self.accept_task.await;
        if let Some(h) = self.http_task {
            h.abort();
            let _ = h.await;
        }
    }
}

struct ConnTable {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct ConnTracker {
    max_total: usize,
    default_per_ip: usize,
    overrides: IpOverrides,
    table: Mutex<ConnTable>,
    metrics: Arc<SentinelMetrics>,
}

struct ConnGuard {
    tracker: Arc<ConnTracker>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.tracker.table.lock() {
            g.total = g.total.saturating_sub(1);
            if let Some(c) = g.per_ip.get_mut(&self.ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    g.per_ip.remove(&self.ip);
                }
            }
        }
        self.tracker
            .metrics
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl ConnTracker {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let ip_cap = self.overrides.max_connections_for(ip, self.default_per_ip);
        let mut g = self.table.lock().ok()?;
        if g.total >= self.max_total {
            return None;
        }
        let cur = g.per_ip.get(&ip).copied().unwrap_or(0);
        if cur >= ip_cap {
            return None;
        }
        g.total += 1;
        g.per_ip.insert(ip, cur + 1);
        drop(g);
        self.metrics
            .connections_accepted
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .connections_active
            .fetch_add(1, Ordering::Relaxed);
        Some(ConnGuard {
            tracker: self.clone(),
            ip,
        })
    }
}

trait BrokerIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> BrokerIo for T {}

struct SharedState {
    cfg: SentinelConfig,
    ephemeral_store: EphemeralStore,
    tracker: Arc<ConnTracker>,
    metrics: Arc<SentinelMetrics>,
}

/// Binds and starts an `erand-sentinel` edge server.
pub async fn start(cfg: SentinelConfig) -> std::io::Result<RunningSentinel> {
    let listener = TcpListener::bind(cfg.listen_addr).await?;
    let listen_addr = listener.local_addr()?;

    let metrics = SentinelMetrics::new();
    metrics.upstream_ready.store(true, Ordering::Relaxed);

    let (http_obs_addr, http_task) = if let Some(addr) = cfg.http_obs_addr {
        let http_listener = bind_http(addr).await?;
        let bound = http_listener.local_addr()?;
        let m = metrics.clone();
        (
            Some(bound),
            Some(tokio::spawn(serve_http(http_listener, m))),
        )
    } else {
        (None, None)
    };

    let ephemeral_store = EphemeralStore::new(
        cfg.limits.offer_ttl_ms,
        cfg.limits.max_offers_global,
        cfg.limits.max_offers_per_ip,
        cfg.limits.ip_overrides.clone(),
    );
    let tracker = Arc::new(ConnTracker {
        max_total: cfg.limits.max_connections,
        default_per_ip: cfg.limits.max_connections_per_ip,
        overrides: cfg.limits.ip_overrides.clone(),
        table: Mutex::new(ConnTable {
            total: 0,
            per_ip: HashMap::new(),
        }),
        metrics: metrics.clone(),
    });

    let state = Arc::new(SharedState {
        cfg,
        ephemeral_store,
        tracker,
        metrics: metrics.clone(),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let peer_ip = peer_addr.ip();
                    let Some(guard) = state.tracker.try_acquire(peer_ip) else {
                        state.metrics.connections_rejected_limit.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _guard = guard;
                        let _ = handle_client(stream, peer_ip, st).await;
                    });
                }
            }
        }
    });

    Ok(RunningSentinel {
        listen_addr,
        http_obs_addr,
        metrics,
        shutdown_tx,
        accept_task,
        http_task,
    })
}

async fn handle_client(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    st: Arc<SharedState>,
) -> Result<(), ()> {
    let hs_timeout = st.cfg.limits.handshake_timeout;

    // Read 4-byte initial magic ("VFS3"/"VFS2" offer request or "VST3"/"VST2" tunnel bootstrap).
    let mut magic = [0u8; 4];
    tokio::time::timeout(hs_timeout, stream.read_exact(&mut magic))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;

    let offer_req_profile = if magic == OFFER_MAGIC_PQC {
        Some(CryptoProfile::PurePqc)
    } else if cfg!(feature = "hybrid") && magic == OFFER_MAGIC_HYBRID {
        Some(CryptoProfile::Hybrid)
    } else {
        None
    };

    if let Some(req_profile) = offer_req_profile {
        if st.cfg.forward_secrecy == ForwardSecrecy::Disabled
            || !st
                .cfg
                .crypto_profile
                .accepts(req_profile, st.cfg.accept_hybrid_bridge)
        {
            st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        let mut crlf = [0u8; 2];
        tokio::time::timeout(hs_timeout, stream.read_exact(&mut crlf))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if crlf != *b"\r\n" {
            st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }

        let mut signers: Vec<&SentinelKey> =
            Vec::with_capacity(1 + st.cfg.rotation_co_signers.len());
        signers.push(&st.cfg.primary_key);
        for co in &st.cfg.rotation_co_signers {
            signers.push(co);
        }
        let offer =
            match st
                .ephemeral_store
                .issue_with_profile(req_profile, peer_ip, &signers, now_ms())
            {
                Ok(o) => o,
                Err(_) => {
                    st.metrics
                        .offers_rejected_limit
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            };
        let encoded = offer.encode().map_err(|_| ())?;
        let mut out = Vec::with_capacity(4 + encoded.len());
        out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        out.extend_from_slice(&encoded);
        tokio::time::timeout(hs_timeout, stream.write_all(&out))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        st.metrics.offers_issued.fetch_add(1, Ordering::Relaxed);

        // Allow client to EITHER close after fetching the offer OR immediately send VST3/VST2 on the same socket!
        match tokio::time::timeout(hs_timeout, stream.read_exact(&mut magic)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
    }

    let tun_profile = if magic == TUNNEL_MAGIC_PQC {
        CryptoProfile::PurePqc
    } else if cfg!(feature = "hybrid") && magic == TUNNEL_MAGIC_HYBRID {
        CryptoProfile::Hybrid
    } else {
        st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
        return Err(());
    };
    if !st
        .cfg
        .crypto_profile
        .accepts(tun_profile, st.cfg.accept_hybrid_bridge)
    {
        st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
        return Err(());
    }

    let mut flag_buf = [0u8; 1];
    tokio::time::timeout(hs_timeout, stream.read_exact(&mut flag_buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let flags = flag_buf[0];

    let (session, offer_challenge) = match flags {
        FLAG_STATIC_KEM => {
            if st.cfg.forward_secrecy == ForwardSecrecy::Required {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
            let mut full = vec![0u8; STATIC_BOOTSTRAP_LEN];
            full[..4].copy_from_slice(&magic);
            full[4] = flags;
            tokio::time::timeout(hs_timeout, stream.read_exact(&mut full[5..]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            match st.cfg.primary_key.accept_static_bootstrap_with_policy(
                &full,
                st.cfg.limits.tunnel,
                Some((&st.cfg.replay_cache, now_ms())),
                st.cfg.crypto_profile,
                st.cfg.accept_hybrid_bridge,
            ) {
                Ok(s) => (s, None),
                Err(crate::tunnel::TunnelError::BootstrapReplay) => {
                    st.metrics
                        .bootstrap_replays_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
                Err(_) => {
                    st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            }
        }
        FLAG_EPHEMERAL_OFFER => {
            if st.cfg.forward_secrecy == ForwardSecrecy::Disabled {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
            let mut full = vec![0u8; EPHEMERAL_BOOTSTRAP_LEN];
            full[..4].copy_from_slice(&magic);
            full[4] = flags;
            tokio::time::timeout(hs_timeout, stream.read_exact(&mut full[5..]))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let parsed = match ParsedBootstrap::parse(&full) {
                Ok(p) => p,
                Err(_) => {
                    st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            };
            let Some(offer_id) = parsed.offer_id else {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                return Err(());
            };
            let Some((eph_kem, server_challenge)) = st
                .ephemeral_store
                .consume_with_challenge(&offer_id, now_ms())
            else {
                st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                return Err(());
            };
            st.metrics.offers_consumed.fetch_add(1, Ordering::Relaxed);
            match server_accept_with_kem_and_policy(
                &eph_kem,
                &parsed,
                st.cfg.limits.tunnel,
                st.cfg.crypto_profile,
                st.cfg.accept_hybrid_bridge,
            ) {
                Ok(s) => (s, Some(server_challenge)),
                Err(_) => {
                    st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            }
        }
        _ => {
            st.metrics.handshakes_failed.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
    };

    st.metrics
        .handshakes_succeeded
        .fetch_add(1, Ordering::Relaxed);

    // Connect upstream to the colocated loopback NATS server (with optional TLS-first mTLS)
    // and read its INFO greeting first.
    let connection = tokio::time::timeout(hs_timeout, async {
        let tcp = TcpStream::connect(st.cfg.upstream_nats_addr)
            .await
            .map_err(|_| ())?;
        let _ = tcp.set_nodelay(true);
        #[cfg(feature = "upstream-tls")]
        let socket: Box<dyn BrokerIo> = if let Some(tls) = &st.cfg.upstream_tls {
            if !tls.handshake_first {
                return Err(());
            }
            Box::new(
                pqc_tls::connect_tls_for(tcp, tls, pqc_tls::Profile::Production)
                    .await
                    .map_err(|_| ())?,
            )
        } else {
            Box::new(tcp)
        };
        #[cfg(not(feature = "upstream-tls"))]
        let socket: Box<dyn BrokerIo> = Box::new(tcp);
        Ok(socket)
    })
    .await;
    st.metrics
        .upstream_ready
        .store(matches!(connection, Ok(Ok(_))), Ordering::Relaxed);
    let (up_rd, mut up_wr) = tokio::io::split(connection.map_err(|_| ())??);
    let mut up_br = BufReader::new(up_rd);

    let mut info_line = Vec::with_capacity(512);
    let info_n = tokio::time::timeout(
        hs_timeout,
        read_bounded_line(&mut up_br, &mut info_line, 16384),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    if info_n == 0 || !info_line.starts_with(b"INFO ") {
        return Err(());
    }
    let server_nonce = extract_info_nonce(&info_line);

    let session_tb = session.transcript_binding().copied();
    let (mut sealer, mut opener) = session.into_split();
    let (mut cli_rd, mut cli_wr) = stream.into_split();

    // Forward upstream INFO inside the ML-KEM-768 + ChaCha20-Poly1305 tunnel.
    let sealed_info = sealer.seal_record(&info_line).map_err(|_| ())?;
    tokio::time::timeout(hs_timeout, cli_wr.write_all(&sealed_info))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    st.metrics.frames_s2c.fetch_add(1, Ordering::Relaxed);

    // Receive and authenticate/rewrite initial client CONNECT inside the tunnel.
    let mut framer = NatsClientFramer::new(st.cfg.limits.framer);
    let connect_json = loop {
        let pt =
            match tokio::time::timeout(hs_timeout, read_tunnel_record(&mut cli_rd, &mut opener))
                .await
            {
                Ok(Ok(Some(pt))) => pt,
                _ => return Err(()),
            };
        st.metrics.frames_c2s.fetch_add(1, Ordering::Relaxed);
        if framer.push(&pt).is_err() {
            st.metrics
                .protocol_violations
                .fetch_add(1, Ordering::Relaxed);
            return Err(());
        }
        match framer.next_frame() {
            Ok(Some(ClientFrame::Connect { json_str })) => break json_str,
            Ok(None) => continue,
            _ => {
                st.metrics
                    .protocol_violations
                    .fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
        }
    };

    let tunnel_binding = match (&offer_challenge, &session_tb) {
        (Some(ch), Some(tb)) if *ch != [0u8; 32] && *tb != [0u8; 64] => {
            Some(PopTranscriptBinding {
                server_challenge: ch,
                tunnel_transcript_binding: tb,
            })
        }
        _ => None,
    };
    let peer_ip_str = peer_ip.to_string();
    let mut admission: Option<(Arc<dyn ManagedAuth>, CryptoDigest)> = None;
    let rewritten_connect = match &st.cfg.auth_mode {
        AuthMode::SourceAssertion => {
            match rewrite_connect_with_vsa2(
                &connect_json,
                &peer_ip_str,
                &st.cfg.primary_key,
                now_ms(),
            ) {
                Ok(c) => {
                    st.metrics
                        .source_assertions_signed
                        .fetch_add(1, Ordering::Relaxed);
                    c
                }
                Err(_) => {
                    st.metrics
                        .protocol_violations
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(());
                }
            }
        }
        AuthMode::Managed(policy) => {
            match policy.authorize_with_tunnel(
                &connect_json,
                server_nonce.as_deref(),
                tunnel_binding,
                now_ms(),
            ) {
                Some((wire, digest)) => {
                    admission = Some((policy.clone(), digest));
                    st.metrics
                        .local_auth_accepted
                        .fetch_add(1, Ordering::Relaxed);
                    wire
                }
                None => {
                    st.metrics
                        .local_auth_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(record) = sealer.seal_record(b"-ERR 'Authorization Violation'\r\n") {
                        let _ = cli_wr.write_all(&record).await;
                    }
                    return Err(());
                }
            }
        }
        AuthMode::Local(local_auth) => {
            match local_auth.authenticate_connect_with_tunnel(
                &connect_json,
                server_nonce.as_deref(),
                tunnel_binding,
                now_ms(),
            ) {
                Ok(ok) => {
                    let policy: Arc<dyn ManagedAuth> = local_auth.clone();
                    admission = Some((policy, ok.credential_digest));
                    st.metrics
                        .local_auth_accepted
                        .fetch_add(1, Ordering::Relaxed);
                    ok.rewritten_connect
                }
                Err(_) => {
                    st.metrics
                        .local_auth_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(err_rec) = sealer.seal_record(b"-ERR 'Authorization Violation'\r\n") {
                        let _ = cli_wr.write_all(&err_rec).await;
                    }
                    return Err(());
                }
            }
        }
    };

    let rev_counted = AtomicBool::new(false);
    let m_rev = st.metrics.clone();
    let admitted = || {
        let ok = admission
            .as_ref()
            .is_none_or(|(policy, digest)| policy.is_admitted(digest, now_ms()));
        if !ok && !rev_counted.swap(true, Ordering::Relaxed) {
            m_rev
                .live_revocations_terminated
                .fetch_add(1, Ordering::Relaxed);
        }
        ok
    };
    if !admitted() {
        return Err(());
    }

    tokio::time::timeout(hs_timeout, up_wr.write_all(&rewritten_connect))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;

    // Drain any pipelined post-CONNECT frames that arrived in the same encrypted record.
    loop {
        match framer.next_frame() {
            Ok(Some(ClientFrame::Forward(raw))) => {
                if !admitted() || !valid_control_line(&raw) {
                    return Err(());
                }
                tokio::time::timeout(hs_timeout, up_wr.write_all(&raw))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            }
            Ok(None) => break,
            _ => {
                st.metrics
                    .protocol_violations
                    .fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
        }
    }

    // Pump full-duplex encrypted tunnel <-> loopback NATS traffic with continuous live revocation!
    let idle = st.cfg.limits.idle_timeout;
    let max_rec = st.cfg.limits.tunnel.max_record_plaintext.min(64 * 1024);
    let m_c2s = st.metrics.clone();
    let m_s2c = st.metrics.clone();

    let c2s = async {
        loop {
            let pt = match tokio::time::timeout(idle, read_tunnel_record(&mut cli_rd, &mut opener))
                .await
            {
                Ok(Ok(Some(pt))) => pt,
                _ => break,
            };
            m_c2s.frames_c2s.fetch_add(1, Ordering::Relaxed);
            if framer.push(&pt).is_err() {
                m_c2s.protocol_violations.fetch_add(1, Ordering::Relaxed);
                break;
            }
            let mut bad = false;
            loop {
                match framer.next_frame() {
                    Ok(Some(ClientFrame::Forward(raw))) => {
                        if !admitted()
                            || !valid_control_line(&raw)
                            || up_wr.write_all(&raw).await.is_err()
                        {
                            bad = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    _ => {
                        m_c2s.protocol_violations.fetch_add(1, Ordering::Relaxed);
                        bad = true;
                        break;
                    }
                }
            }
            if bad {
                break;
            }
        }
    };

    let s2c = async {
        let mut buf = vec![0u8; max_rec];
        loop {
            let n = match tokio::time::timeout(idle, up_br.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => n,
            };
            let Ok(rec) = sealer.seal_record(&buf[..n]) else {
                break;
            };
            if !admitted() || cli_wr.write_all(&rec).await.is_err() {
                break;
            }
            m_s2c.frames_s2c.fetch_add(1, Ordering::Relaxed);
        }
    };

    tokio::select! {
        _ = c2s => {}
        _ = s2c => {}
        _ = async {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tick.tick().await;
                if !admitted() {
                    break;
                }
            }
        } => {}
    }

    Ok(())
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    rd: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = rd.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeds max_len",
                ));
            }
            out.extend_from_slice(&available[..take]);
            rd.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line exceeds max_len",
            ));
        }
        out.extend_from_slice(available);
        rd.consume(len);
        total += len;
    }
}

/// Async helper to read and open one encrypted record from an `AsyncReadExt` stream.
pub async fn read_tunnel_record<R: AsyncReadExt + Unpin>(
    rd: &mut R,
    opener: &mut TunnelOpener,
) -> Result<Option<Vec<u8>>, crate::tunnel::TunnelError> {
    let mut hdr = [0u8; 4];
    match rd.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(crate::tunnel::TunnelError::AeadRejected),
    }
    let body_len = u32::from_be_bytes(hdr) as usize;
    opener.check_incoming_body_len(body_len)?;
    let mut body = vec![0u8; body_len];
    rd.read_exact(&mut body)
        .await
        .map_err(|_| crate::tunnel::TunnelError::AeadRejected)?;
    opener.open_record_body(&body).map(Some)
}

/// Client dialer helper (`PurePqc` `VFS3` + `VST3` default): connects to an `erand-sentinel`
/// endpoint using forward-secret single-use ephemeral `ML-KEM-768` offer verification against `pins`.
pub async fn dial_forward_secret(
    addr: SocketAddr,
    pins: &PinnedSentinels,
    limits: TunnelLimits,
    now_ms: u64,
) -> Result<(TcpStream, TunnelSealer, TunnelOpener, Vec<u8>), String> {
    dial_forward_secret_with_profile(CryptoProfile::PurePqc, addr, pins, limits, now_ms).await
}

/// Strict V3 client dialer helper (`PurePqc` dual-pinned `VFS3` + `VST3`): requires the Sentinel
/// pin to carry BOTH `ML-DSA-65` and `SLH-DSA-SHAKE-192f` keys (`verify_require_dual`) and returns
/// the verified [`VerifiedOffer`] (including `server_challenge`) alongside `(stream, sealer, opener, info)`.
pub async fn dial_forward_secret_v3(
    addr: SocketAddr,
    pins: &PinnedSentinels,
    limits: TunnelLimits,
    now_ms: u64,
) -> Result<
    (
        TcpStream,
        TunnelSealer,
        TunnelOpener,
        Vec<u8>,
        VerifiedOffer,
    ),
    String,
> {
    dial_forward_secret_internal(CryptoProfile::PurePqc, addr, pins, limits, now_ms, true).await
}

/// Profile-dispatched client dialer helper (`VFS3`/`VST3` for `PurePqc`, `VFS2`/`VST2` for `Hybrid`).
pub async fn dial_forward_secret_with_profile(
    profile: CryptoProfile,
    addr: SocketAddr,
    pins: &PinnedSentinels,
    limits: TunnelLimits,
    now_ms: u64,
) -> Result<(TcpStream, TunnelSealer, TunnelOpener, Vec<u8>), String> {
    let (stream, sealer, opener, info, _) =
        dial_forward_secret_internal(profile, addr, pins, limits, now_ms, false).await?;
    Ok((stream, sealer, opener, info))
}

async fn dial_forward_secret_internal(
    profile: CryptoProfile,
    addr: SocketAddr,
    pins: &PinnedSentinels,
    limits: TunnelLimits,
    now_ms: u64,
    require_dual_pin: bool,
) -> Result<
    (
        TcpStream,
        TunnelSealer,
        TunnelOpener,
        Vec<u8>,
        VerifiedOffer,
    ),
    String,
> {
    if !profile.is_compiled() {
        return Err("hybrid profile requires the `hybrid` Cargo feature".into());
    }
    let preface = match profile {
        CryptoProfile::PurePqc => OFFER_REQUEST_PREFACE_PQC,
        CryptoProfile::Hybrid => OFFER_REQUEST_PREFACE_HYBRID,
    };
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    stream
        .write_all(preface)
        .await
        .map_err(|e| format!("write VFS3/VFS2 preface failed: {e}"))?;

    let mut len_hdr = [0u8; 4];
    stream
        .read_exact(&mut len_hdr)
        .await
        .map_err(|e| format!("read offer len failed: {e}"))?;
    let offer_len = u32::from_be_bytes(len_hdr) as usize;
    if offer_len == 0 || offer_len > MAX_OFFER_WIRE_BYTES {
        return Err(format!("invalid offer length {offer_len}"));
    }
    let mut offer_buf = vec![0u8; offer_len];
    stream
        .read_exact(&mut offer_buf)
        .await
        .map_err(|e| format!("read offer failed: {e}"))?;

    let offer = Offer::decode(&offer_buf).map_err(|e| e.to_string())?;
    if offer.profile != profile {
        return Err(format!(
            "offer profile {:?} did not match requested {:?}",
            offer.profile, profile
        ));
    }
    let verified = if require_dual_pin {
        offer
            .verify_require_dual(pins, now_ms, 5_000)
            .map_err(|e| e.to_string())?
    } else {
        offer
            .verify(pins, now_ms, 5_000)
            .map_err(|e| e.to_string())?
    };

    let (bootstrap, session): (Vec<u8>, TunnelSession) = client_connect_bootstrap_with_profile(
        profile,
        &verified.ephemeral_mlkem_pk,
        Some(verified.offer_id),
        limits,
    )
    .map_err(|e| e.to_string())?;

    stream
        .write_all(&bootstrap)
        .await
        .map_err(|e| format!("write VST3/VST2 bootstrap failed: {e}"))?;

    let (sealer, mut opener) = session.into_split();
    let info = read_tunnel_record(&mut stream, &mut opener)
        .await
        .map_err(|e| format!("read initial INFO failed: {e}"))?
        .ok_or_else(|| "EOF waiting for server INFO".to_string())?;

    Ok((stream, sealer, opener, info, verified))
}
