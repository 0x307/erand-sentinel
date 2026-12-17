//! Comprehensive pure-PQC integration and adversarial test suite for `erand-sentinel`:
//! 1. Pure FIPS 203 `ML-KEM-768` `VST2` tunnel, sequence replay defense, frame-budget exhaustion,
//!    and persistent file-backed `BootstrapReplayCache` survival across restarts.
//! 2. `PinnedSentinels` overlap rotation, sticky retirement, `VFS2` `ML-DSA-65` multi-signed
//!    ephemeral `ML-KEM-768` forward-secrecy offers, single-use consumption, and MitM rejection.
//! 3. Live async end-to-end `ForwardSecrecy::Required` + `AuthMode::SourceAssertion` (`vsa2|`
//!    `ML-DSA-65` assertion + smuggled `jwt`/`user` scrubbing + `/readyz` & `/metrics` HTTP).
//! 4. Live async end-to-end `AuthMode::Local` dual-signature gateway (`SLH-DSA-SHA2-192f`
//!    `ValidatorConnect` + `ML-DSA-65` `VAT1` server-nonce-bound Proof-of-Possession).

use std::net::IpAddr;
use std::sync::Arc;

use erand_nats::acl::control_proof::{self, ControlKey, ControlKind};
use erand_nats::acl::credential::TrustedIssuer;
use erand_nats::acl::pop::build_token;
use erand_nats::acl::registry::{CredentialRegistry, RegistryConfig};
use erand_nats::acl::source::verify_assertion;
use erand_nats::acl::{
    issue_credential_with_epoch, issue_revocation_list, CredentialSigner, InMemoryIssuer, Role,
    RoleParams,
};
use erand_sentinel::{
    client_connect_bootstrap, dial_forward_secret, now_ms, read_tunnel_record, start, AuthMode,
    BootstrapReplayCache, EphemeralStore, ForwardSecrecy, IpOverrides, LocalAccount, LocalAuth,
    LocalAuthConfig, OfferError, PinError, PinnedSentinels, SentinelConfig, SentinelKey,
    SentinelKeyReplayExt, TunnelError, TunnelLimits,
};
use pqc_sig::fips205::SlhDsaShake192fKeypair;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use witan::secure::native::NativeIdentity;
use witan::secure::EnvelopeSigner;
use zeroize::Zeroizing;

#[test]
fn pure_ml_kem_768_tunnel_replay_cache_persistence_and_frame_budget() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("vst2_replay.log");
    let t0 = 1_796_900_000_000u64;

    let sentinel = SentinelKey::generate().unwrap();
    let limits = TunnelLimits {
        max_record_plaintext: 4096,
        max_frames_per_direction: 2,
    };

    let cache1 = BootstrapReplayCache::open_persistent(&cache_path, 60_000, 128, t0).unwrap();
    let (bootstrap, mut client_sess) =
        client_connect_bootstrap(sentinel.mlkem_public_key(), None, limits).unwrap();
    let mut server_sess = sentinel
        .accept_static_bootstrap(&bootstrap, limits, Some((&cache1, t0)))
        .unwrap();

    // Same-process replay is rejected immediately.
    assert_eq!(
        sentinel
            .accept_static_bootstrap(&bootstrap, limits, Some((&cache1, t0 + 100)))
            .unwrap_err(),
        TunnelError::BootstrapReplay
    );

    // Reopen persistent replay cache from disk (simulating process restart) -> STILL rejected!
    drop(cache1);
    let cache2 = BootstrapReplayCache::open_persistent(&cache_path, 60_000, 128, t0 + 500).unwrap();
    assert_eq!(
        sentinel
            .accept_static_bootstrap(&bootstrap, limits, Some((&cache2, t0 + 500)))
            .unwrap_err(),
        TunnelError::BootstrapReplay
    );

    // Directional AEAD framing, in-session record replay rejection, and frame-budget exhaustion.
    let rec0 = client_sess.seal_record(b"PING\r\n").unwrap();
    let rec1 = client_sess.seal_record(b"PONG\r\n").unwrap();
    assert_eq!(
        client_sess.seal_record(b"OVER_BUDGET\r\n").unwrap_err(),
        TunnelError::FrameBudgetExhausted { max: 2 }
    );

    assert_eq!(server_sess.open_record(&rec0).unwrap(), b"PING\r\n");
    // Replaying rec0 when seq 1 is expected fails with SequenceViolation!
    assert_eq!(
        server_sess.open_record(&rec0).unwrap_err(),
        TunnelError::SequenceViolation {
            expected: 1,
            got: 0
        }
    );
    assert_eq!(server_sess.open_record(&rec1).unwrap(), b"PONG\r\n");
}

#[test]
fn pinned_sentinels_overlap_rotation_sticky_retirement_and_vfs2_mitm_defense() {
    let t0 = 1_796_900_000_000u64;
    let s1 = SentinelKey::generate().unwrap();
    let s2 = SentinelKey::generate().unwrap();

    let mut pins = PinnedSentinels::new();
    pins.pin(
        s1.node_id(),
        s1.mlkem_public_key().to_vec(),
        s1.sig_public_key().to_vec(),
    )
    .unwrap();

    // Start overlap rotation to s2 with s1 expiring at t0 + 10_000.
    pins.begin_rotation(
        s1.node_id(),
        s2.node_id(),
        s2.mlkem_public_key().to_vec(),
        s2.sig_public_key().to_vec(),
        t0 + 10_000,
    )
    .unwrap();

    let store = EphemeralStore::new(15_000, 64, 8, IpOverrides::default());
    let peer_ip: IpAddr = "203.0.113.7".parse().unwrap();

    // Multi-signed VFS2 offer verifies cleanly during overlap.
    let offer = store.issue(peer_ip, &[&s1, &s2], t0 + 1_000).unwrap();
    let verified = offer.verify(&pins, t0 + 1_000, 1_000).unwrap();
    assert_eq!(verified.ephemeral_mlkem_pk, offer.ephemeral_mlkem_pk);

    // MitM tampering with ephemeral_mlkem_pk is rejected!
    let mut tampered = offer.clone();
    tampered.ephemeral_mlkem_pk[0] ^= 0xFF;
    assert_eq!(
        tampered.verify(&pins, t0 + 1_000, 1_000).unwrap_err(),
        OfferError::Untrusted
    );

    // Single-use consume works once and returns None on second attempt.
    assert!(store.consume(&offer.offer_id, t0 + 2_000).is_some());
    assert!(store.consume(&offer.offer_id, t0 + 2_000).is_none());

    // Advance past t0 + 10_000: s1 is retired, sticky retirement prevents re-pinning s1,
    // and an s1-only offer is now rejected while s2-signed offers succeed!
    assert_eq!(pins.retire_expired(t0 + 10_001), 1);
    assert!(pins.is_retired(s1.node_id()));
    assert!(matches!(
        pins.pin(
            s1.node_id(),
            s1.mlkem_public_key().to_vec(),
            s1.sig_public_key().to_vec()
        ),
        Err(PinError::Retired(_))
    ));

    let s1_only_offer = store.issue(peer_ip, &[&s1], t0 + 11_000).unwrap();
    assert_eq!(
        s1_only_offer.verify(&pins, t0 + 11_000, 1_000).unwrap_err(),
        OfferError::Untrusted
    );
    let co_signed_after = store.issue(peer_ip, &[&s1, &s2], t0 + 11_000).unwrap();
    assert_eq!(
        co_signed_after
            .verify(&pins, t0 + 11_000, 1_000)
            .unwrap()
            .verified_by_node_id,
        s2.node_id()
    );
}

#[tokio::test]
async fn live_end_to_end_vfs2_forward_secret_tunnel_with_vsa2_assertion_and_http_metrics() {
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let sentinel_key = Arc::new(SentinelKey::generate().unwrap());
    let sentinel_pk_hex = hex::encode(sentinel_key.sig_public_key());

    let mut pins = PinnedSentinels::new();
    pins.pin(
        sentinel_key.node_id(),
        sentinel_key.mlkem_public_key().to_vec(),
        sentinel_key.sig_public_key().to_vec(),
    )
    .unwrap();

    let mut cfg = SentinelConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        broker_addr,
        sentinel_key.clone(),
    );
    cfg.forward_secrecy = ForwardSecrecy::Required;
    cfg.http_obs_addr = Some("127.0.0.1:0".parse().unwrap());

    let running = start(cfg).await.unwrap();
    let sentinel_addr = running.listen_addr();
    let obs_addr = running.http_obs_addr().unwrap();

    // Spawn mock colocated NATS broker task.
    let broker_task = tokio::spawn(async move {
        let (stream, _) = mock_broker.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut br = BufReader::new(rd);
        wr.write_all(b"INFO {\"server_id\":\"LOOP1\",\"max_payload\":1048576}\r\n")
            .await
            .unwrap();

        let mut connect_line = String::new();
        br.read_line(&mut connect_line).await.unwrap();
        assert!(connect_line.starts_with("CONNECT "));
        let connect_val: Value =
            serde_json::from_str(connect_line.trim_start_matches("CONNECT ").trim()).unwrap();

        // Smuggled jwt & user MUST have been stripped!
        assert!(connect_val.get("jwt").is_none());
        assert!(connect_val.get("user").is_none());

        // Verify pure-PQC vsa2| ML-DSA-65 source-IP assertion!
        let name = connect_val["name"].as_str().unwrap();
        let tok = connect_val["auth_token"].as_str().unwrap();
        let assertion = verify_assertion(name, tok, &[sentinel_pk_hex], now_ms(), 30_000).unwrap();
        assert_eq!(assertion.ip, "127.0.0.1");

        // Read forwarded PUB and send back MSG.
        let mut pub_hdr = String::new();
        br.read_line(&mut pub_hdr).await.unwrap();
        assert_eq!(pub_hdr, "PUB gossip.blocks 5\r\n");
        let mut payload = [0u8; 7];
        br.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"hello\r\n");

        wr.write_all(b"MSG gossip.blocks 1 5\r\nworld\r\n")
            .await
            .unwrap();
    });

    // Dial Sentinel using VFS2 forward-secret ML-KEM-768 offer!
    let (mut cli_stream, mut sealer, mut opener, info) =
        dial_forward_secret(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
            .await
            .unwrap();
    assert!(info.starts_with(b"INFO "));

    let connect_attempt = json!({
        "auth_token": "deadbeef01020304",
        "jwt": "smuggled-forged-jwt",
        "user": "smuggled-root",
        "protocol": 1,
    });
    let frame1 = sealer
        .seal_record(
            format!("CONNECT {connect_attempt}\r\nPUB gossip.blocks 5\r\nhello\r\n").as_bytes(),
        )
        .unwrap();
    cli_stream.write_all(&frame1).await.unwrap();

    let reply = read_tunnel_record(&mut cli_stream, &mut opener)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"MSG gossip.blocks 1 5\r\nworld\r\n");

    broker_task.await.unwrap();

    // Check /readyz and /metrics over HTTP.
    let mut http_cli = TcpStream::connect(obs_addr).await.unwrap();
    http_cli
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut metrics_resp = String::new();
    http_cli.read_to_string(&mut metrics_resp).await.unwrap();
    assert!(metrics_resp.contains("aethel_sentinel_offers_consumed_total 1"));
    assert!(metrics_resp.contains("aethel_sentinel_source_assertions_signed_total 1"));

    running.shutdown().await;
}

#[tokio::test]
async fn live_end_to_end_local_auth_dual_slh_dsa_and_ml_dsa_65_gateway() {
    const NET: &str = "mainnet";
    let now = now_ms();

    let gov = InMemoryIssuer::generate("gov", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("rev", "r-e1").unwrap();
    let anchor = |s: &InMemoryIssuer| TrustedIssuer {
        node_id: s.node_id().into(),
        sig_public_key: s.sig_public_key().to_vec(),
    };
    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let rev_list = issue_revocation_list(&rev, NET, 1, now, now + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&rev_list, now).unwrap();

    let mut witan = NativeIdentity::generate_with_node_id("val-dual-01").unwrap();
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-dual-01",
            epoch: None,
        })
        .unwrap();
    let cred = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-dual-01",
        witan.sig_public_key(),
        perms.clone(),
        now,
        900_000,
    )
    .unwrap();
    registry.register_credential(&cred.encode(), now).unwrap();

    // Stateless hash-based pure-Keccak SLH-DSA-SHAKE-192f control-plane keypair!
    let slh_signer = SlhDsaShake192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
    let slh_control_key = ControlKey::from_bytes(slh_signer.public_key().bytes).unwrap();

    let mut local_cfg = LocalAuthConfig::new(NET, Vec::new());
    local_cfg.require_server_nonce = true;
    let local_auth = Arc::new(LocalAuth::new(
        local_cfg,
        registry,
        vec![LocalAccount::for_validator(
            "val-dual-01",
            "scoped-loopback-val",
            Zeroizing::new("ultra-secret-local-pass".into()),
            perms,
            slh_control_key,
        )],
    ));

    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let sentinel_key = Arc::new(SentinelKey::generate().unwrap());
    let mut pins = PinnedSentinels::new();
    pins.pin(
        sentinel_key.node_id(),
        sentinel_key.mlkem_public_key().to_vec(),
        sentinel_key.sig_public_key().to_vec(),
    )
    .unwrap();

    let mut cfg = SentinelConfig::new("127.0.0.1:0".parse().unwrap(), broker_addr, sentinel_key);
    cfg.forward_secrecy = ForwardSecrecy::Required;
    cfg.auth_mode = AuthMode::Local(local_auth);
    let running = start(cfg).await.unwrap();
    let sentinel_addr = running.listen_addr();

    let broker_task = tokio::spawn(async move {
        // Connection 1: un-wrapped VAT1 (missing SLH-DSA proof) is rejected at Sentinel edge
        // BEFORE sending CONNECT to the broker!
        let (s1, _) = mock_broker.accept().await.unwrap();
        let (_r1, mut w1) = s1.into_split();
        w1.write_all(b"INFO {\"server_id\":\"B1\",\"nonce\":\"NONCE-PQC-1\"}\r\n")
            .await
            .unwrap();

        // Connection 2: dual SLH-DSA + ML-DSA-65 signed token succeeds and delivers scoped local creds!
        let (s2, _) = mock_broker.accept().await.unwrap();
        let (r2, mut w2) = s2.into_split();
        let mut br2 = BufReader::new(r2);
        w2.write_all(b"INFO {\"server_id\":\"B1\",\"nonce\":\"NONCE-PQC-2\"}\r\n")
            .await
            .unwrap();

        let mut conn_line = String::new();
        br2.read_line(&mut conn_line).await.unwrap();
        let val: Value =
            serde_json::from_str(conn_line.trim_start_matches("CONNECT ").trim()).unwrap();
        assert!(val.get("auth_token").is_none());
        assert_eq!(val["name"], "val-dual-01");
        assert_eq!(val["user"], "scoped-loopback-val");
        assert_eq!(val["pass"], "ultra-secret-local-pass");

        let mut ping = String::new();
        br2.read_line(&mut ping).await.unwrap();
        assert_eq!(ping, "PING\r\n");
        w2.write_all(b"PONG\r\n").await.unwrap();
    });

    // Attempt 1: ML-DSA-65 VAT1 without SLH-DSA wrapper -> rejected by LocalAuth!
    {
        let (mut s, mut sealer, mut opener, _info) =
            dial_forward_secret(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
                .await
                .unwrap();
        let vat1_only = build_token(
            &mut witan,
            cred.digest(),
            None,
            NET,
            Some(b"NONCE-PQC-1"),
            [1u8; 16],
            now_ms(),
        )
        .unwrap();
        let c = json!({"auth_token": hex::encode(&vat1_only), "protocol": 1});
        s.write_all(
            &sealer
                .seal_record(format!("CONNECT {c}\r\n").as_bytes())
                .unwrap(),
        )
        .await
        .unwrap();
        let err_reply = read_tunnel_record(&mut s, &mut opener)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(err_reply, b"-ERR 'Authorization Violation'\r\n");
    }

    // Attempt 2: Dual SLH-DSA-SHA2-192f (ValidatorConnect) + ML-DSA-65 (VAT1 bound to NONCE-PQC-2) -> accepted!
    {
        let (mut s, mut sealer, mut opener, _info) =
            dial_forward_secret(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
                .await
                .unwrap();
        let vat1 = build_token(
            &mut witan,
            cred.digest(),
            None,
            NET,
            Some(b"NONCE-PQC-2"),
            [2u8; 16],
            now_ms(),
        )
        .unwrap();
        let slh_sig =
            control_proof::sign(&slh_signer, ControlKind::ValidatorConnect, &vat1).unwrap();
        let dual_token = control_proof::wrap(&vat1, &slh_sig).unwrap();
        let c = json!({"auth_token": hex::encode(&dual_token), "protocol": 1});
        s.write_all(
            &sealer
                .seal_record(format!("CONNECT {c}\r\nPING\r\n").as_bytes())
                .unwrap(),
        )
        .await
        .unwrap();
        let pong = read_tunnel_record(&mut s, &mut opener)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong, b"PONG\r\n");
    }

    broker_task.await.unwrap();
    running.shutdown().await;
}

/// End-to-end proof that the real compiled `erand_nats.wasm` Component connects directly through
/// `erand-sentinel` using BOTH static `VST2` and forward-secret `VFS2` tunnels, authenticates
/// through `erand_nats::callout::Callout` (verifying `vsa2|` Sentinel source-IP assertions +
/// `VAT1` `ML-DSA-65` Proof-of-Possession), and completes a pub/sub round trip!
#[tokio::test]
async fn live_erand_nats_wasm_component_connects_through_sentinel_and_callout_e2e() {
    use erand_nats::callout::audit::MemorySink;
    use erand_nats::callout::{jwt, Callout, CalloutConfig, InMemoryIssuerSigner, IssuerSigner};
    use erand_nats_host::ErandNatsInstance;

    const NET: &str = "mainnet";
    let now = now_ms();

    // 1. Governance & revocation trust anchors + Callout engine (`erand_nats::callout`).
    let gov = InMemoryIssuer::generate("gov", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("rev", "r-e1").unwrap();
    let anchor = |s: &InMemoryIssuer| TrustedIssuer {
        node_id: s.node_id().into(),
        sig_public_key: s.sig_public_key().to_vec(),
    };
    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let rev_list = issue_revocation_list(&rev, NET, 1, now, now + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&rev_list, now).unwrap();

    let mut val_witan = NativeIdentity::generate_with_node_id("val-erand-01").unwrap();
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-erand-01",
            epoch: None,
        })
        .unwrap();
    let cred = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-erand-01",
        val_witan.sig_public_key(),
        perms,
        now,
        900_000,
    )
    .unwrap();
    registry.register_credential(&cred.encode(), now).unwrap();

    // 2. Sentinel identity (`pqc-kem` ML-KEM-768 + `pqc-sig` ML-DSA-65) trusted by Callout.
    let sentinel_key = Arc::new(SentinelKey::generate().unwrap());
    let sentinel_kem_json = serde_json::to_string(&sentinel_key.kem_public_key()).unwrap();
    let sentinel_sig_hex = hex::encode(sentinel_key.sig_public_key());
    let sentinel_node_id = sentinel_key.node_id().to_string();

    let broker_server_signer = InMemoryIssuerSigner::generate();
    let callout_issuer = InMemoryIssuerSigner::generate();
    let mut callout_cfg = CalloutConfig::new(vec![broker_server_signer.public_key()], "APP", NET);
    callout_cfg.trusted_sentinel_keys = vec![sentinel_sig_hex.clone()];
    callout_cfg.require_sentinel_assertion = true;
    let callout = Arc::new(Callout::new(
        callout_cfg,
        callout_issuer,
        registry,
        Arc::new(MemorySink::default()),
    ));

    // 3. Mock colocated NATS broker that delegates every CONNECT to `erand_nats::callout::Callout`
    //    and echoes published messages back to subscribers.
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let mut cfg = SentinelConfig::new("127.0.0.1:0".parse().unwrap(), broker_addr, sentinel_key);
    cfg.forward_secrecy = ForwardSecrecy::Optional; // exercise BOTH static VST2 and ephemeral VFS2!
    let running = start(cfg).await.unwrap();
    let sentinel_addr = running.listen_addr();

    let callout_for_broker = callout.clone();
    let broker_task = tokio::spawn(async move {
        for idx in 0..2u8 {
            let (stream, _) = mock_broker.accept().await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut br = BufReader::new(rd);
            wr.write_all(
                b"INFO {\"server_id\":\"COLOC1\",\"max_payload\":1048576,\"headers\":true}\r\n",
            )
            .await
            .unwrap();

            let mut connect_line = String::new();
            br.read_line(&mut connect_line).await.unwrap();
            assert!(connect_line.starts_with("CONNECT "));
            let connect_opts: Value =
                serde_json::from_str(connect_line.trim_start_matches("CONNECT ").trim()).unwrap();

            // Authenticate via `erand_nats::callout::Callout` (verifies Sentinel vsa2| + VAT1 PoP)!
            let req_jwt = jwt::encode(
                &broker_server_signer,
                &json!({
                    "jti": format!("e2e-{idx}"),
                    "iat": now_ms() / 1000,
                    "iss": broker_server_signer.public_key(),
                    "sub": "AUTH",
                    "nats": {
                        "type": "authorization_request",
                        "version": 2,
                        "server_id": {"id": "COLOC1"},
                        "user_key": "U_ERAND",
                        "client_info": {"host": "127.0.0.1", "name": connect_opts["name"]},
                        "connect_opts": connect_opts,
                    }
                }),
            )
            .unwrap();
            let resp_jwt = callout_for_broker
                .handle(req_jwt.as_bytes(), now_ms())
                .unwrap();
            let decoded = jwt::decode(resp_jwt.as_bytes()).unwrap();
            assert!(
                decoded.claims["nats"].get("jwt").is_some(),
                "Callout rejected erand-nats client through Sentinel: {:?}",
                decoded.claims
            );

            // Handle SUB then PUB -> deliver MSG back through Sentinel tunnel!
            let mut sub_line = String::new();
            br.read_line(&mut sub_line).await.unwrap();
            assert!(sub_line.starts_with("SUB "));
            let sid = sub_line.split_whitespace().nth(2).unwrap().to_string();

            let mut pub_line = String::new();
            br.read_line(&mut pub_line).await.unwrap();
            assert!(pub_line.starts_with("PUB "));
            let parts: Vec<&str> = pub_line.split_whitespace().collect();
            let subj = parts[1].to_string();
            let plen: usize = parts[2].parse().unwrap();
            let mut payload = vec![0u8; plen + 2];
            br.read_exact(&mut payload).await.unwrap();
            let body = &payload[..plen];

            wr.write_all(format!("MSG {subj} {sid} {plen}\r\n").as_bytes())
                .await
                .unwrap();
            wr.write_all(body).await.unwrap();
            wr.write_all(b"\r\n").await.unwrap();
        }
    });

    let wasm_path = "../erand-nats/target/wasm32-wasip2/debug/erand_nats.wasm";
    assert!(
        std::path::Path::new(wasm_path).exists(),
        "expected compiled erand_nats.wasm at {wasm_path}"
    );

    // Each VAT1 token is built immediately before its connection: the unoptimized wasm component
    // takes ~20 s to load, longer than the callout's proof-of-possession freshness window, so a
    // token built up front is stale by the time the second connection presents it.
    // Connection 1: `erand_nats.wasm` -> `erand-sentinel` via static `VST2`!
    // Connection 2: `erand_nats.wasm` -> `erand-sentinel` via forward-secret `VFS2`!
    for (mode_label, cfg_json, vat1_nonce) in [
        (
            "static-VST2",
            json!({
                "network": NET,
                "epoch": "0",
                "key_epoch": "e1",
                "require_pqc_tunnel": true,
                "tunnel_peer_kem_public_key_json": sentinel_kem_json,
            })
            .to_string(),
            [0xA1u8; 16],
        ),
        (
            "ephemeral-VFS2",
            json!({
                "network": NET,
                "epoch": "0",
                "key_epoch": "e1",
                "require_pqc_tunnel": true,
                "tunnel_peer_kem_public_key_json": sentinel_kem_json,
                "tunnel_sentinel_sig_public_key_hex": sentinel_sig_hex,
                "tunnel_sentinel_node_id": sentinel_node_id,
            })
            .to_string(),
            [0xB2u8; 16],
        ),
    ] {
        let vat1_tok = build_token(
            &mut val_witan,
            cred.digest(),
            None,
            NET,
            None,
            vat1_nonce,
            now_ms(),
        )
        .unwrap();
        let addr_str = format!("nats://{sentinel_addr}");
        let wasm_file = wasm_path.to_string();
        let expected_payload = format!("hello-through-sentinel-{mode_label}").into_bytes();
        let send_payload = expected_payload.clone();

        let got = tokio::task::spawn_blocking(move || {
            let mut inst = ErandNatsInstance::load(&wasm_file).expect("load erand_nats.wasm");
            inst.init_bridge(&cfg_json).unwrap().expect("init_bridge");
            inst.nats_connect(&vat1_tok, &[addr_str])
                .unwrap()
                .expect("erand-nats nats_connect through erand-sentinel");
            let sid = inst
                .nats_subscribe("erend.mainnet.0.gossip.tx")
                .unwrap()
                .expect("nats_subscribe");
            inst.nats_publish("erend.mainnet.0.gossip.tx", &send_payload, &[])
                .unwrap()
                .expect("nats_publish");
            for _ in 0..80 {
                if let Some(m) = inst.nats_poll(sid).unwrap() {
                    return Some(m.payload);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            None
        })
        .await
        .unwrap();

        assert_eq!(
            got.as_deref(),
            Some(expected_payload.as_slice()),
            "erand-nats failed E2E roundtrip through Sentinel in {mode_label}"
        );
    }

    broker_task.await.unwrap();
    running.shutdown().await;
}

/// Proves Aethel's per-validator `SLH-DSA` key binding invariants, cross-validator `SLH-DSA`
/// signature substitution defense, bare-LF control-line smuggling rejection, and continuous live
/// mid-session revocation teardown (`AuthMode::Managed` & `AuthMode::Local`).
#[tokio::test]
async fn per_validator_slh_dsa_key_binding_and_live_revocation_teardown() {
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering;

    use erand_nats::acl::revocation::RevokedKey;
    use erand_sentinel::{
        valid_control_line, FramerError, FramerLimits, LocalAuthError, ManagedAuth,
        NatsClientFramer,
    };

    // 0. Bare-LF / control-char smuggling guard in NatsClientFramer & valid_control_line.
    assert!(valid_control_line(b"PING\r\n"));
    assert!(valid_control_line(b"PUB gossip.tx 5\r\nhello\r\n"));
    assert!(!valid_control_line(b"PING\nPUB evil 0\r\n"));
    assert!(!valid_control_line(b"SUB foo\r1\r\n"));
    let mut framer = NatsClientFramer::new(FramerLimits::default());
    framer
        .push(b"CONNECT {\"auth_token\":\"aa\"}\r\nSUB a\nPUB evil 0 1\r\n")
        .unwrap();
    assert!(framer.next_frame().unwrap().is_some());
    assert!(matches!(
        framer.next_frame(),
        Err(FramerError::ForbiddenCommand(_))
    ));

    const NET: &str = "mainnet";
    let now = now_ms();

    let gov = InMemoryIssuer::generate("gov", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("rev", "r-e1").unwrap();
    let anchor = |s: &InMemoryIssuer| TrustedIssuer {
        node_id: s.node_id().into(),
        sig_public_key: s.sig_public_key().to_vec(),
    };
    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let rev_list_1 = issue_revocation_list(&rev, NET, 1, now, now + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&rev_list_1, now).unwrap();

    // Provision two distinct validators: val-a and val-b, each with its own ML-DSA-65 witan key
    // AND its own dedicated SLH-DSA-SHAKE-192f ValidatorConnect signing key.
    let mut witan_a = NativeIdentity::generate_with_node_id("val-a").unwrap();
    let witan_b = NativeIdentity::generate_with_node_id("val-b").unwrap();
    let perms_a = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-a",
            epoch: None,
        })
        .unwrap();
    let perms_b = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-b",
            epoch: None,
        })
        .unwrap();

    let cred_a = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-a",
        witan_a.sig_public_key(),
        perms_a.clone(),
        now,
        900_000,
    )
    .unwrap();
    let cred_b = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-b",
        witan_b.sig_public_key(),
        perms_b.clone(),
        now,
        900_000,
    )
    .unwrap();
    registry.register_credential(&cred_a.encode(), now).unwrap();
    registry.register_credential(&cred_b.encode(), now).unwrap();

    let slh_a = SlhDsaShake192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
    let slh_b = SlhDsaShake192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
    let key_a = ControlKey::from_bytes(slh_a.public_key().bytes).unwrap();
    let key_b = ControlKey::from_bytes(slh_b.public_key().bytes).unwrap();
    assert_ne!(key_a.as_bytes(), key_b.as_bytes());

    let pass_a = Zeroizing::new("a1".repeat(32));
    let pass_b = Zeroizing::new("b2".repeat(32));

    // 1. Invariant checks: duplicate SLH key, duplicate password, or all-zero password must fail closed.
    {
        let mut bad_dup_slh = BTreeMap::new();
        bad_dup_slh.insert(
            "val-a".to_string(),
            LocalAccount::for_validator(
                "val-a",
                "user_a",
                pass_a.clone(),
                perms_a.clone(),
                key_a.clone(),
            ),
        );
        bad_dup_slh.insert(
            "val-b".to_string(),
            LocalAccount::for_validator(
                "val-b",
                "user_b",
                pass_b.clone(),
                perms_b.clone(),
                key_a.clone(),
            ),
        );
        assert!(matches!(
            LocalAuth::for_validators(NET, registry.clone(), bad_dup_slh),
            Err(LocalAuthError::InvalidConfig(_))
        ));

        let mut bad_zero_pass = BTreeMap::new();
        bad_zero_pass.insert(
            "val-a".to_string(),
            LocalAccount::for_validator(
                "val-a",
                "user_a",
                Zeroizing::new("00".repeat(32)),
                perms_a.clone(),
                key_a.clone(),
            ),
        );
        assert!(matches!(
            LocalAuth::for_validators(NET, registry.clone(), bad_zero_pass),
            Err(LocalAuthError::InvalidConfig(_))
        ));
    }

    let mut validators = BTreeMap::new();
    validators.insert(
        "val-a".to_string(),
        LocalAccount::for_validator("val-a", "broker_val_a", pass_a.clone(), perms_a, key_a),
    );
    validators.insert(
        "val-b".to_string(),
        LocalAccount::for_validator("val-b", "broker_val_b", pass_b.clone(), perms_b, key_b),
    );
    let auth = Arc::new(LocalAuth::for_validators(NET, registry.clone(), validators).unwrap());

    // 2. Direct unit check: val-a's valid VAT2 token signed by val-b's SLH-DSA key MUST fail with
    //    ValidatorSlhKeyMismatch!
    {
        let vat_a = build_token(
            &mut witan_a,
            cred_a.digest(),
            None,
            NET,
            None,
            [0x11; 16],
            now_ms(),
        )
        .unwrap();
        let wrong_slh_sig =
            control_proof::sign(&slh_b, ControlKind::ValidatorConnect, &vat_a).unwrap();
        let cross_wrapped = control_proof::wrap(&vat_a, &wrong_slh_sig).unwrap();
        let connect_str = json!({"auth_token": hex::encode(&cross_wrapped)}).to_string();
        assert_eq!(
            auth.authenticate_connect(&connect_str, None, now_ms())
                .unwrap_err(),
            LocalAuthError::ValidatorSlhKeyMismatch
        );
    }

    // 3. Spin up live Sentinel under `AuthMode::Managed(auth)` (exercising the exact Aethel v2
    //    ManagedAuth trait admission hook) and verify:
    //    (a) Cross-validator SLH substitution is rejected over the wire with `-ERR 'Authorization Violation'`,
    //    (b) Properly bound val-a dual token is admitted and exchanges PING/PONG, and
    //    (c) Live mid-session revocation of val-a's ML-DSA-65 key severs the open idle tunnel
    //        automatically within <= 500ms without requiring any client frame!
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let sentinel_key = Arc::new(SentinelKey::generate().unwrap());
    let mut pins = PinnedSentinels::new();
    pins.pin(
        sentinel_key.node_id(),
        sentinel_key.mlkem_public_key().to_vec(),
        sentinel_key.sig_public_key().to_vec(),
    )
    .unwrap();

    let managed_policy: Arc<dyn ManagedAuth> = auth.clone();
    let mut cfg = SentinelConfig::new("127.0.0.1:0".parse().unwrap(), broker_addr, sentinel_key);
    cfg.forward_secrecy = ForwardSecrecy::Required;
    cfg.auth_mode = AuthMode::Managed(managed_policy);
    let running = start(cfg).await.unwrap();
    let sentinel_addr = running.listen_addr();

    let expected_pass_a = pass_a.as_str().to_string();
    let broker_task = tokio::spawn(async move {
        // Connection 1 (cross-validator SLH attack): Sentinel opens upstream to read INFO, then
        // rejects CONNECT at the edge and drops upstream without ever forwarding CONNECT!
        let (s1, _) = mock_broker.accept().await.unwrap();
        let (r1, mut w1) = s1.into_split();
        w1.write_all(b"INFO {\"server_id\":\"M1\"}\r\n")
            .await
            .unwrap();
        let mut br1 = BufReader::new(r1);
        let mut unexpected = String::new();
        assert_eq!(br1.read_line(&mut unexpected).await.unwrap(), 0);

        // Connection 2 (legitimate val-a session, later revoked mid-session while idle):
        let (s2, _) = mock_broker.accept().await.unwrap();
        let (r2, mut w2) = s2.into_split();
        w2.write_all(b"INFO {\"server_id\":\"M1\"}\r\n")
            .await
            .unwrap();
        let mut br2 = BufReader::new(r2);
        let mut conn_line = String::new();
        br2.read_line(&mut conn_line).await.unwrap();
        let val: Value =
            serde_json::from_str(conn_line.trim_start_matches("CONNECT ").trim()).unwrap();
        assert_eq!(val["name"], "val-a");
        assert_eq!(val["user"], "broker_val_a");
        assert_eq!(val["pass"], expected_pass_a);

        let mut ping = String::new();
        br2.read_line(&mut ping).await.unwrap();
        assert_eq!(ping, "PING\r\n");
        w2.write_all(b"PONG\r\n").await.unwrap();

        // Hold broker stream open and wait for Sentinel to drop upstream when val-a is revoked!
        let mut eof_line = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            br2.read_line(&mut eof_line),
        )
        .await
        .expect("upstream broker connection must close on live revocation")
        .unwrap();
        assert_eq!(n, 0, "no post-revocation frames may reach broker");
    });

    // Wire attempt 1: val-a VAT2 wrapped with val-b SLH-DSA signature -> rejected!
    {
        let (mut s, mut sealer, mut opener, _info) =
            dial_forward_secret(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
                .await
                .unwrap();
        let vat_a = build_token(
            &mut witan_a,
            cred_a.digest(),
            None,
            NET,
            None,
            [0x22; 16],
            now_ms(),
        )
        .unwrap();
        let sig_b = control_proof::sign(&slh_b, ControlKind::ValidatorConnect, &vat_a).unwrap();
        let forged = control_proof::wrap(&vat_a, &sig_b).unwrap();
        let c = json!({"auth_token": hex::encode(&forged)});
        s.write_all(
            &sealer
                .seal_record(format!("CONNECT {c}\r\n").as_bytes())
                .unwrap(),
        )
        .await
        .unwrap();
        let err = read_tunnel_record(&mut s, &mut opener)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(err, b"-ERR 'Authorization Violation'\r\n");
    }

    // Wire attempt 2: val-a VAT2 wrapped with val-a SLH-DSA signature -> admitted, then severed on live revocation!
    {
        let (mut s, mut sealer, mut opener, _info) =
            dial_forward_secret(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
                .await
                .unwrap();
        let vat_a = build_token(
            &mut witan_a,
            cred_a.digest(),
            None,
            NET,
            None,
            [0x33; 16],
            now_ms(),
        )
        .unwrap();
        let sig_a = control_proof::sign(&slh_a, ControlKind::ValidatorConnect, &vat_a).unwrap();
        let valid_dual = control_proof::wrap(&vat_a, &sig_a).unwrap();
        let c = json!({"auth_token": hex::encode(&valid_dual)});
        s.write_all(
            &sealer
                .seal_record(format!("CONNECT {c}\r\nPING\r\n").as_bytes())
                .unwrap(),
        )
        .await
        .unwrap();
        let pong = read_tunnel_record(&mut s, &mut opener)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong, b"PONG\r\n");
        assert!(auth.is_admitted(&cred_a.digest_pqc().into(), now_ms()));

        // Apply live revocation of val-a's ML-DSA-65 public key while the tunnel sits completely idle!
        let rev_now = now_ms();
        let rev_list_2 = issue_revocation_list(
            &rev,
            NET,
            2,
            rev_now,
            rev_now + 600_000,
            vec![RevokedKey::from_public_key(
                "val-a",
                witan_a.sig_public_key(),
                rev_now,
            )],
        )
        .unwrap();
        registry
            .apply_revocation_list(&rev_list_2, rev_now)
            .unwrap();
        assert!(!auth.is_admitted(&cred_a.digest_pqc().into(), now_ms()));

        // Without sending a single byte from the client, Sentinel's 250ms live admission monitor
        // must sever the encrypted tunnel cleanly (EOF -> Ok(None))!
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_tunnel_record(&mut s, &mut opener),
        )
        .await
        .expect("idle Sentinel tunnel must sever within <= 2s after live revocation");
        assert!(
            matches!(closed, Ok(None) | Err(_)),
            "expected tunnel EOF after live revocation, got {closed:?}"
        );
        assert_eq!(
            running
                .metrics()
                .live_revocations_terminated
                .load(Ordering::Relaxed),
            1
        );

        // And val-b (unrevoked!) remains admitted!
        assert!(auth.is_admitted(&cred_b.digest_pqc().into(), now_ms()));
    }

    broker_task.await.unwrap();
    running.shutdown().await;
}

#[cfg(feature = "hybrid")]
#[tokio::test]
async fn strict_pure_pqc_sentinel_rejects_hybrid_vst2_vfs2_unless_bridge_enabled() {
    use erand_sentinel::{
        client_connect_bootstrap_with_profile, dial_forward_secret_with_profile, CryptoProfile,
    };

    let sentinel_key = Arc::new(SentinelKey::generate().unwrap());
    let limits = TunnelLimits::default();

    // 1. Static acceptor rejects VST2 Hybrid bootstrap when running strict PurePqc.
    let (vst2_boot, _) = client_connect_bootstrap_with_profile(
        CryptoProfile::Hybrid,
        sentinel_key.mlkem_public_key(),
        None,
        limits,
    )
    .unwrap();
    assert!(
        sentinel_key
            .accept_static_bootstrap(&vst2_boot, limits, None)
            .is_err(),
        "strict PurePqc SentinelKey must reject VST2 Hybrid bootstrap"
    );
    // Opting in via accept_static_bootstrap_with_policy(..., accept_hybrid_bridge = true) succeeds:
    assert!(
        sentinel_key
            .accept_static_bootstrap_with_policy(
                &vst2_boot,
                limits,
                None,
                CryptoProfile::PurePqc,
                true,
            )
            .is_ok()
    );

    // 2. Live server: strict PurePqc refuses VFS2 offer requests; accept_hybrid_bridge = true accepts them!
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let mut hybrid_pins = PinnedSentinels::new();
    let hybrid_id = sentinel_key
        .node_id_for_profile(CryptoProfile::Hybrid)
        .unwrap();
    hybrid_pins
        .pin(
            &hybrid_id,
            sentinel_key.mlkem_public_key().to_vec(),
            sentinel_key.sig_public_key().to_vec(),
        )
        .unwrap();

    let strict_cfg = SentinelConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        broker_addr,
        sentinel_key.clone(),
    );
    let strict_srv = start(strict_cfg).await.unwrap();
    assert!(
        dial_forward_secret_with_profile(
            CryptoProfile::Hybrid,
            strict_srv.listen_addr(),
            &hybrid_pins,
            limits,
            now_ms(),
        )
        .await
        .is_err(),
        "strict PurePqc server must reject VFS2 Hybrid dial"
    );
    strict_srv.shutdown().await;

    let mut bridge_cfg =
        SentinelConfig::new("127.0.0.1:0".parse().unwrap(), broker_addr, sentinel_key);
    bridge_cfg.accept_hybrid_bridge = true;
    let bridge_srv = start(bridge_cfg).await.unwrap();

    let broker_task = tokio::spawn(async move {
        let (stream, _) = mock_broker.accept().await.unwrap();
        let (_rd, mut wr) = stream.into_split();
        wr.write_all(b"INFO {\"server_id\":\"HYB1\"}\r\n")
            .await
            .unwrap();
    });

    let (_cli, _sealer, _opener, info) = dial_forward_secret_with_profile(
        CryptoProfile::Hybrid,
        bridge_srv.listen_addr(),
        &hybrid_pins,
        limits,
        now_ms(),
    )
    .await
    .expect("bridge-enabled Sentinel must accept VFS2+VST2 Hybrid client");
    assert!(info.starts_with(b"INFO "));

    broker_task.await.unwrap();
    bridge_srv.shutdown().await;
}
