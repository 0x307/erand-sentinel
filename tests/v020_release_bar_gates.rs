//! V3 Release-Bar Verification Gates (Gates 3 & 4) for `erand-nats` & `erand-sentinel`:
//! - **Gate 3 (Witnessed Key History & Bidirectional Dual Post-Quantum Mutual Authentication)**:
//!   1. Witnessed append-only `SHA3-512` Key Transparency log onboarding for both the Sentinel edge
//!      (`SentinelPin`) and validator (`ValidatorEnroll`), with anti-rollback & anti-split-view
//!      equivocation rejection against malicious directories/brokers.
//!   2. Dual-signed `VFS3` (`ML-DSA-65` + `SLH-DSA-SHAKE-192f` + fresh 32-byte `server_challenge`)
//!      ephemeral offer authentication, failing closed if either signature family or SLH pin is
//!      corrupted.
//!   3. Transcript- & server-challenge-bound `VAT3` + `AETSLH02` validator admission over `VST3`
//!      (NIST SP 800-227 `KMAC256`), proving cross-tunnel token transplantation fails closed
//!      cryptographically without relying on a replay cache, and unbound `VAT2` downgrade is
//!      rejected under `LocalAuth::for_validators_v3`.
//!   4. Witnessed Key Transparency `ValidatorRevoke` event with RFC 9162 `ConsistencyProof`
//!      immediately severs active idle validator streams.
//! - **Gate 4 (Broker & Transit Metadata Exposure Report)**:
//!   Executes `erand_nats_testkit::measure_broker_metadata_exposure` verifying exact transit vs
//!   colocated broker exposure across sender, subject, size, and timing.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use erand_nats::acl::control_proof::{self, ControlKey, ControlKind};
use erand_nats::acl::credential::TrustedIssuer;
use erand_nats::acl::pop::{build_token, build_token_v3};
use erand_nats::acl::registry::{CredentialRegistry, RegistryConfig};
use erand_nats::acl::{
    issue_credential_with_epoch, issue_revocation_list, CredentialSigner, InMemoryIssuer, Role,
    RoleParams,
};
use erand_nats_testkit::measure_broker_metadata_exposure;
use erand_sentinel::{
    dial_forward_secret_v3, now_ms, read_tunnel_record, start, AuthMode, EphemeralStore,
    ForwardSecrecy, IpOverrides, LocalAccount, LocalAuth, LocalAuthError, OfferError,
    PinnedSentinels, SentinelConfig, SentinelKey, TunnelLimits,
};
use pqc_certs::profile::CryptoDigest as TaggedCertDigest;
use pqc_certs::transparency::{
    ClientLogVerifier, KeyLogEvent, KeyLogEventKind, KeyTransparencyLog,
};
use pqc_certs::PqcSigner;
use pqc_sig::dual::{DualPolicy, DualPublicKey, DualSigner};
use pqc_sig::fips205::SlhDsaShake192fKeypair;
use rand::rngs::OsRng;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use witan::secure::native::NativeIdentity;
use witan::secure::EnvelopeSigner;
use zeroize::Zeroizing;

#[tokio::test]
async fn gate3_witnessed_key_transparency_dual_vfs3_and_transcript_bound_vat3_admission() {
    const NET: &str = "aethel-mainnet-v3";
    const LOG_ID: &str = "aethel-kt-log-1";
    let t0 = now_ms();

    // ── 1. Provision Witnessed Key Transparency Log (Dual Authority + 2-of-2 Witness Quorum) ──
    let kt_authority =
        DualSigner::generate_ml_dsa_65_shake_192f(&mut OsRng, "kt-hsm-lattice", "kt-hsm-hash")
            .expect("generate KT DualSigner");
    let witness_1 = PqcSigner::generate_ml_dsa_65(&mut OsRng).expect("witness 1");
    let witness_2 = PqcSigner::generate_ml_dsa_65(&mut OsRng).expect("witness 2");
    let trusted_witnesses = vec![
        ("wit-1".to_string(), witness_1.public_key()),
        ("wit-2".to_string(), witness_2.public_key()),
    ];

    let mut kt_log = KeyTransparencyLog::new(LOG_ID, NET);
    let mut client_kt = ClientLogVerifier::new(
        LOG_ID,
        NET,
        kt_authority.public_key(),
        trusted_witnesses.clone(),
        2,
        DualPolicy::PureShakeLevel3,
    )
    .unwrap();
    let mut sentinel_kt = ClientLogVerifier::new(
        LOG_ID,
        NET,
        kt_authority.public_key(),
        trusted_witnesses.clone(),
        2,
        DualPolicy::PureShakeLevel3,
    )
    .unwrap();

    // ── 2. Provision Sentinel (Dual ML-DSA-65 + SLH-DSA-SHAKE-192f) & Validator Alpha ─────────
    let sentinel_key = Arc::new(SentinelKey::generate().expect("SentinelKey::generate"));
    let sentinel_dual_pk = sentinel_key
        .dual_public_key()
        .expect("PurePqc SentinelKey carries DualPublicKey");

    let mut val_witan = NativeIdentity::generate_with_node_id("val-alpha").unwrap();
    let val_slh = SlhDsaShake192fKeypair::generate(&mut OsRng).unwrap();
    let val_control_key = ControlKey::from_bytes(val_slh.public_key().bytes).unwrap();
    let val_dual_pk = DualPublicKey::new(
        pqc_sig::SigPublicKey::new(
            pqc_sig::SigAlgorithm::MlDsa65,
            val_witan.sig_public_key().to_vec(),
        ),
        val_slh.public_key(),
        DualPolicy::PureShakeLevel3,
    )
    .unwrap();

    // Append Leaf 0 (SentinelPin) & Leaf 1 (ValidatorEnroll) to Key Transparency log:
    let ev_sentinel = KeyLogEvent {
        sequence: 0,
        timestamp: t0,
        network: NET.to_string(),
        kind: KeyLogEventKind::SentinelPin {
            sentinel_id: sentinel_key.dual_node_id().unwrap().to_string(),
            audience: NET.to_string(),
            dual_public_key: sentinel_dual_pk,
            kem_public_key: sentinel_key.mlkem_public_key().to_vec(),
            valid_until: t0 + 3_600_000,
        },
    };
    let ev_val_enroll = KeyLogEvent {
        sequence: 1,
        timestamp: t0,
        network: NET.to_string(),
        kind: KeyLogEventKind::ValidatorEnroll {
            validator_id: "val-alpha".to_string(),
            dual_public_key: val_dual_pk,
            kem_public_key: vec![0x42; 1184],
            not_before: t0,
            not_after: t0 + 3_600_000,
        },
    };
    kt_log.append(ev_sentinel.clone()).unwrap();
    kt_log.append(ev_val_enroll.clone()).unwrap();

    let mut sth_2 = kt_log.sign_tree_head(&kt_authority, 1, 2, t0).unwrap();
    sth_2.add_witness_cosignature("wit-1", &witness_1).unwrap();
    sth_2.add_witness_cosignature("wit-2", &witness_2).unwrap();
    let inc_sentinel = kt_log.prove_inclusion(0, 2).unwrap();
    let inc_val = kt_log.prove_inclusion(1, 2).unwrap();

    // Client pins Sentinel solely via verified Key Transparency inclusion proof!
    let mut pins = PinnedSentinels::new();
    pins.apply_transparency_event(&mut client_kt, &sth_2, None, &ev_sentinel, &inc_sentinel, 0)
        .expect("client pins Sentinel from witnessed Key Transparency log");

    // Malicious directory split-view & rollback attacks against client_kt MUST fail closed!
    {
        // Rollback attack (tree_size 1 < pinned tree_size 2):
        let mut rollback_sth = kt_log.sign_tree_head(&kt_authority, 1, 1, t0).unwrap();
        rollback_sth
            .add_witness_cosignature("wit-1", &witness_1)
            .unwrap();
        rollback_sth
            .add_witness_cosignature("wit-2", &witness_2)
            .unwrap();
        assert!(
            client_kt.update_checkpoint(rollback_sth, None).is_err(),
            "client_kt must reject rolled-back STH"
        );

        // Split-view equivocation attack (different root at tree_size 2, even if signed by authority + witnesses!):
        let mut forked_log = KeyTransparencyLog::new(LOG_ID, NET);
        forked_log.append(ev_sentinel.clone()).unwrap();
        let mut evil_enroll = ev_val_enroll.clone();
        evil_enroll.timestamp += 999;
        forked_log.append(evil_enroll).unwrap();
        let mut split_sth = forked_log.sign_tree_head(&kt_authority, 1, 2, t0).unwrap();
        split_sth
            .add_witness_cosignature("wit-1", &witness_1)
            .unwrap();
        split_sth
            .add_witness_cosignature("wit-2", &witness_2)
            .unwrap();
        assert!(
            client_kt.update_checkpoint(split_sth, None).is_err(),
            "client_kt must reject split-view STH at identical tree_size"
        );
    }

    // ── 3. Verify Dual-Signed VFS3 Offer Rejects Single-Family Forgery/Corruption ─────────────
    {
        let store = EphemeralStore::new(15_000, 64, 8, IpOverrides::default());
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let offer = store.issue(ip, &[&sentinel_key], t0).unwrap();
        let ok = offer.verify_require_dual(&pins, t0, 1_000).unwrap();
        assert!(ok.dual_verified);
        assert_ne!(ok.server_challenge, [0u8; 32]);

        // Corrupting ONLY ML-DSA-65 fails closed:
        let mut bad_ml = offer.clone();
        bad_ml.signatures[0].signature[0] ^= 0x80;
        assert_eq!(
            bad_ml.verify_require_dual(&pins, t0, 1_000).unwrap_err(),
            OfferError::Untrusted
        );

        // Corrupting ONLY SLH-DSA-SHAKE-192f fails closed:
        let mut bad_slh = offer.clone();
        bad_slh.signatures[0].slh_signature.as_mut().unwrap()[0] ^= 0x80;
        assert_eq!(
            bad_slh.verify_require_dual(&pins, t0, 1_000).unwrap_err(),
            OfferError::Untrusted
        );

        // Substituting an unpinned rogue SLH-DSA-SHAKE-192f keypair fails closed:
        let rogue_slh = SlhDsaShake192fKeypair::generate(&mut OsRng).unwrap();
        let mut bad_slh_pk = offer;
        bad_slh_pk.signatures[0].slh_public_key = Some(rogue_slh.public_key().bytes);
        assert_eq!(
            bad_slh_pk
                .verify_require_dual(&pins, t0, 1_000)
                .unwrap_err(),
            OfferError::Untrusted
        );
    }

    // ── 4. Onboard Validator Alpha into CredentialRegistry via Witnessed Key Transparency ─────
    let gov = InMemoryIssuer::generate("gov", "g-e1").unwrap();
    let rev = InMemoryIssuer::generate("rev", "r-e1").unwrap();
    let anchor = |s: &InMemoryIssuer| TrustedIssuer {
        node_id: s.node_id().into(),
        sig_public_key: s.sig_public_key().to_vec(),
    };
    let registry =
        CredentialRegistry::new(RegistryConfig::new(vec![anchor(&gov)], vec![anchor(&rev)]))
            .unwrap();
    let rev_list_1 = issue_revocation_list(&rev, NET, 1, t0, t0 + 600_000, vec![]).unwrap();
    registry.apply_revocation_list(&rev_list_1, t0).unwrap();

    let perms_alpha = Role::FullValidator
        .permissions(RoleParams {
            network: NET,
            node_id: "val-alpha",
            epoch: None,
        })
        .unwrap();
    let cred_alpha = issue_credential_with_epoch(
        &gov,
        "e1",
        "val-alpha",
        val_witan.sig_public_key(),
        perms_alpha.clone(),
        t0,
        900_000,
    )
    .unwrap();

    let registered_digest = registry
        .verify_and_apply_transparency_event(
            &mut sentinel_kt,
            &sth_2,
            None,
            &ev_val_enroll,
            &inc_val,
            Some(cred_alpha.clone()),
            t0,
        )
        .expect("Sentinel registers val-alpha via witnessed Key Transparency proof")
        .unwrap();

    let mut validators = BTreeMap::new();
    let pass_alpha = Zeroizing::new("c3".repeat(32));
    validators.insert(
        "val-alpha".to_string(),
        LocalAccount::for_validator(
            "val-alpha",
            "broker_val_alpha",
            pass_alpha.clone(),
            perms_alpha,
            val_control_key,
        ),
    );
    let auth_v3 =
        Arc::new(LocalAuth::for_validators_v3(NET, registry.clone(), validators).unwrap());

    // Downgrade attack check: presenting a legacy unbound VAT2 token to `for_validators_v3` MUST
    // fail closed with `LocalAuthError::TranscriptBindingRejected`!
    {
        let vat2 = build_token(
            &mut val_witan,
            registered_digest,
            None,
            NET,
            None,
            [0x55; 16],
            now_ms(),
        )
        .unwrap();
        let slh_v2 = control_proof::sign(&val_slh, ControlKind::ValidatorConnect, &vat2).unwrap();
        let wrapped_v2 = control_proof::wrap(&vat2, &slh_v2).unwrap();
        let c_json = json!({"auth_token": hex::encode(&wrapped_v2)}).to_string();
        assert_eq!(
            auth_v3
                .authenticate_connect(&c_json, None, now_ms())
                .unwrap_err(),
            LocalAuthError::TranscriptBindingRejected
        );
    }

    // ── 5. Spin up Live V3 Sentinel + Colocated Broker and Prove Transcript Binding & Live KT Revocation ──
    let mock_broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = mock_broker.local_addr().unwrap();

    let mut cfg = SentinelConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        broker_addr,
        sentinel_key.clone(),
    );
    cfg.forward_secrecy = ForwardSecrecy::Required;
    cfg.auth_mode = AuthMode::Local(auth_v3.clone());
    let running = start(cfg).await.unwrap();
    let sentinel_addr = running.listen_addr();

    let expected_pass = pass_alpha.as_str().to_string();
    let broker_task = tokio::spawn(async move {
        // Connection 1 (legitimate dual-signed VFS3 + transcript-bound VAT3 + AETSLH02):
        let (s1, _) = mock_broker.accept().await.unwrap();
        let (r1, mut w1) = s1.into_split();
        w1.write_all(b"INFO {\"server_id\":\"V3_LOOP\"}\r\n")
            .await
            .unwrap();
        let mut br1 = BufReader::new(r1);
        let mut conn_line = String::new();
        br1.read_line(&mut conn_line).await.unwrap();
        let val: Value =
            serde_json::from_str(conn_line.trim_start_matches("CONNECT ").trim()).unwrap();
        assert_eq!(val["name"], "val-alpha");
        assert_eq!(val["user"], "broker_val_alpha");
        assert_eq!(val["pass"], expected_pass);

        let mut ping = String::new();
        br1.read_line(&mut ping).await.unwrap();
        assert_eq!(ping, "PING\r\n");
        w1.write_all(b"PONG\r\n").await.unwrap();

        // Connection 2 (cross-tunnel VAT3 transplant attack -> Sentinel rejects at edge & drops upstream):
        let (s2, _) = mock_broker.accept().await.unwrap();
        let (r2, mut w2) = s2.into_split();
        w2.write_all(b"INFO {\"server_id\":\"V3_LOOP\"}\r\n")
            .await
            .unwrap();
        let mut br2 = BufReader::new(r2);
        let mut unexpected = String::new();
        assert_eq!(br2.read_line(&mut unexpected).await.unwrap(), 0);

        // Connection 1 must then close automatically when Witnessed Key Transparency revokes val-alpha!
        let mut eof_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), br1.read_line(&mut eof_line))
            .await
            .expect("broker stream must close upon KT live revocation")
            .unwrap();
        assert_eq!(n, 0);
    });

    // Establish Connection 1 via strict `dial_forward_secret_v3`:
    let (mut cli1, mut sealer1, mut opener1, info1, verified_offer1) =
        dial_forward_secret_v3(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
            .await
            .expect("dial_forward_secret_v3");
    assert!(info1.starts_with(b"INFO "));
    assert!(verified_offer1.dual_verified);
    let tb1 = *sealer1
        .transcript_binding()
        .expect("VST3 sealer exposes 64-byte KMAC256 transcript_binding");

    let vat3_1 = build_token_v3(
        &mut val_witan,
        registered_digest,
        None,
        NET,
        &verified_offer1.server_challenge,
        &tb1,
        None,
        [0x71; 16],
        now_ms(),
    )
    .unwrap();
    let slh_v3_1 = control_proof::sign_validator_connect_v3(
        &val_slh,
        &vat3_1,
        &verified_offer1.server_challenge,
        &tb1,
    )
    .unwrap();
    let dual_v3_1 = control_proof::wrap(&vat3_1, &slh_v3_1).unwrap();
    cli1.write_all(
        &sealer1
            .seal_record(
                format!(
                    "CONNECT {}\r\nPING\r\n",
                    json!({"auth_token": hex::encode(&dual_v3_1)})
                )
                .as_bytes(),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    let pong = read_tunnel_record(&mut cli1, &mut opener1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pong, b"PONG\r\n");

    // Cross-tunnel transplant attack on Connection 2: mint a BRAND-NEW `client_nonce` `[0x72; 16]`
    // (never seen by the replay cache!) signed under Connection 1's `(server_challenge_1, tb1)`
    // and send it over Connection 2 -> MUST fail closed purely from transcript/challenge mismatch!
    {
        let (mut cli2, mut sealer2, mut opener2, _info2, verified_offer2) =
            dial_forward_secret_v3(sentinel_addr, &pins, TunnelLimits::default(), now_ms())
                .await
                .unwrap();
        let tb2 = *sealer2.transcript_binding().unwrap();
        assert_ne!(
            verified_offer1.server_challenge,
            verified_offer2.server_challenge
        );
        assert_ne!(tb1, tb2);

        let transplanted_vat3 = build_token_v3(
            &mut val_witan,
            registered_digest,
            None,
            NET,
            &verified_offer1.server_challenge,
            &tb1,
            None,
            [0x72; 16], // fresh nonce!
            now_ms(),
        )
        .unwrap();
        let transplanted_slh = control_proof::sign_validator_connect_v3(
            &val_slh,
            &transplanted_vat3,
            &verified_offer1.server_challenge,
            &tb1,
        )
        .unwrap();
        let transplanted_dual = control_proof::wrap(&transplanted_vat3, &transplanted_slh).unwrap();
        cli2.write_all(
            &sealer2
                .seal_record(
                    format!(
                        "CONNECT {}\r\n",
                        json!({"auth_token": hex::encode(&transplanted_dual)})
                    )
                    .as_bytes(),
                )
                .unwrap(),
        )
        .await
        .unwrap();
        let err_rec = read_tunnel_record(&mut cli2, &mut opener2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(err_rec, b"-ERR 'Authorization Violation'\r\n");
    }

    // ── 6. Append `ValidatorRevoke` to Witnessed Key Transparency Log -> Live Tunnel Teardown ──
    let rev_ts = now_ms();
    let cred_digest_arr: [u8; 64] = registered_digest.as_bytes().try_into().unwrap();
    let ev_revoke = KeyLogEvent {
        sequence: 2,
        timestamp: rev_ts,
        network: NET.to_string(),
        kind: KeyLogEventKind::ValidatorRevoke {
            validator_id: "val-alpha".to_string(),
            revoked_digest: TaggedCertDigest::Sha3_512(cred_digest_arr),
            reason_code: 1,
        },
    };
    kt_log.append(ev_revoke.clone()).unwrap();
    let mut sth_3 = kt_log.sign_tree_head(&kt_authority, 2, 3, rev_ts).unwrap();
    sth_3.add_witness_cosignature("wit-1", &witness_1).unwrap();
    sth_3.add_witness_cosignature("wit-2", &witness_2).unwrap();
    let cons_2_to_3 = kt_log.prove_consistency(2, 3).unwrap();
    let inc_revoke = kt_log.prove_inclusion(2, 3).unwrap();

    registry
        .verify_and_apply_transparency_event(
            &mut sentinel_kt,
            &sth_3,
            Some(&cons_2_to_3),
            &ev_revoke,
            &inc_revoke,
            None,
            rev_ts,
        )
        .expect("apply witnessed KT revocation with RFC 9162 consistency proof");
    assert!(!auth_v3.is_admitted(&registered_digest, now_ms()));

    let closed = tokio::time::timeout(
        Duration::from_secs(3),
        read_tunnel_record(&mut cli1, &mut opener1),
    )
    .await
    .expect("idle VST3 tunnel must sever after witnessed KT revocation");
    assert!(matches!(closed, Ok(None) | Err(_)));
    assert_eq!(
        running
            .metrics()
            .live_revocations_terminated
            .load(Ordering::Relaxed),
        1
    );

    broker_task.await.unwrap();
    running.shutdown().await;
}

#[test]
fn gate4_broker_metadata_exposure_quantification() {
    let report = measure_broker_metadata_exposure();
    assert_eq!(report.sample_count, 5);
    assert!(!report.transit_vst3_observes_subject);
    assert!(!report.transit_vst3_observes_sender_id);
    assert!(!report.payload_plaintext_leaked);
    assert_eq!(report.transit_vst3_constant_overhead_bytes, 28);
    assert!(report.transit_unpadded_exact_size_correlation);
    assert!(report.colocated_broker_observes_scoped_sender);
    assert!(report.colocated_broker_observes_subject);
    assert!(report.broker_payload_shannon_entropy_bits_per_byte > 7.5);
}
