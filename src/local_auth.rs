//! Pure-PQC Dual-Signature Edge Authentication (`LocalAuth`).
//!
//! For validator-to-validator links where the colocated NATS broker does not run an external
//! auth-callout service, `LocalAuth` terminates authentication directly inside `erand-sentinel`
//! using two independent post-quantum mathematical families simultaneously:
//! 1. **FIPS 205 `SLH-DSA-SHAKE-192f`** (`PurePqc` `AETSLH02` default, or `SLH-DSA-SHA2-192f`
//!    `Hybrid` `AETSLH01` bridge) stateless hash-based signature over the `VAT2`/`VAT1` connect
//!    token via [`erand_nats::acl::control_proof`] (`ControlKind::ValidatorConnect`), bound
//!    per-validator when [`LocalAccount::slh_key`] is configured, and
//! 2. **FIPS 204 `ML-DSA-65`** (Module-LWE lattice signature) Proof-of-Possession (`VAT2`/`VAT1`) +
//!    governance credential verification & fail-closed live revocation checking via
//!    [`erand_nats::acl::registry::CredentialRegistry`].
//!
//! Upon verification, `LocalAuth` strips the external `auth_token` and synthesizes a fresh
//! [`Zeroizing`] `CONNECT` line carrying scoped local loopback credentials (`user` / `pass`) for
//! the matching [`LocalAccount`], while binding the credential's [`CryptoDigest`] to the live
//! tunnel via [`crate::server::ManagedAuth`] so mid-session revocations immediately sever open
//! sessions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use erand_nats::acl::control_proof::{self, ControlKey, ControlKind};
use erand_nats::acl::pop::{
    verify_pop_with_binding, ParsedToken, PopContext, PopError, PopTranscriptBinding,
    DEFAULT_POP_MAX_AGE_MS, KIND_BY_DIGEST,
};
use erand_nats::acl::registry::CredentialRegistry;
use erand_nats::acl::{Credential, Permissions};
use serde_json::{Map, Value};
use thiserror::Error;
use witan::profile::{sha3_512_concat, CryptoDigest, CryptoProfile};
use zeroize::Zeroizing;

use crate::framer::scrub_broker_auth_fields;

const MAX_AUTH_HEX_LEN: usize = 112 * 1024;
const MAX_POP_REPLAY_ENTRIES: usize = 65_536;

/// Errors returned when [`LocalAuth`] rejects configuration or a client `CONNECT`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LocalAuthError {
    #[error("invalid LocalAuth validator account configuration: {0}")]
    InvalidConfig(String),
    #[error("malformed CONNECT JSON or auth_token hex")]
    MalformedToken,
    #[error("missing or rejected SLH-DSA ValidatorConnect control proof")]
    SlhControlProofRejected,
    #[error("SLH-DSA ValidatorConnect signature does not match bound validator SLH key")]
    ValidatorSlhKeyMismatch,
    #[error("credential rejected by registry or revocation policy: {0}")]
    CredentialRejected(String),
    #[error("ML-DSA-65 proof-of-possession invalid: {0}")]
    PopInvalid(String),
    #[error("missing or mismatched VFS3 server_challenge / VST3 tunnel_transcript_binding")]
    TranscriptBindingRejected,
    #[error("replayed proof-of-possession token")]
    PopReplay,
    #[error("no configured LocalAccount matches validator identity and permissions")]
    NoMatchingLocalAccount,
    #[error("internal replay cache saturation (fail-closed)")]
    Internal,
}

/// Scoped local NATS broker account mapped to an exact [`Permissions`] template and optionally
/// pinned to a single validator `subject_node_id` and per-validator [`ControlKey`].
#[derive(Clone)]
pub struct LocalAccount {
    pub name: String,
    /// When `Some(node_id)`, only credentials whose `subject_node_id == node_id` may use this account.
    pub subject_node_id: Option<String>,
    pub local_user: String,
    pub local_pass: Zeroizing<String>,
    pub expected_permissions: Permissions,
    /// Per-validator `SLH-DSA` verification key (`SLH-DSA-SHAKE-192f` in `PurePqc` default,
    /// `SLH-DSA-SHA2-192f` in `Hybrid` bridge). When `Some(key)`, the `ValidatorConnect` control
    /// proof MUST verify under this specific validator's key, preventing cross-validator SLH
    /// signature substitution.
    pub slh_key: Option<ControlKey>,
}

impl LocalAccount {
    /// Creates a per-validator local broker account strictly binding `subject_node_id`,
    /// `expected_permissions`, and the validator's dedicated `SLH-DSA` `slh_key`.
    pub fn for_validator(
        subject_node_id: impl Into<String>,
        local_user: impl Into<String>,
        local_pass: Zeroizing<String>,
        expected_permissions: Permissions,
        slh_key: ControlKey,
    ) -> Self {
        let node_id = subject_node_id.into();
        Self {
            name: node_id.clone(),
            subject_node_id: Some(node_id),
            local_user: local_user.into(),
            local_pass,
            expected_permissions,
            slh_key: Some(slh_key),
        }
    }

    /// Creates a role-scoped local broker account matched by `expected_permissions` and verified
    /// against [`LocalAuthConfig::control_keys`].
    pub fn role_scoped(
        name: impl Into<String>,
        local_user: impl Into<String>,
        local_pass: Zeroizing<String>,
        expected_permissions: Permissions,
    ) -> Self {
        Self {
            name: name.into(),
            subject_node_id: None,
            local_user: local_user.into(),
            local_pass,
            expected_permissions,
            slh_key: None,
        }
    }
}

impl std::fmt::Debug for LocalAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAccount")
            .field("name", &self.name)
            .field("subject_node_id", &self.subject_node_id)
            .field("local_user", &self.local_user)
            .field("has_per_validator_slh_key", &self.slh_key.is_some())
            .finish_non_exhaustive()
    }
}

/// Policy configuration for [`LocalAuth`].
#[derive(Debug, Clone)]
pub struct LocalAuthConfig {
    /// Expected `VAT2`/`VAT1` PoP audience (typically the network name, e.g. `"mainnet"`).
    pub audience: String,
    /// Shared fallback `SLH-DSA` control-plane public keys used only for role-scoped accounts
    /// where [`LocalAccount::slh_key`] is `None`.
    pub control_keys: Vec<ControlKey>,
    /// Require every connect token to carry a valid `AETSLH02` (`PurePqc`) / `AETSLH01` (`Hybrid`) `SLH-DSA` signature wrapper.
    pub require_slh_control_proof: bool,
    /// Require the `VAT2`/`VAT1` PoP to bind the colocated NATS server's `INFO.nonce`.
    pub require_server_nonce: bool,
    /// Require `VAT3` PoP + `SLH-DSA-SHAKE-192f` control proof cryptographically bound to both the
    /// Sentinel's fresh 32-byte `VFS3` `server_challenge` and the `VST3` 64-byte `KMAC256`
    /// `tunnel_transcript_binding`.
    pub require_transcript_binding: bool,
    /// Maximum `VAT3`/`VAT2`/`VAT1` PoP age (`ms`).
    pub pop_max_age_ms: u64,
    /// Active cryptographic profile (`PurePqc` `VAT3`/`VAT2` + `AETSLH02` default vs `Hybrid` `VAT1` + `AETSLH01` bridge).
    pub crypto_profile: CryptoProfile,
    /// When `crypto_profile == CryptoProfile::PurePqc`, whether `Hybrid` (`VAT1` / `AETSLH01`)
    /// connect tokens are also accepted during rolling migration.
    pub accept_hybrid_bridge: bool,
}

impl LocalAuthConfig {
    /// Creates a `PurePqc` dual-signature (`ML-DSA-65` `VAT3`/`VAT2` + `SLH-DSA-SHAKE-192f` `AETSLH02`) configuration.
    pub fn new(audience: impl Into<String>, control_keys: Vec<ControlKey>) -> Self {
        Self {
            audience: audience.into(),
            control_keys,
            require_slh_control_proof: true,
            require_server_nonce: false,
            require_transcript_binding: false,
            pop_max_age_ms: DEFAULT_POP_MAX_AGE_MS,
            crypto_profile: CryptoProfile::PurePqc,
            accept_hybrid_bridge: false,
        }
    }

    /// Creates a strict V3 `PurePqc` configuration mandating `VAT3` + `AETSLH02` cryptographic
    /// binding to a fresh `VFS3` `server_challenge` and `VST3` `KMAC256` `tunnel_transcript_binding`.
    pub fn new_v3_strict(audience: impl Into<String>, control_keys: Vec<ControlKey>) -> Self {
        Self {
            require_transcript_binding: true,
            ..Self::new(audience, control_keys)
        }
    }
}

/// Successful edge authentication outcome.
#[derive(Debug)]
pub struct AuthenticatedConnect {
    pub node_id: String,
    pub account_name: String,
    pub credential_digest: CryptoDigest,
    pub rewritten_connect: Zeroizing<Vec<u8>>,
}

/// Pure-PQC dual-signature edge authenticator for colocated loopback NATS brokers.
#[derive(Debug)]
pub struct LocalAuth {
    cfg: LocalAuthConfig,
    registry: CredentialRegistry,
    accounts: Vec<LocalAccount>,
    replay: Mutex<HashMap<[u8; 64], u64>>,
}

impl LocalAuth {
    /// Constructs a new [`LocalAuth`] gateway.
    pub fn new(
        cfg: LocalAuthConfig,
        registry: CredentialRegistry,
        accounts: Vec<LocalAccount>,
    ) -> Self {
        Self {
            cfg,
            registry,
            accounts,
            replay: Mutex::new(HashMap::new()),
        }
    }

    /// Constructs a strict per-validator [`LocalAuth`] enforcing disjoint validator identities,
    /// disjoint broker usernames, disjoint random 32-byte hex passwords, disjoint per-validator
    /// `SLH-DSA` verification keys, and valid [`Permissions`].
    pub fn try_new_per_validator(
        cfg: LocalAuthConfig,
        registry: CredentialRegistry,
        accounts: Vec<LocalAccount>,
    ) -> Result<Self, LocalAuthError> {
        if cfg.audience.is_empty() {
            return Err(LocalAuthError::InvalidConfig(
                "audience/network must not be empty".into(),
            ));
        }
        if accounts.is_empty() {
            return Err(LocalAuthError::InvalidConfig(
                "at least one validator LocalAccount is required".into(),
            ));
        }
        let mut node_ids = BTreeSet::new();
        let mut usernames = BTreeSet::new();
        let mut passwords = BTreeSet::new();
        let mut validator_keys = BTreeSet::new();
        for account in &accounts {
            let Some(node_id) = account.subject_node_id.as_deref() else {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "account '{}' missing subject_node_id",
                    account.name
                )));
            };
            if node_id.is_empty() || !node_ids.insert(node_id) {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "empty or duplicate validator subject_node_id '{node_id}'"
                )));
            }
            if account.local_user.is_empty()
                || account.local_user.len() > 64
                || !account.local_user.bytes().all(|b| b.is_ascii_graphic())
                || !usernames.insert(account.local_user.as_str())
            {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "invalid or duplicate broker local_user for validator '{node_id}'"
                )));
            }
            let pass = account.local_pass.as_str();
            if pass.len() != 64
                || !pass.bytes().all(|b| b.is_ascii_hexdigit())
                || pass.bytes().all(|b| b == b'0')
                || !passwords.insert(pass)
            {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "validator '{node_id}' requires a unique non-zero 32-byte hex local_pass"
                )));
            }
            let Some(slh_key) = account.slh_key.as_ref() else {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "validator '{node_id}' missing per-validator SLH-DSA key"
                )));
            };
            if !cfg
                .crypto_profile
                .accepts(slh_key.profile(), cfg.accept_hybrid_bridge)
            {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "validator '{node_id}' SLH-DSA key profile {:?} rejected by policy {:?}",
                    slh_key.profile(),
                    cfg.crypto_profile
                )));
            }
            if !validator_keys.insert(slh_key.as_bytes())
                || cfg
                    .control_keys
                    .iter()
                    .any(|k| k.as_bytes() == slh_key.as_bytes())
            {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "duplicate or non-disjoint SLH-DSA key on validator '{node_id}'"
                )));
            }
            if let Err(e) = account.expected_permissions.validate() {
                return Err(LocalAuthError::InvalidConfig(format!(
                    "invalid permissions for validator '{node_id}': {e}"
                )));
            }
        }
        Ok(Self::new(cfg, registry, accounts))
    }

    /// Convenience constructor building a strict `PurePqc` per-validator [`LocalAuth`] from a
    /// `node_id -> LocalAccount` map.
    pub fn for_validators(
        audience: impl Into<String>,
        registry: CredentialRegistry,
        validators: BTreeMap<String, LocalAccount>,
    ) -> Result<Self, LocalAuthError> {
        let mut accounts = Vec::with_capacity(validators.len());
        for (node_id, mut acc) in validators {
            if let Some(existing) = acc.subject_node_id.as_deref() {
                if existing != node_id {
                    return Err(LocalAuthError::InvalidConfig(format!(
                        "validator map key '{node_id}' mismatches account subject_node_id '{existing}'"
                    )));
                }
            } else {
                acc.subject_node_id = Some(node_id);
            }
            accounts.push(acc);
        }
        Self::try_new_per_validator(
            LocalAuthConfig::new(audience, Vec::new()),
            registry,
            accounts,
        )
    }

    /// Convenience constructor building a strict V3 `PurePqc` per-validator [`LocalAuth`] that
    /// mandates `VAT3` + `AETSLH02` binding to the active `VFS3` `server_challenge` and `VST3`
    /// `KMAC256` `tunnel_transcript_binding` (refusing unbound `VAT2`/`VAT1` tokens).
    pub fn for_validators_v3(
        audience: impl Into<String>,
        registry: CredentialRegistry,
        validators: BTreeMap<String, LocalAccount>,
    ) -> Result<Self, LocalAuthError> {
        let mut accounts = Vec::with_capacity(validators.len());
        for (node_id, mut acc) in validators {
            if let Some(existing) = acc.subject_node_id.as_deref() {
                if existing != node_id {
                    return Err(LocalAuthError::InvalidConfig(format!(
                        "validator map key '{node_id}' mismatches account subject_node_id '{existing}'"
                    )));
                }
            } else {
                acc.subject_node_id = Some(node_id);
            }
            accounts.push(acc);
        }
        Self::try_new_per_validator(
            LocalAuthConfig::new_v3_strict(audience, Vec::new()),
            registry,
            accounts,
        )
    }

    /// Borrows the underlying [`CredentialRegistry`].
    pub fn registry(&self) -> &CredentialRegistry {
        &self.registry
    }

    /// Re-evaluates whether `credential_digest` remains valid, unrevoked, unexpired, and backed
    /// by a fresh revocation list in [`CredentialRegistry`] at `now_ms`.
    pub fn is_admitted(&self, credential_digest: &CryptoDigest, now_ms: u64) -> bool {
        self.registry
            .check_credential_for_connect(credential_digest, now_ms)
            .is_ok()
    }

    fn resolve_account<'a>(
        &'a self,
        subject_node_id: &str,
        permissions: &Permissions,
    ) -> Result<&'a LocalAccount, LocalAuthError> {
        // If any account is explicitly pinned to `subject_node_id`, it owns admission for that
        // validator and MUST match `permissions` (never falling through to a generic account).
        if let Some(bound) = self
            .accounts
            .iter()
            .find(|acc| acc.subject_node_id.as_deref() == Some(subject_node_id))
        {
            if &bound.expected_permissions == permissions {
                return Ok(bound);
            }
            return Err(LocalAuthError::NoMatchingLocalAccount);
        }
        self.accounts
            .iter()
            .find(|acc| acc.subject_node_id.is_none() && &acc.expected_permissions == permissions)
            .ok_or(LocalAuthError::NoMatchingLocalAccount)
    }

    /// Verifies the dual `SLH-DSA` + `ML-DSA-65` (`VAT2`/`VAT1`) `CONNECT.auth_token` and
    /// synthesizes a scoped loopback `CONNECT` frame.
    pub fn authenticate_connect(
        &self,
        connect_json: &str,
        server_nonce: Option<&str>,
        now_ms: u64,
    ) -> Result<AuthenticatedConnect, LocalAuthError> {
        self.authenticate_connect_with_tunnel(connect_json, server_nonce, None, now_ms)
    }

    /// Verifies the dual `SLH-DSA` + `ML-DSA-65` (`VAT3`/`VAT2`/`VAT1`) `CONNECT.auth_token` with
    /// optional connection-bound [`PopTranscriptBinding`] (`VFS3` `server_challenge` + `VST3`
    /// `KMAC256` `tunnel_transcript_binding`), and synthesizes a scoped loopback `CONNECT` frame.
    pub fn authenticate_connect_with_tunnel(
        &self,
        connect_json: &str,
        server_nonce: Option<&str>,
        binding: Option<PopTranscriptBinding<'_>>,
        now_ms: u64,
    ) -> Result<AuthenticatedConnect, LocalAuthError> {
        let parsed_json: Value =
            serde_json::from_str(connect_json).map_err(|_| LocalAuthError::MalformedToken)?;
        let Value::Object(mut client_obj) = parsed_json else {
            return Err(LocalAuthError::MalformedToken);
        };

        let hex_tok = client_obj
            .get("auth_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= MAX_AUTH_HEX_LEN)
            .ok_or(LocalAuthError::MalformedToken)?;
        let raw_bytes = hex::decode(hex_tok).map_err(|_| LocalAuthError::MalformedToken)?;

        // 1. Split optional SLH-DSA control proof wrapper (AETSLH02 PurePqc / AETSLH01 Hybrid)
        //    and enforce profile policy upfront before expensive checks.
        let (vat_bytes, slh_proof_opt) = control_proof::split_with_profile(&raw_bytes)
            .map_err(|_| LocalAuthError::SlhControlProofRejected)?;
        if let Some((proof_profile, _)) = slh_proof_opt {
            if !self
                .cfg
                .crypto_profile
                .accepts(proof_profile, self.cfg.accept_hybrid_bridge)
            {
                return Err(LocalAuthError::SlhControlProofRejected);
            }
        } else if self.cfg.require_slh_control_proof {
            return Err(LocalAuthError::SlhControlProofRejected);
        }

        // 2. Parse VAT2/VAT1 compact connect token & resolve governance credential + revocation state.
        let parsed = ParsedToken::parse(vat_bytes).map_err(|_| LocalAuthError::MalformedToken)?;
        if !self
            .cfg
            .crypto_profile
            .accepts(parsed.profile, self.cfg.accept_hybrid_bridge)
        {
            return Err(LocalAuthError::MalformedToken);
        }
        let (digest, inline_cred): (CryptoDigest, Option<Credential>) =
            if parsed.kind == KIND_BY_DIGEST {
                (parsed.digest.ok_or(LocalAuthError::MalformedToken)?, None)
            } else {
                let cred_bytes = parsed
                    .credential_bytes
                    .as_deref()
                    .ok_or(LocalAuthError::MalformedToken)?;
                let cred = Credential::decode(cred_bytes)
                    .map_err(|e| LocalAuthError::CredentialRejected(e.to_string()))?;
                let d = cred.digest_for(parsed.profile);
                (d, Some(cred))
            };

        let credential = if let Some(cred) = inline_cred {
            // Verify account + ML-DSA-65 PoP + SLH-DSA before mutating registry state, then
            // register and enforce governance issuer trust + live revocation check.
            let account = self.resolve_account(&cred.subject_node_id, &cred.permissions)?;
            self.verify_pop_and_slh(
                &parsed,
                &digest,
                &cred,
                account,
                vat_bytes,
                slh_proof_opt,
                server_nonce,
                binding,
                now_ms,
            )?;
            self.registry
                .register(cred, now_ms)
                .map_err(|e| LocalAuthError::CredentialRejected(e.to_string()))?;
            self.registry
                .check_credential_for_connect(&digest, now_ms)
                .map_err(|e| LocalAuthError::CredentialRejected(format!("{e:?}")))?
        } else {
            let cred = self
                .registry
                .check_credential_for_connect(&digest, now_ms)
                .map_err(|e| LocalAuthError::CredentialRejected(format!("{e:?}")))?;
            let account = self.resolve_account(&cred.subject_node_id, &cred.permissions)?;
            self.verify_pop_and_slh(
                &parsed,
                &digest,
                &cred,
                account,
                vat_bytes,
                slh_proof_opt,
                server_nonce,
                binding,
                now_ms,
            )?;
            cred
        };

        let account = self.resolve_account(&credential.subject_node_id, &credential.permissions)?;

        // 5. Enforce single-use SHA3-512(credential_digest || client_nonce) replay cache only
        //    after BOTH ML-DSA-65 PoP and per-validator SLH-DSA signatures have verified.
        let replay_key = sha3_512_concat(&[digest.as_bytes(), &parsed.client_nonce]);
        let keep_until = parsed
            .issued_at_ms
            .saturating_add(self.cfg.pop_max_age_ms)
            .saturating_add(10_000);
        {
            let mut g = self.replay.lock().map_err(|_| LocalAuthError::Internal)?;
            if g.len() >= MAX_POP_REPLAY_ENTRIES / 2 {
                g.retain(|_, exp| *exp >= now_ms);
            }
            if g.len() >= MAX_POP_REPLAY_ENTRIES {
                return Err(LocalAuthError::Internal);
            }
            if g.get(&replay_key).is_some_and(|exp| *exp >= now_ms) {
                return Err(LocalAuthError::PopReplay);
            }
            g.insert(replay_key, keep_until);
        }

        // 6. Synthesize clean loopback CONNECT line carrying scoped local credentials.
        //    Client-controlled account selection, JWTs, routing flags, and arbitrary fields never
        //    reach the colocated broker.
        scrub_broker_auth_fields(&mut client_obj);
        client_obj.remove("auth_token");
        let mut out_obj = Map::new();
        for bool_key in ["verbose", "pedantic", "echo", "headers", "no_responders"] {
            if let Some(Value::Bool(b)) = client_obj.remove(bool_key) {
                out_obj.insert(bool_key.to_string(), Value::Bool(b));
            }
        }
        if let Some(v) = client_obj.remove("protocol") {
            if v.as_u64().is_some_and(|p| p <= 1) {
                out_obj.insert("protocol".to_string(), v);
            }
        }
        for str_key in ["lang", "version"] {
            if let Some(Value::String(s)) = client_obj.remove(str_key) {
                if s.len() <= 32 && s.bytes().all(|b| b.is_ascii_graphic()) {
                    out_obj.insert(str_key.to_string(), Value::String(s));
                }
            }
        }
        out_obj.insert(
            "name".to_string(),
            Value::String(credential.subject_node_id.clone()),
        );
        out_obj.insert(
            "user".to_string(),
            Value::String(account.local_user.clone()),
        );
        out_obj.insert(
            "pass".to_string(),
            Value::String(account.local_pass.as_str().to_string()),
        );

        let serialized = Zeroizing::new(
            serde_json::to_string(&Value::Object(out_obj)).map_err(|_| LocalAuthError::Internal)?,
        );
        let mut wire = Zeroizing::new(Vec::with_capacity(serialized.len() + 10));
        wire.extend_from_slice(b"CONNECT ");
        wire.extend_from_slice(serialized.as_bytes());
        wire.extend_from_slice(b"\r\n");

        Ok(AuthenticatedConnect {
            node_id: credential.subject_node_id,
            account_name: account.name.clone(),
            credential_digest: digest,
            rewritten_connect: wire,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_pop_and_slh(
        &self,
        parsed: &ParsedToken,
        digest: &CryptoDigest,
        credential: &Credential,
        account: &LocalAccount,
        vat_bytes: &[u8],
        slh_proof_opt: Option<(CryptoProfile, &[u8])>,
        server_nonce: Option<&str>,
        binding: Option<PopTranscriptBinding<'_>>,
        now_ms: u64,
    ) -> Result<(), LocalAuthError> {
        if self.cfg.require_transcript_binding && !parsed.is_v3_transcript_bound() {
            return Err(LocalAuthError::TranscriptBindingRejected);
        }

        // 3. Verify ML-DSA-65 Proof-of-Possession signature over the witan key first (fast path).
        let pop_ctx = PopContext {
            audience: &self.cfg.audience,
            server_nonce: server_nonce.map(str::as_bytes),
            require_server_nonce: self.cfg.require_server_nonce,
            now_ms,
            max_age_ms: self.cfg.pop_max_age_ms,
        };
        verify_pop_with_binding(
            parsed,
            digest,
            &credential.subject_node_id,
            &credential.subject_sig_public_key,
            &pop_ctx,
            binding,
            self.cfg.require_transcript_binding,
        )
        .map_err(|e| match e {
            PopError::TranscriptBinding => LocalAuthError::TranscriptBindingRejected,
            other => LocalAuthError::PopInvalid(other.to_string()),
        })?;

        // 4. Verify SLH-DSA ValidatorConnect signature:
        //    - For `VAT3` tokens, the SLH-DSA proof MUST also bind `(server_challenge, tunnel_transcript_binding)`.
        //    - When `account.slh_key` is `Some(validator_slh_key)`, the proof MUST verify under
        //      THIS validator's dedicated SLH-DSA key (preventing Validator A's SLH key from
        //      signing Validator B's connect token).
        let verify_slh_for_key = |key: &ControlKey, proof: &[u8]| -> Result<(), &'static str> {
            if parsed.is_v3_transcript_bound() {
                let b = binding.ok_or("missing tunnel transcript binding")?;
                key.verify_validator_connect_v3(
                    vat_bytes,
                    b.server_challenge,
                    b.tunnel_transcript_binding,
                    proof,
                )
            } else {
                key.verify(ControlKind::ValidatorConnect, vat_bytes, proof)
            }
        };

        if let Some(ref validator_slh_key) = account.slh_key {
            let Some((proof_profile, proof)) = slh_proof_opt else {
                return Err(LocalAuthError::SlhControlProofRejected);
            };
            if validator_slh_key.profile() != proof_profile
                || verify_slh_for_key(validator_slh_key, proof).is_err()
            {
                return Err(LocalAuthError::ValidatorSlhKeyMismatch);
            }
        } else {
            match slh_proof_opt {
                Some((proof_profile, proof)) => {
                    let verified = self
                        .cfg
                        .control_keys
                        .iter()
                        .filter(|k| k.profile() == proof_profile)
                        .any(|k| verify_slh_for_key(k, proof).is_ok());
                    if !verified {
                        return Err(LocalAuthError::SlhControlProofRejected);
                    }
                }
                None if self.cfg.require_slh_control_proof => {
                    return Err(LocalAuthError::SlhControlProofRejected);
                }
                None => {}
            }
        }
        Ok(())
    }
}

impl crate::server::ManagedAuth for LocalAuth {
    fn authorize(&self, connect: &str, now_ms: u64) -> Option<(Zeroizing<Vec<u8>>, CryptoDigest)> {
        self.authenticate_connect(connect, None, now_ms)
            .ok()
            .map(|ok| (ok.rewritten_connect, ok.credential_digest))
    }

    fn authorize_with_nonce(
        &self,
        connect: &str,
        server_nonce: Option<&str>,
        now_ms: u64,
    ) -> Option<(Zeroizing<Vec<u8>>, CryptoDigest)> {
        self.authenticate_connect(connect, server_nonce, now_ms)
            .ok()
            .map(|ok| (ok.rewritten_connect, ok.credential_digest))
    }

    fn authorize_with_tunnel(
        &self,
        connect: &str,
        server_nonce: Option<&str>,
        binding: Option<PopTranscriptBinding<'_>>,
        now_ms: u64,
    ) -> Option<(Zeroizing<Vec<u8>>, CryptoDigest)> {
        self.authenticate_connect_with_tunnel(connect, server_nonce, binding, now_ms)
            .ok()
            .map(|ok| (ok.rewritten_connect, ok.credential_digest))
    }

    fn is_admitted(&self, credential_digest: &CryptoDigest, now_ms: u64) -> bool {
        self.is_admitted(credential_digest, now_ms)
    }
}
