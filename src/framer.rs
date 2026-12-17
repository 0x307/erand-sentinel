//! Bounded streaming NATS client wire-protocol framer and `CONNECT` sanitizer.
//!
//! Only valid NATS **client** commands (`CONNECT`, `PING`, `PONG`, `SUB`, `UNSUB`, `PUB`, `HPUB`)
//! are permitted through an `erand-sentinel` tunnel. Server-only commands (`INFO`, `MSG`, `HMSG`,
//! `+OK`, `-ERR`) or oversized control/payload frames are rejected prior to buffer allocation.

use erand_nats::acl::source::sign_assertion;
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::tunnel::SentinelKey;

/// Wire framing limits enforced on decrypted client-to-broker NATS streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramerLimits {
    /// Maximum `CONNECT {...}\r\n` line length (`VAT1` + `SLH-DSA` hex tokens need ~96 KiB).
    pub max_connect_line: usize,
    /// Maximum length of non-`CONNECT` control lines (`PUB`, `HPUB`, `SUB`, `UNSUB`, `PING`, `PONG`).
    pub max_control_line: usize,
    /// Maximum payload bytes on `PUB` / `HPUB`.
    pub max_payload: usize,
}

impl Default for FramerLimits {
    fn default() -> Self {
        Self {
            max_connect_line: 128 * 1024,
            max_control_line: 4096,
            max_payload: 1024 * 1024,
        }
    }
}

/// Protocol violations detected by [`NatsClientFramer`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FramerError {
    #[error("first client command must be CONNECT")]
    MissingInitialConnect,
    #[error("duplicate CONNECT command after handshake")]
    DuplicateConnect,
    #[error("control line exceeds maximum length ({max} bytes)")]
    ControlLineTooLong { max: usize },
    #[error("payload length {got} exceeds maximum ({max} bytes)")]
    PayloadTooLarge { got: usize, max: usize },
    #[error("forbidden or malformed NATS client command: {0}")]
    ForbiddenCommand(String),
    #[error("malformed CONNECT JSON or missing auth_token: {0}")]
    MalformedConnect(String),
}

/// Decoded client NATS frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// Initial `CONNECT` JSON payload (without the leading `"CONNECT "` or trailing `"\r\n"`).
    Connect { json_str: String },
    /// Validated post-`CONNECT` client frame (`PING`, `PONG`, `SUB`, `UNSUB`, `PUB`, `HPUB`)
    /// ready to forward verbatim to the colocated loopback NATS broker.
    Forward(Vec<u8>),
}

/// Stateful streaming parser for client-to-server NATS protocol bytes.
#[derive(Debug)]
pub struct NatsClientFramer {
    limits: FramerLimits,
    saw_connect: bool,
    buf: Vec<u8>,
}

impl NatsClientFramer {
    /// Creates a new framer enforcing `limits`.
    pub fn new(limits: FramerLimits) -> Self {
        Self {
            limits,
            saw_connect: false,
            buf: Vec::new(),
        }
    }

    /// Appends decrypted bytes into the framer buffer, rejecting unbounded accumulation.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FramerError> {
        let cap = self
            .limits
            .max_connect_line
            .max(self.limits.max_control_line + self.limits.max_payload + 16);
        if self.buf.len().saturating_add(chunk.len()) > cap * 2 {
            return Err(FramerError::PayloadTooLarge {
                got: self.buf.len().saturating_add(chunk.len()),
                max: cap * 2,
            });
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Attempts to pop the next complete [`ClientFrame`], returning `Ok(None)` if more bytes
    /// are needed.
    pub fn next_frame(&mut self) -> Result<Option<ClientFrame>, FramerError> {
        let line_cap = if self.saw_connect {
            self.limits.max_control_line
        } else {
            self.limits.max_connect_line
        };

        let Some(crlf_pos) = find_crlf(&self.buf) else {
            if self.buf.len() > line_cap {
                return Err(FramerError::ControlLineTooLong { max: line_cap });
            }
            return Ok(None);
        };
        if crlf_pos + 2 > line_cap {
            return Err(FramerError::ControlLineTooLong { max: line_cap });
        }

        let line_str = std::str::from_utf8(&self.buf[..crlf_pos])
            .map_err(|_| FramerError::ForbiddenCommand("non-UTF8 control line".into()))?;
        let trimmed = line_str.trim_start();
        let (verb, rest) = split_verb(trimmed);

        if !self.saw_connect {
            if !verb.eq_ignore_ascii_case("CONNECT") {
                return Err(FramerError::MissingInitialConnect);
            }
            let json_str = rest.trim().to_string();
            if json_str.is_empty() {
                return Err(FramerError::MalformedConnect("empty CONNECT body".into()));
            }
            self.buf.drain(..crlf_pos + 2);
            self.saw_connect = true;
            return Ok(Some(ClientFrame::Connect { json_str }));
        }

        if verb.eq_ignore_ascii_case("CONNECT") {
            return Err(FramerError::DuplicateConnect);
        }
        if !line_str
            .chars()
            .all(|ch| matches!(ch, ' ' | '\t') || !(ch.is_control() || ch.is_whitespace()))
        {
            return Err(FramerError::ForbiddenCommand(
                "bare newline or control character in control line".into(),
            ));
        }

        if verb.eq_ignore_ascii_case("PING") || verb.eq_ignore_ascii_case("PONG") {
            if !rest.trim().is_empty() {
                return Err(FramerError::ForbiddenCommand(
                    "unexpected arguments on PING/PONG".into(),
                ));
            }
            let raw = self.buf.drain(..crlf_pos + 2).collect();
            return Ok(Some(ClientFrame::Forward(raw)));
        }

        if verb.eq_ignore_ascii_case("SUB") || verb.eq_ignore_ascii_case("UNSUB") {
            let count = rest.split_whitespace().count();
            let valid = if verb.eq_ignore_ascii_case("SUB") {
                count == 2 || count == 3
            } else {
                count == 1 || count == 2
            };
            if !valid {
                return Err(FramerError::ForbiddenCommand(format!(
                    "malformed {verb} arguments"
                )));
            }
            let raw = self.buf.drain(..crlf_pos + 2).collect();
            return Ok(Some(ClientFrame::Forward(raw)));
        }

        if verb.eq_ignore_ascii_case("PUB") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 2 && parts.len() != 3 {
                return Err(FramerError::ForbiddenCommand("malformed PUB header".into()));
            }
            let payload_len: usize = parts
                .last()
                .unwrap()
                .parse()
                .map_err(|_| FramerError::ForbiddenCommand("invalid PUB byte length".into()))?;
            if payload_len > self.limits.max_payload {
                return Err(FramerError::PayloadTooLarge {
                    got: payload_len,
                    max: self.limits.max_payload,
                });
            }
            let total = crlf_pos + 2 + payload_len + 2;
            if self.buf.len() < total {
                return Ok(None);
            }
            if &self.buf[total - 2..total] != b"\r\n" {
                return Err(FramerError::ForbiddenCommand(
                    "missing CRLF after PUB payload".into(),
                ));
            }
            let raw = self.buf.drain(..total).collect();
            return Ok(Some(ClientFrame::Forward(raw)));
        }

        if verb.eq_ignore_ascii_case("HPUB") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 3 && parts.len() != 4 {
                return Err(FramerError::ForbiddenCommand(
                    "malformed HPUB header".into(),
                ));
            }
            let hdr_len: usize = parts[parts.len() - 2]
                .parse()
                .map_err(|_| FramerError::ForbiddenCommand("invalid HPUB hdr_len".into()))?;
            let total_payload: usize = parts[parts.len() - 1]
                .parse()
                .map_err(|_| FramerError::ForbiddenCommand("invalid HPUB total_len".into()))?;
            if hdr_len > total_payload || total_payload > self.limits.max_payload {
                return Err(FramerError::PayloadTooLarge {
                    got: total_payload,
                    max: self.limits.max_payload,
                });
            }
            let total = crlf_pos + 2 + total_payload + 2;
            if self.buf.len() < total {
                return Ok(None);
            }
            if &self.buf[total - 2..total] != b"\r\n" {
                return Err(FramerError::ForbiddenCommand(
                    "missing CRLF after HPUB payload".into(),
                ));
            }
            let raw = self.buf.drain(..total).collect();
            return Ok(Some(ClientFrame::Forward(raw)));
        }

        Err(FramerError::ForbiddenCommand(verb.to_string()))
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn split_verb(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    }
}

/// Scrubs forbidden broker credential fields (`jwt`, `nkey`, `sig`, `user`, `pass`) from a client
/// `CONNECT` JSON object and injects a pure-PQC `vsa2|` `ML-DSA-65` signed source-IP assertion
/// into `CONNECT.name` bound to `auth_token`.
pub fn rewrite_connect_with_vsa2(
    connect_json: &str,
    peer_ip: &str,
    sentinel: &SentinelKey,
    now_ms: u64,
) -> Result<Zeroizing<Vec<u8>>, FramerError> {
    let parsed: Value = serde_json::from_str(connect_json)
        .map_err(|e| FramerError::MalformedConnect(e.to_string()))?;
    let Value::Object(mut obj) = parsed else {
        return Err(FramerError::MalformedConnect(
            "CONNECT payload must be a JSON object".into(),
        ));
    };

    scrub_broker_auth_fields(&mut obj);

    let auth_token = obj
        .get("auth_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            FramerError::MalformedConnect("CONNECT missing non-empty auth_token".into())
        })?
        .to_string();

    let vsa2 = sign_assertion(sentinel.ml_dsa_keypair(), peer_ip, &auth_token, now_ms)
        .map_err(|e| FramerError::MalformedConnect(e.to_string()))?;
    obj.insert("name".to_string(), Value::String(vsa2));

    let serialized = serde_json::to_string(&Value::Object(obj))
        .map_err(|e| FramerError::MalformedConnect(e.to_string()))?;
    let mut out = Zeroizing::new(Vec::with_capacity(serialized.len() + 10));
    out.extend_from_slice(b"CONNECT ");
    out.extend_from_slice(serialized.as_bytes());
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

pub(crate) fn scrub_broker_auth_fields(obj: &mut Map<String, Value>) {
    for forbidden in ["jwt", "nkey", "sig", "user", "pass", "token"] {
        obj.remove(forbidden);
    }
}

/// Verifies that the control line preceding the first `\r\n` in `frame` is valid UTF-8 and
/// contains no bare `\n`, bare `\r`, control bytes, or non-ASCII whitespace (only `' '` and `'\t'`).
pub fn valid_control_line(frame: &[u8]) -> bool {
    frame
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .and_then(|end| std::str::from_utf8(&frame[..end]).ok())
        .is_some_and(|line| {
            line.chars()
                .all(|ch| matches!(ch, ' ' | '\t') || !(ch.is_control() || ch.is_whitespace()))
        })
}

/// Extracts `"nonce"` from a server `INFO {...}\r\n` line if present.
pub fn extract_info_nonce(info_line: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(info_line).ok()?.trim();
    let rest = s
        .strip_prefix("INFO ")
        .or_else(|| s.strip_prefix("info "))?;
    let v: Value = serde_json::from_str(rest.trim()).ok()?;
    v.get("nonce")?.as_str().map(str::to_string)
}
