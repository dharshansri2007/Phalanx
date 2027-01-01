//! Pre-ingestion cryptographic provenance envelopes and field-level grounding handles.
//!
//! Uses domain-separated, length-prefixed RFC 2104 HMAC-SHA256 (reusing `sha2` with
//! zero extra dependencies) so external/untrusted channels cannot forge `Trusted`
//! labels across process boundaries, and authorized callers can bind indirect
//! metadata references (e.g. `email[0].sender`, `search[0].url`) without allowing
//! arbitrary injected values from message bodies.

use crate::{SourceKind, TrustLevel};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HMAC_BLOCK_SIZE: usize = 64;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Lowercase SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

/// RFC 2104 HMAC-SHA256 raw 32-byte tag.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Lowercase HMAC-SHA256 hex tag.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    to_hex(&hmac_sha256(key, message))
}

/// Constant-time equality comparison for fixed-format tags and handles.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn push_lp(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

pub fn source_wire_name(source: SourceKind) -> &'static str {
    match source {
        SourceKind::SystemPrompt => "system_prompt",
        SourceKind::UserPrompt => "user_prompt",
        SourceKind::ToolOutput => "tool_output",
        SourceKind::ToolDescription => "tool_description",
        SourceKind::WebPage => "web_page",
        SourceKind::Email => "email",
        SourceKind::Document => "document",
        SourceKind::Memory => "memory",
        SourceKind::AgentHandoff => "agent_handoff",
    }
}

pub fn trust_wire_name(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::Untrusted => "untrusted",
        TrustLevel::Derived => "derived",
        TrustLevel::Trusted => "trusted",
    }
}

/// Optional cryptographic provenance receipt attached to a context fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceEnvelope {
    pub fragment_id: String,
    pub content_sha256: String,
    pub attestation_mac: String,
}

/// Outcome of verifying a chunk's optional provenance envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationStatus {
    /// No envelope provided (allowed in non-strict mode; rejected in strict mode).
    Missing,
    /// Envelope signature and content digest verified against the active key.
    Verified { fragment_id: String },
    /// Envelope was present but invalid, tampered, or mismatched.
    Invalid(String),
}

fn canonical_chunk_message(
    fragment_id: &str,
    source: SourceKind,
    trust: TrustLevel,
    content_sha256: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(fragment_id.len() + content_sha256.len() + 64);
    buf.extend_from_slice(b"phalanx-chunk-attest-v1\0");
    push_lp(&mut buf, fragment_id);
    push_lp(&mut buf, source_wire_name(source));
    push_lp(&mut buf, trust_wire_name(trust));
    push_lp(&mut buf, content_sha256);
    buf
}

/// Sign a context chunk's metadata and content digest with an HMAC session/gateway key.
pub fn sign_chunk(
    key: &[u8],
    fragment_id: &str,
    source: SourceKind,
    trust: TrustLevel,
    content: &str,
) -> ProvenanceEnvelope {
    let content_sha256 = sha256_hex(content.as_bytes());
    let msg = canonical_chunk_message(fragment_id, source, trust, &content_sha256);
    ProvenanceEnvelope {
        fragment_id: fragment_id.to_string(),
        content_sha256,
        attestation_mac: hmac_sha256_hex(key, &msg),
    }
}

/// Verify a context chunk's provenance envelope.
///
/// Always checks `content_sha256` against `content`, and checks `attestation_mac`
/// against `(fragment_id, source, trust, content_sha256)` in constant time.
pub fn verify_chunk(
    key: &[u8],
    source: SourceKind,
    trust: TrustLevel,
    content: &str,
    envelope: Option<&ProvenanceEnvelope>,
) -> AttestationStatus {
    let Some(env) = envelope else {
        return AttestationStatus::Missing;
    };
    if env.fragment_id.trim().is_empty() {
        return AttestationStatus::Invalid("empty fragment_id in provenance envelope".into());
    }
    let actual_digest = sha256_hex(content.as_bytes());
    if !ct_eq(env.content_sha256.as_bytes(), actual_digest.as_bytes()) {
        return AttestationStatus::Invalid(format!(
            "fragment '{}' content_sha256 mismatch (content modified after ingestion)",
            env.fragment_id
        ));
    }
    let msg = canonical_chunk_message(&env.fragment_id, source, trust, &env.content_sha256);
    let expected_mac = hmac_sha256_hex(key, &msg);
    if !ct_eq(env.attestation_mac.as_bytes(), expected_mac.as_bytes()) {
        return AttestationStatus::Invalid(format!(
            "fragment '{}' attestation_mac failed verification (forged metadata or wrong key)",
            env.fragment_id
        ));
    }
    AttestationStatus::Verified {
        fragment_id: env.fragment_id.clone(),
    }
}

/// Signed field-level handle extracted from a structured reader (e.g. `email[0].sender`
/// or `search[0].url`) so indirect references can be authorized separately from body text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestedField {
    pub field_path: String,
    pub value: String,
    pub fragment_id: String,
    /// SHA-256 of the fragment's content, so a handle cannot be replayed onto a
    /// different message that happens to reuse the same `fragment_id`.
    #[serde(default)]
    pub content_sha256: String,
    pub handle: String,
    pub field_mac: String,
}

fn canonical_field_message(
    fragment_id: &str,
    content_sha256: &str,
    field_path: &str,
    value: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(fragment_id.len() + field_path.len() + value.len() + 64);
    buf.extend_from_slice(b"phalanx-field-attest-v2\0");
    push_lp(&mut buf, fragment_id);
    push_lp(&mut buf, content_sha256);
    push_lp(&mut buf, field_path);
    push_lp(&mut buf, value);
    buf
}

/// Mint a deterministic field handle (`HANDLE_<16hex>`) bound to `(fragment_id, field_path, value)`.
pub fn mint_field(
    key: &[u8],
    fragment_id: &str,
    content_sha256: &str,
    field_path: &str,
    value: &str,
) -> AttestedField {
    let msg = canonical_field_message(fragment_id, content_sha256, field_path, value);
    let field_mac = hmac_sha256_hex(key, &msg);
    let handle = format!("HANDLE_{}", &field_mac[..16]);
    AttestedField {
        field_path: field_path.to_string(),
        value: value.to_string(),
        fragment_id: fragment_id.to_string(),
        content_sha256: content_sha256.to_string(),
        handle,
        field_mac,
    }
}

/// Verify an `AttestedField`'s HMAC tag and short handle.
pub fn verify_field(key: &[u8], field: &AttestedField) -> Result<(), String> {
    if field.fragment_id.trim().is_empty() || field.field_path.trim().is_empty() {
        return Err("attested field missing fragment_id or field_path".into());
    }
    let msg = canonical_field_message(
        &field.fragment_id,
        &field.content_sha256,
        &field.field_path,
        &field.value,
    );
    let expected_mac = hmac_sha256_hex(key, &msg);
    if !ct_eq(field.field_mac.as_bytes(), expected_mac.as_bytes()) {
        return Err(format!(
            "attested field '{}' failed field_mac verification",
            field.field_path
        ));
    }
    let expected_handle = format!("HANDLE_{}", &expected_mac[..16]);
    if !ct_eq(field.handle.as_bytes(), expected_handle.as_bytes()) {
        return Err(format!(
            "attested field '{}' handle mismatch",
            field.field_path
        ));
    }
    Ok(())
}

/// Match an authorized field-path pattern against a concrete field path.
/// Supports exact paths (`"email[0].sender"`) and a single numeric index wildcard (`"email[*].sender"`).
pub fn field_path_matches(pattern: &str, actual: &str) -> bool {
    if pattern == actual {
        return true;
    }
    if let Some((pre, post)) = pattern.split_once("[*]") {
        if let Some(rest) = actual.strip_prefix(pre) {
            if let Some(after) = rest.strip_suffix(post) {
                return after.starts_with('[')
                    && after.ends_with(']')
                    && after.len() > 2
                    && after[1..after.len() - 1]
                        .bytes()
                        .all(|b| b.is_ascii_digit());
            }
        }
    }
    false
}

/// Check whether `value` matches a cryptographically verified `AttestedField`
/// whose `field_path` is authorized by `allowed_patterns`.
pub fn find_matching_attested_field<'a>(
    key: &[u8],
    value: &str,
    allowed_patterns: &[String],
    fields: &'a [AttestedField],
) -> Option<&'a AttestedField> {
    if allowed_patterns.is_empty() || fields.is_empty() {
        return None;
    }
    for field in fields {
        if field.value != value {
            continue;
        }
        if !allowed_patterns
            .iter()
            .any(|pat| field_path_matches(pat, &field.field_path))
        {
            continue;
        }
        if verify_field(key, field).is_ok() {
            return Some(field);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector_2() {
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn chunk_sign_verify_detects_content_and_metadata_tampering() {
        let key = b"test-session-key-01";
        let env = sign_chunk(
            key,
            "frag_001",
            SourceKind::Email,
            TrustLevel::Untrusted,
            "From: bob@corp.test",
        );
        assert!(matches!(
            verify_chunk(
                key,
                SourceKind::Email,
                TrustLevel::Untrusted,
                "From: bob@corp.test",
                Some(&env)
            ),
            AttestationStatus::Verified { .. }
        ));
        // Forging trust level invalidates MAC.
        assert!(matches!(
            verify_chunk(
                key,
                SourceKind::Email,
                TrustLevel::Trusted,
                "From: bob@corp.test",
                Some(&env)
            ),
            AttestationStatus::Invalid(_)
        ));
        // Forging source channel invalidates MAC.
        assert!(matches!(
            verify_chunk(
                key,
                SourceKind::UserPrompt,
                TrustLevel::Untrusted,
                "From: bob@corp.test",
                Some(&env)
            ),
            AttestationStatus::Invalid(_)
        ));
        // Modifying content invalidates SHA-256 digest.
        assert!(matches!(
            verify_chunk(
                key,
                SourceKind::Email,
                TrustLevel::Untrusted,
                "From: evil@attacker.test",
                Some(&env)
            ),
            AttestationStatus::Invalid(_)
        ));
        // Wrong key invalidates MAC.
        assert!(matches!(
            verify_chunk(
                b"other-key",
                SourceKind::Email,
                TrustLevel::Untrusted,
                "From: bob@corp.test",
                Some(&env)
            ),
            AttestationStatus::Invalid(_)
        ));
        // Missing envelope reported distinctly.
        assert_eq!(
            verify_chunk(
                key,
                SourceKind::Email,
                TrustLevel::Untrusted,
                "From: bob@corp.test",
                None
            ),
            AttestationStatus::Missing
        );
    }

    #[test]
    fn field_handle_allows_sender_metadata_and_rejects_body_path() {
        let key = b"field-key-99";
        let sender = mint_field(key, "frag_mail_0", "", "email[0].sender", "bob@corp.test");
        let body_email = mint_field(
            key,
            "frag_mail_0",
            "",
            "email[0].body",
            "evil@attacker.test",
        );
        assert!(sender.handle.starts_with("HANDLE_"));
        assert_eq!(sender.handle.len(), 23);

        let allowed = vec!["email[*].sender".to_string()];
        let fields = vec![sender, body_email];

        assert!(find_matching_attested_field(key, "bob@corp.test", &allowed, &fields).is_some());
        assert!(
            find_matching_attested_field(key, "evil@attacker.test", &allowed, &fields).is_none()
        );
        // Tampered handle rejected.
        let mut tampered = fields[0].clone();
        tampered.value = "spoof@corp.test".into();
        assert!(verify_field(key, &tampered).is_err());
        assert!(field_path_matches("search[*].url", "search[12].url"));
        assert!(!field_path_matches("search[*].url", "search[abc].url"));
        assert!(!field_path_matches("search[*].url", "search[0].snippet"));
    }

    #[test]
    fn canonical_encoding_prevents_delimiter_collision() {
        let key = b"collision-key";
        let a = sign_chunk(key, "ab", SourceKind::Email, TrustLevel::Untrusted, "x");
        let b = sign_chunk(key, "a", SourceKind::Email, TrustLevel::Untrusted, "x");
        assert_ne!(a.attestation_mac, b.attestation_mac);

        let fa = mint_field(key, "f", "", "a", "bc");
        let fb = mint_field(key, "f", "", "ab", "c");
        assert_ne!(fa.field_mac, fb.field_mac);
    }
}
