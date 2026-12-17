#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("malformed public key")]
    MalformedKey,
    #[error("timestamp outside allowed window")]
    TimestampExpired,
    #[error("nonce already used")]
    NonceReplayed,
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityTier {
    Eyes,
    Hands,
    FilesRead,
    FilesWrite,
    Exec,
    Meta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedHeaders {
    pub client_key_hex: String,
    pub timestamp_unix: i64,
    pub nonce: String,
    pub signature_hex: String,
}

/// Canonical signing string:
/// `PANOPTES-V1\n{METHOD}\n{PATH}\n{TIMESTAMP}\n{NONCE}\n{SHA256_HEX(BODY)}`
pub fn canonical_signing_bytes(
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_hash = hex::encode(Sha256::digest(body));
    format!(
        "PANOPTES-V1\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        timestamp_unix,
        nonce,
        body_hash
    )
    .into_bytes()
}

pub fn sign_request(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let msg = canonical_signing_bytes(method, path, timestamp_unix, nonce, body);
    let sig: Signature = signing_key.sign(&msg);
    hex::encode(sig.to_bytes())
}

pub fn verify_request_signature(
    verifying_key: &VerifyingKey,
    method: &str,
    path: &str,
    timestamp_unix: i64,
    nonce: &str,
    body: &[u8],
    signature_hex: &str,
) -> Result<(), ProtocolError> {
    let sig_bytes = hex::decode(signature_hex).map_err(|_| ProtocolError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProtocolError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = canonical_signing_bytes(method, path, timestamp_unix, nonce, body);
    verifying_key
        .verify(&msg, &sig)
        .map_err(|_| ProtocolError::InvalidSignature)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub changed: bool,
    pub tree_diff_summary: String,
    pub region_hash_before: Option<String>,
    pub region_hash_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandsResponse {
    pub ok: bool,
    pub verification: VerificationResult,
    pub audit_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_vector_and_roundtrip() {
        let secret = [7u8; 32];
        let sk = SigningKey::from_bytes(&secret);
        let vk = sk.verifying_key();

        let body = br#"{"x":100,"y":200}"#;
        let sig_hex = sign_request(&sk, "post", "/v1/hands/click", 1700000000, "nonce-1", body);
        assert!(verify_request_signature(
            &vk,
            "POST",
            "/v1/hands/click",
            1700000000,
            "nonce-1",
            body,
            &sig_hex
        )
        .is_ok());

        // Tampered body must fail
        assert!(verify_request_signature(
            &vk,
            "POST",
            "/v1/hands/click",
            1700000000,
            "nonce-1",
            br#"{"x":999,"y":200}"#,
            &sig_hex
        )
        .is_err());
    }
}
