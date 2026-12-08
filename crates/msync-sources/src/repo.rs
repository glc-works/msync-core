//! Separate Bring-Your-Own-Repo (BYOR) signed plugin repository verification (non-APK).
//!
//! Third-party plugin repositories publish a static JSON index (`index.json`) signed with an
//! Ed25519 repository key plus per-plugin SHA-256 content hashes. Clients verify the signature
//! and content digest before loading any declarative JSON/HTML plugin — matching Keiyoushi's
//! signing-key trust model without requiring Android APK installation or `REQUEST_INSTALL_PACKAGES`.

use crate::{validate_sandboxed_url, SourceError, SourcePluginManifest, PLUGIN_ABI_VERSION};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use msync_profile::NsfwPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const REPO_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourcePluginKind {
    DeclarativeJson,
    DeclarativeHtml,
    WasmSandbox,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRepoEntry {
    pub manifest: SourcePluginManifest,
    pub kind: SourcePluginKind,
    pub plugin_url: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRepoIndex {
    #[serde(default = "default_repo_schema")]
    pub schema_version: u32,
    pub repo_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Hex-encoded 32-byte Ed25519 public key for pinning this third-party repository.
    pub signing_key_hex: String,
    pub updated_at_ms: i64,
    pub plugins: Vec<PluginRepoEntry>,
}

fn default_repo_schema() -> u32 {
    REPO_SCHEMA_VERSION
}

/// Envelope distributed at a third-party repository's `index.json` URL.
/// `payload_json` is the exact UTF-8 JSON bytes of `PluginRepoIndex` covered by `signature_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPluginRepoIndex {
    pub payload_json: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedPluginRepo {
    pub repo_id: String,
    pub name: String,
    pub website: Option<String>,
    pub signing_key_hex: String,
    pub updated_at_ms: i64,
    pub plugins: Vec<PluginRepoEntry>,
}

/// Computes lowercase hex SHA-256 digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Signs a `PluginRepoIndex` with a 32-byte Ed25519 private seed (used by separate repo CI/tooling).
pub fn sign_repo_index(
    index: &PluginRepoIndex,
    seed_32: &[u8; 32],
) -> Result<SignedPluginRepoIndex, SourceError> {
    let signing_key = SigningKey::from_bytes(seed_32);
    let expected_pub = hex::encode(signing_key.verifying_key().as_bytes());
    if !index.signing_key_hex.eq_ignore_ascii_case(&expected_pub) {
        return Err(SourceError::InvalidManifest(
            "index.signingKeyHex does not match signing seed public key".into(),
        ));
    }
    let payload_json =
        serde_json::to_string(index).map_err(|e| SourceError::InvalidManifest(e.to_string()))?;
    let sig = signing_key.sign(payload_json.as_bytes());
    Ok(SignedPluginRepoIndex {
        payload_json,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verifies a signed third-party plugin repository index:
/// 1. Validates Ed25519 signature over exact `payload_json` bytes.
/// 2. Optionally checks against a pinned `expected_signing_key_hex` (TOFU / pinned repo trust).
/// 3. Validates schema version, ABI version, SHA-256 hex format, and HTTPS-only non-private `plugin_url`.
/// 4. Filters entries according to active profile `NsfwPolicy` (`Block` hides all NSFW plugins).
pub fn verify_signed_repo_index(
    signed: &SignedPluginRepoIndex,
    expected_signing_key_hex: Option<&str>,
    repo_allowed_hosts: &[String],
    nsfw_policy: NsfwPolicy,
) -> Result<VerifiedPluginRepo, SourceError> {
    let index: PluginRepoIndex = serde_json::from_str(&signed.payload_json)
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid repo payload JSON: {e}")))?;

    if index.schema_version != REPO_SCHEMA_VERSION {
        return Err(SourceError::UnsupportedAbi(index.schema_version));
    }
    if index.repo_id.trim().is_empty() || index.name.trim().is_empty() {
        return Err(SourceError::InvalidManifest(
            "repoId and name must be non-empty".into(),
        ));
    }

    if let Some(pinned) = expected_signing_key_hex {
        if !index.signing_key_hex.eq_ignore_ascii_case(pinned.trim()) {
            return Err(SourceError::SignatureInvalid(
                "Repository signing key does not match pinned trust key".into(),
            ));
        }
    }

    let pub_bytes = hex::decode(index.signing_key_hex.trim())
        .map_err(|_| SourceError::SignatureInvalid("Invalid signingKeyHex".into()))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| SourceError::SignatureInvalid("signingKeyHex must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| SourceError::SignatureInvalid("Malformed Ed25519 public key".into()))?;

    let sig_bytes = hex::decode(signed.signature_hex.trim())
        .map_err(|_| SourceError::SignatureInvalid("Invalid signatureHex".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SourceError::SignatureInvalid("signatureHex must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(signed.payload_json.as_bytes(), &signature)
        .map_err(|_| {
            SourceError::SignatureInvalid("Ed25519 signature verification failed".into())
        })?;

    let mut filtered_plugins = Vec::new();
    for entry in index.plugins {
        if entry.manifest.abi_version != PLUGIN_ABI_VERSION {
            continue;
        }
        if entry.manifest.plugin_id.trim().is_empty() || entry.manifest.allowed_hosts.is_empty() {
            return Err(SourceError::InvalidManifest(format!(
                "Invalid manifest for plugin '{}'",
                entry.manifest.plugin_id
            )));
        }
        if entry.sha256_hex.len() != 64 || hex::decode(&entry.sha256_hex).is_err() {
            return Err(SourceError::InvalidManifest(format!(
                "Invalid sha256Hex for plugin '{}'",
                entry.manifest.plugin_id
            )));
        }
        validate_sandboxed_url(&entry.plugin_url, repo_allowed_hosts)?;
        if entry.manifest.is_nsfw && nsfw_policy == NsfwPolicy::Block {
            continue;
        }
        filtered_plugins.push(entry);
    }

    Ok(VerifiedPluginRepo {
        repo_id: index.repo_id,
        name: index.name,
        website: index.website,
        signing_key_hex: index.signing_key_hex.to_ascii_lowercase(),
        updated_at_ms: index.updated_at_ms,
        plugins: filtered_plugins,
    })
}

/// Verifies a downloaded plugin bundle's raw bytes against the SHA-256 digest declared in the
/// signed `PluginRepoIndex`.
pub fn verify_plugin_bundle_hash(
    bundle_bytes: &[u8],
    expected_sha256_hex: &str,
) -> Result<(), SourceError> {
    let actual = sha256_hex(bundle_bytes);
    if !actual.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
        return Err(SourceError::SignatureInvalid(format!(
            "Plugin SHA-256 mismatch (expected {}, got {actual})",
            expected_sha256_hex.trim()
        )));
    }
    Ok(())
}
