//! Coarse-grained cross-platform FFI facade for MSync.
//!
//! Designed so Android (JNI/UniFFI), iOS (Swift/UniFFI), HarmonyOS NEXT (NAPI C++ / ohos-rs),
//! Desktop (C ABI), and Browser (`msync-wasm`) all invoke the exact same batch operations
//! without per-frame FFI marshalling overhead.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use msync_canon::{
    AnchorCatalogSnapshot, CanonicalTag, CanonicalWork, ChapterNumberNormalizer, ExternalIds,
    MatchDecision, SourceBinding, TagNormalizer, WorkMatcher,
};
use msync_engine::{
    merge::compact_operations, parse_s3_list_objects_keys, parse_webdav_propfind_hrefs,
    S3SigV4Signer, S3SignError, S3SignParams, SyncSnapshotState,
};
use msync_migrate::{
    decode_tachibk, export_works_to_tachibk, import_tachibk, inspect_cbz_bytes,
    pair_download_candidates, read_cbz_entry_bytes, DownloadCandidate, ExportWorkInput,
};
use msync_profile::{
    decrypt_sync_payload, derive_e2e_key, encrypt_sync_payload, wipe_bytes, NsfwPolicy,
    ProfileConfig, ProfileRegistry, DEFAULT_PROFILE_ID,
};
use msync_protocol::{decode_ops_gzip, encode_ops_gzip, SyncOperation, SCHEMA_VERSION};
use msync_sources::{
    build_plugin_request, parse_plugin_response, sha256_hex, verify_plugin_bundle_hash,
    verify_signed_repo_index, HttpResponseData, PluginAction, PluginBundle, SignedPluginRepoIndex,
    SourceError, SourcePluginKind, SourcePluginManifest, PLUGIN_ABI_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FfiError {
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("Hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("Invalid 16-byte salt length")]
    InvalidSaltLength,
    #[error("Invalid or duplicate profileId (use 3-64 ASCII letters, digits, '_' or '-', not 'default')")]
    InvalidProfileId,
    #[error("S3 signing error: {0}")]
    S3Sign(#[from] S3SignError),
    #[error("Protocol error: {0}")]
    Protocol(#[from] msync_protocol::ProtocolError),
    #[error("Migration error: {0}")]
    Migration(#[from] msync_migrate::TachibkMigrationError),
    #[error("Archive error: {0}")]
    Archive(#[from] msync_migrate::ArchiveError),
    #[error("Profile error: {0}")]
    Profile(#[from] msync_profile::ProfileError),
    #[error("Source plugin error: {0}")]
    Source(#[from] SourceError),
}

impl FfiError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Json(_) => "INVALID_JSON",
            Self::Base64(_) => "INVALID_BASE64",
            Self::Hex(_) => "INVALID_HEX",
            Self::InvalidSaltLength => "INVALID_SALT_LENGTH",
            Self::InvalidProfileId => "INVALID_PROFILE_ID",
            Self::S3Sign(_) => "INVALID_S3_DATE",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Migration(_) => "MIGRATION_ERROR",
            Self::Archive(_) => "ARCHIVE_ERROR",
            Self::Profile(_) => "PROFILE_ERROR",
            Self::Source(src) => match src {
                SourceError::UnsupportedAbi(_) => "UNSUPPORTED_ABI",
                SourceError::InvalidManifest(_) => "INVALID_MANIFEST",
                SourceError::SignatureInvalid(_) => "SIGNATURE_INVALID",
                SourceError::PluginNotFound(_) => "PLUGIN_NOT_FOUND",
                SourceError::NsfwBlocked(_) => "NSFW_BLOCKED",
                SourceError::InsecureScheme(_) => "INSECURE_SCHEME",
                SourceError::PrivateIpBlocked(_) => "PRIVATE_IP_BLOCKED",
                SourceError::HostNotAllowed { .. } => "HOST_NOT_ALLOWED",
                SourceError::RateLimited(_) => "RATE_LIMITED",
                SourceError::ChallengeRequired(_) => "CHALLENGE_REQUIRED",
                SourceError::Runtime(_) => "SOURCE_RUNTIME_ERROR",
            },
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FfiEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
}

fn to_envelope_json<T: Serialize>(res: Result<T, FfiError>) -> String {
    let env = match res {
        Ok(data) => FfiEnvelope {
            ok: true,
            data: Some(data),
            error: None,
            error_code: None,
        },
        Err(err) => {
            let code = err.error_code();
            FfiEnvelope {
                ok: false,
                data: None,
                error: Some(err.to_string()),
                error_code: Some(code),
            }
        }
    };
    serde_json::to_string(&env).unwrap_or_else(|_| {
        r#"{"ok":false,"error":"serialization failed","errorCode":"SERIALIZATION_FAILED"}"#
            .to_string()
    })
}

// --- High-level Rust facade (reused by C ABI, UniFFI, ohos-rs, and msync-wasm) ---

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CoreInfoResponse {
    version: &'static str,
    schema_version: u32,
    plugin_abi_version: u32,
    capabilities: &'static [&'static str],
}

pub fn core_info_json() -> String {
    to_envelope_json(Ok(CoreInfoResponse {
        version: env!("CARGO_PKG_VERSION"),
        schema_version: SCHEMA_VERSION,
        plugin_abi_version: PLUGIN_ABI_VERSION,
        capabilities: &[
            "sync_v1_jsonl",
            "sync_v1_array_compat",
            "mse1",
            "mse2",
            "plugin_tier1_json",
            "plugin_tier2_html",
            "plugin_tier3_wasm",
            "plugin_action_filters",
            #[cfg(feature = "aidoku")]
            "aidoku_aix",
            "structured_error_codes",
        ],
    }))
}

pub fn canonicalize_tag_json(raw: &str) -> String {
    to_envelope_json(Ok(TagNormalizer::canonicalize(raw)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecommendTagsRequest {
    catalog: BTreeMap<String, CanonicalTag>,
    query: Option<String>,
    #[serde(default)]
    selected_ids: BTreeSet<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    12
}

pub fn recommend_tags_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: RecommendTagsRequest = serde_json::from_str(request_json)?;
        Ok(TagNormalizer::recommend_tags(
            &req.catalog,
            req.query.as_deref(),
            &req.selected_ids,
            req.limit,
        ))
    })())
}

pub fn parse_chapter_number_json(name: &str, explicit_number: Option<f64>) -> String {
    to_envelope_json(Ok(ChapterNumberNormalizer::parse(name, explicit_number)))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MatchWorkRequest {
    existing: Vec<CanonicalWork>,
    candidate_title: String,
    candidate_author: Option<String>,
    #[serde(default)]
    candidate_ids: ExternalIds,
    candidate_binding: Option<SourceBinding>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MatchWorkResponse {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    work_id: Option<String>,
}

pub fn match_canonical_work_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: MatchWorkRequest = serde_json::from_str(request_json)?;
        let resp = match WorkMatcher::match_candidate(
            &req.existing,
            &req.candidate_title,
            req.candidate_author.as_deref(),
            &req.candidate_ids,
            req.candidate_binding.as_ref(),
        ) {
            MatchDecision::AutoLink { work_id } => MatchWorkResponse {
                decision: "AUTO_LINK",
                work_id: Some(work_id),
            },
            MatchDecision::SuggestMerge { work_id } => MatchWorkResponse {
                decision: "SUGGEST_MERGE",
                work_id: Some(work_id),
            },
            MatchDecision::CreateNew => MatchWorkResponse {
                decision: "CREATE_NEW",
                work_id: None,
            },
        };
        Ok(resp)
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrichCatalogRequest {
    works: Vec<CanonicalWork>,
    catalog: AnchorCatalogSnapshot,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrichCatalogResponse {
    enriched_count: usize,
    works: Vec<CanonicalWork>,
}

pub fn enrich_works_from_catalog_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let mut req: EnrichCatalogRequest = serde_json::from_str(request_json)?;
        let enriched_count = req.catalog.enrich_works(&mut req.works);
        Ok(EnrichCatalogResponse {
            enriched_count,
            works: req.works,
        })
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairDownloadsRequest {
    candidates: Vec<DownloadCandidate>,
    works: Vec<CanonicalWork>,
}

pub fn pair_downloads_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: PairDownloadsRequest = serde_json::from_str(request_json)?;
        Ok(pair_download_candidates(&req.candidates, &req.works))
    })())
}

pub fn encode_sync_ops_gzip_base64(ops_json: &str) -> String {
    to_envelope_json((|| {
        let ops: Vec<SyncOperation> = serde_json::from_str(ops_json)?;
        let gz = encode_ops_gzip(&ops)?;
        Ok(BASE64.encode(gz))
    })())
}

pub fn decode_sync_ops_gzip_base64(gzip_base64: &str) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(gzip_base64.trim())?;
        let ops = decode_ops_gzip(&bytes)?;
        Ok(ops)
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplySyncBatchRequest {
    state: SyncSnapshotState,
    ops: Vec<SyncOperation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplySyncBatchResponse {
    state: SyncSnapshotState,
    applied: usize,
    skipped_stale: usize,
    skipped_tombstoned: usize,
}

pub fn apply_sync_batch_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let mut req: ApplySyncBatchRequest = serde_json::from_str(request_json)?;
        let report = req.state.apply_operations(&req.ops);
        Ok(ApplySyncBatchResponse {
            state: req.state,
            applied: report.applied,
            skipped_stale: report.skipped_stale,
            skipped_tombstoned: report.skipped_tombstoned,
        })
    })())
}

pub fn compact_sync_ops_json(ops_json: &str) -> String {
    to_envelope_json((|| {
        let ops: Vec<SyncOperation> = serde_json::from_str(ops_json)?;
        Ok(compact_operations(&ops))
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct S3SignRequest {
    method: String,
    host: String,
    canonical_uri: String,
    #[serde(default)]
    canonical_query: String,
    region: String,
    access_key: String,
    secret_key: String,
    amz_date: String,
    #[serde(default)]
    payload_base64: String,
}

pub fn sign_s3_request_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: S3SignRequest = serde_json::from_str(request_json)?;
        let payload = if req.payload_base64.is_empty() {
            Vec::new()
        } else {
            BASE64.decode(req.payload_base64.trim())?
        };
        let headers = S3SigV4Signer::try_sign_headers(&S3SignParams {
            method: &req.method,
            host: &req.host,
            canonical_uri: &req.canonical_uri,
            canonical_query: &req.canonical_query,
            region: &req.region,
            access_key: &req.access_key,
            secret_key: &req.secret_key,
            amz_date: &req.amz_date,
            payload: &payload,
        })?;
        Ok(headers)
    })())
}

pub fn parse_webdav_hrefs_json(xml: &str) -> String {
    to_envelope_json(Ok(parse_webdav_propfind_hrefs(xml)))
}

pub fn parse_s3_list_objects_keys_json(xml: &str) -> String {
    to_envelope_json(Ok(parse_s3_list_objects_keys(xml)))
}

pub fn export_tachibk_base64_json(works_json: &str, now_ms: i64) -> String {
    to_envelope_json((|| {
        let works: Vec<ExportWorkInput> = serde_json::from_str(works_json)?;
        let bytes = export_works_to_tachibk(&works, now_ms)?;
        Ok(BASE64.encode(bytes))
    })())
}

pub fn inspect_cbz_base64_json(cbz_base64: &str) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(cbz_base64.trim())?;
        let info = inspect_cbz_bytes(&bytes)?;
        Ok(info)
    })())
}

pub fn read_cbz_entry_base64_json(cbz_base64: &str, entry_name: &str) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(cbz_base64.trim())?;
        let data = read_cbz_entry_bytes(&bytes, entry_name)?;
        Ok(BASE64.encode(data))
    })())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TachibkImportSummary {
    works: Vec<CanonicalWork>,
    sync_ops: Vec<SyncOperation>,
    imported_manga_count: usize,
    imported_category_count: usize,
    imported_chapter_progress_count: usize,
    imported_history_count: usize,
}

pub fn import_tachibk_bytes_json(raw: &[u8], device_id: &str, now_ms: i64) -> String {
    to_envelope_json((|| {
        let backup = decode_tachibk(raw)?;
        let res = import_tachibk(&backup, device_id, now_ms);
        Ok(TachibkImportSummary {
            works: res.works,
            sync_ops: res.sync_ops,
            imported_manga_count: res.imported_manga_count,
            imported_category_count: res.imported_category_count,
            imported_chapter_progress_count: res.imported_chapter_progress_count,
            imported_history_count: res.imported_history_count,
        })
    })())
}

pub fn import_tachibk_base64_json(tachibk_base64: &str, device_id: &str, now_ms: i64) -> String {
    match BASE64.decode(tachibk_base64.trim()) {
        Ok(raw) => import_tachibk_bytes_json(&raw, device_id, now_ms),
        Err(err) => to_envelope_json::<TachibkImportSummary>(Err(FfiError::Base64(err))),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddProfileRequest {
    registry: ProfileRegistry,
    display_name: String,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    is_hidden: bool,
    #[serde(default)]
    allow_nsfw: bool,
    #[serde(default)]
    flag_secure: bool,
    #[serde(default)]
    e2e_encrypted_sync: bool,
    #[serde(default)]
    auto_lock_seconds: u32,
    pin: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AddProfileResponse {
    profile_id: String,
    registry: ProfileRegistry,
}

fn validate_custom_profile_id(raw: &str, registry: &ProfileRegistry) -> Result<String, FfiError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 64
        || trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE_ID)
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || registry.profiles.iter().any(|p| p.profile_id == trimmed)
    {
        return Err(FfiError::InvalidProfileId);
    }
    Ok(trimmed.to_string())
}

pub fn add_profile_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let mut req: AddProfileRequest = serde_json::from_str(request_json)?;
        let mut profile = ProfileConfig::new_custom(req.display_name);
        if let Some(ref custom_id) = req.profile_id {
            if !custom_id.trim().is_empty() {
                profile.profile_id = validate_custom_profile_id(custom_id, &req.registry)?;
            }
        }
        profile.is_hidden = req.is_hidden;
        profile.nsfw_policy = if req.allow_nsfw {
            NsfwPolicy::Allow
        } else {
            NsfwPolicy::Block
        };
        profile.flag_secure = req.flag_secure;
        profile.e2e_encrypted_sync = req.e2e_encrypted_sync;
        profile.auto_lock_seconds = req.auto_lock_seconds;
        if let Some(ref pin) = req.pin {
            profile.set_pin(pin)?;
        }
        let profile_id = req.registry.add_profile(profile);
        Ok(AddProfileResponse {
            profile_id,
            registry: req.registry,
        })
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnlockProfileRequest {
    registry: ProfileRegistry,
    pin: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UnlockProfileResponse {
    unlocked: bool,
    active_profile_id: String,
    sync_devices_prefix: String,
    registry: ProfileRegistry,
}

pub fn unlock_profile_by_pin_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let mut req: UnlockProfileRequest = serde_json::from_str(request_json)?;
        let unlocked = req.registry.unlock_by_pin(&req.pin).is_some();
        let active = req.registry.active_profile().clone();
        Ok(UnlockProfileResponse {
            unlocked,
            active_profile_id: active.profile_id.clone(),
            sync_devices_prefix: active.sync_devices_prefix(),
            registry: req.registry,
        })
    })())
}

pub fn encrypt_e2e_payload_base64(secret: &str, salt_hex: &str, plaintext_base64: &str) -> String {
    to_envelope_json((|| {
        let salt_vec = hex::decode(salt_hex.trim())?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| FfiError::InvalidSaltLength)?;
        let mut key = derive_e2e_key(secret, &salt)?;
        let plaintext = BASE64.decode(plaintext_base64.trim())?;
        let encrypted = encrypt_sync_payload(&key, &plaintext);
        wipe_bytes(&mut key);
        Ok(BASE64.encode(encrypted?))
    })())
}

pub fn encrypt_e2e_mse2_base64(secret: &str, plaintext_base64: &str) -> String {
    to_envelope_json((|| {
        let plaintext = BASE64.decode(plaintext_base64.trim())?;
        let encrypted = msync_profile::encrypt_sync_payload_mse2(secret, &plaintext)?;
        Ok(BASE64.encode(encrypted))
    })())
}

pub fn decrypt_e2e_payload_base64(secret: &str, salt_hex: &str, envelope_base64: &str) -> String {
    to_envelope_json((|| {
        let envelope = BASE64.decode(envelope_base64.trim())?;
        let decrypted = if envelope.starts_with(b"MSE2") {
            msync_profile::decrypt_sync_payload_mse2(secret, &envelope)?
        } else {
            let salt_vec = hex::decode(salt_hex.trim())?;
            let salt: [u8; 16] = salt_vec
                .try_into()
                .map_err(|_| FfiError::InvalidSaltLength)?;
            let mut key = derive_e2e_key(secret, &salt)?;
            let res = decrypt_sync_payload(&key, &envelope);
            wipe_bytes(&mut key);
            res?
        };
        Ok(BASE64.encode(decrypted))
    })())
}

// --- Portable non-APK source plugins (BYOR signed repo + sans-I/O JSON/HTML execution) ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifySourceRepoIndexRequest {
    signed_index: SignedPluginRepoIndex,
    #[serde(default)]
    expected_signing_key_hex: Option<String>,
    repo_allowed_hosts: Vec<String>,
    #[serde(default)]
    allow_nsfw: bool,
}

pub fn verify_source_repo_index_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: VerifySourceRepoIndexRequest = serde_json::from_str(request_json)?;
        let policy = if req.allow_nsfw {
            NsfwPolicy::Allow
        } else {
            NsfwPolicy::Block
        };
        let verified = verify_signed_repo_index(
            &req.signed_index,
            req.expected_signing_key_hex.as_deref(),
            &req.repo_allowed_hosts,
            policy,
        )?;
        Ok(verified)
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifySourcePluginBundleRequest {
    bundle_json: String,
    #[serde(default)]
    expected_sha256_hex: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifySourcePluginBundleResponse {
    manifest: SourcePluginManifest,
    sha256_hex: String,
    kind: SourcePluginKind,
    bundle: PluginBundle,
}

pub fn verify_source_plugin_bundle_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: VerifySourcePluginBundleRequest = serde_json::from_str(request_json)?;
        if let Some(ref expected) = req.expected_sha256_hex {
            if !expected.trim().is_empty() {
                verify_plugin_bundle_hash(req.bundle_json.as_bytes(), expected)?;
            }
        }
        let digest = sha256_hex(req.bundle_json.as_bytes());
        let bundle: PluginBundle = serde_json::from_str(&req.bundle_json)?;
        bundle.validate()?;
        let kind = match &bundle {
            PluginBundle::DeclarativeJson(_) => SourcePluginKind::DeclarativeJson,
            PluginBundle::DeclarativeHtml(_) => SourcePluginKind::DeclarativeHtml,
            PluginBundle::WasmSandbox(_) => SourcePluginKind::WasmSandbox,
        };
        let manifest = bundle.manifest().clone();
        Ok(VerifySourcePluginBundleResponse {
            manifest,
            sha256_hex: digest,
            kind,
            bundle,
        })
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuildSourcePluginRequestInput {
    bundle: PluginBundle,
    #[serde(default)]
    allow_nsfw: bool,
    action: PluginAction,
}

pub fn build_source_plugin_request_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: BuildSourcePluginRequestInput = serde_json::from_str(request_json)?;
        let policy = if req.allow_nsfw {
            NsfwPolicy::Allow
        } else {
            NsfwPolicy::Block
        };
        let spec = build_plugin_request(&req.bundle, policy, &req.action)?;
        Ok(spec)
    })())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParseSourcePluginResponseInput {
    bundle: PluginBundle,
    action: PluginAction,
    request_url: String,
    status: u16,
    body: String,
}

pub fn parse_source_plugin_response_json(request_json: &str) -> String {
    to_envelope_json((|| {
        let req: ParseSourcePluginResponseInput = serde_json::from_str(request_json)?;
        let parsed = parse_plugin_response(
            &req.bundle,
            &req.action,
            &req.request_url,
            &HttpResponseData {
                status: req.status,
                body: req.body,
            },
        )?;
        Ok(parsed)
    })())
}

// --- Aidoku .aix WebAssembly source runtime ---

#[cfg(feature = "aidoku")]
pub fn parse_aidoku_repo_index_json(index_json: &str, index_url: &str, allow_nsfw: bool) -> String {
    to_envelope_json((|| {
        let summary = msync_sources::parse_aidoku_source_list(index_json, index_url, allow_nsfw)?;
        Ok(summary)
    })())
}

#[cfg(feature = "aidoku")]
pub fn inspect_aidoku_aix_base64_json(aix_base64: &str) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(aix_base64.trim())?;
        let info = msync_sources::inspect_aidoku_aix(&bytes)?;
        Ok(info)
    })())
}

#[cfg(feature = "aidoku")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AidokuSearchRequestInput {
    query: Option<String>,
    #[serde(default = "default_page_one")]
    page: u32,
    listing_id: Option<String>,
    #[serde(default)]
    allow_nsfw: bool,
    defaults: Option<std::collections::HashMap<String, serde_json::Value>>,
}

#[cfg(feature = "aidoku")]
fn default_page_one() -> u32 {
    1
}

#[cfg(feature = "aidoku")]
pub fn aidoku_search_json(
    aix_base64: &str,
    request_json: &str,
    http: &dyn msync_sources::AidokuHttpClient,
) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(aix_base64.trim())?;
        let req: AidokuSearchRequestInput = serde_json::from_str(request_json)?;
        let page = msync_sources::aidoku_search(
            &bytes,
            req.query.as_deref(),
            req.page,
            req.listing_id.as_deref(),
            req.allow_nsfw,
            req.defaults.as_ref(),
            http,
        )?;
        Ok(page)
    })())
}

#[cfg(feature = "aidoku")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AidokuMangaUpdateRequestInput {
    manga_key: String,
    #[serde(default = "default_true")]
    needs_details: bool,
    #[serde(default = "default_true")]
    needs_chapters: bool,
    #[serde(default)]
    allow_nsfw: bool,
    defaults: Option<std::collections::HashMap<String, serde_json::Value>>,
}

#[cfg(feature = "aidoku")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "aidoku")]
pub fn aidoku_manga_update_json(
    aix_base64: &str,
    request_json: &str,
    http: &dyn msync_sources::AidokuHttpClient,
) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(aix_base64.trim())?;
        let req: AidokuMangaUpdateRequestInput = serde_json::from_str(request_json)?;
        let update = msync_sources::aidoku_manga_update(
            &bytes,
            &req.manga_key,
            req.needs_details,
            req.needs_chapters,
            req.allow_nsfw,
            req.defaults.as_ref(),
            http,
        )?;
        Ok(update)
    })())
}

#[cfg(feature = "aidoku")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AidokuPageListRequestInput {
    manga_key: String,
    chapter_key: String,
    #[serde(default)]
    allow_nsfw: bool,
    defaults: Option<std::collections::HashMap<String, serde_json::Value>>,
}

#[cfg(feature = "aidoku")]
pub fn aidoku_page_list_json(
    aix_base64: &str,
    request_json: &str,
    http: &dyn msync_sources::AidokuHttpClient,
) -> String {
    to_envelope_json((|| {
        let bytes = BASE64.decode(aix_base64.trim())?;
        let req: AidokuPageListRequestInput = serde_json::from_str(request_json)?;
        let pages = msync_sources::aidoku_page_list(
            &bytes,
            &req.manga_key,
            &req.chapter_key,
            req.allow_nsfw,
            req.defaults.as_ref(),
            http,
        )?;
        Ok(pages)
    })())
}

// --- C ABI exports for HarmonyOS NEXT (NAPI C++), iOS Swift, Android JNA/JNI, & Desktop ---

fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller passes a valid NUL-terminated UTF-8 C string.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"interior nul"}"#).unwrap())
        .into_raw()
}

fn ffi_catch<F: FnOnce() -> String + std::panic::UnwindSafe>(f: F) -> *mut c_char {
    match std::panic::catch_unwind(f) {
        Ok(json) => into_c_string(json),
        Err(_) => into_c_string(
            r#"{"ok":false,"error":"internal panic","errorCode":"INTERNAL_PANIC"}"#.into(),
        ),
    }
}

/// Frees a string previously returned by any `msync_*` C ABI function.
///
/// # Safety
/// `ptr` must be null or a pointer returned by a `msync_*` function in this library and freed once.
#[no_mangle]
pub unsafe extern "C" fn msync_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[no_mangle]
pub extern "C" fn msync_core_info() -> *mut c_char {
    ffi_catch(core_info_json)
}

#[no_mangle]
pub extern "C" fn msync_canonicalize_tag(raw: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(raw) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| canonicalize_tag_json(input))
}

#[no_mangle]
pub extern "C" fn msync_recommend_tags(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| recommend_tags_json(input))
}

#[no_mangle]
pub extern "C" fn msync_apply_sync_batch(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| apply_sync_batch_json(input))
}

#[no_mangle]
pub extern "C" fn msync_compact_sync_ops(ops_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(ops_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| compact_sync_ops_json(input))
}

#[no_mangle]
pub extern "C" fn msync_import_tachibk_base64(
    tachibk_base64: *const c_char,
    device_id: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let (Some(b64), Some(dev)) = (cstr_to_str(tachibk_base64), cstr_to_str(device_id)) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| import_tachibk_base64_json(b64, dev, now_ms))
}

#[no_mangle]
pub extern "C" fn msync_add_profile(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| add_profile_json(input))
}

#[no_mangle]
pub extern "C" fn msync_unlock_profile_by_pin(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| unlock_profile_by_pin_json(input))
}

#[no_mangle]
pub extern "C" fn msync_sign_s3_request(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| sign_s3_request_json(input))
}

#[no_mangle]
pub extern "C" fn msync_encode_sync_ops_gzip_base64(ops_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(ops_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| encode_sync_ops_gzip_base64(input))
}

#[no_mangle]
pub extern "C" fn msync_decode_sync_ops_gzip_base64(gzip_base64: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(gzip_base64) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| decode_sync_ops_gzip_base64(input))
}

#[no_mangle]
pub extern "C" fn msync_parse_webdav_hrefs(xml: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(xml) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| parse_webdav_hrefs_json(input))
}

#[no_mangle]
pub extern "C" fn msync_parse_s3_list_objects_keys(xml: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(xml) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| parse_s3_list_objects_keys_json(input))
}

#[no_mangle]
pub extern "C" fn msync_export_tachibk_base64(
    works_json: *const c_char,
    now_ms: i64,
) -> *mut c_char {
    let Some(input) = cstr_to_str(works_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| export_tachibk_base64_json(input, now_ms))
}

#[no_mangle]
pub extern "C" fn msync_inspect_cbz_base64(cbz_base64: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(cbz_base64) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| inspect_cbz_base64_json(input))
}

#[no_mangle]
pub extern "C" fn msync_read_cbz_entry_base64(
    cbz_base64: *const c_char,
    entry_name: *const c_char,
) -> *mut c_char {
    let (Some(b64), Some(entry)) = (cstr_to_str(cbz_base64), cstr_to_str(entry_name)) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| read_cbz_entry_base64_json(b64, entry))
}

#[no_mangle]
pub extern "C" fn msync_encrypt_e2e_mse2_base64(
    secret: *const c_char,
    plaintext_base64: *const c_char,
) -> *mut c_char {
    let (Some(sec), Some(plain)) = (cstr_to_str(secret), cstr_to_str(plaintext_base64)) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| encrypt_e2e_mse2_base64(sec, plain))
}

#[no_mangle]
pub extern "C" fn msync_encrypt_e2e_payload_base64(
    secret: *const c_char,
    salt_hex: *const c_char,
    plaintext_base64: *const c_char,
) -> *mut c_char {
    let (Some(sec), Some(salt), Some(plain)) = (
        cstr_to_str(secret),
        cstr_to_str(salt_hex),
        cstr_to_str(plaintext_base64),
    ) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| encrypt_e2e_payload_base64(sec, salt, plain))
}

#[no_mangle]
pub extern "C" fn msync_decrypt_e2e_payload_base64(
    secret: *const c_char,
    salt_hex: *const c_char,
    envelope_base64: *const c_char,
) -> *mut c_char {
    let (Some(sec), Some(salt), Some(env)) = (
        cstr_to_str(secret),
        cstr_to_str(salt_hex),
        cstr_to_str(envelope_base64),
    ) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| decrypt_e2e_payload_base64(sec, salt, env))
}

#[no_mangle]
pub extern "C" fn msync_parse_chapter_number(
    name: *const c_char,
    has_explicit: i32,
    explicit_number: f64,
) -> *mut c_char {
    let Some(input) = cstr_to_str(name) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    let explicit = if has_explicit != 0 {
        Some(explicit_number)
    } else {
        None
    };
    ffi_catch(|| parse_chapter_number_json(input, explicit))
}

#[no_mangle]
pub extern "C" fn msync_match_canonical_work(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| match_canonical_work_json(input))
}

#[no_mangle]
pub extern "C" fn msync_enrich_works_from_catalog(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| enrich_works_from_catalog_json(input))
}

#[no_mangle]
pub extern "C" fn msync_pair_downloads(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| pair_downloads_json(input))
}

#[no_mangle]
pub extern "C" fn msync_verify_source_repo_index(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| verify_source_repo_index_json(input))
}

#[no_mangle]
pub extern "C" fn msync_verify_source_plugin_bundle(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| verify_source_plugin_bundle_json(input))
}

#[no_mangle]
pub extern "C" fn msync_build_source_plugin_request(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| build_source_plugin_request_json(input))
}

#[no_mangle]
pub extern "C" fn msync_parse_source_plugin_response(request_json: *const c_char) -> *mut c_char {
    let Some(input) = cstr_to_str(request_json) else {
        return into_c_string(
            r#"{"ok":false,"error":"null input","errorCode":"NULL_INPUT"}"#.into(),
        );
    };
    ffi_catch(|| parse_source_plugin_response_json(input))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_tag_canonicalization_and_null_safety() {
        let null_ptr = msync_canonicalize_tag(std::ptr::null());
        let null_str = unsafe { CStr::from_ptr(null_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { msync_free_string(null_ptr) };
        assert!(null_str.contains(r#""ok":false"#));

        let input = CString::new("Fiksi Ilmiah (42)").unwrap();
        let out_ptr = msync_canonicalize_tag(input.as_ptr());
        let out_str = unsafe { CStr::from_ptr(out_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { msync_free_string(out_ptr) };
        assert!(out_str.contains(r#""ok":true"#));
        assert!(out_str.contains(r#""id":"sci-fi""#));
    }

    #[test]
    fn profile_and_e2e_round_trip_through_ffi_facade() {
        let reg = ProfileRegistry::default();
        let add_req = serde_json::json!({
            "registry": reg,
            "displayName": "Private Vault",
            "profileId": "prof_android_pair_01",
            "isHidden": true,
            "allowNsfw": true,
            "flagSecure": true,
            "e2eEncryptedSync": true,
            "autoLockSeconds": 30,
            "pin": "558899"
        })
        .to_string();
        let add_resp: serde_json::Value =
            serde_json::from_str(&add_profile_json(&add_req)).unwrap();
        assert_eq!(add_resp["ok"], true);
        assert_eq!(add_resp["data"]["profileId"], "prof_android_pair_01");
        let new_reg = &add_resp["data"]["registry"];

        // Duplicate custom profileId must be rejected
        let dup_req = serde_json::json!({
            "registry": new_reg,
            "displayName": "Dup Vault",
            "profileId": "prof_android_pair_01"
        })
        .to_string();
        let dup_resp: serde_json::Value =
            serde_json::from_str(&add_profile_json(&dup_req)).unwrap();
        assert_eq!(dup_resp["ok"], false);

        let unlock_req = serde_json::json!({
            "registry": new_reg,
            "pin": "558899"
        })
        .to_string();
        let unlock_resp: serde_json::Value =
            serde_json::from_str(&unlock_profile_by_pin_json(&unlock_req)).unwrap();
        assert_eq!(unlock_resp["ok"], true);
        assert_eq!(unlock_resp["data"]["unlocked"], true);
        assert_eq!(
            unlock_resp["data"]["syncDevicesPrefix"],
            "profiles/prof_android_pair_01/devices"
        );

        let salt_hex = "0102030405060708090a0b0c0d0e0f10";
        let plain_b64 = BASE64.encode(b"secret-sync-ops");
        let enc: serde_json::Value =
            serde_json::from_str(&encrypt_e2e_payload_base64("558899", salt_hex, &plain_b64))
                .unwrap();
        assert_eq!(enc["ok"], true);
        let dec: serde_json::Value = serde_json::from_str(&decrypt_e2e_payload_base64(
            "558899",
            salt_hex,
            enc["data"].as_str().unwrap(),
        ))
        .unwrap();
        assert_eq!(dec["ok"], true);
        assert_eq!(dec["data"].as_str().unwrap(), plain_b64);

        // C ABI MSE2 round-trip
        let c_sec = CString::new("vault-secret").unwrap();
        let c_plain = CString::new(plain_b64.clone()).unwrap();
        let c_empty = CString::new("").unwrap();
        let enc_ptr = msync_encrypt_e2e_mse2_base64(c_sec.as_ptr(), c_plain.as_ptr());
        let enc_json = unsafe { CStr::from_ptr(enc_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { msync_free_string(enc_ptr) };
        let enc_val: serde_json::Value = serde_json::from_str(&enc_json).unwrap();
        assert_eq!(enc_val["ok"], true);

        let c_env = CString::new(enc_val["data"].as_str().unwrap()).unwrap();
        let dec_ptr =
            msync_decrypt_e2e_payload_base64(c_sec.as_ptr(), c_empty.as_ptr(), c_env.as_ptr());
        let dec_json = unsafe { CStr::from_ptr(dec_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { msync_free_string(dec_ptr) };
        let dec_val: serde_json::Value = serde_json::from_str(&dec_json).unwrap();
        assert_eq!(dec_val["ok"], true);
        assert_eq!(dec_val["data"].as_str().unwrap(), plain_b64);
    }

    #[test]
    fn source_plugin_signed_repo_and_html_sans_io_round_trip_via_ffi() {
        use msync_sources::{
            sign_repo_index, DeclarativeHtmlPluginConfig, HtmlChapterSelectors, HtmlPageSelectors,
            HtmlSearchSelectors, PluginRepoEntry, PluginRepoIndex, REPO_SCHEMA_VERSION,
        };

        let bundle = PluginBundle::DeclarativeHtml(Box::new(DeclarativeHtmlPluginConfig {
            manifest: SourcePluginManifest {
                plugin_id: "demo-html-en".into(),
                name: "Demo HTML".into(),
                lang: "en".into(),
                version: "1.0.0".into(),
                abi_version: 1,
                is_nsfw: false,
                allowed_hosts: vec!["demo.example.org".into()],
                max_requests_per_minute: 30,
            },
            base_url: "https://demo.example.org".into(),
            search_url_template: "https://demo.example.org/search?q={query}&p={page}".into(),
            popular_url_template: None,
            latest_url_template: None,
            chapters_url_template: Some("https://demo.example.org/series/{mangaId}".into()),
            chapters_method: None,
            chapters_suffix: None,
            pages_url_template: Some("https://demo.example.org/read/{chapterId}".into()),
            search: HtmlSearchSelectors {
                item: ".card".into(),
                title: ".title".into(),
                url: "a".into(),
                author: None,
                cover: Some("img".into()),
                cover_attr: None,
                tags: Some(".tag".into()),
                next_page: None,
            },
            chapters: HtmlChapterSelectors {
                item: ".ch".into(),
                name: "a".into(),
                url: "a".into(),
                scanlator: None,
            },
            pages: HtmlPageSelectors {
                image: ".reader img".into(),
                image_attr: None,
                script_json_extractor: None,
            },
            headers: BTreeMap::new(),
        }));
        let bundle_json = serde_json::to_string(&bundle).unwrap();
        let digest = sha256_hex(bundle_json.as_bytes());

        // Verify bundle hash via FFI
        let verify_bundle_req = serde_json::json!({
            "bundleJson": bundle_json,
            "expectedSha256Hex": digest,
        })
        .to_string();
        let verified_bundle: serde_json::Value =
            serde_json::from_str(&verify_source_plugin_bundle_json(&verify_bundle_req)).unwrap();
        assert_eq!(verified_bundle["ok"], true);
        assert_eq!(verified_bundle["data"]["kind"], "declarative_html");

        // Tampered hash must fail
        let bad_bundle_req = serde_json::json!({
            "bundleJson": bundle_json,
            "expectedSha256Hex": "0".repeat(64),
        })
        .to_string();
        let bad_bundle: serde_json::Value =
            serde_json::from_str(&verify_source_plugin_bundle_json(&bad_bundle_req)).unwrap();
        assert_eq!(bad_bundle["ok"], false);

        // Sign repo index with deterministic test seed
        let seed = [42u8; 32];
        let pub_hex = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .as_bytes(),
        );
        let repo_index = PluginRepoIndex {
            schema_version: REPO_SCHEMA_VERSION,
            repo_id: "community-demo".into(),
            name: "Community Demo Repo".into(),
            website: Some("https://repo.example.org".into()),
            signing_key_hex: pub_hex.clone(),
            updated_at_ms: 1_700_000_000_000,
            plugins: vec![PluginRepoEntry {
                manifest: bundle.manifest().clone(),
                kind: SourcePluginKind::DeclarativeHtml,
                plugin_url: "https://repo.example.org/plugins/demo-html-en.msync-src.json".into(),
                sha256_hex: digest,
            }],
        };
        let signed = sign_repo_index(&repo_index, &seed).unwrap();
        let verify_repo_req = serde_json::json!({
            "signedIndex": signed,
            "expectedSigningKeyHex": pub_hex,
            "repoAllowedHosts": ["repo.example.org"],
            "allowNsfw": false
        })
        .to_string();
        let verified_repo: serde_json::Value =
            serde_json::from_str(&verify_source_repo_index_json(&verify_repo_req)).unwrap();
        assert_eq!(verified_repo["ok"], true);
        assert_eq!(
            verified_repo["data"]["plugins"].as_array().unwrap().len(),
            1
        );

        // Sans-I/O request + response via FFI
        let build_req = serde_json::json!({
            "bundle": bundle,
            "allowNsfw": false,
            "action": { "action": "search", "query": "frieren", "page": 1 }
        })
        .to_string();
        let built: serde_json::Value =
            serde_json::from_str(&build_source_plugin_request_json(&build_req)).unwrap();
        assert_eq!(built["ok"], true);
        let req_url = built["data"]["url"].as_str().unwrap().to_string();
        assert_eq!(req_url, "https://demo.example.org/search?q=frieren&p=1");

        let html = r#"<div class="card"><a href="/series/frieren"><span class="title">Frieren</span></a><img data-src="/cov.jpg"/><span class="tag">Fantasi</span></div>"#;
        let parse_req = serde_json::json!({
            "bundle": bundle,
            "action": { "action": "search", "query": "frieren", "page": 1 },
            "requestUrl": req_url,
            "status": 200,
            "body": html
        })
        .to_string();
        let parsed: serde_json::Value =
            serde_json::from_str(&parse_source_plugin_response_json(&parse_req)).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["page"]["items"][0]["title"], "Frieren");
        assert_eq!(
            parsed["data"]["page"]["items"][0]["canonicalTags"][0],
            "fantasy"
        );
    }

    #[test]
    fn core_info_and_structured_error_codes_and_panic_safety() {
        let info: serde_json::Value = serde_json::from_str(&core_info_json()).unwrap();
        assert_eq!(info["ok"], true);
        assert_eq!(info["data"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(info["data"]["schemaVersion"], 1);
        assert_eq!(info["data"]["pluginAbiVersion"], 1);

        // Malformed S3 amzDate returns structured errorCode instead of panicking
        let bad_s3 = sign_s3_request_json(
            r#"{"method":"GET","host":"s3.example","canonicalUri":"/","region":"auto","accessKey":"k","secretKey":"s","amzDate":"bad"}"#,
        );
        let bad_s3_val: serde_json::Value = serde_json::from_str(&bad_s3).unwrap();
        assert_eq!(bad_s3_val["ok"], false);
        assert_eq!(bad_s3_val["errorCode"], "INVALID_S3_DATE");

        // Empty ProfileRegistry must not panic
        let empty_unlock = unlock_profile_by_pin_json(
            r#"{"registry":{"profiles":[],"activeProfileId":"default"},"pin":"1234"}"#,
        );
        let empty_val: serde_json::Value = serde_json::from_str(&empty_unlock).unwrap();
        assert_eq!(empty_val["ok"], true);
        assert_eq!(empty_val["data"]["unlocked"], false);
        assert_eq!(empty_val["data"]["activeProfileId"], "default");
    }
}
