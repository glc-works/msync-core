//! Typed UniFFI bindings for Android (Kotlin) and iOS (Swift) wrapping `msync-ffi`.
//!
//! All calls are coarse-grained batch operations returning JSON envelopes consistent with
//! `msync-wasm` and HarmonyOS NEXT `libmsync_napi.so`.

uniffi::setup_scaffolding!();

#[uniffi::export]
pub fn core_info() -> String {
    msync_ffi::core_info_json()
}

#[uniffi::export]
pub fn canonicalize_tag(raw: String) -> String {
    msync_ffi::canonicalize_tag_json(&raw)
}

#[uniffi::export]
pub fn recommend_tags(request_json: String) -> String {
    msync_ffi::recommend_tags_json(&request_json)
}

#[uniffi::export]
pub fn parse_chapter_number(name: String, explicit_number: Option<f64>) -> String {
    msync_ffi::parse_chapter_number_json(&name, explicit_number)
}

#[uniffi::export]
pub fn match_canonical_work(request_json: String) -> String {
    msync_ffi::match_canonical_work_json(&request_json)
}

#[uniffi::export]
pub fn enrich_works_from_catalog(request_json: String) -> String {
    msync_ffi::enrich_works_from_catalog_json(&request_json)
}

#[uniffi::export]
pub fn apply_sync_batch(request_json: String) -> String {
    msync_ffi::apply_sync_batch_json(&request_json)
}

#[uniffi::export]
pub fn compact_sync_ops(ops_json: String) -> String {
    msync_ffi::compact_sync_ops_json(&ops_json)
}

#[uniffi::export]
pub fn encode_sync_ops_gzip_base64(ops_json: String) -> String {
    msync_ffi::encode_sync_ops_gzip_base64(&ops_json)
}

#[uniffi::export]
pub fn decode_sync_ops_gzip_base64(gzip_base64: String) -> String {
    msync_ffi::decode_sync_ops_gzip_base64(&gzip_base64)
}

#[uniffi::export]
pub fn sign_s3_request(request_json: String) -> String {
    msync_ffi::sign_s3_request_json(&request_json)
}

#[uniffi::export]
pub fn parse_webdav_hrefs(xml: String) -> String {
    msync_ffi::parse_webdav_hrefs_json(&xml)
}

#[uniffi::export]
pub fn parse_s3_list_objects_keys(xml: String) -> String {
    msync_ffi::parse_s3_list_objects_keys_json(&xml)
}

#[uniffi::export]
pub fn import_tachibk_base64(tachibk_base64: String, device_id: String, now_ms: i64) -> String {
    msync_ffi::import_tachibk_base64_json(&tachibk_base64, &device_id, now_ms)
}

#[uniffi::export]
pub fn export_tachibk_base64(works_json: String, now_ms: i64) -> String {
    msync_ffi::export_tachibk_base64_json(&works_json, now_ms)
}

#[uniffi::export]
pub fn inspect_cbz_base64(cbz_base64: String) -> String {
    msync_ffi::inspect_cbz_base64_json(&cbz_base64)
}

#[uniffi::export]
pub fn read_cbz_entry_base64(cbz_base64: String, entry_name: String) -> String {
    msync_ffi::read_cbz_entry_base64_json(&cbz_base64, &entry_name)
}

#[uniffi::export]
pub fn pair_downloads(request_json: String) -> String {
    msync_ffi::pair_downloads_json(&request_json)
}

#[uniffi::export]
pub fn add_profile(request_json: String) -> String {
    msync_ffi::add_profile_json(&request_json)
}

#[uniffi::export]
pub fn unlock_profile_by_pin(request_json: String) -> String {
    msync_ffi::unlock_profile_by_pin_json(&request_json)
}

#[uniffi::export]
pub fn encrypt_e2e_mse2_base64(secret: String, plaintext_base64: String) -> String {
    msync_ffi::encrypt_e2e_mse2_base64(&secret, &plaintext_base64)
}

#[uniffi::export]
pub fn encrypt_e2e_payload_base64(
    secret: String,
    salt_hex: String,
    plaintext_base64: String,
) -> String {
    msync_ffi::encrypt_e2e_payload_base64(&secret, &salt_hex, &plaintext_base64)
}

#[uniffi::export]
pub fn decrypt_e2e_payload_base64(
    secret: String,
    salt_hex: String,
    envelope_base64: String,
) -> String {
    msync_ffi::decrypt_e2e_payload_base64(&secret, &salt_hex, &envelope_base64)
}

#[uniffi::export]
pub fn verify_source_repo_index(request_json: String) -> String {
    msync_ffi::verify_source_repo_index_json(&request_json)
}

#[uniffi::export]
pub fn verify_source_plugin_bundle(request_json: String) -> String {
    msync_ffi::verify_source_plugin_bundle_json(&request_json)
}

#[uniffi::export]
pub fn build_source_plugin_request(request_json: String) -> String {
    msync_ffi::build_source_plugin_request_json(&request_json)
}

#[uniffi::export]
pub fn parse_source_plugin_response(request_json: String) -> String {
    msync_ffi::parse_source_plugin_response_json(&request_json)
}

#[uniffi::export(callback_interface)]
pub trait AidokuHttpBridge: Send + Sync {
    /// Executes an outbound HTTPS request serialized as JSON `AidokuHttpRequest` and returns
    /// JSON `{"ok":true,"data":{status,finalUrl,headers,bodyBase64}}` or `{"ok":false,"error":"..."}`.
    fn execute(&self, request_json: String) -> String;
}

#[derive(serde::Deserialize)]
struct BridgeHttpEnvelope {
    ok: bool,
    data: Option<msync_sources::AidokuHttpResponse>,
    error: Option<String>,
}

struct UniffiAidokuHttp(Box<dyn AidokuHttpBridge>);

impl msync_sources::AidokuHttpClient for UniffiAidokuHttp {
    fn execute(
        &self,
        req: &msync_sources::AidokuHttpRequest,
    ) -> Result<msync_sources::AidokuHttpResponse, String> {
        let req_json = serde_json::to_string(req).map_err(|e| e.to_string())?;
        let raw = self.0.execute(req_json);
        let env: BridgeHttpEnvelope =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid HTTP bridge response: {e}"))?;
        if env.ok {
            env.data
                .ok_or_else(|| "Missing data in HTTP bridge response".to_string())
        } else {
            Err(env.error.unwrap_or_else(|| "HTTP bridge error".to_string()))
        }
    }
}

#[uniffi::export]
pub fn parse_aidoku_repo_index(index_json: String, index_url: String, allow_nsfw: bool) -> String {
    msync_ffi::parse_aidoku_repo_index_json(&index_json, &index_url, allow_nsfw)
}

#[uniffi::export]
pub fn inspect_aidoku_aix_base64(aix_base64: String) -> String {
    msync_ffi::inspect_aidoku_aix_base64_json(&aix_base64)
}

#[uniffi::export]
pub fn aidoku_search(
    aix_base64: String,
    request_json: String,
    http: Box<dyn AidokuHttpBridge>,
) -> String {
    let adapter = UniffiAidokuHttp(http);
    msync_ffi::aidoku_search_json(&aix_base64, &request_json, &adapter)
}

#[uniffi::export]
pub fn aidoku_manga_update(
    aix_base64: String,
    request_json: String,
    http: Box<dyn AidokuHttpBridge>,
) -> String {
    let adapter = UniffiAidokuHttp(http);
    msync_ffi::aidoku_manga_update_json(&aix_base64, &request_json, &adapter)
}

#[uniffi::export]
pub fn aidoku_page_list(
    aix_base64: String,
    request_json: String,
    http: Box<dyn AidokuHttpBridge>,
) -> String {
    let adapter = UniffiAidokuHttp(http);
    msync_ffi::aidoku_page_list_json(&aix_base64, &request_json, &adapter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniffi_exports_delegate_cleanly_to_msync_ffi() {
        let tag = canonicalize_tag("Fiksi Ilmiah (12)".into());
        assert!(tag.contains(r#""ok":true"#));
        assert!(tag.contains(r#""id":"sci-fi""#));

        let ch = parse_chapter_number("Vol. 2 Bab 14.5".into(), None);
        assert!(ch.contains(r#""number":14.5"#));
    }
}
