//! WebAssembly (`wasm-bindgen`) adapter exposing `msync-ffi` for Browser and Web Worker clients.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn core_info() -> String {
    msync_ffi::core_info_json()
}

#[wasm_bindgen]
pub fn canonicalize_tag(raw: &str) -> String {
    msync_ffi::canonicalize_tag_json(raw)
}

#[wasm_bindgen]
pub fn recommend_tags(request_json: &str) -> String {
    msync_ffi::recommend_tags_json(request_json)
}

#[wasm_bindgen]
pub fn parse_chapter_number(name: &str, explicit_number: Option<f64>) -> String {
    msync_ffi::parse_chapter_number_json(name, explicit_number)
}

#[wasm_bindgen]
pub fn match_canonical_work(request_json: &str) -> String {
    msync_ffi::match_canonical_work_json(request_json)
}

#[wasm_bindgen]
pub fn enrich_works_from_catalog(request_json: &str) -> String {
    msync_ffi::enrich_works_from_catalog_json(request_json)
}

#[wasm_bindgen]
pub fn encode_sync_ops_gzip_base64(ops_json: &str) -> String {
    msync_ffi::encode_sync_ops_gzip_base64(ops_json)
}

#[wasm_bindgen]
pub fn decode_sync_ops_gzip_base64(gzip_base64: &str) -> String {
    msync_ffi::decode_sync_ops_gzip_base64(gzip_base64)
}

#[wasm_bindgen]
pub fn apply_sync_batch(request_json: &str) -> String {
    msync_ffi::apply_sync_batch_json(request_json)
}

#[wasm_bindgen]
pub fn compact_sync_ops(ops_json: &str) -> String {
    msync_ffi::compact_sync_ops_json(ops_json)
}

#[wasm_bindgen]
pub fn sign_s3_request(request_json: &str) -> String {
    msync_ffi::sign_s3_request_json(request_json)
}

#[wasm_bindgen]
pub fn parse_webdav_hrefs(xml: &str) -> String {
    msync_ffi::parse_webdav_hrefs_json(xml)
}

#[wasm_bindgen]
pub fn parse_s3_list_objects_keys(xml: &str) -> String {
    msync_ffi::parse_s3_list_objects_keys_json(xml)
}

#[wasm_bindgen]
pub fn import_tachibk_base64(tachibk_base64: &str, device_id: &str, now_ms: i64) -> String {
    msync_ffi::import_tachibk_base64_json(tachibk_base64, device_id, now_ms)
}

#[wasm_bindgen]
pub fn add_profile(request_json: &str) -> String {
    msync_ffi::add_profile_json(request_json)
}

#[wasm_bindgen]
pub fn unlock_profile_by_pin(request_json: &str) -> String {
    msync_ffi::unlock_profile_by_pin_json(request_json)
}

#[wasm_bindgen]
pub fn encrypt_e2e_payload_base64(secret: &str, salt_hex: &str, plaintext_base64: &str) -> String {
    msync_ffi::encrypt_e2e_payload_base64(secret, salt_hex, plaintext_base64)
}

#[wasm_bindgen]
pub fn decrypt_e2e_payload_base64(secret: &str, salt_hex: &str, envelope_base64: &str) -> String {
    msync_ffi::decrypt_e2e_payload_base64(secret, salt_hex, envelope_base64)
}

#[wasm_bindgen]
pub fn import_tachibk_bytes(bytes: &[u8], device_id: &str, now_ms: f64) -> String {
    msync_ffi::import_tachibk_bytes_json(bytes, device_id, now_ms as i64)
}

#[wasm_bindgen]
pub fn inspect_cbz_bytes(bytes: &[u8]) -> String {
    match msync_migrate::inspect_cbz_bytes(bytes) {
        Ok(info) => serde_json::json!({ "ok": true, "data": info }).to_string(),
        Err(err) => serde_json::json!({ "ok": false, "error": err.to_string() }).to_string(),
    }
}

#[wasm_bindgen]
pub fn read_cbz_entry_bytes(bytes: &[u8], entry_name: &str) -> Result<Vec<u8>, JsValue> {
    msync_migrate::read_cbz_entry_bytes(bytes, entry_name)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

#[wasm_bindgen]
pub fn export_tachibk_bytes(works_json: &str, now_ms: f64) -> Result<Vec<u8>, JsValue> {
    let works: Vec<msync_migrate::ExportWorkInput> = serde_json::from_str(works_json)
        .map_err(|err| JsValue::from_str(&format!("Invalid works JSON: {err}")))?;
    msync_migrate::export_works_to_tachibk(&works, now_ms as i64)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

#[wasm_bindgen]
pub fn encrypt_e2e_mse2_base64(secret: &str, plaintext_base64: &str) -> String {
    msync_ffi::encrypt_e2e_mse2_base64(secret, plaintext_base64)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackCbzPageInput {
    name: String,
    data_base64: String,
}

#[wasm_bindgen]
pub fn pack_cbz_bytes(pages_json: &str, meta_json: &str) -> Result<Vec<u8>, JsValue> {
    use base64::Engine;
    let raw_pages: Vec<PackCbzPageInput> = serde_json::from_str(pages_json)
        .map_err(|err| JsValue::from_str(&format!("Invalid pages JSON: {err}")))?;
    let meta: msync_migrate::ChapterArchiveMeta = serde_json::from_str(meta_json)
        .map_err(|err| JsValue::from_str(&format!("Invalid meta JSON: {err}")))?;
    let mut pages = Vec::with_capacity(raw_pages.len());
    for page in raw_pages {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(page.data_base64.trim())
            .map_err(|err| JsValue::from_str(&format!("Invalid page base64: {err}")))?;
        pages.push((page.name, bytes));
    }
    msync_migrate::pack_images_to_cbz_bytes(&pages, &meta)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

#[wasm_bindgen]
pub fn pair_downloads(request_json: &str) -> String {
    msync_ffi::pair_downloads_json(request_json)
}

#[wasm_bindgen]
pub fn verify_source_repo_index(request_json: &str) -> String {
    msync_ffi::verify_source_repo_index_json(request_json)
}

#[wasm_bindgen]
pub fn verify_source_plugin_bundle(request_json: &str) -> String {
    msync_ffi::verify_source_plugin_bundle_json(request_json)
}

#[wasm_bindgen]
pub fn build_source_plugin_request(request_json: &str) -> String {
    msync_ffi::build_source_plugin_request_json(request_json)
}

#[wasm_bindgen]
pub fn parse_source_plugin_response(request_json: &str) -> String {
    msync_ffi::parse_source_plugin_response_json(request_json)
}
