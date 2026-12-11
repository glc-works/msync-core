#ifndef MSYNC_FFI_H
#define MSYNC_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Frees a UTF-8 JSON envelope string returned by any `msync_*` C ABI function.
 * Passing NULL is a safe no-op.
 */
void msync_free_string(char *ptr);
char *msync_core_info(void);

/* Canonical tags, chapters, work matching & Layer-2 curated anchor catalog */
char *msync_canonicalize_tag(const char *raw);
char *msync_recommend_tags(const char *request_json);
char *msync_parse_chapter_number(const char *name, int32_t has_explicit, double explicit_number);
char *msync_match_canonical_work(const char *request_json);
char *msync_enrich_works_from_catalog(const char *request_json);

/* Sync v1 engine, Gzip JSON ops, WebDAV PROPFIND XML, and S3 SigV4 */
char *msync_apply_sync_batch(const char *request_json);
char *msync_compact_sync_ops(const char *ops_json);
char *msync_encode_sync_ops_gzip_base64(const char *ops_json);
char *msync_decode_sync_ops_gzip_base64(const char *gzip_base64);
char *msync_sign_s3_request(const char *request_json);
char *msync_parse_webdav_hrefs(const char *xml);
char *msync_parse_s3_list_objects_keys(const char *xml);

/* Mihon .tachibk migration & CBZ archive inspection */
char *msync_import_tachibk_base64(const char *tachibk_base64, const char *device_id, int64_t now_ms);
char *msync_export_tachibk_base64(const char *works_json, int64_t now_ms);
char *msync_inspect_cbz_base64(const char *cbz_base64);
char *msync_read_cbz_entry_base64(const char *cbz_base64, const char *entry_name);
char *msync_pair_downloads(const char *request_json);

/* Multi-profile vault & E2E sync encryption (MSE2 AES-256-GCM + MSE1 XChaCha20-Poly1305) */
char *msync_add_profile(const char *request_json);
char *msync_unlock_profile_by_pin(const char *request_json);
char *msync_encrypt_e2e_mse2_base64(const char *secret, const char *plaintext_base64);
char *msync_encrypt_e2e_payload_base64(const char *secret, const char *salt_hex, const char *plaintext_base64);
char *msync_decrypt_e2e_payload_base64(const char *secret, const char *salt_hex, const char *envelope_base64);

/* Portable non-APK separate-repo source plugins (Declarative JSON / HTML CSS-selector + Ed25519) */
char *msync_verify_source_repo_index(const char *request_json);
char *msync_verify_source_plugin_bundle(const char *request_json);
char *msync_build_source_plugin_request(const char *request_json);
char *msync_parse_source_plugin_response(const char *request_json);

#ifdef __cplusplus
}
#endif

#endif /* MSYNC_FFI_H */
