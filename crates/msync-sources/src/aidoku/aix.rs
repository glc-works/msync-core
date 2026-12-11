use super::host::DefaultValue;
use super::types::{
    AidokuAixInfo, AidokuContentRating, AidokuRepoEntry, AidokuRepoSummary, RawAidokuSourceList,
    RawSourceInfo, RawSourceJson,
};
use super::{AIDOKU_MAX_AIX_BYTES, AIDOKU_MAX_WASM_BYTES};
use crate::{validate_sandboxed_url, SourceError};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io::{Cursor, Read};
use std::sync::{Arc, Mutex, OnceLock};
use url::Url;
use wasmi::{Config, Engine, Module};
use zip::ZipArchive;

const AIDOKU_MODULE_CACHE_CAP: usize = 8;

#[derive(Clone)]
pub(super) struct CompiledAix {
    pub(super) info: RawSourceInfo,
    pub(super) default_settings: HashMap<String, DefaultValue>,
    pub(super) module: Module,
}

pub(super) fn shared_aidoku_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        Engine::new(&cfg)
    })
}

type CompiledAixCache = Mutex<VecDeque<([u8; 32], Arc<CompiledAix>)>>;

fn compiled_aix_cache() -> &'static CompiledAixCache {
    static CACHE: OnceLock<CompiledAixCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(AIDOKU_MODULE_CACHE_CAP)))
}

pub(super) fn load_or_compile_aix(
    aix_bytes: &[u8],
) -> Result<(Engine, Arc<CompiledAix>), SourceError> {
    if aix_bytes.len() > AIDOKU_MAX_AIX_BYTES {
        return Err(SourceError::InvalidManifest(format!(
            "Aidoku .aix package exceeds {} byte limit",
            AIDOKU_MAX_AIX_BYTES
        )));
    }
    let key: [u8; 32] = Sha256::digest(aix_bytes).into();
    let engine = shared_aidoku_engine();
    if let Ok(mut cache) = compiled_aix_cache().lock() {
        if let Some(pos) = cache.iter().position(|(k, _)| *k == key) {
            let entry = cache.remove(pos).expect("index valid");
            let compiled = Arc::clone(&entry.1);
            cache.push_back(entry);
            return Ok((engine.clone(), compiled));
        }
    }

    let extracted = extract_aix(aix_bytes)?;
    let module = Module::new(engine, &extracted.wasm_bytes)
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid Aidoku WASM: {e}")))?;
    let compiled = Arc::new(CompiledAix {
        info: extracted.info,
        default_settings: extracted.default_settings,
        module,
    });
    if let Ok(mut cache) = compiled_aix_cache().lock() {
        if cache.len() >= AIDOKU_MODULE_CACHE_CAP {
            cache.pop_front();
        }
        cache.push_back((key, Arc::clone(&compiled)));
    }
    Ok((engine.clone(), compiled))
}

// ---------------------------------------------------------------------------
// Repository Index Parsing & .aix Package Inspection
// ---------------------------------------------------------------------------

pub(super) fn validate_https_no_ssrf(url_str: &str) -> Result<String, SourceError> {
    let parsed = Url::parse(url_str.trim())
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid URL '{url_str}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SourceError::InvalidManifest(format!("Missing host in URL '{url_str}'")))?
        .to_string();
    validate_sandboxed_url(url_str.trim(), std::slice::from_ref(&host))?;
    Ok(host)
}

pub(super) fn resolve_repo_url(base: &Url, candidate: &str) -> Result<String, SourceError> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let resolved = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Url::parse(trimmed)
    } else {
        base.join(trimmed)
    }
    .map_err(|e| SourceError::InvalidManifest(format!("Invalid Aidoku URL '{trimmed}': {e}")))?;
    let s = resolved.to_string();
    validate_https_no_ssrf(&s)?;
    Ok(s)
}

/// Parses and validates an Aidoku `index.min.json` / `index.json` source list.
pub fn parse_aidoku_source_list(
    index_json: &str,
    index_url: &str,
    allow_nsfw: bool,
) -> Result<AidokuRepoSummary, SourceError> {
    validate_https_no_ssrf(index_url)?;
    let base_url = Url::parse(index_url.trim())
        .map_err(|e| SourceError::InvalidManifest(format!("Malformed index URL: {e}")))?;
    let raw: RawAidokuSourceList = serde_json::from_str(index_json).map_err(|e| {
        SourceError::InvalidManifest(format!("Invalid Aidoku source list JSON: {e}"))
    })?;
    if raw.sources.is_empty() {
        return Err(SourceError::InvalidManifest(
            "Aidoku source list contains no sources".into(),
        ));
    }
    let repo_name = raw
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Aidoku Source List")
        .to_string();

    let mut sources = Vec::new();
    for item in raw.sources {
        let rating = AidokuContentRating::from_u8(item.content_rating);
        if rating.is_nsfw() && !allow_nsfw {
            continue;
        }
        if item.id.trim().is_empty() || item.name.trim().is_empty() {
            continue;
        }
        let download_url = resolve_repo_url(&base_url, &item.download_url)?;
        if !download_url.to_ascii_lowercase().ends_with(".aix") {
            return Err(SourceError::InvalidManifest(format!(
                "Aidoku source '{}' downloadURL must point to an .aix archive",
                item.id
            )));
        }
        let icon_url = item
            .icon_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| resolve_repo_url(&base_url, s).ok())
            .unwrap_or_default();
        let base_source_url = item
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && validate_https_no_ssrf(s).is_ok())
            .map(str::to_string);
        let languages = if item.languages.is_empty() {
            vec!["multi".to_string()]
        } else {
            item.languages
        };
        sources.push(AidokuRepoEntry {
            id: item.id,
            name: item.name,
            version: item.version,
            icon_url,
            download_url,
            languages,
            content_rating: item.content_rating,
            is_nsfw: rating.is_nsfw(),
            base_url: base_source_url,
            alt_names: item.alt_names,
            min_app_version: item.min_app_version,
            max_app_version: item.max_app_version,
        });
    }

    Ok(AidokuRepoSummary {
        name: repo_name,
        index_url: index_url.trim().to_string(),
        sources,
    })
}

pub(super) struct ExtractedAix {
    pub(super) info: RawSourceInfo,
    pub(super) wasm_bytes: Vec<u8>,
    pub(super) icon_png: Option<Vec<u8>>,
    pub(super) default_settings: HashMap<String, DefaultValue>,
}

pub(super) fn extract_aix(aix_bytes: &[u8]) -> Result<ExtractedAix, SourceError> {
    if aix_bytes.is_empty() || aix_bytes.len() > AIDOKU_MAX_AIX_BYTES {
        return Err(SourceError::InvalidManifest(format!(
            "Aidoku .aix archive size invalid ({} bytes)",
            aix_bytes.len()
        )));
    }
    let mut archive = ZipArchive::new(Cursor::new(aix_bytes))
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid .aix ZIP archive: {e}")))?;

    let mut source_json_str: Option<String> = None;
    let mut wasm_bytes: Option<Vec<u8>> = None;
    let mut icon_png: Option<Vec<u8>> = None;
    let mut settings_json_str: Option<String> = None;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| SourceError::InvalidManifest(format!("Failed reading .aix entry: {e}")))?;
        let name = entry.name().to_string();
        if name.contains("..") || name.starts_with('/') {
            return Err(SourceError::InvalidManifest(format!(
                "Unsafe path in .aix archive: {name}"
            )));
        }
        match name.as_str() {
            "Payload/source.json" | "source.json" => {
                let mut buf = String::new();
                entry
                    .take(256 * 1024)
                    .read_to_string(&mut buf)
                    .map_err(|e| SourceError::InvalidManifest(format!("Bad source.json: {e}")))?;
                source_json_str = Some(buf);
            }
            "Payload/main.wasm" | "main.wasm" => {
                if entry.size() as usize > AIDOKU_MAX_WASM_BYTES {
                    return Err(SourceError::InvalidManifest(format!(
                        "main.wasm exceeds {} byte cap",
                        AIDOKU_MAX_WASM_BYTES
                    )));
                }
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry
                    .take((AIDOKU_MAX_WASM_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| SourceError::InvalidManifest(format!("Bad main.wasm: {e}")))?;
                if buf.len() > AIDOKU_MAX_WASM_BYTES {
                    return Err(SourceError::InvalidManifest(
                        "main.wasm exceeds byte cap".into(),
                    ));
                }
                wasm_bytes = Some(buf);
            }
            "Payload/icon.png" | "icon.png" => {
                let mut buf = Vec::new();
                let _ = entry.take(1024 * 1024).read_to_end(&mut buf);
                if !buf.is_empty() {
                    icon_png = Some(buf);
                }
            }
            "Payload/settings.json" | "settings.json" => {
                let mut buf = String::new();
                if entry.take(512 * 1024).read_to_string(&mut buf).is_ok() {
                    settings_json_str = Some(buf);
                }
            }
            _ => {}
        }
    }

    let source_raw = source_json_str.ok_or_else(|| {
        SourceError::InvalidManifest("Missing Payload/source.json in .aix".into())
    })?;
    let parsed: RawSourceJson = serde_json::from_str(&source_raw)
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid Payload/source.json: {e}")))?;
    let wasm = wasm_bytes
        .ok_or_else(|| SourceError::InvalidManifest("Missing Payload/main.wasm in .aix".into()))?;

    let mut default_settings = HashMap::new();
    if !parsed.info.languages.is_empty() {
        default_settings.insert(
            "languages".into(),
            DefaultValue::StringArray(parsed.info.languages.clone()),
        );
    }
    if let Some(ref sjson) = settings_json_str {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(sjson) {
            collect_settings_defaults(&val, &mut default_settings);
        }
    }

    Ok(ExtractedAix {
        info: parsed.info,
        wasm_bytes: wasm,
        icon_png,
        default_settings,
    })
}

pub(super) fn collect_settings_defaults(
    val: &serde_json::Value,
    out: &mut HashMap<String, DefaultValue>,
) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_settings_defaults(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let (Some(key), Some(def)) =
                (map.get("key").and_then(|v| v.as_str()), map.get("default"))
            {
                if let Some(dv) = json_to_default_value(def) {
                    out.insert(key.to_string(), dv);
                }
            }
            if let Some(items) = map.get("items") {
                collect_settings_defaults(items, out);
            }
        }
        _ => {}
    }
}

pub(super) fn json_to_default_value(v: &serde_json::Value) -> Option<DefaultValue> {
    match v {
        serde_json::Value::Bool(b) => Some(DefaultValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(DefaultValue::Int(i as i32))
            } else {
                n.as_f64().map(|f| DefaultValue::Float(f as f32))
            }
        }
        serde_json::Value::String(s) => Some(DefaultValue::String(s.clone())),
        serde_json::Value::Array(arr) => {
            let strings: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
            Some(DefaultValue::StringArray(strings))
        }
        _ => None,
    }
}

/// Inspects and validates an `.aix` package, verifying that its `Payload/main.wasm` compiles with
/// `wasmi` and implements the Aidoku 0.7+ ABI exports.
pub fn inspect_aidoku_aix(aix_bytes: &[u8]) -> Result<AidokuAixInfo, SourceError> {
    let extracted = extract_aix(aix_bytes)?;
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg);
    let module = Module::new(&engine, &extracted.wasm_bytes)
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid Aidoku WASM module: {e}")))?;

    let mut has_memory = false;
    let mut has_search = false;
    let mut has_update = false;
    let mut has_pages = false;
    let mut has_listing = false;
    let mut has_image_req = false;
    let mut has_home = false;

    for exp in module.exports() {
        match exp.name() {
            "memory" => has_memory = true,
            "get_search_manga_list" => has_search = true,
            "get_manga_update" => has_update = true,
            "get_page_list" => has_pages = true,
            "get_manga_list" => has_listing = true,
            "get_image_request" => has_image_req = true,
            "get_home" => has_home = true,
            _ => {}
        }
    }

    if !has_memory || !has_search || !has_update || !has_pages {
        return Err(SourceError::InvalidManifest(
            "Aidoku .aix WASM module does not export required Aidoku 0.7+ ABI functions (memory, get_search_manga_list, get_manga_update, get_page_list)".into(),
        ));
    }

    let base_url = extracted.info.url.clone().or_else(|| {
        extracted
            .info
            .urls
            .as_ref()
            .and_then(|u| u.first().cloned())
    });
    let rating = AidokuContentRating::from_u8(extracted.info.content_rating);

    Ok(AidokuAixInfo {
        id: extracted.info.id,
        name: extracted.info.name,
        version: extracted.info.version,
        languages: if extracted.info.languages.is_empty() {
            vec!["multi".into()]
        } else {
            extracted.info.languages
        },
        base_url,
        content_rating: extracted.info.content_rating,
        is_nsfw: rating.is_nsfw(),
        wasm_bytes_len: extracted.wasm_bytes.len(),
        has_listing_provider: has_listing,
        has_image_request_provider: has_image_req,
        has_home,
        icon_png_base64: extracted.icon_png.map(|b| BASE64.encode(b)),
    })
}
