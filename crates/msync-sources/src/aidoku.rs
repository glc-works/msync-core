//! Aidoku `.aix` WebAssembly source runtime powered by pure-Rust `wasmi`.
//!
//! Targets the MIT-licensed `Aidoku/aidoku-rs` (v0.7+) WASM ABI so Mihon Sync and MSync clients
//! can load community Aidoku source lists (`index.min.json` / `index.json`) and execute `.aix`
//! packages seamlessly inside a fuel-metered, memory-capped interpreter without APK installation
//! or JIT compilation.
//!
//! Security guarantees:
//! - Pure interpreter (`wasmi` with fuel & memory caps) — zero JIT, zero WASI, zero filesystem.
//! - Every outbound HTTP call (`net::send` / `net::send_all`) is routed through a host-supplied
//!   `AidokuHttpClient` callback after enforcing HTTPS-only + SSRF private/loopback IP blocking
//!   and Cloudflare/anti-bot challenge detection (`SourceError::ChallengeRequired`).
//! - Strict NSFW profile isolation (`PrimarilyNsfw` / rating 2 is hidden when `!allow_nsfw`).

use crate::{
    detect_challenge_response, validate_sandboxed_url, HttpResponseData, SourceChapterItem,
    SourceError, SourceMangaItem, SourcePageList, SourceSearchPage,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::NaiveDateTime;
use ego_tree::NodeId;
use msync_canon::{ChapterNumberNormalizer, TagNormalizer};
use scraper::{CaseSensitivity, ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read};
use std::rc::Rc;
use url::Url;
use wasmi::{
    Caller, Config, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};
use zip::ZipArchive;

pub const AIDOKU_MAX_AIX_BYTES: usize = 20 * 1024 * 1024; // 20 MiB
pub const AIDOKU_MAX_WASM_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const AIDOKU_DEFAULT_FUEL: u64 = 100_000_000;
pub const AIDOKU_MAX_MEMORY_PAGES: u32 = 512; // 32 MiB
const DEFAULT_USER_AGENT: &str = "Aidoku/1 CFNetwork/3826.500.131 Darwin/24.5.0";

// ---------------------------------------------------------------------------
// Aidoku Repository Index & Package Metadata Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AidokuContentRating {
    Safe = 0,
    ContainsNsfw = 1,
    PrimarilyNsfw = 2,
}

impl AidokuContentRating {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ContainsNsfw,
            2 => Self::PrimarilyNsfw,
            _ => Self::Safe,
        }
    }

    pub fn is_nsfw(self) -> bool {
        matches!(self, Self::PrimarilyNsfw)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAidokuSourceList {
    name: Option<String>,
    sources: Vec<RawAidokuSourceItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAidokuSourceItem {
    id: String,
    name: String,
    version: i32,
    #[serde(rename = "iconURL")]
    icon_url: Option<String>,
    #[serde(rename = "downloadURL")]
    download_url: String,
    #[serde(default)]
    languages: Vec<String>,
    #[serde(default)]
    content_rating: u8,
    #[serde(default)]
    alt_names: Vec<String>,
    #[serde(rename = "baseURL")]
    base_url: Option<String>,
    min_app_version: Option<String>,
    max_app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuRepoEntry {
    pub id: String,
    pub name: String,
    pub version: i32,
    pub icon_url: String,
    pub download_url: String,
    pub languages: Vec<String>,
    pub content_rating: u8,
    pub is_nsfw: bool,
    pub base_url: Option<String>,
    pub alt_names: Vec<String>,
    pub min_app_version: Option<String>,
    pub max_app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuRepoSummary {
    pub name: String,
    pub index_url: String,
    pub sources: Vec<AidokuRepoEntry>,
}

#[derive(Debug, Deserialize)]
struct RawSourceJson {
    info: RawSourceInfo,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSourceInfo {
    id: String,
    name: String,
    version: i32,
    url: Option<String>,
    urls: Option<Vec<String>>,
    #[serde(default)]
    content_rating: u8,
    #[serde(default)]
    languages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuAixInfo {
    pub id: String,
    pub name: String,
    pub version: i32,
    pub languages: Vec<String>,
    pub base_url: Option<String>,
    pub content_rating: u8,
    pub is_nsfw: bool,
    pub wasm_bytes_len: usize,
    pub has_listing_provider: bool,
    pub has_image_request_provider: bool,
    pub has_home: bool,
    pub icon_png_base64: Option<String>,
}

// ---------------------------------------------------------------------------
// Host HTTP Callback Contract & High-Level Execution DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_base64: Option<String>,
    pub timeout_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuHttpResponse {
    pub status: u16,
    pub final_url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_base64: String,
}

pub trait AidokuHttpClient {
    fn execute(&self, req: &AidokuHttpRequest) -> Result<AidokuHttpResponse, String>;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuMangaDetails {
    pub key: String,
    pub title: String,
    pub cover: Option<String>,
    pub author: Option<String>,
    pub artist: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub status: u8,
    pub canonical_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuMangaUpdate {
    pub manga: AidokuMangaDetails,
    pub chapters: Vec<SourceChapterItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuPageResult {
    pub pages: SourcePageList,
    #[serde(default)]
    pub page_headers: BTreeMap<String, BTreeMap<String, String>>,
}

// ---------------------------------------------------------------------------
// Aidoku Wire Structs (matching MIT Aidoku/aidoku-rs postcard layout)
// ---------------------------------------------------------------------------

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
enum WireMangaStatus {
    #[default]
    Unknown = 0,
    Ongoing,
    Completed,
    Cancelled,
    Hiatus,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
enum WireContentRating {
    #[default]
    Unknown = 0,
    Safe,
    Suggestive,
    Nsfw,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
enum WireViewer {
    #[default]
    Unknown = 0,
    LeftToRight,
    RightToLeft,
    Vertical,
    Webtoon,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
enum WireUpdateStrategy {
    #[default]
    Always,
    Never,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
struct WireChapter {
    key: String,
    title: Option<String>,
    chapter_number: Option<f32>,
    volume_number: Option<f32>,
    date_uploaded: Option<i64>,
    scanlators: Option<Vec<String>>,
    url: Option<String>,
    language: Option<String>,
    thumbnail: Option<String>,
    locked: bool,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
struct WireManga {
    key: String,
    title: String,
    cover: Option<String>,
    artists: Option<Vec<String>>,
    authors: Option<Vec<String>>,
    description: Option<String>,
    url: Option<String>,
    tags: Option<Vec<String>>,
    status: WireMangaStatus,
    content_rating: WireContentRating,
    viewer: WireViewer,
    update_strategy: WireUpdateStrategy,
    next_update_time: Option<i64>,
    chapters: Option<Vec<WireChapter>>,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
struct WireMangaPageResult {
    entries: Vec<WireManga>,
    has_next_page: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WirePageContent {
    Url(String, Option<HashMap<String, String>>),
    Text(String),
    Image(i32),
    Zip(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WirePage {
    content: WirePageContent,
    thumbnail: Option<String>,
    has_description: bool,
    description: Option<String>,
}

#[derive(Default, Clone, Copy, Debug, Serialize, Deserialize)]
enum WireListingKind {
    #[default]
    Default,
    List,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
struct WireListing {
    id: String,
    name: String,
    kind: WireListingKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
enum WireFilterValue {
    Text {
        id: String,
        value: String,
    },
    Sort {
        id: String,
        index: i32,
        ascending: bool,
    },
    Check {
        id: String,
        value: i32,
    },
    Select {
        id: String,
        value: String,
    },
    MultiSelect {
        id: String,
        included: Vec<String>,
        excluded: Vec<String>,
    },
    Range {
        id: String,
        from: Option<f32>,
        to: Option<f32>,
    },
}

// ---------------------------------------------------------------------------
// Repository Index Parsing & .aix Package Inspection
// ---------------------------------------------------------------------------

fn validate_https_no_ssrf(url_str: &str) -> Result<String, SourceError> {
    let parsed = Url::parse(url_str.trim())
        .map_err(|e| SourceError::InvalidManifest(format!("Invalid URL '{url_str}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SourceError::InvalidManifest(format!("Missing host in URL '{url_str}'")))?
        .to_string();
    validate_sandboxed_url(url_str.trim(), std::slice::from_ref(&host))?;
    Ok(host)
}

fn resolve_repo_url(base: &Url, candidate: &str) -> Result<String, SourceError> {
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

struct ExtractedAix {
    info: RawSourceInfo,
    wasm_bytes: Vec<u8>,
    icon_png: Option<Vec<u8>>,
    default_settings: HashMap<String, DefaultValue>,
}

fn extract_aix(aix_bytes: &[u8]) -> Result<ExtractedAix, SourceError> {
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

fn collect_settings_defaults(val: &serde_json::Value, out: &mut HashMap<String, DefaultValue>) {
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

fn json_to_default_value(v: &serde_json::Value) -> Option<DefaultValue> {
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

// ---------------------------------------------------------------------------
// Aidoku Host Store & HTML DOM Wrapper (pure Rust scraper + ego-tree)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum DefaultValue {
    Data(Vec<u8>),
    Bool(bool),
    Int(i32),
    Float(f32),
    String(String),
    StringArray(Vec<String>),
    Null,
}

#[derive(Debug, Clone)]
struct HtmlDoc {
    html: Rc<Html>,
    base_uri: Option<Rc<Url>>,
}

#[derive(Debug, Clone)]
struct HtmlNodeRef {
    html: Rc<Html>,
    base_uri: Option<Rc<Url>>,
    id: NodeId,
}

impl HtmlDoc {
    fn parse(text: &str, base: Option<&str>) -> Self {
        Self {
            html: Rc::new(Html::parse_document(text)),
            base_uri: base
                .filter(|s| !s.is_empty())
                .and_then(|s| Url::parse(s).ok())
                .map(Rc::new),
        }
    }

    fn parse_fragment(text: &str, base: Option<&str>) -> Self {
        Self {
            html: Rc::new(Html::parse_fragment(text)),
            base_uri: base
                .filter(|s| !s.is_empty())
                .and_then(|s| Url::parse(s).ok())
                .map(Rc::new),
        }
    }

    fn select(&self, selector: &Selector) -> Vec<HtmlNodeRef> {
        self.html
            .select(selector)
            .map(|el| HtmlNodeRef {
                html: self.html.clone(),
                base_uri: self.base_uri.clone(),
                id: el.id(),
            })
            .collect()
    }
}

impl HtmlNodeRef {
    fn child(&self, id: NodeId) -> Self {
        Self {
            html: self.html.clone(),
            base_uri: self.base_uri.clone(),
            id,
        }
    }

    fn element_ref(&self) -> Option<ElementRef<'_>> {
        self.html.tree.get(self.id).and_then(ElementRef::wrap)
    }

    fn select(&self, selector: &Selector) -> Option<Vec<HtmlNodeRef>> {
        let el = self.element_ref()?;
        let mut out = Vec::new();
        if selector.matches(&el) {
            out.push(self.clone());
        }
        for found in el.select(selector) {
            out.push(self.child(found.id()));
        }
        Some(out)
    }

    fn attr(&self, name: &str) -> Option<String> {
        let (abs, key) = match name.strip_prefix("abs:") {
            Some(k) => (true, k),
            None => (false, name),
        };
        let el = self.element_ref()?;
        let raw = el.value().attr(key)?.to_string();
        if !abs {
            return Some(raw);
        }
        if let Ok(u) = Url::parse(&raw) {
            return Some(u.to_string());
        }
        self.base_uri
            .as_ref()
            .and_then(|base| base.join(&raw).ok())
            .map(|u| u.to_string())
            .or(Some(raw))
    }

    fn text(&self, trimmed: bool) -> Option<String> {
        let node = self.html.tree.get(self.id)?;
        if let Some(t) = node.value().as_text() {
            let s: &str = t;
            return Some(if trimmed {
                s.trim().to_string()
            } else {
                s.to_string()
            });
        }
        let el = ElementRef::wrap(node)?;
        let joined: String = el.text().collect();
        Some(if trimmed {
            joined.trim().to_string()
        } else {
            joined
        })
    }

    fn own_text(&self) -> Option<String> {
        let node = self.html.tree.get(self.id)?;
        let mut out = String::new();
        for ch in node.children() {
            if let Some(t) = ch.value().as_text() {
                out.push_str(t);
            }
        }
        Some(out.trim().to_string())
    }
}

struct NetReq {
    method: String,
    url: Option<String>,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
    timeout: Option<f64>,
    response: Option<NetResp>,
}

struct NetResp {
    status: u16,
    final_url: String,
    headers: BTreeMap<String, String>,
    data: Vec<u8>,
}

enum StoreItem {
    String(String),
    Encoded(Vec<u8>),
    Request(Box<NetReq>),
    HtmlDocument(HtmlDoc),
    HtmlElement(HtmlNodeRef),
    HtmlNode(HtmlNodeRef),
    HtmlNodeList(Vec<HtmlNodeRef>),
    HtmlElementList(Vec<HtmlNodeRef>),
}

impl StoreItem {
    fn as_encoded(&self) -> Option<&[u8]> {
        match self {
            StoreItem::Encoded(b) => Some(b),
            StoreItem::String(s) => Some(s.as_bytes()),
            _ => None,
        }
    }
}

const MAX_STORE_ITEMS: usize = 4_096;
const MAX_NET_REQUESTS: usize = 32;

struct HostState<'a> {
    limits: StoreLimits,
    http: &'a dyn AidokuHttpClient,
    next_rid: i32,
    store: HashMap<i32, StoreItem>,
    defaults: HashMap<String, DefaultValue>,
    challenge_host: Option<String>,
    logs: Vec<String>,
    net_requests: usize,
}

impl<'a> HostState<'a> {
    fn new(http: &'a dyn AidokuHttpClient, defaults: HashMap<String, DefaultValue>) -> Self {
        let limits = StoreLimitsBuilder::new()
            .memory_size((AIDOKU_MAX_MEMORY_PAGES as usize) * 65_536)
            .tables(8)
            .instances(2)
            .build();
        Self {
            limits,
            http,
            next_rid: 1,
            store: HashMap::new(),
            defaults,
            challenge_host: None,
            logs: Vec::new(),
            net_requests: 0,
        }
    }

    fn insert(&mut self, item: StoreItem) -> i32 {
        if self.store.len() >= MAX_STORE_ITEMS {
            return -3;
        }
        let rid = self.next_rid;
        self.next_rid = self.next_rid.saturating_add(1);
        self.store.insert(rid, item);
        rid
    }

    fn insert_encoded<T: Serialize>(&mut self, value: &T) -> i32 {
        match postcard::to_allocvec(value) {
            Ok(bytes) => self.insert(StoreItem::Encoded(bytes)),
            Err(_) => -3,
        }
    }
}

fn get_memory(caller: &mut Caller<'_, HostState<'_>>) -> Option<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory())
}

fn read_guest_bytes(caller: &mut Caller<'_, HostState<'_>>, ptr: u32, len: u32) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if len as usize > 16 * 1024 * 1024 {
        return None;
    }
    let mem = get_memory(caller)?;
    let mut buf = vec![0u8; len as usize];
    mem.read(&*caller, ptr as usize, &mut buf).ok()?;
    Some(buf)
}

fn read_guest_string(caller: &mut Caller<'_, HostState<'_>>, ptr: u32, len: u32) -> Option<String> {
    let bytes = read_guest_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).ok()
}

fn write_guest_bytes(caller: &mut Caller<'_, HostState<'_>>, ptr: u32, bytes: &[u8]) -> bool {
    let Some(mem) = get_memory(caller) else {
        return false;
    };
    mem.write(&mut *caller, ptr as usize, bytes).is_ok()
}

fn read_encoded_item_at_ptr(caller: &mut Caller<'_, HostState<'_>>, ptr: u32) -> Option<Vec<u8>> {
    let mem = get_memory(caller)?;
    let mut header = [0u8; 8];
    mem.read(&*caller, ptr as usize, &mut header).ok()?;
    let total_len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if total_len < 8 || (total_len as usize) > 16 * 1024 * 1024 {
        return None;
    }
    let payload_len = (total_len as usize) - 8;
    let mut payload = vec![0u8; payload_len];
    mem.read(&*caller, (ptr as usize) + 8, &mut payload).ok()?;
    Some(payload)
}

fn execute_net_send(caller: &mut Caller<'_, HostState<'_>>, rid: i32) -> i32 {
    if caller.data().net_requests >= MAX_NET_REQUESTS {
        return -9;
    }
    caller.data_mut().net_requests += 1;

    let req_spec = {
        let Some(StoreItem::Request(req)) = caller.data_mut().store.get_mut(&rid) else {
            return -1;
        };
        let Some(url) = req.url.clone() else {
            return -4;
        };
        if validate_https_no_ssrf(&url).is_err() {
            return -4;
        }
        let mut headers = req.headers.clone();
        headers.retain(|k, v| crate::is_valid_header(k, v));
        if !headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
            headers.insert("User-Agent".into(), DEFAULT_USER_AGENT.into());
        }
        AidokuHttpRequest {
            method: req.method.clone(),
            url,
            headers,
            body_base64: req.body.as_ref().map(|b| BASE64.encode(b)),
            timeout_secs: req.timeout,
        }
    };

    let resp = match caller.data().http.execute(&req_spec) {
        Ok(r) => r,
        Err(_) => return -10,
    };

    let data = match BASE64.decode(resp.body_base64.trim()) {
        Ok(b) => b,
        Err(_) => return -10,
    };

    // Detect Cloudflare / anti-bot challenge so host can surface interactive WebView prompt
    if resp.status == 403 || resp.status == 503 {
        if let Ok(text) = std::str::from_utf8(&data) {
            let check = HttpResponseData {
                status: resp.status,
                body: text.to_string(),
            };
            if let Err(SourceError::ChallengeRequired(host)) =
                detect_challenge_response(&resp.final_url, &check)
            {
                caller.data_mut().challenge_host = Some(host);
            }
        }
    }

    if let Some(StoreItem::Request(req)) = caller.data_mut().store.get_mut(&rid) {
        req.response = Some(NetResp {
            status: resp.status,
            final_url: if resp.final_url.is_empty() {
                req_spec.url
            } else {
                resp.final_url
            },
            headers: resp.headers,
            data,
        });
        0
    } else {
        -1
    }
}

fn register_aidoku_imports(linker: &mut Linker<HostState<'_>>) -> Result<(), SourceError> {
    let map_err =
        |e: wasmi::errors::LinkerError| SourceError::Runtime(format!("WASM linker error: {e}"));

    // env
    linker
        .func_wrap("env", "abort", |mut c: Caller<'_, HostState<'_>>| {
            c.data_mut().logs.push("abort".into());
        })
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "print",
            |mut c: Caller<'_, HostState<'_>>, ptr: u32, len: u32| {
                if let Some(s) = read_guest_string(&mut c, ptr, len) {
                    if c.data().logs.len() < 64 {
                        c.data_mut().logs.push(s);
                    }
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "sleep",
            |_c: Caller<'_, HostState<'_>>, secs: i32| {
                #[cfg(not(target_arch = "wasm32"))]
                if secs > 0 {
                    std::thread::sleep(std::time::Duration::from_secs((secs as u64).min(5)));
                }
                #[cfg(target_arch = "wasm32")]
                let _ = secs;
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "env",
            "send_partial_result",
            |_c: Caller<'_, HostState<'_>>, _ptr: i32| {},
        )
        .map_err(map_err)?;

    // std
    linker
        .func_wrap(
            "std",
            "destroy",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| {
                c.data_mut().store.remove(&rid);
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "buffer_len",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                c.data()
                    .store
                    .get(&rid)
                    .and_then(StoreItem::as_encoded)
                    .map(|b| b.len() as i32)
                    .unwrap_or(-1)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "read_buffer",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, size: u32| -> i32 {
                let Some(slice) = c
                    .data()
                    .store
                    .get(&rid)
                    .and_then(StoreItem::as_encoded)
                    .map(|b| b.to_vec())
                else {
                    return -1;
                };
                if (size as usize) > slice.len() {
                    return -3;
                }
                if write_guest_bytes(&mut c, ptr, &slice[..size as usize]) {
                    0
                } else {
                    -3
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "current_date",
            |_c: Caller<'_, HostState<'_>>| -> f64 {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as f64)
                        .unwrap_or(0.0)
                }
                #[cfg(target_arch = "wasm32")]
                {
                    0.0
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "utc_offset",
            |_c: Caller<'_, HostState<'_>>| -> i64 { 0 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "std",
            "parse_date",
            |mut c: Caller<'_, HostState<'_>>,
             date_ptr: u32,
             date_len: u32,
             fmt_ptr: u32,
             fmt_len: u32,
             _loc_ptr: u32,
             _loc_len: u32,
             _tz_ptr: u32,
             _tz_len: u32|
             -> f64 {
                let Some(date_s) = read_guest_string(&mut c, date_ptr, date_len) else {
                    return -4.0;
                };
                let Some(fmt_s) = read_guest_string(&mut c, fmt_ptr, fmt_len) else {
                    return -4.0;
                };
                let chrono_fmt = swift_date_format_to_chrono(&fmt_s);
                if let Ok(dt) = NaiveDateTime::parse_from_str(date_s.trim(), &chrono_fmt) {
                    return dt.and_utc().timestamp() as f64;
                }
                if let Ok(d) = chrono::NaiveDate::parse_from_str(date_s.trim(), &chrono_fmt) {
                    if let Some(dt) = d.and_hms_opt(0, 0, 0) {
                        return dt.and_utc().timestamp() as f64;
                    }
                }
                -5.0
            },
        )
        .map_err(map_err)?;

    // defaults
    linker
        .func_wrap(
            "defaults",
            "get",
            |mut c: Caller<'_, HostState<'_>>, key_ptr: u32, len: u32| -> i32 {
                let Some(key) = read_guest_string(&mut c, key_ptr, len) else {
                    return -1;
                };
                let Some(val) = c.data().defaults.get(&key).cloned() else {
                    return -2;
                };
                match val {
                    DefaultValue::Data(b) => c.data_mut().insert(StoreItem::Encoded(b)),
                    DefaultValue::Bool(b) => c.data_mut().insert_encoded(&b),
                    DefaultValue::Int(i) => c.data_mut().insert_encoded(&i),
                    DefaultValue::Float(f) => c.data_mut().insert_encoded(&f),
                    DefaultValue::String(s) => c.data_mut().insert_encoded(&s),
                    DefaultValue::StringArray(a) => c.data_mut().insert_encoded(&a),
                    DefaultValue::Null => -2,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "defaults",
            "set",
            |mut c: Caller<'_, HostState<'_>>,
             key_ptr: u32,
             len: u32,
             kind: i32,
             val_ptr: u32|
             -> i32 {
                let Some(key) = read_guest_string(&mut c, key_ptr, len) else {
                    return -1;
                };
                if kind == 6 {
                    c.data_mut().defaults.insert(key, DefaultValue::Null);
                    return 0;
                }
                let Some(bytes) = read_encoded_item_at_ptr(&mut c, val_ptr) else {
                    return -4;
                };
                let parsed = match kind {
                    0 => Ok(DefaultValue::Data(bytes)),
                    1 => postcard::from_bytes::<bool>(&bytes).map(DefaultValue::Bool),
                    2 => postcard::from_bytes::<i32>(&bytes).map(DefaultValue::Int),
                    3 => postcard::from_bytes::<f32>(&bytes).map(DefaultValue::Float),
                    4 => postcard::from_bytes::<String>(&bytes).map(DefaultValue::String),
                    5 => postcard::from_bytes::<Vec<String>>(&bytes).map(DefaultValue::StringArray),
                    _ => return -2,
                };
                match parsed {
                    Ok(v) => {
                        c.data_mut().defaults.insert(key, v);
                        0
                    }
                    Err(_) => -4,
                }
            },
        )
        .map_err(map_err)?;

    // net
    linker
        .func_wrap(
            "net",
            "init",
            |mut c: Caller<'_, HostState<'_>>, method: i32| -> i32 {
                let method_str = match method {
                    0 => "GET",
                    1 => "POST",
                    3 => "HEAD",
                    _ => return -3,
                };
                c.data_mut().insert(StoreItem::Request(Box::new(NetReq {
                    method: method_str.into(),
                    url: None,
                    headers: BTreeMap::new(),
                    body: None,
                    timeout: None,
                    response: None,
                })))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "send",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 { execute_net_send(&mut c, rid) },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "send_all",
            |mut c: Caller<'_, HostState<'_>>, ptr: u32, len: u32| -> i32 {
                let Some(raw) = read_guest_bytes(&mut c, ptr, len.saturating_mul(4)) else {
                    return -1;
                };
                let mut rids = Vec::with_capacity(len as usize);
                for chunk in raw.as_chunks::<4>().0 {
                    rids.push(i32::from_le_bytes(*chunk));
                }
                let mut out_bytes = Vec::with_capacity(rids.len() * 4);
                let mut had_err = false;
                for rid in rids {
                    let res = execute_net_send(&mut c, rid);
                    if res != 0 {
                        had_err = true;
                    }
                    out_bytes.extend_from_slice(&res.to_le_bytes());
                }
                if !write_guest_bytes(&mut c, ptr, &out_bytes) {
                    -11
                } else if had_err {
                    -10
                } else {
                    0
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_url",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, len: u32| -> i32 {
                let Some(url_s) = read_guest_string(&mut c, ptr, len) else {
                    return -2;
                };
                if Url::parse(&url_s).is_err() {
                    return -4;
                }
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.url = Some(url_s);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_header",
            |mut c: Caller<'_, HostState<'_>>,
             rid: i32,
             k_ptr: u32,
             k_len: u32,
             v_ptr: u32,
             v_len: u32|
             -> i32 {
                let (Some(k), Some(v)) = (
                    read_guest_string(&mut c, k_ptr, k_len),
                    read_guest_string(&mut c, v_ptr, v_len),
                ) else {
                    return -2;
                };
                if !crate::is_valid_header(&k, &v) {
                    return -4;
                }
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.headers.insert(k, v);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_body",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, ptr: u32, len: u32| -> i32 {
                let Some(body) = read_guest_bytes(&mut c, ptr, len) else {
                    return -2;
                };
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.body = Some(body);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_timeout",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, val: f64| -> i32 {
                if let Some(StoreItem::Request(req)) = c.data_mut().store.get_mut(&rid) {
                    req.timeout = Some(val);
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "data_len",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                    return -1;
                };
                req.response
                    .as_ref()
                    .map(|r| r.data.len() as i32)
                    .unwrap_or(-8)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "read_data",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, buf_ptr: u32, size: u32| -> i32 {
                let data = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    if (size as usize) > resp.data.len() {
                        return -11;
                    }
                    resp.data[..size as usize].to_vec()
                };
                if write_guest_bytes(&mut c, buf_ptr, &data) {
                    0
                } else {
                    -11
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_image",
            |_c: Caller<'_, HostState<'_>>, _rid: i32| -> i32 { -12 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_status_code",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                    return -1;
                };
                req.response.as_ref().map(|r| r.status as i32).unwrap_or(-8)
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_url",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let url = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    resp.final_url.clone()
                };
                c.data_mut().insert(StoreItem::String(url))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "get_header",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, k_ptr: u32, k_len: u32| -> i32 {
                let Some(key) = read_guest_string(&mut c, k_ptr, k_len) else {
                    return -2;
                };
                let val = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    resp.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                        .map(|(_, v)| v.clone())
                };
                match val {
                    Some(v) if !v.is_empty() => c.data_mut().insert(StoreItem::String(v)),
                    _ => -7,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let doc = {
                    let Some(StoreItem::Request(req)) = c.data().store.get(&rid) else {
                        return -1;
                    };
                    let Some(resp) = req.response.as_ref() else {
                        return -8;
                    };
                    let text = String::from_utf8_lossy(&resp.data);
                    HtmlDoc::parse(&text, Some(&resp.final_url))
                };
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "net",
            "set_rate_limit",
            |_c: Caller<'_, HostState<'_>>, _permits: i32, _period: i32, _unit: i32| {},
        )
        .map_err(map_err)?;

    // html
    register_html_imports(linker)?;

    // js & canvas link-safe stubs so sources importing them still instantiate cleanly
    register_js_and_canvas_stubs(linker)?;

    Ok(())
}

fn register_html_imports(linker: &mut Linker<HostState<'_>>) -> Result<(), SourceError> {
    let map_err = |e: wasmi::errors::LinkerError| {
        SourceError::Runtime(format!("WASM html linker error: {e}"))
    };

    linker
        .func_wrap(
            "html",
            "parse",
            |mut c: Caller<'_, HostState<'_>>, hp: u32, hl: u32, bp: u32, bl: u32| -> i32 {
                let Some(text) = read_guest_string(&mut c, hp, hl) else {
                    return -2;
                };
                let base = read_guest_string(&mut c, bp, bl).unwrap_or_default();
                let doc = HtmlDoc::parse(&text, Some(&base));
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "parse_fragment",
            |mut c: Caller<'_, HostState<'_>>, hp: u32, hl: u32, bp: u32, bl: u32| -> i32 {
                let Some(text) = read_guest_string(&mut c, hp, hl) else {
                    return -2;
                };
                let base = read_guest_string(&mut c, bp, bl).unwrap_or_default();
                let doc = HtmlDoc::parse_fragment(&text, Some(&base));
                c.data_mut().insert(StoreItem::HtmlDocument(doc))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "escape",
            |mut c: Caller<'_, HostState<'_>>, p: u32, l: u32| -> i32 {
                let Some(s) = read_guest_string(&mut c, p, l) else {
                    return -2;
                };
                let out = s
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                c.data_mut().insert(StoreItem::String(out))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "unescape",
            |mut c: Caller<'_, HostState<'_>>, p: u32, l: u32| -> i32 {
                let Some(s) = read_guest_string(&mut c, p, l) else {
                    return -2;
                };
                let out = s
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&#39;", "'")
                    .replace("&apos;", "'")
                    .replace("&nbsp;", "\u{00A0}")
                    .replace("&amp;", "&");
                c.data_mut().insert(StoreItem::String(out))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "kind",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let Some(item) = c.data().store.get(&rid) else {
                    return -1;
                };
                match item {
                    StoreItem::HtmlDocument(_) => 7,
                    StoreItem::HtmlElementList(_) => 6,
                    StoreItem::HtmlElement(_) => 5,
                    StoreItem::HtmlNode(n) => {
                        let Some(node) = n.html.tree.get(n.id) else {
                            return 0;
                        };
                        if node.value().is_element() {
                            5
                        } else if node.value().is_comment() {
                            4
                        } else if node.value().is_text() {
                            2
                        } else if node.value().is_document() {
                            7
                        } else {
                            1
                        }
                    }
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "select",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, qp: u32, ql: u32| -> i32 {
                let Some(q) = read_guest_string(&mut c, qp, ql) else {
                    return -2;
                };
                let Ok(sel) = Selector::parse(&q) else {
                    return -4;
                };
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.select(&sel),
                    Some(StoreItem::HtmlElement(e)) => e.select(&sel).unwrap_or_default(),
                    Some(StoreItem::HtmlElementList(els)) => els
                        .iter()
                        .flat_map(|e| e.select(&sel).unwrap_or_default())
                        .collect(),
                    _ => return -1,
                };
                c.data_mut().insert(StoreItem::HtmlElementList(list))
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "select_first",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, qp: u32, ql: u32| -> i32 {
                let Some(q) = read_guest_string(&mut c, qp, ql) else {
                    return -2;
                };
                let Ok(sel) = Selector::parse(&q) else {
                    return -4;
                };
                let found = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.select(&sel).into_iter().next(),
                    Some(StoreItem::HtmlElement(e)) => {
                        e.select(&sel).and_then(|v| v.into_iter().next())
                    }
                    Some(StoreItem::HtmlElementList(els)) => els
                        .iter()
                        .find_map(|e| e.select(&sel).and_then(|v| v.into_iter().next())),
                    _ => return -1,
                };
                match found {
                    Some(el) => c.data_mut().insert(StoreItem::HtmlElement(el)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "attr",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, kp: u32, kl: u32| -> i32 {
                let Some(k) = read_guest_string(&mut c, kp, kl) else {
                    return -2;
                };
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.attr(&k),
                    Some(StoreItem::HtmlElementList(els)) => els.first().and_then(|e| e.attr(&k)),
                    _ => return -1,
                };
                match val {
                    Some(v) => c.data_mut().insert(StoreItem::String(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "has_attr",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, kp: u32, kl: u32| -> i32 {
                let Some(k) = read_guest_string(&mut c, kp, kl) else {
                    return 0;
                };
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => {
                        i32::from(e.attr(&k).is_some())
                    }
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(
                        d.html
                            .root_element()
                            .text()
                            .collect::<String>()
                            .trim()
                            .to_string(),
                    ),
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.text(true),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.text(true))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "untrimmed_text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => {
                        Some(d.html.root_element().text().collect::<String>())
                    }
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.text(false),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.text(false))
                            .collect::<Vec<_>>()
                            .join(" "),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "own_text",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e.own_text(),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(d.html.root_element().inner_html()),
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.inner_html()),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.element_ref().map(|el| el.inner_html()))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "outer_html",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => Some(d.html.html()),
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.html()),
                    Some(StoreItem::HtmlElementList(els)) => Some(
                        els.iter()
                            .filter_map(|e| e.element_ref().map(|el| el.html()))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "data",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| el.inner_html()),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "id",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .element_ref()
                        .and_then(|el| el.value().id().map(str::to_string)),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "tag_name",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => {
                        e.element_ref().map(|el| el.value().name().to_string())
                    }
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "class_name",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.attr("class"),
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "has_class",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, cp: u32, cl: u32| -> i32 {
                let Some(cls) = read_guest_string(&mut c, cp, cl) else {
                    return 0;
                };
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .element_ref()
                        .map(|el| {
                            i32::from(
                                el.value()
                                    .has_class(&cls, CaseSensitivity::AsciiCaseInsensitive),
                            )
                        })
                        .unwrap_or(0),
                    _ => 0,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "base_uri",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let val = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlDocument(d)) => d.base_uri.as_ref().map(|u| u.to_string()),
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => {
                        e.base_uri.as_ref().map(|u| u.to_string())
                    }
                    _ => return -1,
                };
                match val {
                    Some(s) => c.data_mut().insert(StoreItem::String(s)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "size",
            |c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => els.len() as i32,
                    Some(StoreItem::HtmlNodeList(ns)) => ns.len() as i32,
                    _ => -1,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "get",
            |mut c: Caller<'_, HostState<'_>>, rid: i32, idx: u32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.get(idx as usize).cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.get(idx as usize).cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "first",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.first().cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.first().cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "last",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let item = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElementList(els)) => {
                        els.last().cloned().map(StoreItem::HtmlElement)
                    }
                    Some(StoreItem::HtmlNodeList(ns)) => {
                        ns.last().cloned().map(StoreItem::HtmlNode)
                    }
                    _ => return -1,
                };
                match item {
                    Some(it) => c.data_mut().insert(it),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "children",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.element_ref().map(|el| {
                        el.children()
                            .filter(|ch| ch.value().is_element())
                            .map(|ch| e.child(ch.id()))
                            .collect::<Vec<_>>()
                    }),
                    _ => return -1,
                };
                match list {
                    Some(v) => c.data_mut().insert(StoreItem::HtmlElementList(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "child_nodes",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let list = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) | Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .map(|n| n.children().map(|ch| e.child(ch.id())).collect::<Vec<_>>()),
                    _ => return -1,
                };
                match list {
                    Some(v) => c.data_mut().insert(StoreItem::HtmlNodeList(v)),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "parent",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let parent = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.parent())
                        .map(|p| StoreItem::HtmlElement(e.child(p.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.parent())
                        .map(|p| StoreItem::HtmlNode(e.child(p.id()))),
                    _ => return -1,
                };
                match parent {
                    Some(p) => c.data_mut().insert(p),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "siblings",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let sibs = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e.html.tree.get(e.id).map(|n| {
                        let mut prev: Vec<_> = n
                            .prev_siblings()
                            .filter(|s| s.value().is_element())
                            .map(|s| e.child(s.id()))
                            .collect();
                        prev.reverse();
                        prev.extend(
                            n.next_siblings()
                                .filter(|s| s.value().is_element())
                                .map(|s| e.child(s.id())),
                        );
                        StoreItem::HtmlElementList(prev)
                    }),
                    Some(StoreItem::HtmlNode(e)) => e.html.tree.get(e.id).map(|n| {
                        let mut prev: Vec<_> = n.prev_siblings().map(|s| e.child(s.id())).collect();
                        prev.reverse();
                        prev.extend(n.next_siblings().map(|s| e.child(s.id())));
                        StoreItem::HtmlNodeList(prev)
                    }),
                    _ => return -1,
                };
                match sibs {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "next",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let next = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.next_siblings().find(|s| s.value().is_element()))
                        .map(|s| StoreItem::HtmlElement(e.child(s.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.next_sibling())
                        .map(|s| StoreItem::HtmlNode(e.child(s.id()))),
                    _ => return -1,
                };
                match next {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "html",
            "previous",
            |mut c: Caller<'_, HostState<'_>>, rid: i32| -> i32 {
                let prev = match c.data().store.get(&rid) {
                    Some(StoreItem::HtmlElement(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.prev_siblings().find(|s| s.value().is_element()))
                        .map(|s| StoreItem::HtmlElement(e.child(s.id()))),
                    Some(StoreItem::HtmlNode(e)) => e
                        .html
                        .tree
                        .get(e.id)
                        .and_then(|n| n.prev_sibling())
                        .map(|s| StoreItem::HtmlNode(e.child(s.id()))),
                    _ => return -1,
                };
                match prev {
                    Some(s) => c.data_mut().insert(s),
                    None => -5,
                }
            },
        )
        .map_err(map_err)?;

    // Mutation DOM functions (read-only scraper returns -1 matching aidoku-test-runner)
    linker
        .func_wrap(
            "html",
            "set_attr",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _kp: u32,
             _kl: u32,
             _vp: u32,
             _vl: u32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    for name in [
        "remove_attr",
        "set_text",
        "set_html",
        "prepend",
        "append",
        "add_class",
        "remove_class",
    ] {
        linker
            .func_wrap(
                "html",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -1 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "html",
            "remove",
            |_c: Caller<'_, HostState<'_>>, _r: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn register_js_and_canvas_stubs(linker: &mut Linker<HostState<'_>>) -> Result<(), SourceError> {
    let map_err = |e: wasmi::errors::LinkerError| {
        SourceError::Runtime(format!("WASM stub linker error: {e}"))
    };

    // js
    linker
        .func_wrap(
            "js",
            "context_create",
            |_c: Caller<'_, HostState<'_>>| -> i32 { -2 },
        )
        .map_err(map_err)?;
    for name in ["context_eval", "context_eval_async", "context_get"] {
        linker
            .func_wrap(
                "js",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "js",
            "webview_create",
            |_c: Caller<'_, HostState<'_>>| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_set_rule_list",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_load",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _req: i32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_load_html",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _hp: u32,
             _hl: u32,
             _bp: u32,
             _bl: u32|
             -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_wait_for_load",
            |_c: Caller<'_, HostState<'_>>, _r: i32| {},
        )
        .map_err(map_err)?;
    for name in ["webview_eval", "webview_eval_async"] {
        linker
            .func_wrap(
                "js",
                name,
                |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32| -> i32 { -2 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "js",
            "webview_add_user_script",
            |_c: Caller<'_, HostState<'_>>, _r: i32, _p: u32, _l: u32, _e: i32, _m: i32| -> i32 {
                -2
            },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_get_cookies",
            |_c: Caller<'_, HostState<'_>>, _r: i32| -> i32 { -2 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "js",
            "webview_delete_cookie",
            |_c: Caller<'_, HostState<'_>>,
             _r: i32,
             _np: u32,
             _nl: u32,
             _vp: u32,
             _vl: u32,
             _dp: u32,
             _dl: u32|
             -> i32 { -2 },
        )
        .map_err(map_err)?;

    // canvas
    linker
        .func_wrap(
            "canvas",
            "new_context",
            |_c: Caller<'_, HostState<'_>>, _w: f32, _h: f32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "set_transform",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _tx: f32,
             _ty: f32,
             _sx: f32,
             _sy: f32,
             _rot: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "draw_image",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _img: i32,
             _dx: f32,
             _dy: f32,
             _dw: f32,
             _dh: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "copy_image",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _img: i32,
             _sx: f32,
             _sy: f32,
             _sw: f32,
             _sh: f32,
             _dx: f32,
             _dy: f32,
             _dw: f32,
             _dh: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "fill",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _path: u32,
             _r: f32,
             _g: f32,
             _b: f32,
             _a: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "stroke",
            |_c: Caller<'_, HostState<'_>>, _ctx: i32, _path: u32, _style: u32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "draw_text",
            |_c: Caller<'_, HostState<'_>>,
             _ctx: i32,
             _tp: u32,
             _tl: u32,
             _sz: f32,
             _x: f32,
             _y: f32,
             _f: i32,
             _r: f32,
             _g: f32,
             _b: f32,
             _a: f32|
             -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image",
            |_c: Caller<'_, HostState<'_>>, _ctx: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    for name in ["new_font", "load_font", "new_image"] {
        linker
            .func_wrap(
                "canvas",
                name,
                |_c: Caller<'_, HostState<'_>>, _p: u32, _l: u32| -> i32 { -1 },
            )
            .map_err(map_err)?;
    }
    linker
        .func_wrap(
            "canvas",
            "system_font",
            |_c: Caller<'_, HostState<'_>>, _w: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_data",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> i32 { -1 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_width",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> f32 { 0.0 },
        )
        .map_err(map_err)?;
    linker
        .func_wrap(
            "canvas",
            "get_image_height",
            |_c: Caller<'_, HostState<'_>>, _img: i32| -> f32 { 0.0 },
        )
        .map_err(map_err)?;

    Ok(())
}

fn swift_date_format_to_chrono(format: &str) -> String {
    let mut out = String::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            'y' => {
                let mut n = 1;
                while chars.peek() == Some(&'y') {
                    chars.next();
                    n += 1;
                }
                out.push_str(if n == 2 { "%y" } else { "%Y" });
            }
            'M' => {
                let mut n = 1;
                while chars.peek() == Some(&'M') {
                    chars.next();
                    n += 1;
                }
                out.push_str(match n {
                    1 | 2 => "%m",
                    3 => "%b",
                    _ => "%B",
                });
            }
            'd' => {
                while chars.peek() == Some(&'d') {
                    chars.next();
                }
                out.push_str("%d");
            }
            'H' => {
                while chars.peek() == Some(&'H') {
                    chars.next();
                }
                out.push_str("%H");
            }
            'h' => {
                while chars.peek() == Some(&'h') {
                    chars.next();
                }
                out.push_str("%I");
            }
            'm' => {
                while chars.peek() == Some(&'m') {
                    chars.next();
                }
                out.push_str("%M");
            }
            's' => {
                while chars.peek() == Some(&'s') {
                    chars.next();
                }
                out.push_str("%S");
            }
            'a' => out.push_str("%p"),
            'z' | 'Z' => {
                while chars.peek() == Some(&c) {
                    chars.next();
                }
                out.push_str("%z");
            }
            '\'' => {
                for lit in chars.by_ref() {
                    if lit == '\'' {
                        break;
                    }
                    out.push(lit);
                }
            }
            other => out.push(other),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Instantiation & Result Decoding Helpers
// ---------------------------------------------------------------------------

struct RunningAidoku<'a> {
    store: Store<HostState<'a>>,
    instance: wasmi::Instance,
    memory: Memory,
    info: RawSourceInfo,
}

impl<'a> RunningAidoku<'a> {
    fn boot(
        aix_bytes: &[u8],
        http: &'a dyn AidokuHttpClient,
        extra_defaults: Option<&HashMap<String, serde_json::Value>>,
    ) -> Result<Self, SourceError> {
        let mut extracted = extract_aix(aix_bytes)?;
        if let Some(extra) = extra_defaults {
            for (k, v) in extra {
                if let Some(dv) = json_to_default_value(v) {
                    extracted.default_settings.insert(k.clone(), dv);
                }
            }
        }

        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine, &extracted.wasm_bytes)
            .map_err(|e| SourceError::InvalidManifest(format!("Invalid Aidoku WASM: {e}")))?;

        let mut store = Store::new(&engine, HostState::new(http, extracted.default_settings));
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(AIDOKU_DEFAULT_FUEL)
            .map_err(|e| SourceError::Runtime(format!("Failed setting WASM fuel: {e}")))?;

        let mut linker = Linker::new(&engine);
        register_aidoku_imports(&mut linker)?;
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| SourceError::Runtime(format!("Aidoku WASM instantiation failed: {e}")))?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| SourceError::InvalidManifest("Missing WASM memory export".into()))?;

        if let Ok(start_fn) = instance.get_typed_func::<(), ()>(&store, "start") {
            start_fn
                .call(&mut store, ())
                .map_err(|e| SourceError::Runtime(format!("Aidoku start() trapped: {e}")))?;
        }

        Ok(Self {
            store,
            instance,
            memory,
            info: extracted.info,
        })
    }

    fn decode_result<T: for<'de> Deserialize<'de>>(&mut self, ptr: i32) -> Result<T, SourceError> {
        if let Some(host) = self.store.data().challenge_host.clone() {
            return Err(SourceError::ChallengeRequired(host));
        }
        if ptr <= 0 {
            return Err(SourceError::Runtime(format!(
                "Aidoku source returned error code {ptr}"
            )));
        }
        let mut header = [0u8; 8];
        self.memory
            .read(&self.store, ptr as usize, &mut header)
            .map_err(|e| {
                SourceError::Runtime(format!("Failed reading Aidoku result header: {e}"))
            })?;
        let first = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        if first == -1 {
            let mut len_buf = [0u8; 4];
            self.memory
                .read(&self.store, (ptr as usize) + 8, &mut len_buf)
                .map_err(|e| SourceError::Runtime(format!("Failed reading error len: {e}")))?;
            let raw_len = i32::from_le_bytes(len_buf);
            let total_len = raw_len.clamp(12, 64 * 1024) as usize;
            let mut msg_bytes = vec![0u8; total_len - 12];
            let _ = self
                .memory
                .read(&self.store, (ptr as usize) + 12, &mut msg_bytes);
            self.free_result(ptr);
            let msg = String::from_utf8_lossy(&msg_bytes).to_string();
            return Err(SourceError::Runtime(format!("Aidoku source error: {msg}")));
        }
        if first < 8 || (first as usize) > 16 * 1024 * 1024 {
            self.free_result(ptr);
            return Err(SourceError::Runtime(format!(
                "Invalid Aidoku result length {first}"
            )));
        }
        let payload_len = (first as usize) - 8;
        let mut payload = vec![0u8; payload_len];
        self.memory
            .read(&self.store, (ptr as usize) + 8, &mut payload)
            .map_err(|e| SourceError::Runtime(format!("Failed reading Aidoku payload: {e}")))?;
        self.free_result(ptr);

        postcard::from_bytes::<T>(&payload)
            .map_err(|e| SourceError::Runtime(format!("Failed decoding Aidoku postcard: {e}")))
    }

    fn free_result(&mut self, ptr: i32) {
        if let Ok(free_fn) = self
            .instance
            .get_typed_func::<i32, ()>(&self.store, "free_result")
        {
            let _ = free_fn.call(&mut self.store, ptr);
        }
    }
}

fn wire_manga_to_search_item(m: WireManga) -> SourceMangaItem {
    let author = m.authors.and_then(|a| {
        let joined = a.join(", ");
        if joined.is_empty() {
            None
        } else {
            Some(joined)
        }
    });
    let canonical_tags = m
        .tags
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| TagNormalizer::canonicalize(&t).map(|c| c.id))
        .collect();
    let url = m.url.unwrap_or_else(|| m.key.clone());
    SourceMangaItem {
        id: m.key,
        url,
        title: m.title,
        author,
        thumbnail_url: m.cover,
        canonical_tags,
    }
}

// ---------------------------------------------------------------------------
// Public High-Level Operations
// ---------------------------------------------------------------------------

pub fn aidoku_search(
    aix_bytes: &[u8],
    query: Option<&str>,
    page: u32,
    listing_id: Option<&str>,
    allow_nsfw: bool,
    extra_defaults: Option<&HashMap<String, serde_json::Value>>,
    http: &dyn AidokuHttpClient,
) -> Result<SourceSearchPage, SourceError> {
    let mut rt = RunningAidoku::boot(aix_bytes, http, extra_defaults)?;
    if AidokuContentRating::from_u8(rt.info.content_rating).is_nsfw() && !allow_nsfw {
        return Err(SourceError::NsfwBlocked(rt.info.id));
    }

    let safe_page = page.max(1) as i32;
    let ptr = if let Some(lid) = listing_id.filter(|s| !s.is_empty()) {
        if let Ok(list_fn) = rt
            .instance
            .get_typed_func::<(i32, i32), i32>(&rt.store, "get_manga_list")
        {
            let listing = WireListing {
                id: lid.to_string(),
                name: lid.to_string(),
                kind: WireListingKind::Default,
            };
            let list_rid = rt.store.data_mut().insert_encoded(&listing);
            let res = list_fn
                .call(&mut rt.store, (list_rid, safe_page))
                .map_err(|e| SourceError::Runtime(format!("get_manga_list trapped: {e}")))?;
            rt.store.data_mut().store.remove(&list_rid);
            res
        } else {
            call_search(&mut rt, query, safe_page)?
        }
    } else {
        call_search(&mut rt, query, safe_page)?
    };

    let page_res: WireMangaPageResult = rt.decode_result(ptr)?;
    let items = page_res
        .entries
        .into_iter()
        .map(wire_manga_to_search_item)
        .collect();
    Ok(SourceSearchPage {
        has_next_page: page_res.has_next_page,
        items,
    })
}

fn call_search(
    rt: &mut RunningAidoku<'_>,
    query: Option<&str>,
    page: i32,
) -> Result<i32, SourceError> {
    let search_fn = rt
        .instance
        .get_typed_func::<(i32, i32, i32), i32>(&rt.store, "get_search_manga_list")
        .map_err(|e| SourceError::InvalidManifest(format!("Missing get_search_manga_list: {e}")))?;
    let q_rid = match query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => rt.store.data_mut().insert(StoreItem::String(q.to_string())),
        None => -1,
    };
    let filters: Vec<WireFilterValue> = Vec::new();
    let f_rid = rt.store.data_mut().insert_encoded(&filters);
    let ptr = search_fn
        .call(&mut rt.store, (q_rid, page, f_rid))
        .map_err(|e| SourceError::Runtime(format!("get_search_manga_list trapped: {e}")))?;
    if q_rid > 0 {
        rt.store.data_mut().store.remove(&q_rid);
    }
    rt.store.data_mut().store.remove(&f_rid);
    Ok(ptr)
}

pub fn aidoku_manga_update(
    aix_bytes: &[u8],
    manga_key: &str,
    needs_details: bool,
    needs_chapters: bool,
    allow_nsfw: bool,
    extra_defaults: Option<&HashMap<String, serde_json::Value>>,
    http: &dyn AidokuHttpClient,
) -> Result<AidokuMangaUpdate, SourceError> {
    let mut rt = RunningAidoku::boot(aix_bytes, http, extra_defaults)?;
    if AidokuContentRating::from_u8(rt.info.content_rating).is_nsfw() && !allow_nsfw {
        return Err(SourceError::NsfwBlocked(rt.info.id));
    }

    let update_fn = rt
        .instance
        .get_typed_func::<(i32, i32, i32), i32>(&rt.store, "get_manga_update")
        .map_err(|e| SourceError::InvalidManifest(format!("Missing get_manga_update: {e}")))?;

    let input = WireManga {
        key: manga_key.to_string(),
        ..Default::default()
    };
    let m_rid = rt.store.data_mut().insert_encoded(&input);
    let ptr = update_fn
        .call(
            &mut rt.store,
            (m_rid, i32::from(needs_details), i32::from(needs_chapters)),
        )
        .map_err(|e| SourceError::Runtime(format!("get_manga_update trapped: {e}")))?;
    rt.store.data_mut().store.remove(&m_rid);

    let updated: WireManga = rt.decode_result(ptr)?;
    let canonical_tags = updated
        .tags
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| TagNormalizer::canonicalize(&t).map(|c| c.id))
        .collect();
    let chapters = updated
        .chapters
        .unwrap_or_default()
        .into_iter()
        .map(|ch| {
            let display_name = match (ch.title.as_deref(), ch.chapter_number) {
                (Some(t), Some(num)) if !t.trim().is_empty() => format!("Ch. {num} — {}", t.trim()),
                (Some(t), None) if !t.trim().is_empty() => t.trim().to_string(),
                (_, Some(num)) => format!("Chapter {num}"),
                _ => ch.key.clone(),
            };
            let chapter_number = ch
                .chapter_number
                .map(|n| n as f64)
                .or_else(|| ChapterNumberNormalizer::parse(&display_name, None).number);
            let scanlator = ch.scanlators.and_then(|s| {
                let joined = s.join(", ");
                if joined.is_empty() {
                    None
                } else {
                    Some(joined)
                }
            });
            SourceChapterItem {
                id: ch.key.clone(),
                url: ch.url.unwrap_or(ch.key),
                name: display_name,
                chapter_number,
                scanlator,
            }
        })
        .collect();

    Ok(AidokuMangaUpdate {
        manga: AidokuMangaDetails {
            key: updated.key,
            title: updated.title,
            cover: updated.cover,
            author: updated
                .authors
                .map(|v| v.join(", "))
                .filter(|s| !s.is_empty()),
            artist: updated
                .artists
                .map(|v| v.join(", "))
                .filter(|s| !s.is_empty()),
            description: updated.description,
            url: updated.url,
            status: updated.status as u8,
            canonical_tags,
        },
        chapters,
    })
}

pub fn aidoku_page_list(
    aix_bytes: &[u8],
    manga_key: &str,
    chapter_key: &str,
    allow_nsfw: bool,
    extra_defaults: Option<&HashMap<String, serde_json::Value>>,
    http: &dyn AidokuHttpClient,
) -> Result<AidokuPageResult, SourceError> {
    let mut rt = RunningAidoku::boot(aix_bytes, http, extra_defaults)?;
    if AidokuContentRating::from_u8(rt.info.content_rating).is_nsfw() && !allow_nsfw {
        return Err(SourceError::NsfwBlocked(rt.info.id));
    }

    let pages_fn = rt
        .instance
        .get_typed_func::<(i32, i32), i32>(&rt.store, "get_page_list")
        .map_err(|e| SourceError::InvalidManifest(format!("Missing get_page_list: {e}")))?;

    let manga = WireManga {
        key: manga_key.to_string(),
        ..Default::default()
    };
    let chapter = WireChapter {
        key: chapter_key.to_string(),
        ..Default::default()
    };
    let m_rid = rt.store.data_mut().insert_encoded(&manga);
    let c_rid = rt.store.data_mut().insert_encoded(&chapter);
    let ptr = pages_fn
        .call(&mut rt.store, (m_rid, c_rid))
        .map_err(|e| SourceError::Runtime(format!("get_page_list trapped: {e}")))?;
    rt.store.data_mut().store.remove(&m_rid);
    rt.store.data_mut().store.remove(&c_rid);

    let wire_pages: Vec<WirePage> = rt.decode_result(ptr)?;
    let mut page_urls = Vec::new();
    let mut page_headers: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    // Check if source exports get_image_request to attach Referer/custom headers per page
    let img_req_fn = rt
        .instance
        .get_typed_func::<(i32, i32), i32>(&rt.store, "get_image_request")
        .ok();

    for p in wire_pages {
        if let WirePageContent::Url(mut url, ctx) = p.content {
            if validate_https_no_ssrf(&url).is_ok() {
                if let Some(ref f) = img_req_fn {
                    let u_rid = rt.store.data_mut().insert(StoreItem::String(url.clone()));
                    let ctx_rid = match ctx {
                        Some(ref map) => rt.store.data_mut().insert_encoded(map),
                        None => -1,
                    };
                    if let Ok(req_rid) = f.call(&mut rt.store, (u_rid, ctx_rid)) {
                        if req_rid > 0 {
                            if let Some(StoreItem::Request(req)) =
                                rt.store.data().store.get(&req_rid)
                            {
                                if let Some(ref rewritten) = req.url {
                                    if validate_https_no_ssrf(rewritten).is_ok() {
                                        url = rewritten.clone();
                                    }
                                }
                                let clean_headers: BTreeMap<String, String> = req
                                    .headers
                                    .iter()
                                    .filter(|(k, v)| crate::is_valid_header(k, v))
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect();
                                if !clean_headers.is_empty() {
                                    page_headers.insert(url.clone(), clean_headers);
                                }
                            }
                            rt.store.data_mut().store.remove(&req_rid);
                        }
                    }
                    rt.store.data_mut().store.remove(&u_rid);
                    if ctx_rid > 0 {
                        rt.store.data_mut().store.remove(&ctx_rid);
                    }
                }
                page_urls.push(url);
            }
        }
    }

    Ok(AidokuPageResult {
        pages: SourcePageList {
            chapter_id: chapter_key.to_string(),
            page_urls,
        },
        page_headers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    struct MockHttp {
        responses: HashMap<String, (u16, String)>,
    }

    impl AidokuHttpClient for MockHttp {
        fn execute(&self, req: &AidokuHttpRequest) -> Result<AidokuHttpResponse, String> {
            let (status, body) = self
                .responses
                .get(&req.url)
                .cloned()
                .ok_or_else(|| format!("Unexpected URL: {}", req.url))?;
            Ok(AidokuHttpResponse {
                status,
                final_url: req.url.clone(),
                headers: BTreeMap::new(),
                body_base64: BASE64.encode(body.as_bytes()),
            })
        }
    }

    fn build_aix_zip(source_json: &str, wasm_bytes: &[u8]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zip.start_file("Payload/source.json", opts).unwrap();
            zip.write_all(source_json.as_bytes()).unwrap();
            zip.start_file("Payload/main.wasm", opts).unwrap();
            zip.write_all(wasm_bytes).unwrap();
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn parse_aidoku_source_list_resolves_relative_urls_and_isolates_nsfw() {
        let json = r#"{
            "name": "Community Aidoku Sources",
            "sources": [
                {
                    "id": "en.demo",
                    "name": "Demo Comics",
                    "version": 3,
                    "iconURL": "icons/en.demo-v3.png",
                    "downloadURL": "sources/en.demo-v3.aix",
                    "languages": ["en"],
                    "contentRating": 0,
                    "baseURL": "https://demo.example.org"
                },
                {
                    "id": "en.adult",
                    "name": "Adult Only",
                    "version": 1,
                    "iconURL": "icons/en.adult-v1.png",
                    "downloadURL": "sources/en.adult-v1.aix",
                    "languages": ["en"],
                    "contentRating": 2,
                    "baseURL": "https://adult.example.org"
                }
            ]
        }"#;
        let url = "https://aidoku-repo.example.org/index.min.json";

        let sfw = parse_aidoku_source_list(json, url, false).unwrap();
        assert_eq!(sfw.name, "Community Aidoku Sources");
        assert_eq!(sfw.sources.len(), 1);
        assert_eq!(sfw.sources[0].id, "en.demo");
        assert_eq!(
            sfw.sources[0].download_url,
            "https://aidoku-repo.example.org/sources/en.demo-v3.aix"
        );
        assert_eq!(
            sfw.sources[0].icon_url,
            "https://aidoku-repo.example.org/icons/en.demo-v3.png"
        );

        let all = parse_aidoku_source_list(json, url, true).unwrap();
        assert_eq!(all.sources.len(), 2);
        assert!(all.sources[1].is_nsfw);
    }

    #[test]
    fn aidoku_runtime_executes_search_update_and_pages_with_net_and_html_imports() {
        // Build postcard-encoded WireMangaPageResult, WireManga, and Vec<WirePage>
        let search_res = WireMangaPageResult {
            entries: vec![WireManga {
                key: "solo-1".into(),
                title: "Solo Aidoku".into(),
                cover: Some("https://cdn.example.org/cover.webp".into()),
                authors: Some(vec!["Chugong".into()]),
                tags: Some(vec!["Fantasy".into(), "Aksi".into()]),
                url: Some("https://reader.example.org/series/solo-1".into()),
                ..Default::default()
            }],
            has_next_page: true,
        };
        let mut search_buf = vec![0u8; 8];
        search_buf.extend_from_slice(&postcard::to_allocvec(&search_res).unwrap());
        let s_len = (search_buf.len() as i32).to_le_bytes();
        search_buf[0..4].copy_from_slice(&s_len);
        search_buf[4..8].copy_from_slice(&s_len);

        let update_res = WireManga {
            key: "solo-1".into(),
            title: "Solo Aidoku".into(),
            description: Some("Test synopsis".into()),
            status: WireMangaStatus::Ongoing,
            chapters: Some(vec![WireChapter {
                key: "ch-12-5".into(),
                title: Some("Extra".into()),
                chapter_number: Some(12.5),
                scanlators: Some(vec!["IDScan".into()]),
                url: Some("https://reader.example.org/read/ch-12-5".into()),
                ..Default::default()
            }]),
            ..Default::default()
        };
        let mut update_buf = vec![0u8; 8];
        update_buf.extend_from_slice(&postcard::to_allocvec(&update_res).unwrap());
        let u_len = (update_buf.len() as i32).to_le_bytes();
        update_buf[0..4].copy_from_slice(&u_len);
        update_buf[4..8].copy_from_slice(&u_len);

        let pages_res = vec![WirePage {
            content: WirePageContent::Url("https://cdn.example.org/p1.webp".into(), None),
            thumbnail: None,
            has_description: false,
            description: None,
        }];
        let mut pages_buf = vec![0u8; 8];
        pages_buf.extend_from_slice(&postcard::to_allocvec(&pages_res).unwrap());
        let p_len = (pages_buf.len() as i32).to_le_bytes();
        pages_buf[0..4].copy_from_slice(&p_len);
        pages_buf[4..8].copy_from_slice(&p_len);

        fn wat_hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("\\{:02x}", b)).collect()
        }

        let target_url = "https://reader.example.org/search";
        let wat_src = format!(
            r#"(module
                (import "net" "init" (func $net_init (param i32) (result i32)))
                (import "net" "set_url" (func $net_set_url (param i32 i32 i32) (result i32)))
                (import "net" "send" (func $net_send (param i32) (result i32)))
                (import "net" "html" (func $net_html (param i32) (result i32)))
                (import "html" "select_first" (func $html_sel (param i32 i32 i32) (result i32)))
                (import "std" "destroy" (func $std_destroy (param i32)))
                (memory (export "memory") 2)
                (data (i32.const 1024) "{url_hex}")
                (data (i32.const 1200) "h1.ok")
                (data (i32.const 2048) "{search_hex}")
                (data (i32.const 4096) "{update_hex}")
                (data (i32.const 6144) "{pages_hex}")
                (func (export "start"))
                (func (export "free_result") (param i32))
                (func (export "get_search_manga_list") (param i32 i32 i32) (result i32)
                    (local $req i32)
                    (local $doc i32)
                    (local $el i32)
                    (local.set $req (call $net_init (i32.const 0)))
                    (drop (call $net_set_url (local.get $req) (i32.const 1024) (i32.const {url_len})))
                    (if (i32.ne (call $net_send (local.get $req)) (i32.const 0))
                        (then (return (i32.const -10))))
                    (local.set $doc (call $net_html (local.get $req)))
                    (local.set $el (call $html_sel (local.get $doc) (i32.const 1200) (i32.const 5)))
                    (if (i32.lt_s (local.get $el) (i32.const 0))
                        (then (return (i32.const -5))))
                    (call $std_destroy (local.get $el))
                    (call $std_destroy (local.get $doc))
                    (call $std_destroy (local.get $req))
                    (i32.const 2048)
                )
                (func (export "get_manga_update") (param i32 i32 i32) (result i32)
                    (i32.const 4096)
                )
                (func (export "get_page_list") (param i32 i32) (result i32)
                    (i32.const 6144)
                )
            )"#,
            url_hex = wat_hex(target_url.as_bytes()),
            url_len = target_url.len(),
            search_hex = wat_hex(&search_buf),
            update_hex = wat_hex(&update_buf),
            pages_hex = wat_hex(&pages_buf),
        );

        let wasm = wat::parse_str(&wat_src).unwrap();
        let source_json = r#"{"info":{"id":"en.solo","name":"Solo Aidoku","version":1,"url":"https://reader.example.org","contentRating":0,"languages":["en"]}}"#;
        let aix = build_aix_zip(source_json, &wasm);

        let info = inspect_aidoku_aix(&aix).unwrap();
        assert_eq!(info.id, "en.solo");
        assert!(!info.is_nsfw);

        let mut responses = HashMap::new();
        responses.insert(
            target_url.to_string(),
            (
                200,
                "<html><body><h1 class=\"ok\">Hello Aidoku</h1></body></html>".into(),
            ),
        );
        let mock_http = MockHttp { responses };

        let page = aidoku_search(&aix, Some("solo"), 1, None, false, None, &mock_http).unwrap();
        assert!(page.has_next_page);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].title, "Solo Aidoku");
        assert_eq!(page.items[0].canonical_tags, vec!["fantasy", "action"]);

        let upd = aidoku_manga_update(&aix, "solo-1", true, true, false, None, &mock_http).unwrap();
        assert_eq!(upd.manga.description.as_deref(), Some("Test synopsis"));
        assert_eq!(upd.chapters.len(), 1);
        assert_eq!(upd.chapters[0].chapter_number, Some(12.5));
        assert_eq!(upd.chapters[0].scanlator.as_deref(), Some("IDScan"));

        let pages = aidoku_page_list(&aix, "solo-1", "ch-12-5", false, None, &mock_http).unwrap();
        assert_eq!(
            pages.pages.page_urls,
            vec!["https://cdn.example.org/p1.webp"]
        );
    }
}
