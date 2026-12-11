//! Standalone sandboxed source plugin host (`msync-sources` v2).
//!
//! Enables non-Android MSync clients (HarmonyOS NEXT, iOS, Desktop, Browser) to run portable,
//! capability-sandboxed content source plugins without requiring a companion server:
//! - Strict `NsfwPolicy` enforcement per active profile (`BLOCK` never lists or runs NSFW plugins)
//! - Host-allowlist + HTTPS-only + private-IP/SSRF guard on every outbound request
//! - Per-plugin sliding-window rate limiting
//! - Zero anti-bot/CAPTCHA bypass (interactive challenges return `ChallengeRequired` for host WebView)

#[cfg(feature = "aidoku")]
pub mod aidoku;
pub mod html;
pub mod repo;
pub mod wasm_plugin;

#[cfg(feature = "aidoku")]
pub use aidoku::{
    aidoku_manga_update, aidoku_page_list, aidoku_search, inspect_aidoku_aix,
    parse_aidoku_source_list, AidokuAixInfo, AidokuContentRating, AidokuHttpClient,
    AidokuHttpRequest, AidokuHttpResponse, AidokuMangaDetails, AidokuMangaUpdate, AidokuPageResult,
    AidokuRepoEntry, AidokuRepoSummary,
};
pub use html::{
    resolve_relative_url, DeclarativeHtmlPluginConfig, DeclarativeHtmlSourcePlugin,
    HtmlChapterSelectors, HtmlPageSelectors, HtmlSearchSelectors,
};
pub use repo::{
    sha256_hex, sign_repo_index, verify_plugin_bundle_hash, verify_signed_repo_index,
    PluginRepoEntry, PluginRepoIndex, SignedPluginRepoIndex, SourcePluginKind, VerifiedPluginRepo,
    REPO_SCHEMA_VERSION,
};
pub use wasm_plugin::{
    WasmSandboxPluginConfig, WasmSandboxSourcePlugin, DEFAULT_WASM_MAX_FUEL,
    DEFAULT_WASM_MAX_MEMORY_PAGES, HARD_CAP_WASM_MAX_FUEL, HARD_CAP_WASM_MAX_MEMORY_PAGES,
};

use msync_canon::TagNormalizer;
use msync_profile::NsfwPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use thiserror::Error;

pub const PLUGIN_ABI_VERSION: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SourceError {
    #[error("Unsupported plugin ABI version {0} (expected {PLUGIN_ABI_VERSION})")]
    UnsupportedAbi(u32),
    #[error("Invalid plugin manifest: {0}")]
    InvalidManifest(String),
    #[error("Signature or integrity verification failed: {0}")]
    SignatureInvalid(String),
    #[error("Plugin not found: {0}")]
    PluginNotFound(String),
    #[error("NSFW source '{0}' is blocked by active profile policy")]
    NsfwBlocked(String),
    #[error("URL scheme must be https: {0}")]
    InsecureScheme(String),
    #[error("Blocked private/loopback/link-local host: {0}")]
    PrivateIpBlocked(String),
    #[error("Host '{host}' is not in plugin allowed_hosts")]
    HostNotAllowed { host: String },
    #[error("Plugin '{0}' exceeded rate limit")]
    RateLimited(String),
    #[error("Interactive WebView verification required for domain '{0}'")]
    ChallengeRequired(String),
    #[error("HTTP/Runtime error: {0}")]
    Runtime(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcePluginManifest {
    pub plugin_id: String,
    pub name: String,
    pub lang: String,
    pub version: String,
    #[serde(default = "default_abi_version")]
    pub abi_version: u32,
    #[serde(default)]
    pub is_nsfw: bool,
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_rpm")]
    pub max_requests_per_minute: u32,
}

fn default_abi_version() -> u32 {
    PLUGIN_ABI_VERSION
}

fn default_rpm() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceMangaItem {
    pub id: String,
    pub url: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    #[serde(default)]
    pub canonical_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceSearchPage {
    pub has_next_page: bool,
    pub items: Vec<SourceMangaItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceChapterItem {
    pub id: String,
    pub url: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_number: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanlator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcePageList {
    pub chapter_id: String,
    pub page_urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseData {
    pub status: u16,
    pub body: String,
}

pub trait SandboxedHttpClient: Send + Sync {
    fn execute(&self, req: &HttpRequestSpec) -> Result<HttpResponseData, SourceError>;
}

fn is_private_ipv4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
}

/// Validates an outbound plugin URL against HTTPS-only, SSRF/private-IP, and host allowlist rules.
pub fn validate_sandboxed_url(url: &str, allowed_hosts: &[String]) -> Result<String, SourceError> {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) || trimmed.contains('\\') {
        return Err(SourceError::HostNotAllowed {
            host: trimmed.to_string(),
        });
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(SourceError::InsecureScheme(trimmed.to_string()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SourceError::HostNotAllowed {
            host: authority.to_string(),
        });
    }

    // Extract host (handling bracketed IPv6 or host:port)
    let host_raw = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err(SourceError::HostNotAllowed {
                host: authority.to_string(),
            });
        };
        &after_bracket[..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(SourceError::HostNotAllowed { host });
    }

    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(SourceError::PrivateIpBlocked(host));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let is_private = match ip {
            IpAddr::V4(v4) => is_private_ipv4(v4),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some_and(is_private_ipv4)
                    || v6.to_ipv4().is_some_and(is_private_ipv4)
            }
        };
        if is_private {
            return Err(SourceError::PrivateIpBlocked(host));
        }
    }

    let allowed = allowed_hosts.iter().any(|pattern| {
        let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        !p.is_empty() && (host == p || host.ends_with(&format!(".{p}")))
    });
    if !allowed {
        return Err(SourceError::HostNotAllowed { host });
    }
    Ok(host)
}

struct GuardedHttpClient<'a> {
    inner: &'a dyn SandboxedHttpClient,
    allowed_hosts: &'a [String],
}

impl<'a> SandboxedHttpClient for GuardedHttpClient<'a> {
    fn execute(&self, req: &HttpRequestSpec) -> Result<HttpResponseData, SourceError> {
        let host = validate_sandboxed_url(&req.url, self.allowed_hosts)?;
        let resp = self.inner.execute(req)?;
        if resp.status == 403 || resp.status == 503 {
            let lower = resp.body.to_ascii_lowercase();
            if lower.contains("cf-challenge")
                || lower.contains("just a moment")
                || lower.contains("turnstile")
            {
                return Err(SourceError::ChallengeRequired(host));
            }
        }
        Ok(resp)
    }
}

pub trait ContentSourceProvider: Send + Sync {
    fn manifest(&self) -> &SourcePluginManifest;
    fn search(
        &self,
        query: &str,
        page: u32,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourceSearchPage, SourceError>;
    fn chapters(
        &self,
        manga_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<Vec<SourceChapterItem>, SourceError>;
    fn pages(
        &self,
        chapter_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourcePageList, SourceError>;
}

/// Portable declarative JSON source plugin (zero arbitrary code execution) for REST/JSON endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeJsonPluginConfig {
    pub manifest: SourcePluginManifest,
    pub search_url_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub popular_url_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_url_template: Option<String>,
    pub chapters_url_template: String,
    pub pages_url_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Optional JSON response schema (`"msync"` default, or `"heancms"` for HeanCMS / Iken APIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_format: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

pub struct DeclarativeJsonSourcePlugin {
    config: DeclarativeJsonPluginConfig,
}

pub(crate) fn is_valid_header(k: &str, v: &str) -> bool {
    !k.trim().is_empty()
        && !k.chars().any(|c| c.is_control() || c == ':')
        && !v.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
}

pub(crate) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn detect_challenge_response(
    url: &str,
    resp: &HttpResponseData,
) -> Result<(), SourceError> {
    if resp.status == 403 || resp.status == 503 {
        let lower = resp.body.to_ascii_lowercase();
        if lower.contains("cf-challenge")
            || lower.contains("just a moment")
            || lower.contains("turnstile")
            || lower.contains("attention required")
        {
            let host = url
                .trim()
                .strip_prefix("https://")
                .and_then(|r| r.split(['/', '?', '#']).next())
                .unwrap_or(url)
                .to_ascii_lowercase();
            return Err(SourceError::ChallengeRequired(host));
        }
    }
    Ok(())
}

impl DeclarativeJsonSourcePlugin {
    pub fn new(config: DeclarativeJsonPluginConfig) -> Self {
        Self { config }
    }

    fn is_heancms(&self) -> bool {
        self.config
            .response_format
            .as_deref()
            .is_some_and(|f| f.eq_ignore_ascii_case("heancms") || f.eq_ignore_ascii_case("iken"))
    }

    fn merged_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::from([("Accept".into(), "application/json".into())]);
        if let Some(ref base) = self.config.base_url {
            let trimmed = base.trim();
            if !trimmed.is_empty() && is_valid_header("Referer", trimmed) {
                h.insert(
                    "Referer".into(),
                    format!("{}/", trimmed.trim_end_matches('/')),
                );
            }
        }
        for (k, v) in &self.config.headers {
            if is_valid_header(k, v) {
                h.insert(k.clone(), v.clone());
            }
        }
        h
    }

    pub fn build_search_request(
        &self,
        query: &str,
        page: u32,
    ) -> Result<HttpRequestSpec, SourceError> {
        self.build_search_request_with_filters(query, page, None, None, None)
    }

    pub fn build_search_request_with_filters(
        &self,
        query: &str,
        page: u32,
        sort: Option<&str>,
        status: Option<&str>,
        genre: Option<&str>,
    ) -> Result<HttpRequestSpec, SourceError> {
        let tpl = if query.trim().is_empty() {
            if sort.is_some_and(|s| s.eq_ignore_ascii_case("latest")) {
                self.config
                    .latest_url_template
                    .as_deref()
                    .or(self.config.popular_url_template.as_deref())
                    .unwrap_or(&self.config.search_url_template)
            } else {
                self.config
                    .popular_url_template
                    .as_deref()
                    .unwrap_or(&self.config.search_url_template)
            }
        } else {
            &self.config.search_url_template
        };
        let url = tpl
            .replace("{query}", &url_encode(query))
            .replace("{page}", &page.to_string())
            .replace("{sort}", &url_encode(sort.unwrap_or("")))
            .replace("{status}", &url_encode(status.unwrap_or("")))
            .replace("{genre}", &url_encode(genre.unwrap_or("")));
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn build_chapters_request(&self, manga_id: &str) -> Result<HttpRequestSpec, SourceError> {
        let url = self
            .config
            .chapters_url_template
            .replace("{mangaId}", &url_encode(manga_id));
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn build_pages_request(&self, chapter_id: &str) -> Result<HttpRequestSpec, SourceError> {
        let url = if chapter_id.contains('/') && self.is_heancms() {
            let encoded_path = chapter_id
                .split('/')
                .map(url_encode)
                .collect::<Vec<_>>()
                .join("/");
            self.config
                .pages_url_template
                .replace("{chapterId}", &encoded_path)
        } else {
            self.config
                .pages_url_template
                .replace("{chapterId}", &url_encode(chapter_id))
        };
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn parse_search_json(&self, body: &str) -> Result<SourceSearchPage, SourceError> {
        if self.is_heancms() {
            return self.parse_heancms_search(body);
        }
        let mut parsed: SourceSearchPage =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for item in &mut parsed.items {
            item.canonical_tags = TagNormalizer::canonicalize_list(&item.canonical_tags);
        }
        Ok(parsed)
    }

    pub fn parse_chapters_json(&self, body: &str) -> Result<Vec<SourceChapterItem>, SourceError> {
        if self.is_heancms() {
            return self.parse_heancms_chapters(body);
        }
        serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))
    }

    pub fn parse_pages_json(&self, body: &str) -> Result<SourcePageList, SourceError> {
        if self.is_heancms() {
            return self.parse_heancms_pages(body);
        }
        let parsed: SourcePageList =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for page_url in &parsed.page_urls {
            validate_sandboxed_url(page_url, &self.config.manifest.allowed_hosts)?;
        }
        Ok(parsed)
    }

    fn resolve_json_url(&self, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let candidate = if trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            let base = self.config.base_url.as_deref()?;
            resolve_relative_url(base, trimmed).ok()?
        };
        validate_sandboxed_url(&candidate, &self.config.manifest.allowed_hosts).ok()?;
        Some(candidate)
    }

    fn parse_heancms_search(&self, body: &str) -> Result<SourceSearchPage, SourceError> {
        let root: serde_json::Value =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        let arr = root
            .get("data")
            .or_else(|| root.get("posts"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let has_next_page = root
            .get("meta")
            .map(|m| {
                let cur = m.get("current_page").and_then(|v| v.as_u64()).unwrap_or(1);
                let last = m.get("last_page").and_then(|v| v.as_u64()).unwrap_or(1);
                cur < last
            })
            .unwrap_or(false);
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/');

        let mut items = Vec::new();
        for entry in arr {
            let slug = entry
                .get("series_slug")
                .or_else(|| entry.get("slug"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let title = entry
                .get("title")
                .or_else(|| entry.get("postTitle"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (Some(slug), Some(title)) = (slug, title) else {
                continue;
            };
            let thumb = entry
                .get("thumbnail")
                .or_else(|| entry.get("featuredImage"))
                .and_then(|v| v.as_str())
                .and_then(|s| self.resolve_json_url(s));
            let author = entry
                .get("author")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let raw_tags: Vec<String> = entry
                .get("tags")
                .or_else(|| entry.get("genres"))
                .and_then(|v| v.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|t| {
                            t.as_str()
                                .or_else(|| t.get("name").and_then(|n| n.as_str()))
                                .map(|s| s.to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let item_url = if !base.is_empty() {
                format!("{base}/series/{slug}")
            } else {
                slug.to_string()
            };
            items.push(SourceMangaItem {
                id: slug.to_string(),
                url: item_url,
                title: title.to_string(),
                author,
                thumbnail_url: thumb,
                canonical_tags: TagNormalizer::canonicalize_list(&raw_tags),
            });
        }
        Ok(SourceSearchPage {
            has_next_page,
            items,
        })
    }

    fn parse_heancms_chapters(&self, body: &str) -> Result<Vec<SourceChapterItem>, SourceError> {
        let root: serde_json::Value =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        let series_slug = root
            .get("series_slug")
            .or_else(|| root.get("slug"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let mut raw_chapters: Vec<&serde_json::Value> = Vec::new();
        if let Some(seasons) = root.get("seasons").and_then(|v| v.as_array()) {
            for season in seasons {
                if let Some(chs) = season.get("chapters").and_then(|v| v.as_array()) {
                    raw_chapters.extend(chs.iter());
                }
            }
        } else if let Some(chs) = root
            .get("chapters")
            .or_else(|| root.get("data"))
            .and_then(|v| v.as_array())
        {
            raw_chapters.extend(chs.iter());
        }

        let mut chapters = Vec::new();
        for ch in raw_chapters {
            let slug = ch
                .get("chapter_slug")
                .or_else(|| ch.get("slug"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let name = ch
                .get("chapter_name")
                .or_else(|| ch.get("name"))
                .or_else(|| ch.get("title"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (Some(slug), Some(name)) = (slug, name) else {
                continue;
            };
            let title_extra = ch
                .get("chapter_title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let full_name = match title_extra {
                Some(extra) if !name.contains(extra) => format!("{name} - {extra}"),
                _ => name.to_string(),
            };
            let id = if !series_slug.is_empty() && !slug.contains('/') {
                format!("{series_slug}/{slug}")
            } else {
                slug.to_string()
            };
            let parsed = msync_canon::ChapterNumberNormalizer::parse(&full_name, None);
            chapters.push(SourceChapterItem {
                id: id.clone(),
                url: id,
                name: full_name,
                chapter_number: parsed.number,
                scanlator: None,
            });
        }
        Ok(chapters)
    }

    fn parse_heancms_pages(&self, body: &str) -> Result<SourcePageList, SourceError> {
        let root: serde_json::Value =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        let images_val = root
            .get("chapter")
            .and_then(|c| c.get("chapter_data"))
            .and_then(|d| d.get("images"))
            .or_else(|| root.get("chapter_data").and_then(|d| d.get("images")))
            .or_else(|| root.get("data"))
            .or_else(|| root.get("images"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut page_urls = Vec::new();
        for img in images_val {
            let raw = img
                .as_str()
                .or_else(|| img.get("url").and_then(|u| u.as_str()));
            if let Some(raw_url) = raw {
                if let Some(resolved) = self.resolve_json_url(raw_url) {
                    if !page_urls.contains(&resolved) {
                        page_urls.push(resolved);
                    }
                }
            }
        }
        let chapter_id = root
            .get("chapter")
            .and_then(|c| c.get("chapter_slug"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(SourcePageList {
            chapter_id,
            page_urls,
        })
    }
}

impl ContentSourceProvider for DeclarativeJsonSourcePlugin {
    fn manifest(&self) -> &SourcePluginManifest {
        &self.config.manifest
    }

    fn search(
        &self,
        query: &str,
        page: u32,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourceSearchPage, SourceError> {
        let req = self.build_search_request(query, page)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Search failed with HTTP {}",
                resp.status
            )));
        }
        self.parse_search_json(&resp.body)
    }

    fn chapters(
        &self,
        manga_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<Vec<SourceChapterItem>, SourceError> {
        let req = self.build_chapters_request(manga_id)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Chapters failed with HTTP {}",
                resp.status
            )));
        }
        self.parse_chapters_json(&resp.body)
    }

    fn pages(
        &self,
        chapter_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourcePageList, SourceError> {
        let req = self.build_pages_request(chapter_id)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Pages failed with HTTP {}",
                resp.status
            )));
        }
        self.parse_pages_json(&resp.body)
    }
}

/// Portable non-APK plugin bundle distributed by separate BYOR repositories (`.msync-src.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PluginBundle {
    DeclarativeJson(Box<DeclarativeJsonPluginConfig>),
    DeclarativeHtml(Box<DeclarativeHtmlPluginConfig>),
    WasmSandbox(Box<WasmSandboxPluginConfig>),
}

impl PluginBundle {
    pub fn manifest(&self) -> &SourcePluginManifest {
        match self {
            Self::DeclarativeJson(cfg) => &cfg.manifest,
            Self::DeclarativeHtml(cfg) => &cfg.manifest,
            Self::WasmSandbox(cfg) => &cfg.manifest,
        }
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        let m = self.manifest();
        if m.abi_version != PLUGIN_ABI_VERSION {
            return Err(SourceError::UnsupportedAbi(m.abi_version));
        }
        if m.plugin_id.trim().is_empty() || m.allowed_hosts.is_empty() {
            return Err(SourceError::InvalidManifest(
                "pluginId and allowedHosts must be non-empty".into(),
            ));
        }
        match self {
            Self::DeclarativeJson(cfg) => {
                // Validate template origins when placeholders are substituted with dummy slugs.
                let plugin = DeclarativeJsonSourcePlugin::new((**cfg).clone());
                plugin.build_search_request("test", 1)?;
                plugin.build_chapters_request("test")?;
                plugin.build_pages_request("test")?;
            }
            Self::DeclarativeHtml(cfg) => {
                DeclarativeHtmlSourcePlugin::new((**cfg).clone()).validate()?;
            }
            Self::WasmSandbox(cfg) => {
                WasmSandboxSourcePlugin::new((**cfg).clone()).validate()?;
            }
        }
        Ok(())
    }

    pub fn into_provider(self) -> Result<Box<dyn ContentSourceProvider>, SourceError> {
        self.validate()?;
        Ok(match self {
            Self::DeclarativeJson(cfg) => Box::new(DeclarativeJsonSourcePlugin::new(*cfg)),
            Self::DeclarativeHtml(cfg) => Box::new(DeclarativeHtmlSourcePlugin::new(*cfg)),
            Self::WasmSandbox(cfg) => Box::new(WasmSandboxSourcePlugin::new(*cfg)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PluginAction {
    Search {
        query: String,
        page: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sort: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        genre: Option<String>,
        #[serde(
            default,
            rename = "hideLocked",
            alias = "hide_locked",
            skip_serializing_if = "Option::is_none"
        )]
        hide_locked: Option<bool>,
    },
    Chapters {
        #[serde(rename = "mangaId", alias = "manga_id")]
        manga_id: String,
    },
    Pages {
        #[serde(rename = "chapterId", alias = "chapter_id")]
        chapter_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PluginParsedOutput {
    Search { page: SourceSearchPage },
    Chapters { chapters: Vec<SourceChapterItem> },
    Pages { pages: SourcePageList },
}

/// Sans-I/O request builder: enforces `NsfwPolicy`, manifest validity, HTTPS-only, and SSRF/host
/// allowlist rules before returning the exact `HttpRequestSpec` for the host runtime to fetch.
pub fn build_plugin_request(
    bundle: &PluginBundle,
    nsfw_policy: NsfwPolicy,
    action: &PluginAction,
) -> Result<HttpRequestSpec, SourceError> {
    let m = bundle.manifest();
    if m.abi_version != PLUGIN_ABI_VERSION {
        return Err(SourceError::UnsupportedAbi(m.abi_version));
    }
    if m.plugin_id.trim().is_empty() || m.allowed_hosts.is_empty() {
        return Err(SourceError::InvalidManifest(
            "pluginId and allowedHosts must be non-empty".into(),
        ));
    }
    if m.is_nsfw && nsfw_policy == NsfwPolicy::Block {
        return Err(SourceError::NsfwBlocked(m.plugin_id.clone()));
    }
    match bundle {
        PluginBundle::DeclarativeJson(cfg) => {
            bundle.validate()?;
            let p = DeclarativeJsonSourcePlugin::new((**cfg).clone());
            match action {
                PluginAction::Search {
                    query,
                    page,
                    sort,
                    status,
                    genre,
                    ..
                } => p.build_search_request_with_filters(
                    query,
                    *page,
                    sort.as_deref(),
                    status.as_deref(),
                    genre.as_deref(),
                ),
                PluginAction::Chapters { manga_id } => p.build_chapters_request(manga_id),
                PluginAction::Pages { chapter_id } => p.build_pages_request(chapter_id),
            }
        }
        PluginBundle::DeclarativeHtml(cfg) => {
            bundle.validate()?;
            let p = DeclarativeHtmlSourcePlugin::new((**cfg).clone());
            match action {
                PluginAction::Search {
                    query,
                    page,
                    sort,
                    status,
                    genre,
                    ..
                } => p.build_search_request_with_filters(
                    query,
                    *page,
                    sort.as_deref(),
                    status.as_deref(),
                    genre.as_deref(),
                ),
                PluginAction::Chapters { manga_id } => p.build_chapters_request(manga_id),
                PluginAction::Pages { chapter_id } => p.build_pages_request(chapter_id),
            }
        }
        PluginBundle::WasmSandbox(cfg) => {
            // Avoid double-compiling the wasmi module: build_request enforces zero-import,
            // fuel/memory limits, method allowlist, header sanitization, and URL sandboxing.
            WasmSandboxSourcePlugin::new((**cfg).clone()).build_request(action)
        }
    }
}

/// Sans-I/O response parser: detects Cloudflare/Turnstile challenges (without bypassing),
/// parses JSON, HTML CSS selectors, or Tier-3 `wasmi` WASM plugins, normalizes tags/chapters,
/// and validates extracted URLs.
pub fn parse_plugin_response(
    bundle: &PluginBundle,
    action: &PluginAction,
    request_url: &str,
    response: &HttpResponseData,
) -> Result<PluginParsedOutput, SourceError> {
    validate_sandboxed_url(request_url, &bundle.manifest().allowed_hosts)?;
    detect_challenge_response(request_url, response)?;
    if response.status < 200 || response.status >= 300 {
        return Err(SourceError::Runtime(format!(
            "Upstream returned HTTP {}",
            response.status
        )));
    }
    match bundle {
        PluginBundle::DeclarativeJson(cfg) => {
            let p = DeclarativeJsonSourcePlugin::new((**cfg).clone());
            match action {
                PluginAction::Search { .. } => Ok(PluginParsedOutput::Search {
                    page: p.parse_search_json(&response.body)?,
                }),
                PluginAction::Chapters { .. } => Ok(PluginParsedOutput::Chapters {
                    chapters: p.parse_chapters_json(&response.body)?,
                }),
                PluginAction::Pages { .. } => Ok(PluginParsedOutput::Pages {
                    pages: p.parse_pages_json(&response.body)?,
                }),
            }
        }
        PluginBundle::DeclarativeHtml(cfg) => {
            let p = DeclarativeHtmlSourcePlugin::new((**cfg).clone());
            match action {
                PluginAction::Search { .. } => Ok(PluginParsedOutput::Search {
                    page: p.parse_search_html(&response.body)?,
                }),
                PluginAction::Chapters { .. } => Ok(PluginParsedOutput::Chapters {
                    chapters: p.parse_chapters_html(&response.body)?,
                }),
                PluginAction::Pages { chapter_id } => Ok(PluginParsedOutput::Pages {
                    pages: p.parse_pages_html(chapter_id, &response.body)?,
                }),
            }
        }
        PluginBundle::WasmSandbox(cfg) => WasmSandboxSourcePlugin::new((**cfg).clone())
            .parse_response(action, request_url, response),
    }
}

/// Host runtime managing registered source plugins with strict profile NSFW isolation,
/// outbound URL sandboxing, and per-plugin sliding-window rate limits.
#[derive(Default)]
pub struct SourcePluginHost {
    plugins: BTreeMap<String, Box<dyn ContentSourceProvider>>,
    rate_windows: Mutex<BTreeMap<String, VecDeque<i64>>>,
}

impl SourcePluginHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, plugin: Box<dyn ContentSourceProvider>) -> Result<(), SourceError> {
        let m = plugin.manifest();
        if m.abi_version != PLUGIN_ABI_VERSION {
            return Err(SourceError::UnsupportedAbi(m.abi_version));
        }
        if m.plugin_id.trim().is_empty() || m.allowed_hosts.is_empty() {
            return Err(SourceError::InvalidManifest(
                "pluginId and allowedHosts must be non-empty".into(),
            ));
        }
        self.plugins.insert(m.plugin_id.clone(), plugin);
        Ok(())
    }

    pub fn list_plugins(&self, nsfw_policy: NsfwPolicy) -> Vec<SourcePluginManifest> {
        self.plugins
            .values()
            .map(|p| p.manifest())
            .filter(|m| nsfw_policy == NsfwPolicy::Allow || !m.is_nsfw)
            .cloned()
            .collect()
    }

    fn resolve_and_gate(
        &self,
        plugin_id: &str,
        nsfw_policy: NsfwPolicy,
        now_ms: i64,
    ) -> Result<&dyn ContentSourceProvider, SourceError> {
        let plugin = self
            .plugins
            .get(plugin_id)
            .map(|p| p.as_ref())
            .ok_or_else(|| SourceError::PluginNotFound(plugin_id.to_string()))?;
        let manifest = plugin.manifest();
        if manifest.is_nsfw && nsfw_policy == NsfwPolicy::Block {
            return Err(SourceError::NsfwBlocked(plugin_id.to_string()));
        }

        let max_rpm = manifest.max_requests_per_minute.max(1) as usize;
        let mut windows = self
            .rate_windows
            .lock()
            .map_err(|_| SourceError::Runtime("rate limiter lock poisoned".into()))?;
        let deque = windows.entry(plugin_id.to_string()).or_default();
        while let Some(&oldest) = deque.front() {
            if now_ms.saturating_sub(oldest) >= 60_000 {
                deque.pop_front();
            } else {
                break;
            }
        }
        if deque.len() >= max_rpm {
            return Err(SourceError::RateLimited(plugin_id.to_string()));
        }
        deque.push_back(now_ms);
        Ok(plugin)
    }

    pub fn search(
        &self,
        plugin_id: &str,
        nsfw_policy: NsfwPolicy,
        query: &str,
        page: u32,
        http: &dyn SandboxedHttpClient,
        now_ms: i64,
    ) -> Result<SourceSearchPage, SourceError> {
        let plugin = self.resolve_and_gate(plugin_id, nsfw_policy, now_ms)?;
        let guarded = GuardedHttpClient {
            inner: http,
            allowed_hosts: &plugin.manifest().allowed_hosts,
        };
        plugin.search(query, page, &guarded)
    }

    pub fn chapters(
        &self,
        plugin_id: &str,
        nsfw_policy: NsfwPolicy,
        manga_id: &str,
        http: &dyn SandboxedHttpClient,
        now_ms: i64,
    ) -> Result<Vec<SourceChapterItem>, SourceError> {
        let plugin = self.resolve_and_gate(plugin_id, nsfw_policy, now_ms)?;
        let guarded = GuardedHttpClient {
            inner: http,
            allowed_hosts: &plugin.manifest().allowed_hosts,
        };
        plugin.chapters(manga_id, &guarded)
    }

    pub fn pages(
        &self,
        plugin_id: &str,
        nsfw_policy: NsfwPolicy,
        chapter_id: &str,
        http: &dyn SandboxedHttpClient,
        now_ms: i64,
    ) -> Result<SourcePageList, SourceError> {
        let plugin = self.resolve_and_gate(plugin_id, nsfw_policy, now_ms)?;
        let guarded = GuardedHttpClient {
            inner: http,
            allowed_hosts: &plugin.manifest().allowed_hosts,
        };
        plugin.pages(chapter_id, &guarded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHttp;
    impl SandboxedHttpClient for MockHttp {
        fn execute(&self, req: &HttpRequestSpec) -> Result<HttpResponseData, SourceError> {
            if req.url.contains("/search") {
                return Ok(HttpResponseData {
                    status: 200,
                    body: r#"{"hasNextPage":false,"items":[{"id":"m1","url":"/m/1","title":"Frieren","author":"Kanehito Yamada","canonicalTags":["Fantasi","Petualangan"]}]}"#.into(),
                });
            }
            if req.url.contains("/chapters") {
                return Ok(HttpResponseData {
                    status: 200,
                    body: r#"[{"id":"c1","url":"/c/1","name":"Chapter 1","chapterNumber":1.0}]"#
                        .into(),
                });
            }
            if req.url.contains("/pages") {
                return Ok(HttpResponseData {
                    status: 200,
                    body: r#"{"chapterId":"c1","pageUrls":["https://cdn.example-manga.org/p1.jpg","https://cdn.example-manga.org/p2.jpg"]}"#.into(),
                });
            }
            Ok(HttpResponseData {
                status: 404,
                body: String::new(),
            })
        }
    }

    fn sample_plugin(id: &str, is_nsfw: bool, rpm: u32) -> Box<dyn ContentSourceProvider> {
        Box::new(DeclarativeJsonSourcePlugin::new(
            DeclarativeJsonPluginConfig {
                manifest: SourcePluginManifest {
                    plugin_id: id.into(),
                    name: format!("Source {id}"),
                    lang: "en".into(),
                    version: "1.0.0".into(),
                    abi_version: PLUGIN_ABI_VERSION,
                    is_nsfw,
                    allowed_hosts: vec!["example-manga.org".into()],
                    max_requests_per_minute: rpm,
                },
                search_url_template: "https://api.example-manga.org/search?q={query}&page={page}"
                    .into(),
                popular_url_template: None,
                latest_url_template: None,
                chapters_url_template: "https://api.example-manga.org/manga/{mangaId}/chapters"
                    .into(),
                pages_url_template: "https://api.example-manga.org/chapter/{chapterId}/pages"
                    .into(),
                base_url: None,
                response_format: None,
                headers: BTreeMap::new(),
            },
        ))
    }

    #[test]
    fn executes_search_chapters_pages_end_to_end_and_normalizes_tags() {
        let mut host = SourcePluginHost::new();
        host.register(sample_plugin("sfw-src", false, 10)).unwrap();
        let http = MockHttp;

        let search = host
            .search("sfw-src", NsfwPolicy::Block, "frieren", 1, &http, 1000)
            .unwrap();
        assert_eq!(search.items.len(), 1);
        assert_eq!(search.items[0].canonical_tags, vec!["fantasy", "adventure"]);

        let chapters = host
            .chapters("sfw-src", NsfwPolicy::Block, "m1", &http, 2000)
            .unwrap();
        assert_eq!(chapters.len(), 1);
        assert_eq!(chapters[0].chapter_number, Some(1.0));

        let pages = host
            .pages("sfw-src", NsfwPolicy::Block, "c1", &http, 3000)
            .unwrap();
        assert_eq!(pages.page_urls.len(), 2);
    }

    #[test]
    fn enforces_nsfw_policy_rate_limits_and_ssrf_url_sandbox() {
        let mut host = SourcePluginHost::new();
        host.register(sample_plugin("sfw-src", false, 1)).unwrap();
        host.register(sample_plugin("nsfw-src", true, 10)).unwrap();

        // Standard profile MUST NOT see or execute NSFW plugins
        let visible_sfw = host.list_plugins(NsfwPolicy::Block);
        assert_eq!(visible_sfw.len(), 1);
        assert_eq!(visible_sfw[0].plugin_id, "sfw-src");
        assert_eq!(
            host.search("nsfw-src", NsfwPolicy::Block, "q", 1, &MockHttp, 1000),
            Err(SourceError::NsfwBlocked("nsfw-src".into()))
        );
        // Vault profile with ALLOW can access NSFW plugin
        assert_eq!(host.list_plugins(NsfwPolicy::Allow).len(), 2);
        assert!(host
            .search("nsfw-src", NsfwPolicy::Allow, "q", 1, &MockHttp, 1000)
            .is_ok());

        // Rate limit enforced on 2nd request within same minute
        assert!(host
            .search("sfw-src", NsfwPolicy::Block, "a", 1, &MockHttp, 10_000)
            .is_ok());
        assert_eq!(
            host.search("sfw-src", NsfwPolicy::Block, "b", 1, &MockHttp, 20_000),
            Err(SourceError::RateLimited("sfw-src".into()))
        );
        // Window clears after 60s
        assert!(host
            .search("sfw-src", NsfwPolicy::Block, "c", 1, &MockHttp, 75_000)
            .is_ok());

        // SSRF / scheme / host allowlist guards
        let allowed = vec!["example-manga.org".to_string()];
        assert!(matches!(
            validate_sandboxed_url("http://example-manga.org/a", &allowed),
            Err(SourceError::InsecureScheme(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://169.254.169.254/latest/meta-data", &allowed),
            Err(SourceError::PrivateIpBlocked(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://127.0.0.1/admin", &allowed),
            Err(SourceError::PrivateIpBlocked(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://evil.org/steal", &allowed),
            Err(SourceError::HostNotAllowed { .. })
        ));
        assert!(matches!(
            validate_sandboxed_url("https://example-manga.org@evil.org/x", &allowed),
            Err(SourceError::HostNotAllowed { .. })
        ));
        assert!(matches!(
            validate_sandboxed_url("https://[::ffff:127.0.0.1]/admin", &allowed),
            Err(SourceError::PrivateIpBlocked(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://[::ffff:169.254.169.254]/meta-data", &allowed),
            Err(SourceError::PrivateIpBlocked(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://metadata.google.internal/computeMetadata", &allowed),
            Err(SourceError::PrivateIpBlocked(_))
        ));
        assert!(matches!(
            validate_sandboxed_url("https://example-manga.org\\@127.0.0.1/", &allowed),
            Err(SourceError::HostNotAllowed { .. })
        ));
    }

    #[test]
    fn declarative_html_plugin_parses_search_chapters_and_pages_with_sandboxing() {
        let html_cfg = DeclarativeHtmlPluginConfig {
            manifest: SourcePluginManifest {
                plugin_id: "id.demo.html".into(),
                name: "Demo HTML Portal".into(),
                lang: "id".into(),
                version: "1.0.0".into(),
                abi_version: PLUGIN_ABI_VERSION,
                is_nsfw: false,
                allowed_hosts: vec![
                    "demo-reader.example".into(),
                    "cdn.demo-reader.example".into(),
                ],
                max_requests_per_minute: 30,
            },
            base_url: "https://demo-reader.example".into(),
            search_url_template: "https://demo-reader.example/search?q={query}&p={page}".into(),
            popular_url_template: None,
            latest_url_template: None,
            chapters_url_template: None,
            chapters_method: None,
            chapters_suffix: None,
            pages_url_template: None,
            headers: BTreeMap::new(),
            search: HtmlSearchSelectors {
                item: ".manga-card".into(),
                title: ".title".into(),
                url: "a.link".into(),
                cover: Some("img.cover".into()),
                cover_attr: None,
                author: Some(".author".into()),
                tags: Some(".tag".into()),
                next_page: Some("a.next-page".into()),
            },
            chapters: HtmlChapterSelectors {
                item: "li.ch-row".into(),
                name: "a.ch-link".into(),
                url: "a.ch-link".into(),
                scanlator: Some(".group".into()),
            },
            pages: HtmlPageSelectors {
                image: "#reader img.page".into(),
                image_attr: None,
                script_json_extractor: None,
            },
        };

        let bundle = PluginBundle::DeclarativeHtml(Box::new(html_cfg));
        let search_action = PluginAction::Search {
            query: "solo leveling".into(),
            page: 1,
            sort: None,
            status: None,
            genre: None,
            hide_locked: None,
        };
        let req = build_plugin_request(&bundle, NsfwPolicy::Block, &search_action).unwrap();
        assert_eq!(
            req.url,
            "https://demo-reader.example/search?q=solo%20leveling&p=1"
        );

        let search_html = r#"
            <div class="manga-card">
                <a class="link" href="/series/solo-leveling">
                    <span class="title">Solo Leveling</span>
                </a>
                <img class="cover" data-src="//cdn.demo-reader.example/covers/sl.jpg" src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" />
                <span class="author">Chugong</span>
                <span class="tag">Aksi</span>
                <span class="tag">Fantasi</span>
            </div>
            <a class="next-page" href="/search?p=2">Next</a>
        "#;
        let parsed = parse_plugin_response(
            &bundle,
            &search_action,
            &req.url,
            &HttpResponseData {
                status: 200,
                body: search_html.into(),
            },
        )
        .unwrap();
        match parsed {
            PluginParsedOutput::Search { page } => {
                assert!(page.has_next_page);
                assert_eq!(page.items.len(), 1);
                assert_eq!(
                    page.items[0].url,
                    "https://demo-reader.example/series/solo-leveling"
                );
                assert_eq!(
                    page.items[0].thumbnail_url.as_deref(),
                    Some("https://cdn.demo-reader.example/covers/sl.jpg")
                );
                assert_eq!(page.items[0].canonical_tags, vec!["action", "fantasy"]);
            }
            _ => panic!("expected Search output"),
        }

        // Chapters parsing + Indonesian decimal chapter normalization
        let ch_action = PluginAction::Chapters {
            manga_id: "/series/solo-leveling".into(),
        };
        let ch_req = build_plugin_request(&bundle, NsfwPolicy::Block, &ch_action).unwrap();
        assert_eq!(
            ch_req.url,
            "https://demo-reader.example/series/solo-leveling"
        );
        let ch_html = r#"
            <ul>
                <li class="ch-row"><a class="ch-link" href="/read/sl-12-5">Vol. 2 Bab 12,5</a><span class="group">IndoScans</span></li>
                <li class="ch-row"><a class="ch-link" href="/read/sl-extra">Extra: Omake</a></li>
            </ul>
        "#;
        let ch_out = parse_plugin_response(
            &bundle,
            &ch_action,
            &ch_req.url,
            &HttpResponseData {
                status: 200,
                body: ch_html.into(),
            },
        )
        .unwrap();
        match ch_out {
            PluginParsedOutput::Chapters { chapters } => {
                assert_eq!(chapters.len(), 2);
                assert_eq!(chapters[0].chapter_number, Some(12.5));
                assert_eq!(chapters[0].scanlator.as_deref(), Some("IndoScans"));
                assert_eq!(chapters[1].chapter_number, None);
            }
            _ => panic!("expected Chapters output"),
        }

        // Pages parsing & untrusted host rejection
        let pg_action = PluginAction::Pages {
            chapter_id: "/read/sl-12-5".into(),
        };
        let pg_req = build_plugin_request(&bundle, NsfwPolicy::Block, &pg_action).unwrap();
        let pg_html = r#"
            <div id="reader">
                <img class="page" data-lazy-src="https://cdn.demo-reader.example/p/1.webp" />
                <img class="page" src="https://cdn.demo-reader.example/p/2.webp" />
            </div>
        "#;
        let pg_out = parse_plugin_response(
            &bundle,
            &pg_action,
            &pg_req.url,
            &HttpResponseData {
                status: 200,
                body: pg_html.into(),
            },
        )
        .unwrap();
        match pg_out {
            PluginParsedOutput::Pages { pages } => {
                assert_eq!(pages.page_urls.len(), 2);
            }
            _ => panic!("expected Pages output"),
        }

        // Cloudflare challenge must return ChallengeRequired (zero bypass)
        let cf_err = parse_plugin_response(
            &bundle,
            &pg_action,
            &pg_req.url,
            &HttpResponseData {
                status: 403,
                body:
                    "<html><title>Just a moment...</title><div class=\"cf-challenge\"></div></html>"
                        .into(),
            },
        );
        assert_eq!(
            cf_err,
            Err(SourceError::ChallengeRequired("demo-reader.example".into()))
        );
    }

    #[test]
    fn signed_separate_plugin_repo_verifies_ed25519_sha256_and_enforces_nsfw_policy() {
        use ed25519_dalek::SigningKey;

        let seed = [42u8; 32];
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes());

        let bundle_bytes = br#"{"kind":"declarative_json","manifest":{"pluginId":"community.sfw","name":"SFW Src","lang":"en","version":"1.0.0","allowedHosts":["api.community.example"]},"searchUrlTemplate":"https://api.community.example/s?q={query}&p={page}","chaptersUrlTemplate":"https://api.community.example/c/{mangaId}","pagesUrlTemplate":"https://api.community.example/p/{chapterId}"}"#;
        let digest = sha256_hex(bundle_bytes);

        let index = PluginRepoIndex {
            schema_version: REPO_SCHEMA_VERSION,
            repo_id: "community-repo".into(),
            name: "Community Portable Repo".into(),
            website: Some("https://repo.community.example".into()),
            signing_key_hex: pub_hex.clone(),
            updated_at_ms: 1_735_000_000_000,
            plugins: vec![
                PluginRepoEntry {
                    manifest: SourcePluginManifest {
                        plugin_id: "community.sfw".into(),
                        name: "SFW Src".into(),
                        lang: "en".into(),
                        version: "1.0.0".into(),
                        abi_version: PLUGIN_ABI_VERSION,
                        is_nsfw: false,
                        allowed_hosts: vec!["api.community.example".into()],
                        max_requests_per_minute: 30,
                    },
                    kind: SourcePluginKind::DeclarativeJson,
                    plugin_url: "https://repo.community.example/plugins/sfw.msync-src.json".into(),
                    sha256_hex: digest.clone(),
                },
                PluginRepoEntry {
                    manifest: SourcePluginManifest {
                        plugin_id: "community.nsfw".into(),
                        name: "NSFW Src".into(),
                        lang: "en".into(),
                        version: "1.0.0".into(),
                        abi_version: PLUGIN_ABI_VERSION,
                        is_nsfw: true,
                        allowed_hosts: vec!["nsfw.community.example".into()],
                        max_requests_per_minute: 30,
                    },
                    kind: SourcePluginKind::DeclarativeHtml,
                    plugin_url: "https://repo.community.example/plugins/nsfw.msync-src.json".into(),
                    sha256_hex: digest.clone(),
                },
            ],
        };

        let signed = sign_repo_index(&index, &seed).unwrap();
        let repo_hosts = vec!["repo.community.example".to_string()];

        // Safe profile hides NSFW entries automatically
        let verified_safe =
            verify_signed_repo_index(&signed, Some(&pub_hex), &repo_hosts, NsfwPolicy::Block)
                .unwrap();
        assert_eq!(verified_safe.plugins.len(), 1);
        assert_eq!(verified_safe.plugins[0].manifest.plugin_id, "community.sfw");

        // Vault profile with NsfwPolicy::Allow sees both
        let verified_vault =
            verify_signed_repo_index(&signed, Some(&pub_hex), &repo_hosts, NsfwPolicy::Allow)
                .unwrap();
        assert_eq!(verified_vault.plugins.len(), 2);

        // Tampered payload fails Ed25519 signature check
        let mut tampered = signed.clone();
        tampered.payload_json = tampered.payload_json.replace("SFW Src", "Evil Src");
        assert!(matches!(
            verify_signed_repo_index(&tampered, Some(&pub_hex), &repo_hosts, NsfwPolicy::Block),
            Err(SourceError::SignatureInvalid(_))
        ));

        // Wrong pinned key fails immediately
        let wrong_key = "00".repeat(32);
        assert!(matches!(
            verify_signed_repo_index(&signed, Some(&wrong_key), &repo_hosts, NsfwPolicy::Block),
            Err(SourceError::SignatureInvalid(_))
        ));

        // Plugin SHA-256 content verification
        assert!(verify_plugin_bundle_hash(bundle_bytes, &digest).is_ok());
        assert!(matches!(
            verify_plugin_bundle_hash(b"tampered", &digest),
            Err(SourceError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn mangathemesia_ts_reader_and_popular_template_work_end_to_end() {
        let cfg = DeclarativeHtmlPluginConfig {
            manifest: SourcePluginManifest {
                plugin_id: "id.themesia.demo".into(),
                name: "Themesia Demo".into(),
                lang: "id".into(),
                version: "1.0.0".into(),
                abi_version: PLUGIN_ABI_VERSION,
                is_nsfw: false,
                allowed_hosts: vec!["themesia.example".into()],
                max_requests_per_minute: 30,
            },
            base_url: "https://themesia.example".into(),
            search_url_template: "https://themesia.example/?s={query}&paged={page}".into(),
            popular_url_template: Some(
                "https://themesia.example/manga/?order=popular&page={page}".into(),
            ),
            latest_url_template: Some(
                "https://themesia.example/manga/?order=update&page={page}".into(),
            ),
            chapters_url_template: None,
            chapters_method: None,
            chapters_suffix: None,
            pages_url_template: None,
            headers: BTreeMap::new(),
            search: HtmlSearchSelectors {
                item: ".bs .bsx".into(),
                title: ".tt".into(),
                url: "a".into(),
                cover: Some("img".into()),
                cover_attr: None,
                author: None,
                tags: None,
                next_page: Some("a.r".into()),
            },
            chapters: HtmlChapterSelectors {
                item: "#chapterlist li".into(),
                name: ".chapternum".into(),
                url: "a".into(),
                scanlator: None,
            },
            pages: HtmlPageSelectors {
                image: "#readerarea img".into(),
                image_attr: None,
                script_json_extractor: Some("ts_reader".into()),
            },
        };
        let plugin = DeclarativeHtmlSourcePlugin::new(cfg);
        let pop_req = plugin.build_search_request("", 2).unwrap();
        assert_eq!(
            pop_req.url,
            "https://themesia.example/manga/?order=popular&page=2"
        );
        let latest_req = plugin
            .build_search_request_with_filters("", 3, Some("latest"), None, None)
            .unwrap();
        assert_eq!(
            latest_req.url,
            "https://themesia.example/manga/?order=update&page=3"
        );
        assert_eq!(
            pop_req.headers.get("Referer").map(String::as_str),
            Some("https://themesia.example/")
        );

        let reader_html = r#"
            <html><body>
            <div id="readerarea"></div>
            <script>
            ts_reader.run({"post_id":12,"sources":[{"source":"Server 1","images":["https://cdn.themesia.example/ch1/01.webp","https://cdn.themesia.example/ch1/02.webp"]}]});
            </script>
            </body></html>
        "#;
        let pages = plugin.parse_pages_html("ch-1", reader_html).unwrap();
        assert_eq!(
            pages.page_urls,
            vec![
                "https://cdn.themesia.example/ch1/01.webp",
                "https://cdn.themesia.example/ch1/02.webp"
            ]
        );
    }

    #[test]
    fn madara_post_ajax_chapters_sets_method_suffix_and_headers() {
        let cfg = DeclarativeHtmlPluginConfig {
            manifest: SourcePluginManifest {
                plugin_id: "en.madara.demo".into(),
                name: "Madara Demo".into(),
                lang: "en".into(),
                version: "1.0.0".into(),
                abi_version: PLUGIN_ABI_VERSION,
                is_nsfw: false,
                allowed_hosts: vec!["madara.example".into()],
                max_requests_per_minute: 30,
            },
            base_url: "https://madara.example".into(),
            search_url_template: "https://madara.example/page/{page}/?s={query}&post_type=wp-manga"
                .into(),
            popular_url_template: Some(
                "https://madara.example/manga/page/{page}/?m_orderby=views".into(),
            ),
            latest_url_template: None,
            chapters_url_template: None,
            chapters_method: Some("POST".into()),
            chapters_suffix: Some("ajax/chapters/".into()),
            pages_url_template: None,
            headers: BTreeMap::new(),
            search: HtmlSearchSelectors {
                item: ".page-item-detail".into(),
                title: ".post-title a".into(),
                url: ".post-title a".into(),
                cover: Some("img".into()),
                cover_attr: None,
                author: None,
                tags: None,
                next_page: Some("a.nextpostslink".into()),
            },
            chapters: HtmlChapterSelectors {
                item: "li.wp-manga-chapter".into(),
                name: "a".into(),
                url: "a".into(),
                scanlator: None,
            },
            pages: HtmlPageSelectors {
                image: ".reading-content img".into(),
                image_attr: None,
                script_json_extractor: None,
            },
        };
        let plugin = DeclarativeHtmlSourcePlugin::new(cfg);
        plugin.validate().unwrap();
        let ch_req = plugin
            .build_chapters_request("https://madara.example/manga/omni-reader/")
            .unwrap();
        assert_eq!(ch_req.method, "POST");
        assert_eq!(
            ch_req.url,
            "https://madara.example/manga/omni-reader/ajax/chapters/"
        );
        assert_eq!(
            ch_req.headers.get("X-Requested-With").map(String::as_str),
            Some("XMLHttpRequest")
        );
        assert_eq!(
            ch_req.headers.get("Referer").map(String::as_str),
            Some("https://madara.example/manga/omni-reader/")
        );

        // Crafted query with CRLF must never inject CR/LF into Referer
        let crlf_req = plugin
            .build_chapters_request("https://madara.example/manga/omni-reader/?\r\nX-Evil: 1")
            .unwrap();
        assert_eq!(
            crlf_req.headers.get("Referer").map(String::as_str),
            Some("https://madara.example/manga/omni-reader/")
        );
    }

    #[test]
    fn heancms_json_response_format_parses_search_chapters_and_pages() {
        let plugin = DeclarativeJsonSourcePlugin::new(DeclarativeJsonPluginConfig {
            manifest: SourcePluginManifest {
                plugin_id: "en.hean.demo".into(),
                name: "Hean Demo".into(),
                lang: "en".into(),
                version: "1.0.0".into(),
                abi_version: PLUGIN_ABI_VERSION,
                is_nsfw: false,
                allowed_hosts: vec!["hean.example".into()],
                max_requests_per_minute: 30,
            },
            search_url_template: "https://api.hean.example/query?query_string={query}&page={page}"
                .into(),
            popular_url_template: Some(
                "https://api.hean.example/query?page={page}&orderBy=total_views".into(),
            ),
            latest_url_template: Some(
                "https://api.hean.example/query?page={page}&orderBy=latest".into(),
            ),
            chapters_url_template: "https://api.hean.example/series/{mangaId}".into(),
            pages_url_template: "https://api.hean.example/chapter/{chapterId}".into(),
            base_url: Some("https://hean.example".into()),
            response_format: Some("heancms".into()),
            headers: BTreeMap::new(),
        });

        let search_body = r#"{
            "meta": {"current_page": 1, "last_page": 3},
            "data": [{
                "series_slug": "nano-machine",
                "title": "Nano Machine",
                "thumbnail": "https://cdn.hean.example/covers/nm.jpg",
                "author": "Han-Joong-Wueol-Ya",
                "tags": [{"name": "Action"}, {"name": "Martial Arts"}]
            }]
        }"#;
        let search = plugin.parse_search_json(search_body).unwrap();
        assert!(search.has_next_page);
        assert_eq!(search.items.len(), 1);
        assert_eq!(search.items[0].id, "nano-machine");
        assert_eq!(
            search.items[0].url,
            "https://hean.example/series/nano-machine"
        );

        let ch_body = r#"{
            "series_slug": "nano-machine",
            "seasons": [{"chapters": [
                {"chapter_slug": "chapter-210", "chapter_name": "Chapter 210", "chapter_title": "Awakening"}
            ]}]
        }"#;
        let chapters = plugin.parse_chapters_json(ch_body).unwrap();
        assert_eq!(chapters.len(), 1);
        assert_eq!(chapters[0].id, "nano-machine/chapter-210");
        assert_eq!(chapters[0].chapter_number, Some(210.0));

        let pg_req = plugin.build_pages_request(&chapters[0].id).unwrap();
        assert_eq!(
            pg_req.url,
            "https://api.hean.example/chapter/nano-machine/chapter-210"
        );
        let pg_body = r#"{
            "chapter": {
                "chapter_slug": "chapter-210",
                "chapter_data": {
                    "images": [
                        "https://cdn.hean.example/nm/210/1.webp",
                        "https://cdn.hean.example/nm/210/2.webp"
                    ]
                }
            }
        }"#;
        let pages = plugin.parse_pages_json(pg_body).unwrap();
        assert_eq!(pages.page_urls.len(), 2);
    }
}
