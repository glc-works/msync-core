//! Standalone sandboxed source plugin host (`msync-sources` v2).
//!
//! Enables non-Android MSync clients (HarmonyOS NEXT, iOS, Desktop, Browser) to run portable,
//! capability-sandboxed content source plugins without requiring a companion server:
//! - Strict `NsfwPolicy` enforcement per active profile (`BLOCK` never lists or runs NSFW plugins)
//! - Host-allowlist + HTTPS-only + private-IP/SSRF guard on every outbound request
//! - Per-plugin sliding-window rate limiting
//! - Zero anti-bot/CAPTCHA bypass (interactive challenges return `ChallengeRequired` for host WebView)

pub mod aidoku;
pub mod html;
pub mod repo;
pub mod wasm_plugin;

pub use aidoku::{
    aidoku_manga_update, aidoku_page_list, aidoku_search, inspect_aidoku_aix,
    parse_aidoku_source_list, AidokuAixInfo, AidokuContentRating, AidokuHttpClient,
    AidokuHttpRequest, AidokuHttpResponse, AidokuMangaDetails, AidokuMangaUpdate,
    AidokuPageResult, AidokuRepoEntry, AidokuRepoSummary,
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
    pub chapters_url_template: String,
    pub pages_url_template: String,
}

pub struct DeclarativeJsonSourcePlugin {
    config: DeclarativeJsonPluginConfig,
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

    pub fn build_search_request(
        &self,
        query: &str,
        page: u32,
    ) -> Result<HttpRequestSpec, SourceError> {
        let url = self
            .config
            .search_url_template
            .replace("{query}", &url_encode(query))
            .replace("{page}", &page.to_string());
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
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
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
            body: None,
        })
    }

    pub fn build_pages_request(&self, chapter_id: &str) -> Result<HttpRequestSpec, SourceError> {
        let url = self
            .config
            .pages_url_template
            .replace("{chapterId}", &url_encode(chapter_id));
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
            body: None,
        })
    }

    pub fn parse_search_json(&self, body: &str) -> Result<SourceSearchPage, SourceError> {
        let mut parsed: SourceSearchPage =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for item in &mut parsed.items {
            item.canonical_tags = TagNormalizer::canonicalize_list(&item.canonical_tags);
        }
        Ok(parsed)
    }

    pub fn parse_chapters_json(&self, body: &str) -> Result<Vec<SourceChapterItem>, SourceError> {
        serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))
    }

    pub fn parse_pages_json(&self, body: &str) -> Result<SourcePageList, SourceError> {
        let parsed: SourcePageList =
            serde_json::from_str(body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for page_url in &parsed.page_urls {
            validate_sandboxed_url(page_url, &self.config.manifest.allowed_hosts)?;
        }
        Ok(parsed)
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
    DeclarativeJson(DeclarativeJsonPluginConfig),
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
                let plugin = DeclarativeJsonSourcePlugin::new(cfg.clone());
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
            Self::DeclarativeJson(cfg) => Box::new(DeclarativeJsonSourcePlugin::new(cfg)),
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
    bundle.validate()?;
    let m = bundle.manifest();
    if m.is_nsfw && nsfw_policy == NsfwPolicy::Block {
        return Err(SourceError::NsfwBlocked(m.plugin_id.clone()));
    }
    match bundle {
        PluginBundle::DeclarativeJson(cfg) => {
            let p = DeclarativeJsonSourcePlugin::new(cfg.clone());
            match action {
                PluginAction::Search { query, page } => p.build_search_request(query, *page),
                PluginAction::Chapters { manga_id } => p.build_chapters_request(manga_id),
                PluginAction::Pages { chapter_id } => p.build_pages_request(chapter_id),
            }
        }
        PluginBundle::DeclarativeHtml(cfg) => {
            let p = DeclarativeHtmlSourcePlugin::new((**cfg).clone());
            match action {
                PluginAction::Search { query, page } => p.build_search_request(query, *page),
                PluginAction::Chapters { manga_id } => p.build_chapters_request(manga_id),
                PluginAction::Pages { chapter_id } => p.build_pages_request(chapter_id),
            }
        }
        PluginBundle::WasmSandbox(cfg) => {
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
            let p = DeclarativeJsonSourcePlugin::new(cfg.clone());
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
                chapters_url_template: "https://api.example-manga.org/manga/{mangaId}/chapters"
                    .into(),
                pages_url_template: "https://api.example-manga.org/chapter/{chapterId}/pages"
                    .into(),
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
            chapters_url_template: None,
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
            },
        };

        let bundle = PluginBundle::DeclarativeHtml(Box::new(html_cfg));
        let search_action = PluginAction::Search {
            query: "solo leveling".into(),
            page: 1,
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
}
