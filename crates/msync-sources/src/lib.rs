//! Standalone sandboxed source plugin host (`msync-sources` v2).
//!
//! Enables non-Android MSync clients (HarmonyOS NEXT, iOS, Desktop, Browser) to run portable,
//! capability-sandboxed content source plugins without requiring a companion server:
//! - Strict `NsfwPolicy` enforcement per active profile (`BLOCK` never lists or runs NSFW plugins)
//! - Host-allowlist + HTTPS-only + private-IP/SSRF guard on every outbound request
//! - Per-plugin sliding-window rate limiting
//! - Zero anti-bot/CAPTCHA bypass (interactive challenges return `ChallengeRequired` for host WebView)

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl DeclarativeJsonSourcePlugin {
    pub fn new(config: DeclarativeJsonPluginConfig) -> Self {
        Self { config }
    }

    fn url_encode(input: &str) -> String {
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
        let url = self
            .config
            .search_url_template
            .replace("{query}", &Self::url_encode(query))
            .replace("{page}", &page.to_string());
        let resp = http.execute(&HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
        })?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Search failed with HTTP {}",
                resp.status
            )));
        }
        let mut parsed: SourceSearchPage =
            serde_json::from_str(&resp.body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for item in &mut parsed.items {
            item.canonical_tags = TagNormalizer::canonicalize_list(&item.canonical_tags);
        }
        Ok(parsed)
    }

    fn chapters(
        &self,
        manga_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<Vec<SourceChapterItem>, SourceError> {
        let url = self
            .config
            .chapters_url_template
            .replace("{mangaId}", &Self::url_encode(manga_id));
        let resp = http.execute(&HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
        })?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Chapters failed with HTTP {}",
                resp.status
            )));
        }
        serde_json::from_str(&resp.body).map_err(|e| SourceError::Runtime(e.to_string()))
    }

    fn pages(
        &self,
        chapter_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourcePageList, SourceError> {
        let url = self
            .config
            .pages_url_template
            .replace("{chapterId}", &Self::url_encode(chapter_id));
        let resp = http.execute(&HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
        })?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Pages failed with HTTP {}",
                resp.status
            )));
        }
        let parsed: SourcePageList =
            serde_json::from_str(&resp.body).map_err(|e| SourceError::Runtime(e.to_string()))?;
        for page_url in &parsed.page_urls {
            validate_sandboxed_url(page_url, &self.config.manifest.allowed_hosts)?;
        }
        Ok(parsed)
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
}
