//! Declarative HTML + CSS Selector source plugin (Tier 2 — zero arbitrary code execution).
//!
//! Enables portable non-APK plugins for standard HTML manga sites (e.g., WordPress Madara,
//! Themesia/MangaStream, custom static/SSR portals) across Android, Huawei EMUI/HarmonyOS NEXT,
//! iOS, Desktop, and Browser WASM using pure-Rust `scraper` CSS selectors.

use crate::{
    validate_sandboxed_url, ContentSourceProvider, HttpRequestSpec, SandboxedHttpClient,
    SourceChapterItem, SourceError, SourceMangaItem, SourcePageList, SourcePluginManifest,
    SourceSearchPage,
};
use msync_canon::{ChapterNumberNormalizer, TagNormalizer};
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HtmlSearchSelectors {
    pub item: String,
    pub title: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_attr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HtmlChapterSelectors {
    pub item: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanlator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HtmlPageSelectors {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_attr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeHtmlPluginConfig {
    pub manifest: SourcePluginManifest,
    pub base_url: String,
    pub search_url_template: String,
    /// Optional template when mangaId is not already a full HTTPS URL (e.g. `https://example.org/manga/{mangaId}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapters_url_template: Option<String>,
    /// Optional template when chapterId is not already a full HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages_url_template: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub search: HtmlSearchSelectors,
    pub chapters: HtmlChapterSelectors,
    pub pages: HtmlPageSelectors,
}

pub struct DeclarativeHtmlSourcePlugin {
    config: DeclarativeHtmlPluginConfig,
}

impl DeclarativeHtmlSourcePlugin {
    pub fn new(config: DeclarativeHtmlPluginConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &DeclarativeHtmlPluginConfig {
        &self.config
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        validate_sandboxed_url(&self.config.base_url, &self.config.manifest.allowed_hosts)?;
        // Pre-validate CSS selectors so malformed plugins fail fast on load.
        parse_selector(&self.config.search.item)?;
        parse_selector(&self.config.search.title)?;
        parse_selector(&self.config.search.url)?;
        if let Some(ref s) = self.config.search.cover {
            parse_selector(s)?;
        }
        if let Some(ref s) = self.config.search.author {
            parse_selector(s)?;
        }
        if let Some(ref s) = self.config.search.tags {
            parse_selector(s)?;
        }
        if let Some(ref s) = self.config.search.next_page {
            parse_selector(s)?;
        }
        parse_selector(&self.config.chapters.item)?;
        parse_selector(&self.config.chapters.name)?;
        parse_selector(&self.config.chapters.url)?;
        if let Some(ref s) = self.config.chapters.scanlator {
            parse_selector(s)?;
        }
        parse_selector(&self.config.pages.image)?;
        Ok(())
    }

    pub fn build_search_request(
        &self,
        query: &str,
        page: u32,
    ) -> Result<HttpRequestSpec, SourceError> {
        let url = self
            .config
            .search_url_template
            .replace("{query}", &crate::url_encode(query))
            .replace("{page}", &page.to_string());
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn build_chapters_request(
        &self,
        manga_id_or_url: &str,
    ) -> Result<HttpRequestSpec, SourceError> {
        let url = if let Some(ref tpl) = self.config.chapters_url_template {
            if manga_id_or_url.starts_with("https://") {
                manga_id_or_url.to_string()
            } else {
                tpl.replace("{mangaId}", &crate::url_encode(manga_id_or_url))
            }
        } else {
            resolve_relative_url(&self.config.base_url, manga_id_or_url)?
        };
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn build_pages_request(
        &self,
        chapter_id_or_url: &str,
    ) -> Result<HttpRequestSpec, SourceError> {
        let url = if let Some(ref tpl) = self.config.pages_url_template {
            if chapter_id_or_url.starts_with("https://") {
                chapter_id_or_url.to_string()
            } else {
                tpl.replace("{chapterId}", &crate::url_encode(chapter_id_or_url))
            }
        } else {
            resolve_relative_url(&self.config.base_url, chapter_id_or_url)?
        };
        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        Ok(HttpRequestSpec {
            method: "GET".into(),
            url,
            headers: self.merged_headers(),
            body: None,
        })
    }

    pub fn parse_search_html(&self, html_body: &str) -> Result<SourceSearchPage, SourceError> {
        let doc = Html::parse_document(html_body);
        let item_sel = parse_selector(&self.config.search.item)?;
        let title_sel = parse_selector(&self.config.search.title)?;
        let url_sel = parse_selector(&self.config.search.url)?;
        let cover_sel = self
            .config
            .search
            .cover
            .as_deref()
            .map(parse_selector)
            .transpose()?;
        let author_sel = self
            .config
            .search
            .author
            .as_deref()
            .map(parse_selector)
            .transpose()?;
        let tag_sel = self
            .config
            .search
            .tags
            .as_deref()
            .map(parse_selector)
            .transpose()?;
        let next_sel = self
            .config
            .search
            .next_page
            .as_deref()
            .map(parse_selector)
            .transpose()?;

        let mut items = Vec::new();
        for card in doc.select(&item_sel) {
            let title = select_text(&card, &title_sel);
            let raw_href = select_attr(&card, &url_sel, "href");
            if title.is_empty() || raw_href.is_none() {
                continue;
            }
            let Ok(resolved_url) = resolve_relative_url(&self.config.base_url, raw_href.unwrap())
            else {
                continue;
            };
            if validate_sandboxed_url(&resolved_url, &self.config.manifest.allowed_hosts).is_err() {
                continue;
            }

            let thumbnail_url = cover_sel.as_ref().and_then(|sel| {
                let raw_img =
                    extract_image_attr(&card, sel, self.config.search.cover_attr.as_deref())?;
                let resolved = resolve_relative_url(&self.config.base_url, &raw_img).ok()?;
                validate_sandboxed_url(&resolved, &self.config.manifest.allowed_hosts).ok()?;
                Some(resolved)
            });

            let author = author_sel
                .as_ref()
                .map(|sel| select_text(&card, sel))
                .filter(|s| !s.is_empty());

            let raw_tags: Vec<String> = tag_sel
                .as_ref()
                .map(|sel| {
                    card.select(sel)
                        .map(|el| collapse_ws(&el.text().collect::<Vec<_>>().join(" ")))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            items.push(SourceMangaItem {
                id: resolved_url.clone(),
                url: resolved_url,
                title,
                author,
                thumbnail_url,
                canonical_tags: TagNormalizer::canonicalize_list(&raw_tags),
            });
        }

        let has_next_page = next_sel
            .as_ref()
            .is_some_and(|sel| doc.select(sel).next().is_some());

        Ok(SourceSearchPage {
            has_next_page,
            items,
        })
    }

    pub fn parse_chapters_html(
        &self,
        html_body: &str,
    ) -> Result<Vec<SourceChapterItem>, SourceError> {
        let doc = Html::parse_document(html_body);
        let item_sel = parse_selector(&self.config.chapters.item)?;
        let name_sel = parse_selector(&self.config.chapters.name)?;
        let url_sel = parse_selector(&self.config.chapters.url)?;
        let scanlator_sel = self
            .config
            .chapters
            .scanlator
            .as_deref()
            .map(parse_selector)
            .transpose()?;

        let mut chapters = Vec::new();
        for row in doc.select(&item_sel) {
            let name = select_text(&row, &name_sel);
            let Some(raw_href) = select_attr(&row, &url_sel, "href") else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let Ok(resolved_url) = resolve_relative_url(&self.config.base_url, raw_href) else {
                continue;
            };
            if validate_sandboxed_url(&resolved_url, &self.config.manifest.allowed_hosts).is_err() {
                continue;
            }
            let scanlator = scanlator_sel
                .as_ref()
                .map(|sel| select_text(&row, sel))
                .filter(|s| !s.is_empty());
            let parsed = ChapterNumberNormalizer::parse(&name, None);
            chapters.push(SourceChapterItem {
                id: resolved_url.clone(),
                url: resolved_url,
                name,
                chapter_number: parsed.number,
                scanlator,
            });
        }
        Ok(chapters)
    }

    pub fn parse_pages_html(
        &self,
        chapter_id: &str,
        html_body: &str,
    ) -> Result<SourcePageList, SourceError> {
        let doc = Html::parse_document(html_body);
        let img_sel = parse_selector(&self.config.pages.image)?;
        let mut page_urls = Vec::new();

        for el in doc.select(&img_sel) {
            let Some(raw_src) =
                extract_image_attr_from_el(&el, self.config.pages.image_attr.as_deref())
            else {
                continue;
            };
            let resolved = resolve_relative_url(&self.config.base_url, &raw_src)?;
            validate_sandboxed_url(&resolved, &self.config.manifest.allowed_hosts)?;
            if !page_urls.contains(&resolved) {
                page_urls.push(resolved);
            }
        }

        Ok(SourcePageList {
            chapter_id: chapter_id.to_string(),
            page_urls,
        })
    }

    fn merged_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::from([(
            "Accept".to_string(),
            "text/html,application/xhtml+xml".to_string(),
        )]);
        for (k, v) in &self.config.headers {
            if !k.chars().any(|c| c.is_control() || c == ':')
                && !v.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
            {
                h.insert(k.clone(), v.clone());
            }
        }
        h
    }
}

impl ContentSourceProvider for DeclarativeHtmlSourcePlugin {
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
        self.parse_search_html(&resp.body)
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
        self.parse_chapters_html(&resp.body)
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
        self.parse_pages_html(chapter_id, &resp.body)
    }
}

fn parse_selector(raw: &str) -> Result<Selector, SourceError> {
    Selector::parse(raw)
        .map_err(|_| SourceError::InvalidManifest(format!("Invalid CSS selector: {raw}")))
}

fn collapse_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn select_text(root: &ElementRef<'_>, sel: &Selector) -> String {
    if let Some(el) = root.select(sel).next() {
        collapse_ws(&el.text().collect::<Vec<_>>().join(" "))
    } else {
        String::new()
    }
}

fn select_attr<'a>(root: &'a ElementRef<'a>, sel: &Selector, attr: &str) -> Option<&'a str> {
    root.select(sel)
        .next()
        .and_then(|el| el.value().attr(attr))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            root.value()
                .attr(attr)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn extract_image_attr(
    root: &ElementRef<'_>,
    sel: &Selector,
    preferred: Option<&str>,
) -> Option<String> {
    let el = root.select(sel).next()?;
    extract_image_attr_from_el(&el, preferred)
}

fn extract_image_attr_from_el(el: &ElementRef<'_>, preferred: Option<&str>) -> Option<String> {
    let mut candidates = Vec::new();
    if let Some(pref) = preferred {
        candidates.push(pref);
    }
    candidates.extend_from_slice(&["data-src", "data-lazy-src", "data-original", "src"]);
    for attr in candidates {
        if let Some(val) = el.value().attr(attr) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("data:") {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolves a relative link/image URL against an `https://` base URL without permitting scheme downgrades.
pub fn resolve_relative_url(base_url: &str, candidate: &str) -> Result<String, SourceError> {
    let c = candidate.trim();
    if c.is_empty() {
        return Err(SourceError::InsecureScheme(String::new()));
    }
    if c.starts_with("https://") {
        return Ok(c.to_string());
    }
    if c.starts_with("//") {
        return Ok(format!("https:{c}"));
    }
    if c.contains("://") || c.starts_with("javascript:") || c.starts_with("data:") {
        return Err(SourceError::InsecureScheme(c.to_string()));
    }

    let base = base_url.trim();
    let Some(after_scheme) = base.strip_prefix("https://") else {
        return Err(SourceError::InsecureScheme(base.to_string()));
    };
    let origin = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if origin.is_empty() {
        return Err(SourceError::InsecureScheme(base.to_string()));
    }
    if c.starts_with('/') {
        Ok(format!("https://{origin}{c}"))
    } else {
        let base_trimmed = base.trim_end_matches('/');
        Ok(format!("{base_trimmed}/{c}"))
    }
}
