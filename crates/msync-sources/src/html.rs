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
    /// Optional embedded-script JSON extractor (e.g. `"ts_reader"` for MangaThemesia / WP-Manga).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_json_extractor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclarativeHtmlPluginConfig {
    pub manifest: SourcePluginManifest,
    pub base_url: String,
    pub search_url_template: String,
    /// Optional template used when search query is empty (popular / browse listing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub popular_url_template: Option<String>,
    /// Optional template used when browsing latest updates (`sort = "latest"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_url_template: Option<String>,
    /// Optional template when mangaId is not already a full HTTPS URL, or when containing `{mangaUrl}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapters_url_template: Option<String>,
    /// Optional HTTP method for chapter list fetch (`"GET"` default, or `"POST"` for Madara AJAX).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapters_method: Option<String>,
    /// Optional path suffix appended to resolved manga URL for chapters (e.g. `"ajax/chapters/"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapters_suffix: Option<String>,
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
        if let Some(ref m) = self.config.chapters_method {
            let upper = m.trim().to_ascii_uppercase();
            if upper != "GET" && upper != "POST" {
                return Err(SourceError::InvalidManifest(format!(
                    "Unsupported chaptersMethod: {m}"
                )));
            }
        }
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
            .replace("{query}", &crate::url_encode(query))
            .replace("{page}", &page.to_string())
            .replace("{sort}", &crate::url_encode(sort.unwrap_or("")))
            .replace("{status}", &crate::url_encode(status.unwrap_or("")))
            .replace("{genre}", &crate::url_encode(genre.unwrap_or("")));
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
        let base_manga_url = if manga_id_or_url.starts_with("https://") {
            manga_id_or_url.to_string()
        } else if let Some(ref tpl) = self.config.chapters_url_template {
            if tpl.contains("{mangaUrl}") {
                resolve_relative_url(&self.config.base_url, manga_id_or_url)?
            } else {
                tpl.replace("{mangaId}", &crate::url_encode(manga_id_or_url))
            }
        } else {
            resolve_relative_url(&self.config.base_url, manga_id_or_url)?
        };

        let url = if let Some(ref tpl) = self.config.chapters_url_template {
            if tpl.contains("{mangaUrl}") {
                tpl.replace("{mangaUrl}", base_manga_url.trim_end_matches('/'))
            } else if let Some(ref suffix) = self.config.chapters_suffix {
                append_url_suffix(&base_manga_url, suffix)
            } else {
                base_manga_url.clone()
            }
        } else if let Some(ref suffix) = self.config.chapters_suffix {
            append_url_suffix(&base_manga_url, suffix)
        } else {
            base_manga_url.clone()
        };

        validate_sandboxed_url(&url, &self.config.manifest.allowed_hosts)?;
        let method = self
            .config
            .chapters_method
            .as_deref()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| m == "POST")
            .unwrap_or_else(|| "GET".to_string());

        let mut headers = self.merged_headers();
        if method == "POST" {
            headers.insert("X-Requested-With".into(), "XMLHttpRequest".into());
            let clean_referer = base_manga_url
                .split(['?', '#'])
                .next()
                .unwrap_or(&base_manga_url);
            if crate::is_valid_header("Referer", clean_referer)
                && validate_sandboxed_url(clean_referer, &self.config.manifest.allowed_hosts)
                    .is_ok()
            {
                headers.insert("Referer".into(), clean_referer.to_string());
            }
        }

        Ok(HttpRequestSpec {
            method,
            url,
            headers,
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
        let mut page_urls = Vec::new();

        if let Some(ref mode) = self.config.pages.script_json_extractor {
            if mode.eq_ignore_ascii_case("ts_reader") {
                for raw_src in extract_ts_reader_images(html_body) {
                    if let Ok(resolved) = resolve_relative_url(&self.config.base_url, &raw_src) {
                        if validate_sandboxed_url(&resolved, &self.config.manifest.allowed_hosts)
                            .is_ok()
                            && !page_urls.contains(&resolved)
                        {
                            page_urls.push(resolved);
                        }
                    }
                }
            }
        }

        if page_urls.is_empty() {
            let doc = Html::parse_document(html_body);
            let img_sel = parse_selector(&self.config.pages.image)?;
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
        }

        Ok(SourcePageList {
            chapter_id: chapter_id.to_string(),
            page_urls,
        })
    }

    fn merged_headers(&self) -> BTreeMap<String, String> {
        let mut h = BTreeMap::from([
            (
                "Accept".to_string(),
                "text/html,application/xhtml+xml".to_string(),
            ),
            (
                "Referer".to_string(),
                format!("{}/", self.config.base_url.trim_end_matches('/')),
            ),
        ]);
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

fn append_url_suffix(base: &str, suffix: &str) -> String {
    let trimmed_suffix = suffix.trim().trim_start_matches('/');
    if trimmed_suffix.is_empty() {
        return base.to_string();
    }
    let clean_base = base
        .split(['?', '#'])
        .next()
        .unwrap_or(base)
        .trim_end_matches('/');
    format!("{clean_base}/{trimmed_suffix}")
}

/// Extracts page image URLs from MangaThemesia / WP-Manga `ts_reader.run({...})` inline scripts.
pub fn extract_ts_reader_images(html_body: &str) -> Vec<String> {
    let marker = "ts_reader.run";
    let Some(start_idx) = html_body.find(marker) else {
        return Vec::new();
    };
    let rest = &html_body[start_idx + marker.len()..];
    let Some(brace_offset) = rest.find('{') else {
        return Vec::new();
    };
    let json_slice = &rest[brace_offset..];
    let Some(obj_str) = extract_balanced_json_object(json_slice) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(obj_str) else {
        return Vec::new();
    };
    let Some(sources) = val.get("sources").and_then(|s| s.as_array()) else {
        return Vec::new();
    };
    for source in sources {
        if let Some(images) = source.get("images").and_then(|i| i.as_array()) {
            let urls: Vec<String> = images
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if !urls.is_empty() {
                return urls;
            }
        }
    }
    Vec::new()
}

fn extract_balanced_json_object(input: &str) -> Option<&str> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return Some(&input[..=idx]);
                }
            }
            _ => {}
        }
    }
    None
}
