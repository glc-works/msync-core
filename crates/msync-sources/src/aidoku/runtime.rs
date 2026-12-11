use super::aix::{json_to_default_value, load_or_compile_aix, validate_https_no_ssrf};
use super::host::{HostState, StoreItem};
use super::imports_core::register_aidoku_imports;
use super::types::{
    AidokuContentRating, AidokuHttpClient, AidokuMangaDetails, AidokuMangaUpdate, AidokuPageResult,
    RawSourceInfo, WireChapter, WireFilterValue, WireListing, WireListingKind, WireManga,
    WireMangaPageResult, WirePage, WirePageContent,
};
use super::AIDOKU_DEFAULT_FUEL;
use crate::{SourceChapterItem, SourceError, SourceMangaItem, SourcePageList, SourceSearchPage};
use msync_canon::{ChapterNumberNormalizer, TagNormalizer};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use wasmi::{Linker, Memory, Store};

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
        let (engine, compiled) = load_or_compile_aix(aix_bytes)?;
        let mut defaults = compiled.default_settings.clone();
        if let Some(extra) = extra_defaults {
            for (k, v) in extra {
                if let Some(dv) = json_to_default_value(v) {
                    defaults.insert(k.clone(), dv);
                }
            }
        }
        let module = &compiled.module;

        let mut store = Store::new(&engine, HostState::new(http, defaults));
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(AIDOKU_DEFAULT_FUEL)
            .map_err(|e| SourceError::Runtime(format!("Failed setting WASM fuel: {e}")))?;

        let mut linker = Linker::new(&engine);
        register_aidoku_imports(&mut linker)?;
        let instance = linker
            .instantiate_and_start(&mut store, module)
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
            info: compiled.info.clone(),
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
