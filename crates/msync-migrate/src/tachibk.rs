use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use msync_canon::{
    CanonicalProperties, CanonicalWork, ExternalIds, MatchDecision, PropertyProvenance,
    PublicationStatus, SourceBinding, TagNormalizer, WorkMatcher,
};
use msync_protocol::{
    SyncChapterMetadata, SyncMangaMetadata, SyncMangaRef, SyncOpType, SyncOperation,
    WireExternalIds,
};
use prost::Message;
use std::collections::HashMap;
use std::io::{Read, Write};
use thiserror::Error;

const TRACKER_MYANIMELIST: i32 = 1;
const TRACKER_ANILIST: i32 = 2;
const TRACKER_MANGAUPDATES: i32 = 7;

#[derive(Debug, Error)]
pub enum TachibkMigrationError {
    #[error("Gzip I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
}

// Wire tag numbers match upstream Mihon `eu.kanade.tachiyomi.data.backup.models.*` 1:1.

#[derive(Clone, PartialEq, Message)]
pub struct Backup {
    #[prost(message, repeated, tag = "1")]
    pub backup_manga: Vec<BackupManga>,
    #[prost(message, repeated, tag = "2")]
    pub backup_categories: Vec<BackupCategory>,
    #[prost(message, repeated, tag = "101")]
    pub backup_sources: Vec<BackupSource>,
    #[prost(message, repeated, tag = "106")]
    pub backup_extension_stores: Vec<BackupExtensionStore>,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupManga {
    #[prost(int64, tag = "1")]
    pub source: i64,
    #[prost(string, tag = "2")]
    pub url: String,
    #[prost(string, tag = "3")]
    pub title: String,
    #[prost(string, optional, tag = "4")]
    pub artist: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub author: Option<String>,
    #[prost(string, optional, tag = "6")]
    pub description: Option<String>,
    #[prost(string, repeated, tag = "7")]
    pub genre: Vec<String>,
    #[prost(int32, tag = "8")]
    pub status: i32,
    #[prost(string, optional, tag = "9")]
    pub thumbnail_url: Option<String>,
    #[prost(int64, tag = "13")]
    pub date_added: i64,
    #[prost(message, repeated, tag = "16")]
    pub chapters: Vec<BackupChapter>,
    #[prost(int64, repeated, tag = "17")]
    pub categories: Vec<i64>,
    #[prost(message, repeated, tag = "18")]
    pub tracking: Vec<BackupTracking>,
    #[prost(bool, optional, tag = "100")]
    pub favorite: Option<bool>,
    #[prost(message, repeated, tag = "104")]
    pub history: Vec<BackupHistory>,
    #[prost(int64, optional, tag = "107")]
    pub favorite_modified_at: Option<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupCategory {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(int64, tag = "2")]
    pub order: i64,
    #[prost(int64, tag = "3")]
    pub id: i64,
    #[prost(int64, tag = "100")]
    pub flags: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupChapter {
    #[prost(string, tag = "1")]
    pub url: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, optional, tag = "3")]
    pub scanlator: Option<String>,
    #[prost(bool, tag = "4")]
    pub read: bool,
    #[prost(bool, tag = "5")]
    pub bookmark: bool,
    #[prost(int64, tag = "6")]
    pub last_page_read: i64,
    #[prost(int64, tag = "7")]
    pub date_fetch: i64,
    #[prost(int64, tag = "8")]
    pub date_upload: i64,
    #[prost(float, tag = "9")]
    pub chapter_number: f32,
    #[prost(int64, tag = "10")]
    pub source_order: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupHistory {
    #[prost(string, tag = "1")]
    pub url: String,
    #[prost(int64, tag = "2")]
    pub last_read: i64,
    #[prost(int64, tag = "3")]
    pub read_duration: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupTracking {
    #[prost(int32, tag = "1")]
    pub sync_id: i32,
    #[prost(int64, tag = "2")]
    pub library_id: i64,
    #[prost(int32, tag = "3")]
    pub media_id_int: i32,
    #[prost(string, tag = "4")]
    pub tracking_url: String,
    #[prost(string, tag = "5")]
    pub title: String,
    #[prost(float, tag = "6")]
    pub last_chapter_read: f32,
    #[prost(int32, tag = "7")]
    pub total_chapters: i32,
    #[prost(float, tag = "8")]
    pub score: f32,
    #[prost(int32, tag = "9")]
    pub status: i32,
    #[prost(int64, tag = "100")]
    pub media_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupSource {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(int64, tag = "2")]
    pub source_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BackupExtensionStore {
    #[prost(string, tag = "1")]
    pub index_url: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, optional, tag = "3")]
    pub badge_label: Option<String>,
    #[prost(string, tag = "4")]
    pub contact_website: String,
    #[prost(string, tag = "5")]
    pub signing_key: String,
}

pub fn decode_tachibk(bytes: &[u8]) -> Result<Backup, TachibkMigrationError> {
    let payload = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut decoder = GzDecoder::new(bytes);
        let mut raw = Vec::new();
        decoder.read_to_end(&mut raw)?;
        raw
    } else {
        bytes.to_vec()
    };
    Ok(Backup::decode(payload.as_slice())?)
}

pub fn encode_tachibk(backup: &Backup) -> Result<Vec<u8>, TachibkMigrationError> {
    let raw = backup.encode_to_vec();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw)?;
    Ok(encoder.finish()?)
}

#[derive(Debug, Clone)]
pub struct TachibkImportResult {
    pub works: Vec<CanonicalWork>,
    pub sync_ops: Vec<SyncOperation>,
    pub imported_manga_count: usize,
    pub imported_category_count: usize,
    pub imported_chapter_progress_count: usize,
    pub imported_history_count: usize,
}

/// Converts a decoded Mihon `.tachibk` backup into normalized `CanonicalWork` anchors and
/// wire-compatible `SyncOperation`s ready to apply locally and push to all MSync peer devices.
pub fn import_tachibk(backup: &Backup, device_id: &str, now_ms: i64) -> TachibkImportResult {
    let mut works: Vec<CanonicalWork> = Vec::new();
    let mut ops: Vec<SyncOperation> = Vec::new();
    let mut seq: i64 = 0;

    let mut next_op = |op_type: SyncOpType, timestamp: i64| -> SyncOperation {
        seq += 1;
        SyncOperation {
            op_id: format!("tachibk-{device_id}-{seq}"),
            device_id: device_id.to_string(),
            seq,
            timestamp,
            op_type,
            manga: None,
            manga_meta: None,
            chapter: None,
            read: None,
            bookmark: None,
            last_page_read: None,
            read_at_ms: None,
            read_duration_ms: None,
            favorite: None,
            favorite_at_ms: None,
            category_name: None,
            previous_category_name: None,
            category_order: None,
            category_flags: None,
            category_names: None,
            extension_store_url: None,
            extension_store_name: None,
            target_manga: None,
            target_manga_meta: None,
            replace_old: None,
            migrated_chapters: None,
        }
    };

    let mut category_name_by_order: HashMap<i64, String> = HashMap::new();
    let mut category_name_by_id: HashMap<i64, String> = HashMap::new();
    for cat in &backup.backup_categories {
        category_name_by_order.insert(cat.order, cat.name.clone());
        if cat.id != 0 {
            category_name_by_id.insert(cat.id, cat.name.clone());
        }
        let mut op = next_op(SyncOpType::CategoryUpsert, now_ms);
        op.category_name = Some(cat.name.clone());
        op.category_order = Some(cat.order);
        op.category_flags = Some(cat.flags);
        ops.push(op);
    }

    let mut chapter_progress_count = 0usize;
    let mut history_count = 0usize;

    for manga in &backup.backup_manga {
        let external_ids = extract_external_ids(&manga.tracking);
        let binding = SourceBinding {
            source_id: manga.source,
            url: manga.url.clone(),
            lang: None,
        };
        let props = CanonicalProperties {
            publication_status: PublicationStatus::from_mihon_status(i64::from(manga.status)),
            authors: manga.author.iter().cloned().collect(),
            artists: manga.artist.iter().cloned().collect(),
            ..Default::default()
        };

        let work_id = match WorkMatcher::match_candidate(
            &works,
            &manga.title,
            manga.author.as_deref(),
            &external_ids,
            Some(&binding),
        ) {
            MatchDecision::AutoLink { work_id } => {
                if let Some(existing) = works.iter_mut().find(|w| w.work_id == work_id) {
                    existing.source_bindings.insert(binding.clone());
                    existing.apply_metadata_update(
                        Some(&manga.title),
                        &props,
                        &manga.genre,
                        &external_ids,
                        PropertyProvenance::SourceRaw,
                    );
                }
                work_id
            }
            MatchDecision::SuggestMerge { .. } | MatchDecision::CreateNew => {
                let provenance = if external_ids.anilist.is_some()
                    || external_ids.mal.is_some()
                    || external_ids.mangaupdates.is_some()
                {
                    PropertyProvenance::TrackerAnchor
                } else {
                    PropertyProvenance::SourceRaw
                };
                let mut w = CanonicalWork::new(manga.title.clone(), provenance);
                w.source_bindings.insert(binding.clone());
                w.apply_metadata_update(
                    Some(&manga.title),
                    &props,
                    &manga.genre,
                    &external_ids,
                    provenance,
                );
                let id = w.work_id.clone();
                works.push(w);
                id
            }
        };

        let canonical_tags = TagNormalizer::canonicalize_list(&manga.genre);
        let wire_meta = SyncMangaMetadata {
            title: manga.title.clone(),
            thumbnail_url: manga.thumbnail_url.clone(),
            author: manga.author.clone(),
            artist: manga.artist.clone(),
            status: i64::from(manga.status),
            work_id: Some(work_id),
            external_ids: Some(WireExternalIds {
                anilist: external_ids.anilist,
                mal: external_ids.mal,
                mangaupdates: external_ids.mangaupdates.clone(),
                mangadex: external_ids.mangadex.clone(),
            }),
            canonical_tags: if canonical_tags.is_empty() {
                None
            } else {
                Some(canonical_tags)
            },
        };
        let manga_ref = SyncMangaRef::new(manga.source, manga.url.clone());

        let is_fav = manga.favorite.unwrap_or(true);
        let fav_ts = manga
            .favorite_modified_at
            .or((manga.date_added > 0).then_some(manga.date_added))
            .unwrap_or(now_ms);
        let mut fav_op = next_op(SyncOpType::MangaFavorite, fav_ts);
        fav_op.manga = Some(manga_ref.clone());
        fav_op.manga_meta = Some(wire_meta.clone());
        fav_op.favorite = Some(is_fav);
        fav_op.favorite_at_ms = Some(fav_ts);
        ops.push(fav_op);

        if !manga.categories.is_empty() {
            let names: Vec<String> = manga
                .categories
                .iter()
                .filter_map(|&ref_id| {
                    category_name_by_order
                        .get(&ref_id)
                        .or_else(|| category_name_by_id.get(&ref_id))
                        .cloned()
                })
                .collect();
            if !names.is_empty() {
                let mut cat_op = next_op(SyncOpType::MangaCategories, now_ms);
                cat_op.manga = Some(manga_ref.clone());
                cat_op.manga_meta = Some(wire_meta.clone());
                cat_op.category_names = Some(names);
                ops.push(cat_op);
            }
        }

        let mut chapter_meta_by_url: HashMap<String, SyncChapterMetadata> = HashMap::new();
        for ch in &manga.chapters {
            let ch_meta = SyncChapterMetadata {
                url: ch.url.clone(),
                name: ch.name.clone(),
                chapter_number: f64::from(ch.chapter_number),
                scanlator: ch.scanlator.clone(),
                source_order: ch.source_order,
            };
            chapter_meta_by_url.insert(ch.url.clone(), ch_meta.clone());

            if ch.read || ch.bookmark || ch.last_page_read > 0 {
                let ts = if ch.date_fetch > 0 {
                    ch.date_fetch
                } else {
                    now_ms
                };
                let mut ch_op = next_op(SyncOpType::ChapterProgress, ts);
                ch_op.manga = Some(manga_ref.clone());
                ch_op.manga_meta = Some(wire_meta.clone());
                ch_op.chapter = Some(ch_meta);
                ch_op.read = Some(ch.read);
                ch_op.bookmark = Some(ch.bookmark);
                ch_op.last_page_read = Some(ch.last_page_read as i32);
                ops.push(ch_op);
                chapter_progress_count += 1;
            }
        }

        for hist in &manga.history {
            if hist.last_read <= 0 {
                continue;
            }
            let ch_meta = chapter_meta_by_url
                .get(&hist.url)
                .cloned()
                .unwrap_or_else(|| SyncChapterMetadata {
                    url: hist.url.clone(),
                    name: hist.url.clone(),
                    chapter_number: -1.0,
                    scanlator: None,
                    source_order: 0,
                });
            let mut h_op = next_op(SyncOpType::HistoryUpsert, hist.last_read);
            h_op.manga = Some(manga_ref.clone());
            h_op.manga_meta = Some(wire_meta.clone());
            h_op.chapter = Some(ch_meta);
            h_op.read_at_ms = Some(hist.last_read);
            h_op.read_duration_ms = Some(hist.read_duration);
            ops.push(h_op);
            history_count += 1;
        }
    }

    TachibkImportResult {
        imported_manga_count: backup.backup_manga.len(),
        imported_category_count: backup.backup_categories.len(),
        imported_chapter_progress_count: chapter_progress_count,
        imported_history_count: history_count,
        works,
        sync_ops: ops,
    }
}

fn extract_external_ids(tracks: &[BackupTracking]) -> ExternalIds {
    let mut ids = ExternalIds::default();
    for tr in tracks {
        let remote_id = if tr.media_id > 0 {
            tr.media_id
        } else {
            i64::from(tr.media_id_int)
        };
        if remote_id <= 0 {
            continue;
        }
        match tr.sync_id {
            TRACKER_MYANIMELIST => ids.mal = Some(remote_id),
            TRACKER_ANILIST => ids.anilist = Some(remote_id),
            TRACKER_MANGAUPDATES => ids.mangaupdates = Some(remote_id.to_string()),
            _ => {}
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tachibk_round_trip_and_canonical_work_dedup_across_two_sources() {
        let backup = Backup {
            backup_categories: vec![BackupCategory {
                name: "Action Favs".into(),
                order: 0,
                id: 10,
                flags: 0,
            }],
            backup_manga: vec![
                BackupManga {
                    source: 1001,
                    url: "/en/solo-leveling".into(),
                    title: "Solo Leveling".into(),
                    artist: Some("DUBU".into()),
                    author: Some("Chugong".into()),
                    description: None,
                    genre: vec!["Action".into(), "Science Fiction".into()],
                    status: 2,
                    thumbnail_url: None,
                    date_added: 1_700_000_000_000,
                    chapters: vec![BackupChapter {
                        url: "/ch/42".into(),
                        name: "Ch. 42".into(),
                        scanlator: None,
                        read: true,
                        bookmark: false,
                        last_page_read: 15,
                        date_fetch: 1_700_000_100_000,
                        date_upload: 0,
                        chapter_number: 42.0,
                        source_order: 42,
                    }],
                    categories: vec![0],
                    tracking: vec![BackupTracking {
                        sync_id: TRACKER_ANILIST,
                        library_id: 1,
                        media_id_int: 0,
                        tracking_url: String::new(),
                        title: "Solo Leveling".into(),
                        last_chapter_read: 42.0,
                        total_chapters: 179,
                        score: 9.0,
                        status: 2,
                        media_id: 105398,
                    }],
                    favorite: Some(true),
                    history: vec![BackupHistory {
                        url: "/ch/42".into(),
                        last_read: 1_700_000_200_000,
                        read_duration: 120_000,
                    }],
                    favorite_modified_at: Some(1_700_000_050_000),
                },
                BackupManga {
                    source: 2002,
                    url: "/id/solo-leveling".into(),
                    title: "Solo Leveling (ID)".into(),
                    artist: None,
                    author: Some("Chugong".into()),
                    description: None,
                    genre: vec!["Aksi".into(), "Fiksi Ilmiah".into()],
                    status: 2,
                    thumbnail_url: None,
                    date_added: 1_700_000_300_000,
                    chapters: vec![],
                    categories: vec![0],
                    tracking: vec![BackupTracking {
                        sync_id: TRACKER_ANILIST,
                        library_id: 2,
                        media_id_int: 0,
                        tracking_url: String::new(),
                        title: "Solo Leveling".into(),
                        last_chapter_read: 42.0,
                        total_chapters: 179,
                        score: 9.0,
                        status: 2,
                        media_id: 105398,
                    }],
                    favorite: Some(true),
                    history: vec![],
                    favorite_modified_at: None,
                },
            ],
            backup_sources: vec![],
            backup_extension_stores: vec![],
        };

        let encoded = encode_tachibk(&backup).unwrap();
        let decoded = decode_tachibk(&encoded).unwrap();
        assert_eq!(decoded.backup_manga.len(), 2);

        let result = import_tachibk(&decoded, "dev-harmony-01", 1_700_000_500_000);
        // Both EN and ID entries share AniList ID 105398 -> auto-linked into 1 CanonicalWork!
        assert_eq!(result.works.len(), 1);
        assert_eq!(result.works[0].source_bindings.len(), 2);
        assert!(result.works[0].canonical_tags.contains("action"));
        assert!(result.works[0].canonical_tags.contains("sci-fi"));
        assert_eq!(result.imported_chapter_progress_count, 1);
        assert_eq!(result.imported_history_count, 1);
        assert!(result
            .sync_ops
            .iter()
            .any(|op| op.op_type == SyncOpType::CategoryUpsert));
    }
}
