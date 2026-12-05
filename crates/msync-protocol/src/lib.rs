//! Wire-compatible MSync / Mihon Sync protocol v1 models and Gzip JSON codec.
//!
//! Field names match `mihon.sync.model.SyncModels` in Android (`camelCase` JSON) so Android
//! peers running `v0.21.3-sync.*` interoperate seamlessly with Rust-backed clients. Additive
//! canonical work fields are optional and omitted when absent.

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Gzip I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SyncBackendType {
    None,
    GlcDrive,
    CustomWebdav,
    CustomS3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SyncOpType {
    HistoryUpsert,
    HistoryDelete,
    HistoryClearAll,
    ChapterProgress,
    MangaFavorite,
    MangaCategories,
    CategoryUpsert,
    CategoryDelete,
    CategoryReorder,
    ExtensionStoreUpsert,
    ExtensionStoreDelete,
    MangaMigrated,
    WorkMerge,
    WorkSplit,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncMangaRef {
    pub source: i64,
    pub url: String,
}

impl SyncMangaRef {
    pub fn new(source: i64, url: impl Into<String>) -> Self {
        Self {
            source,
            url: url.into(),
        }
    }

    pub fn key(&self) -> String {
        format!("{}|{}", self.source, self.url)
    }
}

/// Optional external tracker IDs carried alongside canonical work metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireExternalIds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anilist: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mal: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mangaupdates: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mangadex: Option<String>,
}

/// Lightweight metadata carried alongside history/progress/favorite ops.
///
/// Additive `workId`, `externalIds`, and `canonicalTags` are optional so older Android peers
/// with `ignoreUnknownKeys = true` safely ignore them while newer MSync peers get instant
/// canonical anchor linking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncMangaMetadata {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    #[serde(default)]
    pub status: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<WireExternalIds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncChapterMetadata {
    pub url: String,
    pub name: String,
    #[serde(default = "default_chapter_number")]
    pub chapter_number: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanlator: Option<String>,
    #[serde(default)]
    pub source_order: i64,
}

fn default_chapter_number() -> f64 {
    -1.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigratedChapterState {
    pub chapter: SyncChapterMetadata,
    pub read: bool,
    pub bookmark: bool,
    pub last_page_read: i32,
    pub date_fetch_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at_ms: Option<i64>,
    #[serde(default)]
    pub read_duration_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOperation {
    pub op_id: String,
    pub device_id: String,
    #[serde(default)]
    pub seq: i64,
    pub timestamp: i64,
    #[serde(rename = "type")]
    pub op_type: SyncOpType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manga: Option<SyncMangaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manga_meta: Option<SyncMangaMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter: Option<SyncChapterMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bookmark: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_page_read: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_duration_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_category_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_order: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_flags: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_names: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_store_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_store_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_manga: Option<SyncMangaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_manga_meta: Option<SyncMangaMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_old: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_chapters: Option<Vec<MigratedChapterState>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absorbed_work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpFileEntry {
    pub file: String,
    pub start_seq: i64,
    pub end_seq: i64,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceHead {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub device_id: String,
    pub device_name: String,
    #[serde(default)]
    pub head_seq: i64,
    #[serde(default)]
    pub snapshot_seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_file: Option<String>,
    #[serde(default)]
    pub op_files: Vec<OpFileEntry>,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneKind {
    HistoryManga,
    HistoryChapter,
    HistoryAll,
    MangaUnfavorite,
    MangaMigratedFrom,
    CategoryDeleted,
    ExtensionStoreDeleted,
}

impl TombstoneKind {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::HistoryManga => "history_manga",
            Self::HistoryChapter => "history_chapter",
            Self::HistoryAll => "history_all",
            Self::MangaUnfavorite => "manga_unfavorite",
            Self::MangaMigratedFrom => "manga_migrated_from",
            Self::CategoryDeleted => "category_deleted",
            Self::ExtensionStoreDeleted => "extension_store_deleted",
        }
    }
}

pub fn encode_ops_gzip(ops: &[SyncOperation]) -> Result<Vec<u8>, ProtocolError> {
    let json = serde_json::to_vec(ops)?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&json)?;
    Ok(encoder.finish()?)
}

const MAX_SYNC_OPS_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

pub fn decode_ops_gzip(bytes: &[u8]) -> Result<Vec<SyncOperation>, ProtocolError> {
    let decoder = GzDecoder::new(bytes);
    let mut limited = decoder.take((MAX_SYNC_OPS_DECOMPRESSED_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > MAX_SYNC_OPS_DECOMPRESSED_BYTES {
        return Err(ProtocolError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed sync ops exceed 64 MiB safety limit",
        )));
    }
    Ok(serde_json::from_slice(&out)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_v1_device_head_and_ops_wire_parity() {
        // Golden JSON matching Kotlin kotlinx.serialization output from mihon-sync v0.21.3-sync.10
        let android_head_json = r#"{
            "schemaVersion": 1,
            "deviceId": "dev-android-01",
            "deviceName": "Pixel 9",
            "headSeq": 42,
            "snapshotSeq": 42,
            "snapshotFile": "snapshot-42.json.gz",
            "opFiles": [{"file":"ops-1-42.json.gz","startSeq":1,"endSeq":42,"count":42}],
            "updatedAt": 1733299200000
        }"#;

        let head: DeviceHead = serde_json::from_str(android_head_json).unwrap();
        assert_eq!(head.schema_version, 1);
        assert_eq!(head.device_id, "dev-android-01");
        assert_eq!(head.op_files.len(), 1);
        assert_eq!(head.op_files[0].end_seq, 42);

        let android_ops_json = r#"[{
            "opId": "op-1",
            "deviceId": "dev-android-01",
            "seq": 1,
            "timestamp": 1733299200000,
            "type": "CHAPTER_PROGRESS",
            "manga": {"source": 12345, "url": "/manga/solo-leveling"},
            "mangaMeta": {"title": "Solo Leveling", "author": "Chugong", "status": 2},
            "chapter": {"url": "/ch/42", "name": "Ch. 42", "chapterNumber": 42.0, "sourceOrder": 42},
            "read": true,
            "bookmark": false,
            "lastPageRead": 18
        }]"#;

        let ops: Vec<SyncOperation> = serde_json::from_str(android_ops_json).unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].op_type, SyncOpType::ChapterProgress);
        assert_eq!(
            ops[0].manga.as_ref().unwrap().key(),
            "12345|/manga/solo-leveling"
        );
        assert!(ops[0].manga_meta.as_ref().unwrap().work_id.is_none());

        let gz = encode_ops_gzip(&ops).unwrap();
        let decoded = decode_ops_gzip(&gz).unwrap();
        assert_eq!(decoded, ops);
    }

    #[test]
    fn additive_canonical_work_fields_round_trip_cleanly() {
        let op = SyncOperation {
            op_id: "op-2".into(),
            device_id: "dev-harmony-01".into(),
            seq: 1,
            timestamp: 1733299300000,
            op_type: SyncOpType::MangaFavorite,
            manga: Some(SyncMangaRef::new(999, "/komik/solo-leveling")),
            manga_meta: Some(SyncMangaMetadata {
                title: "Solo Leveling".into(),
                thumbnail_url: None,
                author: Some("Chugong".into()),
                artist: None,
                status: 2,
                work_id: Some("msw_01J9XTEST".into()),
                external_ids: Some(WireExternalIds {
                    anilist: Some(105398),
                    mal: Some(121496),
                    mangaupdates: Some("151349".into()),
                    mangadex: None,
                }),
                canonical_tags: Some(vec!["action".into(), "fantasy".into(), "manhwa".into()]),
            }),
            chapter: None,
            read: None,
            bookmark: None,
            last_page_read: None,
            read_at_ms: None,
            read_duration_ms: None,
            favorite: Some(true),
            favorite_at_ms: Some(1733299300000),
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
            primary_work_id: None,
            absorbed_work_id: None,
            split_work_id: None,
            split_title: None,
        };

        let gz = encode_ops_gzip(std::slice::from_ref(&op)).unwrap();
        let decoded = decode_ops_gzip(&gz).unwrap();
        assert_eq!(decoded, vec![op]);
    }

    #[test]
    fn work_merge_and_split_ops_round_trip_wire_cleanly() {
        let json = r#"[
            {"opId":"wm-1","deviceId":"dev-a","seq":1,"timestamp":1000,"type":"WORK_MERGE","primaryWorkId":"msw_1","absorbedWorkId":"msw_2"},
            {"opId":"ws-1","deviceId":"dev-a","seq":2,"timestamp":2000,"type":"WORK_SPLIT","primaryWorkId":"msw_1","absorbedWorkId":"msw_2","splitWorkId":"msw_2","splitTitle":"Split Title","manga":{"source":99,"url":"/m/2"}}
        ]"#;
        let ops: Vec<SyncOperation> = serde_json::from_str(json).unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].op_type, SyncOpType::WorkMerge);
        assert_eq!(ops[1].op_type, SyncOpType::WorkSplit);
        let gz = encode_ops_gzip(&ops).unwrap();
        let decoded = decode_ops_gzip(&gz).unwrap();
        assert_eq!(decoded, ops);
    }
}
