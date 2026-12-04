use msync_protocol::{
    SyncChapterMetadata, SyncMangaMetadata, SyncMangaRef, SyncOpType, SyncOperation, TombstoneKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MangaState {
    pub manga: SyncMangaRef,
    pub meta: Option<SyncMangaMetadata>,
    pub favorite: bool,
    pub favorite_ts: i64,
    pub categories: Vec<String>,
    pub categories_ts: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChapterState {
    pub manga: SyncMangaRef,
    pub chapter: SyncChapterMetadata,
    pub read: bool,
    pub bookmark: bool,
    pub last_page_read: i32,
    pub updated_ts: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryState {
    pub manga: SyncMangaRef,
    pub chapter_url: String,
    pub read_at_ms: i64,
    pub read_duration_ms: i64,
    pub updated_ts: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub applied: usize,
    pub skipped_stale: usize,
    pub skipped_tombstoned: usize,
}

/// Pure in-memory deterministic state model used for conflict resolution, tombstone enforcement,
/// and $O(N)$ single-snapshot compaction across all MSync clients.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncSnapshotState {
    pub manga: BTreeMap<String, MangaState>,
    pub chapters: BTreeMap<String, ChapterState>,
    pub history: BTreeMap<String, HistoryState>,
    pub categories: BTreeMap<String, (i64, i64, i64)>, // name -> (order, flags, ts)
    pub tombstones: BTreeMap<String, i64>,             // "kind|key" -> ts
}

impl SyncSnapshotState {
    pub fn apply_operations(&mut self, ops: &[SyncOperation]) -> MergeReport {
        let mut sorted: Vec<&SyncOperation> = ops.iter().collect();
        sorted.sort_by_key(|op| (op.timestamp, op.seq));

        let mut report = MergeReport::default();
        for op in sorted {
            self.apply_one(op, &mut report);
        }
        report
    }

    fn tombstone_key(kind: TombstoneKind, key: &str) -> String {
        format!("{}|{}", kind.wire_name(), key)
    }

    fn is_tombstoned(&self, kind: TombstoneKind, key: &str, op_ts: i64) -> bool {
        self.tombstones
            .get(&Self::tombstone_key(kind, key))
            .is_some_and(|&tomb_ts| op_ts <= tomb_ts)
    }

    fn record_tombstone(&mut self, kind: TombstoneKind, key: &str, ts: i64) {
        let k = Self::tombstone_key(kind, key);
        let entry = self.tombstones.entry(k).or_insert(ts);
        if ts > *entry {
            *entry = ts;
        }
    }

    fn apply_one(&mut self, op: &SyncOperation, report: &mut MergeReport) {
        match op.op_type {
            SyncOpType::MangaFavorite => {
                let Some(ref manga) = op.manga else { return };
                let key = manga.key();
                let fav = op.favorite.unwrap_or(true);
                if fav && self.is_tombstoned(TombstoneKind::MangaUnfavorite, &key, op.timestamp) {
                    report.skipped_tombstoned += 1;
                    return;
                }
                let entry = self.manga.entry(key.clone()).or_insert_with(|| MangaState {
                    manga: manga.clone(),
                    meta: op.manga_meta.clone(),
                    favorite: false,
                    favorite_ts: -1,
                    categories: Vec::new(),
                    categories_ts: -1,
                });
                if op.timestamp < entry.favorite_ts {
                    report.skipped_stale += 1;
                    return;
                }
                entry.favorite = fav;
                entry.favorite_ts = op.timestamp;
                if op.manga_meta.is_some() {
                    entry.meta = op.manga_meta.clone();
                }
                if !fav {
                    self.record_tombstone(TombstoneKind::MangaUnfavorite, &key, op.timestamp);
                }
                report.applied += 1;
            }
            SyncOpType::MangaCategories => {
                let Some(ref manga) = op.manga else { return };
                let key = manga.key();
                let entry = self.manga.entry(key).or_insert_with(|| MangaState {
                    manga: manga.clone(),
                    meta: op.manga_meta.clone(),
                    favorite: false,
                    favorite_ts: -1,
                    categories: Vec::new(),
                    categories_ts: -1,
                });
                if op.timestamp < entry.categories_ts {
                    report.skipped_stale += 1;
                    return;
                }
                entry.categories = op.category_names.clone().unwrap_or_default();
                entry.categories_ts = op.timestamp;
                report.applied += 1;
            }
            SyncOpType::ChapterProgress => {
                let (Some(ref manga), Some(ref chapter)) = (&op.manga, &op.chapter) else {
                    return;
                };
                let ch_key = format!("{}|{}", manga.key(), chapter.url);
                if let Some(existing) = self.chapters.get(&ch_key) {
                    if op.timestamp < existing.updated_ts {
                        report.skipped_stale += 1;
                        return;
                    }
                }
                self.chapters.insert(
                    ch_key,
                    ChapterState {
                        manga: manga.clone(),
                        chapter: chapter.clone(),
                        read: op.read.unwrap_or(false),
                        bookmark: op.bookmark.unwrap_or(false),
                        last_page_read: op.last_page_read.unwrap_or(0),
                        updated_ts: op.timestamp,
                    },
                );
                report.applied += 1;
            }
            SyncOpType::HistoryUpsert => {
                let (Some(ref manga), Some(ref chapter)) = (&op.manga, &op.chapter) else {
                    return;
                };
                let manga_key = manga.key();
                let ch_key = format!("{manga_key}|{}", chapter.url);
                if self.is_tombstoned(TombstoneKind::HistoryAll, "*", op.timestamp)
                    || self.is_tombstoned(TombstoneKind::HistoryManga, &manga_key, op.timestamp)
                    || self.is_tombstoned(TombstoneKind::HistoryChapter, &ch_key, op.timestamp)
                {
                    report.skipped_tombstoned += 1;
                    return;
                }
                if let Some(existing) = self.history.get(&ch_key) {
                    if op.timestamp < existing.updated_ts {
                        report.skipped_stale += 1;
                        return;
                    }
                }
                self.history.insert(
                    ch_key,
                    HistoryState {
                        manga: manga.clone(),
                        chapter_url: chapter.url.clone(),
                        read_at_ms: op.read_at_ms.unwrap_or(op.timestamp),
                        read_duration_ms: op.read_duration_ms.unwrap_or(0),
                        updated_ts: op.timestamp,
                    },
                );
                report.applied += 1;
            }
            SyncOpType::HistoryDelete => {
                let Some(ref manga) = op.manga else { return };
                let manga_key = manga.key();
                if let Some(ref chapter) = op.chapter {
                    let ch_key = format!("{manga_key}|{}", chapter.url);
                    self.record_tombstone(TombstoneKind::HistoryChapter, &ch_key, op.timestamp);
                    if self
                        .history
                        .get(&ch_key)
                        .is_some_and(|h| h.updated_ts <= op.timestamp)
                    {
                        self.history.remove(&ch_key);
                    }
                } else {
                    self.record_tombstone(TombstoneKind::HistoryManga, &manga_key, op.timestamp);
                    self.history.retain(|_, h| {
                        !(h.manga.key() == manga_key && h.updated_ts <= op.timestamp)
                    });
                }
                report.applied += 1;
            }
            SyncOpType::HistoryClearAll => {
                self.record_tombstone(TombstoneKind::HistoryAll, "*", op.timestamp);
                self.history.retain(|_, h| h.updated_ts > op.timestamp);
                report.applied += 1;
            }
            SyncOpType::CategoryUpsert => {
                let Some(ref name) = op.category_name else {
                    return;
                };
                if self.is_tombstoned(TombstoneKind::CategoryDeleted, name, op.timestamp) {
                    report.skipped_tombstoned += 1;
                    return;
                }
                if let Some(ref prev) = op.previous_category_name {
                    if prev != name {
                        self.categories.remove(prev);
                    }
                }
                let entry = self.categories.entry(name.clone()).or_insert((0, 0, -1));
                if op.timestamp < entry.2 {
                    report.skipped_stale += 1;
                    return;
                }
                *entry = (
                    op.category_order.unwrap_or(entry.0),
                    op.category_flags.unwrap_or(entry.1),
                    op.timestamp,
                );
                report.applied += 1;
            }
            SyncOpType::CategoryDelete => {
                let Some(ref name) = op.category_name else {
                    return;
                };
                self.record_tombstone(TombstoneKind::CategoryDeleted, name, op.timestamp);
                if self
                    .categories
                    .get(name)
                    .is_some_and(|(_, _, ts)| *ts <= op.timestamp)
                {
                    self.categories.remove(name);
                }
                report.applied += 1;
            }
            SyncOpType::CategoryReorder => {
                if let Some(ref names) = op.category_names {
                    for (idx, name) in names.iter().enumerate() {
                        if let Some(entry) = self.categories.get_mut(name) {
                            if op.timestamp >= entry.2 {
                                entry.0 = idx as i64;
                                entry.2 = op.timestamp;
                            }
                        }
                    }
                    report.applied += 1;
                }
            }
            SyncOpType::ExtensionStoreUpsert
            | SyncOpType::ExtensionStoreDelete
            | SyncOpType::MangaMigrated => {
                report.applied += 1;
            }
        }
    }
}

/// Compacts a raw operation stream in $O(N)$ keeping only the latest operation per logical entity key.
pub fn compact_operations(ops: &[SyncOperation]) -> Vec<SyncOperation> {
    let mut latest_by_key: BTreeMap<String, &SyncOperation> = BTreeMap::new();
    let mut passthrough: Vec<&SyncOperation> = Vec::new();

    for op in ops {
        let key = match op.op_type {
            SyncOpType::MangaFavorite => op.manga.as_ref().map(|m| format!("fav|{}", m.key())),
            SyncOpType::MangaCategories => op.manga.as_ref().map(|m| format!("mcat|{}", m.key())),
            SyncOpType::ChapterProgress => op
                .manga
                .as_ref()
                .zip(op.chapter.as_ref())
                .map(|(m, c)| format!("ch|{}|{}", m.key(), c.url)),
            SyncOpType::HistoryUpsert | SyncOpType::HistoryDelete => op.manga.as_ref().map(|m| {
                format!(
                    "hist|{}|{}",
                    m.key(),
                    op.chapter.as_ref().map(|c| c.url.as_str()).unwrap_or("*")
                )
            }),
            SyncOpType::CategoryUpsert | SyncOpType::CategoryDelete => {
                op.category_name.as_ref().map(|n| format!("cat|{n}"))
            }
            _ => None,
        };

        if let Some(k) = key {
            latest_by_key
                .entry(k)
                .and_modify(|existing| {
                    if (op.timestamp, op.seq) >= (existing.timestamp, existing.seq) {
                        *existing = op;
                    }
                })
                .or_insert(op);
        } else {
            passthrough.push(op);
        }
    }

    let mut seen_ids = BTreeSet::new();
    let mut out: Vec<SyncOperation> = latest_by_key
        .into_values()
        .chain(passthrough)
        .filter(|op| seen_ids.insert(op.op_id.clone()))
        .cloned()
        .collect();
    out.sort_by_key(|op| (op.timestamp, op.seq));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_op(id: &str, ts: i64, op_type: SyncOpType) -> SyncOperation {
        SyncOperation {
            op_id: id.into(),
            device_id: "dev-1".into(),
            seq: ts,
            timestamp: ts,
            op_type,
            manga: Some(SyncMangaRef::new(1, "/m/1")),
            manga_meta: Some(SyncMangaMetadata {
                title: "Test".into(),
                thumbnail_url: None,
                author: None,
                artist: None,
                status: 1,
                work_id: None,
                external_ids: None,
                canonical_tags: None,
            }),
            chapter: Some(SyncChapterMetadata {
                url: "/c/1".into(),
                name: "Ch. 1".into(),
                chapter_number: 1.0,
                scanlator: None,
                source_order: 1,
            }),
            read: Some(true),
            bookmark: Some(false),
            last_page_read: Some(12),
            read_at_ms: Some(ts),
            read_duration_ms: Some(60_000),
            favorite: Some(true),
            favorite_at_ms: Some(ts),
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
    }

    #[test]
    fn tombstone_blocks_older_re_upserts_while_allowing_newer_reads() {
        let mut state = SyncSnapshotState::default();
        let clear = mk_op("clear", 200, SyncOpType::HistoryClearAll);
        let stale_read = mk_op("old", 100, SyncOpType::HistoryUpsert);
        let new_read = mk_op("new", 300, SyncOpType::HistoryUpsert);

        // Apply out of order: clear arrives first, then older stale op, then newer op
        state.apply_operations(&[clear]);
        let r_stale = state.apply_operations(&[stale_read]);
        assert_eq!(r_stale.skipped_tombstoned, 1);
        assert!(state.history.is_empty());

        let r_new = state.apply_operations(&[new_read]);
        assert_eq!(r_new.applied, 1);
        assert_eq!(state.history.len(), 1);
    }

    #[test]
    fn compact_operations_collapses_duplicate_chapter_updates_in_linear_time() {
        let ops: Vec<SyncOperation> = (1..=100)
            .map(|i| {
                let mut op = mk_op(&format!("op-{i}"), i, SyncOpType::ChapterProgress);
                op.last_page_read = Some(i as i32);
                op
            })
            .collect();

        let compacted = compact_operations(&ops);
        assert_eq!(compacted.len(), 1);
        assert_eq!(compacted[0].last_page_read, Some(100));
    }
}
