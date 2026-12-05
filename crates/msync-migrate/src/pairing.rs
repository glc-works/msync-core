//! Automatic download pairing: matches scanned Mihon loose-image chapter folders and `.cbz`
//! archives back to `CanonicalWork` entries and normalized chapter numbers.
//!
//! Matching priority (strictly avoiding false merges or Chapter 0 collisions):
//! 1. Embedded `msync.json` (`workId` or `sourceId + chapterUrl`) -> `ExactMetadata`
//! 2. Embedded `ComicInfo.xml` / `msync.json` `seriesTitle` or `<Source>/<Manga>/<Chapter>`
//!    folder name matched unambiguously via `WorkMatcher::normalize_title` -> `TitleChapterMatch`
//! 3. Otherwise -> `Unmatched` (chapter number is still normalized via `ChapterNumberNormalizer`).

use crate::archive::{inspect_cbz_bytes, ArchiveError, ChapterArchiveMeta};
use msync_canon::{CanonicalWork, ChapterNumberNormalizer, WorkMatcher};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const IMAGE_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "webp", "avif", "gif", "jxl", "bmp"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadCandidate {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_folder: Option<String>,
    pub chapter_folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ChapterArchiveMeta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PairingConfidence {
    ExactMetadata,
    TitleChapterMatch,
    Unmatched,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedDownload {
    pub path: String,
    pub confidence: PairingConfidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_work_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_volume: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_number: Option<f64>,
    pub is_extra: bool,
    pub chapter_title: String,
}

fn work_matches_normalized_title(work: &CanonicalWork, norm_target: &str) -> bool {
    if norm_target.is_empty() {
        return false;
    }
    if WorkMatcher::normalize_title(&work.titles.canonical) == norm_target {
        return true;
    }
    work.titles
        .localized
        .values()
        .chain(work.titles.alt.iter())
        .any(|t| WorkMatcher::normalize_title(t) == norm_target)
}

/// Pairs offline download candidates against a profile's `CanonicalWork` library.
pub fn pair_download_candidates(
    candidates: &[DownloadCandidate],
    works: &[CanonicalWork],
) -> Vec<PairedDownload> {
    candidates
        .iter()
        .map(|cand| pair_one(cand, works))
        .collect()
}

fn pair_one(cand: &DownloadCandidate, works: &[CanonicalWork]) -> PairedDownload {
    let chapter_label = cand
        .meta
        .as_ref()
        .and_then(|m| m.chapter_title.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&cand.chapter_folder);
    let explicit_num = cand.meta.as_ref().and_then(|m| m.chapter_number);
    let parsed_ch = ChapterNumberNormalizer::parse(chapter_label, explicit_num);

    // 1. Exact metadata match (`msync.json` workId or sourceId + chapterUrl binding)
    if let Some(meta) = &cand.meta {
        if let Some(ref wid) = meta.work_id {
            if let Some(work) = works.iter().find(|w| &w.work_id == wid) {
                return PairedDownload {
                    path: cand.path.clone(),
                    confidence: PairingConfidence::ExactMetadata,
                    work_id: Some(work.work_id.clone()),
                    matched_work_title: Some(work.titles.canonical.clone()),
                    chapter_volume: parsed_ch.volume,
                    chapter_number: parsed_ch.number,
                    is_extra: parsed_ch.is_extra,
                    chapter_title: chapter_label.to_string(),
                };
            }
        }
        if let (Some(src_id), Some(ref ch_url)) = (meta.source_id, &meta.chapter_url) {
            if let Some(work) = works.iter().find(|w| {
                w.source_bindings.iter().any(|b| {
                    b.source_id == src_id && !b.url.is_empty() && ch_url.starts_with(&b.url)
                })
            }) {
                return PairedDownload {
                    path: cand.path.clone(),
                    confidence: PairingConfidence::ExactMetadata,
                    work_id: Some(work.work_id.clone()),
                    matched_work_title: Some(work.titles.canonical.clone()),
                    chapter_volume: parsed_ch.volume,
                    chapter_number: parsed_ch.number,
                    is_extra: parsed_ch.is_extra,
                    chapter_title: chapter_label.to_string(),
                };
            }
        }
    }

    // 2. Unambiguous normalized title match from embedded seriesTitle or parent folder name
    let series_hint = cand
        .meta
        .as_ref()
        .and_then(|m| m.series_title.as_deref())
        .filter(|s| !s.trim().is_empty())
        .or(cand.series_folder.as_deref());

    if let Some(raw_series) = series_hint {
        let norm = WorkMatcher::normalize_title(raw_series);
        let matches: Vec<&CanonicalWork> = works
            .iter()
            .filter(|w| work_matches_normalized_title(w, &norm))
            .collect();
        if matches.len() == 1 {
            let work = matches[0];
            return PairedDownload {
                path: cand.path.clone(),
                confidence: PairingConfidence::TitleChapterMatch,
                work_id: Some(work.work_id.clone()),
                matched_work_title: Some(work.titles.canonical.clone()),
                chapter_volume: parsed_ch.volume,
                chapter_number: parsed_ch.number,
                is_extra: parsed_ch.is_extra,
                chapter_title: chapter_label.to_string(),
            };
        }
    }

    PairedDownload {
        path: cand.path.clone(),
        confidence: PairingConfidence::Unmatched,
        work_id: None,
        matched_work_title: None,
        chapter_volume: parsed_ch.volume,
        chapter_number: parsed_ch.number,
        is_extra: parsed_ch.is_extra,
        chapter_title: chapter_label.to_string(),
    }
}

fn is_image_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| IMAGE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn is_cbz_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cbz"))
}

fn collect_download_candidates(
    dir: &Path,
    out: &mut Vec<DownloadCandidate>,
) -> Result<(), ArchiveError> {
    let mut has_loose_images = false;
    let mut loose_meta: Option<ChapterArchiveMeta> = None;
    let mut subdirs = Vec::new();
    let mut cbz_files = Vec::new();

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            subdirs.push(path);
        } else if is_cbz_path(&path) {
            cbz_files.push(path);
        } else if path.file_name().and_then(|n| n.to_str()) == Some("msync.json") {
            if let Ok(raw) = fs::read(&path) {
                loose_meta = serde_json::from_slice(&raw).ok();
            }
        } else if is_image_path(&path) {
            has_loose_images = true;
        }
    }

    cbz_files.sort();
    for cbz in cbz_files {
        let bytes = fs::read(&cbz)?;
        let inspected = inspect_cbz_bytes(&bytes).ok();
        let chapter_folder = cbz
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Chapter")
            .to_string();
        let series_folder = cbz
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(ToString::to_string);
        out.push(DownloadCandidate {
            path: cbz.display().to_string(),
            series_folder,
            chapter_folder,
            meta: inspected.and_then(|i| i.meta),
        });
    }

    if has_loose_images {
        let chapter_folder = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Chapter")
            .to_string();
        let series_folder = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(ToString::to_string);
        out.push(DownloadCandidate {
            path: dir.display().to_string(),
            series_folder,
            chapter_folder,
            meta: loose_meta,
        });
    }

    subdirs.sort();
    for sub in subdirs {
        collect_download_candidates(&sub, out)?;
    }
    Ok(())
}

/// Recursively scans a downloads root directory containing both loose-image chapter folders
/// (`<Source>/<Manga>/<Chapter>/001.jpg...`) and `.cbz` files, pairing each to `works`.
pub fn scan_and_pair_downloads_dir(
    root: &Path,
    works: &[CanonicalWork],
) -> Result<Vec<PairedDownload>, ArchiveError> {
    let mut candidates = Vec::new();
    collect_download_candidates(root, &mut candidates)?;
    Ok(pair_download_candidates(&candidates, works))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::pack_images_to_cbz_bytes;
    use msync_canon::PropertyProvenance;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn pairs_cbz_by_exact_work_id_and_loose_folder_by_alt_title_without_extra_collision() {
        let mut solo = CanonicalWork::new("Solo Leveling", PropertyProvenance::CuratedCatalog);
        solo.work_id = "msw_solo".into();
        solo.titles.alt.insert("Na Honjaman Level Up".into());

        let mut frieren = CanonicalWork::new("Frieren", PropertyProvenance::SourceRaw);
        frieren.work_id = "msw_frieren".into();

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("msync_pair_test_{stamp}"));

        // 1. Loose Mihon folder matched via alt title + extra chapter (must NOT become 0.0)
        let loose_extra = root
            .join("MangaDex")
            .join("Na Honjaman Level Up")
            .join("Extra Omake");
        fs::create_dir_all(&loose_extra).unwrap();
        fs::write(loose_extra.join("001.jpg"), b"img1").unwrap();

        // 2. CBZ with embedded msync.json workId matched with ExactMetadata
        let cbz_dir = root.join("Local").join("MiscFolder");
        fs::create_dir_all(&cbz_dir).unwrap();
        let cbz_bytes = pack_images_to_cbz_bytes(
            &[("1.jpg".into(), b"img".to_vec())],
            &ChapterArchiveMeta {
                work_id: Some("msw_frieren".into()),
                series_title: Some("Frieren".into()),
                chapter_title: Some("Vol. 3 Bab 12.5".into()),
                chapter_number: None,
                source_id: None,
                chapter_url: None,
                canonical_tags: vec!["fantasy".into()],
            },
        )
        .unwrap();
        fs::write(cbz_dir.join("chapter_12_5.cbz"), cbz_bytes).unwrap();

        let paired = scan_and_pair_downloads_dir(&root, &[solo, frieren]).unwrap();
        assert_eq!(paired.len(), 2);

        let cbz_match = paired
            .iter()
            .find(|p| p.path.ends_with("chapter_12_5.cbz"))
            .unwrap();
        assert_eq!(cbz_match.confidence, PairingConfidence::ExactMetadata);
        assert_eq!(cbz_match.work_id.as_deref(), Some("msw_frieren"));
        assert_eq!(cbz_match.chapter_volume, Some(3));
        assert_eq!(cbz_match.chapter_number, Some(12.5));
        assert!(!cbz_match.is_extra);

        let loose_match = paired
            .iter()
            .find(|p| p.path.ends_with("Extra Omake"))
            .unwrap();
        assert_eq!(loose_match.confidence, PairingConfidence::TitleChapterMatch);
        assert_eq!(loose_match.work_id.as_deref(), Some("msw_solo"));
        assert!(loose_match.is_extra);
        assert_eq!(loose_match.chapter_number, None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ambiguous_duplicate_titles_stay_unmatched_to_avoid_false_pairing() {
        let mut a = CanonicalWork::new("Same Title", PropertyProvenance::SourceRaw);
        a.work_id = "msw_a".into();
        let mut b = CanonicalWork::new("Same Title", PropertyProvenance::SourceRaw);
        b.work_id = "msw_b".into();

        let paired = pair_download_candidates(
            &[DownloadCandidate {
                path: "/downloads/Same Title/Ch. 1".into(),
                series_folder: Some("Same Title".into()),
                chapter_folder: "Ch. 1".into(),
                meta: None,
            }],
            &[a, b],
        );
        assert_eq!(paired[0].confidence, PairingConfidence::Unmatched);
        assert_eq!(paired[0].work_id, None);
        assert_eq!(paired[0].chapter_number, Some(1.0));
    }
}
