use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const IMAGE_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "webp", "avif", "gif", "jxl", "bmp"];
const MAX_META_ENTRY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB for msync.json / ComicInfo.xml
const MAX_PAGE_ENTRY_BYTES: usize = 64 * 1024 * 1024; // 64 MiB per page image

fn is_safe_zip_entry_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains('\0')
    {
        return false;
    }
    !Path::new(name).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    })
}

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut limited = reader.take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("archive entry exceeds safety limit ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("Archive I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP/CBZ error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON metadata error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("No readable image pages found in {0}")]
    EmptyChapter(String),
    #[error("CBZ verification failed: expected {expected} image entries, found {actual}")]
    VerificationMismatch { expected: usize, actual: usize },
    #[error("Unsafe ZIP/CBZ entry path rejected: {0}")]
    UnsafeEntryPath(String),
}

/// Optional MSync metadata embedded as `msync.json` inside newly created `.cbz` archives
/// alongside standard `ComicInfo.xml` so chapters remain portable across any comic reader.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChapterArchiveMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_number: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chapter_url: Option<String>,
    #[serde(default)]
    pub canonical_tags: Vec<String>,
}

/// Zero-copy dual-read offline chapter archive supporting BOTH:
/// 1. Existing Mihon loose-image chapter folders (`<Source>/<Manga>/<Chapter>/001.jpg...`)
/// 2. Standard `.cbz` archives (with optional `ComicInfo.xml` and `msync.json`)
pub enum OfflineChapterArchive {
    LooseDir {
        root: PathBuf,
        pages: Vec<PathBuf>,
        meta: Option<ChapterArchiveMeta>,
    },
    Cbz {
        path: PathBuf,
        page_entries: Vec<String>,
        meta: Option<ChapterArchiveMeta>,
    },
}

impl OfflineChapterArchive {
    pub fn open(path: &Path) -> Result<Self, ArchiveError> {
        let root_meta = fs::symlink_metadata(path)?;
        if root_meta.file_type().is_symlink() {
            return Err(ArchiveError::UnsafeEntryPath(path.display().to_string()));
        }
        if root_meta.is_dir() {
            let mut pages = Vec::new();
            let mut meta = None;
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let ft = entry.file_type()?;
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let p = entry.path();
                if p.file_name().and_then(|n| n.to_str()) == Some("msync.json") {
                    if let Ok(file) = File::open(&p) {
                        if let Ok(raw) = read_bounded(file, MAX_META_ENTRY_BYTES) {
                            meta = serde_json::from_slice(&raw).ok();
                        }
                    }
                    continue;
                }
                if is_image_path(&p) {
                    pages.push(p);
                }
            }
            pages.sort_by(|a, b| {
                let na = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let nb = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
                natural_cmp(na, nb)
            });
            if pages.is_empty() {
                return Err(ArchiveError::EmptyChapter(path.display().to_string()));
            }
            Ok(Self::LooseDir {
                root: path.to_path_buf(),
                pages,
                meta,
            })
        } else {
            let file = File::open(path)?;
            let mut archive = ZipArchive::new(file)?;
            let mut page_entries = Vec::new();
            let mut meta = None;
            for i in 0..archive.len() {
                let entry = archive.by_index(i)?;
                if entry.is_dir() {
                    continue;
                }
                let name = entry.name().to_string();
                if !is_safe_zip_entry_name(&name) {
                    return Err(ArchiveError::UnsafeEntryPath(name));
                }
                if name.eq_ignore_ascii_case("msync.json") {
                    if let Ok(buf) = read_bounded(entry, MAX_META_ENTRY_BYTES) {
                        meta = serde_json::from_slice(&buf).ok();
                    }
                    continue;
                }
                if is_image_name(&name) {
                    page_entries.push(name);
                }
            }
            page_entries.sort_by(|a, b| natural_cmp(a, b));
            if page_entries.is_empty() {
                return Err(ArchiveError::EmptyChapter(path.display().to_string()));
            }
            Ok(Self::Cbz {
                path: path.to_path_buf(),
                page_entries,
                meta,
            })
        }
    }

    pub fn page_count(&self) -> usize {
        match self {
            Self::LooseDir { pages, .. } => pages.len(),
            Self::Cbz { page_entries, .. } => page_entries.len(),
        }
    }

    pub fn metadata(&self) -> Option<&ChapterArchiveMeta> {
        match self {
            Self::LooseDir { meta, .. } | Self::Cbz { meta, .. } => meta.as_ref(),
        }
    }

    pub fn read_page(&self, index: usize) -> Result<Vec<u8>, ArchiveError> {
        match self {
            Self::LooseDir { pages, .. } => {
                let path = pages.get(index).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "page index out of bounds")
                })?;
                let file = File::open(path)?;
                Ok(read_bounded(file, MAX_PAGE_ENTRY_BYTES)?)
            }
            Self::Cbz {
                path, page_entries, ..
            } => {
                let name = page_entries.get(index).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotFound, "page index out of bounds")
                })?;
                if !is_safe_zip_entry_name(name) {
                    return Err(ArchiveError::UnsafeEntryPath(name.clone()));
                }
                let file = File::open(path)?;
                let mut archive = ZipArchive::new(file)?;
                let entry = archive.by_name(name)?;
                Ok(read_bounded(entry, MAX_PAGE_ENTRY_BYTES)?)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionResult {
    pub cbz_path: PathBuf,
    pub page_count: usize,
    pub deleted_source_dir: bool,
}

/// Crash-safe atomic compactor that packs a Mihon loose-image chapter folder into a standard
/// `.cbz` archive (`ComicInfo.xml` + `msync.json` + stored images):
/// 1. Writes to `<target>.cbz.part`
/// 2. Re-opens and verifies every image entry & CRC
/// 3. Atomically renames `.cbz.part` -> `.cbz`
/// 4. Optionally deletes the loose folder ONLY after verified rename
pub fn compact_loose_folder_to_cbz(
    loose_dir: &Path,
    target_cbz: &Path,
    meta: Option<&ChapterArchiveMeta>,
    delete_source_after_verify: bool,
) -> Result<CompactionResult, ArchiveError> {
    let source = OfflineChapterArchive::open(loose_dir)?;
    let expected_pages = source.page_count();

    let mut part_os = target_cbz.as_os_str().to_os_string();
    part_os.push(".part");
    let part_path = PathBuf::from(part_os);

    if let Some(parent) = target_cbz.parent() {
        fs::create_dir_all(parent)?;
    }

    let write_result = (|| -> Result<(), ArchiveError> {
        let file = File::create(&part_path)?;
        let mut zip = ZipWriter::new(file);
        // Images (JPEG/PNG/WebP/AVIF) are already compressed; Stored avoids wasted CPU & enables fast seeking.
        let image_opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let text_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        if let OfflineChapterArchive::LooseDir { ref pages, .. } = source {
            for (idx, page_path) in pages.iter().enumerate() {
                let ext = page_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("jpg");
                let entry_name = format!("{:04}.{}", idx + 1, ext.to_lowercase());
                let bytes = fs::read(page_path)?;
                zip.start_file(entry_name, image_opts)?;
                zip.write_all(&bytes)?;
            }
        }

        if let Some(m) = meta {
            zip.start_file("ComicInfo.xml", text_opts)?;
            zip.write_all(build_comic_info_xml(m).as_bytes())?;

            zip.start_file("msync.json", text_opts)?;
            zip.write_all(&serde_json::to_vec_pretty(m)?)?;
        }

        zip.finish()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    // Verify written archive integrity & page count before replacing target or deleting source.
    let verified = OfflineChapterArchive::open(&part_path)?;
    if verified.page_count() != expected_pages {
        let _ = fs::remove_file(&part_path);
        return Err(ArchiveError::VerificationMismatch {
            expected: expected_pages,
            actual: verified.page_count(),
        });
    }
    for i in 0..expected_pages {
        let _ = verified.read_page(i)?;
    }

    fs::rename(&part_path, target_cbz)?;

    let mut deleted = false;
    if delete_source_after_verify {
        fs::remove_dir_all(loose_dir)?;
        deleted = true;
    }

    Ok(CompactionResult {
        cbz_path: target_cbz.to_path_buf(),
        page_count: expected_pages,
        deleted_source_dir: deleted,
    })
}

/// Summary of an in-memory `.cbz` archive (used by Browser/WASM and memory-backed readers).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CbzInspection {
    pub pages: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ChapterArchiveMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comic_info_xml: Option<String>,
}

/// Inspect an in-memory `.cbz` byte buffer, naturally sorting image pages and extracting
/// optional `msync.json` and `ComicInfo.xml` metadata.
pub fn inspect_cbz_bytes(bytes: &[u8]) -> Result<CbzInspection, ArchiveError> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;
    let mut pages = Vec::new();
    let mut meta = None;
    let mut comic_info_xml = None;

    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if !is_safe_zip_entry_name(&name) {
            return Err(ArchiveError::UnsafeEntryPath(name));
        }
        let file_name = Path::new(&name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&name);
        if file_name.eq_ignore_ascii_case("msync.json") {
            if let Ok(buf) = read_bounded(entry, MAX_META_ENTRY_BYTES) {
                meta = serde_json::from_slice(&buf).ok();
            }
            continue;
        }
        if file_name.eq_ignore_ascii_case("comicinfo.xml") {
            if let Ok(buf) = read_bounded(entry, MAX_META_ENTRY_BYTES) {
                if let Ok(text) = String::from_utf8(buf) {
                    comic_info_xml = Some(text);
                }
            }
            continue;
        }
        if is_image_name(&name) {
            pages.push(name);
        }
    }

    pages.sort_by(|a, b| natural_cmp(a, b));
    if pages.is_empty() {
        return Err(ArchiveError::EmptyChapter("<memory cbz>".into()));
    }

    Ok(CbzInspection {
        pages,
        meta,
        comic_info_xml,
    })
}

/// Read a specific entry's raw bytes from an in-memory `.cbz` archive.
pub fn read_cbz_entry_bytes(bytes: &[u8], entry_name: &str) -> Result<Vec<u8>, ArchiveError> {
    if !is_safe_zip_entry_name(entry_name) {
        return Err(ArchiveError::UnsafeEntryPath(entry_name.to_string()));
    }
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;
    let entry = archive.by_name(entry_name)?;
    Ok(read_bounded(entry, MAX_PAGE_ENTRY_BYTES)?)
}

/// Packs in-memory loose chapter image pages into a standard `.cbz` archive containing
/// zero-padded naturally sorted images plus `ComicInfo.xml` and `msync.json` metadata.
pub fn pack_images_to_cbz_bytes(
    pages: &[(String, Vec<u8>)],
    meta: &ChapterArchiveMeta,
) -> Result<Vec<u8>, ArchiveError> {
    let mut sorted: Vec<&(String, Vec<u8>)> = pages
        .iter()
        .filter(|(name, data)| !data.is_empty() && is_image_name(name))
        .collect();
    if sorted.is_empty() {
        return Err(ArchiveError::EmptyChapter("<memory loose folder>".into()));
    }
    sorted.sort_by(|a, b| natural_cmp(&a.0, &b.0));

    let mut out = Vec::new();
    {
        let mut writer = ZipWriter::new(std::io::Cursor::new(&mut out));
        let stored_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        for (idx, (orig_name, data)) in sorted.iter().enumerate() {
            let ext = Path::new(orig_name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_else(|| "jpg".to_string());
            let entry_name = format!("{:04}.{}", idx + 1, ext);
            writer.start_file(entry_name, stored_opts)?;
            writer.write_all(data)?;
        }

        let comic_info = build_comic_info_xml(meta);
        writer.start_file("ComicInfo.xml", deflated_opts)?;
        writer.write_all(comic_info.as_bytes())?;

        let msync_json = serde_json::to_vec_pretty(meta)
            .map_err(|e| ArchiveError::Io(std::io::Error::other(e)))?;
        writer.start_file("msync.json", deflated_opts)?;
        writer.write_all(&msync_json)?;

        writer.finish()?;
    }
    Ok(out)
}

fn build_comic_info_xml(meta: &ChapterArchiveMeta) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<ComicInfo>\n");
    if let Some(ref s) = meta.series_title {
        xml.push_str(&format!("  <Series>{}</Series>\n", escape_xml(s)));
    }
    if let Some(ref t) = meta.chapter_title {
        xml.push_str(&format!("  <Title>{}</Title>\n", escape_xml(t)));
    }
    if let Some(n) = meta.chapter_number {
        xml.push_str(&format!("  <Number>{n}</Number>\n"));
    }
    if !meta.canonical_tags.is_empty() {
        xml.push_str(&format!(
            "  <Tags>{}</Tags>\n",
            escape_xml(&meta.canonical_tags.join(", "))
        ));
    }
    xml.push_str("</ComicInfo>\n");
    xml
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn is_image_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| IMAGE_EXTENSIONS.contains(&ext.to_lowercase().as_str()))
}

fn is_image_name(name: &str) -> bool {
    is_image_path(Path::new(name))
}

/// Natural alphanumeric sort so `2.jpg` comes before `10.jpg` in loose Mihon folders and CBZ archives.
fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut ia = a.chars().peekable();
    let mut ib = b.chars().peekable();
    loop {
        match (ia.peek(), ib.peek()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&ca), Some(&cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let mut na = String::new();
                while let Some(&c) = ia.peek() {
                    if c.is_ascii_digit() {
                        na.push(c);
                        ia.next();
                    } else {
                        break;
                    }
                }
                let mut nb = String::new();
                while let Some(&c) = ib.peek() {
                    if c.is_ascii_digit() {
                        nb.push(c);
                        ib.next();
                    } else {
                        break;
                    }
                }
                let pa = na.parse::<u128>().unwrap_or(0);
                let pb = nb.parse::<u128>().unwrap_or(0);
                match pa.cmp(&pb) {
                    Ordering::Equal => {}
                    ord => return ord,
                }
            }
            (Some(_), Some(_)) => {
                let ca = ia.next().unwrap().to_ascii_lowercase();
                let cb = ib.next().unwrap().to_ascii_lowercase();
                match ca.cmp(&cb) {
                    Ordering::Equal => {}
                    ord => return ord,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dual_read_supports_mihon_loose_folder_and_atomic_cbz_compaction() {
        let root = temp_test_dir("msync_cbz_test");
        let loose_dir = root.join("Ch_42");
        fs::create_dir_all(&loose_dir).unwrap();

        // Out-of-order numeric filenames to verify natural sort (2.jpg before 10.jpg)
        fs::write(loose_dir.join("10.jpg"), b"page-ten").unwrap();
        fs::write(loose_dir.join("2.jpg"), b"page-two").unwrap();
        fs::write(loose_dir.join("1.jpg"), b"page-one").unwrap();

        // 1. Zero-copy read of original Mihon loose folder
        let loose = OfflineChapterArchive::open(&loose_dir).unwrap();
        assert_eq!(loose.page_count(), 3);
        assert_eq!(loose.read_page(0).unwrap(), b"page-one");
        assert_eq!(loose.read_page(1).unwrap(), b"page-two");
        assert_eq!(loose.read_page(2).unwrap(), b"page-ten");

        // 2. Atomic compaction to CBZ with ComicInfo.xml + msync.json (keep source first)
        let target_cbz = root.join("Ch_42.cbz");
        let meta = ChapterArchiveMeta {
            work_id: Some("msw_01J9X".into()),
            series_title: Some("Solo Leveling".into()),
            chapter_title: Some("Ch. 42".into()),
            chapter_number: Some(42.0),
            source_id: Some(1234),
            chapter_url: Some("/ch/42".into()),
            canonical_tags: vec!["action".into(), "manhwa".into()],
        };
        let compacted =
            compact_loose_folder_to_cbz(&loose_dir, &target_cbz, Some(&meta), true).unwrap();
        assert_eq!(compacted.page_count, 3);
        assert!(compacted.deleted_source_dir);
        assert!(!loose_dir.exists());
        assert!(target_cbz.exists());

        // 3. Read back via same OfflineChapterArchive API
        let cbz = OfflineChapterArchive::open(&target_cbz).unwrap();
        assert_eq!(cbz.page_count(), 3);
        assert_eq!(cbz.read_page(0).unwrap(), b"page-one");
        assert_eq!(cbz.read_page(2).unwrap(), b"page-ten");
        assert_eq!(
            cbz.metadata().unwrap().work_id.as_deref(),
            Some("msw_01J9X")
        );

        // 4. Verify in-memory CBZ helpers (used by Browser/WASM)
        let raw_cbz = fs::read(&target_cbz).unwrap();
        let inspected = inspect_cbz_bytes(&raw_cbz).unwrap();
        assert_eq!(inspected.pages.len(), 3);
        assert_eq!(inspected.pages[0], "0001.jpg");
        assert_eq!(inspected.pages[2], "0003.jpg");
        assert_eq!(
            inspected
                .meta
                .as_ref()
                .and_then(|m| m.series_title.as_deref()),
            Some("Solo Leveling")
        );
        assert!(inspected
            .comic_info_xml
            .as_deref()
            .unwrap()
            .contains("<Series>Solo Leveling</Series>"));
        assert_eq!(
            read_cbz_entry_bytes(&raw_cbz, &inspected.pages[1]).unwrap(),
            b"page-two"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_zip_slip_traversal_entries() {
        let mut raw = Vec::new();
        {
            let mut writer = ZipWriter::new(std::io::Cursor::new(&mut raw));
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file("../escape.jpg", opts).unwrap();
            writer.write_all(b"evil").unwrap();
            writer.finish().unwrap();
        }
        assert!(matches!(
            inspect_cbz_bytes(&raw),
            Err(ArchiveError::UnsafeEntryPath(_))
        ));
        assert!(matches!(
            read_cbz_entry_bytes(&raw, "../escape.jpg"),
            Err(ArchiveError::UnsafeEntryPath(_))
        ));
    }
}
