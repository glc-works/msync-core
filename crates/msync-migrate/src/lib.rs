//! Zero-friction migration from Mihon/Tachiyomi:
//! - `.tachibk` (Gzip Protobuf) import & export with automatic `CanonicalWork` + `SyncOperation` generation
//! - Zero-copy dual-read offline chapter reader supporting both Mihon loose-image folders and `.cbz` archives
//! - Crash-safe atomic CBZ compactor with `ComicInfo.xml` + `msync.json` metadata embedding

pub mod archive;
pub mod pairing;
pub mod tachibk;

pub use archive::{
    compact_loose_folder_to_cbz, inspect_cbz_bytes, pack_images_to_cbz_bytes, read_cbz_entry_bytes,
    ArchiveError, CbzInspection, ChapterArchiveMeta, CompactionResult, OfflineChapterArchive,
};
pub use pairing::{
    pair_download_candidates, scan_and_pair_downloads_dir, DownloadCandidate, PairedDownload,
    PairingConfidence,
};
pub use tachibk::{
    decode_tachibk, encode_tachibk, export_works_to_tachibk, import_tachibk, Backup,
    BackupCategory, BackupChapter, BackupExtensionStore, BackupHistory, BackupManga, BackupSource,
    BackupTracking, ExportSourceBinding, ExportWorkInput, TachibkImportResult,
    TachibkMigrationError,
};
