//! Deterministic LWW + tombstone conflict merge engine, snapshot compaction, pure-Rust AWS
//! Signature V4 signer, and WebDAV XML href parser.

pub mod merge;
pub mod s3;
pub mod webdav;

pub use merge::{ChapterState, HistoryState, MangaState, MergeReport, SyncSnapshotState};
pub use s3::{S3SigV4Signer, S3SignParams};
pub use webdav::parse_webdav_propfind_hrefs;
