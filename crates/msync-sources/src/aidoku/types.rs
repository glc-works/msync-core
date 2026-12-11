use crate::{SourceChapterItem, SourcePageList};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

// ---------------------------------------------------------------------------
// Aidoku Repository Index & Package Metadata Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AidokuContentRating {
    Safe = 0,
    ContainsNsfw = 1,
    PrimarilyNsfw = 2,
}

impl AidokuContentRating {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ContainsNsfw,
            2 => Self::PrimarilyNsfw,
            _ => Self::Safe,
        }
    }

    pub fn is_nsfw(self) -> bool {
        matches!(self, Self::PrimarilyNsfw)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RawAidokuSourceList {
    pub(super) name: Option<String>,
    pub(super) sources: Vec<RawAidokuSourceItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RawAidokuSourceItem {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) version: i32,
    #[serde(rename = "iconURL")]
    pub(super) icon_url: Option<String>,
    #[serde(rename = "downloadURL")]
    pub(super) download_url: String,
    #[serde(default)]
    pub(super) languages: Vec<String>,
    #[serde(default)]
    pub(super) content_rating: u8,
    #[serde(default)]
    pub(super) alt_names: Vec<String>,
    #[serde(rename = "baseURL")]
    pub(super) base_url: Option<String>,
    pub(super) min_app_version: Option<String>,
    pub(super) max_app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuRepoEntry {
    pub id: String,
    pub name: String,
    pub version: i32,
    pub icon_url: String,
    pub download_url: String,
    pub languages: Vec<String>,
    pub content_rating: u8,
    pub is_nsfw: bool,
    pub base_url: Option<String>,
    pub alt_names: Vec<String>,
    pub min_app_version: Option<String>,
    pub max_app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuRepoSummary {
    pub name: String,
    pub index_url: String,
    pub sources: Vec<AidokuRepoEntry>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RawSourceJson {
    pub(super) info: RawSourceInfo,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RawSourceInfo {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) version: i32,
    pub(super) url: Option<String>,
    pub(super) urls: Option<Vec<String>>,
    #[serde(default)]
    pub(super) content_rating: u8,
    #[serde(default)]
    pub(super) languages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuAixInfo {
    pub id: String,
    pub name: String,
    pub version: i32,
    pub languages: Vec<String>,
    pub base_url: Option<String>,
    pub content_rating: u8,
    pub is_nsfw: bool,
    pub wasm_bytes_len: usize,
    pub has_listing_provider: bool,
    pub has_image_request_provider: bool,
    pub has_home: bool,
    pub icon_png_base64: Option<String>,
}

// ---------------------------------------------------------------------------
// Host HTTP Callback Contract & High-Level Execution DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_base64: Option<String>,
    pub timeout_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuHttpResponse {
    pub status: u16,
    pub final_url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_base64: String,
}

pub trait AidokuHttpClient {
    fn execute(&self, req: &AidokuHttpRequest) -> Result<AidokuHttpResponse, String>;
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuMangaDetails {
    pub key: String,
    pub title: String,
    pub cover: Option<String>,
    pub author: Option<String>,
    pub artist: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub status: u8,
    pub canonical_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuMangaUpdate {
    pub manga: AidokuMangaDetails,
    pub chapters: Vec<SourceChapterItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidokuPageResult {
    pub pages: SourcePageList,
    #[serde(default)]
    pub page_headers: BTreeMap<String, BTreeMap<String, String>>,
}

// ---------------------------------------------------------------------------
// Aidoku Wire Structs (matching MIT Aidoku/aidoku-rs postcard layout)
// ---------------------------------------------------------------------------

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum WireMangaStatus {
    #[default]
    Unknown = 0,
    Ongoing,
    Completed,
    Cancelled,
    Hiatus,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum WireContentRating {
    #[default]
    Unknown = 0,
    Safe,
    Suggestive,
    Nsfw,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum WireViewer {
    #[default]
    Unknown = 0,
    LeftToRight,
    RightToLeft,
    Vertical,
    Webtoon,
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum WireUpdateStrategy {
    #[default]
    Always,
    Never,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(super) struct WireChapter {
    pub(super) key: String,
    pub(super) title: Option<String>,
    pub(super) chapter_number: Option<f32>,
    pub(super) volume_number: Option<f32>,
    pub(super) date_uploaded: Option<i64>,
    pub(super) scanlators: Option<Vec<String>>,
    pub(super) url: Option<String>,
    pub(super) language: Option<String>,
    pub(super) thumbnail: Option<String>,
    pub(super) locked: bool,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(super) struct WireManga {
    pub(super) key: String,
    pub(super) title: String,
    pub(super) cover: Option<String>,
    pub(super) artists: Option<Vec<String>>,
    pub(super) authors: Option<Vec<String>>,
    pub(super) description: Option<String>,
    pub(super) url: Option<String>,
    pub(super) tags: Option<Vec<String>>,
    pub(super) status: WireMangaStatus,
    pub(super) content_rating: WireContentRating,
    pub(super) viewer: WireViewer,
    pub(super) update_strategy: WireUpdateStrategy,
    pub(super) next_update_time: Option<i64>,
    pub(super) chapters: Option<Vec<WireChapter>>,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(super) struct WireMangaPageResult {
    pub(super) entries: Vec<WireManga>,
    pub(super) has_next_page: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum WirePageContent {
    Url(String, Option<HashMap<String, String>>),
    Text(String),
    Image(i32),
    Zip(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WirePage {
    pub(super) content: WirePageContent,
    pub(super) thumbnail: Option<String>,
    pub(super) has_description: bool,
    pub(super) description: Option<String>,
}

#[derive(Default, Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum WireListingKind {
    #[default]
    Default,
    List,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(super) struct WireListing {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) kind: WireListingKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub(super) enum WireFilterValue {
    Text {
        id: String,
        value: String,
    },
    Sort {
        id: String,
        index: i32,
        ascending: bool,
    },
    Check {
        id: String,
        value: i32,
    },
    Select {
        id: String,
        value: String,
    },
    MultiSelect {
        id: String,
        included: Vec<String>,
        excluded: Vec<String>,
    },
    Range {
        id: String,
        from: Option<f32>,
        to: Option<f32>,
    },
}
