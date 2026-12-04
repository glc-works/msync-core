use crate::tags::TagNormalizer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ulid::Ulid;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PropertyProvenance {
    SourceRaw = 1,
    TrackerAnchor = 2,
    CuratedCatalog = 3,
    UserOverride = 4,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OriginFormat {
    #[default]
    Unknown,
    Manga,
    Manhwa,
    Manhua,
    Webtoon,
    Oneshot,
    Doujinshi,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PublicationStatus {
    #[default]
    Unknown,
    Ongoing,
    Completed,
    Hiatus,
    Cancelled,
    Licensed,
}

impl PublicationStatus {
    /// Maps Mihon/SManga numeric status codes into canonical publication status.
    pub fn from_mihon_status(status: i64) -> Self {
        match status {
            1 => Self::Ongoing,
            2 => Self::Completed,
            3 => Self::Licensed,
            4 => Self::Completed,
            5 => Self::Cancelled,
            6 => Self::Hiatus,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Demographic {
    #[default]
    Unknown,
    Shounen,
    Seinen,
    Shoujo,
    Josei,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContentRating {
    #[default]
    Safe,
    Suggestive,
    Erotica,
    Explicit,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalTitles {
    pub canonical: String,
    #[serde(default)]
    pub localized: BTreeMap<String, String>,
    #[serde(default)]
    pub alt: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalProperties {
    #[serde(default)]
    pub origin_format: OriginFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_language: Option<String>,
    #[serde(default)]
    pub publication_status: PublicationStatus,
    #[serde(default)]
    pub demographic: Demographic,
    #[serde(default)]
    pub content_rating: ContentRating,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_year: Option<u16>,
    #[serde(default)]
    pub authors: Vec<String>,
    #[serde(default)]
    pub artists: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalIds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anilist: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mal: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mangaupdates: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mangadex: Option<String>,
}

impl ExternalIds {
    pub fn shares_any_anchor(&self, other: &Self) -> bool {
        (self.anilist.is_some() && self.anilist == other.anilist)
            || (self.mal.is_some() && self.mal == other.mal)
            || (self.mangaupdates.is_some() && self.mangaupdates == other.mangaupdates)
            || (self.mangadex.is_some() && self.mangadex == other.mangadex)
    }

    pub fn merge_from(&mut self, incoming: &Self) {
        if self.anilist.is_none() {
            self.anilist = incoming.anilist;
        }
        if self.mal.is_none() {
            self.mal = incoming.mal;
        }
        if self.mangaupdates.is_none() {
            self.mangaupdates = incoming.mangaupdates.clone();
        }
        if self.mangadex.is_none() {
            self.mangadex = incoming.mangadex.clone();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceBinding {
    pub source_id: i64,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalWork {
    pub work_id: String,
    pub titles: CanonicalTitles,
    pub properties: CanonicalProperties,
    pub canonical_tags: BTreeSet<String>,
    pub external_ids: ExternalIds,
    pub source_bindings: BTreeSet<SourceBinding>,
    pub provenance: PropertyProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WorkEvent {
    Merged {
        primary_work_id: String,
        absorbed_work_id: String,
        timestamp_ms: i64,
    },
    Split {
        original_work_id: String,
        new_work_id: String,
        moved_binding: SourceBinding,
        timestamp_ms: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchDecision {
    /// Exact external ID or source binding match — safe for automatic linking.
    AutoLink { work_id: String },
    /// Exact normalized title + author match — surface as a reversible user suggestion.
    SuggestMerge { work_id: String },
    /// No confident match — create a fresh `CanonicalWork`.
    CreateNew,
}

impl CanonicalWork {
    pub fn new(title: impl Into<String>, provenance: PropertyProvenance) -> Self {
        let title_str = title.into();
        Self {
            work_id: format!("msw_{}", Ulid::new()),
            titles: CanonicalTitles {
                canonical: title_str,
                localized: BTreeMap::new(),
                alt: BTreeSet::new(),
            },
            properties: CanonicalProperties::default(),
            canonical_tags: BTreeSet::new(),
            external_ids: ExternalIds::default(),
            source_bindings: BTreeSet::new(),
            provenance,
        }
    }

    /// Merges incoming metadata respecting strict provenance precedence:
    /// `UserOverride > CuratedCatalog > TrackerAnchor > SourceRaw`.
    pub fn apply_metadata_update(
        &mut self,
        incoming_title: Option<&str>,
        incoming_props: &CanonicalProperties,
        incoming_raw_tags: &[String],
        incoming_ids: &ExternalIds,
        incoming_provenance: PropertyProvenance,
    ) {
        self.external_ids.merge_from(incoming_ids);

        let normalized_tags = TagNormalizer::canonicalize_list(incoming_raw_tags);
        if incoming_provenance >= self.provenance || self.canonical_tags.is_empty() {
            for tag in normalized_tags {
                self.canonical_tags.insert(tag);
            }
        }

        if let Some(title) = incoming_title.map(str::trim).filter(|t| !t.is_empty()) {
            if incoming_provenance > self.provenance || self.titles.canonical.is_empty() {
                if !self.titles.canonical.is_empty() && self.titles.canonical != title {
                    self.titles.alt.insert(self.titles.canonical.clone());
                }
                self.titles.canonical = title.to_string();
            } else if title != self.titles.canonical {
                self.titles.alt.insert(title.to_string());
            }
        }

        let can_overwrite = incoming_provenance >= self.provenance;
        if incoming_props.origin_format != OriginFormat::Unknown
            && (can_overwrite || self.properties.origin_format == OriginFormat::Unknown)
        {
            self.properties.origin_format = incoming_props.origin_format;
        }
        if incoming_props.original_language.is_some()
            && (can_overwrite || self.properties.original_language.is_none())
        {
            self.properties.original_language = incoming_props.original_language.clone();
        }
        if incoming_props.publication_status != PublicationStatus::Unknown
            && (can_overwrite || self.properties.publication_status == PublicationStatus::Unknown)
        {
            self.properties.publication_status = incoming_props.publication_status;
        }
        if incoming_props.demographic != Demographic::Unknown
            && (can_overwrite || self.properties.demographic == Demographic::Unknown)
        {
            self.properties.demographic = incoming_props.demographic;
        }
        if can_overwrite {
            self.properties.content_rating = incoming_props.content_rating;
        }
        if incoming_props.release_year.is_some()
            && (can_overwrite || self.properties.release_year.is_none())
        {
            self.properties.release_year = incoming_props.release_year;
        }
        if !incoming_props.authors.is_empty()
            && (can_overwrite || self.properties.authors.is_empty())
        {
            self.properties.authors = incoming_props.authors.clone();
        }
        if !incoming_props.artists.is_empty()
            && (can_overwrite || self.properties.artists.is_empty())
        {
            self.properties.artists = incoming_props.artists.clone();
        }

        if incoming_provenance > self.provenance {
            self.provenance = incoming_provenance;
        }
    }

    /// Merges `other` into `self` and emits a reversible [`WorkEvent::Merged`] audit record.
    pub fn merge_from(&mut self, other: &CanonicalWork, timestamp_ms: i64) -> WorkEvent {
        self.external_ids.merge_from(&other.external_ids);
        self.source_bindings
            .extend(other.source_bindings.iter().cloned());
        if !other.titles.canonical.is_empty() && other.titles.canonical != self.titles.canonical {
            self.titles.alt.insert(other.titles.canonical.clone());
        }
        self.titles.alt.extend(other.titles.alt.iter().cloned());
        for (lang, title) in &other.titles.localized {
            self.titles
                .localized
                .entry(lang.clone())
                .or_insert_with(|| title.clone());
        }
        if other.provenance >= self.provenance {
            self.canonical_tags
                .extend(other.canonical_tags.iter().cloned());
        }
        WorkEvent::Merged {
            primary_work_id: self.work_id.clone(),
            absorbed_work_id: other.work_id.clone(),
            timestamp_ms,
        }
    }

    /// Detaches `binding` into a brand-new `CanonicalWork`, enabling safe reversal of false merges.
    pub fn split_binding(
        &mut self,
        binding: &SourceBinding,
        new_title: impl Into<String>,
        timestamp_ms: i64,
    ) -> Option<(CanonicalWork, WorkEvent)> {
        if !self.source_bindings.remove(binding) {
            return None;
        }
        let mut split = CanonicalWork::new(new_title, PropertyProvenance::UserOverride);
        split.source_bindings.insert(binding.clone());
        let event = WorkEvent::Split {
            original_work_id: self.work_id.clone(),
            new_work_id: split.work_id.clone(),
            moved_binding: binding.clone(),
            timestamp_ms,
        };
        Some((split, event))
    }
}

pub struct WorkMatcher;

impl WorkMatcher {
    pub fn normalize_title(raw: &str) -> String {
        let nfkc: String = raw.nfkc().collect();
        nfkc.chars()
            .filter_map(|c| {
                if c.is_alphanumeric() {
                    Some(c.to_lowercase().to_string())
                } else if c.is_whitespace() {
                    Some(" ".to_string())
                } else {
                    None
                }
            })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Conservative matching: auto-links ONLY on exact `sourceBindings` or `externalIds`.
    /// Exact normalized title + matching author yields `SuggestMerge` so false merges never happen silently.
    pub fn match_candidate(
        existing: &[CanonicalWork],
        candidate_title: &str,
        candidate_author: Option<&str>,
        candidate_ids: &ExternalIds,
        candidate_binding: Option<&SourceBinding>,
    ) -> MatchDecision {
        if let Some(binding) = candidate_binding {
            if let Some(found) = existing.iter().find(|w| {
                w.source_bindings
                    .iter()
                    .any(|b| b.source_id == binding.source_id && b.url == binding.url)
            }) {
                return MatchDecision::AutoLink {
                    work_id: found.work_id.clone(),
                };
            }
        }

        if let Some(found) = existing
            .iter()
            .find(|w| w.external_ids.shares_any_anchor(candidate_ids))
        {
            return MatchDecision::AutoLink {
                work_id: found.work_id.clone(),
            };
        }

        let norm_title = Self::normalize_title(candidate_title);
        let norm_author = candidate_author
            .map(Self::normalize_title)
            .filter(|a| !a.is_empty());
        if !norm_title.is_empty() {
            for work in existing {
                let title_matches = Self::normalize_title(&work.titles.canonical) == norm_title
                    || work
                        .titles
                        .alt
                        .iter()
                        .any(|alt| Self::normalize_title(alt) == norm_title);
                if !title_matches {
                    continue;
                }
                if let Some(ref cand_auth) = norm_author {
                    let author_matches = work
                        .properties
                        .authors
                        .iter()
                        .any(|a| Self::normalize_title(a) == *cand_auth);
                    if author_matches {
                        return MatchDecision::SuggestMerge {
                            work_id: work.work_id.clone(),
                        };
                    }
                }
            }
        }

        MatchDecision::CreateNew
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_override_is_never_clobbered_by_lower_provenance() {
        let mut work = CanonicalWork::new("My Custom Title", PropertyProvenance::UserOverride);
        work.properties.publication_status = PublicationStatus::Completed;
        work.canonical_tags.insert("isekai".into());

        let incoming_props = CanonicalProperties {
            publication_status: PublicationStatus::Ongoing,
            origin_format: OriginFormat::Manhwa,
            ..Default::default()
        };
        work.apply_metadata_update(
            Some("Scraped Raw Title"),
            &incoming_props,
            &["Fantasy".into()],
            &ExternalIds {
                anilist: Some(105398),
                ..Default::default()
            },
            PropertyProvenance::SourceRaw,
        );

        assert_eq!(work.titles.canonical, "My Custom Title");
        assert!(work.titles.alt.contains("Scraped Raw Title"));
        assert_eq!(
            work.properties.publication_status,
            PublicationStatus::Completed
        );
        // Empty fields are still enriched safely without overwriting explicit user choices.
        assert_eq!(work.properties.origin_format, OriginFormat::Manhwa);
        assert_eq!(work.external_ids.anilist, Some(105398));
    }

    #[test]
    fn conservative_matcher_auto_links_external_ids_and_only_suggests_title_author() {
        let mut solo = CanonicalWork::new("Solo Leveling", PropertyProvenance::TrackerAnchor);
        solo.external_ids.anilist = Some(105398);
        solo.properties.authors = vec!["Chugong".into()];
        let existing = vec![solo.clone()];

        assert_eq!(
            WorkMatcher::match_candidate(
                &existing,
                "Different Localized Title",
                None,
                &ExternalIds {
                    anilist: Some(105398),
                    ..Default::default()
                },
                None,
            ),
            MatchDecision::AutoLink {
                work_id: solo.work_id.clone()
            }
        );

        assert_eq!(
            WorkMatcher::match_candidate(
                &existing,
                "Solo Leveling!",
                Some("Chugong"),
                &ExternalIds::default(),
                None,
            ),
            MatchDecision::SuggestMerge {
                work_id: solo.work_id.clone()
            }
        );

        assert_eq!(
            WorkMatcher::match_candidate(
                &existing,
                "Solo Leveling",
                Some("Other Author"),
                &ExternalIds::default(),
                None,
            ),
            MatchDecision::CreateNew
        );
    }

    #[test]
    fn merge_and_split_are_reversible() {
        let b1 = SourceBinding {
            source_id: 1,
            url: "/en/solo".into(),
            lang: Some("en".into()),
        };
        let b2 = SourceBinding {
            source_id: 2,
            url: "/id/solo".into(),
            lang: Some("id".into()),
        };

        let mut w1 = CanonicalWork::new("Solo Leveling", PropertyProvenance::CuratedCatalog);
        w1.source_bindings.insert(b1.clone());
        let mut w2 = CanonicalWork::new("Solo Leveling ID", PropertyProvenance::SourceRaw);
        w2.source_bindings.insert(b2.clone());

        let merge_event = w1.merge_from(&w2, 1_000);
        assert!(matches!(merge_event, WorkEvent::Merged { .. }));
        assert_eq!(w1.source_bindings.len(), 2);

        let (split_work, split_event) = w1.split_binding(&b2, "Solo Leveling ID", 2_000).unwrap();
        assert!(matches!(split_event, WorkEvent::Split { .. }));
        assert_eq!(w1.source_bindings.len(), 1);
        assert!(split_work.source_bindings.contains(&b2));
    }
}
