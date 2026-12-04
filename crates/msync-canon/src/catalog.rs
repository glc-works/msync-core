//! Layer-2 anonymous offline Curated Anchor Catalog (`AnchorCatalogSnapshot`).
//!
//! Devices pull a static, read-only snapshot of curated manga/manhwa/manhua anchors
//! (aggregated from AniList, MyAnimeList, MangaUpdates, MangaDex, and community curation)
//! without ever sending reading history to any server.
//!
//! Enrichment strictly enforces provenance precedence:
//! `UserOverride > CuratedCatalog > TrackerAnchor > SourceRaw`.

use crate::work::{
    CanonicalProperties, CanonicalTitles, CanonicalWork, ExternalIds, PropertyProvenance,
    WorkMatcher,
};
use serde::{Deserialize, Serialize};

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorCatalogEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    pub titles: CanonicalTitles,
    #[serde(default)]
    pub properties: CanonicalProperties,
    #[serde(default)]
    pub canonical_tags: Vec<String>,
    #[serde(default)]
    pub external_ids: ExternalIds,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnchorCatalogSnapshot {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub generated_at_ms: i64,
    #[serde(default)]
    pub entries: Vec<AnchorCatalogEntry>,
}

impl AnchorCatalogSnapshot {
    /// Looks up a curated anchor for `work`.
    ///
    /// 1. Exact `externalIds` anchor match (AniList / MAL / MangaUpdates / MangaDex).
    /// 2. Conservative normalized title match (canonical, localized, or alt titles),
    ///    requiring matching author whenever both the work and catalog entry declare authors.
    pub fn lookup(&self, work: &CanonicalWork) -> Option<&AnchorCatalogEntry> {
        if let Some(found) = self
            .entries
            .iter()
            .find(|entry| work.external_ids.shares_any_anchor(&entry.external_ids))
        {
            return Some(found);
        }

        let mut work_titles = Vec::new();
        let canonical_norm = WorkMatcher::normalize_title(&work.titles.canonical);
        if !canonical_norm.is_empty() {
            work_titles.push(canonical_norm);
        }
        for title in work.titles.localized.values().chain(work.titles.alt.iter()) {
            let norm = WorkMatcher::normalize_title(title);
            if !norm.is_empty() && !work_titles.contains(&norm) {
                work_titles.push(norm);
            }
        }
        if work_titles.is_empty() {
            return None;
        }

        let work_authors: Vec<String> = work
            .properties
            .authors
            .iter()
            .map(|a| WorkMatcher::normalize_title(a))
            .filter(|a| !a.is_empty())
            .collect();

        self.entries.iter().find(|entry| {
            let entry_matches_title = std::iter::once(entry.titles.canonical.as_str())
                .chain(entry.titles.localized.values().map(String::as_str))
                .chain(entry.titles.alt.iter().map(String::as_str))
                .map(WorkMatcher::normalize_title)
                .any(|norm| !norm.is_empty() && work_titles.contains(&norm));
            if !entry_matches_title {
                return false;
            }

            if work_authors.is_empty() || entry.properties.authors.is_empty() {
                return true;
            }

            entry
                .properties
                .authors
                .iter()
                .map(|a| WorkMatcher::normalize_title(a))
                .any(|a| !a.is_empty() && work_authors.contains(&a))
        })
    }

    /// Enriches `work` in-place from the curated catalog with `PropertyProvenance::CuratedCatalog`.
    ///
    /// User overrides (`PropertyProvenance::UserOverride`) are never overwritten; only missing
    /// `externalIds` and non-conflicting alt/localized titles are supplemented.
    pub fn enrich_work(&self, work: &mut CanonicalWork) -> bool {
        let Some(entry) = self.lookup(work) else {
            return false;
        };

        for (lang, title) in &entry.titles.localized {
            work.titles
                .localized
                .entry(lang.clone())
                .or_insert_with(|| title.clone());
        }
        for alt in &entry.titles.alt {
            if alt != &work.titles.canonical {
                work.titles.alt.insert(alt.clone());
            }
        }

        work.apply_metadata_update(
            Some(&entry.titles.canonical),
            &entry.properties,
            &entry.canonical_tags,
            &entry.external_ids,
            PropertyProvenance::CuratedCatalog,
        );
        true
    }

    /// Enriches a slice of works in-place, returning the number of works matched & enriched.
    pub fn enrich_works(&self, works: &mut [CanonicalWork]) -> usize {
        let mut enriched = 0;
        for work in works {
            if self.enrich_work(work) {
                enriched += 1;
            }
        }
        enriched
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::work::{Demographic, OriginFormat, PublicationStatus};
    use std::collections::{BTreeMap, BTreeSet};

    fn sample_catalog() -> AnchorCatalogSnapshot {
        AnchorCatalogSnapshot {
            schema_version: 1,
            generated_at_ms: 1733300000000,
            entries: vec![AnchorCatalogEntry {
                work_id: Some("msw_anchor_solo_leveling".into()),
                titles: CanonicalTitles {
                    canonical: "Solo Leveling".into(),
                    localized: BTreeMap::from([
                        ("en".into(), "Solo Leveling".into()),
                        ("id".into(), "Solo Leveling".into()),
                    ]),
                    alt: BTreeSet::from([
                        "Na Honjaman Level Up".into(),
                        "Aku Naik Level Sendirian".into(),
                    ]),
                },
                properties: CanonicalProperties {
                    origin_format: OriginFormat::Manhwa,
                    original_language: Some("ko".into()),
                    publication_status: PublicationStatus::Completed,
                    demographic: Demographic::Shounen,
                    release_year: Some(2018),
                    authors: vec!["Chugong".into()],
                    artists: vec!["DUBU (REDICE STUDIO)".into()],
                    ..CanonicalProperties::default()
                },
                canonical_tags: vec!["aksi".into(), "fantasi".into(), "monsters".into()],
                external_ids: ExternalIds {
                    anilist: Some(105398),
                    mal: Some(121496),
                    mangaupdates: Some("151349".into()),
                    mangadex: Some("32d76d19-8a05-4db0-9fc2-e0b0648fe9d0".into()),
                },
            }],
        }
    }

    #[test]
    fn enriches_source_raw_work_via_alt_title_and_normalizes_tags() {
        let catalog = sample_catalog();
        let mut work = CanonicalWork::new("Na Honjaman Level Up", PropertyProvenance::SourceRaw);

        assert!(catalog.enrich_work(&mut work));
        assert_eq!(work.titles.canonical, "Solo Leveling");
        assert!(work.titles.alt.contains("Na Honjaman Level Up"));
        assert!(work.titles.alt.contains("Aku Naik Level Sendirian"));
        assert_eq!(work.properties.origin_format, OriginFormat::Manhwa);
        assert_eq!(work.properties.original_language.as_deref(), Some("ko"));
        assert_eq!(work.properties.release_year, Some(2018));
        assert_eq!(work.external_ids.anilist, Some(105398));
        assert_eq!(work.external_ids.mal, Some(121496));
        assert!(work.canonical_tags.contains("action"));
        assert!(work.canonical_tags.contains("fantasy"));
        assert_eq!(work.provenance, PropertyProvenance::CuratedCatalog);
    }

    #[test]
    fn user_override_is_never_overwritten_by_curated_catalog() {
        let catalog = sample_catalog();
        let mut work = CanonicalWork::new("My Custom Solo Title", PropertyProvenance::UserOverride);
        work.external_ids.anilist = Some(105398);
        work.canonical_tags.insert("favorite-read".into());
        work.properties.origin_format = OriginFormat::Webtoon;

        assert!(catalog.enrich_work(&mut work));
        // User's title, format, tags, and provenance stay intact
        assert_eq!(work.titles.canonical, "My Custom Solo Title");
        assert_eq!(work.properties.origin_format, OriginFormat::Webtoon);
        assert_eq!(work.provenance, PropertyProvenance::UserOverride);
        assert!(work.canonical_tags.contains("favorite-read"));
        assert!(!work.canonical_tags.contains("action"));
        // Missing external IDs are still supplemented safely
        assert_eq!(work.external_ids.mal, Some(121496));
        assert_eq!(work.external_ids.mangaupdates.as_deref(), Some("151349"));
    }

    #[test]
    fn conflicting_author_prevents_false_title_enrichment() {
        let catalog = sample_catalog();
        let mut work = CanonicalWork::new("Solo Leveling", PropertyProvenance::SourceRaw);
        work.properties.authors = vec!["Completely Different Author".into()];

        assert!(!catalog.enrich_work(&mut work));
        assert_eq!(work.external_ids.anilist, None);
    }
}
