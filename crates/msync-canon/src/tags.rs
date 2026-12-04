use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalTagRef {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalTag {
    pub id: String,
    pub display_name: String,
    pub aliases: BTreeSet<String>,
    pub supported_source_ids: BTreeSet<i64>,
    pub library_frequency: usize,
}

// True synonyms only — distinct niches (isekai, murim, wuxia, xianxia, manhwa, manhua) stay separate.
const CANONICAL_DEFINITIONS: &[(&str, &str, &[&str])] = &[
    ("action", "Action", &["action", "aksi", "laga"]),
    (
        "adventure",
        "Adventure",
        &["adventure", "petualangan", "petualang"],
    ),
    ("comedy", "Comedy", &["comedy", "komedi", "humor", "lucu"]),
    ("drama", "Drama", &["drama"]),
    ("fantasy", "Fantasy", &["fantasy", "fantasi"]),
    (
        "romance",
        "Romance",
        &["romance", "romansa", "romantis", "percintaan"],
    ),
    (
        "sci-fi",
        "Sci-Fi",
        &["sci-fi", "scifi", "science-fiction", "fiksi-ilmiah"],
    ),
    (
        "slice-of-life",
        "Slice of Life",
        &["slice-of-life", "kehidupan-sehari-hari", "sehari-hari"],
    ),
    ("horror", "Horror", &["horror", "horor"]),
    ("mystery", "Mystery", &["mystery", "misteri"]),
    (
        "psychological",
        "Psychological",
        &["psychological", "psikologis", "psikologi"],
    ),
    (
        "supernatural",
        "Supernatural",
        &["supernatural", "supranatural"],
    ),
    ("thriller", "Thriller", &["thriller", "tegang"]),
    ("suspense", "Suspense", &["suspense"]),
    ("tragedy", "Tragedy", &["tragedy", "tragedi"]),
    (
        "historical",
        "Historical",
        &["historical", "history", "sejarah"],
    ),
    (
        "martial-arts",
        "Martial Arts",
        &["martial-arts", "bela-diri", "silat"],
    ),
    (
        "school-life",
        "School Life",
        &["school-life", "school", "sekolah", "kehidupan-sekolah"],
    ),
    ("sports", "Sports", &["sports", "sport", "olahraga"]),
    ("shounen", "Shounen", &["shounen", "shonen"]),
    ("shoujo", "Shoujo", &["shoujo", "shojo"]),
    ("seinen", "Seinen", &["seinen"]),
    ("josei", "Josei", &["josei"]),
    ("isekai", "Isekai", &["isekai", "dunia-lain"]),
    (
        "reincarnation",
        "Reincarnation",
        &["reincarnation", "reinkarnasi"],
    ),
    (
        "time-travel",
        "Time Travel",
        &["time-travel", "perjalanan-waktu"],
    ),
    ("magic", "Magic", &["magic", "sihir"]),
    ("demons", "Demons", &["demons", "demon", "iblis"]),
    ("vampire", "Vampire", &["vampire", "vampires", "vampir"]),
    ("mecha", "Mecha", &["mecha", "meka", "robot"]),
    ("harem", "Harem", &["harem"]),
    ("reverse-harem", "Reverse Harem", &["reverse-harem"]),
    ("ecchi", "Ecchi", &["ecchi"]),
    (
        "boys-love",
        "Boys' Love",
        &["boys-love", "boy-s-love", "yaoi", "shounen-ai", "bl"],
    ),
    (
        "girls-love",
        "Girls' Love",
        &["girls-love", "girl-s-love", "yuri", "shoujo-ai", "gl"],
    ),
    ("crime", "Crime", &["crime", "kriminal", "kejahatan"]),
    ("military", "Military", &["military", "militer"]),
    ("medical", "Medical", &["medical", "medis", "kedokteran"]),
    (
        "cooking",
        "Cooking",
        &["cooking", "food", "memasak", "kuliner"],
    ),
    ("music", "Music", &["music", "musik"]),
    (
        "video-games",
        "Video Games",
        &["video-games", "game", "games", "gaming"],
    ),
    (
        "post-apocalyptic",
        "Post-Apocalyptic",
        &["post-apocalyptic", "apocalypse", "kiamat"],
    ),
    ("survival", "Survival", &["survival", "bertahan-hidup"]),
    ("monsters", "Monsters", &["monsters", "monster"]),
    ("oneshot", "Oneshot", &["oneshot", "one-shot"]),
    ("manhwa", "Manhwa", &["manhwa"]),
    ("manhua", "Manhua", &["manhua"]),
    (
        "webtoon",
        "Webtoon",
        &["webtoon", "long-strip", "web-comic", "webcomic"],
    ),
    ("murim", "Murim", &["murim"]),
    ("wuxia", "Wuxia", &["wuxia"]),
    ("xianxia", "Xianxia", &["xianxia"]),
];

fn trailing_count_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s*[\(\[]\s*\d[\d.,kKmM+]*\s*[\)\]]\s*$").unwrap())
}

fn non_alnum_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^a-z0-9]+").unwrap())
}

fn synonym_map() -> &'static HashMap<String, CanonicalTagRef> {
    static MAP: OnceLock<HashMap<String, CanonicalTagRef>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for &(id, display, aliases) in CANONICAL_DEFINITIONS {
            let tag_ref = CanonicalTagRef {
                id: id.to_string(),
                display_name: display.to_string(),
            };
            m.insert(id.to_string(), tag_ref.clone());
            for &alias in aliases {
                m.insert(TagNormalizer::normalize_key(alias), tag_ref.clone());
            }
        }
        m
    })
}

fn known_synonyms_map() -> &'static HashMap<String, BTreeSet<String>> {
    static MAP: OnceLock<HashMap<String, BTreeSet<String>>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for &(id, display, aliases) in CANONICAL_DEFINITIONS {
            let mut set = BTreeSet::new();
            set.insert(id.to_string());
            set.insert(display.to_lowercase());
            for &alias in aliases {
                set.insert(alias.to_lowercase());
                set.insert(alias.replace('-', " ").to_lowercase());
            }
            m.insert(id.to_string(), set);
        }
        m
    })
}

pub struct TagNormalizer;

impl TagNormalizer {
    pub fn normalize_key(raw: &str) -> String {
        let nfkc: String = raw.nfkc().collect();
        let stripped = trailing_count_regex().replace(&nfkc, "");
        let cleaned = stripped
            .trim()
            .to_lowercase()
            .replace('&', " and ")
            .replace(['\'', '’'], "");
        non_alnum_regex()
            .replace_all(&cleaned, "-")
            .trim_matches('-')
            .to_string()
    }

    pub fn canonicalize(raw: &str) -> Option<CanonicalTagRef> {
        let key = Self::normalize_key(raw);
        if key.is_empty() {
            return None;
        }
        if let Some(known) = synonym_map().get(&key) {
            return Some(known.clone());
        }
        Some(CanonicalTagRef {
            id: key,
            display_name: clean_display_label(raw),
        })
    }

    pub fn canonicalize_list<S: AsRef<str>>(raw_tags: &[S]) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in raw_tags {
            if let Some(tag) = Self::canonicalize(raw.as_ref()) {
                if seen.insert(tag.id.clone()) {
                    out.push(tag.id);
                }
            }
        }
        out
    }

    pub fn known_synonyms_for(canonical_id: &str) -> BTreeSet<String> {
        known_synonyms_map()
            .get(canonical_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn recommend_tags(
        catalog: &BTreeMap<String, CanonicalTag>,
        query: Option<&str>,
        selected_ids: &BTreeSet<String>,
        limit: usize,
    ) -> Vec<CanonicalTag> {
        let clean_query = query.unwrap_or("").trim();
        let candidates: Vec<&CanonicalTag> = catalog
            .values()
            .filter(|t| !selected_ids.contains(&t.id))
            .collect();

        if clean_query.is_empty() {
            let mut sorted = candidates;
            sorted.sort_by(|a, b| {
                (b.library_frequency > 0)
                    .cmp(&(a.library_frequency > 0))
                    .then_with(|| {
                        b.supported_source_ids
                            .len()
                            .cmp(&a.supported_source_ids.len())
                    })
                    .then_with(|| b.library_frequency.cmp(&a.library_frequency))
                    .then_with(|| {
                        a.display_name
                            .to_lowercase()
                            .cmp(&b.display_name.to_lowercase())
                    })
            });
            return sorted.into_iter().take(limit).cloned().collect();
        }

        let lower_query = clean_query.to_lowercase();
        let norm_query = Self::normalize_key(clean_query);
        let canonical_query_id = Self::canonicalize(clean_query).map(|r| r.id);

        let mut scored: Vec<(u8, &CanonicalTag)> = candidates
            .into_iter()
            .filter_map(|tag| {
                let lower_name = tag.display_name.to_lowercase();
                let synonyms = Self::known_synonyms_for(&tag.id);
                let tier = if lower_name == lower_query
                    || tag.id == norm_query
                    || canonical_query_id.as_deref() == Some(tag.id.as_str())
                {
                    4
                } else if tag.aliases.iter().any(|a| a.to_lowercase() == lower_query)
                    || synonyms.iter().any(|s| s == &lower_query)
                {
                    3
                } else if lower_name.starts_with(&lower_query)
                    || (!norm_query.is_empty() && tag.id.starts_with(&norm_query))
                    || tag
                        .aliases
                        .iter()
                        .any(|a| a.to_lowercase().starts_with(&lower_query))
                    || synonyms.iter().any(|s| {
                        s.starts_with(&lower_query)
                            || (!norm_query.is_empty() && s.starts_with(&norm_query))
                    })
                {
                    2
                } else if lower_name.contains(&lower_query)
                    || (!norm_query.is_empty() && tag.id.contains(&norm_query))
                    || tag
                        .aliases
                        .iter()
                        .any(|a| a.to_lowercase().contains(&lower_query))
                    || synonyms.iter().any(|s| {
                        s.contains(&lower_query)
                            || (!norm_query.is_empty() && s.contains(&norm_query))
                    })
                {
                    1
                } else {
                    0
                };
                if tier == 0 {
                    None
                } else {
                    Some((tier, tag))
                }
            })
            .collect();

        scored.sort_by(|(ta, a), (tb, b)| {
            tb.cmp(ta)
                .then_with(|| {
                    b.supported_source_ids
                        .len()
                        .cmp(&a.supported_source_ids.len())
                })
                .then_with(|| b.library_frequency.cmp(&a.library_frequency))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
        });

        scored
            .into_iter()
            .take(limit)
            .map(|(_, t)| t.clone())
            .collect()
    }
}

fn clean_display_label(raw: &str) -> String {
    let nfkc: String = raw.nfkc().collect();
    let stripped = trailing_count_regex().replace(&nfkc, "").trim().to_string();
    if stripped.is_empty() {
        return String::new();
    }
    if stripped == stripped.to_lowercase() {
        stripped
            .split(' ')
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        stripped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_en_id_romaji_synonyms_and_counts() {
        assert_eq!(
            TagNormalizer::canonicalize("Sci-Fi (1,240)").unwrap().id,
            "sci-fi"
        );
        assert_eq!(
            TagNormalizer::canonicalize("Science Fiction").unwrap().id,
            "sci-fi"
        );
        assert_eq!(
            TagNormalizer::canonicalize("Fiksi Ilmiah [82]").unwrap().id,
            "sci-fi"
        );
        assert_eq!(
            TagNormalizer::canonicalize("Bela Diri").unwrap().id,
            "martial-arts"
        );
        assert_eq!(TagNormalizer::canonicalize("Shonen").unwrap().id, "shounen");
        assert_eq!(TagNormalizer::canonicalize("Yaoi").unwrap().id, "boys-love");
    }

    #[test]
    fn preserves_distinct_niches() {
        assert_ne!(
            TagNormalizer::canonicalize("Isekai").unwrap().id,
            TagNormalizer::canonicalize("Fantasy").unwrap().id
        );
        assert_ne!(
            TagNormalizer::canonicalize("Murim").unwrap().id,
            TagNormalizer::canonicalize("Martial Arts").unwrap().id
        );
        assert_ne!(
            TagNormalizer::canonicalize("Manhwa").unwrap().id,
            TagNormalizer::canonicalize("Manhua").unwrap().id
        );
    }

    #[test]
    fn cross_language_partial_query_recommends_canonical_tag() {
        let mut catalog = BTreeMap::new();
        catalog.insert(
            "sci-fi".to_string(),
            CanonicalTag {
                id: "sci-fi".into(),
                display_name: "Sci-Fi".into(),
                aliases: BTreeSet::from(["Sci-Fi".into()]),
                supported_source_ids: BTreeSet::from([1]),
                library_frequency: 2,
            },
        );
        let recs = TagNormalizer::recommend_tags(&catalog, Some("fiksi"), &BTreeSet::new(), 10);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].id, "sci-fi");
    }
}
