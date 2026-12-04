use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// Canonical chapter number parsed from heterogeneous EN/ID/JP/KR chapter titles.
///
/// Extras/Omakes/Prologues are explicitly flagged (`is_extra = true`) rather than collapsed to `0.0`
/// so cross-source failover and migration never confuse distinct side chapters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedChapterNumber {
    pub volume: Option<u32>,
    pub number: Option<f64>,
    pub is_extra: bool,
}

fn volume_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(?:vol(?:ume)?|v|jilid|tome)\.?\s*(\d+)\b").unwrap())
}

fn chapter_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:ch(?:apter|ap)?|ep(?:isode)?|bab|bagian|part|#)\.?\s*(\d+(?:[.,]\d+)?)",
        )
        .unwrap()
    })
}

fn extra_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:extra|omake|bonus|special|side\s*story|prologue|prolog|epilogue|afterword|interlude|oneshot|one-shot)\b")
            .unwrap()
    })
}

fn bare_number_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d+(?:[.,]\d+)?)\b").unwrap())
}

pub struct ChapterNumberNormalizer;

impl ChapterNumberNormalizer {
    pub fn parse(name: &str, explicit_number: Option<f64>) -> NormalizedChapterNumber {
        let normalized: String = name.nfkc().collect();
        let trimmed = normalized.trim();
        let is_extra = extra_regex().is_match(trimmed);

        let volume = volume_regex()
            .captures(trimmed)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<u32>().ok());

        let parsed_number = chapter_regex()
            .captures(trimmed)
            .and_then(|c| c.get(1))
            .and_then(|m| parse_decimal(m.as_str()))
            .or_else(|| {
                if is_extra {
                    return None;
                }
                // Strip volume prefix before searching for bare numeric chapter numbers.
                let without_vol = volume_regex().replace_all(trimmed, "");
                bare_number_regex()
                    .captures(&without_vol)
                    .and_then(|c| c.get(1))
                    .and_then(|m| parse_decimal(m.as_str()))
            })
            .or_else(|| explicit_number.filter(|n| *n >= 0.0 && !is_extra));

        NormalizedChapterNumber {
            volume,
            number: parsed_number,
            is_extra,
        }
    }
}

fn parse_decimal(raw: &str) -> Option<f64> {
    raw.replace(',', ".").parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_en_id_decimal_and_volume_chapters() {
        assert_eq!(
            ChapterNumberNormalizer::parse("Ch. 42.5 - Dungeon Break", None),
            NormalizedChapterNumber {
                volume: None,
                number: Some(42.5),
                is_extra: false,
            }
        );

        assert_eq!(
            ChapterNumberNormalizer::parse("Bab 42,5", None),
            NormalizedChapterNumber {
                volume: None,
                number: Some(42.5),
                is_extra: false,
            }
        );

        assert_eq!(
            ChapterNumberNormalizer::parse("Vol. 3 Ch. 12", None),
            NormalizedChapterNumber {
                volume: Some(3),
                number: Some(12.0),
                is_extra: false,
            }
        );

        assert_eq!(
            ChapterNumberNormalizer::parse("Episode 100", None),
            NormalizedChapterNumber {
                volume: None,
                number: Some(100.0),
                is_extra: false,
            }
        );
    }

    #[test]
    fn keeps_extras_and_omakes_distinct_from_chapter_zero() {
        let extra = ChapterNumberNormalizer::parse("Omake: Summer Festival", Some(0.0));
        assert!(extra.is_extra);
        assert_eq!(extra.number, None);

        let numbered_extra = ChapterNumberNormalizer::parse("Ch. 42.5 Extra", Some(42.5));
        assert!(numbered_extra.is_extra);
        assert_eq!(numbered_extra.number, Some(42.5));
    }
}
