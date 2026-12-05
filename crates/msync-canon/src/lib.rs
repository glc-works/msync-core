//! Canonical manga identity, tag normalization, property normalization, and chapter number
//! normalization shared across all MSync platforms.

pub mod catalog;
pub mod chapter;
pub mod tags;
pub mod work;

pub use catalog::{AnchorCatalogBuilder, AnchorCatalogEntry, AnchorCatalogSnapshot};
pub use chapter::{ChapterNumberNormalizer, NormalizedChapterNumber};
pub use tags::{CanonicalTag, CanonicalTagRef, TagNormalizer};
pub use work::{
    CanonicalProperties, CanonicalTitles, CanonicalWork, ContentRating, Demographic, ExternalIds,
    MatchDecision, OriginFormat, PropertyProvenance, PublicationStatus, SourceBinding, WorkEvent,
    WorkMatcher,
};
