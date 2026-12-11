//! Aidoku `.aix` WebAssembly source runtime powered by pure-Rust `wasmi`.
//!
//! Targets the MIT-licensed `Aidoku/aidoku-rs` (v0.7+) WASM ABI so Mihon Sync and MSync clients
//! can load community Aidoku source lists (`index.min.json` / `index.json`) and execute `.aix`
//! packages seamlessly inside a fuel-metered, memory-capped interpreter without APK installation
//! or JIT compilation.
//!
//! Security guarantees:
//! - Pure interpreter (`wasmi` with fuel & memory caps) — zero JIT, zero WASI, zero filesystem.
//! - Every outbound HTTP call (`net::send` / `net::send_all`) is routed through a host-supplied
//!   `AidokuHttpClient` callback after enforcing HTTPS-only + SSRF private/loopback IP blocking
//!   and Cloudflare/anti-bot challenge detection (`SourceError::ChallengeRequired`).
//! - Strict NSFW profile isolation (`PrimarilyNsfw` / rating 2 is hidden when `!allow_nsfw`).

mod aix;
mod host;
mod imports_core;
mod imports_html;
mod imports_stubs;
mod runtime;
mod types;

#[cfg(test)]
mod tests;

pub const AIDOKU_MAX_AIX_BYTES: usize = 20 * 1024 * 1024; // 20 MiB
pub const AIDOKU_MAX_WASM_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const AIDOKU_DEFAULT_FUEL: u64 = 100_000_000;
pub const AIDOKU_MAX_MEMORY_PAGES: u32 = 512; // 32 MiB
pub(super) const DEFAULT_USER_AGENT: &str = "Aidoku/1 CFNetwork/3826.500.131 Darwin/24.5.0";

pub use aix::{inspect_aidoku_aix, parse_aidoku_source_list};
pub use runtime::{aidoku_manga_update, aidoku_page_list, aidoku_search};
pub use types::{
    AidokuAixInfo, AidokuContentRating, AidokuHttpClient, AidokuHttpRequest, AidokuHttpResponse,
    AidokuMangaDetails, AidokuMangaUpdate, AidokuPageResult, AidokuRepoEntry, AidokuRepoSummary,
};
