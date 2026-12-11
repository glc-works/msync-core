//! Tier-3 portable non-APK source plugin runtime powered by the pure-Rust `wasmi` interpreter.
//!
//! Security & Store-Policy Guarantees:
//! - Pure interpreter (zero JIT, zero dynamic native/DEX loading) — compliant with Apple iOS,
//!   Huawei AppGallery, Google Play, and WebAssembly browser targets.
//! - Zero host imports (no WASI, no filesystem, no sockets, no clock/env access).
//! - Deterministic fuel metering (`Config::consume_fuel(true)`) prevents infinite loops / CPU DoS.
//! - Hard memory & table caps via `StoreLimitsBuilder` prevent OOM memory bombs.
//! - Sans-I/O ABI: guest modules only return `HttpRequestSpec` (validated against `allowed_hosts`,
//!   HTTPS-only, anti-SSRF, and `GET`/`POST` methods only) and parse HTTP response bodies into
//!   `PluginParsedOutput` (whose extracted `page_urls` are also HTTPS + `allowed_hosts` validated).
//!
//! Guest WASM ABI (`msync_plugin_abi = 1`):
//! - Export `memory`: linear memory
//! - Export `msync_alloc(len: i32) -> i32`: allocate `len` bytes in guest linear memory
//! - Export `msync_build_request(ptr: i32, len: i32) -> i64`:
//!   input UTF-8 JSON `PluginAction`; returns packed `(out_ptr << 32) | out_len` UTF-8 JSON `HttpRequestSpec`
//! - Export `msync_parse_response(ptr: i32, len: i32) -> i64`:
//!   input UTF-8 JSON `WasmParseInput`; returns packed `(out_ptr << 32) | out_len` UTF-8 JSON `PluginParsedOutput`
//! - Optional export `msync_dealloc(ptr: i32, len: i32)`

use crate::{
    validate_sandboxed_url, ContentSourceProvider, HttpRequestSpec, HttpResponseData, PluginAction,
    PluginParsedOutput, SandboxedHttpClient, SourceChapterItem, SourceError, SourcePageList,
    SourcePluginManifest, SourceSearchPage, PLUGIN_ABI_VERSION,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use msync_canon::{ChapterNumberNormalizer, TagNormalizer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub const DEFAULT_WASM_MAX_FUEL: u64 = 5_000_000;
pub const HARD_CAP_WASM_MAX_FUEL: u64 = 20_000_000;
pub const DEFAULT_WASM_MAX_MEMORY_PAGES: u32 = 64; // 4 MiB
pub const HARD_CAP_WASM_MAX_MEMORY_PAGES: u32 = 256; // 16 MiB
pub const MAX_WASM_MODULE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_WASM_IO_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const WASM_MODULE_CACHE_CAP: usize = 16;

fn shared_wasm_engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        Engine::new(&cfg)
    })
}

type WasmModuleCache = Mutex<VecDeque<([u8; 32], Module)>>;

fn wasm_module_cache() -> &'static WasmModuleCache {
    static CACHE: OnceLock<WasmModuleCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(WASM_MODULE_CACHE_CAP)))
}

fn default_max_fuel() -> u64 {
    DEFAULT_WASM_MAX_FUEL
}

fn default_max_memory_pages() -> u32 {
    DEFAULT_WASM_MAX_MEMORY_PAGES
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmSandboxPluginConfig {
    pub manifest: SourcePluginManifest,
    /// Standard base64-encoded `.wasm` binary implementing the `msync_plugin_abi = 1` exports.
    pub wasm_base64: String,
    #[serde(default = "default_max_fuel")]
    pub max_fuel: u64,
    #[serde(default = "default_max_memory_pages")]
    pub max_memory_pages: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_latest: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WasmParseInput<'a> {
    action: &'a PluginAction,
    request_url: &'a str,
    status: u16,
    body: &'a str,
}

struct SandboxState {
    limits: StoreLimits,
}

pub struct WasmSandboxSourcePlugin {
    config: WasmSandboxPluginConfig,
}

impl WasmSandboxSourcePlugin {
    pub fn new(config: WasmSandboxPluginConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &WasmSandboxPluginConfig {
        &self.config
    }

    fn effective_fuel(&self) -> u64 {
        let requested = if self.config.max_fuel == 0 {
            DEFAULT_WASM_MAX_FUEL
        } else {
            self.config.max_fuel
        };
        requested.min(HARD_CAP_WASM_MAX_FUEL)
    }

    fn effective_memory_bytes(&self) -> usize {
        let pages = if self.config.max_memory_pages == 0 {
            DEFAULT_WASM_MAX_MEMORY_PAGES
        } else {
            self.config.max_memory_pages
        }
        .min(HARD_CAP_WASM_MAX_MEMORY_PAGES);
        (pages as usize) * 65_536
    }

    fn decode_wasm_bytes(&self) -> Result<Vec<u8>, SourceError> {
        let trimmed = self.config.wasm_base64.trim();
        if trimmed.is_empty() {
            return Err(SourceError::InvalidManifest(
                "wasmBase64 must be non-empty".into(),
            ));
        }
        let bytes = BASE64
            .decode(trimmed)
            .map_err(|e| SourceError::InvalidManifest(format!("Invalid wasmBase64: {e}")))?;
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(SourceError::InvalidManifest(format!(
                "WASM module exceeds {} byte cap",
                MAX_WASM_MODULE_BYTES
            )));
        }
        if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
            return Err(SourceError::InvalidManifest(
                "Decoded wasmBase64 does not start with valid \\0asm header".into(),
            ));
        }
        Ok(bytes)
    }

    fn build_engine_and_module(&self) -> Result<(Engine, Module), SourceError> {
        let bytes = self.decode_wasm_bytes()?;
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let engine = shared_wasm_engine();

        if let Ok(mut cache) = wasm_module_cache().lock() {
            if let Some(pos) = cache.iter().position(|(k, _)| *k == hash) {
                let entry = cache.remove(pos).expect("index valid");
                let module = entry.1.clone();
                cache.push_back(entry);
                return Ok((engine.clone(), module));
            }
        }

        let module = Module::new(engine, &bytes)
            .map_err(|e| SourceError::InvalidManifest(format!("Invalid WASM module: {e}")))?;

        // Strict zero-import sandbox: disallow WASI, env, sockets, fs, or any host imports.
        if let Some(imp) = module.imports().next() {
            return Err(SourceError::InvalidManifest(format!(
                "Tier-3 WASM plugin must declare zero host imports (found '{}::{}')",
                imp.module(),
                imp.name()
            )));
        }

        if let Ok(mut cache) = wasm_module_cache().lock() {
            if cache.len() >= WASM_MODULE_CACHE_CAP {
                cache.pop_front();
            }
            cache.push_back((hash, module.clone()));
        }

        Ok((engine.clone(), module))
    }

    pub fn validate(&self) -> Result<(), SourceError> {
        let m = &self.config.manifest;
        if m.abi_version != PLUGIN_ABI_VERSION {
            return Err(SourceError::UnsupportedAbi(m.abi_version));
        }
        if m.plugin_id.trim().is_empty() || m.allowed_hosts.is_empty() {
            return Err(SourceError::InvalidManifest(
                "pluginId and allowedHosts must be non-empty".into(),
            ));
        }

        let (engine, module) = self.build_engine_and_module()?;
        let has_export = |name: &str| module.exports().any(|e| e.name() == name);
        for required in [
            "memory",
            "msync_alloc",
            "msync_build_request",
            "msync_parse_response",
        ] {
            if !has_export(required) {
                return Err(SourceError::InvalidManifest(format!(
                    "WASM plugin is missing required export '{required}'"
                )));
            }
        }

        // Verify the module can instantiate within its configured memory/fuel bounds.
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.effective_memory_bytes())
            .tables(4)
            .instances(1)
            .build();
        let mut store = Store::new(&engine, SandboxState { limits });
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.effective_fuel())
            .map_err(|e| SourceError::Runtime(format!("Failed to initialize WASM fuel: {e}")))?;
        let linker = Linker::<SandboxState>::new(&engine);
        linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| SourceError::InvalidManifest(format!("WASM instantiation failed: {e}")))?;
        Ok(())
    }

    fn invoke_json(&self, export_name: &str, input_json: &str) -> Result<String, SourceError> {
        let input_bytes = input_json.as_bytes();
        if input_bytes.len() > MAX_WASM_IO_BYTES {
            return Err(SourceError::Runtime(format!(
                "WASM input exceeds {} byte cap",
                MAX_WASM_IO_BYTES
            )));
        }

        let (engine, module) = self.build_engine_and_module()?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.effective_memory_bytes())
            .tables(4)
            .instances(1)
            .build();
        let mut store = Store::new(&engine, SandboxState { limits });
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.effective_fuel())
            .map_err(|e| SourceError::Runtime(format!("Failed to set WASM fuel: {e}")))?;

        let linker = Linker::<SandboxState>::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| SourceError::Runtime(format!("WASM instantiate error: {e}")))?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| SourceError::InvalidManifest("Missing 'memory' export".into()))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "msync_alloc")
            .map_err(|e| SourceError::InvalidManifest(format!("Invalid 'msync_alloc' ABI: {e}")))?;
        let target_fn = instance
            .get_typed_func::<(i32, i32), i64>(&store, export_name)
            .map_err(|e| {
                SourceError::InvalidManifest(format!("Invalid '{export_name}' ABI: {e}"))
            })?;

        let in_len_i32 = i32::try_from(input_bytes.len())
            .map_err(|_| SourceError::Runtime("Input length overflow".into()))?;
        let in_ptr = alloc
            .call(&mut store, in_len_i32)
            .map_err(|e| SourceError::Runtime(format!("WASM msync_alloc failed: {e}")))?;
        if in_ptr < 0 {
            return Err(SourceError::Runtime(
                "WASM msync_alloc returned negative pointer".into(),
            ));
        }

        memory
            .write(&mut store, in_ptr as usize, input_bytes)
            .map_err(|e| SourceError::Runtime(format!("WASM memory write failed: {e}")))?;

        let packed = target_fn
            .call(&mut store, (in_ptr, in_len_i32))
            .map_err(|e| SourceError::Runtime(format!("WASM {export_name} trapped: {e}")))?;

        let packed_u64 = packed as u64;
        let out_ptr = (packed_u64 >> 32) as usize;
        let out_len = (packed_u64 & 0xFFFF_FFFF) as usize;
        if out_len == 0 || out_len > MAX_WASM_IO_BYTES {
            return Err(SourceError::Runtime(format!(
                "WASM {export_name} returned invalid output length ({out_len})"
            )));
        }

        let mut out_bytes = vec![0u8; out_len];
        memory
            .read(&store, out_ptr, &mut out_bytes)
            .map_err(|e| SourceError::Runtime(format!("WASM memory read failed: {e}")))?;

        if let Ok(dealloc) = instance.get_typed_func::<(i32, i32), ()>(&store, "msync_dealloc") {
            let _ = dealloc.call(&mut store, (in_ptr, in_len_i32));
        }

        String::from_utf8(out_bytes)
            .map_err(|e| SourceError::Runtime(format!("WASM {export_name} non-UTF8 output: {e}")))
    }

    pub fn build_request(&self, action: &PluginAction) -> Result<HttpRequestSpec, SourceError> {
        let input_json = serde_json::to_string(action)
            .map_err(|e| SourceError::Runtime(format!("Failed to serialize action: {e}")))?;
        let out_json = self.invoke_json("msync_build_request", &input_json)?;
        let mut spec: HttpRequestSpec = serde_json::from_str(&out_json).map_err(|e| {
            SourceError::Runtime(format!("Invalid HttpRequestSpec from WASM plugin: {e}"))
        })?;
        spec.method = spec.method.trim().to_ascii_uppercase();
        if spec.method != "GET" && spec.method != "POST" {
            return Err(SourceError::Runtime(format!(
                "Disallowed HTTP method '{}' from WASM plugin (only GET/POST permitted)",
                spec.method
            )));
        }
        spec.headers.retain(|k, v| crate::is_valid_header(k, v));
        validate_sandboxed_url(&spec.url, &self.config.manifest.allowed_hosts)?;
        Ok(spec)
    }

    pub fn parse_response(
        &self,
        action: &PluginAction,
        request_url: &str,
        response: &HttpResponseData,
    ) -> Result<PluginParsedOutput, SourceError> {
        validate_sandboxed_url(request_url, &self.config.manifest.allowed_hosts)?;
        let payload = WasmParseInput {
            action,
            request_url,
            status: response.status,
            body: &response.body,
        };
        let input_json = serde_json::to_string(&payload)
            .map_err(|e| SourceError::Runtime(format!("Failed to serialize parse input: {e}")))?;
        let out_json = self.invoke_json("msync_parse_response", &input_json)?;
        let mut parsed: PluginParsedOutput = serde_json::from_str(&out_json).map_err(|e| {
            SourceError::Runtime(format!("Invalid PluginParsedOutput from WASM plugin: {e}"))
        })?;

        // Enforce post-parse normalization and strict URL sandboxing on guest outputs.
        match &mut parsed {
            PluginParsedOutput::Search { page } => {
                for item in &mut page.items {
                    item.canonical_tags = item
                        .canonical_tags
                        .iter()
                        .filter_map(|t| TagNormalizer::canonicalize(t).map(|c| c.id))
                        .collect();
                    if item.url.starts_with("http://") || item.url.starts_with("https://") {
                        validate_sandboxed_url(&item.url, &self.config.manifest.allowed_hosts)?;
                    }
                    if let Some(ref thumb) = item.thumbnail_url {
                        if !thumb.trim().is_empty()
                            && validate_sandboxed_url(thumb, &self.config.manifest.allowed_hosts)
                                .is_err()
                        {
                            item.thumbnail_url = None;
                        }
                    }
                }
            }
            PluginParsedOutput::Chapters { chapters } => {
                for ch in chapters {
                    if ch.chapter_number.is_none() {
                        ch.chapter_number = ChapterNumberNormalizer::parse(&ch.name, None).number;
                    }
                }
            }
            PluginParsedOutput::Pages { pages } => {
                for url in &pages.page_urls {
                    validate_sandboxed_url(url, &self.config.manifest.allowed_hosts)?;
                }
            }
        }

        Ok(parsed)
    }
}

impl ContentSourceProvider for WasmSandboxSourcePlugin {
    fn manifest(&self) -> &SourcePluginManifest {
        &self.config.manifest
    }

    fn search(
        &self,
        query: &str,
        page: u32,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourceSearchPage, SourceError> {
        let action = PluginAction::Search {
            query: query.to_string(),
            page,
            sort: None,
            status: None,
            genre: None,
            hide_locked: None,
        };
        let req = self.build_request(&action)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Search failed with HTTP {}",
                resp.status
            )));
        }
        match self.parse_response(&action, &req.url, &resp)? {
            PluginParsedOutput::Search { page } => Ok(page),
            other => Err(SourceError::Runtime(format!(
                "Expected search output from WASM plugin, got {other:?}"
            ))),
        }
    }

    fn chapters(
        &self,
        manga_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<Vec<SourceChapterItem>, SourceError> {
        let action = PluginAction::Chapters {
            manga_id: manga_id.to_string(),
        };
        let req = self.build_request(&action)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Chapters failed with HTTP {}",
                resp.status
            )));
        }
        match self.parse_response(&action, &req.url, &resp)? {
            PluginParsedOutput::Chapters { chapters } => Ok(chapters),
            other => Err(SourceError::Runtime(format!(
                "Expected chapters output from WASM plugin, got {other:?}"
            ))),
        }
    }

    fn pages(
        &self,
        chapter_id: &str,
        http: &dyn SandboxedHttpClient,
    ) -> Result<SourcePageList, SourceError> {
        let action = PluginAction::Pages {
            chapter_id: chapter_id.to_string(),
        };
        let req = self.build_request(&action)?;
        let resp = http.execute(&req)?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(SourceError::Runtime(format!(
                "Pages failed with HTTP {}",
                resp.status
            )));
        }
        match self.parse_response(&action, &req.url, &resp)? {
            PluginParsedOutput::Pages { pages } => Ok(pages),
            other => Err(SourceError::Runtime(format!(
                "Expected pages output from WASM plugin, got {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_plugin_request, parse_plugin_response, PluginBundle, SourcePluginHost};
    use msync_profile::NsfwPolicy;

    fn sample_manifest() -> SourcePluginManifest {
        SourcePluginManifest {
            plugin_id: "demo-wasm-graphql".into(),
            name: "Demo WASM GraphQL".into(),
            lang: "en".into(),
            version: "1.0.0".into(),
            abi_version: PLUGIN_ABI_VERSION,
            is_nsfw: false,
            allowed_hosts: vec!["api.example.org".into(), "cdn.example.org".into()],
            max_requests_per_minute: 30,
        }
    }

    /// Builds a real compiled `.wasm` module (via WAT) that returns static JSON responses
    /// for `msync_build_request` and `msync_parse_response`, demonstrating the exact ABI.
    fn build_wat_plugin_b64(req_json: &str, parse_json: &str) -> String {
        let req_escaped = escape_wat_bytes(req_json.as_bytes());
        let parse_escaped = escape_wat_bytes(parse_json.as_bytes());
        let req_len = req_json.len();
        let parse_len = parse_json.len();
        let req_ptr = 1024usize;
        let parse_ptr = 4096usize;
        let req_packed = ((req_ptr as u64) << 32) | (req_len as u64);
        let parse_packed = ((parse_ptr as u64) << 32) | (parse_len as u64);

        let wat_src = format!(
            r#"(module
                (memory (export "memory") 1)
                (data (i32.const {req_ptr}) "{req_escaped}")
                (data (i32.const {parse_ptr}) "{parse_escaped}")
                (func (export "msync_alloc") (param $len i32) (result i32)
                    i32.const 16384
                )
                (func (export "msync_build_request") (param $ptr i32) (param $len i32) (result i64)
                    i64.const {req_packed}
                )
                (func (export "msync_parse_response") (param $ptr i32) (param $len i32) (result i64)
                    i64.const {parse_packed}
                )
            )"#
        );
        let wasm = wat::parse_str(&wat_src).expect("valid WAT");
        BASE64.encode(&wasm)
    }

    fn escape_wat_bytes(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 3);
        for &b in bytes {
            out.push_str(&format!("\\{b:02x}"));
        }
        out
    }

    #[test]
    fn executes_post_graphql_wasm_plugin_and_normalizes_tags() {
        let req_json = r#"{"method":"POST","url":"https://api.example.org/graphql","headers":{"content-type":"application/json"},"body":"{\"query\":\"{ search }\"}"}"#;
        let parse_json = r#"{"kind":"search","page":{"hasNextPage":true,"items":[{"id":"w1","url":"https://api.example.org/m/1","title":"Frieren","author":"Kanehito Yamada","thumbnailUrl":"https://cdn.example.org/c.webp","canonicalTags":["Fantasi","Petualangan"]}]}}"#;

        let cfg = WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: build_wat_plugin_b64(req_json, parse_json),
            max_fuel: DEFAULT_WASM_MAX_FUEL,
            max_memory_pages: DEFAULT_WASM_MAX_MEMORY_PAGES,
            supports_latest: Some(true),
        };
        let bundle = PluginBundle::WasmSandbox(Box::new(cfg.clone()));
        bundle.validate().expect("valid WASM bundle");

        let action = PluginAction::Search {
            query: "frieren".into(),
            page: 1,
            sort: Some("latest".into()),
            status: None,
            genre: None,
            hide_locked: Some(true),
        };
        let spec = build_plugin_request(&bundle, NsfwPolicy::Block, &action).unwrap();
        assert_eq!(spec.method, "POST");
        assert_eq!(spec.url, "https://api.example.org/graphql");
        assert_eq!(spec.body.as_deref(), Some(r#"{"query":"{ search }"}"#));

        let parsed = parse_plugin_response(
            &bundle,
            &action,
            &spec.url,
            &HttpResponseData {
                status: 200,
                body: "{}".into(),
            },
        )
        .unwrap();

        match parsed {
            PluginParsedOutput::Search { page } => {
                assert!(page.has_next_page);
                assert_eq!(page.items.len(), 1);
                assert_eq!(page.items[0].title, "Frieren");
                assert_eq!(page.items[0].canonical_tags, vec!["fantasy", "adventure"]);
                assert_eq!(
                    page.items[0].thumbnail_url.as_deref(),
                    Some("https://cdn.example.org/c.webp")
                );
            }
            other => panic!("Unexpected output: {other:?}"),
        }

        // Also works inside SourcePluginHost via ContentSourceProvider
        struct MockGraphQl;
        impl SandboxedHttpClient for MockGraphQl {
            fn execute(&self, _req: &HttpRequestSpec) -> Result<HttpResponseData, SourceError> {
                Ok(HttpResponseData {
                    status: 200,
                    body: "{}".into(),
                })
            }
        }
        let mut host = SourcePluginHost::new();
        host.register(bundle.into_provider().unwrap()).unwrap();
        let res = host
            .search(
                "demo-wasm-graphql",
                NsfwPolicy::Block,
                "frieren",
                1,
                &MockGraphQl,
                1000,
            )
            .unwrap();
        assert_eq!(res.items[0].canonical_tags, vec!["fantasy", "adventure"]);
    }

    #[test]
    fn stops_infinite_loop_via_fuel_limit() {
        let wat_src = r#"(module
            (memory (export "memory") 1)
            (func (export "msync_alloc") (param i32) (result i32) i32.const 1024)
            (func (export "msync_build_request") (param i32 i32) (result i64)
                (loop $forever
                    br $forever
                )
                i64.const 0
            )
            (func (export "msync_parse_response") (param i32 i32) (result i64) i64.const 0)
        )"#;
        let wasm = wat::parse_str(wat_src).unwrap();
        let plugin = WasmSandboxSourcePlugin::new(WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: BASE64.encode(wasm),
            max_fuel: 50_000,
            max_memory_pages: 4,
            supports_latest: None,
        });
        plugin.validate().unwrap();
        let err = plugin
            .build_request(&PluginAction::Search {
                query: "x".into(),
                page: 1,
                sort: None,
                status: None,
                genre: None,
                hide_locked: None,
            })
            .unwrap_err();
        assert!(matches!(err, SourceError::Runtime(msg) if msg.contains("trapped")));
    }

    #[test]
    fn blocks_ssrf_and_disallowed_hosts_from_wasm_output() {
        let ssrf_req = r#"{"method":"GET","url":"https://127.0.0.1/admin","headers":{}}"#;
        let ok_parse = r#"{"kind":"pages","pages":{"chapterId":"c1","pageUrls":["https://evil.org/steal.jpg"]}}"#;
        let plugin = WasmSandboxSourcePlugin::new(WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: build_wat_plugin_b64(ssrf_req, ok_parse),
            max_fuel: DEFAULT_WASM_MAX_FUEL,
            max_memory_pages: DEFAULT_WASM_MAX_MEMORY_PAGES,
            supports_latest: None,
        });
        assert!(matches!(
            plugin.build_request(&PluginAction::Pages {
                chapter_id: "c1".into()
            }),
            Err(SourceError::PrivateIpBlocked(_))
        ));

        // Even if request URL is valid, disallowed page URL returned by WASM must be blocked
        let ok_req = r#"{"method":"GET","url":"https://api.example.org/p/1","headers":{}}"#;
        let plugin2 = WasmSandboxSourcePlugin::new(WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: build_wat_plugin_b64(ok_req, ok_parse),
            max_fuel: DEFAULT_WASM_MAX_FUEL,
            max_memory_pages: DEFAULT_WASM_MAX_MEMORY_PAGES,
            supports_latest: None,
        });
        assert!(matches!(
            plugin2.parse_response(
                &PluginAction::Pages {
                    chapter_id: "c1".into()
                },
                "https://api.example.org/p/1",
                &HttpResponseData {
                    status: 200,
                    body: "{}".into()
                }
            ),
            Err(SourceError::HostNotAllowed { .. })
        ));
    }

    #[test]
    fn rejects_wasm_modules_with_host_imports_or_excessive_memory() {
        let with_import = r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "msync_alloc") (param i32) (result i32) i32.const 0)
            (func (export "msync_build_request") (param i32 i32) (result i64) i64.const 0)
            (func (export "msync_parse_response") (param i32 i32) (result i64) i64.const 0)
        )"#;
        let p_imp = WasmSandboxSourcePlugin::new(WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: BASE64.encode(wat::parse_str(with_import).unwrap()),
            max_fuel: DEFAULT_WASM_MAX_FUEL,
            max_memory_pages: 4,
            supports_latest: None,
        });
        assert!(matches!(
            p_imp.validate(),
            Err(SourceError::InvalidManifest(msg)) if msg.contains("zero host imports")
        ));

        let mem_bomb = r#"(module
            (memory (export "memory") 100)
            (func (export "msync_alloc") (param i32) (result i32) i32.const 0)
            (func (export "msync_build_request") (param i32 i32) (result i64) i64.const 0)
            (func (export "msync_parse_response") (param i32 i32) (result i64) i64.const 0)
        )"#;
        let p_mem = WasmSandboxSourcePlugin::new(WasmSandboxPluginConfig {
            manifest: sample_manifest(),
            wasm_base64: BASE64.encode(wat::parse_str(mem_bomb).unwrap()),
            max_fuel: DEFAULT_WASM_MAX_FUEL,
            max_memory_pages: 4,
            supports_latest: None,
        });
        assert!(matches!(
            p_mem.validate(),
            Err(SourceError::InvalidManifest(msg)) if msg.contains("instantiation failed")
        ));
    }
}
