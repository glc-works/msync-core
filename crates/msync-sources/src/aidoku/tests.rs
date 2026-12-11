use super::types::*;
use super::*;
use crate::SourceError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::io::Write;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

struct MockHttp {
    responses: HashMap<String, (u16, String)>,
}

impl AidokuHttpClient for MockHttp {
    fn execute(&self, req: &AidokuHttpRequest) -> Result<AidokuHttpResponse, String> {
        let (status, body) = self
            .responses
            .get(&req.url)
            .cloned()
            .ok_or_else(|| format!("Unexpected URL: {}", req.url))?;
        Ok(AidokuHttpResponse {
            status,
            final_url: req.url.clone(),
            headers: BTreeMap::new(),
            body_base64: BASE64.encode(body.as_bytes()),
        })
    }
}

fn build_aix_zip(source_json: &str, wasm_bytes: &[u8]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        zip.start_file("Payload/source.json", opts).unwrap();
        zip.write_all(source_json.as_bytes()).unwrap();
        zip.start_file("Payload/main.wasm", opts).unwrap();
        zip.write_all(wasm_bytes).unwrap();
        zip.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn parse_aidoku_source_list_resolves_relative_urls_and_isolates_nsfw() {
    let json = r#"{
        "name": "Community Aidoku Sources",
        "sources": [
            {
                "id": "en.demo",
                "name": "Demo Comics",
                "version": 3,
                "iconURL": "icons/en.demo-v3.png",
                "downloadURL": "sources/en.demo-v3.aix",
                "languages": ["en"],
                "contentRating": 0,
                "baseURL": "https://demo.example.org"
            },
            {
                "id": "en.adult",
                "name": "Adult Only",
                "version": 1,
                "iconURL": "icons/en.adult-v1.png",
                "downloadURL": "sources/en.adult-v1.aix",
                "languages": ["en"],
                "contentRating": 2,
                "baseURL": "https://adult.example.org"
            }
        ]
    }"#;
    let url = "https://aidoku-repo.example.org/index.min.json";

    let sfw = parse_aidoku_source_list(json, url, false).unwrap();
    assert_eq!(sfw.name, "Community Aidoku Sources");
    assert_eq!(sfw.sources.len(), 1);
    assert_eq!(sfw.sources[0].id, "en.demo");
    assert_eq!(
        sfw.sources[0].download_url,
        "https://aidoku-repo.example.org/sources/en.demo-v3.aix"
    );
    assert_eq!(
        sfw.sources[0].icon_url,
        "https://aidoku-repo.example.org/icons/en.demo-v3.png"
    );

    let all = parse_aidoku_source_list(json, url, true).unwrap();
    assert_eq!(all.sources.len(), 2);
    assert!(all.sources[1].is_nsfw);
}

#[test]
fn aidoku_runtime_executes_search_update_and_pages_with_net_and_html_imports() {
    // Build postcard-encoded WireMangaPageResult, WireManga, and Vec<WirePage>
    let search_res = WireMangaPageResult {
        entries: vec![WireManga {
            key: "solo-1".into(),
            title: "Solo Aidoku".into(),
            cover: Some("https://cdn.example.org/cover.webp".into()),
            authors: Some(vec!["Chugong".into()]),
            tags: Some(vec!["Fantasy".into(), "Aksi".into()]),
            url: Some("https://reader.example.org/series/solo-1".into()),
            ..Default::default()
        }],
        has_next_page: true,
    };
    let mut search_buf = vec![0u8; 8];
    search_buf.extend_from_slice(&postcard::to_allocvec(&search_res).unwrap());
    let s_len = (search_buf.len() as i32).to_le_bytes();
    search_buf[0..4].copy_from_slice(&s_len);
    search_buf[4..8].copy_from_slice(&s_len);

    let update_res = WireManga {
        key: "solo-1".into(),
        title: "Solo Aidoku".into(),
        description: Some("Test synopsis".into()),
        status: WireMangaStatus::Ongoing,
        chapters: Some(vec![WireChapter {
            key: "ch-12-5".into(),
            title: Some("Extra".into()),
            chapter_number: Some(12.5),
            scanlators: Some(vec!["IDScan".into()]),
            url: Some("https://reader.example.org/read/ch-12-5".into()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let mut update_buf = vec![0u8; 8];
    update_buf.extend_from_slice(&postcard::to_allocvec(&update_res).unwrap());
    let u_len = (update_buf.len() as i32).to_le_bytes();
    update_buf[0..4].copy_from_slice(&u_len);
    update_buf[4..8].copy_from_slice(&u_len);

    let pages_res = vec![WirePage {
        content: WirePageContent::Url("https://cdn.example.org/p1.webp".into(), None),
        thumbnail: None,
        has_description: false,
        description: None,
    }];
    let mut pages_buf = vec![0u8; 8];
    pages_buf.extend_from_slice(&postcard::to_allocvec(&pages_res).unwrap());
    let p_len = (pages_buf.len() as i32).to_le_bytes();
    pages_buf[0..4].copy_from_slice(&p_len);
    pages_buf[4..8].copy_from_slice(&p_len);

    fn wat_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("\\{:02x}", b)).collect()
    }

    let target_url = "https://reader.example.org/search";
    let wat_src = format!(
        r#"(module
            (import "net" "init" (func $net_init (param i32) (result i32)))
            (import "net" "set_url" (func $net_set_url (param i32 i32 i32) (result i32)))
            (import "net" "send" (func $net_send (param i32) (result i32)))
            (import "net" "html" (func $net_html (param i32) (result i32)))
            (import "html" "select_first" (func $html_sel (param i32 i32 i32) (result i32)))
            (import "std" "destroy" (func $std_destroy (param i32)))
            (memory (export "memory") 2)
            (data (i32.const 1024) "{url_hex}")
            (data (i32.const 1200) "h1.ok")
            (data (i32.const 2048) "{search_hex}")
            (data (i32.const 4096) "{update_hex}")
            (data (i32.const 6144) "{pages_hex}")
            (func (export "start"))
            (func (export "free_result") (param i32))
            (func (export "get_search_manga_list") (param i32 i32 i32) (result i32)
                (local $req i32)
                (local $doc i32)
                (local $el i32)
                (local.set $req (call $net_init (i32.const 0)))
                (drop (call $net_set_url (local.get $req) (i32.const 1024) (i32.const {url_len})))
                (if (i32.ne (call $net_send (local.get $req)) (i32.const 0))
                    (then (return (i32.const -10))))
                (local.set $doc (call $net_html (local.get $req)))
                (local.set $el (call $html_sel (local.get $doc) (i32.const 1200) (i32.const 5)))
                (if (i32.lt_s (local.get $el) (i32.const 0))
                    (then (return (i32.const -5))))
                (call $std_destroy (local.get $el))
                (call $std_destroy (local.get $doc))
                (call $std_destroy (local.get $req))
                (i32.const 2048)
            )
            (func (export "get_manga_update") (param i32 i32 i32) (result i32)
                (i32.const 4096)
            )
            (func (export "get_page_list") (param i32 i32) (result i32)
                (i32.const 6144)
            )
        )"#,
        url_hex = wat_hex(target_url.as_bytes()),
        url_len = target_url.len(),
        search_hex = wat_hex(&search_buf),
        update_hex = wat_hex(&update_buf),
        pages_hex = wat_hex(&pages_buf),
    );

    let wasm = wat::parse_str(&wat_src).unwrap();
    let source_json = r#"{"info":{"id":"en.solo","name":"Solo Aidoku","version":1,"url":"https://reader.example.org","contentRating":0,"languages":["en"]}}"#;
    let aix = build_aix_zip(source_json, &wasm);

    let info = inspect_aidoku_aix(&aix).unwrap();
    assert_eq!(info.id, "en.solo");
    assert!(!info.is_nsfw);

    let mut responses = HashMap::new();
    responses.insert(
        target_url.to_string(),
        (
            200,
            "<html><body><h1 class=\"ok\">Hello Aidoku</h1></body></html>".into(),
        ),
    );
    let mock_http = MockHttp { responses };

    let page = aidoku_search(&aix, Some("solo"), 1, None, false, None, &mock_http).unwrap();
    assert!(page.has_next_page);
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].title, "Solo Aidoku");
    assert_eq!(page.items[0].canonical_tags, vec!["fantasy", "action"]);

    let upd = aidoku_manga_update(&aix, "solo-1", true, true, false, None, &mock_http).unwrap();
    assert_eq!(upd.manga.description.as_deref(), Some("Test synopsis"));
    assert_eq!(upd.chapters.len(), 1);
    assert_eq!(upd.chapters[0].chapter_number, Some(12.5));
    assert_eq!(upd.chapters[0].scanlator.as_deref(), Some("IDScan"));

    let pages = aidoku_page_list(&aix, "solo-1", "ch-12-5", false, None, &mock_http).unwrap();
    assert_eq!(
        pages.pages.page_urls,
        vec!["https://cdn.example.org/p1.webp"]
    );
}

#[test]
fn aidoku_caps_error_length_to_prevent_oom() {
    // Guest returns ptr=1024 where i32[0] = -1 (error), i32[1] = 0, i32[2] = i32::MAX (~2 GiB).
    let wat_src = r#"(module
        (memory (export "memory") 2)
        (data (i32.const 1024) "\ff\ff\ff\ff\00\00\00\00\ff\ff\ff\7f")
        (func (export "start"))
        (func (export "free_result") (param i32))
        (func (export "get_search_manga_list") (param i32 i32 i32) (result i32)
            (i32.const 1024)
        )
    )"#;
    let wasm = wat::parse_str(wat_src).unwrap();
    let source_json = r#"{"info":{"id":"en.oom","name":"OOM Test","version":1,"url":"https://oom.example.org","contentRating":0,"languages":["en"]}}"#;
    let aix = build_aix_zip(source_json, &wasm);
    let mock_http = MockHttp {
        responses: HashMap::new(),
    };
    let err = aidoku_search(&aix, Some("x"), 1, None, false, None, &mock_http).unwrap_err();
    assert!(matches!(err, SourceError::Runtime(_)));
}

#[test]
fn aidoku_rejects_mutating_http_methods_crlf_headers_and_ssrf() {
    // Verifies net::init rejects PUT(2)/DELETE(4), net::set_header rejects CRLF, and net::send blocks SSRF.
    let wat_src = r#"(module
        (import "net" "init" (func $net_init (param i32) (result i32)))
        (import "net" "set_url" (func $net_set_url (param i32 i32 i32) (result i32)))
        (import "net" "set_header" (func $net_set_header (param i32 i32 i32 i32 i32) (result i32)))
        (import "net" "send" (func $net_send (param i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 64) "https://127.0.0.1/admin")
        (data (i32.const 128) "X-Test")
        (data (i32.const 160) "bad\0d\0aInjected: 1")
        (func (export "start"))
        (func (export "free_result") (param i32))
        (func (export "get_search_manga_list") (param i32 i32 i32) (result i32)
            (local $req i32)
            ;; PUT (2) and DELETE (4) must return -3
            (if (i32.ne (call $net_init (i32.const 2)) (i32.const -3))
                (then (return (i32.const -101))))
            (if (i32.ne (call $net_init (i32.const 4)) (i32.const -3))
                (then (return (i32.const -102))))
            ;; GET (0) succeeds
            (local.set $req (call $net_init (i32.const 0)))
            ;; CRLF header must return -4
            (if (i32.ne (call $net_set_header (local.get $req) (i32.const 128) (i32.const 6) (i32.const 160) (i32.const 17)) (i32.const -4))
                (then (return (i32.const -103))))
            ;; Loopback URL send must return -4 (SSRF blocked)
            (drop (call $net_set_url (local.get $req) (i32.const 64) (i32.const 23)))
            (if (i32.ne (call $net_send (local.get $req)) (i32.const -4))
                (then (return (i32.const -104))))
            (i32.const -77)
        )
    )"#;
    let wasm = wat::parse_str(wat_src).unwrap();
    let source_json = r#"{"info":{"id":"en.sec","name":"Sec Test","version":1,"url":"https://sec.example.org","contentRating":0,"languages":["en"]}}"#;
    let aix = build_aix_zip(source_json, &wasm);
    let mock_http = MockHttp {
        responses: HashMap::new(),
    };
    let err = aidoku_search(&aix, Some("x"), 1, None, false, None, &mock_http).unwrap_err();
    // -77 proves all 4 negative security assertions inside the guest passed.
    assert!(
        matches!(err, SourceError::Runtime(ref m) if m.contains("-77")),
        "expected sentinel -77, got {err:?}"
    );
}

#[test]
fn aidoku_module_cache_reuses_compiled_aix() {
    let wat_src = r#"(module
        (memory (export "memory") 1)
        (func (export "start"))
    )"#;
    let wasm = wat::parse_str(wat_src).unwrap();
    let source_json = r#"{"info":{"id":"en.cache","name":"Cache Test","version":1,"url":"https://cache.example.org","contentRating":0,"languages":["en"]}}"#;
    let aix = build_aix_zip(source_json, &wasm);

    let (_, first) = super::aix::load_or_compile_aix(&aix).unwrap();
    let (_, second) = super::aix::load_or_compile_aix(&aix).unwrap();
    assert!(std::sync::Arc::ptr_eq(&first, &second));
}
