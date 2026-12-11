//! Native Desktop CLI (`msync`) for Linux, macOS, and Windows:
//! - `msync compact <downloads-dir> [--delete-source]` — crash-safe atomic compaction of Mihon
//!   loose chapter folders into `.cbz` archives with `ComicInfo.xml` + `msync.json`.
//! - `msync migrate import <backup.tachibk> [--out works.json]` — import `.tachibk` to CanonicalWork JSON.
//! - `msync migrate export <works.json> --out <out.tachibk>` — export works JSON to `.tachibk`.
//! - `msync e2e encrypt <in> --passphrase <secret> --out <out.mse2>` — encrypt file in cross-platform MSE2 format.
//! - `msync e2e decrypt <in.mse2> --passphrase <secret> --out <out>` — decrypt MSE2 file.
//! - `msync tag <raw-tag>` / `msync chapter <name>` — normalize EN/ID/romaji tags & chapter numbers.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use flate2::write::GzEncoder;
use flate2::Compression;
use msync_canon::{
    AnchorCatalogBuilder, AnchorCatalogEntry, AnchorCatalogSnapshot, CanonicalWork,
    ChapterNumberNormalizer, TagNormalizer,
};
use msync_migrate::{
    compact_loose_folder_to_cbz, decode_tachibk, export_works_to_tachibk, import_tachibk,
    scan_and_pair_downloads_dir, ChapterArchiveMeta, ExportWorkInput,
};
use msync_profile::{decrypt_sync_payload_mse2, encrypt_sync_payload_mse2, NsfwPolicy};
use msync_sources::{
    sha256_hex, sign_repo_index, verify_signed_repo_index, PluginBundle, PluginRepoIndex,
    SignedPluginRepoIndex, SourcePluginManifest, WasmSandboxPluginConfig, DEFAULT_WASM_MAX_FUEL,
    DEFAULT_WASM_MAX_MEMORY_PAGES,
};
use rand::RngCore;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const IMAGE_EXTS: &[&str] = &["jpg", "jpeg", "png", "webp", "gif", "avif", "bmp"];

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_image_file(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| IMAGE_EXTS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Discovers leaf directories containing loose chapter images under `root` (e.g., Mihon downloads
/// laid out as `<Source>/<Manga>/<Chapter>/001.jpg...`) and compacts each into `<Chapter>.cbz`.
pub fn compact_downloads_tree(
    root: &Path,
    delete_source: bool,
) -> Result<Vec<(PathBuf, usize)>, String> {
    let mut chapter_dirs = Vec::new();
    collect_loose_chapter_dirs(root, &mut chapter_dirs)?;
    chapter_dirs.sort();

    let mut results = Vec::new();
    for dir in chapter_dirs {
        let chapter_title = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Chapter")
            .to_string();
        let series_title = dir
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.to_string());
        let parsed_ch = ChapterNumberNormalizer::parse(&chapter_title, None);

        let mut target_cbz = dir.clone();
        let cbz_name = format!("{chapter_title}.cbz");
        target_cbz.set_file_name(cbz_name);
        if target_cbz.exists() {
            continue;
        }

        let meta = ChapterArchiveMeta {
            work_id: None,
            series_title,
            chapter_title: Some(chapter_title),
            chapter_number: parsed_ch.number,
            source_id: None,
            chapter_url: None,
            canonical_tags: Vec::new(),
        };

        let compacted = compact_loose_folder_to_cbz(&dir, &target_cbz, Some(&meta), delete_source)
            .map_err(|e| format!("Failed to compact {}: {e}", dir.display()))?;
        results.push((compacted.cbz_path, compacted.page_count));
    }
    Ok(results)
}

fn collect_loose_chapter_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    let mut has_images = false;
    let mut subdirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            subdirs.push(path);
        } else if is_image_file(&path) {
            has_images = true;
        }
    }
    if has_images {
        out.push(dir.to_path_buf());
    }
    for sub in subdirs {
        collect_loose_chapter_dirs(&sub, out)?;
    }
    Ok(())
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn print_usage() {
    eprintln!(
        "MSync Desktop CLI v{}\n\
         Usage:\n  \
           msync compact <downloads-dir> [--delete-source]\n  \
           msync pair <downloads-dir> --works <works.json> [--out <paired.json>]\n  \
           msync migrate import <backup.tachibk> [--out <works.json>]\n  \
           msync migrate export <works.json> --out <backup.tachibk>\n  \
           msync catalog enrich <works.json> --catalog <snapshot.json> [--out <enriched.json>]\n  \
           msync e2e encrypt <input> --passphrase <secret> --out <output.mse2>\n  \
           msync e2e decrypt <input.mse2> --passphrase <secret> --out <output>\n  \
           msync plugin keygen\n  \
           msync plugin hash <bundle.msync-src.json>\n  \
           msync plugin sign-repo <unsigned-index.json> --seed-hex <64-hex> --out <index.json>\n  \
           msync plugin verify-repo <index.json> --allowed-host <host> [--key-hex <64-hex>] [--allow-nsfw]\n  \
           msync tag <raw-tag>\n  \
           msync chapter <chapter-name>",
        env!("CARGO_PKG_VERSION")
    );
}

fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        print_usage();
        return Err("Missing command".into());
    }
    match args[0].as_str() {
        "compact" => {
            let dir = args.get(1).ok_or_else(|| {
                "Usage: msync compact <downloads-dir> [--delete-source]".to_string()
            })?;
            let delete_source = args.iter().any(|a| a == "--delete-source");
            let compacted = compact_downloads_tree(Path::new(dir), delete_source)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "compactedChapters": compacted.len(),
                    "deletedSourceFolders": delete_source,
                    "archives": compacted.iter().map(|(p, n)| serde_json::json!({
                        "path": p.display().to_string(),
                        "pages": n,
                    })).collect::<Vec<_>>(),
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "pair" => {
            let dir = args.get(1).ok_or_else(|| {
                "Usage: msync pair <downloads-dir> --works <works.json> [--out <paired.json>]"
                    .to_string()
            })?;
            let works_path = flag_value(args, "--works")
                .ok_or_else(|| "Missing --works <works.json>".to_string())?;
            let works_raw = fs::read_to_string(&works_path)
                .map_err(|e| format!("Failed reading {works_path}: {e}"))?;
            let parsed_works: serde_json::Value =
                serde_json::from_str(&works_raw).map_err(|e| format!("Invalid works JSON: {e}"))?;
            let works: Vec<CanonicalWork> = if let Some(arr) = parsed_works.get("works") {
                serde_json::from_value(arr.clone())
                    .map_err(|e| format!("Invalid works field: {e}"))?
            } else {
                serde_json::from_value(parsed_works)
                    .map_err(|e| format!("Invalid works array: {e}"))?
            };
            let paired =
                scan_and_pair_downloads_dir(Path::new(dir), &works).map_err(|e| e.to_string())?;
            let pretty = serde_json::to_string_pretty(&paired).map_err(|e| e.to_string())?;
            if let Some(out_path) = flag_value(args, "--out") {
                fs::write(&out_path, &pretty)
                    .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                println!("Paired {} download(s) -> {out_path}", paired.len());
            } else {
                println!("{pretty}");
            }
            Ok(())
        }
        "migrate" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "import" => {
                    let input = args.get(2).ok_or_else(|| {
                        "Usage: msync migrate import <backup.tachibk> [--out <works.json>]"
                            .to_string()
                    })?;
                    let raw =
                        fs::read(input).map_err(|e| format!("Failed reading {input}: {e}"))?;
                    let backup = decode_tachibk(&raw).map_err(|e| e.to_string())?;
                    let imported = import_tachibk(&backup, "msync-cli", now_ms());
                    let summary = serde_json::json!({
                        "importedMangaCount": imported.imported_manga_count,
                        "importedCategoryCount": imported.imported_category_count,
                        "importedChapterProgressCount": imported.imported_chapter_progress_count,
                        "importedHistoryCount": imported.imported_history_count,
                        "works": imported.works,
                    });
                    let pretty =
                        serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
                    if let Some(out_path) = flag_value(args, "--out") {
                        fs::write(&out_path, &pretty)
                            .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                        println!(
                            "Wrote {} canonical works to {out_path}",
                            imported.works.len()
                        );
                    } else {
                        println!("{pretty}");
                    }
                    Ok(())
                }
                "export" => {
                    let input = args.get(2).ok_or_else(|| {
                        "Usage: msync migrate export <works.json> --out <out.tachibk>".to_string()
                    })?;
                    let out_path = flag_value(args, "--out")
                        .ok_or_else(|| "Missing --out <out.tachibk>".to_string())?;
                    let text = fs::read_to_string(input)
                        .map_err(|e| format!("Failed reading {input}: {e}"))?;
                    let works: Vec<ExportWorkInput> = serde_json::from_str(&text)
                        .map_err(|e| format!("Invalid works JSON: {e}"))?;
                    let bytes =
                        export_works_to_tachibk(&works, now_ms()).map_err(|e| e.to_string())?;
                    fs::write(&out_path, &bytes)
                        .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                    println!(
                        "Exported {} works to {out_path} ({} bytes)",
                        works.len(),
                        bytes.len()
                    );
                    Ok(())
                }
                _ => Err("Unknown migrate subcommand (expected 'import' or 'export')".into()),
            }
        }
        "e2e" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            let input = args.get(2).ok_or_else(|| {
                "Usage: msync e2e <encrypt|decrypt> <in> --passphrase <secret> --out <out>"
                    .to_string()
            })?;
            let passphrase = flag_value(args, "--passphrase")
                .ok_or_else(|| "Missing --passphrase <secret>".to_string())?;
            let out_path =
                flag_value(args, "--out").ok_or_else(|| "Missing --out <path>".to_string())?;
            let raw = fs::read(input).map_err(|e| format!("Failed reading {input}: {e}"))?;
            let out_bytes = match sub {
                "encrypt" => {
                    encrypt_sync_payload_mse2(&passphrase, &raw).map_err(|e| e.to_string())?
                }
                "decrypt" => {
                    decrypt_sync_payload_mse2(&passphrase, &raw).map_err(|e| e.to_string())?
                }
                _ => return Err("Unknown e2e subcommand (expected 'encrypt' or 'decrypt')".into()),
            };
            fs::write(&out_path, &out_bytes)
                .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
            println!("Wrote {} bytes to {out_path}", out_bytes.len());
            Ok(())
        }
        "tag" => {
            let raw = args
                .get(1)
                .ok_or_else(|| "Usage: msync tag <raw-tag>".to_string())?;
            let out = TagNormalizer::canonicalize(raw);
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "catalog" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "build" => {
                    let out_path = flag_value(args, "--out").ok_or_else(|| {
                        "Usage: msync catalog build <input1.json> [input2.json ...] --out <snapshot.json[.gz]>"
                            .to_string()
                    })?;
                    let mut input_paths = Vec::new();
                    let mut i = 2;
                    while i < args.len() {
                        if args[i] == "--out" {
                            i += 2;
                            continue;
                        }
                        input_paths.push(args[i].clone());
                        i += 1;
                    }
                    if input_paths.is_empty() {
                        return Err("Provide at least one input JSON file for catalog build".into());
                    }
                    let mut raw_entries: Vec<AnchorCatalogEntry> = Vec::new();
                    for path in &input_paths {
                        let text = fs::read_to_string(path)
                            .map_err(|e| format!("Failed reading {path}: {e}"))?;
                        let val: serde_json::Value = serde_json::from_str(&text)
                            .map_err(|e| format!("Invalid JSON in {path}: {e}"))?;
                        let entries: Vec<AnchorCatalogEntry> = if let Some(arr) = val.get("entries")
                        {
                            serde_json::from_value(arr.clone())
                                .map_err(|e| format!("Invalid entries in {path}: {e}"))?
                        } else {
                            serde_json::from_value(val)
                                .map_err(|e| format!("Invalid anchor array in {path}: {e}"))?
                        };
                        raw_entries.extend(entries);
                    }
                    let snap = AnchorCatalogBuilder::build_snapshot(raw_entries, now_ms());
                    let json_bytes = serde_json::to_vec_pretty(&snap).map_err(|e| e.to_string())?;
                    if out_path.ends_with(".gz") {
                        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
                        enc.write_all(&json_bytes).map_err(|e| e.to_string())?;
                        let gz = enc.finish().map_err(|e| e.to_string())?;
                        fs::write(&out_path, &gz)
                            .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                        println!(
                            "Built gzipped catalog snapshot ({} entries, {} bytes) -> {out_path}",
                            snap.entries.len(),
                            gz.len()
                        );
                    } else {
                        fs::write(&out_path, &json_bytes)
                            .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                        println!(
                            "Built catalog snapshot ({} entries, {} bytes) -> {out_path}",
                            snap.entries.len(),
                            json_bytes.len()
                        );
                    }
                    Ok(())
                }
                "enrich" => {
                    let works_path = args.get(2).ok_or_else(|| {
                        "Usage: msync catalog enrich <works.json> --catalog <snapshot.json> [--out <out.json>]"
                            .to_string()
                    })?;
                    let catalog_path = flag_value(args, "--catalog")
                        .ok_or_else(|| "Missing --catalog <snapshot.json>".to_string())?;
                    let works_raw = fs::read_to_string(works_path)
                        .map_err(|e| format!("Failed reading {works_path}: {e}"))?;
                    let catalog_raw = fs::read_to_string(&catalog_path)
                        .map_err(|e| format!("Failed reading {catalog_path}: {e}"))?;

                    // Accepts either a bare CanonicalWork[] array or the `{ "works": [...] }` output of `msync migrate import`.
                    let parsed_works: serde_json::Value = serde_json::from_str(&works_raw)
                        .map_err(|e| format!("Invalid works JSON: {e}"))?;
                    let mut works: Vec<CanonicalWork> = if let Some(arr) = parsed_works.get("works")
                    {
                        serde_json::from_value(arr.clone())
                            .map_err(|e| format!("Invalid works field: {e}"))?
                    } else {
                        serde_json::from_value(parsed_works)
                            .map_err(|e| format!("Invalid works array: {e}"))?
                    };
                    let catalog: AnchorCatalogSnapshot = serde_json::from_str(&catalog_raw)
                        .map_err(|e| format!("Invalid catalog snapshot JSON: {e}"))?;
                    let enriched_count = catalog.enrich_works(&mut works);
                    let out_json = serde_json::to_string_pretty(&serde_json::json!({
                        "enrichedCount": enriched_count,
                        "works": works,
                    }))
                    .map_err(|e| e.to_string())?;
                    if let Some(out_path) = flag_value(args, "--out") {
                        fs::write(&out_path, &out_json)
                            .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                        println!("Enriched {enriched_count} work(s) -> {out_path}");
                    } else {
                        println!("{out_json}");
                    }
                    Ok(())
                }
                _ => Err("Unknown catalog subcommand (expected 'build' or 'enrich')".into()),
            }
        }
        "plugin" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "keygen" => {
                    let mut seed = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut seed);
                    let signing = SigningKey::from_bytes(&seed);
                    let pub_hex = hex::encode(signing.verifying_key().as_bytes());
                    let seed_hex = hex::encode(seed);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "signingKeyHex": pub_hex,
                            "privateSeedHex": seed_hex,
                            "warning": "Store privateSeedHex as a CI secret (MSYNC_REPO_SEED_HEX); publish only signingKeyHex."
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                "hash" => {
                    let path = args.get(2).ok_or_else(|| {
                        "Usage: msync plugin hash <bundle.msync-src.json>".to_string()
                    })?;
                    let raw = fs::read(path).map_err(|e| format!("Failed reading {path}: {e}"))?;
                    let bundle: PluginBundle = serde_json::from_slice(&raw)
                        .map_err(|e| format!("Invalid plugin bundle JSON: {e}"))?;
                    bundle.validate().map_err(|e| e.to_string())?;
                    let digest = sha256_hex(&raw);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "pluginId": bundle.manifest().plugin_id,
                            "version": bundle.manifest().version,
                            "sha256Hex": digest,
                            "bytes": raw.len(),
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                "sign-repo" => {
                    let input = args.get(2).ok_or_else(|| {
                        "Usage: msync plugin sign-repo <unsigned-index.json> [--seed-hex <64-hex>] --out <index.json>"
                            .to_string()
                    })?;
                    let out_path = flag_value(args, "--out")
                        .ok_or_else(|| "Missing --out <index.json>".to_string())?;
                    let seed_hex = flag_value(args, "--seed-hex")
                        .or_else(|| env::var("MSYNC_REPO_SEED_HEX").ok())
                        .ok_or_else(|| {
                            "Provide --seed-hex <64-hex> or set MSYNC_REPO_SEED_HEX".to_string()
                        })?;
                    let seed_vec = hex::decode(seed_hex.trim())
                        .map_err(|e| format!("Invalid seed hex: {e}"))?;
                    let seed: [u8; 32] = seed_vec
                        .try_into()
                        .map_err(|_| "Private seed must be exactly 32 bytes (64 hex chars)".to_string())?;
                    let raw = fs::read_to_string(input)
                        .map_err(|e| format!("Failed reading {input}: {e}"))?;
                    let index: PluginRepoIndex = serde_json::from_str(&raw)
                        .map_err(|e| format!("Invalid PluginRepoIndex JSON: {e}"))?;
                    let signed = sign_repo_index(&index, &seed).map_err(|e| e.to_string())?;
                    let pretty =
                        serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
                    fs::write(&out_path, &pretty)
                        .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                    println!(
                        "Signed repo '{}' ({} plugin(s)) -> {out_path}",
                        index.repo_id,
                        index.plugins.len()
                    );
                    Ok(())
                }
                "verify-repo" => {
                    let input = args.get(2).ok_or_else(|| {
                        "Usage: msync plugin verify-repo <index.json> --allowed-host <host> [--key-hex <64-hex>] [--allow-nsfw]"
                            .to_string()
                    })?;
                    let allowed_host = flag_value(args, "--allowed-host")
                        .ok_or_else(|| "Missing --allowed-host <host>".to_string())?;
                    let key_hex = flag_value(args, "--key-hex");
                    let allow_nsfw = args.iter().any(|a| a == "--allow-nsfw");
                    let raw = fs::read_to_string(input)
                        .map_err(|e| format!("Failed reading {input}: {e}"))?;
                    let signed: SignedPluginRepoIndex = serde_json::from_str(&raw)
                        .map_err(|e| format!("Invalid SignedPluginRepoIndex JSON: {e}"))?;
                    let policy = if allow_nsfw {
                        NsfwPolicy::Allow
                    } else {
                        NsfwPolicy::Block
                    };
                    let verified = verify_signed_repo_index(
                        &signed,
                        key_hex.as_deref(),
                        &[allowed_host],
                        policy,
                    )
                    .map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verified).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                "pack-wasm" => {
                    let manifest_path = args.get(2).ok_or_else(|| {
                        "Usage: msync plugin pack-wasm <manifest.json> <module.wasm> --out <plugin.msync-src.json>"
                            .to_string()
                    })?;
                    let wasm_path = args.get(3).ok_or_else(|| {
                        "Usage: msync plugin pack-wasm <manifest.json> <module.wasm> --out <plugin.msync-src.json>"
                            .to_string()
                    })?;
                    let out_path = flag_value(args, "--out")
                        .ok_or_else(|| "Missing --out <plugin.msync-src.json>".to_string())?;
                    let manifest_raw = fs::read_to_string(manifest_path)
                        .map_err(|e| format!("Failed reading {manifest_path}: {e}"))?;
                    let manifest: SourcePluginManifest = serde_json::from_str(&manifest_raw)
                        .map_err(|e| format!("Invalid manifest JSON: {e}"))?;
                    let wasm_bytes = fs::read(wasm_path)
                        .map_err(|e| format!("Failed reading {wasm_path}: {e}"))?;
                    let bundle = PluginBundle::WasmSandbox(Box::new(WasmSandboxPluginConfig {
                        manifest,
                        wasm_base64: BASE64.encode(&wasm_bytes),
                        max_fuel: DEFAULT_WASM_MAX_FUEL,
                        max_memory_pages: DEFAULT_WASM_MAX_MEMORY_PAGES,
                        supports_latest: None,
                    }));
                    bundle.validate().map_err(|e| e.to_string())?;
                    let pretty =
                        serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
                    fs::write(&out_path, &pretty)
                        .map_err(|e| format!("Failed writing {out_path}: {e}"))?;
                    let digest = sha256_hex(pretty.as_bytes());
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "pluginId": bundle.manifest().plugin_id,
                            "kind": "wasm_sandbox",
                            "out": out_path,
                            "wasmBytes": wasm_bytes.len(),
                            "sha256Hex": digest,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                _ => Err(
                    "Unknown plugin subcommand (expected 'keygen', 'hash', 'pack-wasm', 'sign-repo', or 'verify-repo')"
                        .into(),
                ),
            }
        }
        "chapter" => {
            let raw = args
                .get(1)
                .ok_or_else(|| "Usage: msync chapter <chapter-name>".to_string())?;
            let out = ChapterNumberNormalizer::parse(raw, None);
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown command: {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use msync_migrate::inspect_cbz_bytes;

    #[test]
    fn compacts_mihon_downloads_tree_into_valid_cbz_with_comicinfo() {
        let tmp = env::temp_dir().join(format!("msync_cli_test_{}", now_ms()));
        let ch_dir = tmp.join("MangaDex").join("Solo Leveling").join("Ch. 12.5");
        fs::create_dir_all(&ch_dir).unwrap();
        fs::write(ch_dir.join("2.jpg"), b"page-two-bytes").unwrap();
        fs::write(ch_dir.join("1.jpg"), b"page-one-bytes").unwrap();

        let compacted = compact_downloads_tree(&tmp, false).unwrap();
        assert_eq!(compacted.len(), 1);
        assert_eq!(compacted[0].1, 2);

        let cbz_bytes = fs::read(&compacted[0].0).unwrap();
        let inspected = inspect_cbz_bytes(&cbz_bytes).unwrap();
        assert_eq!(inspected.pages, vec!["0001.jpg", "0002.jpg"]);
        assert_eq!(
            inspected
                .meta
                .as_ref()
                .and_then(|m| m.series_title.as_deref()),
            Some("Solo Leveling")
        );
        assert_eq!(
            inspected.meta.as_ref().and_then(|m| m.chapter_number),
            Some(12.5)
        );
        assert!(inspected
            .comic_info_xml
            .as_deref()
            .unwrap_or("")
            .contains("<Series>Solo Leveling</Series>"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn plugin_sign_and_verify_repo_round_trip() {
        let tmp = env::temp_dir().join(format!("msync_cli_plugin_{}", now_ms()));
        fs::create_dir_all(&tmp).unwrap();
        let seed = [9u8; 32];
        let seed_hex = hex::encode(seed);
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes());

        let bundle_path = tmp.join("demo.msync-src.json");
        let bundle_json = serde_json::json!({
            "kind": "declarative_json",
            "manifest": {
                "pluginId": "demo-json",
                "name": "Demo JSON",
                "lang": "en",
                "version": "1.0.0",
                "abiVersion": 1,
                "isNsfw": false,
                "allowedHosts": ["api.example.org"],
                "maxRequestsPerMinute": 30
            },
            "searchUrlTemplate": "https://api.example.org/search?q={query}&p={page}",
            "chaptersUrlTemplate": "https://api.example.org/m/{mangaId}/chapters",
            "pagesUrlTemplate": "https://api.example.org/c/{chapterId}/pages"
        });
        let bundle_bytes = serde_json::to_vec(&bundle_json).unwrap();
        fs::write(&bundle_path, &bundle_bytes).unwrap();
        run(&[
            "plugin".into(),
            "hash".into(),
            bundle_path.display().to_string(),
        ])
        .unwrap();

        let unsigned_path = tmp.join("unsigned.json");
        let signed_path = tmp.join("index.json");
        let unsigned = serde_json::json!({
            "schemaVersion": 1,
            "repoId": "test-repo",
            "name": "Test Repo",
            "signingKeyHex": pub_hex,
            "updatedAtMs": 1_700_000_000_000i64,
            "plugins": [{
                "manifest": bundle_json["manifest"],
                "kind": "declarative_json",
                "pluginUrl": "https://repo.example.org/demo.msync-src.json",
                "sha256Hex": sha256_hex(&bundle_bytes)
            }]
        });
        fs::write(
            &unsigned_path,
            serde_json::to_vec_pretty(&unsigned).unwrap(),
        )
        .unwrap();

        run(&[
            "plugin".into(),
            "sign-repo".into(),
            unsigned_path.display().to_string(),
            "--seed-hex".into(),
            seed_hex,
            "--out".into(),
            signed_path.display().to_string(),
        ])
        .unwrap();

        run(&[
            "plugin".into(),
            "verify-repo".into(),
            signed_path.display().to_string(),
            "--allowed-host".into(),
            "repo.example.org".into(),
            "--key-hex".into(),
            pub_hex,
        ])
        .unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }
}
