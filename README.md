# msync-core

Cross-platform pure-Rust core for the **MSync** ecosystem (Android, HarmonyOS 2–4, HarmonyOS NEXT 5+, iOS, Desktop, and Browser).

## Workspace Crates

- **`msync-protocol`**: Wire-compatible v1 Sync protocol (`DeviceHead`, `SyncOperation`, `TombstoneKind`, Gzip JSON codec) with backward-compatible optional `CanonicalWork` metadata fields.
- **`msync-canon`**: Self-owned `CanonicalWork` anchor (`msw_...` ULID), cross-language EN/ID/romaji `TagNormalizer`, canonical property & provenance merging, conservative auto-matching with reversible merge/split, and `ChapterNumberNormalizer`.
- **`msync-engine`**: Deterministic LWW + tombstone conflict merge engine, snapshot compaction, pure-Rust AWS Signature V4 (`S3SigV4Signer`), and WebDAV `PROPFIND` href parsing.
- **`msync-migrate`**: Zero-friction migration from Mihon/Tachiyomi — `.tachibk` (Gzip Protobuf) import/export, zero-copy dual-read support for both loose-image folders and `.cbz` archives (`ComicInfo.xml` + `msync.json`), and crash-safe atomic CBZ compaction.
- **`msync-profile`**: Unlimited $N$-profile registry (`default` + custom/stealth profiles), Argon2id PIN hashing with stealth PIN routing, backward-compatible per-profile sync namespaces (`devices/` vs `profiles/<profileId>/devices/`), and `MSE2` (`AES-256-GCM`) / `XChaCha20-Poly1305` E2E payload encryption.
- **`msync-sources`**: Portable non-APK sandboxed source plugin runtime (v2) — separate BYOR Ed25519-signed repositories (`index.json`), SHA-256 bundle verification, Tier-1 Declarative JSON & Tier-2 Declarative HTML CSS-selector plugins (`scraper`), HTTPS-only / SSRF / `allowedHosts` sandboxing, `NsfwPolicy` enforcement, and Cloudflare `ChallengeRequired` detection (zero bypass).
- **`msync-ffi`**: Coarse-grained cross-platform FFI facade (`cdylib` + `staticlib` C ABI + `include/msync_ffi.h`) for Android, iOS, HarmonyOS NEXT (NAPI), and Desktop.
- **`msync-uniffi`**: Typed UniFFI bindings generator for Android (Kotlin) and iOS (Swift).
- **`msync-wasm`**: `wasm-bindgen` WebAssembly adapter for Browser & Web Worker clients.
- **`msync-cli`**: Desktop CLI (`msync compact`, `pair`, `migrate`, `catalog`, `e2e`, and `plugin keygen|hash|sign-repo|verify-repo` for third-party plugin repo maintainers).

## Local Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check --target wasm32-unknown-unknown -p msync-wasm
```
