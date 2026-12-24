# Development
Use the existing checkout. Follow the root README for prerequisites. From apps/desktop run npm ci and npm run build. From the root use cargo run --locked -p veil-desktop. The Tauri build embeds dist. Rebuild it after frontend edits. Use cargo run --locked -p veil -- scan tests/fixtures for the CLI. For an offline rebuild after installation keep Cargo and npm caches and use cargo --offline and npm ci --offline.

No signed release artifacts are provided. Windows requires WebView2 and Authenticode signing for distribution. macOS distribution requires appropriate Developer ID signing and notarization. Validate native helper availability and licensing for each platform before packaging.
