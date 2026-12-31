# VEIL
**Know what you're sharing.** Inspect local files for personal information, hidden metadata and potential credentials. Review repeated identifiers across files and create checked copies.

> [!WARNING]
> **Status: early development (0.1.0). Not ready for real data.**
> - Releases are unsigned development builds for Linux x86-64 only. Nothing else has been tested.
> - A scan with no findings does not mean a file is safe to share. Detection is incomplete, and PDF, Office and ZIP support is read-only and partial.
> - Parsers run without a sandbox. Do not open untrusted files.
> - Test with the synthetic files in `tests/fixtures`. Check any exported copy yourself before sharing it.
>
> See [limitations](docs/LIMITATIONS.md) and [open milestones](PROGRESS.md).

VEIL is licensed under Apache-2.0. The Linux desktop and CLI share one Rust engine.

![VEIL reviewing a synthetic email in a screenshot](docs/review.png)
![VEIL showing the covered email and verification receipt](docs/verified.png)

## Install on Linux
Download from [Releases](https://github.com/ishanshaji/veil/releases). Check the files against `SHA256SUMS`, or verify the build provenance with `gh attestation verify <file> --repo ishanshaji/veil`.

```sh
sudo apt install ./VEIL_0.1.0_amd64.deb   # desktop app; pulls in Tesseract, ExifTool and Poppler
tar -xzf veil-0.1.0-linux-x86_64.tar.gz  # CLI
```

The AppImage runs on other distributions. Install Tesseract with English data, ExifTool and Poppler (`pdftotext`) yourself.

## Build on Linux
Install stable Rust, Node 24 and the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/). On Debian 13 with a compiler and pkg-config installed, add the following packages. Tesseract, ExifTool and Poppler are separate system programs. Install them from trusted packages before going offline.

```sh
sudo apt-get install libwebkit2gtk-4.1-dev tesseract-ocr tesseract-ocr-eng libimage-exiftool-perl poppler-utils
(cd apps/desktop && npm ci && npm run build)
cargo build --locked --workspace
target/debug/veil doctor
target/debug/veil-desktop
```

Run the desktop binary in a graphical session. The frontend is embedded at compile time. Rebuild after UI changes. Vite alone has no filesystem bridge. No account, remote inference or update service is required. Builds fetch dependencies unless cached.

## Try the workflow
1. Choose **tests/fixtures/synthetic.png** in the desktop application. It contains a fictional email. Click the highlighted region or its checkbox. Drag over additional pixels if needed.
2. Compare with Original, return to Preview, then choose Export copy and approve a destination folder. Review the receipt and inspect the new PNG. Selections reset when switching files.
3. Scan **tests/fixtures** as a folder. Open Exposure map to explore the shared email. Click file nodes or use the evidence table. Project removals estimates how selected findings in the current file affect links.
4. Try **tests/fixtures/card.png** to review a synthetic payment card. In text files, sort findings by priority or filter and select a group.
5. Export an anonymous report. Reports describe original findings. They can disclose counts, structure and relationships.

```sh
target/debug/veil policies list
target/debug/veil scan tests/fixtures/demo --policy public
target/debug/veil scan tests/fixtures --format json --output review.json
mkdir -p copies
target/debug/veil sanitize tests/fixtures/synthetic.png --output copies
```

Exit 4 is expected for partial coverage, including images. See [CLI](docs/CLI_REFERENCE.md).

## How it works
```text
Tauri + React ─┐
               ├─ Rust session → bounded reads → extraction → rules
CLI ───────────┘                      ↓
                      identifier index → sharing policy → review
                                      ↓
                       approved changes → temporary copy
                                      ↓
                          reopen + verify → publish
```

The [detectors](docs/DETECTION_ENGINE.md) include checksum checks for Aadhaar, payment cards and IBANs, contextual assignments and optional local Gitleaks. They validate IP syntax and classify confidence separately from sharing priority. The index groups exact high-confidence values. A shared identifier does not establish a shared identity.

PNG, JPEG and WebP support OCR and PNG export. Plain UTF-8 text supports replacement. CSV and JSON support limited raw-text matches with structural checks. PDF text, Office XML and ZIP inspection are partial and read-only. See [coverage](docs/SUPPORTED_FORMATS.md), [threat model](docs/THREAT_MODEL.md) and [open milestones](PROGRESS.md).

## Validation and contributions
Run `cargo test --workspace --locked` after the frontend build and `npm test` in apps/desktop. [Testing](docs/TESTING.md) includes browser checks. In three development runs of a debug build, 5,000 synthetic text files took a median of 1.352 seconds. This development corpus repeats ten known templates. See [measurements](docs/BENCHMARKS.md) for the methodology.

See [contributing](CONTRIBUTING.md), [security reporting](SECURITY.md) and the [Apache license](LICENSE). Thanks to the Tauri, React, Vite, TypeScript, Lucide, Cytoscape, Rust image, stdnum-rs, Gitleaks, regex, ZIP, quick-xml, Tesseract, ExifTool and Poppler projects. Inter and JetBrains Mono come from Fontsource. See [third-party licenses](docs/THIRD_PARTY_LICENSES.md) for the dependency license review.
