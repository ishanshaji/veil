# VEIL implementation checklist

Development snapshot 0.1.0. An unchecked item is required before calling its milestone complete.

## 1 · Foundation
- [x] Rust workspace, Tauri 2, React, TypeScript, Vite, native dialogs, drop events, session clearing, recursive scans, duplicate hashes, scan progress and cancellation, Linux CI definition
- [x] Configurable limits (CLI options and desktop settings), streamed text hashing and detection, incremental rescans, typed job errors, persistent preferences
- [ ] Hosted CI result, streaming for images, PDF, ZIP and export (these still read whole files)

## 2 · Detection
- [x] Shared CLI and desktop rules, masked evidence, eight policy profiles, metadata tag presence
- [x] Aadhaar, PAN, payment card and IBAN checks, contextual assignments, optional Gitleaks, per-file sorting and filtered selection
- [ ] Broader regional and credential coverage, custom exclusions and profiles, cross-file findings table, metadata comparison

## 3 · Visual privacy
- [x] Native Linux screenshot → English OCR → highlighted synthetic email → selection → verified PNG copy. Manual boxes, compare, zoom, undo and redo implemented
- [ ] Region resizing, low-confidence coverage visualization, selective metadata edits, language picker and accessibility review

## 4 · Correlation
- [x] Exact identifier index, connected components, evidence lists, Cytoscape map, filters and projected removals
- [ ] Incremental graph updates, separate contextual layer, navigation to specific spans, independently rescanned batch comparison

## 5 · Documents
- [x] Poppler PDF text extraction, bounded ZIP recursion, Office XML text, partial coverage disclosure
- [ ] PDFium, page overlays and flattening, hidden document structures and attachments, complete archive tree

## 6 · Verification and reporting
- [x] Approved copy export, change detection, temporary files, no overwrite, text and pixel verification, basic CSV/JSON structural checks, anonymous JSON/HTML/PDF
- [ ] Full structured value parsing, export cancellation, detailed per-finding verification transitions and newly introduced findings

## 7 · Quality
- [x] Local Rust tests, Vitest, Playwright, native Linux screenshot smoke test, threat model, 5,000-file synthetic development benchmark
- [ ] Independent evaluation, coverage targets, parser sandboxing, network monitoring across processes, stress and fault injection, accessibility audit

## 8 · Release
- [x] Setup and limitation docs, synthetic mini demo in tests/fixtures, real Linux screenshots
- [x] Linux dependency license review ([third-party licenses](docs/THIRD_PARTY_LICENSES.md)), Linux `.deb`, AppImage and CLI release builds with checksums and build provenance
- [ ] Complete demo corpus, dependency audits, shipped license notices, Windows and macOS license review, helper bundling, signing, Windows and macOS installers and validation on target OSes
