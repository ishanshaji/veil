# Third-party licenses

VEIL is licensed under Apache-2.0. This review covers the dependencies built into the CLI and desktop binaries and the files bundled into the desktop frontend. It was done on 2026-12-28 against `Cargo.lock` and `apps/desktop/package-lock.json` at that date. Rerun it whenever dependencies change.

## Result
Every dependency compiled into the binaries uses a permissive license or MPL-2.0. None uses GPL, LGPL or AGPL. Distributing VEIL binaries requires shipping the license texts and notices listed below. No dependency requires VEIL's own source to change license.

## Rust crates
There are 279 crates in the normal dependency graph of `veil`, `veil-core` and `veil-desktop` for x86-64 Linux. Dev-only crates (proptest, regex-syntax) and build-only crates are excluded.

| License | Crates |
|---|---:|
| MIT or Apache-2.0 (any spelling or order) | 157 |
| MIT | 67 |
| Unicode-3.0 | 18 |
| MPL-2.0 | 5 |
| Unlicense or MIT | 8 |
| Apache-2.0 | 4 |
| Other permissive (Zlib, BSD-3-Clause, ISC, BSL-1.0, 0BSD, CC0 options) | 20 |

The MPL-2.0 crates are `cssparser`, `cssparser-macros`, `dtoa-short`, `selectors` and `option-ext`. They come in through Tauri. MPL-2.0 applies per file: binaries can be distributed if the source of those files stays available. VEIL uses them unmodified from crates.io, so linking to their published source is enough.

The Apache-2.0-only crates are `stdnum-rs`, `tao`, `zopfli` and `borsh-derive`. Their NOTICE files, if present, must be shipped with binaries.

To reproduce the count:

```sh
cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu
```

Then walk the `resolve` graph from the workspace members, following only normal (non-dev, non-build) dependencies, and group by the `license` field.

## Frontend bundle
These packages are compiled into `apps/desktop/dist` and embedded in the desktop binary.

| Package | Version | License |
|---|---|---|
| react, react-dom, scheduler | 19.3.1, 19.3.1, 0.28.0 | MIT |
| cytoscape | 3.35.1 | MIT |
| lucide-react | 1.96.0 | ISC |
| @tauri-apps/api | 2.13.0 | Apache-2.0 or MIT |
| @fontsource/inter (Inter font) | 5.3.2 | OFL-1.1 |
| @fontsource/jetbrains-mono (JetBrains Mono font) | 5.3.1 | OFL-1.1 |

OFL-1.1 allows bundling the fonts with any software. The font files must not be sold on their own, and the OFL text must ship with them.

Build tools (Vite, TypeScript, Vitest, Playwright, Prettier) are not part of the bundle.

## External programs
VEIL runs these as separate processes. They are not linked or bundled, and the user installs them from their own package manager.

| Program | License | If bundled in a future installer |
|---|---|---|
| Tesseract | Apache-2.0 | Ship license and NOTICE |
| ExifTool | Perl terms (Artistic or GPL) | Ship license, offer source |
| Poppler (`pdftotext`) | GPL-2.0 or GPL-3.0 | GPL obligations apply to the bundled copy, including offering its source |
| Gitleaks (optional) | MIT | Ship license |

Running a GPL program as a separate process does not change VEIL's license. Bundling Poppler in an installer would still require meeting the GPL for that copy. "Helper bundling" in [PROGRESS.md](../PROGRESS.md) remains open for this reason.

## Still open before release builds
- Collect the license texts and NOTICE files into a file shipped with each binary (for example with `cargo about`).
- Repeat this review for Windows and macOS targets, whose dependency graphs differ.
