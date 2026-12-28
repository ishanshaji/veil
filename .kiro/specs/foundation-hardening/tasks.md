# Implementation Plan: Foundation Hardening

## Overview

The plan implements milestone 1 in dependency order. Typed errors come first because every later change returns them. Configurable limits follow, then streaming text scanning, incremental rescans, desktop preferences and commands, and finally the frontend and docs. All code is Rust (`crates/veil-core`, `apps/cli`, `apps/desktop/src-tauri`) and TypeScript/React (`apps/desktop/src`). Every test sub-task is required.

## Tasks

- [x] 1. Typed errors and status (error.rs)
  - [x] 1.1 Add `crates/veil-core/src/error.rs` with `Error`, `Class` and the `Result<T>` alias
    - Define `Class` (Input, Limit, Unsupported, SourceChanged, ExternalTool, Cancelled, Internal) with snake_case serialization
    - Define `Error` with payload variants (`InvalidLimit { field }`, `FileTooLarge { limit }`, `ImageTooLarge { limit }`, `FileLimit { limit }`, `BatchTooLarge { limit }`, `ArchiveDepth { limit }`, `ArchiveExpansion { limit }`) and one unit variant per remaining former literal
    - Implement `code()`, `class()`, `message()`, `Display`, and `Serialize` as `{code, class, message}`
    - Replace the `&'static str` `Result<T>` alias in `lib.rs` and map every former literal in veil-core to an explicit variant; do not add `From<&str>`
    - Split "Cancelled or parser timeout" into `Cancelled` ("Cancelled") and `ParserTimeout` ("Parser timeout"); every cancel-flag check returns `Error::Cancelled`
    - Confirm `grep -E '"[A-Z][^"]*"' crates/veil-core/src` finds no remaining error literal
    - _Requirements: 4.1, 4.2, 4.3, 4.7_

  - [x] 1.2 Add `Status` and `Partial` enums replacing `Entry.status: String`
    - `Status { Inspected, Partial(Partial), Failed(Error) }` and `Partial { Archive, PdfTextLayer, FindingLimit { limit }, RawText, ExtensionMismatch, OcrMetadata, MetadataUnavailable }`
    - Serialize `status` as the legacy status text and add the `outcome` field `{ state, code, class? }`
    - Change `Session.stopped` to `Option<Error>`, serialized as its message
    - Keep reports using the status text
    - _Requirements: 4.9_

  - [x] 1.3 Update the CLI and desktop backend to compile with typed errors
    - In `apps/cli/src/main.rs`, choose exit codes 0–4 from `Class` and `matches!(status, Status::Inspected)` instead of comparing status text
    - In `apps/desktop/src-tauri/src/main.rs`, return `veil_core::Error` from failing commands so Tauri serializes `{code, class, message}`
    - _Requirements: 4.6, 4.8_

  - [x] 1.4 Write property test for error serialization
    - **Property 8: Errors serialize to code, class and message**
    - Generate every `Error` variant with random payloads; assert the JSON has exactly the keys `code`, `class`, `message` matching `code()`, snake-case `class()` and `message()`; assert codes are unique across variants
    - Place in `crates/veil-core/tests/errors.rs` using `proptest` (add as dev dependency), at least 100 cases
    - _Requirements: 4.1, 4.4_

  - [x] 1.5 Write unit tests for messages, status text and cancellation
    - With default limits, each variant's `message()` equals its former literal
    - Each legacy status text is reproduced by `Status` serialization
    - A pre-set cancel flag makes a scan return `Cancelled`
    - _Requirements: 4.2, 4.7, 4.9_

- [x] 2. Configurable limits (limits.rs)
  - [x] 2.1 Add `crates/veil-core/src/limits.rs` and thread `ScanLimits` through the Engine
    - Implement `ScanLimits` with `Default`, `CEILING`, `FIELDS`, `validate()` (first offending field in `FIELDS` order, `Error::InvalidLimit`) and `set(field, value)`
    - Pass `&ScanLimits` to `read`, `decode`, `detect`, `ocr::scan`, `gitleaks`, `documents::archive` and export, replacing the hard-coded constants listed in the design
    - Store the limits on `Session`; `Session::scan` validates them before reading any file
    - Limit errors carry the configured value
    - _Requirements: 1.1, 1.2, 1.3, 1.4_

  - [x] 2.2 Add limit options to the CLI
    - Accept `--max-file-size`, `--max-files`, `--max-batch-size`, `--max-image-pixels` and `--max-findings` on `scan` and `sanitize`, in any order
    - A value that doesn't parse as `u64` prints `Invalid value for --<option>` to stderr and exits 2; an Engine-rejected value prints the `invalid_limit` message and exits 2
    - Update the usage line
    - _Requirements: 1.5, 1.6_

  - [x] 2.3 Write property test for limit validation
    - **Property 1: Limit validation accepts exactly the in-range values**
    - Use an `arb_limits` generator for valid and invalid values; assert `Session::scan` with invalid limits returns the error and creates no entry
    - _Requirements: 1.3_

  - [x] 2.4 Write property test for exceeded limits
    - **Property 2: Exceeded limits are recorded with the configured value**
    - Generate small files in a temp dir with random `max_file_size`, `max_files` and `max_findings`; check `FileTooLarge`, `FileLimit` and `FindingLimit` statuses and the `max_findings + 1` listed findings
    - _Requirements: 1.4_

  - [x] 2.5 Write CLI exit tests and the defaults unit test
    - In `apps/cli/tests/exit.rs`: each limit option is accepted; non-numeric, zero and over-ceiling values exit 2 with a stderr message; `--max-findings 1` on a fixture with several findings exits 4; existing tests pass unchanged
    - Unit test that `ScanLimits::default()` equals the former constants
    - _Requirements: 1.2, 1.5, 1.6, 4.8_

- [x] 3. Checkpoint - Ensure all tests pass
  - Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace --locked`. Ensure all tests pass, ask the user if questions arise.

- [x] 4. Streaming text scanning (stream.rs)
  - [x] 4.1 Bound every detection rule
    - Add explicit repetition bounds to every rule in `detect.rs` as listed in the design (email `{1,64}`/`{1,253}`, `\s{0,16}`, assignment values `{1,4096}`, private key body `[\s\S]{0,16384}?`, IDs `{3,128}`, database URL parts `{1,2048}`)
    - Add the `rule_bounds` test: parse each pattern with `regex_syntax::Parser` and assert `maximum_len()` is `Some(n)` with `n <= MAX_MATCH`
    - _Requirements: 2.3_

  - [x] 4.2 Implement `TextScanner` in `crates/veil-core/src/stream.rs`
    - Define `CHUNK` (1 MiB), `MAX_MATCH` (32 KiB) and `CONTEXT` (64)
    - Implement `push` with UTF-8 carry of up to 3 incomplete bytes, `NotUtf8` for invalid sequences and `ExtensionMismatch` for NUL, `%PDF-` or `PK\x03\x04`
    - Implement known-end handling for trailing whitespace, per-rule resume offsets, the finality rule `s + max_match + 4 <= known_end`, and buffer trimming to `min(resume) - CONTEXT`
    - Implement the position-ordered collector bounded at `max_findings + 1` with `truncated`
    - Make `detect::find` a single `push` plus `finish`, so OCR lines, PDF text and archive members share the same code
    - _Requirements: 2.2, 2.3, 2.4, 2.5, 2.6_

  - [x] 4.3 Stream hashing and text inspection
    - Add `open_checked(path, limits)` and the 8-byte peek in `lib.rs`; route ZIP, PDF and images to full reads with the `max_file_size + 1` guard
    - Stream text files in chunks of at most `CHUNK` through `TextScanner`, the SHA-256 hasher and the optional Gitleaks temp copy; stream-hash unsupported files
    - Change `process::run` to take `&mut dyn Read`; change `gitleaks::extend` to use a `LineIndex` and a segment reader; Gitleaks findings go into the same collector
    - Discard partial findings when a read fails mid-file and record the error; a hash mismatch on segment re-read gives `source_changed`
    - _Requirements: 2.1, 2.2, 2.7_

  - [x] 4.4 Write property test for streamed hashing
    - **Property 3: Streamed hashing equals whole-file hashing**
    - Random bytes and chunk sizes from 1 to `CHUNK`
    - _Requirements: 2.1_

  - [x] 4.5 Write property test for chunked detection
    - **Property 4: Chunked detection equals whole-text detection**
    - Use `arb_text` and `arb_bytes_with_splits` generators; run against production rules with texts of 40–200 KiB (32 cases) and against a 64-byte-bounded test rule set with `max_match = 64` (at least 100 cases)
    - _Requirements: 2.2, 2.3, 2.5, 2.6_

  - [x] 4.6 Write property test for finding offsets
    - **Property 5: Finding offsets locate their values**
    - Assert `text[start..start + value.len()] == value` for every finding
    - _Requirements: 2.4_

  - [x] 4.7 Write edge test for oversized images
    - An image larger than `max_file_size` is rejected with `FileTooLarge` before decoding
    - _Requirements: 2.7_

- [x] 5. Incremental rescans (scan.rs)
  - [x] 5.1 Implement the shared walk loop and `Session::rescan` in `crates/veil-core/src/scan.rs`
    - Add `Fingerprint`, `ScanConfig`, `GitleaksId` and `RescanSummary`
    - Replace `Entry.hash` with `#[serde(skip)] fingerprint`; add `#[serde(skip)]` `roots`, `config` and `policy` to `Session`
    - Implement `walk(roots, config, previous, ...)` keeping walk order, limits, cancellation and progress; reuse an entry only when config, size, mtime and hash match; count reused, reinspected, added and removed
    - After the loop, rebuild duplicates, run `correlate()` and `prioritize(policy)`; `Session::scan` calls `walk` with an empty map
    - Build `GitleaksId` from `VEIL_GITLEAKS` and the executable's metadata
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.10_

  - [x] 5.2 Write property test for rescan equivalence
    - **Property 6: Incremental rescan equals a full scan**
    - Use `arb_fs_ops` (modify, modify with size and mtime restored, delete, add, duplicate) in a `tempfile::tempdir` with text files only; compare serialized sessions and check summary counts
    - _Requirements: 3.2, 3.3, 3.4, 3.5, 3.6, 3.7_

  - [x] 5.3 Write property test for reuse of unchanged files
    - **Property 7: Unchanged files are not re-inspected**
    - Add a test-only inspection counter; assert zero `Entry::inspect` calls and `reinspected == added == removed == 0`
    - _Requirements: 3.2_

  - [x] 5.4 Write example tests for config changes and fingerprint privacy
    - Changing limits or `VEIL_GITLEAKS` between scan and rescan re-inspects every file
    - No `fingerprint` key appears in the serialized `Session`
    - _Requirements: 3.8, 3.10_

  - [x] 5.5 Write property test for error privacy
    - **Property 9: Errors never contain paths or contents**
    - Generate files whose names and contents include a random marker; scan with random limits so limit, encoding and unsupported errors occur; assert no `outcome`, error `message` or `stopped` value contains the marker or the temp folder path
    - _Requirements: 4.5_

- [x] 6. Checkpoint - Ensure all tests pass
  - Run the full Rust suite (`cargo fmt --check`, clippy with `-D warnings`, `cargo test --workspace --locked`). Ensure all tests pass, ask the user if questions arise.

- [ ] 7. Desktop preferences and commands
  - [~] 7.1 Add `apps/desktop/src-tauri/src/prefs.rs`
    - Define `Preferences { version, policy, limits }`
    - Implement `parse(bytes)` with per-field fallback via `ScanLimits::set` and known-policy checks, returning `defaulted`; ignore unknown keys
    - Implement `save` with `NamedTempFile::new_in(dir)`, sync and persist; implement `reset` that treats `NotFound` as success; failures return `Error::PreferencesWrite`
    - Load preferences in `setup` from `app_config_dir()`; `Store` gains `prefs` and `notice`
    - Add `serde` and `tempfile` dependencies and the `proptest` dev dependency
    - _Requirements: 5.1, 5.3, 5.4, 5.5, 5.6, 5.7_

  - [~] 7.2 Add desktop commands
    - `preferences_get` returns `{ preferences, defaulted }`
    - `preferences_set` validates, saves the file, then updates `Store`; on failure leaves `Store` and the old file unchanged
    - `preferences_reset` deletes the file and restores defaults
    - `rescan` returns `{ session, summary }` or `Error::NothingToRescan`; a cancelled rescan replaces the stored session
    - `scan` uses the limits from `prefs` and stores roots; all commands return `Result<_, veil_core::Error>`
    - _Requirements: 1.7, 3.9, 4.6, 5.2_

  - [~] 7.3 Write property test for preferences round trip
    - **Property 10: Preferences round trip**
    - _Requirements: 5.1, 5.3_

  - [~] 7.4 Write property test for per-field fallback
    - **Property 11: Preferences fall back per field**
    - Generate arbitrary JSON values and byte sequences
    - _Requirements: 5.4_

  - [~] 7.5 Write property test for allowed keys
    - **Property 12: Preferences hold only the allowed keys**
    - _Requirements: 5.5_

  - [~] 7.6 Write unit tests for save failure and reset
    - A failed save leaves the old file intact (read-only directory, skipped on Windows)
    - `reset` removes the file
    - _Requirements: 5.6, 5.7_

- [ ] 8. Desktop frontend
  - [~] 8.1 Add `apps/desktop/src/errors.ts` with `messageOf`
    - Return `e.message` for Job_Error objects and `String(e)` otherwise; replace every `say(String(e))` call
    - Add a Vitest test for `messageOf`
    - _Requirements: 4.6_

  - [~] 8.2 Add the settings dialog and preference loading
    - Create `Settings.tsx` with a number input per limit (ceilings from a constant mirroring `ScanLimits::CEILING`), policy select, Save, Restore defaults and Reset preferences; close only when `preferences_set` succeeds and show the returned error otherwise
    - In `main.tsx`, call `preferences_get` on mount, apply the policy and show "Saved settings were invalid. Defaults applied." when `defaulted` is set; save on policy change
    - _Requirements: 1.7, 5.2, 5.3, 5.4, 5.7_

  - [~] 8.3 Add the Rescan action
    - Show a Rescan button after a scan; call `rescan` and report "Rescanned · N reused · N re-inspected · N added · N removed"
    - Add `outcome` to the `Entry` type
    - _Requirements: 3.9_

  - [~] 8.4 Write Playwright tests in `apps/desktop/browser/`
    - Using the existing `__TAURI_INTERNALS__` mock: the settings dialog saves, shows an error and restores defaults; Rescan shows the summary; a Job_Error object shows its message; a defaulted preferences response shows the notice
    - _Requirements: 1.7, 3.9, 4.6, 5.4_

- [ ] 9. Docs and final checkpoint
  - [~] 9.1 Update documentation
    - Document the new options in `docs/CLI_REFERENCE.md`
    - Check off the completed milestone 1 items in `PROGRESS.md`, leaving "hosted CI result" unchecked
    - Add a `CHANGELOG.md` entry
    - _Requirements: 1.5_

  - [~] 9.2 Run full validation and the benchmark
    - Run every step in `.github/workflows/check.yml`: `cargo fmt --check`, clippy with `-D warnings`, `cargo test --workspace --locked`, `npm test` and `npx playwright test`
    - Run the 5,000-file benchmark in `benchmarks/` before and after the change and record the results in `docs/BENCHMARKS.md`
    - Ensure all tests pass, ask the user if questions arise.
    - _Requirements: 2.2, 3.2_

## Notes

- No task is optional; every test sub-task is required.
- Property tests use `proptest` with at least 100 cases (except the large-text case of Property 4, 32 cases) and carry the comment `// Feature: foundation-hardening, Property N: <title>`.
- Property 6 uses only text files so it does not depend on Tesseract, ExifTool or Gitleaks.
- The breakdown splits the requested combined property-test tasks (2.3, 4.4, 5.2, 7.3) into one sub-task per property, as the format requires, so later sub-task numbers shift.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2"] },
    { "id": 2, "tasks": ["1.3"] },
    { "id": 3, "tasks": ["1.4", "1.5"] },
    { "id": 4, "tasks": ["2.1"] },
    { "id": 5, "tasks": ["2.2", "2.3"] },
    { "id": 6, "tasks": ["2.4", "2.5"] },
    { "id": 7, "tasks": ["3"] },
    { "id": 8, "tasks": ["4.1"] },
    { "id": 9, "tasks": ["4.2"] },
    { "id": 10, "tasks": ["4.3"] },
    { "id": 11, "tasks": ["4.4", "4.5", "4.7"] },
    { "id": 12, "tasks": ["4.6"] },
    { "id": 13, "tasks": ["5.1"] },
    { "id": 14, "tasks": ["5.2", "5.4", "5.5"] },
    { "id": 15, "tasks": ["5.3"] },
    { "id": 16, "tasks": ["6"] },
    { "id": 17, "tasks": ["7.1"] },
    { "id": 18, "tasks": ["7.2", "7.3"] },
    { "id": 19, "tasks": ["7.4", "8.1"] },
    { "id": 20, "tasks": ["7.5", "8.2"] },
    { "id": 21, "tasks": ["7.6", "8.3"] },
    { "id": 22, "tasks": ["8.4"] },
    { "id": 23, "tasks": ["9.1"] },
    { "id": 24, "tasks": ["9.2"] }
  ]
}
```
