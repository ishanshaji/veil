# Design Document: Foundation Hardening

## Overview

This design covers the open items of milestone 1: configurable scan limits, streaming text reads, incremental rescans, typed job errors and persistent desktop preferences. Most of the work is in `crates/veil-core`. The CLI gains limit options and new exit-code logic, and the desktop gains settings, Rescan and a preferences file.

The design keeps three existing guarantees:
- Defaults reproduce today's limits, messages and status text, so existing tests and the UI keep working.
- No new data leaves memory, apart from the preferences file. That file holds only a policy name and numbers.
- Every scan path, including whole-text callers such as OCR lines, PDF text and archive members, goes through the same detection code. That gives the chunked and whole-file results one implementation to agree with.

### Key decisions

| Decision | Choice | Reason |
|---|---|---|
| Limit ceilings | Today's hard-coded values are the maximums | Keeps current safety bounds. Raising them is a separate decision. |
| Streaming detection | A resumable per-rule scanner over a sliding buffer | Rust `regex` has no streaming API. Resuming each rule at its last match keeps leftmost-first semantics identical to a whole-text scan. |
| Bounded matches | Every rule gets explicit repetition bounds, checked by a test that uses `regex-syntax` | The buffer only needs to keep a known number of bytes. Unbounded `+` and `*` would make that impossible. |
| Finding cap order | Keep the first `max_findings + 1` findings by byte position | Today the cap is applied in rule order, which a chunked scan cannot reproduce. Position order is deterministic in both modes. This changes which findings are listed only for files already marked "Partial · finding limit". |
| Rescan reuse key | Path, plus size, modification time and SHA-256 | Matches requirement 3.2. The file is still hashed, but OCR, Poppler, ExifTool and Gitleaks are skipped. Those are the expensive steps. |
| Full scan vs rescan | `Session::scan` becomes a rescan with an empty previous session | Both paths share one walk loop, which makes property 6 hold by construction except where reuse happens. |
| Error type | One `Error` enum with a payload of numbers or field names only | Typed codes for callers. Payloads can't carry paths or contents (requirement 4.5). |
| Preferences location | `app_config_dir()/preferences.json`, written via temp file and rename | Standard Tauri location. The rename is atomic on Linux and replaces the file on Windows. |

Out of scope: the hosted CI result, streaming for text export (export still reads the whole file, capped at the maximum file size), and streaming for images, PDFs and ZIP files.

## Architecture

```mermaid
flowchart LR
  CLI[apps/cli] -->|ScanLimits, policy| S
  UI[React UI] -->|invoke| T[Tauri commands]
  T --> P[prefs.rs<br/>preferences.json]
  T -->|ScanLimits, policy| S
  subgraph veil-core
    S[Session::scan / rescan] --> W[walk loop]
    W --> F{Fingerprint<br/>matches?}
    F -->|yes| R[reuse Entry]
    F -->|no| I[Entry::inspect]
    I --> TS[TextScanner<br/>chunked]
    I --> Whole[image / PDF / ZIP<br/>full read]
    TS --> D[detect rules]
    Whole --> D
    W --> C[correlate + prioritize]
    E[error.rs<br/>Error, Class, Status]
  end
```

Data flow for a text file during a scan:
1. The walk loop stats the file and checks its size against `max_file_size`.
2. It opens the file once and reads it in chunks of 1 MiB or less. Each chunk feeds the SHA-256 hasher and the `TextScanner`. When Gitleaks is configured, each chunk is also copied to the Gitleaks stdin temp file and its line starts are recorded.
3. When the file ends, the scanner returns findings in position order. Gitleaks then runs, and its results are mapped to byte offsets by reading the matching segments back from the file.
4. The finished hash becomes part of the `Fingerprint`. If the hash changed between passes, the file gets `source_changed`.

Images, PDFs and ZIP files are detected from the first chunk's magic bytes and extension. They are then read in full with the existing bounded `read`, which now uses `max_file_size`.

## Components and Interfaces

### `limits.rs` (new, veil-core)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanLimits {
    pub max_file_size: u64,          // default/ceiling 100_000_000
    pub max_image_pixels: u64,       // default/ceiling 50_000_000
    pub max_files: usize,            // default/ceiling 10_000
    pub max_batch_size: u64,         // default/ceiling 1_000_000_000
    pub max_findings: usize,         // default/ceiling 1_000
    pub max_archive_depth: u8,       // default/ceiling 3
    pub max_archive_expanded: u64,   // default/ceiling 500_000_000
}
impl Default for ScanLimits { /* ceilings */ }
impl ScanLimits {
    pub const CEILING: ScanLimits = /* same values */;
    pub const FIELDS: [&'static str; 7] = [/* camelCase names */];
    pub fn validate(&self) -> Result<()>;            // Error::InvalidLimit { field }
    pub fn set(&mut self, field: &str, value: u64) -> Result<()>; // used by CLI and prefs
}
```

`validate` checks fields in `FIELDS` order and reports the first offending one. The archive entry count (10,000), the member size (16 MB) and the parser output cap (8 MB) stay fixed. They are not in requirement 1.1.

The limits replace these constants:

| Today | Location | New source |
|---|---|---|
| `100_000_000` | `lib.rs` `read` | `max_file_size` |
| `50_000_000` | `lib.rs` `decode` | `max_image_pixels` |
| `10000` files | `Session::scan` | `max_files` |
| `1_000_000_000` | `Session::scan` | `max_batch_size` |
| `1000`/`1001` findings | `detect`, `ocr`, `gitleaks`, `documents`, `inspect` | `max_findings` |
| `depth > 3` | `documents::archive` | `max_archive_depth` |
| `500_000_000` | `documents::archive` | `max_archive_expanded` |

`decode`, `read` and `ocr::scan` take `&ScanLimits`. Export calls the `ScanLimits` stored on the `Session` that produced the entry, so a file that passed the scan isn't rejected during export.

### `stream.rs` (new, veil-core): `TextScanner`

```rust
pub(crate) const CHUNK: usize = 1 << 20;          // 1 MiB
pub(crate) const MAX_MATCH: usize = 32 * 1024;    // upper bound of any rule match, bytes
const CONTEXT: usize = 64;                        // bytes kept before the earliest resume point

pub(crate) struct TextScanner<'r> {
    rules: &'r [Rule],
    max_match: usize,
    buf: String,          // valid UTF-8 text from `base`
    base: usize,          // file offset of buf[0]
    pending: Vec<u8>,     // incomplete trailing UTF-8 sequence (≤ 3 bytes)
    resume: Vec<usize>,   // per-rule file offset where the next search starts
    hits: Collector,
    first: bool,          // for the %PDF- / PK / NUL checks
}
impl TextScanner<'_> {
    pub fn new(rules: &[Rule], max_match: usize, max_findings: usize) -> Self;
    pub fn push(&mut self, bytes: &[u8]) -> Result<()>;   // NotUtf8, ExtensionMismatch
    pub fn finish(self) -> Result<Findings>;              // Findings { list, truncated }
}
pub fn find(text: &str, limits: &ScanLimits) -> Findings; // one push + finish
```

**Decoding.** `push` appends `pending + bytes` to `buf` up to the last complete UTF-8 character. It keeps at most 3 trailing bytes when `std::str::from_utf8` reports an incomplete sequence (`error_len() == None`). A real invalid sequence returns `Error::NotUtf8`. A NUL byte, or a first chunk starting with `%PDF-` or `PK\x03\x04`, returns `Error::ExtensionMismatch`.

**Known end.** A trailing whitespace run is treated as unknown until non-whitespace follows or the input ends. This reproduces `find`'s `trim_end` on the whole text. `known_end` is the file offset after the last non-whitespace character in `buf`. At `finish`, it is the trimmed end.

**Matching.** After each push, and once at `finish`, each rule `r` runs `captures_at(&buf, resume[r] - base)`, limited to `&buf[..known_end - base]`. A match at file offset `s` is final when `finish` is running or `s + max_match + 4 <= known_end`. Final matches are classified with the same 48-byte prefix as today and go to the collector, and `resume[r]` moves to the match end. At the first non-final match, `resume[r] = s` and the rule stops for this round. If no match is found, `resume[r]` moves to the larger of its current value and `known_end - max_match - 4`, rounded down to a character boundary.

**Trimming.** `buf` drops everything before `min(resume) - CONTEXT`, rounded to a character boundary. Memory stays at about one chunk plus `max_match + CONTEXT`.

Why this equals a whole-text scan: `captures_iter` on the whole text searches from each previous match end, with the full haystack as context. The scanner makes the same calls, starting from the same positions. It only accepts a result once every byte that could affect it is known. A match at `s` depends at most on bytes up to `s + max_match`, plus one character of lookahead for `\b`. Earlier bytes for `\b` and the 48-byte prefix are kept by `CONTEXT`.

**Collector.** It holds a `BTreeMap<(start, Reverse(len), category, value), (rule_index, Finding)>`. On a key collision it keeps the lower `rule_index`, which matches today's stable sort and `dedup_by`. When the map holds more than `max_findings + 1` entries, the largest key is removed and `truncated` is set. `finish` returns the ordered values. The result has the same order and deduplication as `detect::deduplicate`, and uses memory bounded by `max_findings`.

**Rule bounds.** Every rule in `detect.rs` gets explicit upper bounds. Examples:
- email local part `{1,64}` and domain `{1,253}`
- `\s*` becomes `\s{0,16}`
- assignment values `{1,4096}`
- private key body `[\s\S]{0,16384}?`
- ID and username values `{3,128}`
- database URL parts `{1,2048}`

The test `rule_bounds` parses each pattern with `regex_syntax::Parser` and asserts that `hir.properties().maximum_len()` is `Some(n)` with `n <= MAX_MATCH`. Values longer than a bound are still detected, but only up to the bound. The design accepts this because the bounds are far above any real value for these categories.

**Gitleaks.** `process::run` changes from `data: &[u8]` to `input: &mut dyn Read`, and the text path passes a reader over the Gitleaks temp file. `gitleaks::extend` takes a `LineIndex` (a list of line-start offsets, capped at 1,000,000 as today) and a segment reader `Fn(Range<usize>) -> Result<String>` instead of `&str`. Its mapping logic is otherwise unchanged. Gitleaks findings go into the same collector.

### `Entry::inspect` changes (lib.rs)

`Session` reads each file through `open_checked(path, limits) -> File`, which does the `symlink_metadata`, file-type and size checks. Then it peeks at up to 8 bytes:
- ZIP or PDF magic bytes, or an image format, send the file to the existing full-read paths using `read_to_end` with the `max_file_size + 1` guard.
- A text extension streams the file through `TextScanner`, the hasher and the optional Gitleaks copy, in chunks of `CHUNK` bytes.
- Anything else gets `Unsupported`, and the file is hashed by streaming.

Status logic is unchanged and uses `Findings.truncated` for the finding limit.

### `scan.rs` (new, veil-core): walk loop and rescan

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint { size: u64, modified: Option<SystemTime>, hash: [u8; 32] }
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ScanConfig { limits: ScanLimits, gitleaks: Option<GitleaksId> }
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GitleaksId { path: PathBuf, size: u64, modified: Option<SystemTime> }

#[derive(Serialize, Default, Debug, PartialEq, Eq)]
pub struct RescanSummary { pub reused: usize, pub reinspected: usize, pub added: usize, pub removed: usize }

impl Session {
    pub fn scan(roots: Vec<PathBuf>, limits: ScanLimits, cancel: &AtomicBool,
                progress: impl Fn(usize)) -> Result<Self>;          // InvalidLimit before reading
    pub fn rescan(self, cancel: &AtomicBool, progress: impl Fn(usize))
                -> Result<(Self, RescanSummary)>;
}
```

New fields on `Session`, all with `#[serde(skip)]`: `roots`, `config` and `policy`. `Entry` gains `#[serde(skip)] fingerprint: Option<Fingerprint>` in place of `hash`. Fingerprints live only in memory, and no code writes them out (requirement 3.10).

The shared loop `walk(roots, config, previous: HashMap<PathBuf, Entry>, ...)` keeps today's walk order, limits, cancellation and progress. For each file:
1. Stat the file. If an old entry exists for the same path, `previous.config == config`, and size and mtime match, stream the hash. If the hash also matches, move the old entry in, reset `duplicate` to `None` and count it as reused.
2. Otherwise inspect the file. Count it as reinspected if the path was in `previous`, or as added if not.
3. Paths left in `previous` count as removed. Entries without a path, such as inaccessible walk errors, are never reused.

After the loop: duplicates are assigned from the hashes in walk order, then `correlate()` runs, then `prioritize(policy)`. That is the same order a full scan uses. `scan` calls `walk` with an empty map.

`GitleaksId` comes from `VEIL_GITLEAKS` plus the executable's metadata. If the variable changes or the binary is replaced, every file is inspected again (requirement 3.8).

### `error.rs` (new, veil-core)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class { Input, Limit, Unsupported, SourceChanged, ExternalTool, Cancelled, Internal }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLimit { field: &'static str },
    FileTooLarge { limit: u64 },
    ImageTooLarge { limit: u64 },
    FileLimit { limit: usize },
    BatchTooLarge { limit: u64 },
    ArchiveDepth { limit: u8 },
    ArchiveExpansion { limit: u64 },
    Cancelled,
    SourceChanged,
    // ... one unit variant per remaining former literal
}
impl Error {
    pub fn code(&self) -> &'static str;
    pub fn class(&self) -> Class;
    pub fn message(&self) -> String;
}
impl Serialize for Error { /* {"code","class","message"} */ }
impl std::fmt::Display for Error { /* message() */ }
pub type Result<T> = std::result::Result<T, Error>;
```

There is no `From<&str>`, so every former literal must be mapped explicitly. With the default limits, messages keep today's exact text. Byte limits are written in decimal units the way the code writes them today: "Over 100 MB", "Batch over 1 GB". Other values print as whole MB when they divide evenly and as bytes otherwise. The former literal "Cancelled or parser timeout" splits into `Cancelled` ("Cancelled") and `ParserTimeout` ("Parser timeout").

Classes for the current literals:

| Class | Examples (code) |
|---|---|
| Input | `invalid_limit`, `unknown_policy`, `unknown_file`, `invalid_finding`, `invalid_region`, `select_regions`, `select_findings`, `detection_only`, `no_image`, `choose_report_format`, `choose_new_report_filename`, `local_files_only` |
| Limit | `file_too_large`, `image_too_large`, `file_limit`, `batch_too_large`, `archive_depth`, `archive_expansion`, `archive_entry_or_finding_limit`, `finding_limit`, `ocr_finding_limit`, `ocr_line_limit`, `gitleaks_finding_limit`, `gitleaks_line_limit`, `parser_output_limit` |
| Unsupported | `unsupported`, `not_utf8`, `extension_mismatch`, `invalid_image`, `format_error`, `unreadable_zip`, `skipped_xml_dtd`, `skipped_special_file`, `invalid_archive_text` |
| SourceChanged | `source_changed` |
| ExternalTool | `local_parser_unavailable`, `parser_failed`, `parser_timeout`, `invalid_ocr_output`, `invalid_metadata`, `invalid_gitleaks_output`, `unmapped_gitleaks_result`, `gitleaks_path`, `gitleaks_scan_failed` |
| Cancelled | `cancelled` |
| Internal | `read_failed`, `unavailable`, `inaccessible`, `decode_failed`, `encode_failed`, temp and write failures, all verification failures (`pixel_verification_failed`, `region_verification_failed`, `metadata_still_detected`, `selected_value_still_detected`, `json_structure_changed`, `csv_structure_changed`), `session_error`, `busy`, task join failures |

The table is complete when `grep -E '"[A-Z][^"]*"' crates/veil-core/src` finds no remaining error literal. Task 4 includes that check.

**Status.** A typed enum replaces `Entry.status: String`:

```rust
pub enum Status { Inspected, Partial(Partial), Failed(Error) }
pub enum Partial { Archive, PdfTextLayer, FindingLimit { limit: usize }, RawText,
                   ExtensionMismatch, OcrMetadata, MetadataUnavailable }
```

`Entry` serializes `status` as today's text, for example "Partial · English OCR + metadata". When the finding limit differs from the default, the text is "Partial · finding limit (N)". A new `outcome` field holds `{ "state": "inspected" | "partial" | "failed", "code": ..., "class"?: ... }`. Reports keep using the text. The CLI checks `matches!(status, Status::Inspected)` instead of comparing strings.

### CLI (`apps/cli`)

- The parser accepts `--max-file-size`, `--max-files`, `--max-batch-size`, `--max-image-pixels` and `--max-findings` on `scan` and `sanitize`, in any order, alongside the existing pairs. Values are plain integers: bytes, a count, or pixels.
- A value that doesn't parse as `u64` prints `Invalid value for --max-files` to stderr and exits 2. A value the Engine rejects prints the `invalid_limit` message, for example `Invalid limit: maxFiles must be between 1 and 10000`, and exits 2.
- Exit codes:
  - 2 for usage errors and `Class::Input` errors raised while parsing arguments.
  - 3 for any other `Err` from `run`, which is today's behavior.
  - 4 when the session is stopped or any status is not `Inspected`.
  - 1 when there are findings or remaining findings.
  - 0 otherwise.
- The usage line lists the new options.

### Desktop backend (`apps/desktop/src-tauri`)

New module `prefs.rs`:

```rust
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Preferences { pub version: u32, pub policy: String, pub limits: ScanLimits }

pub fn parse(bytes: Option<&[u8]>) -> (Preferences, bool /* defaulted */);
pub fn save(dir: &Path, p: &Preferences) -> Result<()>;   // NamedTempFile::new_in(dir) + sync + persist
pub fn reset(dir: &Path) -> Result<()>;                   // remove file, NotFound is ok
```

`parse` reads the file as a `serde_json::Value`. It takes `policy` only if it is a string naming a known profile, and each limit field only if it is an integer that `ScanLimits::set` accepts. Every other value falls back to its default, and any fallback sets `defaulted`. Unknown keys are ignored and are dropped on the next save. A missing file counts as defaulted only when the file existed and failed to read. A first run with no file shows no notice.

Changes to `Store`:
- It gains `prefs: Mutex<Preferences>` and `notice: Mutex<bool>`, both loaded in `setup` from `app.path().app_config_dir()`.
- `scan` takes the limits from `prefs` and stores `roots` in the session.

New commands, all returning `Result<_, veil_core::Error>`:

| Command | Behavior |
|---|---|
| `preferences_get` | Returns `{ preferences, defaulted }` |
| `preferences_set(preferences)` | Validates the limits and policy, saves the file, then updates `Store` and returns. The UI confirms only after this succeeds (requirement 5.2). |
| `preferences_reset` | Deletes the file and restores defaults in `Store` |
| `rescan` | Takes the stored session and returns `{ session, summary }`. If no session holds roots, it returns `Error::NothingToRescan`. |

The `scan` and `rescan` commands return `Result<_, Error>`. Tauri serializes the error object, so the frontend receives `{code, class, message}`.

New dependencies for the desktop crate: `serde` and `tempfile`. Dev dependency: `proptest`.

### Desktop frontend (`apps/desktop/src`)

- `errors.ts` exports `messageOf(e: unknown): string`. It returns `e.message` for Job_Error objects and `String(e)` otherwise. Every `say(String(e))` call switches to it.
- `Settings.tsx` is a dialog opened from a header button. It has a number input per limit (with ceilings from a constant that mirrors `ScanLimits::CEILING`), a policy select, Save, Restore defaults and Reset preferences. On save it calls `preferences_set`. It shows the returned error message and closes only on success.
- `main.tsx`:
  - Calls `preferences_get` on mount, sets `policy` from the result and shows "Saved settings were invalid. Defaults applied." when `defaulted` is set.
  - Changing the policy select calls `preferences_set`.
  - After a scan, a Rescan button shows. It calls `rescan` and reports "Rescanned · N reused · N re-inspected · N added · N removed".
  - The `Entry` type gains `outcome`.

## Data Models

**preferences.json**

```json
{ "version": 1, "policy": "general",
  "limits": { "maxFileSize": 100000000, "maxImagePixels": 50000000, "maxFiles": 10000,
              "maxBatchSize": 1000000000, "maxFindings": 1000,
              "maxArchiveDepth": 3, "maxArchiveExpanded": 500000000 } }
```

**Serialized Job_Error**: `{ "code": "file_too_large", "class": "limit", "message": "Over 50 MB" }`

**Serialized Entry additions**: `"status": "Partial · raw text only"` (unchanged) and `"outcome": { "state": "partial", "code": "raw_text" }`. For a failed entry: `"outcome": { "state": "failed", "code": "not_utf8", "class": "unsupported" }`.

**Rescan response**: `{ "session": Session, "summary": { "reused": 4, "reinspected": 1, "added": 0, "removed": 1 } }`

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system: a formal statement about what the system should do. Properties bridge human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Limit validation accepts exactly the in-range values

*For any* `ScanLimits` value, `validate()` succeeds if and only if every field is between 1 and its ceiling. When it fails, the error is `InvalidLimit` and names the first out-of-range field in `FIELDS` order. When `Session::scan` gets invalid limits, it returns that error without creating any entry.

**Validates: Requirements 1.3**

### Property 2: Exceeded limits are recorded with the configured value

*For any* set of small generated files and any valid limits with `max_file_size`, `max_files` and `max_findings` set randomly, the result follows the limits:
- A file larger than `max_file_size` has status `Failed(FileTooLarge { limit })` with the configured value.
- The session stops with `FileLimit { limit }` exactly when the file count exceeds `max_files`.
- A text file with more findings than `max_findings` has status `Partial(FindingLimit { limit })` and lists `max_findings + 1` findings.

**Validates: Requirements 1.4**

### Property 3: Streamed hashing equals whole-file hashing

*For any* byte sequence and any chunk size from 1 to `CHUNK`, the SHA-256 computed by streaming equals `Sha256::digest` of the whole sequence.

**Validates: Requirements 2.1**

### Property 4: Chunked detection equals whole-text detection

*For any* byte sequence and any chunk size of at least 1, `TextScanner` fed in chunks gives the same result as a single push. Generated inputs mix detectable values (emails, Luhn-valid cards, Verhoeff-valid Aadhaar numbers, IBANs, assignments, private key blocks), multi-byte characters, whitespace runs and random bytes. Both modes return the same findings in the same order, with the same start, category, confidence, reason and value, and the same `truncated` flag. When one mode returns `NotUtf8` or `ExtensionMismatch`, the other returns the same error. The test runs against the production rules with `MAX_MATCH`, using texts larger than `MAX_MATCH`. A second run uses a test rule set bounded at 64 bytes with `max_match = 64`, which exercises the resume logic on short texts.

**Validates: Requirements 2.2, 2.3, 2.5, 2.6**

### Property 5: Finding offsets locate their values

*For any* text accepted by Property 4, every finding's `start` is a byte offset from the start of the file and satisfies `text[start..start + value.len()] == value`.

**Validates: Requirements 2.4**

### Property 6: Incremental rescan equals a full scan

*For any* initial set of text files in a temporary folder, followed by any sequence of operations (modify content, modify content with the original size and mtime restored, delete, add, duplicate a file), the serialized result of `rescan` on the first session equals the serialized result of a new `scan` of the same roots with the same limits and policy. This covers findings, statuses, duplicates, links, groups and advice. The summary counts satisfy `reused + reinspected + added == files.len()` (excluding walk errors), and `removed` equals the number of deleted paths.

**Validates: Requirements 3.2, 3.3, 3.4, 3.5, 3.6, 3.7**

### Property 7: Unchanged files are not re-inspected

*For any* initial set of files with no modifications, `rescan` reports `reinspected == 0`, `added == 0` and `removed == 0`, and an inspection counter (test-only) records no calls to `Entry::inspect`.

**Validates: Requirements 3.2**

### Property 8: Errors serialize to code, class and message

*For any* `Error` variant with generated payload values, the serialized JSON is an object with exactly the keys `code`, `class` and `message`, whose values equal `code()`, the snake-case `class()` and `message()`. Codes are unique across variants.

**Validates: Requirements 4.1, 4.4**

### Property 9: Errors never contain paths or contents

*For any* folder of generated files whose names and contents include a random marker string, the scan is run with random limits, so that limit errors, encoding errors and unsupported-format errors all occur. No serialized `outcome`, error `message` or `stopped` value in the resulting session contains the marker or any part of the temporary folder path.

**Validates: Requirements 4.5**

### Property 10: Preferences round trip

*For any* valid `Preferences` (a known policy and limits within their ceilings), `save` followed by `parse` of the saved bytes returns an equal value with `defaulted == false`.

**Validates: Requirements 5.1, 5.3**

### Property 11: Preferences fall back per field

*For any* generated JSON value or byte sequence, `parse` returns preferences whose limits pass `validate()` and whose policy is known. Each field that was valid in the input is kept. Each other field equals its default. `defaulted` is true exactly when at least one expected field was missing or invalid, or when the bytes were not a JSON object.

**Validates: Requirements 5.4**

### Property 12: Preferences hold only the allowed keys

*For any* valid `Preferences`, the saved JSON has exactly the top-level keys `version`, `policy` and `limits`, and `limits` has exactly the keys in `ScanLimits::FIELDS`.

**Validates: Requirements 5.5**

## Error Handling

- **Invalid limits** are rejected before any file is touched. The CLI exits 2. The desktop shows the message and keeps the previous preferences.
- **Per-file failures** become `Status::Failed(error)` on that entry, and the scan continues. Session-level stops (`FileLimit`, `BatchTooLarge`, `Cancelled`) set `stopped` as today. `stopped` changes from `Option<&'static str>` to `Option<Error>` and serializes to its message, so the UI and reports keep showing text.
- **Streaming read errors halfway through a file** discard that file's partial findings and record the error. No partial text result is reported as "Inspected".
- **A file that changes during a scan** is detected when the Gitleaks segment re-read or the export hash check fails, which gives `source_changed`. A change between scan and rescan is caught by the fingerprint.
- **Cancellation**: every check of the cancel flag returns `Error::Cancelled`. That includes the scanner between chunks, the archive loop and `process::run`. A cancelled rescan returns a session with `stopped = Cancelled` and the files processed so far, as a cancelled scan does. The desktop replaces its session with that result.
- **Preferences I/O**: if the save fails (directory not creatable, disk full, rename failed), `preferences_set` returns `Error::PreferencesWrite`, leaves `Store` unchanged and leaves the old file in place. A failed load triggers the defaulted notice. A failed reset returns `Error::PreferencesWrite`.
- **Locks**: `try_lock` failures keep returning `Busy` (class `internal`). The `dropped.lock().unwrap()` calls stay as they are, since a poisoned lock there indicates a bug.

## Testing Strategy

**Property-based tests** use `proptest` (new dev dependency of `veil-core` and `veil-desktop`). Each property test runs at least 100 cases, except the large-text case of Property 4 (32 cases, texts of 40–200 KiB). Each test carries a comment in the form `// Feature: foundation-hardening, Property N: <title>`. Generators:
- `arb_limits` for valid and invalid `ScanLimits`.
- `arb_text` for fragment-mixed text. Fragments come from a fixed list of valid values built with the existing checksum helpers.
- `arb_bytes_with_splits` for inputs containing multi-byte characters near chunk boundaries.
- `arb_fs_ops` for file operations applied in a `tempfile::tempdir`.

Property 6 uses only text files, so it doesn't depend on Tesseract, ExifTool or Gitleaks.

**Example and unit tests:**
- `ScanLimits::default()` equals the former constants (requirement 1.2).
- `rule_bounds`: every rule has a bounded `maximum_len` of `MAX_MATCH` or less.
- Message table: with default limits, each variant's `message()` equals its former literal (requirement 4.2).
- Each legacy status text is reproduced by `Status` serialization (requirement 4.9).
- A pre-set cancel flag gives `Cancelled` (requirement 4.7).
- Changing limits or `VEIL_GITLEAKS` between scan and rescan re-inspects every file (requirement 3.8).
- An image over `max_file_size` is rejected before decoding (requirement 2.7).
- A failed preferences save leaves the old file intact. Simulate it with a read-only directory on Linux, skipped on Windows (requirement 5.6).
- `preferences_reset` removes the file (requirement 5.7).
- No `fingerprint` key appears in the serialized `Session` (requirement 3.10).

**CLI tests** in `apps/cli/tests/exit.rs`: each limit option is accepted; non-numeric, zero and over-ceiling values exit 2 with a stderr message; and `--max-findings 1` on a fixture with several findings gives exit 4 (requirements 1.5, 1.6, 4.8). All existing exit tests must keep passing unchanged.

**Frontend:**
- Vitest unit test for `messageOf`.
- Playwright tests in `browser/` with the existing `__TAURI_INTERNALS__` mock:
  - The settings dialog saves, shows an error and restores defaults (requirement 1.7).
  - Rescan shows the summary (requirement 3.9).
  - A Job_Error object shows its message (requirement 4.6).
  - A defaulted preferences response shows the notice (requirement 5.4).

**Regression:** `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace --locked`, `npm test` and `npx playwright test` must all pass, matching `.github/workflows/check.yml`. Also run the 5,000-file benchmark in `benchmarks/` before and after the change, and record the result in `docs/BENCHMARKS.md`. The design expects the same or better time and lower peak memory for large text files.
