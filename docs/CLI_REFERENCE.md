# CLI
Run from the repository root after `cargo build --locked`. The binary is target/debug/veil.

* `veil doctor` checks the Tesseract English language listing and reports whether optional Gitleaks is configured. See [detectors](DETECTION_ENGINE.md).
* `veil policies list` prints the built-in profile IDs.
* `veil scan PATH [--policy PROFILE] [--format text|json|html|pdf] [--output NEW_FILE] [LIMITS]` scans one path recursively. Without an output path it prints to stdout. Use an output path for PDFs. JSON includes evidence and zero-based file and finding indexes. Human-readable labels start at one.
* `veil sanitize FILE --output EXISTING_DIRECTORY [LIMITS]` lists detected items and requires typing REDACT. This applies all supported findings. Use the desktop for individual selections.

## Limits
`scan` and `sanitize` accept these options in any order after the path. Each value is a plain integer. The default is also the maximum, so a limit can only be lowered.

|Option|Unit|Default and maximum|
|---|---|---|
|`--max-file-size`|bytes per file|100000000|
|`--max-files`|files per scan|10000|
|`--max-batch-size`|bytes per scan|1000000000|
|`--max-image-pixels`|pixels per image|50000000|
|`--max-findings`|findings per file|1000|

A value that is not a non-negative integer prints `Invalid value for --max-files` (with the option name) and exits 2. Zero or a value over the maximum prints, for example, `Invalid limit: maxFiles must be between 1 and 10000` and exits 2. An unknown `--policy` profile prints `Unknown policy` and exits 2.

A file over `--max-file-size` is reported as failed. A scan with more files than `--max-files` or more bytes than `--max-batch-size` stops. A file with more findings than `--max-findings` is marked "Partial · finding limit", with the configured number in parentheses when it differs from the default, and keeps the first findings by position. All three cases exit 4.

## Exit codes
Exit codes are 0 for a completed scan without findings, 1 for findings, 2 for argument or confirmation problems, 3 for failed operations and 4 for empty, skipped or incomplete coverage. Partial coverage takes precedence. Verified image exports also return 4 because OCR coverage is partial. In CI, distinguish review and incomplete results from successful clean checks.
