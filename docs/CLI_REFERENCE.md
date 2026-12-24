# CLI
Run from the repository root after `cargo build --locked`. The binary is target/debug/veil.

* `veil doctor` checks the Tesseract English language listing and reports whether optional Gitleaks is configured. See [detectors](DETECTION_ENGINE.md).
* `veil policies list` prints the built-in profile IDs.
* `veil scan PATH [--policy PROFILE] [--format text|json|html|pdf] [--output NEW_FILE]` scans one path recursively. Without an output path it prints to stdout. Use an output path for PDFs. JSON includes evidence and zero-based file and finding indexes. Human-readable labels start at one.
* `veil sanitize FILE --output EXISTING_DIRECTORY` lists detected items and requires typing REDACT. This applies all supported findings. Use the desktop for individual selections.

Exit codes are 0 for a completed scan without findings, 1 for findings, 2 for argument or confirmation problems, 3 for failed operations and 4 for empty, skipped or incomplete coverage. Partial coverage takes precedence. Verified image exports also return 4 because OCR coverage is partial. In CI, distinguish review and incomplete results from successful clean checks.
