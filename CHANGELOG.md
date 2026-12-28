# Unreleased · 0.1.0 development
Introduces a shared Rust scanner, Linux Tauri review workflow, CLI, OCR and text redaction, cross-file matching, anonymous reports and synthetic evaluation. Review [limits](docs/LIMITATIONS.md) before use.

## Foundation hardening
* Job errors are typed, with a stable code, a class and a message. Messages contain no paths or file contents. Entries gain an `outcome` field with the state and code. The `status` text is unchanged.
* Scan limits are configurable below today's values: CLI options (see [CLI](docs/CLI_REFERENCE.md)) and a desktop settings dialog.
* Text files are hashed and scanned in 1 MiB chunks. Every detection rule has an explicit length bound, so the scanner keeps a bounded buffer.
* The desktop can Rescan a session. Files with the same path, size, modification time and SHA-256 reuse their earlier results.
* The desktop stores the policy and limits in preferences.json in the app config directory. Invalid saved values fall back to defaults with a notice.
* Behavior changes:
  * When a file has more findings than the limit, the first findings by position are kept. Before, the cut depended on rule order.
  * `--policy` with an unknown profile prints "Unknown policy" and still exits 2.
  * Values longer than a rule's length bound are matched only up to the bound.
  * Dev and test builds optimize dependencies for a faster debug test suite.
