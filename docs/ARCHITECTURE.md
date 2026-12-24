# Architecture
Cargo builds two adapters over veil-core. The CLI owns one Session. The desktop keeps one session behind a mutex, runs heavy scans and exports in blocking workers, and sends progress events. A new scan replaces the session. File indexes are valid only for that session. The frontend sends indexes, selection IDs and rectangles. Rust resolves paths from native selections or drop events.

Inside the library, lib.rs coordinates bounded reads, recognition and hashing. ocr.rs invokes local tools, documents.rs reads XML, archives and metadata, detect.rs produces masked findings, and correlation.rs indexes relationships and applies local policy. export.rs performs copy creation and checking. report.rs produces anonymous summaries. See [design decisions](DESIGN_DECISIONS.md).
