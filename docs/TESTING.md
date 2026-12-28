# Validation
After the frontend build run the following from the root.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
(cd apps/desktop && npm test && npx playwright install chromium && npx playwright test)
python3 benchmarks/evaluate.py
```

Use CHROMIUM=/usr/bin/chromium for a preinstalled browser instead of installing Chromium. Playwright uses a test IPC adapter and a real CLI scan. It checks selection, undo, redo, clear, settings, Rescan, error messages and browser request destinations. Test native dialogs separately with the README workflow. `cargo test` includes proptest property tests for limits, chunked detection, rescans, errors and preferences. Fixtures are synthetic. GPS tests require ExifTool. PDF tests require pdftotext. OCR tests require English trained data. Real detection results can vary across versions.
