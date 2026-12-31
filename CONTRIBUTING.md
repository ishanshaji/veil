# Contributing

## Rules
- Use fictional fixtures only. Never commit real personal data, credentials, secrets or private files, even redacted ones.
- Include regression tests for behavior changes.
- Keep originals immutable. VEIL must never modify the files it scans.
- Report incomplete coverage instead of hiding it.
- Exclude sensitive values from logs and reports.
- Document parser limits and dependency licensing ([third-party licenses](docs/THIRD_PARTY_LICENSES.md)).

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues or pull requests.

## Prerequisites
Follow [Build on Linux](README.md#build-on-linux) in the README. VEIL is only tested on Linux. Changes may build elsewhere, but other platforms are unsupported.

## Local checks
These match CI (`.github/workflows/check.yml`). Run them before opening a pull request:

```sh
(cd apps/desktop && npm ci && npm run build && npm test)
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
(cd apps/desktop && npx playwright test)
```

The first Playwright run needs `npx playwright install --with-deps chromium`. See [docs/TESTING.md](docs/TESTING.md) for details.

## Larger changes
Larger changes are planned in `.kiro/specs/<name>/` as requirements, design and task documents. These are planning docs, not code. Open an issue or a draft spec before starting a large change so the approach can be agreed first.

## License
VEIL is licensed under [Apache-2.0](LICENSE). By submitting a contribution, you agree it is licensed under Apache-2.0 as well (inbound = outbound, as in section 5 of the license). There is no CLA.
