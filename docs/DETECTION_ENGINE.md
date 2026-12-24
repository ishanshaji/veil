# Detection

The desktop and CLI call the same Rust detectors. They produce masked evidence and byte offsets for text, or word boxes for screenshots. Confidence describes the rule match. Severity describes the disclosure risk. No detector validates issuance, identity, ownership or whether a credential works.

## Personal and financial information

- Aadhaar candidates require 12 digits starting from 2–9 and a Verhoeff checksum. Payment card candidates require 13–19 digits starting from 2–6, a Luhn check and more than one distinct digit. Spaces and hyphens are accepted. A checksum can match unrelated data by chance.
- IBAN candidates use the stdnum-rs IBAN parser. The same Apache-2.0 library supplies Verhoeff and Luhn validation. Separate labelled account numbers use a lower-confidence rule.
- PAN uses five letters, four digits and a final letter. A recognized fourth-position holder code raises confidence from low to medium. Labelled GPS values must be within latitude and longitude ranges. Street, home, mailing and postal addresses require labels.
- Other rules cover email, international and Indian phone candidates, IP syntax, names, birth dates, usernames, student and employee IDs. The IP rule suppresses explicit version, build and release labels.
- Tesseract words are grouped by page, block, paragraph and line. VEIL unions the boxes intersecting a matched value. A word below OCR confidence 85 lowers the result to low confidence. Text split across lines, unsupported scripts and recognition errors may hide findings.

## Developer secrets

Local patterns cover quoted and unquoted assignments, including short values, common API keys, passwords, bearer tokens, cloud key identifiers, private key blocks and database URLs. Short assignments receive medium confidence. Recognized placeholders and some variable references are skipped. If a secret may have been shared, revoke or rotate it.

### Optional Gitleaks

Install a trusted Gitleaks 8.30.1 binary from the official release and verify its checksum. Set VEIL_GITLEAKS to its absolute path before launching either app. Use a trusted executable outside the directory being scanned. No downloads occur during a scan.

```sh
export VEIL_GITLEAKS=/absolute/path/to/gitleaks
target/debug/veil doctor
target/debug/veil scan tests/fixtures/demo --policy github
cargo test -p veil --test exit -- --ignored
```

Without this variable, the built-in rules run alone. With it, each supported standalone text file and its verification rescan also use Gitleaks stdin mode. The helper runs with fixed arguments, a cleared environment, a private empty working directory and a 30-second timeout. It receives no imported path and does not scan repository history. File-local allow comments are ignored. Output goes through a temporary handle, never the console. A configured helper failure marks coverage partial and prevents publication. It adds per-file startup cost. OCR, PDF and archive extraction currently use only the built-in rules.

## Priorities and limits

The versioned profiles in resources/policies.json raise selected categories to high and supply advice. Credential candidates stay critical. Payment cards, bank details, PAN, Aadhaar and GPS remain high across profiles. Findings can overlap and repeat. Delimiters, encoding, line breaks and unrecognized labels can cause misses. Read the coverage matrix and review originals before sharing.

![Linux desktop highlighting a synthetic card number across four OCR words](card-review.png)
