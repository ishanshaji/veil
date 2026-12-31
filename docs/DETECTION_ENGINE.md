# Detection

The desktop and CLI call the same Rust detectors. They produce masked evidence and byte offsets for text, or word boxes for screenshots. Confidence describes the rule match. Severity describes the disclosure risk. No detector validates issuance, identity, ownership or whether a credential works.

## Personal and financial information

- Aadhaar candidates require 12 digits starting from 2–9 and a Verhoeff checksum. Payment card candidates require 13–19 digits starting from 2–6, a Luhn check and more than one distinct digit. Spaces and hyphens are accepted. A checksum can match unrelated data by chance.
- IBAN candidates use the stdnum-rs IBAN parser. The same Apache-2.0 library supplies Verhoeff and Luhn validation. Separate labelled account numbers use a lower-confidence rule.
- PAN uses five letters, four digits and a final letter. A recognized fourth-position holder code raises confidence from low to medium. Labelled GPS values must be within latitude and longitude ranges. Street, home, mailing and postal addresses require labels.
- Other rules cover email, international and Indian phone candidates, IP syntax, names, birth dates, usernames, student and employee IDs. The IP rule suppresses explicit version, build and release labels. An IPv6 candidate is skipped when it directly follows a letter, digit, `_` or `:`, and it must end at a word boundary, so code paths such as `std::fs` and `Self::default` are not reported. Short `::` forms such as Python's `a[::2]` can still match.
- Labelled rules (bank account, name, birth date, address, GPS, student ID, employee ID, username) accept a quote after the label and before the value, as in JSON (`"name": "Jane Doe"`) and quoted YAML. The reported value stops before the closing quote. A single-quoted address may contain `"` and commas. Other address values stop at `"`, `;` or the end of the line. Labels are English only.
- Word boundaries use ASCII rules. A number or label directly next to a non-ASCII letter, as in `卡号4111111111111111`, is still a candidate.
- Tesseract words are grouped by page, block, paragraph and line. VEIL unions the boxes intersecting a matched value. A word below OCR confidence 85 lowers the result to low confidence. Text split across lines, unsupported scripts and recognition errors may hide findings.

## Developer secrets

Local patterns cover:

- Quoted and unquoted assignments, including short values, to keys containing API key, secret, secret key, secret access key, password, passwd, pass, passphrase, `_pwd`, private key, token, access token, session ID, authorization or client secret. Case and `_`/`-` separators vary, so `SECRET_KEY`, `secretKey`, `DB_PASS` and `MYSQL_PWD` match. A bare `PWD=` (the shell's working directory) and words such as `passport` do not.
- Bearer tokens, AWS access key IDs and PostgreSQL, MySQL and MongoDB URLs with a password.
- PEM private key blocks (plain, RSA, EC, DSA, OpenSSH and encrypted PKCS#8) and PGP private key blocks, from the BEGIN line to the END line.
- Some provider token formats: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and fine-grained `github_pat_`), Slack (`xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-`), Stripe live secret and restricted keys (`sk_live_`, `rk_live_`), Google API keys (`AIza`) and JWTs (three base64url segments, the first two starting with `eyJ`).

Short assignments receive medium confidence. Recognized placeholders are skipped: words such as `changeme`, masks such as `****`, variable references such as `$VAR`, `${VAR}`, `$(cmd)`, `$env:VAR` and `$1`, and `<...>` placeholders. Other values starting with `$`, such as bcrypt hashes, are reported. A format match does not mean the token is real or active. Many providers and token formats are not covered; use Gitleaks for broader coverage. If a secret may have been shared, revoke or rotate it.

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
