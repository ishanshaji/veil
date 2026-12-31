# Security

## Reporting a vulnerability
Report vulnerabilities privately through GitHub private vulnerability reporting:
https://github.com/ishanshaji/veil/security/advisories/new

Do not open a public issue for a suspected vulnerability. Include the affected commit, your platform, whether the CLI or desktop app is affected, and a minimal reproducer.

Never include real personal data, credentials, secrets or private files in a report. Use synthetic reproductions only.

## Response
VEIL has a single maintainer. I aim to acknowledge reports within 7 days. This is best effort, and fixes may take longer depending on severity and complexity.

## Supported versions
Only the latest `main` branch (the 0.1.x development build) receives security fixes. There are no released versions with separate support.

## Scope
In scope:
- Leaks of findings, matched values or file paths into logs, reports, exports or other output where they should not appear.
- Redaction or sanitization bypasses, where a sanitized output still contains the original sensitive value.
- Parser issues triggered by malicious files: crashes, hangs, excessive memory use, path traversal or code execution.
- Tauri IPC issues in the desktop app, such as commands reachable from untrusted content or file access beyond what the user selected.

Out of scope: detection misses and false positives (open a normal issue), and issues in external tools such as Tesseract, ExifTool or Poppler (report those upstream).

Review the [threat model](docs/THREAT_MODEL.md) before testing.
