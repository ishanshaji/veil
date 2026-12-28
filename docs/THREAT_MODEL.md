# Threat model

Protect source files, extracted identifiers, previews, local reports and copies. Trust the local OS, dependency installation, PATH and the person controlling the desktop. Malicious local processes and compromised parsers remain risks.

* Imported content can be malformed, huge, nested or misleading. VEIL avoids shell interpretation and macro execution, limits input and image dimensions, skips symlink entries and reads archive members into memory. ZIP central directories, decompression CPU, very large text, unusual metadata and native library bugs remain risks. External tools use fixed arguments, temporary handles and a 30-second timeout. They run as the user without an OS sandbox or memory quota.
* The webview receives masked records and a requested image preview. HTML injection is limited by React text rendering and CSP. Native dialogs select paths. Production network isolation is not enforced at the OS level. Screen capture, native recent-file history, swap and crash dumps can expose information.
* Reports suppress paths, archive names and matched strings. File sizes, categories, offsets and relationships can still identify content. Share reports cautiously. Error messages and codes carry no paths or file contents.
* The desktop writes preferences.json to the app config directory. It holds only the policy name and numeric limits. Rescan fingerprints (size, modification time and SHA-256) stay in memory and are never written.
* Writes use new temporary files and no-clobber publication. Source rechecks catch ordinary edits. Concurrent filesystem races, in-place replacement by another process and abrupt termination are outside the guarantee. Temporary files may survive crashes. Use private local output directories.
* OCR can overlook content. Check every region, orientation, hidden pixel data, unsupported attachments and retained fields manually before sharing. Re-encoding cannot remove steganography in retained pixels.
