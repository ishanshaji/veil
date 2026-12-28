# Requirements Document

## Introduction

This spec covers the open items of PROGRESS.md milestone 1 (Foundation): configurable limits, streaming reads, incremental scans, typed job errors and persistent preferences. The shared engine in `crates/veil-core` changes, and the CLI (`apps/cli`) and desktop app (`apps/desktop`) expose the new behavior.

Today the scan limits are hard-coded in `lib.rs` and `documents.rs`: 100 MB per file, 50 megapixels per image, 10,000 files, a 1 GB batch and 1,000 findings per file. Every file is read fully into memory. Each rescan starts from scratch. Errors are `&'static str` values that the CLI and desktop match by text. The desktop keeps no settings between launches.

The open item "hosted CI result" is out of scope. It needs the repository pushed to a host that runs `.github/workflows/check.yml`, which only the maintainer can do.

## Glossary

- **Engine**: the `veil-core` crate shared by the CLI and desktop.
- **Session**: the `Session` value holding the results of one scan.
- **Scan_Limits**: the set of numeric bounds the Engine enforces during a scan.
- **Hard_Ceiling**: the largest value a Scan_Limits field may take. Each Hard_Ceiling equals the value currently hard-coded in the Engine.
- **Job**: one scan, preview, export or report operation.
- **Job_Error**: a typed error value returned by a failed Job or attached to a file entry.
- **Error_Code**: a stable, machine-readable identifier of a Job_Error kind, such as `file_too_large`.
- **Text_File**: a file the Engine inspects as plain UTF-8 text.
- **Chunk**: a bounded block of bytes read from a file during streaming.
- **Fingerprint**: the size, modification time and SHA-256 hash recorded for a scanned file.
- **Preferences**: desktop settings saved between launches.

## Requirements

### Requirement 1: Configurable scan limits

**User Story:** As a user scanning large folders, I want to set the scan limits, so that I can trade scan coverage against time and memory on my machine.

#### Acceptance Criteria

1. THE Engine SHALL expose Scan_Limits with these fields: maximum file size, maximum image pixels, maximum file count, maximum batch size, maximum findings per file, maximum archive depth and maximum archive expanded size.
2. WHEN no Scan_Limits are supplied, THE Engine SHALL apply default values equal to the limits that are hard-coded today.
3. WHEN a supplied Scan_Limits field is zero or exceeds its Hard_Ceiling, THE Engine SHALL reject the Scan_Limits with a Job_Error whose Error_Code is `invalid_limit` and that names the offending field, before reading any file.
4. WHEN a file, image, batch, archive or finding count exceeds the active Scan_Limits, THE Engine SHALL record the Job_Error for the exceeded limit and its configured value on the affected file entry or Session.
5. THE CLI SHALL accept `--max-file-size`, `--max-files`, `--max-batch-size`, `--max-image-pixels` and `--max-findings` options on the `scan` and `sanitize` commands.
6. WHEN a CLI limit option value cannot be parsed or is rejected by the Engine, THE CLI SHALL print the reason to standard error and exit with code 2.
7. THE Desktop SHALL provide a settings view where the user can edit each Scan_Limits field and restore the defaults.

### Requirement 2: Streaming reads

**User Story:** As a user scanning large text files, I want memory use to stay bounded, so that a scan does not exhaust my machine's memory.

#### Acceptance Criteria

1. THE Engine SHALL compute each file's SHA-256 hash by reading the file in Chunks no larger than 1 MiB.
2. WHEN inspecting a Text_File, THE Engine SHALL read and run detection on the file one Chunk at a time instead of holding the whole file in memory.
3. WHEN consecutive Chunks of a Text_File are scanned, THE Engine SHALL overlap them by at least the longest detectable match length, so that a value spanning a Chunk boundary is detected exactly once.
4. THE Engine SHALL report each streamed finding with its byte offset relative to the start of the file.
5. FOR ALL Text_Files, THE Engine SHALL produce the same findings, in the same order, whether the file is scanned in Chunks or in one piece.
6. WHEN a Chunk boundary splits a multi-byte UTF-8 character, THE Engine SHALL carry the incomplete bytes into the next Chunk and not report the file as invalid UTF-8.
7. WHERE a file format requires the whole file for inspection (images, PDF, ZIP), THE Engine SHALL continue to read the file in full and enforce the maximum file size before reading.

### Requirement 3: Incremental scans

**User Story:** As a user re-checking a folder after editing a few files, I want the rescan to skip unchanged files, so that I get updated results quickly.

#### Acceptance Criteria

1. THE Engine SHALL record a Fingerprint for every file it reads during a scan.
2. WHEN the user requests a rescan of a Session, THE Engine SHALL reuse the stored results for each file whose size and modification time match its Fingerprint and whose SHA-256 hash is unchanged.
3. WHEN a file's size, modification time or hash differs from its Fingerprint, THE Engine SHALL inspect the file again.
4. WHEN a previously scanned file no longer exists, THE Engine SHALL remove it from the Session.
5. WHEN the scanned folders contain a file not present in the previous Session, THE Engine SHALL inspect it and add it to the Session.
6. WHEN a rescan completes, THE Engine SHALL rebuild duplicate detection, correlation links and policy priorities from the full set of current files.
7. FOR ALL sets of files and modifications, THE Engine SHALL produce a Session from an incremental rescan that is equal to the Session from a full scan of the same files, apart from timing data.
8. WHEN the Scan_Limits or Gitleaks availability differ from those of the previous scan, THE Engine SHALL inspect every file again.
9. THE Desktop SHALL offer a Rescan action after a folder or file scan, and SHALL report how many files were reused, re-inspected, added and removed.
10. THE Engine SHALL keep Fingerprints in memory only and SHALL NOT write them to disk.

### Requirement 4: Typed job errors

**User Story:** As a developer of the CLI and desktop, I want errors as typed values with stable codes, so that callers can act on an error without matching message text.

#### Acceptance Criteria

1. THE Engine SHALL replace the `&'static str` error type with a Job_Error enum whose variants each have one stable Error_Code.
2. THE Engine SHALL give every Job_Error a human-readable message, and SHALL keep the wording of existing messages unless a variant now carries extra detail such as a configured limit.
3. THE Engine SHALL classify each Job_Error as one of: input error, limit reached, unsupported format, source changed, external tool failure, cancelled or internal error.
4. THE Engine SHALL serialize a Job_Error as an object containing its Error_Code, class and message.
5. THE Engine SHALL NOT include file contents, unmasked finding values or full file paths in any Job_Error message or serialized field.
6. WHEN a desktop command fails, THE Desktop SHALL receive the serialized Job_Error and show its message.
7. WHEN a Job is cancelled, THE Engine SHALL return the Job_Error with Error_Code `cancelled` and not a generic failure.
8. THE CLI SHALL keep its current exit codes (0, 1, 2, 3, 4), and SHALL choose between them from the Job_Error class instead of comparing status text.
9. THE Engine SHALL represent each file entry's status as a typed value containing either the inspection outcome or a Job_Error, and SHALL serialize it so that the existing status text is still available to the Desktop.

### Requirement 5: Persistent preferences

**User Story:** As a desktop user, I want my settings kept between launches, so that I don't have to reapply them each time.

#### Acceptance Criteria

1. THE Desktop SHALL save the selected policy profile and the Scan_Limits as Preferences in a JSON file in the operating system's application configuration directory.
2. WHEN the user changes a Preference, THE Desktop SHALL save the Preferences file before confirming the change.
3. WHEN the Desktop starts, THE Desktop SHALL load the Preferences file and apply its values.
4. IF the Preferences file is missing, unreadable, invalid JSON or holds a value the Engine rejects, THEN THE Desktop SHALL use the default for each affected value and tell the user that defaults were applied.
5. THE Desktop SHALL NOT store file names, paths, scan results, findings or report contents in the Preferences file.
6. THE Desktop SHALL write the Preferences file through a temporary file and an atomic rename, so that an interrupted save leaves the previous file intact.
7. THE Desktop SHALL provide an action that resets all Preferences to defaults and deletes the saved Preferences file.
