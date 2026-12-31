# Coverage
|Input|Analysis|Copy|
|---|---|---|
|PNG, JPEG, WebP|One decoded image, orientation normalization, English word OCR, selected metadata tag names|Flatten to PNG with opaque black boxes and fresh encoding|
|TXT, MD, ENV, PY, JS, TS, TSX, RS, JAVA, CPP, C, GO, TOML, YAML, YML, SH, INI, CFG, CONF, PROPERTIES, XML, HTML, HTM, LOG, SQL, TF, TFVARS, PEM, KEY|UTF-8 patterns|TXT, syntax may change|
|Names starting with `.env` (`.env.local`, `.env.production`), `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `credentials`, `.npmrc`, `.netrc`, `_netrc`, `.pgpass`, `.pypirc`, `.git-credentials`, `.gitconfig`, `.htpasswd`, `Dockerfile`, `Makefile`|UTF-8 patterns|TXT, syntax may change|
|Other files whose first 1 MiB looks like text|UTF-8 patterns|TXT, syntax may change|
|CSV, JSON|Raw UTF-8 patterns only, escaped values may be missed|Replace matches if structural checks pass|
|PDF|Poppler text layer only|None|
|DOCX, XLSX, PPTX, ZIP|Selected nested UTF-8 and XML text only|None|

Names and extensions are compared without case. A ZIP, PDF or image signature decides the type before the name does, so a `.env` file that starts with `%PDF-` is treated as a PDF. A file listed above by name or extension is always read as text; if it is not UTF-8 (for example a DER `.key`), it is reported as not UTF-8.

A file of any other type is scanned as text when its first chunk (up to 1 MiB) is valid UTF-8, apart from one multi-byte character cut at the chunk end, and contains no NUL or other control characters except tab, line feed, carriage return, form feed and escape. Empty files and files that fail this check are hashed and reported as unsupported. Only the first chunk is sniffed: a file with invalid UTF-8 after it is reported as not UTF-8.

Archive members are read as text by the same name and extension list, without content sniffing; XML members have their text nodes extracted. A member that cannot be read, such as Latin-1 text or XML with a DTD, is listed as `Skipped · name` and the rest of the archive is still scanned.

Metadata is queried by group: all GPS, XMP Dublin Core (`XMP-dc`) and IPTC tags, the EXIF tags Artist, UserComment, ImageDescription, XPAuthor, XPComment, OwnerName, SerialNumber, LensSerialNumber, HostComputer, Software, DateTimeOriginal, Make and Model, plus ThumbnailImage, Copyright, Comment and Author in any group. Only tag names are reported, never values.

A PDF with more findings than the finding limit is reported as `Partial · finding limit` instead of `Partial · PDF text layer only`, and keeps one finding past the limit, like a text file.

No rendering, flattened PDF output, form or annotation inspection, Office revision semantics, complete metadata audit or archive extraction to disk. XML run boundaries may split identifiers. Encrypted or unavailable content has incomplete coverage. File type mismatches are checked only in some cases.
