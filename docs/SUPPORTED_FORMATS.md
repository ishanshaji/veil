# Coverage
|Input|Analysis|Copy|
|---|---|---|
|PNG, JPEG, WebP|One decoded image, orientation normalization, English word OCR, selected metadata tag names|Flatten to PNG with opaque black boxes and fresh encoding|
|TXT, MD, ENV, PY, JS, TS, TSX, RS, JAVA, CPP, C, GO, TOML, YAML, YML, SH|UTF-8 patterns|TXT, syntax may change|
|CSV, JSON|Raw UTF-8 patterns only, escaped values may be missed|Replace matches if structural checks pass|
|PDF|Poppler text layer only|None|
|DOCX, XLSX, PPTX, ZIP|Selected nested UTF-8 and XML text only|None|

No rendering, flattened PDF output, form or annotation inspection, Office revision semantics, complete metadata audit or archive extraction to disk. XML run boundaries may split identifiers. Encrypted or unavailable content has incomplete coverage. File type mismatches are checked only in some cases.
