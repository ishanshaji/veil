mod gitleaks;
mod process;
pub use gitleaks::doctor as gitleaks_version;
mod report;
use base64::Engine;
use image::{ImageDecoder, ImageFormat, ImageReader, RgbaImage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Cursor, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
mod correlation;
mod detect;
mod documents;
pub use correlation::*;
mod export;
mod ocr;
pub use export::*;
mod error;
pub use error::{Class, Error, Partial, Result, Status};
mod limits;
pub use limits::ScanLimits;
mod scan;
mod stream;
#[doc(hidden)]
pub use detect::{rules, Rule};
pub use scan::RescanSummary;
#[doc(hidden)]
pub use scan::INSPECTIONS;
use scan::{Fingerprint, ScanConfig};
#[doc(hidden)]
pub use stream::{Findings, TextScanner, CHUNK, MAX_MATCH};
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}
#[derive(Serialize)]
pub struct Finding {
    pub category: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub reason: &'static str,
    pub start: usize,
    pub member: Option<usize>,
    pub masked: String,
    pub area: Option<Rect>,
    #[serde(skip)]
    value: String,
}
impl Finding {
    /// The detected text. Never serialized. Exposed for tests.
    #[doc(hidden)]
    pub fn value(&self) -> &str {
        &self.value
    }
}
#[derive(Serialize, Default)]
pub struct Entry {
    pub name: String,
    pub metadata: Vec<String>,
    pub members: Vec<String>,
    #[serde(flatten, serialize_with = "error::serialize_status")]
    pub status: Status,
    pub size: u64,
    pub findings: Vec<Finding>,
    pub duplicate: Option<usize>,
    pub image: bool,
    pub editable: bool,
    #[serde(skip)]
    path: PathBuf,
    /// Size, modification time and SHA-256 of the scanned bytes. Kept in
    /// memory only; `None` when the file could not be read.
    #[serde(skip)]
    fingerprint: Option<Fingerprint>,
    /// Limits of the scan that produced this entry, reused by preview and export.
    #[serde(skip)]
    limits: ScanLimits,
}
/// Opens a regular file after the type and `max_file_size` checks. The checks
/// are repeated on the opened file, since the path may be replaced in between.
fn open_checked(path: &Path, limits: &ScanLimits) -> Result<File> {
    let meta = path.symlink_metadata().map_err(|_| Error::Unavailable)?;
    if !meta.is_file() {
        return Err(Error::SkippedSpecialFile);
    }
    if meta.len() > limits.max_file_size {
        return Err(Error::FileTooLarge {
            limit: limits.max_file_size,
        });
    }
    let file = File::open(path).map_err(|_| Error::ReadFailed)?;
    check_opened(&meta, &file, limits)?;
    Ok(file)
}
/// Checks that `file` is still the regular file described by `before`, the
/// metadata of its path, and is within `max_file_size`.
fn check_opened(before: &std::fs::Metadata, file: &File, limits: &ScanLimits) -> Result<()> {
    let meta = file.metadata().map_err(|_| Error::ReadFailed)?;
    if !meta.is_file() || !same_file(before, &meta) {
        // The path became a link or special file after it was checked.
        return Err(Error::SkippedSpecialFile);
    }
    if meta.len() > limits.max_file_size {
        return Err(Error::FileTooLarge {
            limit: limits.max_file_size,
        });
    }
    Ok(())
}
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}
#[cfg(not(unix))]
fn same_file(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    true
}
fn read(path: &Path, limits: &ScanLimits) -> Result<Vec<u8>> {
    let max = limits.max_file_size;
    let mut data = Vec::new();
    open_checked(path, limits)?
        .take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::ReadFailed)?;
    if data.len() as u64 > max {
        return Err(Error::FileTooLarge { limit: max });
    }
    Ok(data)
}
/// Appends the next chunk of at most `chunk` bytes from `reader` to `buf`.
/// Returns the number of bytes read; 0 at the end of input.
fn next_chunk(reader: &mut dyn Read, buf: &mut Vec<u8>, chunk: usize) -> Result<usize> {
    (&mut *reader)
        .take(chunk.max(1) as u64)
        .read_to_end(buf)
        .map_err(|_| Error::ReadFailed)
}
/// Feeds `reader` to `hasher` in chunks of at most `chunk` bytes.
/// Returns the number of bytes read.
fn hash_into(hasher: &mut Sha256, reader: &mut dyn Read, chunk: usize) -> Result<u64> {
    let mut buf = Vec::with_capacity(chunk.clamp(1, CHUNK));
    let mut total = 0;
    loop {
        buf.clear();
        let n = next_chunk(reader, &mut buf, chunk)?;
        if n == 0 {
            return Ok(total);
        }
        hasher.update(&buf);
        total += n as u64;
    }
}
/// SHA-256 of `reader`, read in chunks of at most `chunk` bytes. Exposed for tests.
#[doc(hidden)]
pub fn hash_reader(reader: &mut dyn Read, chunk: usize) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hash_into(&mut hasher, reader, chunk)?;
    Ok(hasher.finalize().into())
}
/// Extensionless file names that usually hold credentials or configuration.
const TEXT_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    ".npmrc",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".pypirc",
    ".git-credentials",
    ".gitconfig",
    ".htpasswd",
    "dockerfile",
    "makefile",
];
/// Lowercase extension of a file name: the text after its last dot, unless
/// the dot is the first character (`.npmrc` has none, like `Path::extension`).
fn extension(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 => name[i + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}
/// Files scanned as plain text by name or extension, whatever their content.
/// `name` may be a path inside an archive; only its last component is used.
/// Shared by files on disk and archive members.
pub(crate) fn is_text(name: &str) -> bool {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.to_ascii_lowercase();
    base.starts_with(".env")
        || TEXT_NAMES.contains(&base.as_str())
        || matches!(
            extension(&base).as_str(),
            "env"
                | "txt"
                | "md"
                | "csv"
                | "json"
                | "py"
                | "js"
                | "ts"
                | "tsx"
                | "rs"
                | "java"
                | "cpp"
                | "c"
                | "go"
                | "toml"
                | "yaml"
                | "yml"
                | "sh"
                | "ini"
                | "cfg"
                | "conf"
                | "properties"
                | "xml"
                | "html"
                | "htm"
                | "log"
                | "sql"
                | "tf"
                | "tfvars"
                | "pem"
                | "key"
        )
}
/// Whether `first`, the first chunk of a file of another type, looks like
/// text: non-empty valid UTF-8 without NUL or other control characters
/// except tab, line breaks, form feed and escape. When `full` is set more
/// bytes follow, so a multi-byte character split at the end is allowed.
fn looks_like_text(first: &[u8], full: bool) -> bool {
    let utf8 = match std::str::from_utf8(first) {
        Ok(_) => true,
        // `error_len` is `None` only for an incomplete character at the end.
        Err(e) => full && e.error_len().is_none(),
    };
    !first.is_empty()
        && utf8
        && first
            .iter()
            .all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b))
}
fn decode(data: &[u8], limits: &ScanLimits) -> Result<RgbaImage> {
    let mut d = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| Error::FormatError)?
        .into_decoder()
        .map_err(|_| Error::InvalidImage)?;
    let (w, h) = d.dimensions();
    if u64::from(w) * u64::from(h) > limits.max_image_pixels {
        return Err(Error::ImageTooLarge {
            limit: limits.max_image_pixels,
        });
    }
    let orientation = d.orientation().map_err(|_| Error::OrientationError)?;
    let mut img = image::DynamicImage::from_decoder(d).map_err(|_| Error::DecodeFailed)?;
    img.apply_orientation(orientation);
    Ok(img.into_rgba8())
}
fn png(img: &RgbaImage) -> Result<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png)
        .map_err(|_| Error::EncodeFailed)?;
    Ok(out.into_inner())
}
impl Entry {
    fn current(&self) -> Result<Vec<u8>> {
        let bytes = read(&self.path, &self.limits)?;
        if self.fingerprint.map(|f| f.hash) != Some(Sha256::digest(&bytes).into()) {
            return Err(Error::SourceChanged);
        }
        Ok(bytes)
    }
    pub fn preview(&self) -> Result<String> {
        if !self.image {
            return Err(Error::NoImage);
        }
        Ok(base64::engine::general_purpose::STANDARD
            .encode(png(&decode(&self.current()?, &self.limits)?)?))
    }
    /// Reads `file`, the opened `self.path`, and inspects it. Text files are
    /// streamed in chunks of at most `CHUNK` bytes through the scanner, the
    /// hasher and, when Gitleaks is configured, a temporary copy used as its
    /// stdin. ZIP, PDF and image files are read in full. On success `size`
    /// and `hash` are set and inspection problems are recorded in `status`.
    /// A read failure returns the error and leaves `size` and `hash` unset.
    fn load(&mut self, file: &File, cancel: &AtomicBool) -> Result<()> {
        let max = self.limits.max_file_size;
        let mut reader = file.take(max + 1);
        let mut first = Vec::new();
        next_chunk(&mut reader, &mut first, CHUNK)?;
        let ext = self.ext();
        if first.starts_with(b"PK\x03\x04")
            || first.starts_with(b"%PDF-")
            || image::guess_format(&first).is_ok()
        {
            let mut data = first;
            reader
                .read_to_end(&mut data)
                .map_err(|_| Error::ReadFailed)?;
            if data.len() as u64 > max {
                return Err(Error::FileTooLarge { limit: max });
            }
            self.size = data.len() as u64;
            self.set_hash(Sha256::digest(&data).into());
            if let Err(e) = self.inspect(&data, &ext, cancel) {
                self.status = Status::Failed(e)
            }
            return Ok(());
        }
        if is_text(&self.name) || looks_like_text(&first, first.len() == CHUNK) {
            return self.stream_text(first, &mut reader, file, &ext, gitleaks::command(), cancel);
        }
        let mut hasher = Sha256::new();
        hasher.update(&first);
        let size = first.len() as u64 + hash_into(&mut hasher, &mut reader, CHUNK)?;
        if size > max {
            return Err(Error::FileTooLarge { limit: max });
        }
        self.size = size;
        self.set_hash(hasher.finalize().into());
        self.status = Status::Failed(Error::Unsupported);
        Ok(())
    }
    /// Records the hash of the scanned bytes with the current `size`. The
    /// walk loop fills in the modification time.
    fn set_hash(&mut self, hash: [u8; 32]) {
        self.fingerprint = Some(Fingerprint {
            size: self.size,
            modified: None,
            hash,
        });
    }
    fn ext(&self) -> String {
        self.path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
    }
    /// Streams a text file through the scanner, the hasher and, when
    /// `gitleaks` is a command, a temporary copy passed directly as its stdin.
    fn stream_text(
        &mut self,
        first: Vec<u8>,
        reader: &mut dyn Read,
        file: &File,
        ext: &str,
        gitleaks: Result<Option<std::process::Command>>,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let limits = self.limits;
        // The copy Gitleaks reads, so it sees exactly the scanned bytes.
        let mut copy = match gitleaks {
            Ok(Some(_)) => Some(tempfile::tempfile().map_err(|_| Error::TempUnavailable)),
            _ => None,
        };
        let mut lines = gitleaks::LineIndex::new();
        let mut scanner = Some(TextScanner::new(
            detect::rules(),
            MAX_MATCH,
            limits.max_findings,
        ));
        let mut failure = None;
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut chunk = first;
        loop {
            hasher.update(&chunk);
            size += chunk.len() as u64;
            if let Some(s) = &mut scanner {
                if let Err(e) = s.push(&chunk) {
                    // Keep reading for the size and hash only.
                    failure = Some(e);
                    scanner = None;
                    copy = None;
                }
            }
            if let Some(Ok(f)) = &mut copy {
                if f.write_all(&chunk).is_err() {
                    copy = Some(Err(Error::TempWriteFailed));
                }
                lines.push(&chunk);
            }
            chunk.clear();
            if next_chunk(reader, &mut chunk, CHUNK)? == 0 {
                break;
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
        }
        if size > limits.max_file_size {
            return Err(Error::FileTooLarge {
                limit: limits.max_file_size,
            });
        }
        self.size = size;
        self.set_hash(hasher.finalize().into());
        let found = match failure.map_or_else(|| scanner.unwrap().finish(), Err) {
            Ok(found) => found,
            Err(e) => {
                self.status = Status::Failed(e);
                return Ok(());
            }
        };
        self.findings = found.list;
        let extended = match gitleaks {
            Ok(None) => Ok(()),
            Err(e) => Err(e),
            Ok(Some(cmd)) => copy.unwrap().and_then(|copy| {
                let read_back = |r: std::ops::Range<usize>| segment(file, &copy, r);
                gitleaks::extend(
                    cmd,
                    &copy,
                    &lines,
                    &read_back,
                    &mut self.findings,
                    &limits,
                    cancel,
                )
            }),
        };
        match extended {
            Ok(()) => {}
            // Cancelled like a cancelled read, not a Gitleaks failure.
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(Error::SourceChanged) => {
                self.findings.clear();
                self.status = Status::Failed(Error::SourceChanged);
                return Ok(());
            }
            Err(_) => {
                self.status = Status::Failed(Error::GitleaksScanFailed);
                return Ok(());
            }
        }
        let max = limits.max_findings;
        self.status = if self.findings.len() > max {
            Status::Partial(Partial::FindingLimit { limit: max })
        } else if matches!(ext, "json" | "csv") {
            Status::Partial(Partial::RawText)
        } else {
            Status::Inspected
        };
        self.editable = self.findings.len() <= max;
        Ok(())
    }
    /// Inspects a fully read ZIP, PDF or image file.
    fn inspect(&mut self, data: &[u8], ext: &str, cancel: &AtomicBool) -> Result<()> {
        let limits = self.limits;
        if data.starts_with(b"PK\x03\x04") {
            self.archive(data, 1, &mut documents::Budget::default(), cancel)?;
            self.status = Status::Partial(Partial::Archive);
            return Ok(());
        }
        if data.starts_with(b"%PDF-") {
            let text = ocr::run(
                "pdftotext",
                &["-enc", "UTF-8", "-", "-"],
                &mut &data[..],
                cancel,
            )?;
            self.findings = detect::find(&text, &limits);
            // Like text files: at most one finding past the limit is kept,
            // and reaching it is reported instead of the PDF coverage note.
            let max = limits.max_findings;
            self.findings.truncate(max + 1);
            self.status = Status::Partial(if self.findings.len() > max {
                Partial::FindingLimit { limit: max }
            } else {
                Partial::PdfTextLayer
            });
            return Ok(());
        }
        let format = image::guess_format(data).map_err(|_| Error::Unsupported)?;
        if !matches!(
            format,
            ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
        ) {
            return Err(Error::Unsupported);
        }
        let img = decode(data, &limits)?;
        self.image = true;
        self.editable = true;
        let tags = documents::metadata(data, cancel);
        let available = tags.is_ok();
        self.metadata = tags.unwrap_or_default();
        self.findings = ocr::scan(&img, &limits, cancel)?;
        self.status = Status::Partial(if !format.extensions_str().contains(&ext) {
            Partial::ExtensionMismatch
        } else if available {
            Partial::OcrMetadata
        } else {
            Partial::MetadataUnavailable
        });
        Ok(())
    }
}
/// Reads `range` back from the source file for Gitleaks result mapping. The
/// bytes must equal the scanned copy, otherwise the file changed.
fn segment(source: &File, copy: &File, range: std::ops::Range<usize>) -> Result<String> {
    let at = |mut f: &File| -> Option<Vec<u8>> {
        f.seek(SeekFrom::Start(range.start as u64)).ok()?;
        let mut buf = vec![0; range.len()];
        f.read_exact(&mut buf).ok()?;
        Some(buf)
    };
    let scanned = at(copy).ok_or(Error::ReadFailed)?;
    if at(source).as_ref() != Some(&scanned) {
        return Err(Error::SourceChanged);
    }
    String::from_utf8(scanned).map_err(|_| Error::SourceChanged)
}
#[derive(Default, Serialize)]
pub struct Session {
    pub links: Vec<Link>,
    pub groups: Vec<Vec<usize>>,
    pub advice: String,
    pub files: Vec<Entry>,
    #[serde(serialize_with = "error::serialize_message")]
    pub stopped: Option<Error>,
    /// Limits the session was scanned with. Kept in memory only.
    #[serde(skip)]
    pub limits: ScanLimits,
    /// Scanned roots, for rescans. Kept in memory only.
    #[serde(skip)]
    roots: Vec<PathBuf>,
    /// Limits and Gitleaks identity of the scan. Kept in memory only.
    #[serde(skip)]
    config: Option<ScanConfig>,
    /// Policy profile last applied by `prioritize`. Kept in memory only.
    #[serde(skip)]
    policy: String,
}
impl Session {
    pub fn anonymous(&self) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self).map_err(|_| Error::ReportFailed)?;
        for (n, f) in value["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            f["members"] = serde_json::json!([]);
            f["name"] = format!("File {}", n + 1).into()
        }
        Ok(value)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entry_status_and_outcome() {
        let json = |status| {
            serde_json::to_value(Entry {
                status,
                ..Default::default()
            })
            .unwrap()
        };
        let v = json(Status::Partial(Partial::RawText));
        assert_eq!(v["status"], "Partial · raw text only");
        assert_eq!(
            v["outcome"],
            serde_json::json!({"state": "partial", "code": "raw_text"})
        );
        let v = json(Status::Failed(Error::NotUtf8));
        assert_eq!(v["status"], "Not UTF-8");
        assert_eq!(
            v["outcome"],
            serde_json::json!({"state": "failed", "code": "not_utf8", "class": "unsupported"})
        );
        let v = json(Status::Failed(Error::GitleaksScanFailed));
        assert_eq!(v["status"], "Partial · Gitleaks scan failed");
        assert_eq!(json(Status::Inspected)["outcome"]["state"], "inspected");
        assert_eq!(
            json(Status::Partial(Partial::FindingLimit { limit: 5 }))["status"],
            "Partial · finding limit (5)"
        );
        let keys: Vec<_> = json(Status::Inspected)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(keys.contains(&"status".into()) && keys.contains(&"outcome".into()));
    }
    #[test]
    fn streamed_hash_equals_whole_hash() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let whole: [u8; 32] = Sha256::digest(&data).into();
        for chunk in [0, 1, 7, 4096, CHUNK] {
            assert_eq!(hash_reader(&mut data.as_slice(), chunk).unwrap(), whole);
        }
    }
    #[test]
    fn large_text_streams_across_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.txt");
        // A finding straddles the first chunk boundary, after a multi-byte character.
        let mut text = "é".repeat((CHUNK - 10) / 2);
        text.push_str(" jane.doe@example.com password = hunter2secret\n");
        text.push_str(&"filler line\n".repeat(200_000));
        text.push_str("x@y.io   \n\n");
        std::fs::write(&path, &text).unwrap();
        let s = Session::scan(
            vec![path.clone(), path.clone()],
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let file = &s.files[0];
        assert!(matches!(file.status, Status::Inspected), "{}", file.status);
        assert_eq!(file.size, text.len() as u64);
        assert_eq!(
            file.fingerprint.unwrap().hash,
            <[u8; 32]>::from(Sha256::digest(text.as_bytes()))
        );
        assert_eq!(s.files[1].duplicate, Some(0));
        let mut whole = TextScanner::new(detect::rules(), MAX_MATCH, 1000);
        whole.push(text.as_bytes()).unwrap();
        let expected: Vec<_> = whole
            .finish()
            .unwrap()
            .list
            .into_iter()
            .map(|f| (f.start, f.value))
            .collect();
        let got: Vec<_> = file
            .findings
            .iter()
            .map(|f| (f.start, f.value.clone()))
            .collect();
        assert_eq!(got, expected);
        assert!(got.iter().any(|(_, v)| v == "jane.doe@example.com"));
        assert!(got.iter().any(|(_, v)| v == "x@y.io"));
        for (start, value) in &got {
            assert_eq!(&text[*start..start + value.len()], value);
        }
    }
    #[test]
    fn invalid_text_is_still_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![b'a'; CHUNK + 5];
        bytes[3] = 0xff;
        let path = dir.path().join("bad.txt");
        std::fs::write(&path, &bytes).unwrap();
        let other = dir.path().join("same.bin");
        std::fs::write(&other, &bytes).unwrap();
        let s = Session::scan(
            vec![path, other],
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        assert_eq!(s.files[0].status, Status::Failed(Error::NotUtf8));
        assert_eq!(s.files[0].size, bytes.len() as u64);
        assert!(s.files[0].findings.is_empty());
        assert_eq!(s.files[1].status, Status::Failed(Error::Unsupported));
        assert_eq!(s.files[1].duplicate, Some(0));
    }
    #[test]
    fn changed_segment_is_source_changed() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            File::open(path).unwrap()
        };
        let source = write("source.txt", "line one\nsecret two\n");
        let copy = write("copy.txt", "line one\nsecret two\n");
        assert_eq!(segment(&source, &copy, 9..20).unwrap(), "secret two\n");
        let changed = write("changed.txt", "line one\nsecret 2\n");
        assert_eq!(segment(&changed, &copy, 9..20), Err(Error::SourceChanged));
        assert_eq!(segment(&changed, &copy, 0..9).unwrap(), "line one\n");
    }
    #[test]
    fn opened_file_is_checked_again() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("small.txt");
        let other = dir.path().join("other.txt");
        std::fs::write(&small, "abc").unwrap();
        std::fs::write(&other, "abc").unwrap();
        let limits = ScanLimits::default();
        let meta = small.symlink_metadata().unwrap();
        assert!(check_opened(&meta, &File::open(&small).unwrap(), &limits).is_ok());
        // The file grew past the limit after its path was checked.
        let tight = ScanLimits {
            max_file_size: 3,
            ..limits
        };
        let file = open_checked(&small, &tight).unwrap();
        std::fs::write(&small, "abcd").unwrap();
        assert_eq!(
            check_opened(&meta, &file, &tight),
            Err(Error::FileTooLarge { limit: 3 })
        );
        // The path was replaced by another file after it was checked.
        #[cfg(unix)]
        assert_eq!(
            check_opened(&meta, &File::open(&other).unwrap(), &limits),
            Err(Error::SkippedSpecialFile)
        );
    }
    #[test]
    fn cancel_during_gitleaks_is_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("short.txt");
        std::fs::write(&path, "one chunk only\n").unwrap();
        let file = File::open(&path).unwrap();
        let mut entry = Entry {
            name: "short.txt".into(),
            path,
            limits: ScanLimits::default(),
            ..Default::default()
        };
        let mut first = Vec::new();
        next_chunk(&mut &file, &mut first, CHUNK).unwrap();
        // Any command: it is killed as soon as it starts.
        let cmd = std::process::Command::new(std::env::current_exe().unwrap());
        let result = entry.stream_text(
            first,
            &mut &file,
            &file,
            "txt",
            Ok(Some(cmd)),
            &AtomicBool::new(true),
        );
        assert_eq!(result, Err(Error::Cancelled));
    }
    #[test]
    fn screenshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shot.png");
        let bytes = include_bytes!("../../../tests/fixtures/synthetic.png");
        std::fs::write(&path, bytes).unwrap();
        let s = Session::scan(
            vec![path.clone()],
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let file = &s.files[0];
        assert_eq!(file.findings.len(), 1, "{}", file.status);
        assert!(!serde_json::to_string(&s).unwrap().contains("alex"));
        assert!(file.findings[0].area.unwrap().x < 246);
        let receipt = file.export(&[0], &[], dir.path()).unwrap();
        assert_eq!(receipt.remaining, 0);
        let limits = ScanLimits::default();
        let result = decode(
            &read(&dir.path().join(receipt.copy), &limits).unwrap(),
            &limits,
        )
        .unwrap();
        assert_eq!(result.get_pixel(330, 112).0, [0, 0, 0, 255]);
        assert_eq!(read(&path, &limits).unwrap(), bytes);
        std::fs::write(path, "different").unwrap();
        assert!(file.export(&[0], &[], dir.path()).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
