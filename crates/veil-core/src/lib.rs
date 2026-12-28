mod gitleaks;
mod process;
pub use gitleaks::doctor as gitleaks_version;
mod report;
use base64::Engine;
use image::{ImageDecoder, ImageFormat, ImageReader, RgbaImage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Read},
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
    #[serde(skip)]
    hash: [u8; 32],
    /// Limits of the scan that produced this entry, reused by preview and export.
    #[serde(skip)]
    limits: ScanLimits,
}
fn read(path: &Path, limits: &ScanLimits) -> Result<Vec<u8>> {
    let max = limits.max_file_size;
    let meta = path.symlink_metadata().map_err(|_| Error::Unavailable)?;
    if !meta.is_file() {
        return Err(Error::SkippedSpecialFile);
    }
    if meta.len() > max {
        return Err(Error::FileTooLarge { limit: max });
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut data))
        .map_err(|_| Error::ReadFailed)?;
    if data.len() as u64 > max {
        return Err(Error::FileTooLarge { limit: max });
    }
    Ok(data)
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
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.hash {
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
    fn inspect(&mut self, data: &[u8], cancel: &AtomicBool) -> Result<()> {
        let limits = self.limits;
        let ext = self
            .path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if data.starts_with(b"PK\x03\x04") {
            self.archive(data, 1, &mut documents::Budget::default(), cancel)?;
            self.status = Status::Partial(Partial::Archive);
            return Ok(());
        }
        if data.starts_with(b"%PDF-") {
            let text = ocr::run("pdftotext", &["-enc", "UTF-8", "-", "-"], data, cancel)?;
            self.findings = detect::find(&text, &limits);
            self.status = Status::Partial(Partial::PdfTextLayer);
            return Ok(());
        }
        if image::guess_format(data).is_err()
            && (self.name == ".env"
                || matches!(
                    ext.as_str(),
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
                ))
        {
            let text = std::str::from_utf8(data).map_err(|_| Error::NotUtf8)?;
            if text.contains('\0') || text.starts_with("%PDF-") || text.starts_with("PK\x03\x04") {
                return Err(Error::ExtensionMismatch);
            }
            self.findings = detect::find(text, &limits);
            if gitleaks::extend(text, &mut self.findings, &limits, cancel).is_err() {
                return Err(Error::GitleaksScanFailed);
            }
            let max = limits.max_findings;
            self.status = if self.findings.len() > max {
                Status::Partial(Partial::FindingLimit { limit: max })
            } else if matches!(ext.as_str(), "json" | "csv") {
                Status::Partial(Partial::RawText)
            } else {
                Status::Inspected
            };
            self.editable = self.findings.len() <= max;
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
        self.status = Status::Partial(if !format.extensions_str().contains(&ext.as_str()) {
            Partial::ExtensionMismatch
        } else if available {
            Partial::OcrMetadata
        } else {
            Partial::MetadataUnavailable
        });
        Ok(())
    }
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
    /// Scans `paths` with `limits`. Invalid limits are rejected before any file is read.
    pub fn scan(
        paths: Vec<PathBuf>,
        limits: ScanLimits,
        cancel: &AtomicBool,
        progress: impl Fn(usize),
    ) -> Result<Self> {
        limits.validate()?;
        let mut s = Self {
            limits,
            ..Self::default()
        };
        let mut seen = std::collections::HashMap::new();
        let mut total = 0;
        for item in paths
            .into_iter()
            .flat_map(|p| walkdir::WalkDir::new(p).follow_root_links(false))
        {
            if cancel.load(Ordering::Relaxed) {
                s.stopped = Some(Error::Cancelled);
                break;
            }
            let id = s.files.len();
            if id >= limits.max_files {
                s.stopped = Some(Error::FileLimit {
                    limit: limits.max_files,
                });
                break;
            }
            let Ok(item) = item else {
                s.files.push(Entry {
                    status: Status::Failed(Error::Inaccessible),
                    limits,
                    ..Default::default()
                });
                continue;
            };
            if item.file_type().is_dir() {
                continue;
            }
            let mut e = Entry {
                name: item.file_name().to_string_lossy().into(),
                path: item.into_path(),
                limits,
                ..Default::default()
            };
            match read(&e.path, &limits) {
                Ok(bytes) => {
                    e.size = bytes.len() as u64;
                    total += e.size;
                    if total > limits.max_batch_size {
                        s.stopped = Some(Error::BatchTooLarge {
                            limit: limits.max_batch_size,
                        });
                        break;
                    }
                    e.hash = Sha256::digest(&bytes).into();
                    let first = *seen.entry(e.hash).or_insert(id);
                    if first != id {
                        e.duplicate = Some(first)
                    }
                    if let Err(msg) = e.inspect(&bytes, cancel) {
                        e.status = Status::Failed(msg)
                    }
                }
                Err(msg) => e.status = Status::Failed(msg),
            }
            s.files.push(e);
            progress(id + 1);
        }
        s.correlate();
        s.prioritize("general").unwrap();
        Ok(s)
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
