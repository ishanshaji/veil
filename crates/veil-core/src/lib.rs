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
pub type Result<T> = std::result::Result<T, &'static str>;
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
    pub status: String,
    pub size: u64,
    pub findings: Vec<Finding>,
    pub duplicate: Option<usize>,
    pub image: bool,
    pub editable: bool,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    hash: [u8; 32],
}
fn read(path: &Path) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(|_| "Unavailable")?;
    if !meta.is_file() {
        return Err("Skipped link or special file");
    }
    if meta.len() > 100_000_000 {
        return Err("Over 100 MB");
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(100_000_001).read_to_end(&mut data))
        .map_err(|_| "Read failed")?;
    if data.len() > 100_000_000 {
        return Err("Over 100 MB");
    }
    Ok(data)
}
fn decode(data: &[u8]) -> Result<RgbaImage> {
    let mut d = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "Format error")?
        .into_decoder()
        .map_err(|_| "Invalid image")?;
    let (w, h) = d.dimensions();
    if u64::from(w) * u64::from(h) > 50_000_000 {
        return Err("Over 50 MP");
    }
    let orientation = d.orientation().map_err(|_| "Orientation error")?;
    let mut img = image::DynamicImage::from_decoder(d).map_err(|_| "Decode failed")?;
    img.apply_orientation(orientation);
    Ok(img.into_rgba8())
}
fn png(img: &RgbaImage) -> Result<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png)
        .map_err(|_| "Encode failed")?;
    Ok(out.into_inner())
}
impl Entry {
    fn current(&self) -> Result<Vec<u8>> {
        let bytes = read(&self.path)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.hash {
            return Err("Source changed. Scan again.");
        }
        Ok(bytes)
    }
    pub fn preview(&self) -> Result<String> {
        if !self.image {
            return Err("No image");
        }
        Ok(base64::engine::general_purpose::STANDARD.encode(png(&decode(&self.current()?)?)?))
    }
    fn inspect(&mut self, data: &[u8], cancel: &AtomicBool) -> Result<()> {
        let ext = self
            .path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if data.starts_with(b"PK\x03\x04") {
            self.archive(data, 1, &mut documents::Budget::default(), cancel)?;
            self.status = "Partial · archive text and XML only".into();
            return Ok(());
        }
        if data.starts_with(b"%PDF-") {
            let text = ocr::run("pdftotext", &["-enc", "UTF-8", "-", "-"], data, cancel)?;
            self.findings = detect::find(&text);
            self.status = "Partial · PDF text layer only".into();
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
            let text = std::str::from_utf8(data).map_err(|_| "Not UTF-8")?;
            if text.contains('\0') || text.starts_with("%PDF-") || text.starts_with("PK\x03\x04") {
                return Err("Extension mismatch");
            }
            self.findings = detect::find(text);
            if gitleaks::extend(text, &mut self.findings, cancel).is_err() {
                return Err("Partial · Gitleaks scan failed");
            }
            self.status = if self.findings.len() > 1000 {
                "Partial · finding limit"
            } else if matches!(ext.as_str(), "json" | "csv") {
                "Partial · raw text only"
            } else {
                "Inspected"
            }
            .into();
            self.editable = self.findings.len() <= 1000;
            return Ok(());
        }
        let format = image::guess_format(data).map_err(|_| "Unsupported")?;
        if !matches!(
            format,
            ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
        ) {
            return Err("Unsupported");
        }
        let img = decode(data)?;
        self.image = true;
        self.editable = true;
        let tags = documents::metadata(data, cancel);
        let available = tags.is_ok();
        self.metadata = tags.unwrap_or_default();
        self.findings = ocr::scan(&img, cancel)?;
        self.status = if !format.extensions_str().contains(&ext.as_str()) {
            "Partial · extension mismatch"
        } else {
            if available {
                "Partial · English OCR + metadata"
            } else {
                "Partial · metadata unavailable"
            }
        }
        .into();
        Ok(())
    }
}
#[derive(Default, Serialize)]
pub struct Session {
    pub links: Vec<Link>,
    pub groups: Vec<Vec<usize>>,
    pub advice: String,
    pub files: Vec<Entry>,
    pub stopped: Option<&'static str>,
}
impl Session {
    pub fn anonymous(&self) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self).map_err(|_| "Report failed")?;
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
    pub fn scan(paths: Vec<PathBuf>, cancel: &AtomicBool, progress: impl Fn(usize)) -> Self {
        let mut s = Self::default();
        let mut seen = std::collections::HashMap::new();
        let mut total = 0;
        for item in paths
            .into_iter()
            .flat_map(|p| walkdir::WalkDir::new(p).follow_root_links(false))
        {
            if cancel.load(Ordering::Relaxed) {
                s.stopped = Some("Cancelled");
                break;
            }
            let id = s.files.len();
            if id >= 10000 {
                s.stopped = Some("File limit");
                break;
            }
            let Ok(item) = item else {
                s.files.push(Entry {
                    status: "Inaccessible".into(),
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
                ..Default::default()
            };
            match read(&e.path) {
                Ok(bytes) => {
                    e.size = bytes.len() as u64;
                    total += e.size;
                    if total > 1_000_000_000 {
                        s.stopped = Some("Batch over 1 GB");
                        break;
                    }
                    e.hash = Sha256::digest(&bytes).into();
                    let first = *seen.entry(e.hash).or_insert(id);
                    if first != id {
                        e.duplicate = Some(first)
                    }
                    if let Err(msg) = e.inspect(&bytes, cancel) {
                        e.status = msg.into()
                    }
                }
                Err(msg) => e.status = msg.into(),
            }
            s.files.push(e);
            progress(id + 1);
        }
        s.correlate();
        s.prioritize("general").unwrap();
        s
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn screenshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shot.png");
        let bytes = include_bytes!("../../../tests/fixtures/synthetic.png");
        std::fs::write(&path, bytes).unwrap();
        let s = Session::scan(vec![path.clone()], &AtomicBool::new(false), |_| {});
        let file = &s.files[0];
        assert_eq!(file.findings.len(), 1, "{}", file.status);
        assert!(!serde_json::to_string(&s).unwrap().contains("alex"));
        assert!(file.findings[0].area.unwrap().x < 246);
        let receipt = file.export(&[0], &[], dir.path()).unwrap();
        assert_eq!(receipt.remaining, 0);
        let result = decode(&read(&dir.path().join(receipt.copy)).unwrap()).unwrap();
        assert_eq!(result.get_pixel(330, 112).0, [0, 0, 0, 255]);
        assert_eq!(read(&path).unwrap(), bytes);
        std::fs::write(path, "different").unwrap();
        assert!(file.export(&[0], &[], dir.path()).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
