use super::*;
pub fn metadata(bytes: &[u8], stop: &AtomicBool) -> Result<Vec<String>> {
    let output = ocr::run(
        "exiftool",
        &[
            "-config",
            "",
            "-j",
            "-GPSLatitude",
            "-GPSLongitude",
            "-Artist",
            "-Author",
            "-Comment",
            "-Software",
            "-DateTimeOriginal",
            "-SerialNumber",
            "-Make",
            "-Model",
            "-ThumbnailImage",
            "-Copyright",
            "-",
        ],
        bytes,
        stop,
    )?;
    let data: serde_json::Value = serde_json::from_str(&output).map_err(|_| "Invalid metadata")?;
    Ok(data[0]
        .as_object()
        .ok_or("Invalid metadata")?
        .keys()
        .filter(|s| *s != "SourceFile")
        .cloned()
        .collect())
}
fn xml(bytes: &[u8]) -> Result<String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_reader(bytes);
    let mut out = String::new();
    loop {
        match reader.read_event().map_err(|_| "Unreadable XML")? {
            Event::Text(t) => {
                out.push_str(&t.decode().map_err(|_| "Invalid XML text")?);
                out.push(' ')
            }
            Event::DocType(_) => return Err("Skipped XML with DTD"),
            Event::Eof => return Ok(out),
            _ => {}
        }
    }
}
#[derive(Default)]
pub struct Budget {
    bytes: u64,
    count: usize,
}
impl Entry {
    pub fn archive(
        &mut self,
        data: &[u8],
        depth: u8,
        b: &mut Budget,
        cancel: &AtomicBool,
    ) -> Result<()> {
        if depth > 3 {
            return Err("Archive depth limit");
        }
        let mut archive = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| "Unreadable ZIP")?;
        for n in 0..archive.len() {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled");
            }
            b.count += 1;
            if b.count > 10000 || self.findings.len() >= 1000 {
                return Err("Archive entry or finding limit");
            }
            let Ok(file) = archive.by_index(n) else {
                self.members.push("Encrypted or inaccessible".into());
                continue;
            };
            if file.is_dir() {
                continue;
            }
            let name = file.name().to_owned();
            let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if file.is_symlink() || file.size() > 16_000_000 {
                self.members.push(format!("Skipped · {name}"));
                continue;
            }
            let limit = (500_000_000 - b.bytes).min(16_000_000);
            if file.size() > limit {
                return Err("Archive expansion limit");
            }
            let mut bytes = Vec::new();
            file.take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "Archive read failed")?;
            if bytes.len() as u64 > limit {
                return Err("Archive expansion limit");
            }
            b.bytes += bytes.len() as u64;
            if bytes.starts_with(b"PK\x03\x04") {
                self.members.push(format!("Archive · {name}"));
                self.archive(&bytes, depth + 1, b, cancel)?;
                continue;
            }
            let text = match ext.as_str() {
                "xml" => xml(&bytes)?,
                "txt" | "md" | "csv" | "json" | "env" | "py" | "js" | "rs" => {
                    String::from_utf8(bytes).map_err(|_| "Invalid archive text")?
                }
                _ => {
                    self.members.push(format!("Unsupported · {name}"));
                    continue;
                }
            };
            let mut hits = detect::find(&text, None, "high");
            for hit in &mut hits {
                hit.member = Some(self.members.len())
            }
            self.members
                .push(format!("{} findings · {name}", hits.len()));
            self.findings.extend(hits);
        }
        Ok(())
    }
}
