use super::*;
/// Tags queried by group, so creator data in XMP and IPTC is reported along
/// with EXIF. Only tag names are kept, never values.
const METADATA_TAGS: &[&str] = &[
    "-GPS:all",
    "-XMP-dc:all",
    "-IPTC:all",
    "-EXIF:Artist",
    "-EXIF:UserComment",
    "-EXIF:ImageDescription",
    "-EXIF:XPAuthor",
    "-EXIF:XPComment",
    "-EXIF:OwnerName",
    "-EXIF:CameraOwnerName",
    "-EXIF:SerialNumber",
    "-EXIF:LensSerialNumber",
    "-EXIF:HostComputer",
    "-EXIF:Software",
    "-EXIF:DateTimeOriginal",
    "-EXIF:Make",
    "-EXIF:Model",
    "-ThumbnailImage",
    "-Copyright",
    "-Comment",
    "-Author",
];
pub fn metadata(bytes: &[u8], stop: &AtomicBool) -> Result<Vec<String>> {
    let mut args = vec!["-config", "", "-j"];
    args.extend_from_slice(METADATA_TAGS);
    args.push("-");
    let output = ocr::run("exiftool", &args, &mut &bytes[..], stop)?;
    let data: serde_json::Value =
        serde_json::from_str(&output).map_err(|_| Error::InvalidMetadata)?;
    Ok(data[0]
        .as_object()
        .ok_or(Error::InvalidMetadata)?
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
        match reader.read_event().map_err(|_| Error::UnreadableXml)? {
            Event::Text(t) => {
                out.push_str(&t.decode().map_err(|_| Error::InvalidXmlText)?);
                out.push(' ')
            }
            Event::DocType(_) => return Err(Error::SkippedXmlDtd),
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
        let limits = self.limits;
        if depth > limits.max_archive_depth {
            return Err(Error::ArchiveDepth {
                limit: limits.max_archive_depth,
            });
        }
        let expanded = limits.max_archive_expanded;
        let mut archive =
            zip::ZipArchive::new(Cursor::new(data)).map_err(|_| Error::UnreadableZip)?;
        for n in 0..archive.len() {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            b.count += 1;
            if b.count > 10000 || self.findings.len() >= limits.max_findings {
                return Err(Error::ArchiveEntryOrFindingLimit);
            }
            let Ok(file) = archive.by_index(n) else {
                self.members.push("Encrypted or inaccessible".into());
                continue;
            };
            if file.is_dir() {
                continue;
            }
            let name = file.name().to_owned();
            let ext = extension(name.rsplit('/').next().unwrap_or(&name));
            if file.is_symlink() || file.size() > 16_000_000 {
                self.members.push(format!("Skipped · {name}"));
                continue;
            }
            let limit = expanded.saturating_sub(b.bytes).min(16_000_000);
            if file.size() > limit {
                return Err(Error::ArchiveExpansion { limit: expanded });
            }
            let mut bytes = Vec::new();
            file.take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::ArchiveReadFailed)?;
            if bytes.len() as u64 > limit {
                return Err(Error::ArchiveExpansion { limit: expanded });
            }
            b.bytes += bytes.len() as u64;
            if bytes.starts_with(b"PK\x03\x04") {
                self.members.push(format!("Archive · {name}"));
                self.archive(&bytes, depth + 1, b, cancel)?;
                continue;
            }
            let text = if ext == "xml" {
                xml(&bytes)
            } else if is_text(&name) {
                String::from_utf8(bytes).map_err(|_| Error::InvalidArchiveText)
            } else {
                self.members.push(format!("Unsupported · {name}"));
                continue;
            };
            // One unreadable member, such as Latin-1 text or XML with a DTD,
            // does not stop the rest of the archive from being scanned.
            let Ok(text) = text else {
                self.members.push(format!("Skipped · {name}"));
                continue;
            };
            let mut hits = detect::find(&text, &limits);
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
