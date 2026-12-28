use super::*;
use std::io::Write;
/// Limits for reading back a copy Veil just wrote. A redacted copy can be a few
/// bytes larger than its source, so it is checked against the ceiling instead of
/// the configured file size.
const OWN_COPY: ScanLimits = ScanLimits::CEILING;
#[derive(Serialize)]
pub struct Receipt {
    pub copy: String,
    pub regions: usize,
    pub remaining: usize,
}
impl Entry {
    pub fn export(&self, ids: &[usize], manual: &[Rect], dir: &Path) -> Result<Receipt> {
        if !self.editable {
            return Err(Error::DetectionOnly);
        }
        if !self.image {
            return self.export_text(ids, dir);
        }
        let limits = &self.limits;
        let mut img = decode(&self.current()?, limits)?;
        let mut areas = manual.to_vec();
        for id in ids {
            areas.push(
                self.findings
                    .get(*id)
                    .and_then(|f| f.area)
                    .ok_or(Error::InvalidFinding)?,
            )
        }
        if (areas.is_empty() && self.metadata.is_empty()) || areas.len() > 1000 {
            return Err(Error::SelectRegions);
        }
        for r in &areas {
            if r.w == 0
                || r.h == 0
                || r.w > img.width().saturating_sub(r.x)
                || r.h > img.height().saturating_sub(r.y)
            {
                return Err(Error::InvalidRegion);
            }
            for y in r.y..r.y + r.h {
                for x in r.x..r.x + r.w {
                    img.put_pixel(x, y, image::Rgba([0, 0, 0, 255]))
                }
            }
        }
        let mut temp = tempfile::Builder::new()
            .prefix(".veil-")
            .tempfile_in(dir)
            .map_err(|_| Error::TempCopyFailed)?;
        temp.write_all(&png(&img)?)
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|_| Error::WriteCopyFailed)?;
        let check = decode(&read(temp.path(), &OWN_COPY)?, limits)?;
        if img != check {
            return Err(Error::PixelVerificationFailed);
        }
        for r in &areas {
            if !image::imageops::crop_imm(&check, r.x, r.y, r.w, r.h)
                .to_image()
                .pixels()
                .all(|p| p.0 == [0, 0, 0, 255])
            {
                return Err(Error::RegionVerificationFailed);
            }
        }
        if !self.metadata.is_empty()
            && !documents::metadata(&read(temp.path(), &OWN_COPY)?, &AtomicBool::new(false))?
                .is_empty()
        {
            return Err(Error::MetadataStillDetected);
        }
        let remaining = ocr::scan(&check, limits, &AtomicBool::new(false))?;
        self.verify_absence(ids, &remaining)?;
        self.current()?;
        let copy = format!(
            "veil-{}.png",
            temp.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches(".veil-")
        );
        temp.persist_noclobber(dir.join(&copy))
            .map_err(|_| Error::PublishFailed)?;
        Ok(Receipt {
            copy,
            regions: areas.len(),
            remaining: remaining.len(),
        })
    }
}

impl Entry {
    fn verify_absence(&self, ids: &[usize], remaining: &[Finding]) -> Result<()> {
        let selected: std::collections::HashSet<_> = ids
            .iter()
            .map(|&i| {
                let hit = &self.findings[i];
                (
                    hit.category,
                    hit.identifier().unwrap_or_else(|| hit.value.to_lowercase()),
                )
            })
            .collect();
        if remaining.iter().any(|hit| {
            selected.contains(&(
                hit.category,
                hit.identifier().unwrap_or_else(|| hit.value.to_lowercase()),
            ))
        }) {
            return Err(Error::SelectedValueStillDetected);
        }
        Ok(())
    }
    fn export_text(&self, ids: &[usize], dir: &Path) -> Result<Receipt> {
        let mut out = String::from_utf8(self.current()?).map_err(|_| Error::EncodingError)?;
        let mut spans = Vec::new();
        for &id in ids {
            let hit = self.findings.get(id).ok_or(Error::InvalidFinding)?;
            spans.push(hit.start..hit.start + hit.value.len());
        }
        if spans.is_empty() {
            return Err(Error::SelectFindings);
        }
        spans.sort_by_key(|s| s.start);
        // An assignment may contain another finding, e.g. an email.
        // Merge only intersecting selected ranges so byte offsets stay valid.
        let mut merged: Vec<std::ops::Range<usize>> = Vec::new();
        for span in spans {
            if let Some(previous) = merged.last_mut().filter(|p| p.end > span.start) {
                previous.end = previous.end.max(span.end);
            } else {
                merged.push(span)
            }
        }
        for span in merged.into_iter().rev() {
            out.replace_range(span, "[REDACTED]")
        }
        let mut temp = tempfile::Builder::new()
            .prefix(".veil-")
            .tempfile_in(dir)
            .map_err(|_| Error::TempUnavailable)?;
        temp.write_all(out.as_bytes())
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|_| Error::WriteFailed)?;
        let check =
            String::from_utf8(read(temp.path(), &OWN_COPY)?).map_err(|_| Error::ReopenFailed)?;
        if check != out
            || ids
                .iter()
                .any(|&id| check.contains(&self.findings[id].value))
        {
            return Err(Error::SelectedTextStillPresent);
        }
        let ext = match self
            .path
            .extension()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .to_str()
        {
            Some("csv") => "csv",
            Some("json") => "json",
            _ => "txt",
        };
        structure(ext, &self.current()?, check.as_bytes())?;
        let mut rescan = detect::find(&check, &self.limits);
        gitleaks::extend_text(&check, &mut rescan, &self.limits, &AtomicBool::new(false))?;
        self.verify_absence(ids, &rescan)?;
        let remaining = rescan.len();
        self.current()?;
        let copy = format!(
            "veil-{}.{ext}",
            temp.path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches(".veil-")
        );
        temp.persist_noclobber(dir.join(&copy))
            .map_err(|_| Error::PublishFailed)?;
        Ok(Receipt {
            copy,
            regions: ids.len(),
            remaining,
        })
    }
}

fn same_json_shape(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    use serde_json::Value::*;
    match (a, b) {
        (String(_), String(_)) => true,
        (Array(x), Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(i, j)| same_json_shape(i, j))
        }
        (Object(x), Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, i)| y.get(key).is_some_and(|j| same_json_shape(i, j)))
        }
        _ => a == b,
    }
}
fn structure(ext: &str, before: &[u8], after: &[u8]) -> Result<()> {
    match ext {
        "json" => {
            let parse =
                |bytes: &[u8]| serde_json::from_slice(bytes).map_err(|_| Error::InvalidJson);
            if !same_json_shape(&parse(before)?, &parse(after)?) {
                return Err(Error::JsonStructureChanged);
            }
        }
        "csv" => {
            let shape = |data: &[u8]| -> Result<(usize, usize)> {
                let mut r = csv::ReaderBuilder::new()
                    .has_headers(false)
                    .from_reader(data);
                let mut rows = 0;
                let mut width = 0;
                for row in r.records() {
                    width = row.map_err(|_| Error::InvalidCsv)?.len();
                    rows += 1
                }
                Ok((rows, width))
            };
            if shape(before)? != shape(after)? {
                return Err(Error::CsvStructureChanged);
            }
        }
        _ => {}
    }
    Ok(())
}
