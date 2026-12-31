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
        let mut out = String::from_utf8(self.current()?).map_err(|_| Error::EncodingError)?;
        let fields = (ext == "csv").then(|| csv_fields(out.as_bytes()));
        let mut spans = Vec::new();
        for &id in ids {
            let hit = self.findings.get(id).ok_or(Error::InvalidFinding)?;
            let mut span = hit.start..hit.start + hit.value.len();
            // The offsets must still point at the detected text, otherwise the
            // wrong bytes would be replaced (or a char boundary split).
            if out.get(span.clone()) != Some(hit.value.as_str()) {
                return Err(Error::InvalidFinding);
            }
            if let Some(fields) = &fields {
                // A capture may run across delimiters; replace only the part
                // inside the field where it starts so the column count holds.
                span = clamp_to_field(fields, span);
                if span.is_empty() {
                    continue;
                }
            }
            spans.push(span);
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
        // A JSON number, boolean or null is not inside a string, so a bare
        // `[REDACTED]` would make the copy invalid. Quote it there instead.
        let strings = (ext == "json").then(|| json_strings(out.as_bytes()));
        for span in merged.into_iter().rev() {
            let outside = strings.as_ref().is_some_and(|s| {
                let i = s.partition_point(|r| r.end <= span.start);
                s.get(i).is_none_or(|r| r.start >= span.end)
            });
            out.replace_range(
                span,
                if outside {
                    "\"[REDACTED]\""
                } else {
                    "[REDACTED]"
                },
            )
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
        // A selected bare literal is replaced by the quoted placeholder.
        (Number(_) | Bool(_) | Null, String(s)) => s == "[REDACTED]",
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
            // serde_json rejects a byte order mark; the copy keeps it.
            let parse = |bytes: &[u8]| {
                serde_json::from_slice(bytes.strip_prefix(BOM).unwrap_or(bytes))
                    .map_err(|_| Error::InvalidJson)
            };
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

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// Byte ranges of the JSON strings in `data`, each from its opening quote to
/// just past its closing quote. Keys count as strings. An unterminated string
/// runs to the end. Invalid JSON is rejected later by the structure check.
fn json_strings(data: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut strings = Vec::new();
    let mut open = None;
    let mut i = 0;
    while i < data.len() {
        match (open, data[i]) {
            (None, b'"') => open = Some(i),
            (Some(_), b'\\') => i += 1,
            (Some(start), b'"') => {
                strings.push(start..i + 1);
                open = None
            }
            _ => {}
        }
        i += 1
    }
    if let Some(start) = open {
        strings.push(start..data.len())
    }
    strings
}

/// A CSV field: all its bytes, and for a quoted field the bytes between the
/// opening and closing quote.
struct Field {
    all: std::ops::Range<usize>,
    quoted: Option<std::ops::Range<usize>>,
}

/// Field boundaries of RFC 4180 CSV as the `csv` crate reads it: comma
/// delimiters, `\r` or `\n` terminators, a quote only opens a field at its
/// start and `""` inside quotes is an escaped quote.
fn csv_fields(data: &[u8]) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut quoted = None;
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if i == start && b == b'"' {
            let mut j = i + 1;
            loop {
                match data.get(j) {
                    None => break,
                    Some(b'"') if data.get(j + 1) == Some(&b'"') => j += 2,
                    Some(b'"') => break,
                    Some(_) => j += 1,
                }
            }
            quoted = Some(i + 1..j);
            i = j + 1;
            continue;
        }
        if matches!(b, b',' | b'\r' | b'\n') {
            fields.push(Field {
                all: start..i,
                quoted: quoted.take(),
            });
            start = i + 1
        }
        i += 1
    }
    let end = data.len();
    fields.push(Field {
        all: start.min(end)..end,
        quoted,
    });
    fields
}

/// Limits `span` to the field holding its start, or to the quoted text of that
/// field when it starts there. A span starting on a delimiter becomes empty.
fn clamp_to_field(fields: &[Field], span: std::ops::Range<usize>) -> std::ops::Range<usize> {
    let i = fields.partition_point(|f| f.all.end <= span.start);
    let Some(field) = fields.get(i).filter(|f| f.all.start <= span.start) else {
        return span.start..span.start;
    };
    let bound = match &field.quoted {
        Some(q) if span.start < q.end => q.clone(),
        _ => field.all.clone(),
    };
    let start = span.start.max(bound.start);
    start..span.end.min(bound.end).max(start)
}
