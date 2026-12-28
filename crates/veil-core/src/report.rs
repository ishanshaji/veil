use super::*;
use std::io::Write;
impl Session {
    pub fn report(&self, format: &str) -> Result<String> {
        if format == "json" {
            return Ok(self.anonymous()?.to_string());
        }
        let mut lines = vec![
            "VEIL    /    Local privacy review".to_string(),
            format!(
                "{} files  |  {} shared identifiers  |  {}",
                self.files.len(),
                self.links.len(),
                self.advice
            ),
            "Findings describe the original scan. Absence of findings cannot establish safety."
                .into(),
        ];
        if let Some(reason) = &self.stopped {
            lines.push(reason.message())
        }
        for (n, f) in self.files.iter().enumerate() {
            lines.push(format!(
                "File {}    {}    {} findings",
                n + 1,
                f.status,
                f.findings.len()
            ));
            for tag in &f.metadata {
                lines.push(format!("    Metadata    {tag}    [masked]"))
            }
            for hit in &f.findings {
                lines.push(format!(
                    "    {}    {}    [masked]    {} confidence",
                    hit.severity, hit.category, hit.confidence
                ));
                lines.push(format!("    {}", hit.reason));
            }
        }
        match format {
            "text" => Ok(lines.join("\n")),
            "html" => {
                let body = lines
                    .join("\n")
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                Ok(format!("<!doctype html><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'\"><title>VEIL privacy review</title><pre>{body}</pre>"))
            }
            "pdf" => Ok(pdf(lines)),
            _ => Err(Error::ChooseReportFormat),
        }
    }
    pub fn save_report(&self, path: &Path, format: &str) -> Result<()> {
        let content = self.report(format)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file =
            tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::ReportStorageUnavailable)?;
        file.write_all(content.as_bytes())
            .and_then(|_| file.as_file().sync_all())
            .map_err(|_| Error::ReportWriteFailed)?;
        file.persist_noclobber(path)
            .map_err(|_| Error::ChooseNewReportFilename)?;
        Ok(())
    }
}
// PDF objects 1–3 are the catalog, page tree and font. Each page owns one stream.
fn pdf(lines: Vec<String>) -> String {
    let lines: Vec<_> = lines
        .iter()
        .flat_map(|s| {
            let ascii: String = s
                .chars()
                .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
                .collect();
            ascii
                .as_bytes()
                .chunks(86)
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let pages = lines.chunks(48);
    let count = pages.len();
    let kids = (0..count)
        .map(|n| format!("{} 0 R ", 4 + 2 * n))
        .collect::<String>();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        format!("<< /Type /Pages /Kids [{kids}] /Count {count} >>"),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".into(),
    ];
    for (n, page) in pages.enumerate() {
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F 3 0 R >> >> /Contents {} 0 R >>",5+2*n));
        let mut stream = "BT /F 10 Tf 42 750 Td 14 TL\n".to_string();
        for line in page {
            let hex = line.bytes().map(|b| format!("{b:02X}")).collect::<String>();
            stream += &format!("<{hex}> Tj T*\n");
        }
        stream += "ET\n";
        objects.push(format!(
            "<< /Length {} >>\nstream\n{stream}endstream",
            stream.len()
        ))
    }
    let mut out = "%PDF-1.4\n".to_string();
    let size = objects.len() + 1;
    let mut xref = format!("xref\n0 {size}\n0000000000 65535 f \n");
    for (i, obj) in objects.iter().enumerate() {
        xref += &format!("{:010} 00000 n \n", out.len());
        out += &format!("{} 0 obj\n{obj}\nendobj\n", i + 1)
    }
    let offset = out.len();
    out += &format!("{xref}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{offset}\n%%EOF\n");
    out
}
