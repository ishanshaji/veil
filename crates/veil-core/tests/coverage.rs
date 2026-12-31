//! Which files are scanned as text, archive members that cannot be read,
//! metadata reported by group and the PDF finding limit.
use std::{
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
};
use veil_core::*;

fn scan_with(paths: Vec<PathBuf>, limits: ScanLimits) -> Session {
    std::env::remove_var("VEIL_GITLEAKS");
    Session::scan(paths, limits, &AtomicBool::new(false), |_| {}).unwrap()
}
fn scan(paths: Vec<PathBuf>) -> Session {
    scan_with(paths, ScanLimits::default())
}
fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn credential_and_config_files_are_text() {
    let dir = tempfile::tempdir().unwrap();
    let names = [
        ".env",
        ".env.local",
        ".env.production",
        ".ENV.test",
        "id_rsa",
        "server.key",
        "cert.pem",
        ".npmrc",
        ".netrc",
        ".pgpass",
        "credentials",
        "app.ini",
        "setup.cfg",
        "nginx.conf",
        "db.properties",
        "pom.xml",
        "page.html",
        "server.log",
        "dump.sql",
        "main.tf",
        "prod.tfvars",
    ];
    let paths: Vec<_> = names
        .iter()
        .map(|n| write(dir.path(), n, format!("owner {n}@example.com\n").as_bytes()))
        .collect();
    let s = scan(paths);
    for (f, name) in s.files.iter().zip(names) {
        assert_eq!(f.status, Status::Inspected, "{name}: {}", f.status);
        assert_eq!(f.findings.len(), 1, "{name}");
        assert!(f.editable, "{name}");
    }
}

#[test]
fn named_text_that_is_not_utf8_is_not_utf8() {
    let dir = tempfile::tempdir().unwrap();
    // A DER key: forced to text by its extension, so the result says why.
    let p = write(
        dir.path(),
        "server.key",
        b"\x30\x82\x04\xa4\x02\x01\x00\xff",
    );
    assert_eq!(
        scan(vec![p]).files[0].status,
        Status::Failed(Error::NotUtf8)
    );
}

#[test]
fn unknown_files_are_sniffed() {
    let dir = tempfile::tempdir().unwrap();
    let text = write(dir.path(), "notes.dat", b"call me: jane.doe@example.com\n");
    let no_ext = write(
        dir.path(),
        "config",
        b"token = jane.doe@example.com\r\n\tx\n",
    );
    let nul = write(dir.path(), "nul.dat", b"jane.doe@example.com\0\n");
    let control = write(dir.path(), "control.bin", b"\x01\x02jane.doe@example.com");
    let invalid = write(dir.path(), "latin1.dat", b"caf\xe9 jane.doe@example.com");
    let empty = write(dir.path(), "empty.dat", b"");
    let s = scan(vec![text, no_ext, nul, control, invalid, empty]);
    let status: Vec<_> = s.files.iter().map(|f| f.status).collect();
    assert_eq!(
        status,
        [
            Status::Inspected,
            Status::Inspected,
            Status::Failed(Error::Unsupported),
            Status::Failed(Error::Unsupported),
            Status::Failed(Error::Unsupported),
            Status::Failed(Error::Unsupported),
        ]
    );
    assert_eq!(s.files[0].findings[0].value(), "jane.doe@example.com");
    assert!(!s.files[1].findings.is_empty());
    assert!(s.files[2..].iter().all(|f| f.findings.is_empty()));
}

#[test]
fn sniffing_allows_a_character_split_by_the_first_chunk() {
    let dir = tempfile::tempdir().unwrap();
    // "é" is two bytes; the first one ends the first chunk.
    let mut text = "a".repeat(CHUNK - 1);
    text.push('é');
    text.push_str(" jane.doe@example.com\n");
    let split = write(dir.path(), "big.dat", text.as_bytes());
    // A lone lead byte at the very end of a short file is not text.
    let truncated = write(dir.path(), "short.dat", b"abc \xc3");
    let s = scan(vec![split, truncated]);
    assert_eq!(
        s.files[0].status,
        Status::Inspected,
        "{}",
        s.files[0].status
    );
    assert_eq!(s.files[0].findings[0].start, CHUNK + 2);
    assert_eq!(s.files[1].status, Status::Failed(Error::Unsupported));
}

#[test]
fn structured_text_stays_raw_text_and_media_routing_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let json = write(dir.path(), "a.json", br#"{"e":"jane.doe@example.com"}"#);
    let csv = write(dir.path(), "a.csv", b"e\njane.doe@example.com\n");
    // Signatures win over names and sniffing.
    let pdf = write(dir.path(), "fake.env", b"%PDF-1.4 not really");
    let zip = write(dir.path(), "fake.txt", b"PK\x03\x04 not really");
    let s = scan(vec![json, csv, pdf, zip]);
    assert_eq!(s.files[0].status, Status::Partial(Partial::RawText));
    assert_eq!(s.files[1].status, Status::Partial(Partial::RawText));
    assert_eq!(s.files[0].status.text(), "Partial · raw text only");
    assert_ne!(s.files[2].status, Status::Inspected);
    assert_ne!(s.files[3].status, Status::Inspected);
}

fn zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in members {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

#[test]
fn bad_archive_members_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let data = zip(&[
        ("latin1.txt", b"caf\xe9 one@example.com"),
        (
            "dtd.xml",
            b"<!DOCTYPE x [<!ENTITY a \"b\">]><x>two@example.com</x>",
        ),
        ("broken.xml", b"<a>three@example.com</b>"),
        ("good.txt", b"four@example.com"),
        ("conf/.env.local", b"five@example.com"),
        ("conf/app.ini", b"six@example.com"),
        ("blob.bin", b"seven@example.com"),
    ]);
    let p = write(dir.path(), "a.zip", &data);
    let s = scan(vec![p]);
    let f = &s.files[0];
    assert_eq!(f.status, Status::Partial(Partial::Archive), "{}", f.status);
    assert_eq!(
        f.members,
        [
            "Skipped · latin1.txt",
            "Skipped · dtd.xml",
            "Skipped · broken.xml",
            "1 findings · good.txt",
            "1 findings · conf/.env.local",
            "1 findings · conf/app.ini",
            "Unsupported · blob.bin",
        ]
    );
    let values: Vec<_> = f.findings.iter().map(|h| h.value()).collect();
    assert_eq!(
        values,
        ["four@example.com", "five@example.com", "six@example.com"]
    );
}

/// A one-page PDF whose text layer is `text`, with a valid cross-reference table.
fn pdf(text: &str) -> Vec<u8> {
    let stream = format!("BT /F1 10 Tf 20 100 Td ({text}) Tj ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 200] /Contents 4 0 R \
         /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_string(),
        format!(
            "<< /Length {} >>\nstream\n{stream}\nendstream",
            stream.len()
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![];
    for (n, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n{body}\nendobj\n", n + 1).bytes());
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).bytes());
    for o in offsets {
        out.extend(format!("{o:010} 00000 n \n").bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .bytes(),
    );
    out
}

#[test]
fn pdf_finding_limit_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let p = write(
        dir.path(),
        "a.pdf",
        &pdf("a@example.com b@example.com c@example.com"),
    );
    let all = scan(vec![p.clone()]);
    assert_eq!(all.files[0].status, Status::Partial(Partial::PdfTextLayer));
    assert_eq!(all.files[0].findings.len(), 3);
    let limits = ScanLimits {
        max_findings: 1,
        ..ScanLimits::default()
    };
    let s = scan_with(vec![p], limits);
    let f = &s.files[0];
    assert_eq!(
        f.status,
        Status::Partial(Partial::FindingLimit { limit: 1 })
    );
    assert_eq!(f.status.text(), "Partial · finding limit (1)");
    // Same as text files: one finding past the limit is kept.
    assert_eq!(f.findings.len(), 2);
    assert!(!f.editable);
}

fn exiftool(args: &[&str], file: &Path) {
    let ok = Command::new("exiftool")
        .args(["-q", "-overwrite_original"])
        .args(args)
        .arg(file)
        .status()
        .unwrap()
        .success();
    assert!(ok, "exiftool {args:?}");
}

#[test]
fn xmp_iptc_and_exif_creator_tags_are_reported_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let img = image::RgbImage::from_pixel(64, 32, image::Rgb([255, 255, 255]));
    let png = dir.path().join("xmp.png");
    img.save(&png).unwrap();
    exiftool(&["-XMP-dc:Creator=Synthetic Creator"], &png);
    let jpg = dir.path().join("iptc.jpg");
    img.save(&jpg).unwrap();
    exiftool(
        &[
            "-IPTC:By-line=Synthetic Byline",
            "-EXIF:XPAuthor=Synthetic Author",
            "-EXIF:OwnerName=Synthetic Owner",
        ],
        &jpg,
    );
    let s = scan(vec![png, jpg]);
    let tags = |n: usize| &s.files[n].metadata;
    assert!(tags(0).contains(&"Creator".to_string()), "{:?}", tags(0));
    for tag in ["By-line", "XPAuthor", "OwnerName"] {
        assert!(tags(1).contains(&tag.to_string()), "{:?}", tags(1));
    }
    // Names only, never values.
    let json = serde_json::to_string(&s).unwrap();
    assert!(!json.contains("Synthetic"), "{json}");
    // The exported copy is checked again and must have none of these tags.
    for (n, file) in s.files.iter().enumerate() {
        assert_eq!(file.status, Status::Partial(Partial::OcrMetadata), "{n}");
        let receipt = file.export(&[], &[], dir.path()).unwrap();
        let after = scan(vec![dir.path().join(receipt.copy)]);
        assert!(after.files[0].metadata.is_empty(), "{n}");
    }
}
