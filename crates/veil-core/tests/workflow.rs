use std::{
    fs,
    io::{Cursor, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use veil_core::*;
fn scan(paths: Vec<PathBuf>) -> Session {
    Session::scan(
        paths,
        ScanLimits::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap()
}
#[test]
fn provenance_and_policy() {
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<_> = [
        "email@example.com",
        "email@EXAMPLE.com email@example.com password=NonFunctional787",
        "token=NonFunctional787",
        "Email@example.com",
    ]
    .iter()
    .enumerate()
    .map(|(n, t)| {
        let p = dir.path().join(format!("{n}.env"));
        fs::write(&p, t).unwrap();
        p
    })
    .collect();
    let mut s = scan(paths);
    assert_eq!(s.links.len(), 2);
    assert_eq!(s.groups, vec![vec![0, 1, 2]]);
    assert_eq!(
        s.links
            .iter()
            .find(|l| l.category == "Email")
            .unwrap()
            .evidence[&1],
        vec![0, 1]
    );
    assert_eq!(s.files[0].findings[0].severity, "medium");
    s.prioritize("public").unwrap();
    assert_eq!(s.files[0].findings[0].severity, "high");
    let report = s.anonymous().unwrap().to_string();
    for hidden in ["NonFunctional", "example.com", "0.env"] {
        assert!(!report.contains(hidden))
    }
    let r = s.files[1].export(&[0, 1, 2], &[], dir.path()).unwrap();
    assert_eq!(r.remaining, 0);
    assert_eq!(
        fs::read_to_string(dir.path().join(r.copy)).unwrap(),
        "[REDACTED] [REDACTED] password=[REDACTED]"
    )
}
#[test]
fn duplicates_cancel_and_invalid() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a.txt");
    fs::write(&p, "password=changeme 999.1.2.3 12345").unwrap();
    let s = scan(vec![p.clone(), p.clone()]);
    assert_eq!(s.files[1].duplicate, Some(0));
    assert!(s.files[0].findings.is_empty());
    let stop = AtomicBool::new(false);
    let s = Session::scan(vec![p.clone(), p], ScanLimits::default(), &stop, |_| {
        stop.store(true, Ordering::Relaxed)
    })
    .unwrap();
    assert_eq!(s.stopped, Some(veil_core::Error::Cancelled));
    assert_eq!(s.files.len(), 1);
}
#[test]
fn repeat_blocks_publication() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a.md");
    fs::write(&p, "a@example.org a@example.org").unwrap();
    let s = scan(vec![p]);
    assert!(s.files[0].export(&[0], &[], d.path()).is_err());
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}
fn zip(name: &str, data: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    z.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(data).unwrap();
    z.finish().unwrap().into_inner()
}
#[test]
fn archives() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a.zip");
    let data = zip(
        "word/comments.xml",
        b"<comment>reader@example.com</comment>",
    );
    fs::write(&p, zip("../private.docx", &data)).unwrap();
    let s = scan(vec![p.clone()]);
    assert_eq!(s.files[0].findings.len(), 1);
    assert!(!s.anonymous().unwrap().to_string().contains("private.docx"));
    assert!(!s.files[0].editable);
    fs::write(&p, zip("a.zip", &zip("b.zip", &zip("c.zip", &data)))).unwrap();
    assert_eq!(scan(vec![p]).files[0].status.text(), "Archive depth limit");
}
#[test]
fn gps() {
    let dir = tempfile::tempdir().unwrap();
    let s = scan(vec![PathBuf::from("../../tests/fixtures/gps.png")]);
    assert!(s.files[0].metadata.contains(&"GPSLatitude".to_string()));
    let receipt = s.files[0].export(&[], &[], dir.path()).unwrap();
    let after = scan(vec![dir.path().join(receipt.copy)]);
    assert!(after.files[0].metadata.is_empty());
    assert_eq!(after.files[0].findings.len(), 1);
}
#[test]
fn structured() {
    let dir = tempfile::tempdir().unwrap();
    for (ext, text) in [
        ("json", r#"{"contact":"reader@example.org"}"#),
        ("csv", "id,contact\n1,reader@example.org\n"),
    ] {
        let p = dir.path().join(format!("input.{ext}"));
        fs::write(&p, text).unwrap();
        let s = scan(vec![p]);
        let r = s.files[0].export(&[0], &[], dir.path()).unwrap();
        assert!(r.copy.ends_with(ext));
        assert_eq!(
            fs::read_to_string(dir.path().join(r.copy)).unwrap(),
            text.replace("reader@example.org", "[REDACTED]")
        );
    }
    let p = dir.path().join("key.json");
    fs::write(&p, r#"{"user@example.org":1}"#).unwrap();
    assert!(scan(vec![p]).files[0]
        .export(&[0], &[], dir.path())
        .is_err());
}
#[test]
fn reports() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("hidden.txt");
    fs::write(&input, "person@example.org\n".repeat(60)).unwrap();
    let s = scan(vec![input]);
    for format in ["text", "html", "json", "pdf"] {
        let body = s.report(format).unwrap();
        assert!(!body.contains("example.org") && !body.contains("hidden.txt"))
    }
    let pdf = dir.path().join("report.pdf");
    s.save_report(&pdf, "pdf").unwrap();
    assert!(s.save_report(&pdf, "pdf").is_err());
    let out = std::process::Command::new("pdftotext")
        .arg(pdf)
        .arg("-")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.matches("[masked]").count(), 60);
    assert!(!text.contains("example.org"))
}

#[test]
fn document_coverage() {
    let s = scan(vec!["../../tests/fixtures/demo/resume.pdf".into()]);
    assert_eq!(s.files[0].status.text(), "Partial · PDF text layer only");
    assert_eq!(s.files[0].findings.len(), 1);
    assert!(!s.files[0].editable);
}
#[test]
fn unsupported_and_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("unknown.bin");
    fs::write(&file, b"\0").unwrap();
    assert_eq!(
        scan(vec![file.clone()]).files[0].status.text(),
        "Unsupported"
    );
    #[cfg(unix)]
    {
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(file, &link).unwrap();
        assert!(scan(vec![link]).files[0]
            .status
            .text()
            .starts_with("Skipped"))
    }
}
