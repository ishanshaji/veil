//! Edge tests: files over `max_file_size` are rejected before decoding.
//! **Validates: Requirements 2.7**
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use veil_core::{Entry, Error, ScanLimits, Session, Status};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/synthetic.png")
}

/// Scans the single file `name` with `bytes` under `max_file_size`.
fn scan_one(name: &str, bytes: &[u8], max_file_size: u64) -> Entry {
    std::env::remove_var("VEIL_GITLEAKS");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), bytes).unwrap();
    let limits = ScanLimits {
        max_file_size,
        ..Default::default()
    };
    let mut s = Session::scan(
        vec![dir.path().to_path_buf()],
        limits,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(s.stopped, None);
    assert_eq!(s.files.len(), 1);
    s.files.remove(0)
}

fn assert_rejected(e: &Entry, limit: u64) {
    assert_eq!(e.status, Status::Failed(Error::FileTooLarge { limit }));
    assert!(e.findings.is_empty());
    assert!(e.metadata.is_empty());
    assert!(!e.image);
    assert!(!e.editable);
}

#[test]
fn oversized_image_is_rejected_before_decoding() {
    let png = std::fs::read(fixture()).unwrap();
    let limit = png.len() as u64 - 1;
    let e = scan_one("synthetic.png", &png, limit);
    assert_rejected(&e, limit);
    assert_eq!(e.size, 0);
}

#[test]
fn oversized_pdf_and_zip_are_rejected() {
    let limit = 64;
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.resize(limit as usize + 1, b' ');
    assert_rejected(&scan_one("doc.pdf", &pdf, limit), limit);

    let mut zip = b"PK\x03\x04".to_vec();
    zip.resize(limit as usize + 1, 0);
    assert_rejected(&scan_one("archive.zip", &zip, limit), limit);
}

#[test]
fn image_exactly_at_limit_is_accepted() {
    let png = std::fs::read(fixture()).unwrap();
    let limit = png.len() as u64;
    let e = scan_one("synthetic.png", &png, limit);
    assert!(
        !matches!(e.status, Status::Failed(_)),
        "unexpected status {:?}",
        e.status
    );
    assert!(e.image);
    assert_eq!(e.size, limit);
}
