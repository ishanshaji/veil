//! A rescan that fails leaves the session it was called on unchanged.
use std::sync::atomic::AtomicBool;
use veil_core::{Error, ScanLimits, Session};

#[test]
fn failed_rescan_keeps_the_original_session() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "contact jane.doe@example.com\n").unwrap();
    std::fs::write(dir.path().join("b.txt"), "contact jane.doe@example.com\n").unwrap();
    let no = AtomicBool::new(false);
    let mut s = Session::scan(
        vec![dir.path().to_path_buf()],
        ScanLimits::default(),
        &no,
        |_| {},
    )
    .unwrap();
    let before = serde_json::to_value(&s).unwrap();
    assert_eq!(s.files.len(), 2);

    s.limits.max_files = 0;
    assert_eq!(
        s.rescan(&no, |_| {}).unwrap_err(),
        Error::InvalidLimit { field: "maxFiles" }
    );
    assert_eq!(serde_json::to_value(&s).unwrap(), before);
    assert_eq!(s.limits.max_files, 0);

    // Restoring valid limits makes the same session rescannable again.
    s.limits = ScanLimits::default();
    let summary = s.rescan(&no, |_| {}).unwrap();
    assert_eq!(summary.reused, 2);
    assert_eq!(serde_json::to_value(&s).unwrap(), before);
}

#[test]
fn empty_session_has_nothing_to_rescan() {
    let mut s = Session::default();
    assert_eq!(
        s.rescan(&AtomicBool::new(false), |_| {}).unwrap_err(),
        Error::NothingToRescan
    );
    assert!(s.files.is_empty());
}
