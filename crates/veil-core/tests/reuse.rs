// Feature: foundation-hardening, Property 7: Unchanged files are not re-inspected
//! **Validates: Requirements 3.2**
//!
//! `INSPECTIONS` is process-global, so this binary holds a single test.
use proptest::prelude::*;
use std::{
    fs,
    sync::atomic::{AtomicBool, Ordering},
};
use veil_core::{ScanLimits, Session, INSPECTIONS};

/// Lines with synthetic values, shared across files so links and groups form.
const LINES: [&str; 7] = [
    "contact alice@example.com\n",
    "contact carol@example.com\n",
    "server 10.0.0.1\n",
    "card 4111111111111111\n",
    "card 5555555555554444\n",
    "nothing to see here\n",
    "password = hunter2secret\n",
];

#[derive(Debug, Clone)]
enum Kind {
    Text(Vec<usize>),
    /// Same bytes as an earlier file (index modulo the files so far).
    Copy(usize),
    /// A `.txt` file with invalid UTF-8: fails with an unsupported class.
    NotUtf8,
    /// A file type Veil doesn't inspect: fails with `Unsupported`. The NUL makes
    /// it binary, since unknown files that look like text are scanned as text.
    Binary,
}

fn arb_kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        4 => prop::collection::vec(0..LINES.len(), 0..6).prop_map(Kind::Text),
        2 => any::<usize>().prop_map(Kind::Copy),
        1 => Just(Kind::NotUtf8),
        1 => Just(Kind::Binary),
    ]
}

fn arb_limits() -> impl Strategy<Value = ScanLimits> {
    prop_oneof![
        Just(ScanLimits::default()),
        (1usize..=6).prop_map(|max_findings| ScanLimits {
            max_findings,
            ..ScanLimits::default()
        }),
    ]
}

fn bytes(kind: &Kind, previous: &[(Vec<u8>, &'static str)]) -> (Vec<u8>, &'static str) {
    match kind {
        Kind::Text(lines) => {
            let mut t = String::from("note ");
            for &i in lines {
                t.push_str(LINES[i]);
            }
            (t.into_bytes(), "txt")
        }
        Kind::Copy(j) if !previous.is_empty() => previous[j % previous.len()].clone(),
        Kind::Copy(_) => (b"note empty\n".to_vec(), "txt"),
        Kind::NotUtf8 => (b"note \xc3\x28 broken \xfe\n".to_vec(), "txt"),
        Kind::Binary => (b"note \0binary blob\n".to_vec(), "bin"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn unchanged_files_are_reused(
        files in prop::collection::vec((arb_kind(), any::<bool>()), 1..=10),
        limits in arb_limits(),
    ) {
        std::env::remove_var("VEIL_GITLEAKS");
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        let mut written: Vec<(Vec<u8>, &'static str)> = vec![];
        for (n, (kind, sub)) in files.iter().enumerate() {
            let (data, ext) = bytes(kind, &written);
            let folder = if *sub { dir.path().join("sub") } else { dir.path().to_path_buf() };
            fs::write(folder.join(format!("f{n}.{ext}")), &data).unwrap();
            written.push((data, ext));
        }
        let no = AtomicBool::new(false);
        let first = Session::scan(vec![dir.path().to_path_buf()], limits, &no, |_| {}).unwrap();
        prop_assert_eq!(first.files.len(), files.len());
        let original = serde_json::to_value(&first).unwrap();

        let before = INSPECTIONS.load(Ordering::SeqCst);
        let mut again = first;
        let summary = again.rescan(&no, |_| {}).unwrap();
        let after = INSPECTIONS.load(Ordering::SeqCst);

        prop_assert_eq!(after, before, "rescan inspected {} files", after - before);
        prop_assert_eq!(summary.reinspected, 0);
        prop_assert_eq!(summary.added, 0);
        prop_assert_eq!(summary.removed, 0);
        prop_assert_eq!(summary.reused, again.files.len());
        prop_assert_eq!(again.files.len(), files.len());
        prop_assert_eq!(serde_json::to_value(&again).unwrap(), original);
    }
}
