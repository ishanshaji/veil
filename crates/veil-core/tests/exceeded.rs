// Feature: foundation-hardening, Property 2: Exceeded limits are recorded with the configured value
//! **Validates: Requirements 1.4**
use proptest::prelude::*;
use std::sync::atomic::AtomicBool;
use veil_core::{Error, Partial, ScanLimits, Session, Status};

/// Text with `n` distinct synthetic emails, one per line. Each line is one Email finding.
fn content(file: usize, n: usize) -> String {
    (0..n)
        .map(|i| format!("user{file}x{i}@example.com\n"))
        .collect()
}

#[derive(Debug, Clone)]
struct Case {
    emails: Vec<usize>,
    max_file_size: u64,
    max_files: usize,
    max_findings: usize,
}

fn arb_case() -> impl Strategy<Value = Case> {
    (
        prop::collection::vec(0usize..=8, 1..=6),
        prop_oneof![1u64..=200, Just(ScanLimits::CEILING.max_file_size)],
        1usize..=7,
        1usize..=7,
    )
        .prop_map(|(emails, max_file_size, max_files, max_findings)| Case {
            emails,
            max_file_size,
            max_files,
            max_findings,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn exceeded_limits_record_configured_value(case in arb_case()) {
        // Gitleaks must not take part in this test.
        std::env::remove_var("VEIL_GITLEAKS");
        let dir = tempfile::tempdir().unwrap();
        let texts: Vec<String> = case
            .emails
            .iter()
            .enumerate()
            .map(|(f, &n)| content(f, n))
            .collect();
        for (f, text) in texts.iter().enumerate() {
            std::fs::write(dir.path().join(format!("f{f}.txt")), text).unwrap();
        }
        let limits = ScanLimits {
            max_file_size: case.max_file_size,
            max_files: case.max_files,
            max_findings: case.max_findings,
            ..ScanLimits::default()
        };
        let s = Session::scan(vec![dir.path().to_path_buf()], limits, &AtomicBool::new(false), |_| {})
            .unwrap();

        // The session stops with the configured file limit exactly when there are more files.
        let count = texts.len();
        if count > case.max_files {
            prop_assert_eq!(s.stopped, Some(Error::FileLimit { limit: case.max_files }));
            prop_assert_eq!(s.files.len(), case.max_files);
        } else {
            prop_assert_eq!(s.stopped, None);
            prop_assert_eq!(s.files.len(), count);
        }

        for e in &s.files {
            let f: usize = e.name.trim_start_matches('f').trim_end_matches(".txt").parse().unwrap();
            let size = texts[f].len() as u64;
            let n = case.emails[f];
            if size > case.max_file_size {
                prop_assert_eq!(e.status, Status::Failed(Error::FileTooLarge { limit: case.max_file_size }));
                prop_assert!(e.findings.is_empty());
            } else if n > case.max_findings {
                prop_assert_eq!(e.status, Status::Partial(Partial::FindingLimit { limit: case.max_findings }));
                prop_assert_eq!(e.findings.len(), case.max_findings + 1);
            } else {
                prop_assert_eq!(e.status, Status::Inspected);
                prop_assert_eq!(e.findings.len(), n);
            }
        }
    }
}
