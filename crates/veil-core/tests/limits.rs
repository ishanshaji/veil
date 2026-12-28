// Feature: foundation-hardening, Property 1: Limit validation accepts exactly the in-range values
//! **Validates: Requirements 1.3**
use proptest::prelude::*;
use std::cell::Cell;
use std::sync::atomic::AtomicBool;
use veil_core::{Error, ScanLimits, Session};

/// Values for a field with the given ceiling and type maximum, biased toward
/// the boundaries: 0, 1, ceiling, ceiling + 1 and the type maximum.
fn arb_field(ceiling: u64, max: u64) -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(ceiling),
        Just(ceiling + 1),
        Just(max),
        1..=ceiling,
        ceiling + 1..=max,
    ]
}

fn arb_limits() -> impl Strategy<Value = ScanLimits> {
    let c = ScanLimits::CEILING;
    (
        arb_field(c.max_file_size, u64::MAX),
        arb_field(c.max_image_pixels, u64::MAX),
        arb_field(c.max_files as u64, usize::MAX as u64),
        arb_field(c.max_batch_size, u64::MAX),
        arb_field(c.max_findings as u64, usize::MAX as u64),
        arb_field(u64::from(c.max_archive_depth), u64::from(u8::MAX)),
        arb_field(c.max_archive_expanded, u64::MAX),
    )
        .prop_map(|(a, b, files, d, findings, depth, g)| ScanLimits {
            max_file_size: a,
            max_image_pixels: b,
            max_files: files as usize,
            max_batch_size: d,
            max_findings: findings as usize,
            max_archive_depth: depth as u8,
            max_archive_expanded: g,
        })
}

/// Independent model: the first field outside 1..=ceiling, in FIELDS order.
fn first_invalid(l: &ScanLimits) -> Option<&'static str> {
    let c = ScanLimits::CEILING;
    let fields: [(&'static str, u64, u64); 7] = [
        ("maxFileSize", l.max_file_size, c.max_file_size),
        ("maxImagePixels", l.max_image_pixels, c.max_image_pixels),
        ("maxFiles", l.max_files as u64, c.max_files as u64),
        ("maxBatchSize", l.max_batch_size, c.max_batch_size),
        ("maxFindings", l.max_findings as u64, c.max_findings as u64),
        (
            "maxArchiveDepth",
            u64::from(l.max_archive_depth),
            u64::from(c.max_archive_depth),
        ),
        (
            "maxArchiveExpanded",
            l.max_archive_expanded,
            c.max_archive_expanded,
        ),
    ];
    assert_eq!(fields.map(|f| f.0), ScanLimits::FIELDS);
    fields
        .iter()
        .find(|(_, v, max)| *v == 0 || v > max)
        .map(|f| f.0)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn validate_accepts_exactly_in_range(limits in arb_limits()) {
        match first_invalid(&limits) {
            None => prop_assert_eq!(limits.validate(), Ok(())),
            Some(field) => prop_assert_eq!(limits.validate(), Err(Error::InvalidLimit { field })),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]
    #[test]
    fn scan_rejects_invalid_limits_before_reading(limits in arb_limits()) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.txt"), "contact a@example.com\n").unwrap();
        let calls = Cell::new(0usize);
        let result = Session::scan(
            vec![dir.path().to_path_buf()],
            limits,
            &AtomicBool::new(false),
            |_| calls.set(calls.get() + 1),
        );
        match first_invalid(&limits) {
            Some(field) => {
                prop_assert_eq!(result.err(), Some(Error::InvalidLimit { field }));
                prop_assert_eq!(calls.get(), 0);
            }
            None => prop_assert!(result.is_ok()),
        }
    }
}
