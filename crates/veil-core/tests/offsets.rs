// Feature: foundation-hardening, Property 5: Finding offsets locate their values
//! **Validates: Requirements 2.4**
//!
//! Every finding's `start` is a byte offset from the start of the file and
//! `text[start..start + value.len()] == value`, both for `TextScanner` fed in
//! random chunks and for `Session::scan` on a text file larger than `CHUNK`.
mod common;

use common::*;
use proptest::prelude::*;
use std::sync::atomic::AtomicBool;
use veil_core::{rules, Rule, ScanLimits, Session, Status, TextScanner, CHUNK, MAX_MATCH};

/// Feeds `bytes` in chunks whose sizes cycle through `sizes` and returns
/// `(start, value)` for every finding.
fn scan_chunked(
    rules: &[Rule],
    max_match: usize,
    bytes: &[u8],
    sizes: &[usize],
) -> Vec<(usize, String)> {
    let mut s = TextScanner::new(rules, max_match, 1000);
    let mut rest = bytes;
    let mut i = 0;
    while !rest.is_empty() {
        let n = sizes[i % sizes.len()].clamp(1, rest.len());
        let (part, tail) = rest.split_at(n);
        s.push(part).unwrap();
        rest = tail;
        i += 1;
    }
    let f = s.finish().unwrap();
    f.list
        .iter()
        .map(|f| (f.start, f.value().to_string()))
        .collect()
}

/// Asserts that every `(start, value)` is found at `start` in `text`.
fn assert_located(text: &[u8], found: &[(usize, String)]) {
    for (start, value) in found {
        let end = start + value.len();
        assert!(
            end <= text.len(),
            "finding {start}..{end} past end {}",
            text.len()
        );
        assert_eq!(
            &text[*start..end],
            value.as_bytes(),
            "finding at {start} does not locate its value"
        );
    }
}

/// Scans one `.txt` file holding `text` and returns `(start, value)` per finding.
fn scan_session(text: &[u8]) -> Vec<(usize, String)> {
    std::env::remove_var("VEIL_GITLEAKS");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("big.txt"), text).unwrap();
    let mut s = Session::scan(
        vec![dir.path().to_path_buf()],
        ScanLimits::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(s.stopped, None);
    assert_eq!(s.files.len(), 1);
    let e = s.files.remove(0);
    assert!(
        !matches!(e.status, Status::Failed(_)),
        "unexpected status {:?}",
        e.status
    );
    e.findings
        .iter()
        .map(|f| (f.start, f.value().to_string()))
        .collect()
}

/// Builds a file larger than `CHUNK` from `filler`, with `value` starting
/// `before` bytes ahead of the `CHUNK` boundary so it spans that boundary.
fn across_boundary(filler: &str, value: &str, before: usize) -> Vec<u8> {
    let start = CHUNK - before;
    let mut t = String::with_capacity(CHUNK + filler.len() + value.len() + 2);
    'fill: while t.len() < start - 1 {
        for c in filler.chars() {
            if t.len() + c.len_utf8() > start - 1 {
                break 'fill;
            }
            t.push(c);
        }
        t.push(' ');
    }
    while t.len() < start - 1 {
        t.push(' ');
    }
    t.truncate(start - 1);
    t.push(' ');
    t.push_str(value);
    t.push(' ');
    t.push_str(filler);
    assert_eq!(&t.as_bytes()[start..start + value.len()], value.as_bytes());
    assert!(t.len() > CHUNK);
    t.into_bytes()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// Production rules, texts of 40 to 200 KiB, random chunk partitions.
    #[test]
    fn production_rules_offsets(text in arb_text_large(), sizes in sizes_large()) {
        let bytes = text.into_bytes();
        let found = scan_chunked(rules(), MAX_MATCH, &bytes, &sizes);
        assert_located(&bytes, &found);
    }

    /// Test rule set bounded at 64 bytes, short texts, chunks of 1 to 16 bytes.
    #[test]
    fn small_rules_offsets(
        bytes in small_text(),
        sizes in prop::collection::vec(1usize..=16, 1..8),
    ) {
        let found = scan_chunked(&small_rules(), 64, &bytes, &sizes);
        assert_located(&bytes, &found);
    }

    /// `Session::scan` on a `.txt` file over `CHUNK` with a detectable value
    /// spanning the 1 MiB boundary.
    #[test]
    fn session_offsets_across_chunk(
        filler in arb_text_large(),
        value in detectable(),
        at in any::<prop::sample::Index>(),
    ) {
        prop_assume!(value.len() >= 2);
        let before = 1 + at.index(value.len() - 1);
        let bytes = across_boundary(&filler, &value, before);
        let found = scan_session(&bytes);
        assert_located(&bytes, &found);
    }
}

/// A value split by the `CHUNK` boundary is reported at its file offset.
#[test]
fn email_across_chunk_is_found_at_file_offset() {
    let value = "someone@example.com";
    let bytes = across_boundary("lorem ipsum ", value, 7);
    let found = scan_session(&bytes);
    assert!(
        found.iter().any(|(s, v)| *s == CHUNK - 7 && v == value),
        "{found:?}"
    );
    assert_located(&bytes, &found);
}
