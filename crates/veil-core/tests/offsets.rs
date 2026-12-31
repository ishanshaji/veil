// Feature: foundation-hardening, Property 5: Finding offsets locate their values
//! **Validates: Requirements 2.4**
//!
//! Every finding's `start` is a byte offset from the start of the file and
//! `text[start..start + value.len()] == value`, both for `TextScanner` fed in
//! random chunks and for `Session::scan` on a text file larger than `CHUNK`.
//!
//! Runtime notes: the session property builds each file from a fixed ASCII
//! filler with random fragment-mixed text at the start and around the `CHUNK`
//! boundary, so each case scans 1 MiB of inert text instead of 1 MiB of
//! dense detectable values. The production-rule property bounds tiny chunks to
//! one per cycle of chunk sizes; dense 1 to 16 byte partitions are covered by
//! the small-rule property.
mod common;

use common::*;
use proptest::prelude::*;
use std::sync::atomic::AtomicBool;
use veil_core::{rules, Rule, ScanLimits, Session, Status, TextScanner, CHUNK, MAX_MATCH};

/// Filler for the bulk of the 1 MiB file: ASCII words without detectable
/// values. Multi-byte characters come from the random regions; keeping them
/// out of the filler avoids a slower regex path over the whole megabyte.
const FILLER: &str = "lorem ipsum dolor sit amet, consectetur adipiscing elit\n";

/// ASCII text with a match for every production rule, placed on both sides of
/// `FILLER`. The regex engine falls back to a slower path for a search that
/// meets a non-ASCII character, and redoes that search from its start. With a
/// match of every rule just before and just after the filler, no search
/// spans both the filler and the multi-byte characters of the random regions,
/// which keeps each case at about 0.13 s instead of 0.31 s in a debug build.
const ANCHOR: &str = "a@b.co +1234567890 ABCDE1234F 2345 6789 0123 4111 1111 1111 1111 \
    GB82WEST12345698765432 account no: 123456 10.0.0.1 password=abc\n\
    -----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY----- bearer abcdefghij\n\
    name: Abc Def\ndob: 01/01/2000\nhome address: 1 Main St\ngps: 1.0, 2.0\n\
    student_id: abc employee_id: abc username: abc\n";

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

/// Builds a file larger than `CHUNK`: `head`, then `ANCHOR`, `FILLER` and
/// `ANCHOR` again, then `near` directly ahead of `value`, which starts
/// `before` bytes ahead of the `CHUNK` boundary so it spans that boundary,
/// then `tail`.
fn across_boundary(head: &str, near: &str, value: &str, before: usize, tail: &str) -> Vec<u8> {
    let start = CHUNK - before;
    let fill_to = start - near.len() - ANCHOR.len() - 3;
    assert!(
        head.len() + ANCHOR.len() + 2 < fill_to,
        "head and near text exceed CHUNK"
    );
    let mut t = String::with_capacity(CHUNK + value.len() + tail.len() + 2);
    t.push_str(head);
    t.push('\n');
    t.push_str(ANCHOR);
    t.push('\n');
    while t.len() < fill_to {
        let n = FILLER.len().min(fill_to - t.len());
        t.push_str(&FILLER[..n]);
    }
    t.push('\n');
    t.push_str(ANCHOR);
    t.push(' ');
    t.push_str(near);
    t.push(' ');
    assert_eq!(t.len(), start);
    t.push_str(value);
    t.push(' ');
    t.push_str(tail);
    assert_eq!(&t.as_bytes()[start..start + value.len()], value.as_bytes());
    assert!(t.len() > CHUNK);
    t.into_bytes()
}

/// Fragment-mixed text of `0..max` fragments, for the regions of the session
/// file that hold detectable values.
fn arb_text_region(max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(fragment(), 0..max).prop_map(|parts| parts.join(" "))
}

/// Chunk sizes for production rules: one to five large sizes, plus at most
/// one tiny size per cycle at a random position.
fn sizes_bounded() -> impl Strategy<Value = Vec<usize>> {
    (
        prop::collection::vec(1000usize..=80_000, 1..6),
        prop::option::of((any::<prop::sample::Index>(), 1usize..=64)),
    )
        .prop_map(|(mut sizes, tiny)| {
            if let Some((at, n)) = tiny {
                let i = at.index(sizes.len() + 1);
                sizes.insert(i, n);
            }
            sizes
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// Production rules, texts of 40 to 200 KiB, random chunk partitions.
    #[test]
    fn production_rules_offsets(text in arb_text_large(), sizes in sizes_bounded()) {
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
    /// spanning the 1 MiB boundary, random text at the start of the file and
    /// on both sides of the boundary. The text ahead of the boundary averages
    /// tens of KiB, comparable to `MAX_MATCH`, so its findings fall in the
    /// scanner's deferred window when the first chunk ends.
    #[test]
    fn session_offsets_across_chunk(
        head in arb_text_region(20),
        near in arb_text_region(120),
        tail in arb_text_region(40),
        value in detectable(),
        at in any::<prop::sample::Index>(),
    ) {
        prop_assume!(value.len() >= 2);
        let before = 1 + at.index(value.len() - 1);
        let bytes = across_boundary(&head, &near, &value, before, &tail);
        let found = scan_session(&bytes);
        assert_located(&bytes, &found);
    }
}

/// A value split by the `CHUNK` boundary is reported at its file offset.
#[test]
fn email_across_chunk_is_found_at_file_offset() {
    let value = "someone@example.com";
    let bytes = across_boundary("", "lorem ipsum", value, 7, "lorem ipsum");
    let found = scan_session(&bytes);
    assert!(
        found.iter().any(|(s, v)| *s == CHUNK - 7 && v == value),
        "{found:?}"
    );
    assert_located(&bytes, &found);
}
