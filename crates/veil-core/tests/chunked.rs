// Feature: foundation-hardening, Property 4: Chunked detection equals whole-text detection
//! **Validates: Requirements 2.2, 2.3, 2.5, 2.6**
//!
//! `TextScanner` fed in random chunk partitions must give the same findings,
//! order, `truncated` flag and errors as one push of the whole input.
mod common;

use common::*;
use proptest::prelude::*;
use veil_core::{rules, Error, Rule, TextScanner, MAX_MATCH};

type Row = (usize, &'static str, &'static str, &'static str, String);
type Outcome = Result<(Vec<Row>, bool), Error>;

/// Feeds `bytes` in chunks whose sizes cycle through `sizes`.
fn scan(rules: &[Rule], max_match: usize, max: usize, bytes: &[u8], sizes: &[usize]) -> Outcome {
    let mut s = TextScanner::new(rules, max_match, max);
    if bytes.is_empty() {
        s.push(&[])?;
    }
    let mut rest = bytes;
    let mut i = 0;
    while !rest.is_empty() {
        let n = sizes[i % sizes.len()].clamp(1, rest.len());
        let (part, tail) = rest.split_at(n);
        s.push(part)?;
        rest = tail;
        i += 1;
    }
    let f = s.finish()?;
    let rows = f
        .list
        .iter()
        .map(|f| {
            (
                f.start,
                f.category,
                f.confidence,
                f.reason,
                f.value().to_string(),
            )
        })
        .collect();
    Ok((rows, f.truncated))
}

/// Checks the property for one input and partition.
fn check(rules: &[Rule], max_match: usize, max: usize, bytes: &[u8], sizes: &[usize]) {
    let whole = scan(rules, max_match, max, bytes, &[usize::MAX]);
    let chunked = scan(rules, max_match, max, bytes, sizes);
    assert_eq!(chunked, whole, "sizes {sizes:?}, max_findings {max}");
}

/// Rarely replaces one byte, to cover NotUtf8 and ExtensionMismatch.
fn corrupt(bytes: &mut [u8], c: Option<(prop::sample::Index, u8)>) {
    if let (Some((at, b)), false) = (c, bytes.is_empty()) {
        bytes[at.index(bytes.len())] = b;
    }
}

fn corruption() -> impl Strategy<Value = Option<(prop::sample::Index, u8)>> {
    prop::option::weighted(
        0.1,
        (
            any::<prop::sample::Index>(),
            prop_oneof![Just(0u8), Just(0xffu8), Just(0xe2u8), Just(0x80u8)],
        ),
    )
}

/// Arbitrary bytes: invalid UTF-8, NUL, split multi-byte characters, PDF/ZIP magic.
fn arb_bytes_with_splits() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..8),
        prop::sample::select(vec![
            "é".as_bytes(),
            "漢".as_bytes(),
            "😀".as_bytes(),
            b"\0",
            b"\xff",
            b"\xe2\x82",
            b"a@b.com ",
            b"key=abc ",
        ])
        .prop_map(|b| b.to_vec()),
    ];
    (
        prop::sample::select(vec![&b""[..], b"%PDF-", b"PK\x03\x04", b"%PD", b"PK\x03"]),
        prop::collection::vec(piece, 0..20),
    )
        .prop_map(|(head, parts)| [head.to_vec(), parts.concat()].concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Production rules with `MAX_MATCH`, texts of 40 to 200 KiB.
    #[test]
    fn production_rules_large_text(
        text in arb_text_large(),
        sizes in sizes_large(),
        max in prop_oneof![1usize..=50, Just(1000usize)],
        c in corruption(),
    ) {
        let mut bytes = text.into_bytes();
        prop_assert!(bytes.len() > MAX_MATCH);
        corrupt(&mut bytes, c);
        check(rules(), MAX_MATCH, max, &bytes, &sizes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Test rule set bounded at 64 bytes with `max_match = 64`, short inputs
    /// and chunk sizes of 1 to 16 bytes, to exercise resume and boundaries.
    #[test]
    fn small_rules_short_text(
        bytes in prop_oneof![3 => small_text(), 1 => arb_bytes_with_splits()],
        sizes in prop::collection::vec(1usize..=16, 1..8),
        max in 1usize..=8,
        c in corruption(),
    ) {
        let mut bytes = bytes;
        corrupt(&mut bytes, c);
        check(&small_rules(), 64, max, &bytes, &sizes);
    }
}
