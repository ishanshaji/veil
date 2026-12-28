// Feature: foundation-hardening, Property 3: Streamed hashing equals whole-file hashing
//! **Validates: Requirements 2.1**
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;
use veil_core::{hash_reader, ScanLimits, Session, CHUNK};

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Chunk sizes from 1 to `CHUNK`, biased toward small values so many chunk boundaries occur.
fn arb_chunk() -> impl Strategy<Value = usize> {
    prop_oneof![1usize..=64, 1usize..=4096, 1usize..=CHUNK, Just(CHUNK)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn streamed_hash_equals_whole_hash_small(
        bytes in prop::collection::vec(any::<u8>(), 0..=8192),
        chunk in arb_chunk(),
    ) {
        let streamed = hash_reader(&mut bytes.as_slice(), chunk).unwrap();
        prop_assert_eq!(streamed, digest(&bytes));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]
    #[test]
    fn streamed_hash_equals_whole_hash_large(
        len in (CHUNK + 1)..=(3 * CHUNK),
        seed in any::<u8>(),
        chunk in prop_oneof![1024usize..=CHUNK, Just(CHUNK), Just(CHUNK - 1)],
    ) {
        // Deterministic pseudo-random content keeps generation cheap for multi-MiB inputs.
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(seed as u32 % 32) as u8 ^ seed)
            .collect();
        let streamed = hash_reader(&mut bytes.as_slice(), chunk).unwrap();
        prop_assert_eq!(streamed, digest(&bytes));
    }
}

/// Two identical text files larger than `CHUNK` are marked duplicate; a copy differing in the
/// last byte is not.
#[test]
fn large_identical_text_files_are_duplicates() {
    std::env::remove_var("VEIL_GITLEAKS");
    let dir = tempfile::tempdir().unwrap();
    let line = "plain text line without any sensitive values\n";
    let mut text = line.repeat(CHUNK / line.len() + 100);
    assert!(text.len() > CHUNK);
    std::fs::write(dir.path().join("a.txt"), &text).unwrap();
    std::fs::write(dir.path().join("b.txt"), &text).unwrap();
    text.pop();
    text.push('x');
    std::fs::write(dir.path().join("c.txt"), &text).unwrap();

    let s = Session::scan(
        vec![dir.path().to_path_buf()],
        ScanLimits::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(s.files.len(), 3);
    let index = |name: &str| s.files.iter().position(|e| e.name == name).unwrap();
    let (a, b, c) = (index("a.txt"), index("b.txt"), index("c.txt"));
    let (first, second) = (a.min(b), a.max(b));
    assert_eq!(s.files[first].duplicate, None);
    assert_eq!(s.files[second].duplicate, Some(first));
    assert_eq!(s.files[c].duplicate, None);
}
