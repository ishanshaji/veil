// Feature: foundation-hardening, Property 9: Errors never contain paths or contents
//! **Validates: Requirements 4.5**
use proptest::prelude::*;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use veil_core::{ScanLimits, Session, Status};

/// Writes one tiny file of every kind that produces an error or partial status,
/// with the marker in each name and each content.
fn populate(dir: &Path, marker: &str, extra: usize) {
    let w = |name: String, bytes: Vec<u8>| std::fs::write(dir.join(name), bytes).unwrap();
    w(
        format!("{marker}-valid.txt"),
        format!("{marker} contact {marker}@example.com\n").into_bytes(),
    );
    let mut invalid = marker.as_bytes().to_vec();
    invalid.push(0xFF);
    w(format!("{marker}-invalid.txt"), invalid);
    w(
        format!("{marker}-pdf.txt"),
        format!("%PDF-1.4 {marker}").into_bytes(),
    );
    w(
        format!("{marker}-nul.txt"),
        format!("{marker}\0{marker}").into_bytes(),
    );
    w(
        format!("{marker}.bin"),
        format!("\x01\x02{marker}").into_bytes(),
    );
    w(
        format!("{marker}-large.txt"),
        marker.repeat(40).into_bytes(),
    );
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend_from_slice(marker.as_bytes());
    zip.extend_from_slice(&[0xFF, 0x00, 0x13]);
    w(format!("{marker}.zip"), zip);
    let sub = dir.join(format!("{marker}-dir"));
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(
        sub.join(format!("{marker}-nested.txt")),
        format!("{marker} token\n"),
    )
    .unwrap();
    for i in 0..extra {
        w(
            format!("{marker}-{i}.txt"),
            format!("{marker} {i}\n").into_bytes(),
        );
    }
}

fn leaks(text: &str, secrets: &[String]) -> Option<String> {
    secrets
        .iter()
        .find(|s| text.contains(s.as_str()))
        .map(|s| format!("{text:?} contains {s:?}"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn errors_never_contain_paths_or_contents(
        marker in "[a-z]{8,16}".prop_map(|s| format!("mk{s}")),
        extra in 0usize..=4,
        max_file_size in prop_oneof![1u64..=400, Just(ScanLimits::CEILING.max_file_size)],
        max_files in prop_oneof![1usize..=14, Just(ScanLimits::CEILING.max_files)],
        max_findings in prop_oneof![1usize..=3, Just(ScanLimits::CEILING.max_findings)],
    ) {
        std::env::remove_var("VEIL_GITLEAKS");
        let dir = tempfile::tempdir().unwrap();
        populate(dir.path(), &marker, extra);
        let limits = ScanLimits { max_file_size, max_files, max_findings, ..ScanLimits::default() };
        let s = Session::scan(vec![dir.path().to_path_buf()], limits, &AtomicBool::new(false), |_| {})
            .unwrap();

        let full = dir.path().to_string_lossy().into_owned();
        let last = dir.path().file_name().unwrap().to_string_lossy().into_owned();
        let secrets = vec![marker.clone(), full, last];

        let value = serde_json::to_value(&s).unwrap();
        if let Some(stopped) = value["stopped"].as_str() {
            prop_assert!(leaks(stopped, &secrets).is_none(), "stopped: {:?}", leaks(stopped, &secrets));
        }
        if let Some(e) = s.stopped {
            let json = serde_json::to_string(&e).unwrap();
            prop_assert!(leaks(&json, &secrets).is_none(), "stopped error: {:?}", leaks(&json, &secrets));
        }
        for f in value["files"].as_array().unwrap() {
            let status = f["status"].as_str().unwrap();
            prop_assert!(leaks(status, &secrets).is_none(), "status: {:?}", leaks(status, &secrets));
            let outcome = f["outcome"].to_string();
            prop_assert!(leaks(&outcome, &secrets).is_none(), "outcome: {:?}", leaks(&outcome, &secrets));
            // Member lists may name archive members, but never the folder path.
            for m in f["members"].as_array().unwrap() {
                let m = m.as_str().unwrap();
                prop_assert!(leaks(m, &secrets[1..]).is_none(), "member: {:?}", leaks(m, &secrets[1..]));
            }
        }
        for entry in &s.files {
            let json = serde_json::to_string(&entry.status).unwrap();
            prop_assert!(leaks(&json, &secrets).is_none(), "status json: {:?}", leaks(&json, &secrets));
            if let Status::Failed(e) = entry.status {
                let json = serde_json::to_string(&e).unwrap();
                prop_assert!(leaks(&json, &secrets).is_none(), "error json: {:?}", leaks(&json, &secrets));
                prop_assert!(leaks(&e.message(), &secrets).is_none());
            }
        }
    }
}
