use std::{fs, sync::atomic::AtomicBool};
use veil_core::{ScanLimits, Session};

fn scan(samples: &[&str]) -> (tempfile::TempDir, Session) {
    let dir = tempfile::tempdir().unwrap();
    let paths = samples
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let path = dir.path().join(format!("{i}.txt"));
            fs::write(&path, s).unwrap();
            path
        })
        .collect();
    (
        dir,
        Session::scan(
            paths,
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        )
        .unwrap(),
    )
}

#[test]
fn checksum_evidence_is_masked_and_correlated() {
    let (dir, s) = scan(&[
        "2345 6789 0124\n4111-1111-1111-1111\nGB82 WEST 1234 5698 7654 32",
        "234567890124\n4111111111111111\nGB82WEST12345698765432",
    ]);
    let file = &s.files[0];
    assert_eq!(
        file.findings.iter().map(|h| h.category).collect::<Vec<_>>(),
        ["Aadhaar", "Payment card", "IBAN"]
    );
    assert!(file.findings.iter().all(|h| h.severity == "high"));
    assert_eq!(s.links.len(), 3);
    for fmt in ["text", "json", "html", "pdf"] {
        let report = s.report(fmt).unwrap();
        for v in ["2345", "4111", "GB82"] {
            assert!(!report.contains(v))
        }
    }
    let r = file.export(&[0, 1, 2], &[], dir.path()).unwrap();
    assert_eq!(r.remaining, 0);
    assert_eq!(
        fs::read_to_string(dir.path().join(r.copy)).unwrap(),
        "[REDACTED]\n[REDACTED]\n[REDACTED]"
    );
}

#[test]
fn reject_invalid_numbers_and_unrelated_versions() {
    let (_,s)=scan(&["2345 6789 0125\n4111 1111 1111 1112\nGB81 WEST 1234 5698 7654 32\nVersion 1.2.3.4\nGPS: 91.01, 49.33\nmytoken=quantity\npassword=changeme"]);
    assert!(s.files[0].findings.is_empty())
}

#[test]
fn contextual_rules_and_credential_boundaries() {
    let (dir,s)=scan(&["🔒 DB_PASSWORD=\"two words!\"\nAPI_KEY='short'\nAuthorization: Bearer fake-demo-123\nclient_secret=abc\nPAN: ABCPA1234X\nGPS: 10.04, -8.88\nIP: 1.2.3.4"]);
    let f = &s.files[0];
    assert_eq!(
        f.findings.iter().map(|h| h.category).collect::<Vec<_>>(),
        [
            "Credential",
            "Credential",
            "Credential",
            "Credential",
            "PAN",
            "GPS",
            "IP"
        ]
    );
    assert_eq!(f.findings[3].confidence, "medium");
    assert_eq!(f.findings[3].severity, "critical");
    let r = f.export(&[0, 1, 2, 3], &[], dir.path()).unwrap();
    let copy = fs::read_to_string(dir.path().join(r.copy)).unwrap();
    assert!(copy.starts_with("🔒 DB_PASSWORD=\"[REDACTED]\"\nAPI_KEY='[REDACTED]'\nAuthorization: Bearer [REDACTED]\nclient_secret=[REDACTED]"));
    assert_eq!(r.remaining, 3);
}

#[test]
fn formatted_repeat_blocks_export() {
    let (dir, s) = scan(&["4111 1111 1111 1111\n4111111111111111"]);
    assert!(s.files[0].export(&[0], &[], dir.path()).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1)
}

#[test]
fn overlapping_selections_preserve_neighbors() {
    let (dir, s) = scan(&["password=demo@example.org; keep"]);
    let receipt = s.files[0].export(&[0, 1], &[], dir.path()).unwrap();
    assert_eq!(
        fs::read_to_string(dir.path().join(receipt.copy)).unwrap(),
        "password=[REDACTED]; keep"
    )
}

#[test]
fn screenshot_card_grouped_words() {
    let path = std::path::PathBuf::from("../../tests/fixtures/card.png");
    let before = fs::read(&path).unwrap();
    let s = Session::scan(
        vec![path.clone()],
        ScanLimits::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    let entry = &s.files[0];
    assert_eq!(entry.findings.len(), 1);
    assert_eq!(entry.findings[0].category, "Payment card");
    let area = entry.findings[0].area.unwrap();
    assert!(area.x > 280 && area.x < 335 && area.x + area.w > 800);
    let dir = tempfile::tempdir().unwrap();
    let r = entry.export(&[0], &[], dir.path()).unwrap();
    let copy = image::open(dir.path().join(r.copy)).unwrap().into_rgba8();
    assert_eq!(r.remaining, 0);
    assert_eq!(copy.get_pixel(500, 90).0, [0, 0, 0, 255]);
    assert_eq!(fs::read(path).unwrap(), before);
}
