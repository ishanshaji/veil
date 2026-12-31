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

/// `(category, confidence, value)` of each finding in the first file.
fn found(text: &str) -> Vec<(&'static str, &'static str, String)> {
    let (_dir, s) = scan(&[text]);
    s.files[0]
        .findings
        .iter()
        .map(|f| (f.category, f.confidence, f.value().to_string()))
        .collect()
}
fn values(text: &str, category: &str) -> Vec<String> {
    found(text)
        .into_iter()
        .filter(|f| f.0 == category)
        .map(|f| f.2)
        .collect()
}

#[test]
fn labels_in_json_and_quoted_yaml() {
    let json = r#"{"username": "alice", "dob": "1990-01-01", "name": "Jane Doe", "home address": "12 Main St"}"#;
    let rows: Vec<_> = found(json).into_iter().map(|f| (f.0, f.2)).collect();
    let row = |c, v: &str| (c, v.to_string());
    assert_eq!(
        rows,
        [
            row("Username", "alice"),
            row("Birth date", "1990-01-01"),
            row("Name", "Jane Doe"),
            row("Address", "12 Main St"),
        ]
    );
    let yaml = "name: 'Jane Doe'\n\
        home address: 'O\"Neil House, 4 Elm Rd'\n\
        street address: \"12 Main St, Springfield\", next\n\
        mailing address: 7 O'Connell St\n\
        'bank account': '12345678'\n\
        \"gps\": \"12.5, 77.25\"\n\
        \"student_id\": \"S-1234\"\n\
        'employee id': 'E-998'\n\
        'date of birth': '01/02/1990'\n";
    let rows: Vec<_> = found(yaml).into_iter().map(|f| (f.0, f.2)).collect();
    assert_eq!(
        rows,
        [
            row("Name", "Jane Doe"),
            row("Address", "O\"Neil House, 4 Elm Rd"),
            row("Address", "12 Main St, Springfield"),
            row("Address", "7 O'Connell St"),
            row("Bank account", "12345678"),
            row("GPS", "12.5, 77.25"),
            row("Student ID", "S-1234"),
            row("Employee ID", "E-998"),
            row("Birth date", "01/02/1990"),
        ]
    );
}

#[test]
fn credential_key_names() {
    let keys = [
        "SECRET_KEY",
        "secretKey",
        "aws_secret_access_key",
        "DB_PASS",
        "MYSQL_PWD",
        "passphrase",
        "PRIVATE_KEY",
        "passwd",
    ];
    for key in keys {
        let text = format!("{key}=s3cr3t-value-1");
        assert_eq!(
            found(&text),
            [("Credential", "high", "s3cr3t-value-1".to_string())],
            "{key}"
        );
    }
    let text =
        "passport: X1234567\ncompass: north-east\nPWD=/home/alice\nOLDPWD=/tmp\nbypass=enabled1\n";
    assert!(values(text, "Credential").is_empty());
}

#[test]
fn private_key_blocks() {
    let body = "\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n";
    for kind in [
        "ENCRYPTED PRIVATE KEY",
        "DSA PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
        "RSA PRIVATE KEY",
    ] {
        let block = format!("-----BEGIN {kind}-----{body}-----END {kind}-----");
        let text = format!("key follows\n{block}\ndone\n");
        assert_eq!(values(&text, "Credential"), [block], "{kind}");
    }
    let open = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n";
    assert!(values(open, "Credential").is_empty());
}

#[test]
fn provider_tokens() {
    let alnum = |n: usize| "aB3xZ9".chars().cycle().take(n).collect::<String>();
    let tokens = [
        format!("ghp_{}", alnum(36)),
        format!("gho_{}", alnum(36)),
        format!("ghs_{}", alnum(36)),
        format!("github_pat_{}_{}", alnum(22), alnum(59)),
        format!("xoxb-1234567890-{}", alnum(24)),
        format!("sk_live_{}", alnum(24)),
        format!("rk_live_{}", alnum(40)),
        format!("AIza{}-_", alnum(33)),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXg".to_string(),
    ];
    for token in &tokens {
        let text = format!("config {token}\n");
        assert_eq!(
            found(&text),
            [("Credential", "high", token.clone())],
            "{token}"
        );
    }
    let near = [
        format!("ghp_{}", alnum(35)),
        format!("ghp_{}", alnum(37)),
        format!("xghp_{}", alnum(36)),
        format!("sk_test_{}", alnum(24)),
        "xoxb-short".to_string(),
        "eyJhbGci.eyJzdWIi.sig".to_string(),
    ];
    for text in &near {
        assert!(values(text, "Credential").is_empty(), "{text}");
    }
}

#[test]
fn ipv6_versus_code_paths() {
    let code = "use std::fs;\nlet x = Self::default();\nuse crate::detect;\n\
        std::vector<int> v; boost::asio::ip; a::b::cafe; Foo::bad\n";
    assert!(values(code, "IP").is_empty(), "{:?}", found(code));
    let text = "server 2001:db8::1\nlocalhost ::1 or [::1]:8080\n\
        link fe80::1ff:fe23:4567:890a%eth0\nfull 2001:db8:0:0:0:0:2:1\nv4 IP:192.0.2.7\n";
    assert_eq!(
        values(text, "IP"),
        [
            "2001:db8::1",
            "::1",
            "::1",
            "fe80::1ff:fe23:4567:890a",
            "2001:db8:0:0:0:0:2:1",
            "192.0.2.7"
        ]
    );
}

#[test]
fn dollar_values_versus_variable_references() {
    let bcrypt = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";
    let text = format!("password=$3cr3tP@ss\npasswd='{bcrypt}'\n");
    assert_eq!(values(&text, "Credential"), ["$3cr3tP@ss", bcrypt]);
    let refs = "password=$DB_PASSWORD\npassword=${DB_PASSWORD}\n\
        password=\"${DB_PASSWORD:-x}\"\npassword=\"$(cat /run/secrets/db)\"\n\
        password=$1\npassword=$env:DB_PASS\ntoken=<your-token>\napi_key=\"<API KEY>\"\n";
    assert!(values(refs, "Credential").is_empty(), "{:?}", found(refs));
}

#[test]
fn numbers_next_to_non_ascii_letters() {
    // ASCII word boundaries treat a CJK letter as a separator.
    assert_eq!(
        values("卡号4111111111111111。", "Payment card"),
        ["4111111111111111"]
    );
}
