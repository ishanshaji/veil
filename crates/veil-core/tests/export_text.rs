//! Redacted copies of structured text files stay valid and lose the selected
//! values, including bare JSON literals and CSV captures that cross fields.
use std::{fs, path::Path, sync::atomic::AtomicBool};
use veil_core::{ScanLimits, Session};

fn scan(name: &str, text: &str) -> (tempfile::TempDir, Session) {
    std::env::remove_var("VEIL_GITLEAKS");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    fs::write(&path, text).unwrap();
    let s = Session::scan(
        vec![path],
        ScanLimits::default(),
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    (dir, s)
}

fn ids(s: &Session, category: &str) -> Vec<usize> {
    let found: Vec<_> = (0..s.files[0].findings.len())
        .filter(|&i| s.files[0].findings[i].category == category)
        .collect();
    assert!(!found.is_empty(), "no {category} finding");
    found
}

fn export(dir: &Path, s: &Session, ids: &[usize]) -> String {
    let r = s.files[0].export(ids, &[], dir).unwrap();
    fs::read_to_string(dir.join(r.copy)).unwrap()
}

#[test]
fn bare_json_number_is_quoted() {
    let text = r#"{"card": 4111111111111111, "note": "keep", "n": [1, true, null]}"#;
    let (dir, s) = scan("a.json", text);
    let selected = ids(&s, "Payment card");
    let copy = export(dir.path(), &s, &selected);
    let v: serde_json::Value = serde_json::from_str(&copy).unwrap();
    assert_eq!(v["card"], "[REDACTED]");
    assert_eq!(v["note"], "keep");
    assert_eq!(v["n"], serde_json::json!([1, true, null]));
    assert!(!copy.contains("4111111111111111"));
}

#[test]
fn bare_json_credential_is_quoted() {
    let (dir, s) = scan("a.json", r#"{"token": 12345678}"#);
    let selected = ids(&s, "Credential");
    let copy = export(dir.path(), &s, &selected);
    assert_eq!(copy, r#"{"token": "[REDACTED]"}"#);
}

#[test]
fn json_string_value_stays_inside_its_quotes() {
    let text = "{\"a\": \"x 4111111111111111 y\", \"b\": 4111 }";
    let (dir, s) = scan("a.json", text);
    let selected = ids(&s, "Payment card");
    let copy = export(dir.path(), &s, &selected);
    assert_eq!(copy, "{\"a\": \"x [REDACTED] y\", \"b\": 4111 }");
}

#[test]
fn json_with_bom_and_crlf() {
    let text =
        "\u{feff}{\r\n  \"card\": 4111111111111111,\r\n  \"mail\": \"a@example.org\"\r\n}\r\n";
    let (dir, s) = scan("a.json", text);
    let mut selected = ids(&s, "Payment card");
    selected.extend(ids(&s, "Email"));
    let copy = export(dir.path(), &s, &selected);
    assert_eq!(
        copy,
        "\u{feff}{\r\n  \"card\": \"[REDACTED]\",\r\n  \"mail\": \"[REDACTED]\"\r\n}\r\n"
    );
}

#[test]
fn json_key_selection_still_fails() {
    let (dir, s) = scan("a.json", r#"{"user@example.org": 1}"#);
    assert!(s.files[0].export(&[0], &[], dir.path()).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

fn rows(copy: &str) -> Vec<Vec<String>> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(copy.as_bytes())
        .records()
        .map(|r| r.unwrap().iter().map(String::from).collect())
        .collect()
}

#[test]
fn csv_address_across_commas_is_clamped() {
    let text = "id,note,city,state\r\n1,home address: 1 Main St,Springfield,IL\r\n";
    let (dir, s) = scan("a.csv", text);
    let selected = ids(&s, "Address");
    let copy = export(dir.path(), &s, &selected);
    let rows = rows(&copy);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].len(), 4);
    assert_eq!(rows[1][1], "home address: [REDACTED]");
    assert!(!copy.contains("1 Main St"));
    assert!(copy.ends_with("\r\n"));
}

#[test]
fn csv_quoted_field_is_clamped_to_its_quotes() {
    let text = "\u{feff}id,note,x\n1,\"home address: 1 Main St, Springfield\",y\n";
    let (dir, s) = scan("a.csv", text);
    let selected = ids(&s, "Address");
    let copy = export(dir.path(), &s, &selected);
    let rows = rows(&copy);
    assert_eq!(rows[1], ["1", "home address: [REDACTED]", "y"]);
    assert!(!copy.contains("1 Main St"));
    assert!(copy.starts_with('\u{feff}'));
}

#[test]
fn csv_overlapping_selections_merge() {
    let text = "id,secret\n1,password=demo@example.org\n";
    let (dir, s) = scan("a.csv", text);
    let all: Vec<_> = (0..s.files[0].findings.len()).collect();
    assert!(all.len() >= 2);
    let copy = export(dir.path(), &s, &all);
    assert_eq!(copy, "id,secret\n1,password=[REDACTED]\n");
}
