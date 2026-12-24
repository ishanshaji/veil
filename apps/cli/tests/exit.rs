use std::{fs, process::Command};
#[test]
fn codes_and_report_privacy() {
    let cli = env!("CARGO_BIN_EXE_veil");
    let dir = std::env::temp_dir().join(format!("veil-cli-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let input = dir.join("input.env");
    let run = |args: &[&str]| {
        Command::new(cli)
            .arg("scan")
            .arg(&input)
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(&input, "ordinary text").unwrap();
    assert_eq!(run(&[]).status.code(), Some(0));
    let example = "password=NonFunctionalOnly123";
    fs::write(&input, example).unwrap();
    let report = run(&["--policy", "github", "--format", "json"]);
    assert_eq!(report.status.code(), Some(1));
    assert!(!String::from_utf8(report.stdout)
        .unwrap()
        .contains("NonFunctionalOnly123"));
    assert_eq!(run(&["--policy", "unknown"]).status.code(), Some(2));
    assert_eq!(
        run(&["--output", input.to_str().unwrap()]).status.code(),
        Some(3)
    );
    assert_eq!(fs::read_to_string(&input).unwrap(), example);
    fs::remove_file(input.clone()).unwrap();
    assert_eq!(run(&[]).status.code(), Some(4));
    fs::remove_dir(dir).unwrap();
}

#[test]
fn missing_configured_parser_marks_incomplete() {
    let result = Command::new(env!("CARGO_BIN_EXE_veil"))
        .env("VEIL_GITLEAKS", "relative-tool")
        .args(["scan", "../../tests/fixtures/demo/notes.txt"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(4));
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("Gitleaks scan failed"));
}

#[test]
#[ignore = "requires VEIL_GITLEAKS pointing to the local Gitleaks binary"]
fn local_gitleaks() {
    let exe = std::env::var("VEIL_GITLEAKS").unwrap();
    let dir = std::env::temp_dir().join(format!("veil-gitleaks-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("sample.txt");
    let synthetic = ["ghp", "Ab7fMpWe9RTpYuQvLx38ZKrmNwjqB6HCFkDe"].join("_");
    fs::write(&file, format!("{}\nAPI_KEY={}", synthetic, synthetic)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_veil"))
        .env("VEIL_GITLEAKS", exe)
        .arg("scan")
        .arg(&file)
        .args(["--format", "json"])
        .output()
        .unwrap();
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&synthetic));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&synthetic));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["files"][0]["findings"].as_array().unwrap().len(), 2);
}
