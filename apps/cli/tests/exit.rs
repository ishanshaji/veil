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
fn limit_options() {
    let cli = env!("CARGO_BIN_EXE_veil");
    let dir = std::env::temp_dir().join(format!("veil-cli-limits-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let plain = dir.join("plain.txt");
    fs::write(&plain, "ordinary text").unwrap();
    let emails = dir.join("emails.txt");
    fs::write(
        &emails,
        "a.person@example.com\nb.person@example.com\nc.person@example.com",
    )
    .unwrap();
    let scan = |file: &std::path::Path, args: &[&str]| {
        Command::new(cli)
            .arg("scan")
            .arg(file)
            .args(args)
            .output()
            .unwrap()
    };
    // Each option is accepted with a valid value, alone and together.
    let valid = [
        ("--max-file-size", "1000"),
        ("--max-files", "1"),
        ("--max-batch-size", "1000"),
        ("--max-image-pixels", "1"),
        ("--max-findings", "1"),
    ];
    for (option, value) in valid {
        let out = scan(&plain, &[option, value]);
        assert_eq!(out.status.code(), Some(0), "{option}");
    }
    let all: Vec<&str> = valid.iter().flat_map(|(o, v)| [*o, *v]).collect();
    let mut mixed = vec!["--format", "json"];
    mixed.extend(&all);
    mixed.extend(["--policy", "general"]);
    assert_eq!(scan(&plain, &mixed).status.code(), Some(0));
    // Non-numeric, zero and over-ceiling values exit 2 with a stderr message.
    let ceilings = [
        ("--max-file-size", "maxFileSize", "100000001"),
        ("--max-files", "maxFiles", "10001"),
        ("--max-batch-size", "maxBatchSize", "1000000001"),
        ("--max-image-pixels", "maxImagePixels", "50000001"),
        ("--max-findings", "maxFindings", "1001"),
    ];
    for (option, field, over) in ceilings {
        for bad in ["ten", "-1", "1.5"] {
            let out = scan(&plain, &[option, bad]);
            assert_eq!(out.status.code(), Some(2), "{option} {bad}");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(
                stderr.contains(&format!("Invalid value for {option}")),
                "{stderr}"
            );
        }
        for bad in ["0", over] {
            let out = scan(&plain, &[option, bad]);
            assert_eq!(out.status.code(), Some(2), "{option} {bad}");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(
                stderr.contains("Invalid limit") && stderr.contains(field),
                "{stderr}"
            );
        }
    }
    // Without a limit the findings are reported (exit 1); a finding limit
    // below the number of findings marks the file partial (exit 4).
    assert_eq!(scan(&emails, &[]).status.code(), Some(1));
    assert_eq!(
        scan(&emails, &["--max-findings", "1"]).status.code(),
        Some(4)
    );
    // Sanitize accepts limit options too.
    let out_dir = dir.join("out");
    fs::create_dir(&out_dir).unwrap();
    let sanitize = |args: &[&str]| {
        let mut child = Command::new(cli)
            .arg("sanitize")
            .arg(&emails)
            .args(["--output", out_dir.to_str().unwrap()])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"REDACT\n").unwrap();
        child.wait_with_output().unwrap()
    };
    let out = sanitize(&["--max-findings", "10", "--max-file-size", "1000"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("Verified 3"));
    let out = sanitize(&["--max-files", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("Invalid limit"));
    fs::remove_dir_all(dir).unwrap();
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
