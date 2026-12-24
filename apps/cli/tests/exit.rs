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
