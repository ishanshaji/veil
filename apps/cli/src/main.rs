use std::{env, path::PathBuf, process::ExitCode, sync::atomic::AtomicBool};
use veil_core::*;
fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(3)
        }
    }
}
fn run(args: &[String]) -> Result<u8> {
    if args == ["policies", "list"] {
        for name in policies().keys() {
            println!("{name}")
        }
        return Ok(0);
    }
    if args == ["doctor"] {
        let ok = std::process::Command::new("tesseract")
            .arg("--list-langs")
            .output()
            .is_ok_and(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .any(|l| l == "eng")
            });
        println!("English OCR available: {ok}");
        println!(
            "Gitleaks: {}",
            gitleaks_version()?
                .as_deref()
                .unwrap_or("disabled (set VEIL_GITLEAKS)")
        );
        return Ok(if ok { 0 } else { 3 });
    }
    let invalid = || {
        eprintln!("veil scan PATH [--policy PROFILE] [--format json|html|pdf|text] [--output REPORT] | veil sanitize FILE --output DIRECTORY | veil doctor");
        Ok(2)
    };
    if args.len() < 2 || !matches!(args[0].as_str(), "scan" | "sanitize") {
        return invalid();
    }
    let mut policy = "general";
    let mut output = None;
    let mut format = "text";
    for pair in args[2..].chunks(2) {
        if pair.len() != 2 {
            return invalid();
        }
        match pair[0].as_str() {
            "--format" if matches!(pair[1].as_str(), "json" | "html" | "pdf" | "text") => {
                format = &pair[1]
            }
            "--policy" if policies().contains_key(&pair[1]) => policy = &pair[1],
            "--output" => output = Some(PathBuf::from(&pair[1])),
            _ => return invalid(),
        }
    }
    let mut s = Session::scan(
        vec![PathBuf::from(&args[1])],
        &AtomicBool::new(false),
        |_| {},
    );
    s.prioritize(policy)?;
    if args[0] == "sanitize" {
        let Some(dir) = output else { return invalid() };
        if s.files.len() != 1 || !s.files[0].editable || !dir.is_dir() {
            return invalid();
        }
        let f = &s.files[0];
        let ids: Vec<_> = (0..f.findings.len()).collect();
        if ids.is_empty() && f.metadata.is_empty() {
            return Err("No regions detected");
        }
        for hit in &f.findings {
            let location = match hit.area {
                Some(r) => format!("x={} y={} width={} height={}", r.x, r.y, r.w, r.h),
                None => format!("byte {}", hit.start),
            };
            println!(
                "{} {} · {} · {}",
                hit.category, hit.masked, location, hit.reason
            );
        }
        if f.image {
            eprintln!(
                "Type REDACT to cover every listed region and strip image metadata in a new PNG."
            );
        } else {
            eprintln!("Type REDACT to replace every listed value with [REDACTED] in a new copy.");
        }
        let mut input = String::new();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|_| "Confirmation failed")?;
        if input.trim() != "REDACT" {
            return Ok(2);
        }
        let r = f.export(&ids, &[], &dir)?;
        println!(
            "Verified {} regions in {}. Remaining findings: {}",
            r.regions, r.copy, r.remaining
        );
        return Ok(if f.image {
            4
        } else if r.remaining > 0 {
            1
        } else {
            0
        });
    }
    if let Some(path) = output {
        s.save_report(&path, format)?
    } else {
        println!("{}", s.report(format)?)
    }
    Ok(
        if s.stopped.is_some()
            || s.files.is_empty()
            || s.files.iter().any(|f| f.status != "Inspected")
        {
            4
        } else if s.files.iter().any(|f| !f.findings.is_empty()) {
            1
        } else {
            0
        },
    )
}
