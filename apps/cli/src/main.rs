use std::{env, path::PathBuf, process::ExitCode, sync::atomic::AtomicBool};
use veil_core::*;
const USAGE: &str = "veil scan PATH [--policy PROFILE] [--format json|html|pdf|text] [--output REPORT] [LIMITS] | veil sanitize FILE --output DIRECTORY [LIMITS] | veil doctor; LIMITS: [--max-file-size BYTES] [--max-files COUNT] [--max-batch-size BYTES] [--max-image-pixels PIXELS] [--max-findings COUNT]";
/// Limit options and the `ScanLimits` field each one sets.
const LIMIT_OPTIONS: [(&str, &str); 5] = [
    ("--max-file-size", "maxFileSize"),
    ("--max-files", "maxFiles"),
    ("--max-batch-size", "maxBatchSize"),
    ("--max-image-pixels", "maxImagePixels"),
    ("--max-findings", "maxFindings"),
];
/// Options of `scan` and `sanitize`, parsed from the arguments after PATH.
struct Options<'a> {
    policy: &'a str,
    output: Option<PathBuf>,
    format: &'a str,
    limits: ScanLimits,
}
/// Failure of argument parsing: a usage error, a value that is not a number
/// (carrying the option name), or an Engine error raised while interpreting
/// an argument value.
enum ArgError {
    Usage,
    NotNumber(&'static str),
    Engine(Error),
}
fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(3)
        }
    }
}
fn parse(rest: &[String]) -> std::result::Result<Options<'_>, ArgError> {
    let mut o = Options {
        policy: "general",
        output: None,
        format: "text",
        limits: ScanLimits::default(),
    };
    for pair in rest.chunks(2) {
        if pair.len() != 2 {
            return Err(ArgError::Usage);
        }
        if let Some(&(option, field)) = LIMIT_OPTIONS.iter().find(|(o, _)| *o == pair[0]) {
            let value = pair[1]
                .parse::<u64>()
                .map_err(|_| ArgError::NotNumber(option))?;
            o.limits.set(field, value).map_err(ArgError::Engine)?;
            continue;
        }
        match pair[0].as_str() {
            "--format" if matches!(pair[1].as_str(), "json" | "html" | "pdf" | "text") => {
                o.format = &pair[1]
            }
            "--policy" if policies().contains_key(&pair[1]) => o.policy = &pair[1],
            "--policy" => return Err(ArgError::Engine(Error::UnknownPolicy)),
            "--output" => o.output = Some(PathBuf::from(&pair[1])),
            _ => return Err(ArgError::Usage),
        }
    }
    Ok(o)
}
/// Exit code 4 when the scan stopped, found nothing to inspect, or did not
/// fully inspect every file; 1 when any file has findings; 0 otherwise.
fn scan_exit(s: &Session) -> u8 {
    if s.stopped.is_some()
        || s.files.is_empty()
        || s.files
            .iter()
            .any(|f| !matches!(f.status, Status::Inspected))
    {
        4
    } else if s.files.iter().any(|f| !f.findings.is_empty()) {
        1
    } else {
        0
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
        eprintln!("{USAGE}");
        Ok(2)
    };
    if args.len() < 2 || !matches!(args[0].as_str(), "scan" | "sanitize") {
        return invalid();
    }
    let Options {
        policy,
        output,
        format,
        limits,
    } = match parse(&args[2..]) {
        Ok(o) => o,
        Err(ArgError::Usage) => return invalid(),
        Err(ArgError::NotNumber(option)) => {
            eprintln!("Invalid value for {option}");
            return Ok(2);
        }
        // Input errors in argument values are usage errors (exit 2); any
        // other Engine error is a job failure (exit 3, printed by main).
        Err(ArgError::Engine(e)) if e.class() == Class::Input => {
            eprintln!("{e}");
            return Ok(2);
        }
        Err(ArgError::Engine(e)) => return Err(e),
    };
    let mut s = Session::scan(
        vec![PathBuf::from(&args[1])],
        limits,
        &AtomicBool::new(false),
        |_| {},
    )?;
    s.prioritize(policy)?;
    if args[0] == "sanitize" {
        let Some(dir) = output else { return invalid() };
        if s.files.len() != 1 || !s.files[0].editable || !dir.is_dir() {
            return invalid();
        }
        let f = &s.files[0];
        let ids: Vec<_> = (0..f.findings.len()).collect();
        if ids.is_empty() && f.metadata.is_empty() {
            return Err(Error::NoRegions);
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
            .map_err(|_| Error::ConfirmationFailed)?;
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
    Ok(scan_exit(&s))
}
