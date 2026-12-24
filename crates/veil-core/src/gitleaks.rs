//! Optional trusted executable. Never pass a user-controlled filename or use
//! a repository working directory, local config, ignore file or inherited token.
use super::*;
use std::process::Command;

fn command() -> Result<Option<Command>> {
    let Some(executable) = std::env::var_os("VEIL_GITLEAKS") else {
        return Ok(None);
    };
    let path = PathBuf::from(executable);
    if !path.is_absolute() || !path.is_file() {
        return Err("Gitleaks requires an absolute executable path");
    }
    let mut command = Command::new(path);
    command.env_clear();
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    Ok(Some(command))
}
pub fn doctor() -> Result<Option<String>> {
    let Some(mut cmd) = command()? else {
        return Ok(None);
    };
    let dir = tempfile::tempdir().map_err(|_| "Gitleaks working directory unavailable")?;
    let version = crate::process::run(
        cmd.current_dir(dir.path()).arg("version"),
        &[],
        &AtomicBool::new(false),
    )?;
    Ok(Some(version.trim().to_string()))
}
#[derive(Deserialize)]
struct Match {
    #[serde(rename = "Secret")]
    secret: String,
    #[serde(rename = "StartLine")]
    line: usize,
    #[serde(rename = "EndLine")]
    end: usize,
}
pub fn extend(text: &str, hits: &mut Vec<Finding>, cancel: &AtomicBool) -> Result<()> {
    let Some(mut cmd) = command()? else {
        return Ok(());
    };
    let dir = tempfile::tempdir().map_err(|_| "Gitleaks working directory unavailable")?;
    let output = crate::process::run(
        cmd.current_dir(dir.path()).args([
            "stdin",
            "--no-banner",
            "--log-level",
            "fatal",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--exit-code",
            "0",
            "--ignore-gitleaks-allow",
        ]),
        text.as_bytes(),
        cancel,
    )?;
    let matches: Vec<Match> =
        serde_json::from_str(&output).map_err(|_| "Invalid Gitleaks output")?;
    if matches.is_empty() {
        return Ok(());
    }
    if matches.len() > 1000 {
        return Err("Gitleaks finding limit");
    }
    let mut starts = vec![0];
    for (i, _) in text.match_indices('\n') {
        if starts.len() >= 1_000_000 {
            return Err("Gitleaks line limit");
        }
        starts.push(i + 1)
    }
    for m in matches {
        let index = m.line.checked_sub(1).ok_or("Invalid Gitleaks line")?;
        let offset = *starts.get(index).ok_or("Invalid Gitleaks line")?;
        let end = starts.get(m.end).copied().unwrap_or(text.len());
        let segment = text.get(offset..end).ok_or("Invalid Gitleaks span")?;
        if m.secret.is_empty() || !segment.contains(&m.secret) {
            return Err("Unmapped Gitleaks result");
        }
        if m.secret == "[REDACTED]" {
            continue;
        }
        for (at, _) in segment.match_indices(&m.secret) {
            let start = offset + at;
            if hits.iter().any(|h| {
                h.category == "Credential"
                    && h.start <= start
                    && h.start + h.value.len() >= start + m.secret.len()
            }) {
                continue;
            }
            if hits.len() >= 1000 {
                return Err("Gitleaks finding limit");
            }
            hits.push(Finding {
                category: "Credential",
                reason: "Local Gitleaks rule matched. Remove and rotate if shared.",
                severity: "critical",
                confidence: "high",
                start,
                member: None,
                area: None,
                value: m.secret.clone(),
                masked: "••••••".into(),
            })
        }
    }
    detect::deduplicate(hits);
    Ok(())
}
