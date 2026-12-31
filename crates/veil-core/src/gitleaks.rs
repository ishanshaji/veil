//! Optional trusted executable. Never pass a user-controlled filename or use
//! a repository working directory, local config, ignore file or inherited token.
use super::*;
use std::{ops::Range, process::Command};

/// The configured Gitleaks command, `None` when `VEIL_GITLEAKS` is unset.
pub(crate) fn command() -> Result<Option<Command>> {
    let Some(executable) = std::env::var_os("VEIL_GITLEAKS") else {
        return Ok(None);
    };
    let path = PathBuf::from(executable);
    if !path.is_absolute() || !path.is_file() {
        return Err(Error::GitleaksPath);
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
    let dir = tempfile::tempdir().map_err(|_| Error::GitleaksDirUnavailable)?;
    let version = crate::process::run(
        cmd.current_dir(dir.path()).arg("version"),
        &mut std::io::empty(),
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

/// Most line starts recorded for mapping Gitleaks results.
const MAX_LINES: usize = 1_000_000;

/// Byte offsets of line starts, built while the text is streamed.
pub(crate) struct LineIndex {
    starts: Vec<usize>,
    len: usize,
    /// More than `MAX_LINES` lines were seen.
    overflow: bool,
}
impl LineIndex {
    pub(crate) fn new() -> Self {
        Self {
            starts: vec![0],
            len: 0,
            overflow: false,
        }
    }
    pub(crate) fn of(text: &str) -> Self {
        let mut lines = Self::new();
        lines.push(text.as_bytes());
        lines
    }
    /// Records the line starts in the next bytes of the text.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        if !self.overflow {
            for (i, _) in bytes.iter().enumerate().filter(|(_, b)| **b == b'\n') {
                if self.starts.len() >= MAX_LINES {
                    self.overflow = true;
                    break;
                }
                self.starts.push(self.len + i + 1);
            }
        }
        self.len += bytes.len();
    }
}

/// Runs Gitleaks over `text` when configured. Used for whole texts in memory.
pub fn extend_text(
    text: &str,
    hits: &mut Vec<Finding>,
    limits: &ScanLimits,
    cancel: &AtomicBool,
) -> Result<()> {
    let Some(cmd) = command()? else {
        return Ok(());
    };
    let mut input = tempfile::tempfile().map_err(|_| Error::TempUnavailable)?;
    input
        .write_all(text.as_bytes())
        .and_then(|_| input.flush())
        .map_err(|_| Error::TempWriteFailed)?;
    let segment = |r: Range<usize>| text.get(r).map(str::to_owned);
    extend(
        cmd,
        &input,
        &LineIndex::of(text),
        &|r| segment(r).ok_or(Error::InvalidGitleaksSpan),
        hits,
        limits,
        cancel,
    )
}

/// Runs `cmd` over the whole of `input`, passed directly as its stdin, and
/// adds its results to `hits`. `lines` indexes the same text and `segment`
/// reads a byte range of it back.
pub(crate) fn extend(
    mut cmd: Command,
    input: &File,
    lines: &LineIndex,
    segment: &dyn Fn(Range<usize>) -> Result<String>,
    hits: &mut Vec<Finding>,
    limits: &ScanLimits,
    cancel: &AtomicBool,
) -> Result<()> {
    let dir = tempfile::tempdir().map_err(|_| Error::GitleaksDirUnavailable)?;
    let output = crate::process::run_file(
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
        input,
        cancel,
    )?;
    let matches: Vec<Match> =
        serde_json::from_str(&output).map_err(|_| Error::InvalidGitleaksOutput)?;
    if matches.is_empty() {
        return Ok(());
    }
    if matches.len() > limits.max_findings {
        return Err(Error::GitleaksFindingLimit);
    }
    if lines.overflow {
        return Err(Error::GitleaksLineLimit);
    }
    let starts = &lines.starts;
    for m in matches {
        let index = m.line.checked_sub(1).ok_or(Error::InvalidGitleaksLine)?;
        let offset = *starts.get(index).ok_or(Error::InvalidGitleaksLine)?;
        let end = starts.get(m.end).copied().unwrap_or(lines.len);
        if offset > end {
            return Err(Error::InvalidGitleaksSpan);
        }
        let segment = segment(offset..end)?;
        if m.secret.is_empty() || !segment.contains(&m.secret) {
            return Err(Error::UnmappedGitleaksResult);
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
            if hits.len() >= limits.max_findings {
                return Err(Error::GitleaksFindingLimit);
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn line_index_matches_whole_text() {
        let text = "a\nbc\n\nd é\n";
        let whole = LineIndex::of(text);
        assert_eq!(whole.starts, [0, 2, 5, 6, 11]);
        assert_eq!(whole.len, text.len());
        for chunk in 1..=4 {
            let mut lines = LineIndex::new();
            for part in text.as_bytes().chunks(chunk) {
                lines.push(part);
            }
            assert_eq!(lines.starts, whole.starts);
            assert_eq!(lines.len, whole.len);
        }
    }
}
