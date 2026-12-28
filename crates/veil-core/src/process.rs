use super::*;
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Runs `command` with `data` copied to a temporary file used as stdin.
pub fn run(command: &mut Command, data: &mut dyn Read, cancel: &AtomicBool) -> Result<String> {
    let mut input = tempfile::tempfile().map_err(|_| Error::TempUnavailable)?;
    std::io::copy(data, &mut input)
        .and_then(|_| input.flush())
        .and_then(|_| input.rewind())
        .map_err(|_| Error::TempWriteFailed)?;
    let mut output = tempfile::tempfile().map_err(|_| Error::TempUnavailable)?;
    let mut child = command
        .env("OMP_THREAD_LIMIT", "2")
        .stdin(input)
        .stdout(output.try_clone().map_err(|_| Error::ParserStorage)?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::LocalParserUnavailable)?;
    let start = Instant::now();
    loop {
        let cancelled = cancel.load(Ordering::Relaxed);
        if cancelled || start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(if cancelled {
                Error::Cancelled
            } else {
                Error::ParserTimeout
            });
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
            _ => return Err(Error::ParserFailed),
        }
    }
    let mut text = String::new();
    output
        .rewind()
        .and_then(|_| output.take(8_000_001).read_to_string(&mut text))
        .map_err(|_| Error::ParserOutputFailed)?;
    if text.len() > 8_000_000 {
        return Err(Error::ParserOutputLimit);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preset_cancel_kills_process() {
        // The test binary itself is a portable child process.
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.arg("--list");
        assert_eq!(
            run(&mut command, &mut std::io::empty(), &AtomicBool::new(true)),
            Err(Error::Cancelled)
        );
    }
}
