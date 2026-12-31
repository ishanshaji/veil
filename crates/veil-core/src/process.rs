use super::*;
use std::{
    io::{Seek, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// Most bytes of output read from a child process.
const MAX_OUTPUT: u64 = 8_000_000;
/// Longest a child process may run.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `command` with `data` copied to a temporary file used as stdin.
pub fn run(command: &mut Command, data: &mut dyn Read, cancel: &AtomicBool) -> Result<String> {
    let mut input = tempfile::tempfile().map_err(|_| Error::TempUnavailable)?;
    std::io::copy(data, &mut input)
        .and_then(|_| input.flush())
        .map_err(|_| Error::TempWriteFailed)?;
    run_file(command, &input, cancel)
}

/// Kills and reaps the child when dropped, unless it has already exited.
struct Reaper(Child);
impl Drop for Reaper {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Runs `command` with the whole of `input`, read from its start, as stdin.
/// Used when the input is already in a file, so it is not copied again.
pub fn run_file(command: &mut Command, input: &File, cancel: &AtomicBool) -> Result<String> {
    let mut stdin = input.try_clone().map_err(|_| Error::ParserStorage)?;
    stdin.rewind().map_err(|_| Error::TempWriteFailed)?;
    let mut output = tempfile::tempfile().map_err(|_| Error::TempUnavailable)?;
    let child = command
        .env("OMP_THREAD_LIMIT", "2")
        .stdin(stdin)
        .stdout(output.try_clone().map_err(|_| Error::ParserStorage)?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::LocalParserUnavailable)?;
    // Every early return below kills and reaps the child.
    let mut child = Reaper(child);
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if start.elapsed() > TIMEOUT {
            return Err(Error::ParserTimeout);
        }
        // Stop a child that writes more than can be read, before it fills the disk.
        if output.metadata().is_ok_and(|m| m.len() > MAX_OUTPUT) {
            return Err(Error::ParserOutputLimit);
        }
        match child.0.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
            _ => return Err(Error::ParserFailed),
        }
    }
    read_output(&mut output)
}

/// Reads the whole output file as UTF-8 text of at most `MAX_OUTPUT` bytes.
fn read_output(output: &mut File) -> Result<String> {
    let mut bytes = Vec::new();
    output
        .rewind()
        .and_then(|_| output.take(MAX_OUTPUT + 1).read_to_end(&mut bytes))
        .map_err(|_| Error::ParserOutputFailed)?;
    // Checked before decoding: the cut may split a multi-byte character.
    if bytes.len() as u64 > MAX_OUTPUT {
        return Err(Error::ParserOutputLimit);
    }
    String::from_utf8(bytes).map_err(|_| Error::ParserOutputFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    const MODE: &str = "VEIL_PROCESS_TEST_CHILD";

    /// The test binary itself, run as a portable child process in `mode`.
    fn child(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "process::tests::child_helper",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(MODE, mode);
        command
    }

    /// Acts as the child process when `MODE` is set; does nothing otherwise.
    #[test]
    fn child_helper() {
        let mut out = std::io::stdout();
        match std::env::var(MODE).as_deref() {
            Ok("echo") => {
                std::io::copy(&mut std::io::stdin(), &mut out).unwrap();
            }
            Ok("flood") => {
                let block = vec![b'a'; 1 << 20];
                for _ in 0..20 {
                    if out.write_all(&block).is_err() {
                        break;
                    }
                }
                let _ = out.flush();
                std::thread::sleep(Duration::from_secs(60));
            }
            Ok("fail") => std::process::exit(3),
            _ => return,
        }
        let _ = out.flush();
        std::process::exit(0);
    }

    #[test]
    fn preset_cancel_kills_process() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.arg("--list");
        assert_eq!(
            run(&mut command, &mut std::io::empty(), &AtomicBool::new(true)),
            Err(Error::Cancelled)
        );
    }

    #[test]
    fn file_is_stdin_from_its_start() {
        let cancel = AtomicBool::new(false);
        let mut input = tempfile::tempfile().unwrap();
        input.write_all(b"marker-from-file\n").unwrap();
        // The offset is at the end; the child must still see the whole file.
        let out = run_file(&mut child("echo"), &input, &cancel).unwrap();
        assert!(out.contains("marker-from-file"), "{out}");
        let out = run(&mut child("echo"), &mut &b"marker-from-reader"[..], &cancel).unwrap();
        assert!(out.contains("marker-from-reader"), "{out}");
    }

    #[test]
    fn failed_child_is_parser_failed() {
        assert_eq!(
            run(
                &mut child("fail"),
                &mut std::io::empty(),
                &AtomicBool::new(false)
            ),
            Err(Error::ParserFailed)
        );
    }

    #[test]
    fn excessive_output_stops_child_early() {
        let start = Instant::now();
        assert_eq!(
            run(
                &mut child("flood"),
                &mut std::io::empty(),
                &AtomicBool::new(false)
            ),
            Err(Error::ParserOutputLimit)
        );
        // Well before both the child's sleep and the timeout end.
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn output_limit_is_checked_before_decoding() {
        let write = |bytes: &[u8]| {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(bytes).unwrap();
            f
        };
        // A two-byte character straddles the limit.
        let mut over = vec![b'a'; MAX_OUTPUT as usize - 1];
        over.extend_from_slice("\u{e9}tail".as_bytes());
        assert_eq!(
            read_output(&mut write(&over)),
            Err(Error::ParserOutputLimit)
        );
        let mut exact = vec![b'a'; MAX_OUTPUT as usize - 2];
        exact.extend_from_slice("\u{e9}".as_bytes());
        assert_eq!(read_output(&mut write(&exact)).unwrap().len(), exact.len());
        assert_eq!(
            read_output(&mut write(b"\xff")),
            Err(Error::ParserOutputFailed)
        );
    }
}
