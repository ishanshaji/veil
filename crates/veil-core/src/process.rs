use super::*;
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn run(command: &mut Command, data: &[u8], cancel: &AtomicBool) -> Result<String> {
    let mut input = tempfile::tempfile().map_err(|_| "Temporary storage unavailable")?;
    input
        .write_all(data)
        .and_then(|_| input.rewind())
        .map_err(|_| "Temporary write failed")?;
    let mut output = tempfile::tempfile().map_err(|_| "Temporary storage unavailable")?;
    let mut child = command
        .env("OMP_THREAD_LIMIT", "2")
        .stdin(input)
        .stdout(output.try_clone().map_err(|_| "Parser storage error")?)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Local parser unavailable")?;
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) || start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Cancelled or parser timeout");
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
            _ => return Err("Parser failed or content inaccessible"),
        }
    }
    let mut text = String::new();
    output
        .rewind()
        .and_then(|_| output.take(8_000_001).read_to_string(&mut text))
        .map_err(|_| "Parser output failed")?;
    if text.len() > 8_000_000 {
        return Err("Parser output limit");
    }
    Ok(text)
}
