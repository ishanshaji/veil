use super::*;
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn run(program: &str, args: &[&str], data: &[u8], cancel: &AtomicBool) -> Result<String> {
    let mut input = tempfile::tempfile().map_err(|_| "Temporary storage unavailable")?;
    input
        .write_all(data)
        .and_then(|_| input.rewind())
        .map_err(|_| "Temporary write failed")?;
    let mut output = tempfile::tempfile().map_err(|_| "Temporary storage unavailable")?;
    let mut child = Command::new(program)
        .args(args)
        .env("OMP_THREAD_LIMIT", "2")
        .stdin(input)
        .stdout(output.try_clone().map_err(|_| "OCR storage error")?)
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
        .map_err(|_| "OCR output failed")?;
    if text.len() > 8_000_000 {
        return Err("Parser output limit");
    }
    Ok(text)
}
pub fn scan(img: &RgbaImage, cancel: &AtomicBool) -> Result<Vec<Finding>> {
    let text = run(
        "tesseract",
        &["stdin", "stdout", "-l", "eng", "--psm", "6", "tsv"],
        &png(img)?,
        cancel,
    )?;
    if !text.starts_with("level\t") {
        return Err("Invalid or excessive OCR output");
    }
    let mut found = Vec::new();
    for line in text.lines().filter(|l| l.starts_with("5\t")) {
        if found.len() > 1000 {
            return Err("OCR finding limit");
        }
        let cols: Vec<_> = line.splitn(12, '\t').collect();
        if cols.len() != 12 {
            return Err("Invalid OCR word");
        }
        let num = |i: usize| cols[i].parse::<u32>().map_err(|_| "Invalid coordinate");
        let x = num(6)?.saturating_sub(5);
        let y = num(7)?.saturating_sub(5);
        let area = Rect {
            x,
            y,
            w: (num(8)? + 10).min(img.width().saturating_sub(x)),
            h: (num(9)? + 10).min(img.height().saturating_sub(y)),
        };
        found.extend(detect::find(
            cols[11],
            Some(area),
            if cols[10].parse::<f32>().unwrap_or_default() >= 85. {
                "high"
            } else {
                "low"
            },
        ));
    }
    Ok(found)
}
