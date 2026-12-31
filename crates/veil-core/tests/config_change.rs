//! Example tests for rescans after a configuration change and for keeping
//! fingerprints out of serialized sessions. This is its own test binary
//! because it changes the process-global `VEIL_GITLEAKS` variable.
use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use veil_core::{RescanSummary, ScanLimits, Session};

/// Writes a few text files with findings, a duplicate and an unsupported file.
fn fixture(dir: &Path) -> usize {
    let files: [(&str, &[u8]); 5] = [
        ("a.txt", b"contact jane.doe@example.com\n"),
        ("b.txt", b"nothing here\n"),
        ("c.txt", b"call 10.0.0.1 or jane.doe@example.com\n"),
        ("d.txt", b"contact jane.doe@example.com\n"),
        ("e.bin", b"\x00\x01\x02 binary"),
    ];
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    files.len()
}

fn scan(root: &Path) -> Session {
    let no = AtomicBool::new(false);
    Session::scan(vec![root.to_path_buf()], ScanLimits::default(), &no, |_| {}).unwrap()
}

fn rescan(mut s: Session) -> (Session, RescanSummary) {
    let summary = s.rescan(&AtomicBool::new(false), |_| {}).unwrap();
    (s, summary)
}

fn all_reinspected(n: usize) -> RescanSummary {
    RescanSummary {
        reinspected: n,
        ..RescanSummary::default()
    }
}

fn all_reused(n: usize) -> RescanSummary {
    RescanSummary {
        reused: n,
        ..RescanSummary::default()
    }
}

/// Restores `VEIL_GITLEAKS` to its value at creation, even if an assertion fails.
struct EnvGuard(Option<std::ffi::OsString>);
impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.0.take() {
            Some(v) => std::env::set_var("VEIL_GITLEAKS", v),
            None => std::env::remove_var("VEIL_GITLEAKS"),
        }
    }
}

/// A real Gitleaks binary when one is installed at `~/tools/gitleaks`.
fn real_gitleaks() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("HOME")?).join("tools/gitleaks");
    path.is_file().then_some(path)
}

// Both cases share one test so the environment changes run serially.
#[test]
fn config_change_reinspects_every_file() {
    let _guard = EnvGuard(std::env::var_os("VEIL_GITLEAKS"));
    std::env::remove_var("VEIL_GITLEAKS");
    let dir = tempfile::tempdir().unwrap();
    let n = fixture(dir.path());

    // Changing limits between scan and rescan.
    let (mut s, summary) = rescan(scan(dir.path()));
    assert_eq!(summary, all_reused(n), "unchanged rescan reuses every file");
    s.limits.max_findings -= 1;
    let (s, summary) = rescan(s);
    assert_eq!(summary, all_reinspected(n), "new limits");
    let (mut s, summary) = rescan(s);
    assert_eq!(summary, all_reused(n), "the new limits are kept");
    s.limits = ScanLimits::default();
    let (s, summary) = rescan(s);
    assert_eq!(summary, all_reinspected(n), "limits restored");

    // Changing VEIL_GITLEAKS between scan and rescan. Without a real Gitleaks,
    // any existing file passes the path check; text scans then report a
    // Gitleaks failure, which is fine because only reuse is checked here.
    let tool = tempfile::tempdir().unwrap();
    let fake = tool.path().join("not-gitleaks");
    std::fs::write(&fake, b"not an executable").unwrap();
    let target = real_gitleaks().unwrap_or_else(|| fake.clone());
    std::env::set_var("VEIL_GITLEAKS", &target);
    let (s, summary) = rescan(s);
    assert_eq!(summary, all_reinspected(n), "VEIL_GITLEAKS set");
    if target != fake {
        // A working Gitleaks gives reusable results, so the next change is
        // the only reason to inspect again.
        let (s, summary) = rescan(s);
        assert_eq!(summary, all_reused(n), "same Gitleaks");
        std::env::set_var("VEIL_GITLEAKS", &fake);
        let (_, summary) = rescan(s);
        assert_eq!(summary, all_reinspected(n), "VEIL_GITLEAKS changed");
    } else {
        std::env::remove_var("VEIL_GITLEAKS");
        let (_, summary) = rescan(s);
        assert_eq!(summary, all_reinspected(n), "VEIL_GITLEAKS removed");
    }
}

/// Every object key anywhere in `value`.
fn keys(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                keys(v, out);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| keys(v, out)),
        _ => {}
    }
}

#[test]
fn serialized_session_has_no_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path());
    let first = scan(dir.path());
    let (again, _) = rescan(scan(dir.path()));
    for s in [&first, &again] {
        assert!(s.files.iter().any(|f| f.duplicate.is_some()));
        let mut found = Vec::new();
        keys(&serde_json::to_value(s).unwrap(), &mut found);
        keys(&s.anonymous().unwrap(), &mut found);
        for banned in ["fingerprint", "hash", "roots", "config", "modified", "path"] {
            assert!(
                !found.iter().any(|k| k.eq_ignore_ascii_case(banned)),
                "serialized session has a {banned} key"
            );
        }
    }
}
