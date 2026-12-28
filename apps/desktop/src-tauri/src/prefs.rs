//! Desktop preferences: the policy profile and the scan limits, saved as
//! `preferences.json` in the app configuration directory. Nothing else is
//! stored, so the file can never hold paths, results or findings.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{ErrorKind, Write},
    path::Path,
};
use veil_core::{policies, Error, Result, ScanLimits};

pub const FILE: &str = "preferences.json";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Preferences {
    pub version: u32,
    pub policy: String,
    pub limits: ScanLimits,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: VERSION,
            policy: "general".into(),
            limits: ScanLimits::default(),
        }
    }
}

/// Parses saved preferences field by field. Each missing or invalid field
/// falls back to its default and sets the returned `defaulted` flag. Unknown
/// keys are ignored. `None` means no file exists, which is not a fallback.
pub fn parse(bytes: Option<&[u8]>) -> (Preferences, bool) {
    let mut prefs = Preferences::default();
    let Some(bytes) = bytes else {
        return (prefs, false);
    };
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(bytes) else {
        return (prefs, true);
    };
    let mut defaulted = false;
    match root.get("policy").and_then(Value::as_str) {
        Some(p) if policies().contains_key(p) => prefs.policy = p.to_string(),
        _ => defaulted = true,
    }
    let limits = root.get("limits").and_then(Value::as_object);
    for field in ScanLimits::FIELDS {
        let value = limits.and_then(|l| l.get(field)).and_then(Value::as_u64);
        match value {
            Some(v) if prefs.limits.set(field, v).is_ok() => {}
            _ => defaulted = true,
        }
    }
    (prefs, defaulted)
}

/// Reads `dir/preferences.json`. A missing file gives silent defaults; any
/// other read failure gives defaults with the `defaulted` flag set.
pub fn load(dir: &Path) -> (Preferences, bool) {
    match std::fs::read(dir.join(FILE)) {
        Ok(bytes) => parse(Some(&bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => parse(None),
        Err(_) => (Preferences::default(), true),
    }
}

/// Writes the preferences through a temporary file in `dir` and an atomic
/// rename, so an interrupted save leaves the previous file intact.
pub fn save(dir: &Path, prefs: &Preferences) -> Result<()> {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        let json = serde_json::to_vec_pretty(prefs)?;
        tmp.write_all(&json)?;
        tmp.as_file().sync_all()?;
        tmp.persist(dir.join(FILE)).map_err(|e| e.error)?;
        Ok(())
    };
    write().map_err(|_| Error::PreferencesWrite)
}

/// Deletes the saved preferences. A file that is already gone is not an error.
pub fn reset(dir: &Path) -> Result<()> {
    match std::fs::remove_file(dir.join(FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::PreferencesWrite),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_values() {
        let dir = tempfile::tempdir().unwrap();
        let mut prefs = Preferences {
            policy: policies().keys().last().unwrap().clone(),
            ..Default::default()
        };
        prefs.limits.set("maxFindings", 7).unwrap();
        save(dir.path(), &prefs).unwrap();
        assert_eq!(load(dir.path()), (prefs.clone(), false));
        // Saving again replaces the existing file.
        prefs.limits.set("maxFiles", 3).unwrap();
        save(dir.path(), &prefs).unwrap();
        assert_eq!(load(dir.path()), (prefs, false));
    }

    #[test]
    fn saved_file_holds_only_allowed_keys() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &Preferences::default()).unwrap();
        let json: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(FILE)).unwrap()).unwrap();
        let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["limits", "policy", "version"]);
        assert_eq!(
            json["limits"].as_object().unwrap().len(),
            ScanLimits::FIELDS.len()
        );
    }

    #[test]
    fn invalid_json_gives_defaults() {
        assert_eq!(parse(Some(b"{not json")), (Preferences::default(), true));
        assert_eq!(parse(Some(b"[1,2]")), (Preferences::default(), true));
    }

    #[test]
    fn missing_file_gives_silent_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path()), (Preferences::default(), false));
        assert_eq!(parse(None), (Preferences::default(), false));
    }

    #[test]
    fn invalid_fields_fall_back_individually() {
        let json = br#"{"version":1,"policy":"nope","extra":true,
            "limits":{"maxFileSize":5,"maxImagePixels":50000000,"maxFiles":0,
            "maxBatchSize":1000000000,"maxFindings":"9","maxArchiveDepth":2,
            "maxArchiveExpanded":500000000}}"#;
        let (prefs, defaulted) = parse(Some(json));
        assert!(defaulted);
        assert_eq!(prefs.policy, "general");
        let mut expected = ScanLimits::default();
        expected.set("maxFileSize", 5).unwrap();
        expected.set("maxArchiveDepth", 2).unwrap();
        assert_eq!(prefs.limits, expected);
    }

    #[test]
    fn reset_removes_file() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &Preferences::default()).unwrap();
        reset(dir.path()).unwrap();
        assert!(!dir.path().join(FILE).exists());
        reset(dir.path()).unwrap();
    }
}
#[cfg(test)]
#[path = "prefs_tests.rs"]
mod prefs_tests;
