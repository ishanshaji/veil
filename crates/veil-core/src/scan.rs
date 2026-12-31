//! The walk loop shared by full scans and incremental rescans. Fingerprints
//! stay in memory: they are skipped during serialization and never written.
use super::*;
use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::AtomicUsize,
    time::SystemTime,
};

/// Number of files read and inspected instead of reused. Test-only signal
/// for the rescan properties; one relaxed increment per inspected file.
#[doc(hidden)]
pub static INSPECTIONS: AtomicUsize = AtomicUsize::new(0);

/// What a scan recorded about a file's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    pub(crate) size: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) hash: [u8; 32],
}

/// Everything besides the file itself that affects an entry. A rescan
/// reuses entries only when this is unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScanConfig {
    limits: ScanLimits,
    gitleaks: Option<GitleaksId>,
}

/// Identity of the configured Gitleaks executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitleaksId {
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

impl ScanConfig {
    fn current(limits: ScanLimits) -> Self {
        let gitleaks = std::env::var_os("VEIL_GITLEAKS").map(|path| {
            let path = PathBuf::from(path);
            let meta = std::fs::metadata(&path).ok();
            GitleaksId {
                size: meta.as_ref().map_or(0, |m| m.len()),
                modified: meta.and_then(|m| m.modified().ok()),
                path,
            }
        });
        Self { limits, gitleaks }
    }
}

/// How a rescan treated the files of the previous session.
#[derive(Serialize, Default, Debug, PartialEq, Eq, Clone, Copy)]
pub struct RescanSummary {
    pub reused: usize,
    pub reinspected: usize,
    pub added: usize,
    pub removed: usize,
}

/// Whether `old` may stand in for a fresh inspection of a file with this
/// size and modification time. Results that depend on an external tool,
/// cancellation or an internal failure are always inspected again.
fn reusable(old: &Entry, size: u64, modified: Option<SystemTime>) -> bool {
    let stable = match old.status {
        Status::Failed(e) => matches!(e.class(), Class::Unsupported | Class::Limit),
        _ => true,
    };
    stable
        && old
            .fingerprint
            .is_some_and(|f| f.size == size && f.modified == modified)
}

/// SHA-256 of `file` from its start, `None` if it can't be read or is longer
/// than `max` bytes.
fn rehash(file: &File, max: u64) -> Option<(u64, [u8; 32])> {
    let mut reader = file.take(max + 1);
    let mut hasher = Sha256::new();
    let size = hash_into(&mut hasher, &mut reader, CHUNK).ok()?;
    (size <= max).then(|| (size, hasher.finalize().into()))
}

/// Walks `roots` and builds a session. An entry of `previous` with the same
/// path is reused when `reuse` is set and its fingerprint still matches.
/// Cannot fail: file problems are recorded per entry and stop conditions in
/// `stopped`. Callers apply a policy afterwards with `prioritize`.
fn walk(
    roots: Vec<PathBuf>,
    config: ScanConfig,
    reuse: bool,
    mut previous: HashMap<PathBuf, VecDeque<Entry>>,
    cancel: &AtomicBool,
    progress: impl Fn(usize),
) -> (Session, RescanSummary) {
    let limits = config.limits;
    let mut s = Session {
        limits,
        roots: roots.clone(),
        config: Some(config),
        ..Session::default()
    };
    let mut summary = RescanSummary::default();
    let mut total = 0;
    for item in roots
        .into_iter()
        .flat_map(|p| walkdir::WalkDir::new(p).follow_root_links(false))
    {
        if cancel.load(Ordering::Relaxed) {
            s.stopped = Some(Error::Cancelled);
            break;
        }
        let id = s.files.len();
        if id >= limits.max_files {
            s.stopped = Some(Error::FileLimit {
                limit: limits.max_files,
            });
            break;
        }
        let Ok(item) = item else {
            // Walk errors have no path, so they are never reused or counted.
            s.files.push(Entry {
                status: Status::Failed(Error::Inaccessible),
                limits,
                ..Default::default()
            });
            continue;
        };
        if item.file_type().is_dir() {
            continue;
        }
        let mut e = Entry {
            name: item.file_name().to_string_lossy().into(),
            path: item.into_path(),
            limits,
            ..Default::default()
        };
        let old = previous.get_mut(&e.path).and_then(VecDeque::pop_front);
        let known = old.is_some();
        let mut reused = false;
        match open_checked(&e.path, &limits) {
            Ok(file) => {
                let meta = file.metadata().ok();
                // Stop before reading a file that cannot fit in the batch.
                let expected = meta.as_ref().map_or(0, |m| m.len());
                let modified = meta.and_then(|m| m.modified().ok());
                if total + expected > limits.max_batch_size {
                    s.stopped = Some(Error::BatchTooLarge {
                        limit: limits.max_batch_size,
                    });
                    summary.removed += usize::from(known);
                    break;
                }
                let kept = old.filter(|o| reuse && reusable(o, expected, modified));
                if let Some(old) = kept {
                    let fingerprint = old.fingerprint;
                    if rehash(&file, limits.max_file_size).is_some_and(|(size, hash)| {
                        fingerprint.map(|f| (f.size, f.hash)) == Some((size, hash))
                    }) {
                        e = Entry {
                            duplicate: None,
                            ..old
                        };
                        reused = true;
                    }
                }
                if !reused {
                    INSPECTIONS.fetch_add(1, Ordering::Relaxed);
                    let loaded = (&file)
                        .rewind()
                        .map_err(|_| Error::ReadFailed)
                        .and_then(|()| e.load(&file, cancel));
                    match loaded {
                        Ok(()) => {
                            if let Some(f) = &mut e.fingerprint {
                                f.modified = modified;
                            }
                        }
                        // Partial results of a failed read are discarded.
                        Err(msg) => {
                            e = Entry {
                                name: std::mem::take(&mut e.name),
                                path: std::mem::take(&mut e.path),
                                status: Status::Failed(msg),
                                limits,
                                ..Default::default()
                            }
                        }
                    }
                }
                total += e.size;
                if total > limits.max_batch_size {
                    s.stopped = Some(Error::BatchTooLarge {
                        limit: limits.max_batch_size,
                    });
                    summary.removed += usize::from(known);
                    break;
                }
            }
            Err(msg) => e.status = Status::Failed(msg),
        }
        if reused {
            summary.reused += 1;
        } else if known {
            summary.reinspected += 1;
        } else {
            summary.added += 1;
        }
        s.files.push(e);
        progress(id + 1);
    }
    summary.removed += previous.values().map(VecDeque::len).sum::<usize>();
    // Duplicates, links and priorities always come from the current files.
    let mut seen = HashMap::new();
    for (id, f) in s.files.iter_mut().enumerate() {
        f.duplicate = None;
        if let Some(fp) = f.fingerprint {
            let first = *seen.entry(fp.hash).or_insert(id);
            if first != id {
                f.duplicate = Some(first)
            }
        }
    }
    s.correlate();
    (s, summary)
}

impl Session {
    /// Scans `paths` with `limits`. Invalid limits are rejected before any file is read.
    pub fn scan(
        paths: Vec<PathBuf>,
        limits: ScanLimits,
        cancel: &AtomicBool,
        progress: impl Fn(usize),
    ) -> Result<Self> {
        limits.validate()?;
        let config = ScanConfig::current(limits);
        let (mut s, _) = walk(paths, config, false, HashMap::new(), cancel, progress);
        s.prioritize("general")?;
        Ok(s)
    }
    /// Scans the same roots again with the same limits and policy and
    /// replaces `self` with the result. Files whose size, modification time
    /// and SHA-256 are unchanged keep their results. Every file is inspected
    /// again when the limits or Gitleaks changed.
    ///
    /// Everything that can fail (roots, limits, policy) is checked before any
    /// entry is taken, so on `Err` the session is left unchanged.
    pub fn rescan(
        &mut self,
        cancel: &AtomicBool,
        progress: impl Fn(usize),
    ) -> Result<RescanSummary> {
        if self.roots.is_empty() {
            return Err(Error::NothingToRescan);
        }
        self.limits.validate()?;
        let policy = if self.policy.is_empty() {
            "general".to_string()
        } else {
            self.policy.clone()
        };
        if !policies().contains_key(&policy) {
            return Err(Error::UnknownPolicy);
        }
        let config = ScanConfig::current(self.limits);
        let reuse = self.config.as_ref() == Some(&config);
        let old = std::mem::take(self);
        let mut previous: HashMap<PathBuf, VecDeque<Entry>> = HashMap::new();
        for f in old.files {
            if !f.path.as_os_str().is_empty() {
                previous.entry(f.path.clone()).or_default().push_back(f);
            }
        }
        let (mut next, summary) = walk(old.roots, config, reuse, previous, cancel, progress);
        next.prioritize(&policy)
            .expect("policy was checked before the walk");
        *self = next;
        Ok(summary)
    }
    /// Replaces the limits used by the next rescan. Invalid limits are
    /// rejected and the current limits are kept.
    pub fn set_limits(&mut self, limits: ScanLimits) -> Result<()> {
        limits.validate()?;
        self.limits = limits;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rescan_matches_full_scan() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("a.txt", "contact jane.doe@example.com\n");
        write("b.txt", "nothing here\n");
        write("c.txt", "call 10.0.0.1\n");
        let no = AtomicBool::new(false);
        let roots = vec![dir.path().to_path_buf()];
        let first = Session::scan(roots.clone(), ScanLimits::default(), &no, |_| {}).unwrap();
        assert!(matches!(
            Session::default().rescan(&no, |_| {}),
            Err(Error::NothingToRescan)
        ));
        write("b.txt", "now jane.doe@example.com is here too\n");
        std::fs::remove_file(dir.path().join("c.txt")).unwrap();
        write("d.txt", "contact jane.doe@example.com\n");
        let mut again = first;
        let summary = again.rescan(&no, |_| {}).unwrap();
        let fresh = Session::scan(roots, ScanLimits::default(), &no, |_| {}).unwrap();
        assert_eq!(
            serde_json::to_value(&again).unwrap(),
            serde_json::to_value(&fresh).unwrap()
        );
        assert_eq!(
            summary,
            RescanSummary {
                reused: 1,
                reinspected: 1,
                added: 1,
                removed: 1
            }
        );
        assert!(again.files.iter().any(|f| f.duplicate.is_some()));
        assert!(!again.links.is_empty());
        let json = serde_json::to_string(&again).unwrap();
        assert!(!json.contains("fingerprint"));
    }
    #[test]
    fn invalid_limits_are_rejected_by_set_limits_and_rescan() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "nothing here\n").unwrap();
        let no = AtomicBool::new(false);
        let mut s = Session::scan(
            vec![dir.path().to_path_buf()],
            ScanLimits::default(),
            &no,
            |_| {},
        )
        .unwrap();
        let bad = ScanLimits {
            max_files: 0,
            ..ScanLimits::default()
        };
        assert!(matches!(
            s.set_limits(bad),
            Err(Error::InvalidLimit { field: "maxFiles" })
        ));
        assert_eq!(s.limits, ScanLimits::default());
        let small = ScanLimits {
            max_files: 5,
            ..ScanLimits::default()
        };
        s.set_limits(small).unwrap();
        assert_eq!(s.limits, small);
        s.limits = bad;
        let before = serde_json::to_value(&s).unwrap();
        assert!(matches!(
            s.rescan(&no, |_| {}),
            Err(Error::InvalidLimit { field: "maxFiles" })
        ));
        assert_eq!(serde_json::to_value(&s).unwrap(), before);
        assert_eq!(s.files.len(), 1);
        assert_eq!(s.limits, bad);
    }
    #[test]
    fn unknown_policy_leaves_session_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "contact jane.doe@example.com\n").unwrap();
        let no = AtomicBool::new(false);
        let mut s = Session::scan(
            vec![dir.path().to_path_buf()],
            ScanLimits::default(),
            &no,
            |_| {},
        )
        .unwrap();
        s.policy = "no-such-policy".into();
        let before = serde_json::to_value(&s).unwrap();
        assert!(matches!(s.rescan(&no, |_| {}), Err(Error::UnknownPolicy)));
        assert_eq!(serde_json::to_value(&s).unwrap(), before);
        assert_eq!(s.roots, vec![dir.path().to_path_buf()]);
        assert_eq!(s.policy, "no-such-policy");
        // The kept session is still usable: a valid policy rescans and reuses.
        s.policy = "general".into();
        let summary = s.rescan(&no, |_| {}).unwrap();
        assert_eq!(
            summary,
            RescanSummary {
                reused: 1,
                ..RescanSummary::default()
            }
        );
        assert_eq!(s.files.len(), 1);
    }
}
