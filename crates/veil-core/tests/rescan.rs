// Feature: foundation-hardening, Property 6: Incremental rescan equals a full scan
//! **Validates: Requirements 3.2, 3.3, 3.4, 3.5, 3.6, 3.7**
use proptest::prelude::*;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use veil_core::{policies, ScanLimits, Session};

/// Lines with synthetic values shared across files, so links and groups form.
/// Values of the same kind have the same length.
const LINES: [&str; 8] = [
    "contact alice@example.com\n",
    "contact carol@example.com\n",
    "server 10.0.0.1\n",
    "server 10.0.0.2\n",
    "card 4111111111111111\n",
    "card 5555555555554444\n",
    "nothing to see here\n",
    "password = hunter2secret\n",
];

fn text(lines: &[usize]) -> String {
    let mut t = String::from("note ");
    for &i in lines {
        t.push_str(LINES[i]);
    }
    t
}

fn arb_lines() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(0..LINES.len(), 0..6)
}

#[derive(Debug, Clone)]
enum Initial {
    Fresh(Vec<usize>),
    /// Same content as an earlier file (index modulo the files so far).
    Copy(usize),
}

#[derive(Debug, Clone)]
enum Op {
    Modify(usize, Vec<usize>),
    /// Different bytes, same size, original modification time restored.
    SameSize(usize),
    Delete(usize),
    Add(Vec<usize>, bool),
    Duplicate(usize, bool),
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        1 => (any::<usize>(), arb_lines()).prop_map(|(i, l)| Op::Modify(i, l)),
        2 => any::<usize>().prop_map(Op::SameSize),
        1 => any::<usize>().prop_map(Op::Delete),
        1 => (arb_lines(), any::<bool>()).prop_map(|(l, s)| Op::Add(l, s)),
        1 => (any::<usize>(), any::<bool>()).prop_map(|(i, s)| Op::Duplicate(i, s)),
    ]
}

#[derive(Debug, Clone)]
struct Case {
    initial: Vec<(Initial, bool)>,
    ops: Vec<Op>,
    limits: ScanLimits,
    policy: usize,
}

fn arb_fs_ops() -> impl Strategy<Value = Case> {
    let initial = prop::collection::vec(
        (
            prop_oneof![
                3 => arb_lines().prop_map(Initial::Fresh),
                1 => any::<usize>().prop_map(Initial::Copy),
            ],
            any::<bool>(),
        ),
        1..=8,
    );
    let limits = prop_oneof![
        Just(ScanLimits::default()),
        (prop_oneof![40u64..=200, Just(100_000_000)], 1usize..=6).prop_map(|(size, findings)| {
            ScanLimits {
                max_file_size: size,
                max_findings: findings,
                ..ScanLimits::default()
            }
        }),
    ];
    (
        initial,
        prop::collection::vec(arb_op(), 1..=6),
        limits,
        any::<usize>(),
    )
        .prop_map(|(initial, ops, limits, policy)| Case {
            initial,
            ops,
            limits,
            policy,
        })
}

/// Rotates every lowercase ASCII letter: same size, always different bytes,
/// since every file starts with "note ".
fn rotate(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| match b {
            b'z' => b'a',
            b'a'..=b'y' => b + 1,
            _ => b,
        })
        .collect()
}

struct Tree {
    root: PathBuf,
    files: Vec<PathBuf>,
    next: usize,
}

impl Tree {
    fn add(&mut self, bytes: &[u8], sub: bool) {
        let dir = if sub {
            self.root.join("sub")
        } else {
            self.root.clone()
        };
        let path = dir.join(format!("f{}.txt", self.next));
        self.next += 1;
        fs::write(&path, bytes).unwrap();
        self.files.push(path);
    }
    fn pick(&self, i: usize) -> Option<PathBuf> {
        (!self.files.is_empty()).then(|| self.files[i % self.files.len()].clone())
    }
    fn apply(&mut self, op: &Op) {
        match op {
            Op::Modify(i, lines) => {
                if let Some(p) = self.pick(*i) {
                    fs::write(p, text(lines)).unwrap();
                }
            }
            Op::SameSize(i) => {
                if let Some(p) = self.pick(*i) {
                    same_size(&p);
                }
            }
            Op::Delete(i) => {
                if let Some(p) = self.pick(*i) {
                    fs::remove_file(&p).unwrap();
                    self.files.retain(|f| f != &p);
                }
            }
            Op::Add(lines, sub) => self.add(text(lines).as_bytes(), *sub),
            Op::Duplicate(i, sub) => {
                if let Some(p) = self.pick(*i) {
                    let bytes = fs::read(p).unwrap();
                    self.add(&bytes, *sub);
                }
            }
        }
    }
}

fn same_size(path: &Path) {
    let before = fs::metadata(path).unwrap();
    let modified = before.modified().unwrap();
    let old = fs::read(path).unwrap();
    let new = rotate(&old);
    assert_ne!(old, new);
    fs::write(path, &new).unwrap();
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(modified).unwrap();
    drop(file);
    let after = fs::metadata(path).unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after.modified().unwrap(), modified);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn rescan_equals_full_scan(case in arb_fs_ops()) {
        std::env::remove_var("VEIL_GITLEAKS");
        let names: Vec<String> = policies().into_keys().collect();
        let policy = &names[case.policy % names.len()];
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        let mut tree = Tree { root: dir.path().to_path_buf(), files: vec![], next: 0 };
        let mut contents: Vec<Vec<u8>> = vec![];
        for (init, sub) in &case.initial {
            let bytes = match init {
                Initial::Copy(j) if !contents.is_empty() => contents[j % contents.len()].clone(),
                Initial::Copy(_) => text(&[]).into_bytes(),
                Initial::Fresh(lines) => text(lines).into_bytes(),
            };
            tree.add(&bytes, *sub);
            contents.push(bytes);
        }
        let roots = vec![dir.path().to_path_buf()];
        let no = AtomicBool::new(false);
        let mut first = Session::scan(roots.clone(), case.limits, &no, |_| {}).unwrap();
        first.prioritize(policy).unwrap();
        prop_assert_eq!(first.files.len(), tree.files.len());
        let before: BTreeSet<PathBuf> = tree.files.iter().cloned().collect();

        for op in &case.ops {
            tree.apply(op);
        }

        let summary = first.rescan(&no, |_| {}).unwrap();
        let again = first;
        let mut fresh = Session::scan(roots, case.limits, &no, |_| {}).unwrap();
        fresh.prioritize(policy).unwrap();
        prop_assert_eq!(
            serde_json::to_value(&again).unwrap(),
            serde_json::to_value(&fresh).unwrap()
        );
        let after: BTreeSet<PathBuf> = tree.files.iter().cloned().collect();
        prop_assert_eq!(again.files.len(), after.len());
        prop_assert_eq!(
            summary.reused + summary.reinspected + summary.added,
            again.files.len()
        );
        prop_assert_eq!(summary.removed, before.difference(&after).count());
        prop_assert_eq!(summary.added, after.difference(&before).count());
    }
}
