// Feature: foundation-hardening, Property 10: Preferences round trip
use super::*;
use proptest::prelude::*;

/// Valid preferences: a known policy profile, version 1 and every limit
/// between 1 and its ceiling. Shared by the preference property tests.
pub(super) fn arb_valid_preferences() -> impl Strategy<Value = Preferences> {
    let names: Vec<String> = policies().keys().cloned().collect();
    let limits: Vec<_> = ScanLimits::FIELDS
        .iter()
        .map(|field| 1..=ScanLimits::CEILING.get(field).unwrap())
        .collect();
    (prop::sample::select(names), limits).prop_map(|(policy, values)| {
        let mut limits = ScanLimits::default();
        for (field, value) in ScanLimits::FIELDS.iter().zip(values) {
            limits.set(field, value).unwrap();
        }
        Preferences {
            version: 1,
            policy,
            limits,
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// **Validates: Requirements 5.1, 5.3**
    #[test]
    fn preferences_round_trip(first in arb_valid_preferences(), second in arb_valid_preferences()) {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &first).unwrap();
        prop_assert_eq!(load(dir.path()), (first.clone(), false));
        let bytes = std::fs::read(dir.path().join(FILE)).unwrap();
        prop_assert_eq!(parse(Some(&bytes)), (first, false));

        // Saving again overwrites the previous file.
        save(dir.path(), &second).unwrap();
        prop_assert_eq!(load(dir.path()), (second.clone(), false));
        let bytes = std::fs::read(dir.path().join(FILE)).unwrap();
        prop_assert_eq!(parse(Some(&bytes)), (second, false));
    }
}

// Feature: foundation-hardening, Property 11: Preferences fall back per field

/// Expected `parse` result for raw bytes, computed independently of `parse`:
/// the policy is kept when it is a string naming a known profile, and each
/// limit when it is a JSON integer between 1 and its ceiling. `version` and
/// unknown keys are ignored.
fn expected(bytes: &[u8]) -> (Preferences, bool) {
    let mut prefs = Preferences::default();
    let Ok(serde_json::Value::Object(root)) = serde_json::from_slice::<serde_json::Value>(bytes)
    else {
        return (prefs, true);
    };
    let mut defaulted = false;
    match root.get("policy") {
        Some(serde_json::Value::String(p)) if policies().contains_key(p.as_str()) => {
            prefs.policy = p.clone()
        }
        _ => defaulted = true,
    }
    let limits = match root.get("limits") {
        Some(serde_json::Value::Object(l)) => Some(l),
        _ => None,
    };
    for field in ScanLimits::FIELDS {
        let ceiling = ScanLimits::CEILING.get(field).unwrap();
        let valid = match limits.and_then(|l| l.get(field)) {
            Some(serde_json::Value::Number(n)) if n.is_u64() => {
                let v = n.as_u64().unwrap();
                (1..=ceiling).contains(&v).then_some(v)
            }
            _ => None,
        };
        match valid {
            Some(v) => prefs.limits.set(field, v).unwrap(),
            None => defaulted = true,
        }
    }
    (prefs, defaulted)
}

/// Checks the invariants of Property 11 for one input.
fn check_fallback(bytes: &[u8]) -> std::result::Result<(), TestCaseError> {
    let (prefs, defaulted) = parse(Some(bytes));
    prop_assert!(prefs.limits.validate().is_ok());
    prop_assert!(policies().contains_key(prefs.policy.as_str()));
    prop_assert_eq!(prefs.version, 1);
    prop_assert_eq!((prefs, defaulted), expected(bytes));
    Ok(())
}

/// Keys that `parse` looks at, plus some it should ignore.
fn arb_key() -> impl Strategy<Value = String> {
    let mut known: Vec<String> = ["policy", "limits", "version", "extra"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    known.extend(ScanLimits::FIELDS.iter().map(|s| s.to_string()));
    prop_oneof![prop::sample::select(known), "[a-zA-Z]{0,8}"]
}

/// Policy-like strings: known profile names mixed with arbitrary text.
fn arb_policy_string() -> impl Strategy<Value = String> {
    let names: Vec<String> = policies().keys().cloned().collect();
    prop_oneof![prop::sample::select(names), ".{0,12}"]
}

fn arb_json() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::{json, Value};
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(|n| json!(n)),
        (0u64..=1_100_000_000).prop_map(|n| json!(n)),
        any::<i64>().prop_map(|n| json!(n)),
        (-1e12f64..1e12).prop_map(|f| json!(f)),
        arb_policy_string().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 48, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(arb_key(), inner, 0..10)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// A wrong value for a limit field with the given ceiling.
fn arb_bad_limit(ceiling: u64) -> impl Strategy<Value = serde_json::Value> {
    use serde_json::{json, Value};
    prop_oneof![
        Just(json!(0)),
        Just(json!(ceiling + 1)),
        (1i64..1_000_000).prop_map(|n| json!(-n)),
        (1u64..=ceiling).prop_map(|n| json!(n as f64 + 0.5)),
        (1u64..=ceiling).prop_map(|n| json!(n.to_string())),
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        Just(json!([])),
    ]
}

/// How one field of a valid object is changed.
#[derive(Debug, Clone)]
enum Mutation {
    Keep,
    Remove,
    Replace(serde_json::Value),
}

fn arb_mutation(bad: BoxedStrategy<serde_json::Value>) -> impl Strategy<Value = Mutation> {
    prop_oneof![
        3 => Just(Mutation::Keep),
        1 => Just(Mutation::Remove),
        1 => bad.prop_map(Mutation::Replace),
    ]
}

fn apply(map: &mut serde_json::Map<String, serde_json::Value>, key: &str, m: Mutation) {
    match m {
        Mutation::Keep => {}
        Mutation::Remove => {
            map.remove(key);
        }
        Mutation::Replace(v) => {
            map.insert(key.to_string(), v);
        }
    }
}

/// Valid saved preferences with random fields removed or replaced by wrong
/// values, an unknown policy, a non-object `limits`, any `version` and extra
/// unknown keys.
fn arb_mostly_valid() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::{json, Value};
    let bad_policy = prop_oneof![
        "[a-z]{1,10}"
            .prop_filter("unknown policy", |p| !policies().contains_key(p.as_str()))
            .prop_map(Value::String),
        Just(json!(1)),
        Just(Value::Null),
    ]
    .boxed();
    let limit_mutations: Vec<_> = ScanLimits::FIELDS
        .iter()
        .map(|f| arb_mutation(arb_bad_limit(ScanLimits::CEILING.get(f).unwrap()).boxed()))
        .collect();
    let bad_limits = prop_oneof![Just(json!(null)), Just(json!([1])), Just(json!("x"))].boxed();
    let extras = prop::collection::btree_map("[a-z]{1,8}", arb_json(), 0..3);
    (
        arb_valid_preferences(),
        arb_mutation(bad_policy),
        limit_mutations,
        arb_mutation(bad_limits),
        arb_mutation(prop_oneof![Just(json!(2)), Just(json!("1"))].boxed()),
        extras,
    )
        .prop_map(|(prefs, policy, fields, limits, version, extras)| {
            let mut value = serde_json::to_value(&prefs).unwrap();
            let root = value.as_object_mut().unwrap();
            for (key, extra) in extras {
                if !["policy", "limits", "version"].contains(&key.as_str()) {
                    root.insert(key, extra);
                }
            }
            if let Some(Value::Object(l)) = root.get_mut("limits") {
                for (field, m) in ScanLimits::FIELDS.iter().zip(fields) {
                    apply(l, field, m);
                }
                l.insert("unknownLimit".into(), json!(5));
            }
            apply(root, "policy", policy);
            apply(root, "limits", limits);
            apply(root, "version", version);
            value
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// **Validates: Requirements 5.4**
    #[test]
    fn fallback_for_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        check_fallback(&bytes)?;
    }

    /// **Validates: Requirements 5.4**
    #[test]
    fn fallback_for_arbitrary_json(value in arb_json()) {
        check_fallback(&serde_json::to_vec(&value).unwrap())?;
    }

    /// **Validates: Requirements 5.4**
    #[test]
    fn fallback_for_mostly_valid_objects(value in arb_mostly_valid()) {
        check_fallback(&serde_json::to_vec(&value).unwrap())?;
    }
}

// Feature: foundation-hardening, Property 12: Preferences hold only the allowed keys

/// Saves `prefs` and checks the file holds only `version`, `policy` and
/// `limits`, with `limits` holding exactly `ScanLimits::FIELDS` as integers
/// and the policy name as the only string.
fn check_saved_keys(prefs: &Preferences) -> std::result::Result<(), TestCaseError> {
    use serde_json::Value;
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), prefs).unwrap();
    let bytes = std::fs::read(dir.path().join(FILE)).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let root = value.as_object().expect("saved preferences are an object");

    let mut keys: Vec<&str> = root.keys().map(String::as_str).collect();
    keys.sort_unstable();
    prop_assert_eq!(keys, vec!["limits", "policy", "version"]);

    let limits = root["limits"].as_object().expect("limits is an object");
    let mut limit_keys: Vec<&str> = limits.keys().map(String::as_str).collect();
    limit_keys.sort_unstable();
    let mut fields: Vec<&str> = ScanLimits::FIELDS.to_vec();
    fields.sort_unstable();
    prop_assert_eq!(limit_keys, fields);
    for (field, v) in limits {
        prop_assert!(v.is_u64(), "limit {} is not an integer: {}", field, v);
    }

    prop_assert!(root["version"].is_u64());
    prop_assert_eq!(&root["policy"], &Value::String(prefs.policy.clone()));

    // No string anywhere in the file except the policy name.
    fn strings(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            Value::Object(o) => o.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    strings(&value, &mut found);
    prop_assert_eq!(found, vec![prefs.policy.clone()]);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    /// **Validates: Requirements 5.5**
    #[test]
    fn saved_preferences_hold_only_allowed_keys(prefs in arb_valid_preferences()) {
        check_saved_keys(&prefs)?;
    }

    /// **Validates: Requirements 5.5**
    #[test]
    fn unknown_keys_are_dropped_on_save(value in arb_mostly_valid()) {
        let (prefs, _) = parse(Some(&serde_json::to_vec(&value).unwrap()));
        check_saved_keys(&prefs)?;
    }
}

// Unit tests: save failure and reset (Requirements 5.6, 5.7)

/// Makes `dir` read-only and returns true, or restores it and returns false
/// when the process can still write there (for example when running as root).
#[cfg(unix)]
pub(crate) fn make_read_only(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = dir.join("probe");
    if std::fs::write(&probe, b"x").is_ok() {
        let _ = std::fs::remove_file(&probe);
        restore_permissions(dir);
        eprintln!("skipped: permissions are not enforced for this user");
        return false;
    }
    true
}

#[cfg(unix)]
pub(crate) fn restore_permissions(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// **Validates: Requirements 5.6**
#[cfg(unix)]
#[test]
fn failed_save_leaves_old_file_intact() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Preferences::default();
    a.limits.set("maxFindings", 7).unwrap();
    save(dir.path(), &a).unwrap();
    let before = std::fs::read(dir.path().join(FILE)).unwrap();

    if !make_read_only(dir.path()) {
        return;
    }
    let mut b = Preferences::default();
    b.limits.set("maxFiles", 3).unwrap();
    let result = save(dir.path(), &b);
    restore_permissions(dir.path());

    assert_eq!(result, Err(Error::PreferencesWrite));
    assert_eq!(std::fs::read(dir.path().join(FILE)).unwrap(), before);
    assert_eq!(load(dir.path()), (a, false));
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, [std::ffi::OsString::from(FILE)]);
}

/// **Validates: Requirements 5.7**
#[test]
fn reset_deletes_file_and_load_gives_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let mut prefs = Preferences::default();
    prefs.limits.set("maxFiles", 3).unwrap();
    save(dir.path(), &prefs).unwrap();
    assert!(dir.path().join(FILE).exists());

    assert_eq!(reset(dir.path()), Ok(()));
    assert!(!dir.path().join(FILE).exists());
    assert_eq!(load(dir.path()), (Preferences::default(), false));

    // Resetting again, with no file present, still succeeds.
    assert_eq!(reset(dir.path()), Ok(()));
    assert_eq!(load(dir.path()), (Preferences::default(), false));
}
