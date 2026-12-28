// Feature: foundation-hardening, Property 8: Errors serialize to code, class and message
//! **Validates: Requirements 4.1, 4.4**
use std::collections::HashMap;

use proptest::prelude::*;
use serde_json::Value;
use veil_core::Error;

/// camelCase limit field names, mirroring `ScanLimits::FIELDS`.
const FIELDS: [&str; 7] = [
    "maxFileSize",
    "maxImagePixels",
    "maxFiles",
    "maxBatchSize",
    "maxFindings",
    "maxArchiveDepth",
    "maxArchiveExpanded",
];

fn arb_error() -> impl Strategy<Value = Error> {
    prop_oneof![
        prop::sample::select(Error::UNIT.to_vec()),
        prop::sample::select(FIELDS.to_vec()).prop_map(|field| Error::InvalidLimit { field }),
        any::<u64>().prop_map(|limit| Error::FileTooLarge { limit }),
        any::<u64>().prop_map(|limit| Error::ImageTooLarge { limit }),
        any::<usize>().prop_map(|limit| Error::FileLimit { limit }),
        any::<u64>().prop_map(|limit| Error::BatchTooLarge { limit }),
        any::<u8>().prop_map(|limit| Error::ArchiveDepth { limit }),
        any::<u64>().prop_map(|limit| Error::ArchiveExpansion { limit }),
    ]
}

/// One representative per variant. Payload variants share a code regardless of payload.
fn representatives() -> Vec<Error> {
    let mut all = vec![
        Error::InvalidLimit { field: FIELDS[0] },
        Error::FileTooLarge { limit: 1 },
        Error::ImageTooLarge { limit: 1 },
        Error::FileLimit { limit: 1 },
        Error::BatchTooLarge { limit: 1 },
        Error::ArchiveDepth { limit: 1 },
        Error::ArchiveExpansion { limit: 1 },
    ];
    all.extend_from_slice(Error::UNIT);
    all
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn error_serializes_to_code_class_message(error in arb_error()) {
        let json = serde_json::to_value(error).unwrap();
        let object = json.as_object().expect("error serializes to an object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        prop_assert_eq!(keys, vec!["class", "code", "message"]);
        prop_assert_eq!(&object["code"], &Value::from(error.code()));
        prop_assert_eq!(&object["class"], &serde_json::to_value(error.class()).unwrap());
        prop_assert_eq!(&object["class"], &Value::from(error.class().as_str()));
        prop_assert_eq!(&object["message"], &Value::from(error.message()));
    }

    #[test]
    fn payload_does_not_change_code(a in arb_error(), b in arb_error()) {
        if std::mem::discriminant(&a) == std::mem::discriminant(&b) {
            prop_assert_eq!(a.code(), b.code());
            prop_assert_eq!(a.class(), b.class());
        }
    }
}

#[test]
fn codes_are_unique_across_variants() {
    let mut seen: HashMap<&str, Error> = HashMap::new();
    for error in representatives() {
        if let Some(previous) = seen.insert(error.code(), error) {
            panic!("{previous:?} and {error:?} share code {}", error.code());
        }
    }
}
