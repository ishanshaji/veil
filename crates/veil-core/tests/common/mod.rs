//! Generators shared by the chunked-detection and offset property tests.
#![allow(dead_code)]
use proptest::prelude::*;
use veil_core::Rule;

fn verhoeff_check(digits: &[u8]) -> u8 {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 2, 4, 1],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 8, 7, 6, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
    let mut c = 0;
    for (i, &d) in digits.iter().rev().enumerate() {
        c = D[c as usize][P[(i + 1) % 8][d as usize] as usize];
    }
    INV[c as usize]
}

fn luhn_check(digits: &[u8]) -> u8 {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = d as u32;
            if i % 2 == 0 {
                let x = d * 2;
                x / 10 + x % 10
            } else {
                d
            }
        })
        .sum();
    ((10 - sum % 10) % 10) as u8
}

fn digits_str(d: &[u8]) -> String {
    d.iter().map(|d| char::from(b'0' + d)).collect()
}

fn aadhaar() -> impl Strategy<Value = String> {
    (2u8..=9, prop::collection::vec(0u8..=9, 10), 0..3usize).prop_map(|(first, rest, sep)| {
        let mut d = vec![first];
        d.extend(rest);
        d.push(verhoeff_check(&d));
        let s = digits_str(&d);
        let sep = [" ", "-", ""][sep];
        format!("{}{sep}{}{sep}{}", &s[..4], &s[4..8], &s[8..])
    })
}

fn card() -> impl Strategy<Value = String> {
    (2u8..=6, prop::collection::vec(0u8..=9, 14), any::<bool>()).prop_map(
        |(first, rest, spaced)| {
            let mut d = vec![first];
            d.extend(rest);
            d.push(luhn_check(&d));
            let s = digits_str(&d);
            if spaced {
                s.as_bytes()
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                s
            }
        },
    )
}

/// Detectable values for the production rules.
pub fn detectable() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,12}(\\.[a-z]{1,6})?@[a-z]{1,10}\\.(com|org|io)",
        aadhaar(),
        card(),
        Just("GB82WEST12345698765432".to_string()),
        Just("GB82 WEST 1234 5698 7654 32".to_string()),
        Just("DE89370400440532013000".to_string()),
        "(password|api_key|token|client_secret) ?[:=] ?[A-Za-z0-9]{3,40}",
        "password = \"[A-Za-z0-9 ]{1,30}\"",
        (1usize..3000).prop_map(|n| format!("token={}", "Ab9".repeat(n))),
        (0usize..6000).prop_map(|n| format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            "MIIE".repeat(n / 4)
        )),
        "(10|192)\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}",
        Just("version: 1.2.3.4".to_string()),
        "(full name|name): ?[A-Z][a-z]{2,10} [A-Z][a-z]{2,10}",
        "username ?= ?[a-z]{3,12}",
        "student_id: [A-Z0-9]{3,12}",
        "dob: 19[0-9]{2}-0[1-9]-1[0-9]",
        "home address: [0-9]{1,3} [A-Z][a-z]{2,8} St",
        "gps: 1[0-9]\\.[0-9]{1,6}, 7[0-9]\\.[0-9]{1,6}",
        "[A-Z]{5}[0-9]{4}[A-Z]",
        "\\+91 9[0-9]{9}",
        "AKIA[A-Z0-9]{16}",
    ]
}

/// Multi-byte characters, whitespace runs and filler.
pub fn noise() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec!["é", "漢", "😀", "ß", "\u{00a0}", "\u{2003}"])
            .prop_map(String::from),
        "[ \t\r\n]{1,40}",
        (
            prop::sample::select(vec!["lorem ", "x", "a.b ", "1234 ", "-", "@"]),
            1usize..120
        )
            .prop_map(|(s, n)| s.repeat(n)),
        "[a-zA-Z0-9 .,:=@-]{0,30}",
    ]
}

pub fn fragment() -> impl Strategy<Value = String> {
    prop_oneof![2 => detectable(), 3 => noise()]
}

/// Fragment-mixed text of 40 to 200 KiB, optionally with trailing whitespace.
pub fn arb_text_large() -> impl Strategy<Value = String> {
    (prop::collection::vec(fragment(), 100..800), "[ \t\n]{0,8}").prop_map(|(parts, tail)| {
        let mut t = String::new();
        let mut i = 0;
        while t.len() < 40 * 1024 {
            t.push_str(&parts[i % parts.len()]);
            t.push(' ');
            i += 1;
        }
        for p in &parts[i.min(parts.len())..] {
            if t.len() + p.len() > 200 * 1024 - 16 {
                break;
            }
            t.push_str(p);
            t.push(' ');
        }
        t.push_str(&tail);
        t
    })
}

/// Chunk sizes: mostly large, with occasional tiny chunks at random points.
pub fn sizes_large() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(prop_oneof![1 => 1usize..=64, 9 => 1000usize..=80_000], 1..6)
}

pub fn small_rules() -> Vec<Rule> {
    vec![
        Rule::new("Email", r"[a-z]{1,10}@[a-z]{1,10}\.com", "email"),
        Rule::new("Payment card", r"\b[0-9]{4}-[0-9]{4}\b", "digits"),
        Rule::new("Credential", r"key=([A-Za-z0-9]{1,40})", "key"),
        Rule::new(
            "Username",
            r"(?i)user\s{0,4}[:=]\s{0,4}([\w.-]{3,16})",
            "user",
        ),
    ]
}

/// Short valid-UTF-8 text for the 64-byte rule set.
pub fn small_text() -> impl Strategy<Value = Vec<u8>> {
    let frag = prop_oneof![
        "[a-z]{1,12}@[a-z]{1,12}\\.com",
        "[0-9]{3,5}-[0-9]{3,5}",
        "key=[A-Za-z0-9]{0,45}",
        "user ?[:=] ?[a-zé]{2,18}",
        prop::sample::select(vec![
            "é", "漢", "😀", " ", "\n", "\t", "x", "@", ".com", "-"
        ])
        .prop_map(String::from),
        "[ \t\n]{1,12}",
        "[a-z0-9@.=-]{0,10}",
    ];
    prop::collection::vec(frag, 0..40).prop_map(|v| v.concat().into_bytes())
}
