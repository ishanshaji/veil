use super::*;
use regex::Regex;
use std::ops::Range;
use std::sync::{LazyLock, OnceLock};
use stdnum_rs::{Iban, Luhn, Verhoeff};

use crate::stream::{TextScanner, MAX_MATCH};

/// A detection rule: category, pattern and reason. Patterns must not use `^`,
/// `$` or `\A`/`\z`, because the streaming scanner searches a sliding buffer.
pub struct Rule {
    pub(crate) category: &'static str,
    re: Regex,
    pub(crate) reason: &'static str,
    tail: Option<Tail>,
    exact: Option<Exact>,
}

/// The end of a pattern written as `C{m,n}` and compiled as `C{m}` followed
/// by an empty `(?P<more>)` group. When that group takes part in a match, the
/// match is extended by up to `max = n - m` more characters of class `C`.
///
/// This gives the same result as `C{m,n}` under leftmost-first semantics,
/// because the repetition is greedy and nothing follows it: the earlier parts
/// of the pattern match the same way whether at least `m` or between `m` and
/// `n` characters of `C` follow. It avoids compiling `n` copies of a large
/// Unicode class such as `\w` or `\pL`.
struct Tail {
    /// Index of the `more` group.
    group: usize,
    /// `\A(?:C)*`, run on the text after the match.
    run: Regex,
    max: usize,
}

/// A rule written with `{m,~n}` repetitions. The main pattern uses `{m,}`
/// and matches a superset of the exact pattern, which uses `{m,n}`, with the
/// same structure and preference order. If the main match is within the
/// bounds (checked by `within`), it is also the exact pattern's leftmost-first
/// match: nothing exact starts earlier, and the preferred path is an exact
/// path. Otherwise the exact pattern, compiled on first use, is searched
/// instead. This happens only for values of thousands of characters.
///
/// Compiling `{1,4096}` makes 4096 copies of the repeated part, so the exact
/// patterns took about 0.3 s and 60 MB to compile when built eagerly.
struct Exact {
    pattern: String,
    re: OnceLock<Regex>,
    /// Whether the main pattern's whole match and value are within the bounds.
    within: fn(&str, &str) -> bool,
}

/// One rule match: the whole match and the reported value (the first
/// participating capture group, or the whole match).
pub(crate) struct Hit {
    pub whole: Range<usize>,
    pub value: Range<usize>,
}

impl Rule {
    /// Builds a rule with a custom pattern. Used by tests of the scanner.
    #[doc(hidden)]
    pub fn new(category: &'static str, pattern: &str, reason: &'static str) -> Self {
        Rule {
            category,
            re: Regex::new(pattern).unwrap(),
            reason,
            tail: None,
            exact: None,
        }
    }

    /// The leftmost-first match starting at or after byte `at` of `hay`, as
    /// `captures_at` of the plain pattern would find it.
    pub(crate) fn find_at(&self, hay: &str, at: usize) -> Option<Hit> {
        let more = self.tail.as_ref().map(|t| t.group);
        let parts = |caps: &regex::Captures| {
            let whole = caps.get(0).unwrap().range();
            let value = (1..caps.len())
                .filter(|&i| Some(i) != more)
                .find_map(|i| caps.get(i))
                .map_or(whole.clone(), |m| m.range());
            (whole, value)
        };
        let mut caps = self.re.captures_at(hay, at)?;
        let (mut whole, mut value) = parts(&caps);
        if let Some(e) = &self.exact {
            if !(e.within)(&hay[whole.clone()], &hay[value.clone()]) {
                let re = e.re.get_or_init(|| {
                    regex::RegexBuilder::new(&e.pattern)
                        .size_limit(64 << 20)
                        .build()
                        .unwrap()
                });
                caps = re.captures_at(hay, at)?;
                (whole, value) = parts(&caps);
            }
        }
        if let Some(t) = &self.tail {
            if caps.get(t.group).is_some() {
                let end = whole.end;
                // Each character is at most 4 bytes, so this window holds
                // `max` characters when the run is long enough.
                let stop = hay.floor_char_boundary((end + 4 * t.max + 4).min(hay.len()));
                let run = t.run.find(&hay[end..stop]).map_or(0, |m| m.end());
                let run = &hay[end..end + run];
                let len = run.char_indices().nth(t.max).map_or(run.len(), |(i, _)| i);
                if value.end == end {
                    value.end += len;
                }
                whole.end += len;
            }
        }
        Some(Hit { whole, value })
    }

    /// Upper bound of a match length in bytes, or `None` if unbounded: the
    /// bound of the exact pattern, with the tail group replaced by the
    /// repetition it stands for.
    #[cfg(test)]
    fn maximum_len(&self) -> Option<usize> {
        let mut p = self
            .exact
            .as_ref()
            .map_or(self.re.as_str(), |e| &e.pattern)
            .to_string();
        if let Some(t) = &self.tail {
            let class = &t.run.as_str()[2..t.run.as_str().len() - 1];
            p = p.replace("(?P<more>)", &format!("{class}{{0,{}}}", t.max));
        }
        let hir = regex_syntax::Parser::new().parse(&p).unwrap();
        hir.properties().maximum_len()
    }
}
/// The production rule set, in priority order.
#[doc(hidden)]
pub fn rules() -> &'static [Rule] {
    &RULES
}

/// `(category, pattern, reason, tail, within)`. `tail` is the class `C` and
/// the extra length of a [`Tail`]. `within` is the bound check of an
/// [`Exact`] rule, whose pattern uses `{m,~n}`. A comment above a rewritten
/// pattern gives the end of the plain pattern; `tests::REFERENCE` lists them
/// all.
type Spec = (
    &'static str,
    &'static str,
    &'static str,
    Option<(&'static str, usize)>,
    Option<fn(&str, &str) -> bool>,
);
fn chars_within(s: &str, n: usize) -> bool {
    s.len() <= n || s.chars().count() <= n
}
/// Whether every `.`-separated segment of a JWT match has at most 4096
/// bytes, which keeps each `{8,~4096}` repetition within its bound.
fn jwt_within(m: &str, _: &str) -> bool {
    !m.starts_with("eyJ") || m.split('.').all(|s| s.len() <= 4096)
}
// Word boundaries are written `(?-u:\b)`. Every rule's boundary sits next to
// an ASCII digit, letter or label. A Unicode `\b` stops the lazy DFA at the
// first non-ASCII byte, and scanning 1 MiB of mixed-script text took 271 ms
// with Unicode `\b` and 16 ms without it. On ASCII text the two are
// identical (`ascii_boundaries_match_unicode`). The only change is next to a
// non-ASCII letter, digit or mark, which `(?-u:\b)` treats as a non-word
// character: `卡号4111111111111111` or `Ωname: X` now match, where Unicode
// `\b` saw no boundary. Text in scripts written without spaces, such as CJK,
// often puts a label or number directly next to a letter, so this finds more
// candidates. The checksum and label checks are unchanged.
#[rustfmt::skip]
const SPECS: &[Spec] = &[
    ("Email",
        r"(?i)[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}",
        "Email pattern. Remove to avoid sharing contact details.", None, None),
    ("Phone",
        r"(?:\+[1-9](?:[ .-]?[0-9]){7,14}|(?-u:\b)[6-9][0-9]{4}[ -]?[0-9]{5})(?-u:\b)",
        "Possible international or Indian phone number. Review before sharing.", None, None),
    ("PAN",
        r"(?i-u)\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "Possible Indian PAN format. Remove before sharing. Issuance is unknown.", None, None),
    ("Aadhaar",
        r"(?-u:\b)[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?-u:\b)",
        "Aadhaar format passes the Verhoeff checksum. Remove before sharing. Issuance is unknown.", None, None),
    ("Payment card",
        r"(?-u:\b)[2-6](?:[ -]?[0-9]){12,18}(?-u:\b)",
        "Possible payment card passes Luhn. Remove before sharing. Account status is unknown.", None, None),
    // ASCII case folding: a Unicode `(?i)[A-Z]` also matches the Kelvin and
    // long s signs, which the IBAN parser rejects anyway.
    ("IBAN",
        r"(?i-u)\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
        "Bank identifier passes IBAN validation. Remove unless required.", None, None),
    // Labels may be followed by a quote, and values preceded by one, as in
    // JSON and quoted YAML. No value class contains the quote that closes it.
    ("Bank account",
        r#"(?i)(?-u:\b)(?:bank account|account (?:no\.?|number)|a/c)["']?\s{0,16}[:=]\s{0,16}["']?([0-9]{6,20})(?-u:\b)"#,
        "Labelled bank account candidate. Remove unless required.", None, None),
    // An IPv6 candidate must end at a boundary, so `::default` gives no
    // match. `classify` checks the character before it.
    ("IP",
        r"(?-u:\b)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?-u:\b)|[a-fA-F0-9:]{0,39}::[a-fA-F0-9:]{1,39}(?-u:\b)|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}(?-u:\b)",
        "Valid IP syntax may reveal network details. Review context.", None, None),
    // ...|([^\s"',;}{]{1,4096}))
    // A quoted value has at most as many escapes or characters as characters.
    // A key must be followed by a quote, space, `:` or `=`, so `passport:`
    // does not match `pass`. `pwd` needs a `_` prefix, as in `MYSQL_PWD`,
    // because a bare `PWD=` is the shell's working directory.
    ("Credential",
        r#"(?i)(?:(?:(?-u:\b)|_)(?:api[ _-]?key|secret(?:[_-]?(?:access[_-]?)?key)?|password|pass(?:wd|phrase)?|token|session[_-]?id|authorization|access[_-]?token|client[_-]?secret|private[_-]?key)|_pwd)["']?[ \t]{0,64}[:=][ \t]{0,64}(?:bearer[ \t]{1,64})?(?:"((?:\\.|[^"\\\r\n]){1,~4096})"|'([^'\r\n]{1,~4096})'|([^\s"',;}{])(?P<more>))"#,
        "Sensitive assignment. Remove and rotate if previously shared.",
        Some((r#"(?i:[^\s"',;}{])"#, 4095)),
        Some(|_, v| chars_within(v, 4096))),
    // ...@[^\s]{1,2048}
    // The whole match bounds each repetition of its alternative.
    ("Credential",
        r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\x00-\x7F]{0,~16384}?-----END (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)|(?:postgres(?:ql)?|mysql|mongodb)://[^\s]{1,~2048}:[^\s]{1,~2048}@[^\s](?P<more>)",
        "Key or database credential pattern. Remove and rotate if exposed.",
        Some((r"[^\s]", 2047)),
        Some(|m, _| chars_within(m, if m.starts_with('-') { 16384 } else { 2048 }))),
    // Provider token formats: GitHub, Slack, Stripe live keys, Google API
    // keys and JWTs. Fixed-length tokens must end at a boundary.
    ("Credential",
        r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{36}(?-u:\b)|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}(?-u:\b)|xox[abprs]-[A-Za-z0-9-]{10,250}|[sr]k_live_[A-Za-z0-9]{24,247}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{8,~4096}\.eyJ[A-Za-z0-9_-]{8,~4096}\.[A-Za-z0-9_-]{8,~4096})",
        "Provider token format. Revoke it with the provider if exposed.", None,
        Some(jwt_within)),
    // The value is the repetition followed by the `=` padding.
    ("Credential",
        r"(?i)(?-u:\b)bearer[ \t]{1,64}([a-z0-9._~+/-]{8,~4096}={0,16})",
        "Bearer authorization value. Remove and revoke if exposed.", None,
        Some(|_, v| chars_within(v.trim_end_matches('='), 4096))),
    // ...(?:'([\pL .-]{3,60})|"?([\pL .'-]{3,60}))
    // A single-quoted name excludes `'`; otherwise `O'Brien` keeps it.
    ("Name",
        r#"(?im)(?-u:\b)(?:full )?name["']?[ \t]{0,64}[:=][ \t]{0,64}(?:'([\pL .-]{3,~60})|"?([\pL .'-]{3})(?P<more>))"#,
        "Name label. Review identity disclosure.",
        Some((r"(?im:[\pL .'-])", 57)),
        Some(|_, v| chars_within(v, 60))),
    ("Birth date",
        r#"(?i)(?-u:\b)(?:dob|date of birth)["']?\s{0,16}[:=]\s{0,16}["']?([0-9./-]{8,10})"#,
        "Labelled birth date candidate. Remove unless necessary.", None, None),
    // A single-quoted address may contain `"` and `,`; any other value
    // excludes `"`, and does not start with `'`, so it never spans a quote
    // that closes a JSON string or a CSV field. `O'Connell St` keeps its `'`.
    ("Address",
        r#"(?i)(?-u:\b)(?:home|street|postal|mailing) address["']?[ \t]{0,64}[:=][ \t]{0,64}(?:'([^'\r\n;]{5,~150})|"?([^"'\r\n;][^"\r\n;]{4,~149}))"#,
        "Labelled address may reveal a residence. Review the full address.", None,
        Some(|_, v| chars_within(v, 150))),
    ("GPS",
        r#"(?i)(?-u:\b)(?:gps|coordinates|location)["']?[ \t]{0,64}[:=][ \t]{0,64}["']?(-?[0-9]{1,2}\.[0-9]{1,32},[ \t]{0,64}-?[0-9]{1,3}\.[0-9]{1,32})"#,
        "Labelled coordinate pair may expose a location. Remove before posting.", None, None),
    // ...([\w-]{3,128})
    ("Student ID",
        r#"(?i)student[ _-]?id["']?\s{0,16}[:=]\s{0,16}["']?([\w-]{3})(?P<more>)"#,
        "Student identifier label. Remove for anonymous review.",
        Some((r"(?i:[\w-])", 125)), None),
    // ...([\w-]{3,128})
    ("Employee ID",
        r#"(?i)employee[ _-]?id["']?\s{0,16}[:=]\s{0,16}["']?([\w-]{3})(?P<more>)"#,
        "Employee identifier label. Review internal disclosure.",
        Some((r"(?i:[\w-])", 125)), None),
    // ...([\w.-]{3,128})
    ("Username",
        r#"(?i)username["']?\s{0,16}[:=]\s{0,16}["']?([\w.-]{3})(?P<more>)"#,
        "Account label. Remove if unnecessary.",
        Some((r"(?i:[\w.-])", 125)), None),
];

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let bound = Regex::new(r"\{([0-9]+),~([0-9]+)\}").unwrap();
    SPECS
        .iter()
        .map(|&(category, pattern, reason, tail, within)| {
            let main = bound.replace_all(pattern, "{$1,}");
            let mut rule = Rule::new(category, &main, reason);
            assert_eq!(within.is_some(), main != pattern, "{category}");
            if let Some(within) = within {
                rule.exact = Some(Exact {
                    pattern: bound.replace_all(pattern, "{$1,$2}").into_owned(),
                    re: OnceLock::new(),
                    within,
                });
            }
            if let Some((class, max)) = tail {
                let group = rule
                    .re
                    .capture_names()
                    .position(|n| n == Some("more"))
                    .expect("tail rule needs a `more` group");
                let run = Regex::new(&format!(r"\A(?:{class})*")).unwrap();
                rule.tail = Some(Tail { group, run, max });
            }
            rule
        })
        .collect()
});

static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:version|release|build|ver)\b["']?[ \t:=]*["']?$"#).unwrap()
});
/// A variable reference or angle-bracket placeholder: `$VAR`, `${VAR}`,
/// `$(cmd)`, `$env:VAR`, `$1`, `<your key>`, or their start when an unquoted
/// value stops at `{` or a space. Literal values such as `$3cr3t` or a bcrypt
/// hash `$2b$12$...` are not references.
static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)^(?:\$(?:[a-z_][a-z0-9_]*|[0-9]|[{(].*|env:[a-z_][a-z0-9_]*)?|<[a-z0-9_ .-]*>?)$",
    )
    .unwrap()
});
fn placeholder(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "[redacted]"
            | "changeme"
            | "null"
            | "none"
            | "undefined"
            | "password"
            | "example"
            | "placeholder"
            | "true"
            | "false"
    ) || VARIABLE.is_match(v)
        || lower.starts_with("your_")
        || lower.starts_with("process.env.")
        || lower.starts_with("os.getenv(")
        || lower.chars().all(|c| matches!(c, '*' | '•' | 'x'))
}
pub(crate) fn classify(cat: &str, v: &str, prefix: &str) -> Option<&'static str> {
    let digits = || v.replace([' ', '-'], "");
    match cat {
        "Aadhaar" if Verhoeff::parse(&digits()).is_err() => None,
        "Payment card"
            if Luhn::parse(&digits()).is_err()
                || digits().bytes().all(|d| d == v.as_bytes()[0]) =>
        {
            None
        }
        "IBAN" if Iban::parse(&digits()).is_err() => None,
        "IP" if v.parse::<std::net::IpAddr>().is_err()
            || VERSION.is_match(prefix)
            || (v.contains(':')
                && prefix
                    .ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':')) =>
        {
            // An IPv6 candidate after an identifier character is a path such
            // as `std::fs` or `Self::default`. A valid `::` form either has a
            // group on each side or starts with `::`, so with this check and
            // the boundary that ends the pattern, both ends of a `::` are next
            // to a non-identifier or a hex group.
            None
        }
        "Credential" if placeholder(v) => None,
        "Credential" if v.len() < 6 => Some("medium"),
        "GPS" => {
            let (a, b) = v.split_once(',')?;
            (a.parse::<f64>().ok()?.abs() <= 90. && b.trim().parse::<f64>().ok()?.abs() <= 180.)
                .then_some("medium")
        }
        "Email" | "IP" | "Credential" | "Aadhaar" | "Payment card" | "IBAN" => Some("high"),
        "PAN" if !b"ABCFGHLJPT".contains(&v.as_bytes()[3].to_ascii_uppercase()) => Some("low"),
        "PAN" | "Bank account" => Some("medium"),
        _ => Some("low"),
    }
}

/// Detects findings in a whole text. Uses the same scanner as streamed files,
/// so OCR lines, PDF text and archive members share one implementation.
/// Returns at most `max_findings + 1` findings in position order.
pub fn find(text: &str, limits: &ScanLimits) -> Vec<Finding> {
    let mut scanner = TextScanner::lenient(&RULES, MAX_MATCH, limits.max_findings);
    scanner
        .push(text.as_bytes())
        .and_then(|_| scanner.finish())
        .map(|f| f.list)
        .unwrap_or_default()
}
pub fn deduplicate(hits: &mut Vec<Finding>) {
    hits.sort_by_key(|h| (h.start, std::cmp::Reverse(h.value.len())));
    hits.dedup_by(|a, b| a.start == b.start && a.value == b.value && a.category == b.category);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The plain rule patterns, in `SPECS` order. The production rules must
    /// find exactly what these find.
    const REFERENCE: [&str; 19] = [
        r"(?i)[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}",
        r"(?:\+[1-9](?:[ .-]?[0-9]){7,14}|(?-u:\b)[6-9][0-9]{4}[ -]?[0-9]{5})(?-u:\b)",
        r"(?i-u)\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        r"(?-u:\b)[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?-u:\b)",
        r"(?-u:\b)[2-6](?:[ -]?[0-9]){12,18}(?-u:\b)",
        r"(?i-u)\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
        r#"(?i)(?-u:\b)(?:bank account|account (?:no\.?|number)|a/c)["']?\s{0,16}[:=]\s{0,16}["']?([0-9]{6,20})(?-u:\b)"#,
        r"(?-u:\b)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?-u:\b)|[a-fA-F0-9:]{0,39}::[a-fA-F0-9:]{1,39}(?-u:\b)|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}(?-u:\b)",
        r#"(?i)(?:(?:(?-u:\b)|_)(?:api[ _-]?key|secret(?:[_-]?(?:access[_-]?)?key)?|password|pass(?:wd|phrase)?|token|session[_-]?id|authorization|access[_-]?token|client[_-]?secret|private[_-]?key)|_pwd)["']?[ \t]{0,64}[:=][ \t]{0,64}(?:bearer[ \t]{1,64})?(?:"((?:\\.|[^"\\\r\n]){1,4096})"|'([^'\r\n]{1,4096})'|([^\s"',;}{]{1,4096}))"#,
        r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\x00-\x7F]{0,16384}?-----END (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)|(?:postgres(?:ql)?|mysql|mongodb)://[^\s]{1,2048}:[^\s]{1,2048}@[^\s]{1,2048}",
        r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{36}(?-u:\b)|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}(?-u:\b)|xox[abprs]-[A-Za-z0-9-]{10,250}|[sr]k_live_[A-Za-z0-9]{24,247}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096})",
        r"(?i)(?-u:\b)bearer[ \t]{1,64}([a-z0-9._~+/-]{8,4096}={0,16})",
        r#"(?im)(?-u:\b)(?:full )?name["']?[ \t]{0,64}[:=][ \t]{0,64}(?:'([\pL .-]{3,60})|"?([\pL .'-]{3,60}))"#,
        r#"(?i)(?-u:\b)(?:dob|date of birth)["']?\s{0,16}[:=]\s{0,16}["']?([0-9./-]{8,10})"#,
        r#"(?i)(?-u:\b)(?:home|street|postal|mailing) address["']?[ \t]{0,64}[:=][ \t]{0,64}(?:'([^'\r\n;]{5,150})|"?([^"'\r\n;][^"\r\n;]{4,149}))"#,
        r#"(?i)(?-u:\b)(?:gps|coordinates|location)["']?[ \t]{0,64}[:=][ \t]{0,64}["']?(-?[0-9]{1,2}\.[0-9]{1,32},[ \t]{0,64}-?[0-9]{1,3}\.[0-9]{1,32})"#,
        r#"(?i)student[ _-]?id["']?\s{0,16}[:=]\s{0,16}["']?([\w-]{3,128})"#,
        r#"(?i)employee[ _-]?id["']?\s{0,16}[:=]\s{0,16}["']?([\w-]{3,128})"#,
        r#"(?i)username["']?\s{0,16}[:=]\s{0,16}["']?([\w.-]{3,128})"#,
    ];
    static REFERENCE_RULES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        REFERENCE
            .iter()
            .map(|p| {
                regex::RegexBuilder::new(p)
                    .size_limit(64 << 20)
                    .dfa_size_limit(16 << 20)
                    .build()
                    .unwrap()
            })
            .collect()
    });
    /// Reference regexes, in `rules()` order.
    pub(crate) fn reference() -> &'static [Regex] {
        &REFERENCE_RULES
    }

    type Hits = Vec<(Range<usize>, Range<usize>)>;
    fn reference_hits(re: &Regex, text: &str) -> Hits {
        re.captures_iter(text)
            .map(|caps| {
                let whole = caps.get(0).unwrap();
                let value = caps.iter().skip(1).flatten().next().unwrap_or(whole);
                (whole.range(), value.range())
            })
            .collect()
    }
    fn rule_hits(rule: &Rule, text: &str) -> Hits {
        let mut at = 0;
        let mut out = Vec::new();
        while let Some(hit) = rule.find_at(text, at) {
            assert!(!hit.whole.is_empty());
            at = hit.whole.end;
            out.push((hit.whole, hit.value));
        }
        out
    }

    #[test]
    fn rule_bounds() {
        for (rule, reference) in RULES.iter().zip(REFERENCE) {
            let max = rule.maximum_len();
            assert!(
                matches!(max, Some(n) if n <= MAX_MATCH),
                "{} rule has unbounded or oversized match length {max:?}",
                rule.category
            );
            let plain = regex_syntax::Parser::new().parse(reference).unwrap();
            assert_eq!(max, plain.properties().maximum_len(), "{}", rule.category);
        }
    }

    #[test]
    fn bounds_and_fallback() {
        let value = |text: &str| {
            let f = find(text, &ScanLimits::default());
            f.first().map(|f| f.value.chars().count())
        };
        assert_eq!(value(&format!("username: {}", "é".repeat(200))), Some(128));
        assert_eq!(value(&format!("name: {}", "Ω".repeat(70))), Some(60));
        assert_eq!(value(&format!("token={}", "y".repeat(5000))), Some(4096));
        assert_eq!(
            value(&format!("token=\"{}\"", "ü".repeat(4096))),
            Some(4096)
        );
        let url = format!("mysql://u:p@{}", "h".repeat(3000));
        assert_eq!(value(&url), Some("mysql://u:p@".len() + 2048));
        assert_eq!(value(&format!("name: '{}'", "Ω".repeat(70))), Some(60));
        assert_eq!(
            value(&format!("home address: '{}'", "a, ".repeat(70))),
            Some(150)
        );
        let jwt = |n| format!("eyJ{0}.eyJ{0}.{0}", "a".repeat(n));
        assert_eq!(value(&jwt(4096)), Some(3 * 4099 + 2 - 3));
        let long = [
            format!("token=\"{}\"", "ü".repeat(4097)),
            format!("token='{}' token=abcdefg", "ü".repeat(5000)),
            format!("bearer {}== x", "Ab9".repeat(1400)),
            format!("mysql://{}:p@h mysql://u:p@h", "u".repeat(2100)),
            format!(
                "-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY----- AKIAABCDEFGHIJKLMNOP",
                "M".repeat(17000)
            ),
            format!("{} {}", jwt(4097), jwt(10)),
            format!("{}.eyJ{}", jwt(10), "b".repeat(5000)),
            format!("name: '{}' name: 'Ann'", "Ω".repeat(70)),
            format!(
                "home address: \"{}\" home address: 'x, y z'",
                "é".repeat(200)
            ),
        ];
        for text in &long {
            for (rule, re) in RULES.iter().zip(reference()) {
                assert_eq!(rule_hits(rule, text), reference_hits(re, text));
            }
        }
    }

    fn piece() -> impl Strategy<Value = String> {
        let vocab = prop::sample::select(vec![
            "token=",
            "password: ",
            "api_key = '",
            "secret",
            "Bearer ",
            "bearer\t",
            "name:",
            "Full Name = ",
            "student_id:",
            "Employee-ID=",
            "username :",
            "postgres://",
            "mongodb://",
            "u:p@h",
            "-----BEGIN PRIVATE KEY-----",
            "-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "AKIAABCDEFGHIJKLMNOP",
            ":",
            "=",
            " ",
            "\t",
            "\n",
            "\r",
            "\"",
            "'",
            "\\",
            "@",
            ";",
            ",",
            "{",
            "}",
            ".",
            "-",
            "_",
            "/",
            "+",
            "~",
            "é",
            "\u{212A}",
            "\u{17F}",
            "\u{a0}",
            "\u{85}",
            "\u{2003}",
            "\u{3000}",
            "\u{1680}",
            "\u{2028}",
            "\u{205f}",
            "\u{202f}",
            "\u{2019}",
            "漢",
            "😀",
            "\u{345}",
            "x",
            "Ab9",
            "1234",
            "==",
            "a@b.io",
            "home address: ",
            "dob: ",
            "\"username\": \"",
            "\"name\": '",
            "home address: '",
            "secret_key=",
            "MYSQL_PWD=",
            "passphrase:",
            "ghp_",
            "eyJ",
            "xoxb-",
            "sk_live_",
            "AIza",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
            "::",
            "1.2.3.4",
            "2001:db8",
            "4111111111111111",
        ]);
        let long = prop::sample::select(vec![
            "a", "é", "-", "\u{212A}", "漢", " ", "\u{a0}", "x:", "😀", "\\\"", "M",
        ]);
        prop_oneof![
            8 => vocab.prop_map(String::from),
            2 => "[a-zA-Z0-9_.é-]{1,8}",
            1 => (long, 1usize..4200).prop_map(|(u, n)| u.repeat(n)),
            1 => (1usize..6000).prop_map(|n| "y".repeat(n)),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        /// The production rules find the same matches and values as the
        /// plain patterns.
        #[test]
        fn rules_match_reference(pieces in prop::collection::vec(piece(), 0..40)) {
            let text = pieces.concat();
            for (rule, re) in RULES.iter().zip(reference()) {
                prop_assert_eq!(
                    rule_hits(rule, &text),
                    reference_hits(re, &text),
                    "{} {}",
                    rule.category,
                    re.as_str()
                );
            }
        }

        /// On ASCII text, ASCII word boundaries and case folding find the
        /// same matches as the Unicode forms the patterns used before.
        #[test]
        fn ascii_boundaries_match_unicode(pieces in prop::collection::vec(piece(), 0..40)) {
            let text: String = pieces.concat().chars().filter(char::is_ascii).collect();
            for (re, unicode) in reference().iter().zip(unicode_reference()) {
                prop_assert_eq!(
                    reference_hits(re, &text),
                    reference_hits(unicode, &text),
                    "{}",
                    re.as_str()
                );
            }
        }
    }

    static UNICODE_REFERENCE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        REFERENCE
            .iter()
            .map(|p| {
                let p = p.replace(r"(?-u:\b)", r"\b").replace("(?i-u)", "(?i)");
                regex::RegexBuilder::new(&p)
                    .size_limit(64 << 20)
                    .dfa_size_limit(16 << 20)
                    .build()
                    .unwrap()
            })
            .collect()
    });
    fn unicode_reference() -> &'static [Regex] {
        &UNICODE_REFERENCE
    }
}
