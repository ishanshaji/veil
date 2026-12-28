use super::*;
use regex::Regex;
use std::sync::LazyLock;
use stdnum_rs::{Iban, Luhn, Verhoeff};

use crate::stream::{TextScanner, MAX_MATCH};

/// A detection rule: category, pattern and reason. Patterns must not use `^`,
/// `$` or `\A`/`\z`, because the streaming scanner searches a sliding buffer.
pub struct Rule(
    pub(crate) &'static str,
    pub(crate) Regex,
    pub(crate) &'static str,
);
impl Rule {
    /// Builds a rule with a custom pattern. Used by tests of the scanner.
    #[doc(hidden)]
    pub fn new(category: &'static str, pattern: &str, reason: &'static str) -> Self {
        Rule(category, compile(pattern), reason)
    }
}
/// The production rule set, in priority order.
#[doc(hidden)]
pub fn rules() -> &'static [Rule] {
    &RULES
}
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        ("Email",
            r"(?i)[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}",
            "Email pattern. Remove to avoid sharing contact details."),
        ("Phone",
            r"(?:\+[1-9](?:[ .-]?[0-9]){7,14}|\b[6-9][0-9]{4}[ -]?[0-9]{5})\b",
            "Possible international or Indian phone number. Review before sharing."),
        ("PAN",
            r"(?i-u)\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            "Possible Indian PAN format. Remove before sharing. Issuance is unknown."),
        ("Aadhaar",
            r"\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b",
            "Aadhaar format passes the Verhoeff checksum. Remove before sharing. Issuance is unknown."),
        ("Payment card",
            r"\b[2-6](?:[ -]?[0-9]){12,18}\b",
            "Possible payment card passes Luhn. Remove before sharing. Account status is unknown."),
        ("IBAN",
            r"(?i)\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
            "Bank identifier passes IBAN validation. Remove unless required."),
        ("Bank account",
            r"(?i)\b(?:bank account|account (?:no\.?|number)|a/c)\s{0,16}[:=]\s{0,16}([0-9]{6,20})\b",
            "Labelled bank account candidate. Remove unless required."),
        ("IP",
            r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|[a-fA-F0-9:]{0,39}::[a-fA-F0-9:]{1,39}|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}",
            "Valid IP syntax may reveal network details. Review context."),
        ("Credential",
            r#"(?i)(?:\b|_)(?:api[ _-]?key|secret(?:[_-]access[_-]key)?|password|passwd|token|session[_-]?id|authorization|access[_-]?token|client[_-]?secret)["']?[ \t]{0,64}[:=][ \t]{0,64}(?:bearer[ \t]{1,64})?(?:"((?:\\.|[^"\\\r\n]){1,4096})"|'([^'\r\n]{1,4096})'|([^\s"',;}{]{1,4096}))"#,
            "Sensitive assignment. Remove and rotate if previously shared."),
        ("Credential",
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\x00-\x7F]{0,16384}?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|(?:postgres(?:ql)?|mysql|mongodb)://[^\s]{1,2048}:[^\s]{1,2048}@[^\s]{1,2048}",
            "Key or database credential pattern. Remove and rotate if exposed."),
        ("Credential",
            r"(?i)\bbearer[ \t]{1,64}([a-z0-9._~+/-]{8,4096}={0,16})",
            "Bearer authorization value. Remove and revoke if exposed."),
        ("Name",
            r"(?im)\b(?:full )?name[ \t]{0,64}[:=][ \t]{0,64}([\pL .'-]{3,60})",
            "Name label. Review identity disclosure."),
        ("Birth date",
            r"(?i)\b(?:dob|date of birth)\s{0,16}[:=]\s{0,16}([0-9./-]{8,10})",
            "Labelled birth date candidate. Remove unless necessary."),
        ("Address",
            r"(?i)\b(?:home|street|postal|mailing) address[ \t]{0,64}[:=][ \t]{0,64}([^\r\n;]{5,150})",
            "Labelled address may reveal a residence. Review the full address."),
        ("GPS",
            r"(?i)\b(?:gps|coordinates|location)[ \t]{0,64}[:=][ \t]{0,64}(-?[0-9]{1,2}\.[0-9]{1,32},[ \t]{0,64}-?[0-9]{1,3}\.[0-9]{1,32})",
            "Labelled coordinate pair may expose a location. Remove before posting."),
        ("Student ID",
            r"(?i)student[ _-]?id\s{0,16}[:=]\s{0,16}([\w-]{3,128})",
            "Student identifier label. Remove for anonymous review."),
        ("Employee ID",
            r"(?i)employee[ _-]?id\s{0,16}[:=]\s{0,16}([\w-]{3,128})",
            "Employee identifier label. Review internal disclosure."),
        ("Username",
            r"(?i)username\s{0,16}[:=]\s{0,16}([\w.-]{3,128})",
            "Account label. Remove if unnecessary.")
    ]
    .into_iter()
    .map(|(category,pattern,reason)|Rule(category,compile(pattern),reason))
    .collect()
});

/// Bounded repetitions such as `{1,4096}` over Unicode classes expand into
/// large automata, so allow more than the default 10 MB compiled size.
fn compile(pattern: &str) -> Regex {
    regex::RegexBuilder::new(pattern)
        .size_limit(64 << 20)
        .dfa_size_limit(16 << 20)
        .build()
        .unwrap()
}

static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:version|release|build|ver)\b["']?[ \t:=]*["']?$"#).unwrap()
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
    ) || lower.starts_with(['$', '<'])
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
        "IP" if v.parse::<std::net::IpAddr>().is_err() || VERSION.is_match(prefix) => None,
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
mod tests {
    use super::*;

    #[test]
    fn rule_bounds() {
        for Rule(cat, re, _) in RULES.iter() {
            let hir = regex_syntax::Parser::new().parse(re.as_str()).unwrap();
            let max = hir.properties().maximum_len();
            assert!(
                matches!(max, Some(n) if n <= MAX_MATCH),
                "{cat} rule has unbounded or oversized match length {max:?}"
            );
        }
    }
}
