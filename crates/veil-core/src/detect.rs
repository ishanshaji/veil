use super::*;
use regex::Regex;
use std::sync::LazyLock;
use stdnum_rs::{Iban, Luhn, Verhoeff};

struct Rule(&'static str, Regex, &'static str);
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        ("Email",
            r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}",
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
            r"(?i)\b(?:bank account|account (?:no\.?|number)|a/c)\s*[:=]\s*([0-9]{6,20})\b",
            "Labelled bank account candidate. Remove unless required."),
        ("IP",
            r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|[a-fA-F0-9:]*::[a-fA-F0-9:]+|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}",
            "Valid IP syntax may reveal network details. Review context."),
        ("Credential",
            r#"(?i)(?:\b|_)(?:api[ _-]?key|secret(?:[_-]access[_-]key)?|password|passwd|token|session[_-]?id|authorization|access[_-]?token|client[_-]?secret)["']?[ \t]*[:=][ \t]*(?:bearer[ \t]+)?(?:"((?:\\.|[^"\\\r\n])+)"|'([^'\r\n]+)'|([^\s"',;}{]+))"#,
            "Sensitive assignment. Remove and rotate if previously shared."),
        ("Credential",
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|(?:postgres(?:ql)?|mysql|mongodb)://[^\s]+:[^\s]+@[^\s]+",
            "Key or database credential pattern. Remove and rotate if exposed."),
        ("Credential",
            r"(?i)\bbearer[ \t]+([a-z0-9._~+/-]{8,}=*)",
            "Bearer authorization value. Remove and revoke if exposed."),
        ("Name",
            r"(?im)\b(?:full )?name[ \t]*[:=][ \t]*([\pL .'-]{3,60})",
            "Name label. Review identity disclosure."),
        ("Birth date",
            r"(?i)\b(?:dob|date of birth)\s*[:=]\s*([0-9./-]{8,10})",
            "Labelled birth date candidate. Remove unless necessary."),
        ("Address",
            r"(?i)\b(?:home|street|postal|mailing) address[ \t]*[:=][ \t]*([^\r\n;]{5,150})",
            "Labelled address may reveal a residence. Review the full address."),
        ("GPS",
            r"(?i)\b(?:gps|coordinates|location)[ \t]*[:=][ \t]*(-?[0-9]{1,2}\.[0-9]+,[ \t]*-?[0-9]{1,3}\.[0-9]+)",
            "Labelled coordinate pair may expose a location. Remove before posting."),
        ("Student ID",
            r"(?i)student[ _-]?id\s*[:=]\s*([\w-]{3,})",
            "Student identifier label. Remove for anonymous review."),
        ("Employee ID",
            r"(?i)employee[ _-]?id\s*[:=]\s*([\w-]{3,})",
            "Employee identifier label. Review internal disclosure."),
        ("Username",
            r"(?i)username\s*[:=]\s*([\w.-]{3,})",
            "Account label. Remove if unnecessary.")
    ]
    .into_iter()
    .map(|(category,pattern,reason)|Rule(category,Regex::new(pattern).unwrap(),reason))
    .collect()
});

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
fn classify(cat: &str, v: &str, prefix: &str) -> Option<&'static str> {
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

pub fn find(text: &str, limits: &ScanLimits) -> Vec<Finding> {
    // Trailing whitespace cannot contribute a value. Preserve leading byte offsets.
    let text = text.trim_end();
    let mut hits = Vec::new();
    'outer: for Rule(cat, re, reason) in RULES.iter() {
        for caps in re.captures_iter(text) {
            let m = caps
                .iter()
                .skip(1)
                .flatten()
                .next()
                .unwrap_or_else(|| caps.get(0).unwrap());
            let v = m.as_str();
            let prefix = &text[text.ceil_char_boundary(m.start().saturating_sub(48))..m.start()];
            let Some(confidence) = classify(cat, v, prefix) else {
                continue;
            };
            hits.push(Finding {
                category: cat,
                severity: "medium",
                confidence,
                reason,
                masked: if *cat == "Email" {
                    "•••@•••"
                } else {
                    "••••••"
                }
                .into(),
                value: v.into(),
                area: None,
                member: None,
                start: m.start(),
            });
            // One finding past the limit marks the file as limited.
            if hits.len() > limits.max_findings {
                break 'outer;
            }
        }
    }
    deduplicate(&mut hits);
    hits
}
pub fn deduplicate(hits: &mut Vec<Finding>) {
    hits.sort_by_key(|h| (h.start, std::cmp::Reverse(h.value.len())));
    hits.dedup_by(|a, b| a.start == b.start && a.value == b.value && a.category == b.category);
}
