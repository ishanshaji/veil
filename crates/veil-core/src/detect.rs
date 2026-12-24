use super::*;
use regex::Regex;
use std::sync::LazyLock;
struct Rule(&'static str, Regex, &'static str);
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
("Email",r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}","Email pattern. Remove to avoid sharing contact details."),
("Phone",r"(?:\+[1-9](?:[ .-]?[0-9]){7,14}|\b[6-9][0-9]{9})\b","Possible international or Indian phone number. Review before sharing."),
("PAN",r"\b[A-Z]{5}[0-9]{4}[A-Z]\b","Possible Indian tax ID. Remove before sharing."),
("IP",r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|[a-fA-F0-9:]*::[a-fA-F0-9:]+|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}","Valid IP syntax may reveal network details. Review context."),
("Credential",r#"(?i)(?:api[_-]?key|secret|password|passwd|token|session[_-]?id|authorization)["']?\s*[:=]\s*["']?(?:bearer\s+)?([^\s"',;}{]{6,})"#,"Sensitive assignment. Remove and rotate if previously shared."),
("Credential",r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bAKIA[A-Z0-9]{16}\b|(?:postgres(?:ql)?|mysql|mongodb)://[^\s]+:[^\s]+@[^\s]+","Key or database credential pattern. Remove and rotate if exposed."),
("Name",r"(?im)\b(?:full )?name\s*[:=]\s*([\pL .'-]{3,60})","Name label. Review identity disclosure."),
("Birth date",r"(?i)\b(?:dob|date of birth)\s*[:=]\s*([0-9./-]{8,10})","Labelled birth date candidate. Remove unless necessary."),
("Student ID",r"(?i)student[ _-]?id\s*[:=]\s*([\w-]{3,})","Student identifier label. Remove for anonymous review."),
("Employee ID",r"(?i)employee[ _-]?id\s*[:=]\s*([\w-]{3,})","Employee identifier label. Review internal disclosure."),
("Username",r"(?i)username\s*[:=]\s*([\w.-]{3,})","Account label. Remove if unnecessary.")
].into_iter().map(|(c,r,m)|Rule(c,Regex::new(r).unwrap(),m)).collect()
});
pub fn find(text: &str, area: Option<Rect>, confidence: &'static str) -> Vec<Finding> {
    let mut hits = Vec::new();
    for Rule(cat, re, reason) in RULES.iter() {
        for caps in re.captures_iter(text) {
            let m = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
            let v = m.as_str();
            if v == "[REDACTED]" {
                continue;
            }
            if *cat == "IP" && v.parse::<std::net::IpAddr>().is_err() {
                continue;
            }
            if *cat == "Credential"
                && ["example", "placeholder", "changeme", "your_"]
                    .iter()
                    .any(|x| v.to_lowercase().starts_with(x))
            {
                continue;
            }
            hits.push(Finding {
                category: cat,
                severity: if *cat == "Credential" {
                    "critical"
                } else {
                    "medium"
                },
                confidence: if matches!(*cat, "Email" | "IP" | "Credential") {
                    confidence
                } else {
                    "low"
                },
                reason,
                masked: if *cat == "Email" {
                    "•••@•••"
                } else {
                    "••••••"
                }
                .into(),
                value: v.into(),
                area,
                member: None,
                start: m.start(),
            });
            if hits.len() >= 1001 {
                return hits;
            }
        }
    }
    hits.sort_by_key(|h| h.start);
    hits.dedup_by(|a, b| a.start == b.start && a.category == b.category);
    hits
}
