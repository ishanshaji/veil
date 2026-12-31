//! Resumable text detection over a sliding buffer.
//!
//! Rust `regex` has no streaming API, so each rule keeps its own resume
//! offset. A match is accepted only once every byte that could change it is
//! known, which makes a chunked scan equal to one whole-text scan with
//! `captures_iter`, including leftmost-first semantics.
use super::*;
use crate::detect::{classify, Rule};
use std::{cmp::Reverse, collections::BTreeMap};

/// Largest chunk read from a file at once.
pub const CHUNK: usize = 1 << 20;
/// Upper bound, in bytes, of any rule match. Every rule pattern uses bounded
/// repetition so the scanner only has to keep this many bytes.
pub const MAX_MATCH: usize = 32 * 1024;
/// Bytes kept before the earliest resume point, for `\b` and the
/// 48-byte classification prefix.
const CONTEXT: usize = 64;
/// One character of lookahead, for `\b` after a match.
const LOOKAHEAD: usize = 4;

/// Findings in position order, capped at `max_findings + 1`.
pub struct Findings {
    pub list: Vec<Finding>,
    /// More than `max_findings` findings were detected.
    pub truncated: bool,
}

type Key = (usize, Reverse<usize>, usize);

/// Keeps the first `max + 1` findings by `(start, longest value, category)`.
/// Categories are ordered by their first rule, and a collision keeps the
/// lower rule index, which matches a stable sort plus `dedup_by` over hits
/// collected in rule order.
struct Collector {
    max: usize,
    rank: Vec<usize>,
    map: BTreeMap<Key, (usize, Finding)>,
}
impl Collector {
    fn insert(&mut self, rule: usize, finding: Finding) {
        use std::collections::btree_map::Entry::*;
        let key = (finding.start, Reverse(finding.value.len()), self.rank[rule]);
        match self.map.entry(key) {
            Occupied(mut o) => {
                if rule < o.get().0 {
                    o.insert((rule, finding));
                }
            }
            Vacant(v) => {
                v.insert((rule, finding));
                if self.map.len() > self.max.saturating_add(1) {
                    self.map.pop_last();
                }
            }
        }
    }
}

pub struct TextScanner<'r> {
    rules: &'r [Rule],
    max_match: usize,
    /// Apply the file checks: NUL bytes and `%PDF-` / `PK\x03\x04` magic.
    strict: bool,
    /// Valid UTF-8 text starting at file offset `base`.
    buf: String,
    base: usize,
    /// Incomplete trailing UTF-8 sequence (at most 3 bytes).
    pending: Vec<u8>,
    /// File offset after the last non-whitespace character seen.
    known_end: usize,
    /// Per-rule file offset where the next search starts.
    resume: Vec<usize>,
    hits: Collector,
    /// First bytes of the input, for the magic checks.
    head: Vec<u8>,
    head_checked: bool,
    /// A NUL byte or PDF/ZIP magic was seen. Reported at `finish`, so an
    /// invalid UTF-8 sequence anywhere still wins, as in a whole-file check.
    mismatch: bool,
}

impl<'r> TextScanner<'r> {
    /// Scanner for file contents. `max_match` must bound every rule's match length.
    pub fn new(rules: &'r [Rule], max_match: usize, max_findings: usize) -> Self {
        let rank = rules
            .iter()
            .map(|r| rules.iter().position(|q| q.category == r.category).unwrap())
            .collect();
        Self {
            rules,
            max_match,
            strict: true,
            buf: String::new(),
            base: 0,
            pending: Vec::new(),
            known_end: 0,
            resume: vec![0; rules.len()],
            hits: Collector {
                max: max_findings,
                rank,
                map: BTreeMap::new(),
            },
            head: Vec::new(),
            head_checked: false,
            mismatch: false,
        }
    }
    /// Scanner for text that is not a file of its own (OCR, PDF text, archive members).
    pub(crate) fn lenient(rules: &'r [Rule], max_match: usize, max_findings: usize) -> Self {
        Self {
            strict: false,
            ..Self::new(rules, max_match, max_findings)
        }
    }

    fn check_head(&mut self) {
        self.head_checked = true;
        if self.head.starts_with(b"%PDF-") || self.head.starts_with(b"PK\x03\x04") {
            self.mismatch = true;
        }
    }

    /// Feeds the next bytes of the input.
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if self.strict {
            if self.head.len() < 5 {
                let n = (5 - self.head.len()).min(bytes.len());
                self.head.extend_from_slice(&bytes[..n]);
            }
            if !self.head_checked && self.head.len() >= 5 {
                self.check_head();
            }
            if bytes.contains(&0) {
                self.mismatch = true;
            }
        }
        let joined;
        let input = if self.pending.is_empty() {
            bytes
        } else {
            joined = [self.pending.as_slice(), bytes].concat();
            &joined
        };
        let (text, rest) = match std::str::from_utf8(input) {
            Ok(text) => (text, &[][..]),
            Err(e) if e.error_len().is_none() => {
                let (valid, rest) = input.split_at(e.valid_up_to());
                (std::str::from_utf8(valid).unwrap(), rest)
            }
            Err(_) => return Err(Error::NotUtf8),
        };
        let rest = rest.to_vec();
        if self.mismatch {
            // Findings are discarded; only keep validating UTF-8.
            self.buf.clear();
            self.pending = rest;
            return Ok(());
        }
        let at = self.base + self.buf.len();
        let trimmed = text.trim_end();
        if !trimmed.is_empty() {
            self.known_end = at + trimmed.len();
        }
        self.buf.push_str(text);
        self.pending = rest;
        self.search(false);
        self.trim();
        Ok(())
    }

    /// Ends the input and returns the findings in position order.
    pub fn finish(mut self) -> Result<Findings> {
        if !self.pending.is_empty() {
            return Err(Error::NotUtf8);
        }
        if self.strict && !self.head_checked {
            self.check_head();
        }
        if self.mismatch {
            return Err(Error::ExtensionMismatch);
        }
        self.search(true);
        let truncated = self.hits.map.len() > self.hits.max;
        Ok(Findings {
            list: self.hits.map.into_values().map(|(_, f)| f).collect(),
            truncated,
        })
    }

    /// Runs every rule from its resume point over the known text. Before the
    /// end of input, a match is accepted only when it starts at least
    /// `max_match + LOOKAHEAD` bytes before `known_end`.
    fn search(&mut self, last: bool) {
        let base = self.base;
        let hay = &self.buf[..self.known_end - base];
        let limit = self.known_end.saturating_sub(self.max_match + LOOKAHEAD);
        // No match can start before `limit` without being found and accepted
        // now, so the next round may start there. Round down to a character.
        let floor = base + hay.floor_char_boundary(limit.saturating_sub(base));
        for (r, rule) in self.rules.iter().enumerate() {
            let mut at = self.resume[r] - base;
            while at <= hay.len() {
                let Some(hit) = rule.find_at(hay, at) else {
                    break;
                };
                let whole = hit.whole;
                if !last && base + whole.start + self.max_match + LOOKAHEAD > self.known_end {
                    break;
                }
                at = if whole.is_empty() {
                    match hay[whole.end..].chars().next() {
                        Some(c) => whole.end + c.len_utf8(),
                        None => hay.len() + 1,
                    }
                } else {
                    whole.end
                };
                let m = hit.value;
                let v = &hay[m.clone()];
                let prefix =
                    &self.buf[self.buf.ceil_char_boundary(m.start.saturating_sub(48))..m.start];
                let (cat, reason) = (rule.category, rule.reason);
                let Some(confidence) = classify(cat, v, prefix) else {
                    continue;
                };
                self.hits.insert(
                    r,
                    Finding {
                        category: cat,
                        severity: "medium",
                        confidence,
                        reason,
                        masked: if cat == "Email" {
                            "•••@•••"
                        } else {
                            "••••••"
                        }
                        .into(),
                        value: v.into(),
                        area: None,
                        member: None,
                        start: base + m.start,
                    },
                );
            }
            self.resume[r] = (base + at.min(hay.len())).max(floor);
        }
    }

    /// Drops text before the earliest resume point, keeping `CONTEXT` bytes.
    fn trim(&mut self) {
        let earliest = self.resume.iter().copied().min().unwrap_or(self.known_end);
        let keep = earliest.saturating_sub(CONTEXT);
        if keep > self.base {
            let cut = self.buf.floor_char_boundary(keep - self.base);
            self.buf.drain(..cut);
            self.base += cut;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Row = (usize, &'static str, &'static str, String);
    fn rows(list: &[Finding]) -> Vec<Row> {
        list.iter()
            .map(|f| (f.start, f.category, f.confidence, f.value.clone()))
            .collect()
    }
    fn scan(
        rules: &[Rule],
        max_match: usize,
        bytes: &[u8],
        chunk: usize,
    ) -> Result<(Vec<Row>, bool)> {
        let mut s = TextScanner::new(rules, max_match, 1000);
        for part in bytes.chunks(chunk.max(1)) {
            s.push(part)?;
        }
        if bytes.is_empty() {
            s.push(&[])?;
        }
        let f = s.finish()?;
        Ok((rows(&f.list), f.truncated))
    }
    /// The former whole-text implementation of `detect::find`, without a limit,
    /// using the reference patterns that the production rules are rewritten from.
    fn legacy(text: &str) -> Vec<Row> {
        let text = text.trim_end();
        let mut hits = Vec::new();
        for (rule, re) in crate::detect::rules()
            .iter()
            .zip(crate::detect::tests::reference())
        {
            let (cat, reason) = (rule.category, rule.reason);
            for caps in re.captures_iter(text) {
                let m = caps
                    .iter()
                    .skip(1)
                    .flatten()
                    .next()
                    .unwrap_or_else(|| caps.get(0).unwrap());
                let prefix =
                    &text[text.ceil_char_boundary(m.start().saturating_sub(48))..m.start()];
                if let Some(confidence) = classify(cat, m.as_str(), prefix) {
                    hits.push(Finding {
                        category: cat,
                        severity: "medium",
                        confidence,
                        reason,
                        masked: String::new(),
                        value: m.as_str().into(),
                        area: None,
                        member: None,
                        start: m.start(),
                    });
                }
            }
        }
        crate::detect::deduplicate(&mut hits);
        rows(&hits)
    }
    fn small_rules() -> Vec<Rule> {
        vec![
            Rule::new(
                "Email",
                r"(?i)[a-z0-9.]{1,16}@[a-z0-9.]{1,16}\.[a-z]{2,8}",
                "e",
            ),
            Rule::new("Username", r"(?i)user\s{0,4}[:=]\s{0,4}([\w.-]{3,16})", "u"),
            Rule::new(
                "Username",
                r"(?i)login\s{0,4}[:=]\s{0,4}([\w.-]{3,16})",
                "u",
            ),
            Rule::new("Address", r"(?i)\baddr:[ \t]{0,4}([^\r\n;]{2,20})", "a"),
        ]
    }
    const TEXTS: &[&str] = &[
        "",
        "user: alice\nmail a.b@example.org then é café x@y.io",
        "addr: 12 Main St   \t \n  ",
        "ünïcødé user=bob_1 login=bob_1 ünïcødé addr: Straße 5 ünïcødé",
        "x@y.io x@y.io x@y.io\u{00a0}\u{2003}",
        "password = hunter2secret\nemail jane@example.com 4111 1111 1111 1111\n\n",
    ];

    #[test]
    fn chunked_equals_single_push() {
        let small = small_rules();
        for text in TEXTS {
            let long = text.repeat(9);
            for t in [text.to_string(), long] {
                let whole =
                    scan(crate::detect::rules(), MAX_MATCH, t.as_bytes(), usize::MAX).unwrap();
                assert_eq!(whole.0, legacy(&t), "{t:?}");
                let whole_small = scan(&small, 64, t.as_bytes(), usize::MAX).unwrap();
                for chunk in 1..=7 {
                    assert_eq!(
                        scan(crate::detect::rules(), MAX_MATCH, t.as_bytes(), chunk).unwrap(),
                        whole,
                        "{t:?} {chunk}"
                    );
                    assert_eq!(
                        scan(&small, 64, t.as_bytes(), chunk).unwrap(),
                        whole_small,
                        "{t:?} {chunk}"
                    );
                }
            }
        }
    }

    #[test]
    fn long_text_with_production_rules() {
        let t: String = TEXTS
            .iter()
            .map(|t| format!("{t} ü "))
            .collect::<String>()
            .repeat(500);
        assert!(t.len() > 2 * MAX_MATCH);
        let whole = scan(crate::detect::rules(), MAX_MATCH, t.as_bytes(), usize::MAX).unwrap();
        assert_eq!(whole.0.len(), 1001);
        assert!(whole.1);
        assert_eq!(whole.0, legacy(&t)[..1001]);
        for chunk in [4093, 40_000] {
            assert_eq!(
                scan(crate::detect::rules(), MAX_MATCH, t.as_bytes(), chunk).unwrap(),
                whole
            );
        }
    }

    #[test]
    fn split_multibyte_and_errors() {
        let small = small_rules();
        let text = "é€😀 user: ünï x@y.io";
        let (rows, _) = scan(&small, 64, text.as_bytes(), 1).unwrap();
        assert_eq!(rows[0].3, "ünï");
        assert_eq!(&text[rows[0].0..rows[0].0 + rows[0].3.len()], "ünï");
        let err = |bytes: &[u8], chunk| scan(&small, 64, bytes, chunk).err();
        for chunk in [1, 2, 3, usize::MAX] {
            assert_eq!(err(b"ok \xff", chunk), Some(Error::NotUtf8));
            assert_eq!(err(b"ok \xe2\x82", chunk), Some(Error::NotUtf8));
            assert_eq!(err(b"ok \0 x", chunk), Some(Error::ExtensionMismatch));
            assert_eq!(err(b"%PDF-1.7", chunk), Some(Error::ExtensionMismatch));
            assert_eq!(err(b"PK\x03\x04", chunk), Some(Error::ExtensionMismatch));
            assert_eq!(err(b"a\0 then \xff", chunk), Some(Error::NotUtf8));
        }
        assert!(err(b"PK\x03", 1).is_none());
    }

    #[test]
    fn trailing_whitespace_is_trimmed() {
        let small = small_rules();
        let text = "addr: 12 Main St   \t  ";
        for chunk in 1..=7 {
            let (rows, _) = scan(&small, 64, text.as_bytes(), chunk).unwrap();
            assert_eq!(rows[0].3, "12 Main St");
        }
        let text = "addr: 12 Main St   x";
        let (rows, _) = scan(&small, 64, text.as_bytes(), 1).unwrap();
        assert_eq!(rows[0].3, "12 Main St   x");
    }

    #[test]
    fn collector_keeps_first_findings_by_position() {
        let small = small_rules();
        let text = "a@b.io c@d.io e@f.io g@h.io";
        let mut s = TextScanner::new(&small, 64, 2);
        for part in text.as_bytes().chunks(3) {
            s.push(part).unwrap();
        }
        let f = s.finish().unwrap();
        assert!(f.truncated);
        assert_eq!(
            rows(&f.list).iter().map(|r| r.0).collect::<Vec<_>>(),
            [0, 7, 14]
        );
    }
}
