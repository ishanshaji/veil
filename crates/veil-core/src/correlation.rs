use super::*;
use std::collections::BTreeMap;
#[derive(Serialize)]
pub struct Link {
    pub category: &'static str,
    pub evidence: BTreeMap<usize, Vec<usize>>,
}
#[derive(Deserialize)]
pub struct Policy {
    high: Vec<String>,
    advice: String,
}
pub fn policies() -> BTreeMap<String, Policy> {
    #[derive(Deserialize)]
    struct Resource {
        profiles: BTreeMap<String, Policy>,
    }
    serde_json::from_str::<Resource>(include_str!("../../../resources/policies.json"))
        .unwrap()
        .profiles
}
impl Session {
    pub fn prioritize(&mut self, id: &str) -> Result<()> {
        let p = policies().remove(id).ok_or(Error::UnknownPolicy)?;
        self.advice = p.advice;
        self.policy = id.to_string();
        for h in self.files.iter_mut().flat_map(|f| &mut f.findings) {
            h.severity = if h.category == "Credential" {
                "critical"
            } else if matches!(
                h.category,
                "Aadhaar" | "Payment card" | "PAN" | "Bank account" | "IBAN" | "GPS"
            ) || p.high.iter().any(|c| c == h.category)
            {
                "high"
            } else {
                "medium"
            };
        }
        Ok(())
    }
    pub fn correlate(&mut self) {
        let mut index = BTreeMap::new();
        for (i, f) in self.files.iter().enumerate() {
            for (j, h) in f.findings.iter().enumerate() {
                if h.confidence != "high" {
                    continue;
                }
                let Some(key) = h.identifier() else { continue };
                let link = index.entry((h.category, key)).or_insert_with(|| Link {
                    category: h.category,
                    evidence: BTreeMap::new(),
                });
                link.evidence.entry(i).or_default().push(j)
            }
        }
        self.links = index
            .into_values()
            .filter(|l| l.evidence.len() > 1)
            .collect();
        let mut parent: Vec<_> = (0..self.files.len()).collect();
        fn root(p: &mut [usize], mut n: usize) -> usize {
            while p[n] != n {
                p[n] = p[p[n]];
                n = p[n]
            }
            n
        }
        for link in &self.links {
            let mut ids = link.evidence.keys();
            let first = root(&mut parent, *ids.next().unwrap());
            for id in ids {
                let r = root(&mut parent, *id);
                parent[r] = first
            }
        }
        let mut groups = BTreeMap::new();
        for i in 0..parent.len() {
            groups
                .entry(root(&mut parent, i))
                .or_insert_with(Vec::new)
                .push(i)
        }
        self.groups = groups.into_values().filter(|g| g.len() > 1).collect();
    }
}

impl Finding {
    pub(crate) fn identifier(&self) -> Option<String> {
        Some(match self.category {
            "Email" => {
                let (user, domain) = self.value.split_once('@')?;
                format!("{}@{}", user, domain.to_lowercase())
            }
            "IP" => self.value.parse::<std::net::IpAddr>().ok()?.to_string(),
            "Credential" => self.value.clone(),
            "Aadhaar" | "Payment card" | "IBAN" => {
                self.value.replace([' ', '-'], "").to_ascii_uppercase()
            }
            "PAN" => self.value.to_ascii_uppercase(),
            _ => return None,
        })
    }
}
