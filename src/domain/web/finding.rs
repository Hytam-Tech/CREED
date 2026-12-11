use serde::{Deserialize, Serialize};

use super::validation::ValidationResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    Likely,
    Candidate,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Likely => "likely",
            Self::Candidate => "candidate",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "confirmed" => Some(Self::Confirmed),
            "likely" => Some(Self::Likely),
            "candidate" => Some(Self::Candidate),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Secret,
    Exposure,
    Misconfig,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Exposure => "exposure",
            Self::Misconfig => "misconfig",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "secret" => Some(Self::Secret),
            "exposure" => Some(Self::Exposure),
            "misconfig" => Some(Self::Misconfig),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingClass {
    Finding,
    Note,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub engagement_id: String,
    pub hostname: String,
    pub url: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub confidence: Confidence,
    pub fingerprint: String,
    pub title: String,
    pub detail: serde_json::Value,
    pub validation: Option<ValidationResult>,
    pub first_seen: String,
    pub last_seen: String,
}

impl Finding {
    pub fn class(&self) -> FindingClass {
        match self.detail.get("class").and_then(|value| value.as_str()) {
            Some("note") => FindingClass::Note,
            _ => FindingClass::Finding,
        }
    }

    /// Demote to an excluded note: kept visible, dropped from the finding
    /// counts, and tagged with the reason so the report explains why.
    pub fn demote_out_of_scope(&mut self, reason: &str) {
        if let Some(object) = self.detail.as_object_mut() {
            object.insert("class".to_string(), serde_json::json!("note"));
            object.insert("out_of_scope".to_string(), serde_json::json!(reason));
            object.remove("exploit");
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingInstance {
    pub fingerprint: String,
    pub url: String,
    pub last_seen: String,
}

pub fn fingerprint(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

pub fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}...{}", head, tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_stable_and_distinct() {
        let a = fingerprint(&["kind", "value"]);
        let b = fingerprint(&["kind", "value"]);
        let c = fingerprint(&["kind", "other"]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn masks_short_and_long_values() {
        assert_eq!(mask_secret("short"), "*****");
        assert_eq!(mask_secret("abcdefghijkl"), "abcd...ijkl");
    }

    fn sample_finding() -> Finding {
        Finding {
            engagement_id: "eng".to_string(),
            hostname: "h.example".to_string(),
            url: "https://h.example/".to_string(),
            kind: FindingKind::Misconfig,
            severity: Severity::Low,
            confidence: Confidence::Confirmed,
            fingerprint: "fp".to_string(),
            title: "t".to_string(),
            detail: serde_json::json!({}),
            validation: None,
            first_seen: "2026-12-10T00:00:00Z".to_string(),
            last_seen: "2026-12-10T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn class_defaults_to_finding_and_reads_note() {
        let mut finding = sample_finding();
        assert_eq!(finding.class(), FindingClass::Finding);
        finding.detail["class"] = serde_json::json!("note");
        assert_eq!(finding.class(), FindingClass::Note);
    }
}
