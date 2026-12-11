use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationMethod {
    Structural,
    OfflineHmac,
    Replay,
    LiveApi,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationOutcome {
    Confirmed,
    Rejected,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub method: ValidationMethod,
    pub outcome: ValidationOutcome,
    pub detail: String,
}

impl ValidationResult {
    pub fn confirmed(method: ValidationMethod, detail: impl Into<String>) -> Self {
        Self {
            method,
            outcome: ValidationOutcome::Confirmed,
            detail: detail.into(),
        }
    }

    pub fn unverified(method: ValidationMethod, detail: impl Into<String>) -> Self {
        Self {
            method,
            outcome: ValidationOutcome::Unverified,
            detail: detail.into(),
        }
    }
}
