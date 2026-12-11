use serde::{Deserialize, Serialize};

use super::scope::Scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Client,
    Stealth,
    Hunt,
}

impl Profile {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "client" => Some(Self::Client),
            "stealth" => Some(Self::Stealth),
            "hunt" => Some(Self::Hunt),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Stealth => "stealth",
            Self::Hunt => "hunt",
        }
    }

    pub fn default_concurrency(self) -> usize {
        match self {
            Self::Client => 24,
            Self::Stealth => 8,
            Self::Hunt => 16,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub client: String,
    pub profile: Profile,
    pub scope: Scope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_profiles() {
        assert_eq!(Profile::parse("client"), Some(Profile::Client));
        assert_eq!(Profile::parse("hunt"), Some(Profile::Hunt));
        assert_eq!(Profile::parse("nope"), None);
    }
}
