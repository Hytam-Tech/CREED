use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRule {
    Host(String),
    Subdomain(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    allow: Vec<ScopeRule>,
    deny: Vec<ScopeRule>,
    allow_all: bool,
}

impl Scope {
    /// An unrestricted scope: used by off-host probes (cloud object stores) whose
    /// hosts are not part of the engagement.
    pub fn allow_all() -> Self {
        Self {
            allow_all: true,
            ..Self::default()
        }
    }

    pub fn from_domain(domain: &str) -> Self {
        Self {
            allow: vec![ScopeRule::Subdomain(normalize(domain))],
            ..Self::default()
        }
    }

    pub fn from_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allow: Vec<ScopeRule> = Vec::new();
        for host in hosts {
            let rule = ScopeRule::Host(normalize(host.as_ref()));
            if !allow.contains(&rule) {
                allow.push(rule);
            }
        }
        Self {
            allow,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub fn with_deny(mut self, deny: impl IntoIterator<Item = ScopeRule>) -> Self {
        self.deny.extend(deny);
        self
    }

    pub fn permits(&self, host: &str) -> bool {
        let host = normalize(host);
        if host.is_empty() {
            return false;
        }
        if self.deny.iter().any(|rule| matches_rule(rule, &host)) {
            return false;
        }
        if self.allow_all {
            return true;
        }
        self.allow.iter().any(|rule| matches_rule(rule, &host))
    }
}

fn matches_rule(rule: &ScopeRule, host: &str) -> bool {
    match rule {
        ScopeRule::Host(expected) => host == expected,
        ScopeRule::Subdomain(base) => host == base || host.ends_with(&format!(".{}", base)),
    }
}

fn normalize(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomain_scope_matches_base_and_children_only() {
        let scope = Scope::from_domain("example.com");
        assert!(scope.permits("example.com"));
        assert!(scope.permits("www.example.com"));
        assert!(scope.permits("api.staging.example.com"));
        assert!(!scope.permits("evilexample.com"));
        assert!(!scope.permits("example.com.evil.com"));
    }

    #[test]
    fn inventory_scope_is_exact() {
        let scope = Scope::from_hosts(["www.example.com", "api.example.com"]);
        assert!(scope.permits("www.example.com"));
        assert!(scope.permits("api.example.com"));
        assert!(!scope.permits("staging.example.com"));
    }

    #[test]
    fn deny_overrides_allow() {
        let scope = Scope::from_domain("example.com")
            .with_deny([ScopeRule::Subdomain("staging.example.com".to_string())]);
        assert!(scope.permits("www.example.com"));
        assert!(!scope.permits("staging.example.com"));
    }

    #[test]
    fn allow_all_permits_anything() {
        assert!(Scope::allow_all().permits("example.org"));
    }
}
