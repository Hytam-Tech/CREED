//! Passive subdomain discovery: fan out to every configured provider for a seed
//! domain, dedupe, and bound the result. A provider that errors contributes its
//! message and nothing else — one dead feed never sinks a discovery run.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::domain::web::ports::HostDiscovery;

const MAX_HOSTS: usize = 5000;

#[derive(Debug, Default)]
pub struct DiscoverOutcome {
    pub hosts: Vec<String>,
    pub errors: Vec<String>,
}

pub async fn discover(sources: &[Arc<dyn HostDiscovery>], domain: &str) -> DiscoverOutcome {
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut errors = Vec::new();

    for source in sources {
        match source.discover(domain).await {
            Ok(found) => hosts.extend(found),
            Err(error) => errors.push(format!("{}: {}", source.name(), error)),
        }
    }

    let mut hosts: Vec<String> = hosts.into_iter().collect();
    if hosts.len() > MAX_HOSTS {
        hosts.truncate(MAX_HOSTS);
    }
    DiscoverOutcome { hosts, errors }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::ports::SourceError;
    use async_trait::async_trait;

    struct Fake {
        label: &'static str,
        hosts: Vec<&'static str>,
        error: bool,
    }

    #[async_trait]
    impl HostDiscovery for Fake {
        fn name(&self) -> &'static str {
            self.label
        }

        async fn discover(&self, _domain: &str) -> Result<Vec<String>, SourceError> {
            if self.error {
                return Err(SourceError::Io("boom".to_string()));
            }
            Ok(self.hosts.iter().map(|host| host.to_string()).collect())
        }
    }

    fn sources() -> Vec<Arc<dyn HostDiscovery>> {
        vec![
            Arc::new(Fake {
                label: "a",
                hosts: vec!["www.example.com", "api.example.com"],
                error: false,
            }),
            Arc::new(Fake {
                label: "b",
                hosts: vec!["api.example.com", "mail.example.com"],
                error: false,
            }),
            Arc::new(Fake {
                label: "c",
                hosts: vec![],
                error: true,
            }),
        ]
    }

    #[tokio::test]
    async fn dedupes_across_sources_and_collects_errors() {
        let outcome = discover(&sources(), "example.com").await;
        assert_eq!(
            outcome.hosts,
            vec![
                "api.example.com".to_string(),
                "mail.example.com".to_string(),
                "www.example.com".to_string(),
            ]
        );
        assert_eq!(outcome.errors.len(), 1);
        assert!(outcome.errors[0].starts_with("c:"));
    }
}
