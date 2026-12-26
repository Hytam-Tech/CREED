//! Passive subdomain discovery: fan out to every configured provider for a seed
//! domain, dedupe, and bound the result. A provider that errors contributes its
//! message and nothing else — one dead feed never sinks a discovery run.

use futures::StreamExt;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::domain::web::ports::{HostDiscovery, Resolver};

const MAX_HOSTS: usize = 5000;
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(20);

/// Resolve a random sibling label under `domain`; a non-empty address means
/// the base domain has wildcard DNS and brute-force discovery can invent hosts.
pub async fn wildcard_address(resolver: &dyn Resolver, domain: &str) -> Option<String> {
    let domain = domain
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.');
    if domain.is_empty() {
        return None;
    }
    let probe = format!("{:08x}.{}", rand::random::<u32>(), domain);
    match resolver.resolve(&probe).await {
        Ok(resolved) => resolved.ip,
        Err(_) => None,
    }
}

#[derive(Debug, Default)]
pub struct DiscoverOutcome {
    pub hosts: Vec<String>,
    pub errors: Vec<String>,
}

pub async fn discover(sources: &[Arc<dyn HostDiscovery>], domain: &str) -> DiscoverOutcome {
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut errors = Vec::new();

    let results: Vec<(&'static str, Result<Vec<String>, String>)> = futures::stream::iter(sources)
        .map(|source| {
            let source = Arc::clone(source);
            let domain = domain.to_string();
            async move {
                let name = source.name();
                match tokio::time::timeout(DISCOVER_TIMEOUT, source.discover(&domain)).await {
                    Ok(Ok(found)) => (name, Ok(found)),
                    Ok(Err(error)) => (name, Err(error.to_string())),
                    Err(_) => (name, Err("timed out".to_string())),
                }
            }
        })
        .buffer_unordered(sources.len().max(1))
        .collect()
        .await;

    for (name, outcome) in results {
        match outcome {
            Ok(found) => hosts.extend(found),
            Err(error) => errors.push(format!("{name}: {error}")),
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

    struct WildcardResolver;

    #[async_trait]
    impl Resolver for WildcardResolver {
        async fn resolve(
            &self,
            host: &str,
        ) -> Result<crate::domain::web::ports::ResolvedHost, crate::domain::web::ports::ResolveError>
        {
            Ok(crate::domain::web::ports::ResolvedHost {
                host: host.to_string(),
                ip: Some("203.0.113.9".to_string()),
                cname: None,
            })
        }

        async fn txt(
            &self,
            _name: &str,
        ) -> Result<Vec<String>, crate::domain::web::ports::ResolveError> {
            Ok(Vec::new())
        }

        async fn cname(
            &self,
            _name: &str,
        ) -> Result<Vec<String>, crate::domain::web::ports::ResolveError> {
            Ok(Vec::new())
        }
    }

    struct NoDnsResolver;

    #[async_trait]
    impl Resolver for NoDnsResolver {
        async fn resolve(
            &self,
            _host: &str,
        ) -> Result<crate::domain::web::ports::ResolvedHost, crate::domain::web::ports::ResolveError>
        {
            Err(crate::domain::web::ports::ResolveError::Lookup(
                "nxdomain".to_string(),
            ))
        }

        async fn txt(
            &self,
            _name: &str,
        ) -> Result<Vec<String>, crate::domain::web::ports::ResolveError> {
            Ok(Vec::new())
        }

        async fn cname(
            &self,
            _name: &str,
        ) -> Result<Vec<String>, crate::domain::web::ports::ResolveError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn detects_wildcard_dns_only_when_a_random_label_resolves() {
        assert_eq!(
            wildcard_address(&WildcardResolver, "example.com").await,
            Some("203.0.113.9".to_string())
        );
        assert!(
            wildcard_address(&NoDnsResolver, "example.com")
                .await
                .is_none()
        );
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
