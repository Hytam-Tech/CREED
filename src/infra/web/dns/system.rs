use async_trait::async_trait;
use std::net::IpAddr;

use crate::domain::web::ports::{ResolveError, ResolvedHost, Resolver};

const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// Resolves A/AAAA through the system stub resolver and TXT through Cloudflare
/// DNS-over-HTTPS. The DoH endpoint is reached directly, outside the scan
/// scope, because name resolution is metadata the target never sees.
pub struct SystemResolver {
    client: reqwest::Client,
}

impl SystemResolver {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent("creed-web/0.1")
            .build()
            .unwrap_or_default();
        Self { client }
    }

    async fn doh(&self, name: &str, kind: &str) -> Result<Vec<String>, ResolveError> {
        let response = self
            .client
            .get(DOH_ENDPOINT)
            .query(&[("name", name), ("type", kind)])
            .header("accept", "application/dns-json")
            .send()
            .await
            .map_err(|error| ResolveError::Lookup(format!("{} {}: {}", kind, name, error)))?;

        let body = response
            .text()
            .await
            .map_err(|error| ResolveError::Lookup(format!("{} {}: {}", kind, name, error)))?;
        let parsed: serde_json::Value = serde_json::from_str(&body)
            .map_err(|error| ResolveError::Lookup(format!("{} {}: {}", kind, name, error)))?;

        Ok(parsed
            .get("Answer")
            .and_then(|answer| answer.as_array())
            .map(|answers| {
                answers
                    .iter()
                    .filter_map(|record| record.get("data").and_then(|data| data.as_str()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ResolvedHost {
                host: host.to_string(),
                ip: Some(ip.to_string()),
                cname: None,
            });
        }

        let mut addrs = tokio::net::lookup_host((host, 443))
            .await
            .map_err(|error| ResolveError::Lookup(format!("{}: {}", host, error)))?;
        let ip = addrs
            .next()
            .ok_or_else(|| ResolveError::Lookup(format!("{}: no addresses", host)))?;

        let cname = self
            .doh(host, "CNAME")
            .await
            .ok()
            .and_then(|records| records.into_iter().next())
            .map(|record| record.trim_end_matches('.').to_string())
            .filter(|record| !record.is_empty());

        Ok(ResolvedHost {
            host: host.to_string(),
            ip: Some(ip.ip().to_string()),
            cname,
        })
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(self
            .doh(name, "TXT")
            .await?
            .into_iter()
            .map(|record| clean_txt(&record))
            .filter(|record| !record.is_empty())
            .collect())
    }

    async fn cname(&self, name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(self
            .doh(name, "CNAME")
            .await?
            .into_iter()
            .map(|record| record.trim_end_matches('.').to_string())
            .collect())
    }
}

pub(crate) fn clean_txt(data: &str) -> String {
    data.split('"')
        .filter(|part| !part.trim().is_empty())
        .collect::<Vec<_>>()
        .join("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_localhost_without_network() {
        let resolver = SystemResolver::new();
        let resolved = resolver.resolve("localhost").await.expect("resolve");
        assert!(resolved.ip.is_some());
    }

    #[tokio::test]
    async fn passes_through_ip_literals() {
        let resolver = SystemResolver::new();
        let resolved = resolver.resolve("127.0.0.1").await.expect("resolve");
        assert_eq!(resolved.ip.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn joins_split_txt_character_strings() {
        assert_eq!(clean_txt("\"v=spf1 -all\""), "v=spf1 -all");
        assert_eq!(clean_txt("\"v=DMARC1; p=none\""), "v=DMARC1; p=none");
        assert_eq!(clean_txt("plain"), "plain");
    }
}
