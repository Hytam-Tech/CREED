use async_trait::async_trait;
use std::net::IpAddr;

use crate::domain::web::ports::{ResolveError, ResolvedHost, Resolver};

use super::system::clean_txt;

const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";

/// DNS-over-HTTPS resolver over an injected HTTP client. Hunt uses this with a
/// Tor-backed client so name lookups do not leak off-circuit.
pub struct DohResolver {
    client: reqwest::Client,
}

impl DohResolver {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    async fn query(&self, name: &str, kind: &str) -> Result<Vec<String>, ResolveError> {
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

#[async_trait]
impl Resolver for DohResolver {
    async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ResolvedHost {
                host: host.to_string(),
                ip: Some(ip.to_string()),
                cname: None,
            });
        }

        let addresses = self.query(host, "A").await?;
        let ip = addresses
            .iter()
            .find(|address| address.parse::<std::net::Ipv4Addr>().is_ok())
            .or_else(|| addresses.first())
            .cloned()
            .ok_or_else(|| ResolveError::Lookup(format!("{}: no A record", host)))?;
        let cname = self
            .query(host, "CNAME")
            .await
            .ok()
            .and_then(|records| records.into_iter().next());

        Ok(ResolvedHost {
            host: host.to_string(),
            ip: Some(ip),
            cname,
        })
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(self
            .query(name, "TXT")
            .await?
            .into_iter()
            .map(|record| clean_txt(&record))
            .filter(|record| !record.is_empty())
            .collect())
    }

    async fn cname(&self, name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(self
            .query(name, "CNAME")
            .await?
            .into_iter()
            .map(|record| record.trim_end_matches('.').to_string())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn passes_through_ip_literals_without_network() {
        let resolver = DohResolver::new(reqwest::Client::new());
        let resolved = resolver.resolve("203.0.113.7").await.expect("resolve");
        assert_eq!(resolved.ip.as_deref(), Some("203.0.113.7"));
    }
}
