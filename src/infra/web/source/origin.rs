//! Passive origin/subdomain discovery for a client engagement. Each adapter
//! queries one free feed for hostnames under a seed domain; the usecase layer
//! fans them out, dedupes, and bounds the result. Parsers are pure so they carry
//! their own fixtures.

use std::collections::HashSet;

use async_trait::async_trait;

use crate::domain::web::hunt::normalize_host;
use crate::domain::web::ports::{HostDiscovery, SourceError};

use super::{client, urlscan};

fn under_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{}", domain))
}

pub fn extract_hosts(text: &str, domain: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let tokens = text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '*')
    });
    for token in tokens {
        let token = token.trim_matches(|c: char| c == '*' || c == '.' || c == '-');
        if token.is_empty() {
            continue;
        }
        if let Some(host) = normalize_host(token)
            && under_domain(&host, domain)
            && seen.insert(host.clone())
        {
            out.push(host);
        }
    }
    out
}

pub fn parse_crtsh(body: &[u8], domain: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(entries) = value.as_array() else {
        return Vec::new();
    };
    let mut text = String::new();
    for entry in entries {
        for key in ["name_value", "common_name"] {
            if let Some(value) = entry.get(key).and_then(|value| value.as_str()) {
                text.push_str(value);
                text.push('\n');
            }
        }
    }
    extract_hosts(&text, domain)
}

pub fn parse_otx(body: &[u8], domain: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(list) = value.get("passive_dns").and_then(|value| value.as_array()) else {
        return Vec::new();
    };
    let mut text = String::new();
    for entry in list {
        if let Some(host) = entry.get("hostname").and_then(|value| value.as_str()) {
            text.push_str(host);
            text.push('\n');
        }
    }
    extract_hosts(&text, domain)
}

pub fn parse_hackertarget(body: &[u8], domain: &str) -> Vec<String> {
    extract_hosts(&String::from_utf8_lossy(body), domain)
}

pub fn parse_rapiddns(body: &[u8], domain: &str) -> Vec<String> {
    extract_hosts(&String::from_utf8_lossy(body), domain)
}

pub fn parse_urlscan(body: &[u8], domain: &str) -> Vec<String> {
    let mut text = String::new();
    for target in urlscan::parse_results(body) {
        text.push_str(&target.host);
        text.push('\n');
    }
    extract_hosts(&text, domain)
}

async fn get_bytes(
    label: &str,
    client: &reqwest::Client,
    url: &str,
) -> Result<Vec<u8>, SourceError> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| SourceError::Io(format!("{} request: {}", label, error)))?;
    if !response.status().is_success() {
        return Err(SourceError::Io(format!(
            "{} status {}",
            label,
            response.status()
        )));
    }
    Ok(response
        .bytes()
        .await
        .map_err(|error| SourceError::Io(format!("{} body: {}", label, error)))?
        .to_vec())
}

pub struct CrtShDiscovery {
    client: reqwest::Client,
}

impl CrtShDiscovery {
    pub fn new() -> Self {
        Self { client: client() }
    }
}

impl Default for CrtShDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl HostDiscovery for CrtShDiscovery {
    fn name(&self) -> &'static str {
        "crt.sh"
    }

    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError> {
        let raw = format!("%.{}", domain);
        let query = urlencoding::encode(&raw);
        let url = format!("https://crt.sh/?q={}&output=json", query);
        let body = get_bytes(self.name(), &self.client, &url).await?;
        Ok(parse_crtsh(&body, domain))
    }
}

pub struct OtxDiscovery {
    client: reqwest::Client,
}

impl OtxDiscovery {
    pub fn new() -> Self {
        Self { client: client() }
    }
}

impl Default for OtxDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl HostDiscovery for OtxDiscovery {
    fn name(&self) -> &'static str {
        "otx"
    }

    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError> {
        let url = format!(
            "https://otx.alienvault.com/api/v1/indicators/domain/{}/passive_dns",
            domain
        );
        let body = get_bytes(self.name(), &self.client, &url).await?;
        Ok(parse_otx(&body, domain))
    }
}

pub struct RapidDnsDiscovery {
    client: reqwest::Client,
}

impl RapidDnsDiscovery {
    pub fn new() -> Self {
        Self { client: client() }
    }
}

impl Default for RapidDnsDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl HostDiscovery for RapidDnsDiscovery {
    fn name(&self) -> &'static str {
        "rapiddns"
    }

    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError> {
        let url = format!("https://rapiddns.io/subdomain/{}?full=1", domain);
        let body = get_bytes(self.name(), &self.client, &url).await?;
        Ok(parse_rapiddns(&body, domain))
    }
}

pub struct HackerTargetDiscovery {
    client: reqwest::Client,
}

impl HackerTargetDiscovery {
    pub fn new() -> Self {
        Self { client: client() }
    }
}

impl Default for HackerTargetDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl HostDiscovery for HackerTargetDiscovery {
    fn name(&self) -> &'static str {
        "hackertarget"
    }

    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError> {
        let url = format!("https://api.hackertarget.com/hostsearch/?q={}", domain);
        let body = get_bytes(self.name(), &self.client, &url).await?;
        Ok(parse_hackertarget(&body, domain))
    }
}

pub struct UrlScanDiscovery {
    client: reqwest::Client,
}

impl UrlScanDiscovery {
    pub fn new() -> Self {
        Self { client: client() }
    }
}

impl Default for UrlScanDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl HostDiscovery for UrlScanDiscovery {
    fn name(&self) -> &'static str {
        "urlscan"
    }

    async fn discover(&self, domain: &str) -> Result<Vec<String>, SourceError> {
        let raw = format!("domain:{}", domain);
        let query = urlencoding::encode(&raw);
        let url = format!("https://urlscan.io/api/v1/search/?q={}&size=100", query);
        let body = get_bytes(self.name(), &self.client, &url).await?;
        Ok(parse_urlscan(&body, domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crtsh_collects_names_and_common_names() {
        let body = br#"[
            {"name_value": "www.example.com\napi.example.com", "common_name": "example.com"},
            {"name_value": "*.staging.example.com", "common_name": "staging.example.com"},
            {"name_value": "not-this-domain.org"}
        ]"#;
        let hosts = parse_crtsh(body, "example.com");
        assert!(hosts.contains(&"www.example.com".to_string()));
        assert!(hosts.contains(&"api.example.com".to_string()));
        assert!(hosts.contains(&"example.com".to_string()));
        assert!(hosts.contains(&"staging.example.com".to_string()));
        assert!(!hosts.iter().any(|h| h.contains("not-this-domain")));
    }

    #[test]
    fn otx_reads_passive_dns_hostnames() {
        let body = br#"{"passive_dns": [{"hostname": "mail.example.com"}, {"hostname": "cdn.other.net"}]}"#;
        assert_eq!(parse_otx(body, "example.com"), vec!["mail.example.com"]);
    }

    #[test]
    fn hackertarget_parses_csv() {
        let body = b"a.example.com,1.2.3.4\nb.example.com,5.6.7.8\nevil.org,9.9.9.9\n";
        let hosts = parse_hackertarget(body, "example.com");
        assert_eq!(hosts, vec!["a.example.com", "b.example.com"]);
    }

    #[test]
    fn rapiddns_pulls_hosts_from_html() {
        let body = br#"<table><tr><td><a href="/subdomain/x">x.example.com</a></td></tr>
            <tr><td>y.example.com</td></tr></table><script>var z = "example.com";</script>"#;
        let hosts = parse_rapiddns(body, "example.com");
        assert!(hosts.contains(&"x.example.com".to_string()));
        assert!(hosts.contains(&"y.example.com".to_string()));
    }

    #[test]
    fn urlscan_filters_to_the_domain() {
        let body = br#"{"results": [
            {"page": {"url": "https://app.example.com/login"}},
            {"page": {"url": "https://other.net/x"}}
        ]}"#;
        assert_eq!(parse_urlscan(body, "example.com"), vec!["app.example.com"]);
    }

    #[test]
    fn extract_hosts_is_case_insensitive_and_deduped() {
        let hosts = extract_hosts("WWW.Example.com www.example.com 1.2.3.4", "example.com");
        assert_eq!(hosts, vec!["www.example.com"]);
    }

    #[test]
    fn garbage_bodies_yield_nothing() {
        assert!(parse_crtsh(b"not json", "example.com").is_empty());
        assert!(parse_otx(b"{}", "example.com").is_empty());
    }
}
