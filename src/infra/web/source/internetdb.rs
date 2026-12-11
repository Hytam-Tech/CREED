use async_trait::async_trait;
use std::sync::Arc;

use crate::domain::web::hunt::{RequestMeter, is_public_ipv4, normalize_host};
use crate::domain::web::ports::{HuntSource, SourceError};
use crate::domain::web::target::{Scheme, Target};

use super::client;

pub struct InternetDbSource {
    client: reqwest::Client,
    meter: Arc<RequestMeter>,
}

impl InternetDbSource {
    pub fn new(meter: Arc<RequestMeter>) -> Self {
        Self {
            client: client(),
            meter,
        }
    }
}

#[async_trait]
impl HuntSource for InternetDbSource {
    fn name(&self) -> &'static str {
        "internetdb"
    }

    async fn next_batch(&self, limit: usize) -> Result<Vec<Target>, SourceError> {
        let limit = limit.clamp(1, 200);
        let mut targets = Vec::new();
        let mut seen = std::collections::HashSet::new();
        // Random IPs are mostly empty; bound the probe count so one cycle stays
        // finite even when InternetDB keeps returning 404s.
        let budget = limit.saturating_mul(4).max(16);
        for _ in 0..budget {
            if targets.len() >= limit {
                break;
            }
            let ip = random_public_ipv4();
            self.meter.add(1);
            let url = format!("https://internetdb.shodan.io/{}", ip);
            let Ok(response) = self.client.get(&url).send().await else {
                continue;
            };
            if !response.status().is_success() {
                continue;
            }
            let Ok(body) = response.bytes().await else {
                continue;
            };
            for host in hostnames_with_web_ports(&body) {
                let Some(host) = normalize_host(&host) else {
                    continue;
                };
                if seen.insert(host.clone()) {
                    targets.push(Target::new(host, Scheme::Https, None));
                }
                if targets.len() >= limit {
                    break;
                }
            }
        }
        Ok(targets)
    }
}

fn random_public_ipv4() -> std::net::Ipv4Addr {
    loop {
        let ip = std::net::Ipv4Addr::new(
            rand::random::<u8>(),
            rand::random::<u8>(),
            rand::random::<u8>(),
            rand::random::<u8>(),
        );
        if is_public_ipv4(ip) {
            return ip;
        }
    }
}

pub fn hostnames_with_web_ports(body: &[u8]) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let has_web = value
        .get("ports")
        .and_then(|ports| ports.as_array())
        .map(|ports| {
            ports
                .iter()
                .filter_map(|port| port.as_u64())
                .any(|port| port == 80 || port == 443)
        })
        .unwrap_or(false);
    if !has_web {
        return Vec::new();
    }
    value
        .get("hostnames")
        .and_then(|hostnames| hostnames.as_array())
        .map(|hostnames| {
            hostnames
                .iter()
                .filter_map(|host| host.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_hostnames_only_for_web_ips() {
        let web = br#"{"hostnames":["a.example.com","b.example.com"],"ports":[22,80,443]}"#;
        assert_eq!(hostnames_with_web_ports(web).len(), 2);

        let no_web = br#"{"hostnames":["a.example.com"],"ports":[22,25]}"#;
        assert!(hostnames_with_web_ports(no_web).is_empty());

        assert!(hostnames_with_web_ports(b"not json").is_empty());
    }

    #[test]
    fn sampled_ips_are_public() {
        for _ in 0..50 {
            assert!(is_public_ipv4(random_public_ipv4()));
        }
    }
}
