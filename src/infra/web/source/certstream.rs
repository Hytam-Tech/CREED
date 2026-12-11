use async_trait::async_trait;
use futures::StreamExt;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

use crate::domain::web::hunt::{RequestMeter, normalize_host, registrable_domain};
use crate::domain::web::ports::{HuntSource, SourceError};
use crate::domain::web::target::{Scheme, Target};

const CERTSTREAM_URL: &str = "wss://certstream.calidog.io/";
const READ_DEADLINE: Duration = Duration::from_secs(5);
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
const MAX_MESSAGES: usize = 2000;

/// Live certificate-transparency stream. Each connection is short-lived: connect,
/// collect up to `limit` registrable domains, close. There is no cursor — the
/// stream is live-only, so a reconnect simply continues from "now".
pub struct CertStreamSource {
    url: String,
    meter: Arc<RequestMeter>,
}

impl CertStreamSource {
    pub fn new(meter: Arc<RequestMeter>) -> Self {
        Self::with_url(CERTSTREAM_URL, meter)
    }

    pub fn with_url(url: impl Into<String>, meter: Arc<RequestMeter>) -> Self {
        Self {
            url: url.into(),
            meter,
        }
    }
}

#[async_trait]
impl HuntSource for CertStreamSource {
    fn name(&self) -> &'static str {
        "certstream"
    }

    async fn next_batch(&self, limit: usize) -> Result<Vec<Target>, SourceError> {
        let limit = limit.clamp(1, 500);
        self.meter.add(1);
        let (mut socket, _) = tokio::time::timeout(
            CONNECT_DEADLINE,
            tokio_tungstenite::connect_async(&self.url),
        )
        .await
        .map_err(|_| SourceError::Io("certstream connect timed out".to_string()))?
        .map_err(|error| SourceError::Io(format!("certstream connect: {}", error)))?;

        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        let deadline = tokio::time::Instant::now() + READ_DEADLINE;
        let mut messages = 0;

        while targets.len() < limit && messages < MAX_MESSAGES {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let text = match tokio::time::timeout(remaining, socket.next()).await {
                Err(_) => break,
                Ok(None) => break,
                Ok(Some(Err(error))) => {
                    return Err(SourceError::Io(format!("certstream read: {}", error)));
                }
                Ok(Some(Ok(Message::Text(text)))) => text.to_string(),
                Ok(Some(Ok(_))) => continue,
            };
            messages += 1;
            for host in extract_domains(&text) {
                let Some(host) = normalize_host(&host) else {
                    continue;
                };
                let domain = registrable_domain(&host);
                if seen.insert(domain.clone()) {
                    targets.push(Target::new(domain, Scheme::Https, None));
                }
                if targets.len() >= limit {
                    break;
                }
            }
        }

        let _ = tokio::time::timeout(Duration::from_secs(2), socket.close(None)).await;
        // A connected-but-silent stream (calidog goes quiet) is a failure, not an
        // empty result: report it so the per-source backoff stops re-dialing the
        // dead endpoint every cycle.
        if messages == 0 {
            return Err(SourceError::Io(
                "certstream idle: no frames received".to_string(),
            ));
        }
        Ok(targets)
    }
}

pub fn extract_domains(text: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    value
        .pointer("/data/leaf_cert/all_domains")
        .and_then(|domains| domains.as_array())
        .map(|domains| {
            domains
                .iter()
                .filter_map(|domain| domain.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_all_domains_from_a_frame() {
        let frame = r#"{
            "message_type": "certificate_update",
            "data": {"leaf_cert": {"all_domains": ["a.example.com", "b.example.com", "*.wild.example.org"]}}
        }"#;
        let domains = extract_domains(frame);
        assert_eq!(
            domains,
            vec!["a.example.com", "b.example.com", "*.wild.example.org"]
        );
    }

    #[test]
    fn ignores_non_certificate_frames() {
        assert!(extract_domains(r#"{"message_type":"heartbeat"}"#).is_empty());
        assert!(extract_domains("not json").is_empty());
    }

    #[test]
    fn collapses_subdomains_to_registrable_domain() {
        let mut seen = HashSet::new();
        let mut mapped = Vec::new();
        for host in ["a.example.com", "b.example.com", "c.other.org"] {
            let host = normalize_host(host).expect("host");
            let domain = registrable_domain(&host);
            if seen.insert(domain.clone()) {
                mapped.push(domain);
            }
        }
        assert_eq!(mapped, vec!["example.com", "other.org"]);
    }
}
