use async_trait::async_trait;
use std::sync::Arc;

use crate::domain::web::hunt::RequestMeter;
use crate::domain::web::ports::{HuntSource, SourceError};
use crate::domain::web::target::Target;

use super::{client, target_from_url};

/// Fixed risky-content queries. Each becomes its own source instance so source
/// health and quota are tracked per query.
pub const QUERIES: &[(&str, &str)] = &[
    ("urlscan-env", "filename:.env"),
    ("urlscan-indexof", "\"Index of /\""),
    ("urlscan-swagger", "filename:swagger.json"),
    ("urlscan-graphql", "filename:graphql"),
];

pub struct UrlScanSource {
    label: &'static str,
    query: &'static str,
    client: reqwest::Client,
    meter: Arc<RequestMeter>,
}

impl UrlScanSource {
    pub fn new(label: &'static str, query: &'static str, meter: Arc<RequestMeter>) -> Self {
        Self {
            label,
            query,
            client: client(),
            meter,
        }
    }
}

#[async_trait]
impl HuntSource for UrlScanSource {
    fn name(&self) -> &'static str {
        self.label
    }

    async fn next_batch(&self, limit: usize) -> Result<Vec<Target>, SourceError> {
        self.meter.add(1);
        let url = format!(
            "https://urlscan.io/api/v1/search/?q={}&size={}",
            urlencoding::encode(self.query),
            limit.clamp(1, 100)
        );
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|error| SourceError::Io(format!("urlscan request: {}", error)))?;
        if !response.status().is_success() {
            return Err(SourceError::Io(format!(
                "urlscan status {}",
                response.status()
            )));
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| SourceError::Io(format!("urlscan body: {}", error)))?;
        Ok(parse_results(&body))
    }
}

pub fn parse_results(body: &[u8]) -> Vec<Target> {
    let value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let Some(results) = value.get("results").and_then(|results| results.as_array()) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for result in results {
        let url = result
            .get("page")
            .and_then(|page| page.get("url"))
            .and_then(|url| url.as_str())
            .or_else(|| {
                result
                    .get("task")
                    .and_then(|task| task.get("url"))
                    .and_then(|url| url.as_str())
            });
        if let Some(target) = url.and_then(target_from_url)
            && seen.insert(target.host.clone())
        {
            targets.push(target);
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_dedupes_results() {
        let body = br#"{
            "results": [
                {"page": {"url": "https://a.example.com/.env"}},
                {"task": {"url": "http://a.example.com/x"}},
                {"page": {"url": "https://b.example.org/app.js"}}
            ]
        }"#;
        let targets = parse_results(body);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].host, "a.example.com");
        assert_eq!(targets[1].host, "b.example.org");
    }

    #[test]
    fn ignores_garbage() {
        assert!(parse_results(b"not json").is_empty());
        assert!(parse_results(br#"{"results": []}"#).is_empty());
    }
}
