use async_trait::async_trait;
use std::path::Path;

use crate::domain::web::ports::{SourceError, TargetSource};
use crate::domain::web::target::{Scheme, Target};

pub struct InventorySource {
    targets: Vec<Target>,
    warnings: Vec<String>,
}

impl InventorySource {
    pub fn from_file(path: &Path) -> Result<Self, SourceError> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| SourceError::Io(format!("{}: {}", path.display(), error)))?;
        Ok(Self::from_text(&text))
    }

    pub fn from_text(text: &str) -> Self {
        let mut targets = Vec::new();
        let mut warnings = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for (index, line) in text.lines().enumerate() {
            match parse_line(line) {
                Ok(Some(target)) => {
                    let key = (target.host.clone(), target.port, target.scheme);
                    if seen.insert(key) {
                        targets.push(target);
                    }
                }
                Ok(None) => {}
                Err(reason) => warnings.push(format!("line {}: {}", index + 1, reason)),
            }
        }

        Self { targets, warnings }
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn targets_snapshot(&self) -> &[Target] {
        &self.targets
    }
}

#[async_trait]
impl TargetSource for InventorySource {
    async fn targets(&self) -> Result<Vec<Target>, SourceError> {
        if self.targets.is_empty() {
            return Err(SourceError::Empty);
        }
        Ok(self.targets.clone())
    }
}

pub struct StaticSource {
    target: Target,
}

impl StaticSource {
    pub fn new(target: Target) -> Self {
        Self { target }
    }
}

#[async_trait]
impl TargetSource for StaticSource {
    async fn targets(&self) -> Result<Vec<Target>, SourceError> {
        Ok(vec![self.target.clone()])
    }
}

fn parse_line(raw: &str) -> Result<Option<Target>, String> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }

    if line.contains("://") {
        let url = reqwest::Url::parse(line).map_err(|error| format!("invalid url: {}", error))?;
        let host = url
            .host_str()
            .ok_or_else(|| "url has no host".to_string())?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let scheme = match url.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => return Err(format!("unsupported scheme: {}", other)),
        };
        let port = url.port().unwrap_or_else(|| scheme.default_port());
        validate_host(&host)?;
        return Ok(Some(Target::new(host, scheme, Some(port))));
    }

    let (host, port) = split_host_port(line)?;
    validate_host(&host)?;
    let target = match port {
        Some(port) => Target::new(host.clone(), Scheme::from_port(port), Some(port)),
        None => Target::new(host, Scheme::Https, None),
    };
    Ok(Some(target))
}

fn split_host_port(line: &str) -> Result<(String, Option<u16>), String> {
    if let Some(rest) = line.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated ipv6 literal".to_string())?;
        let port = match tail.trim() {
            "" => None,
            other => Some(parse_port(other.trim_start_matches(':'))?),
        };
        return Ok((host.to_ascii_lowercase(), port));
    }

    let colons = line.matches(':').count();
    if colons == 0 {
        return Ok((line.trim_end_matches('.').to_ascii_lowercase(), None));
    }
    if colons == 1 {
        let (host, port) = line.split_once(':').expect("colon count checked");
        return Ok((
            host.trim_end_matches('.').to_ascii_lowercase(),
            Some(parse_port(port)?),
        ));
    }
    Ok((line.trim_end_matches('.').to_ascii_lowercase(), None))
}

fn parse_port(raw: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .map_err(|_| format!("invalid port: {}", raw))
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    if host.len() > 253 {
        return Err("host too long".to_string());
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let valid = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Err(format!("invalid host characters: {}", host));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("invalid host shape: {}", host));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_urls_ports_and_comments() {
        let source = InventorySource::from_text(
            "# inventory\nwww.example.com\napi.example.com:8443\nhttps://app.example.com/path\nhttp://legacy.example.com\n",
        );
        let targets = source.targets_snapshot();
        assert_eq!(targets.len(), 4);
        assert_eq!(targets[0].host, "www.example.com");
        assert_eq!(targets[0].scheme, Scheme::Https);
        assert_eq!(targets[1].port, 8443);
        assert_eq!(targets[1].scheme, Scheme::Https);
        assert_eq!(targets[2].host, "app.example.com");
        assert_eq!(targets[2].scheme, Scheme::Https);
        assert_eq!(targets[3].scheme, Scheme::Http);
        assert_eq!(targets[3].port, 80);
    }

    #[test]
    fn dedupes_identical_targets() {
        let source = InventorySource::from_text("example.com\nexample.com\nhttps://example.com/\n");
        assert_eq!(source.targets_snapshot().len(), 1);
    }

    #[test]
    fn records_invalid_lines_as_warnings() {
        let source =
            InventorySource::from_text("good.example.com\nnot a host\nftp://example.com\n");
        assert_eq!(source.targets_snapshot().len(), 1);
        assert_eq!(source.warnings().len(), 2);
    }

    #[test]
    fn parses_ipv6_with_port() {
        let (host, port) = split_host_port("[2001:db8::1]:8443").expect("parse");
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, Some(8443));
    }
}
