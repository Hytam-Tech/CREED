use std::collections::HashSet;
use std::io::Read;

use crate::domain::web::hunt::registrable_domain;
use crate::domain::web::ports::{SkipList, SourceError};

use super::client;

const TRANCO_URL: &str = "https://tranco-list.eu/download/daily/top-1m.csv.zip";
const MAX_ENTRIES: usize = 100_000;

/// Popular-domain skip list. Tranco's list is a set of well-known registrable
/// domains; a discovered host under any of them is skipped so a run does not
/// hammer shared infrastructure. Loaded once per process (the list changes daily,
/// not per request).
pub struct TrancoSkipList {
    domains: HashSet<String>,
}

impl TrancoSkipList {
    pub async fn load() -> Result<Self, SourceError> {
        let client = client();
        let response = client
            .get(TRANCO_URL)
            .send()
            .await
            .map_err(|error| SourceError::Io(format!("tranco request: {}", error)))?;
        if !response.status().is_success() {
            return Err(SourceError::Io(format!(
                "tranco status {}",
                response.status()
            )));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|error| SourceError::Io(format!("tranco body: {}", error)))?;
        Ok(Self {
            domains: parse_zip(&bytes)?,
        })
    }

    pub fn from_domains(domains: impl IntoIterator<Item = String>) -> Self {
        Self {
            domains: domains.into_iter().collect(),
        }
    }

    pub fn contains_domain(&self, host: &str) -> bool {
        self.domains.contains(&registrable_domain(host))
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }
}

impl SkipList for TrancoSkipList {
    fn contains(&self, host: &str) -> bool {
        self.contains_domain(host)
    }
}

fn parse_zip(bytes: &[u8]) -> Result<HashSet<String>, SourceError> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|error| SourceError::Io(format!("tranco zip: {}", error)))?;
    let mut file = archive
        .by_index(0)
        .map_err(|error| SourceError::Io(format!("tranco entry: {}", error)))?;
    let mut csv = String::new();
    file.read_to_string(&mut csv)
        .map_err(|error| SourceError::Io(format!("tranco read: {}", error)))?;
    Ok(parse_csv(&csv))
}

fn parse_csv(csv: &str) -> HashSet<String> {
    csv.lines()
        .take(MAX_ENTRIES)
        .filter_map(|line| line.split_once(',').map(|(_, domain)| domain.trim()))
        .filter(|domain| !domain.is_empty())
        .map(registrable_domain)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranked_csv() {
        let domains = parse_csv("1,google.com\n2,facebook.com\nbad line\n3,example.co.uk\n");
        assert!(domains.contains("google.com"));
        assert!(domains.contains("example.co.uk"));
        assert!(!domains.contains("bad line"));
    }

    #[test]
    fn contains_matches_subdomains_by_registrable_domain() {
        let list = TrancoSkipList::from_domains(["google.com".to_string()]);
        assert!(list.contains_domain("mail.google.com"));
        assert!(list.contains_domain("google.com"));
        assert!(!list.contains_domain("notgoogle.com"));
    }
}
