use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    pub fn from_port(port: u16) -> Self {
        if port == 80 || port == 8080 {
            Self::Http
        } else {
            Self::Https
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub scheme: Scheme,
}

impl Target {
    pub fn new(host: impl Into<String>, scheme: Scheme, port: Option<u16>) -> Self {
        let port = port.unwrap_or_else(|| scheme.default_port());
        Self {
            host: host.into(),
            port,
            scheme,
        }
    }

    pub fn authority(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn root_url(&self) -> String {
        format!("{}://{}/", self.scheme.as_str(), self.authority())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub hostname: String,
    pub ip: Option<String>,
    pub cname: Option<String>,
    pub waf: Option<String>,
    pub scheme: Scheme,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlRecord {
    pub hostname: String,
    pub url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body_hash: String,
    pub fetched_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_root_urls() {
        let target = Target::new("example.com", Scheme::Https, None);
        assert_eq!(target.root_url(), "https://example.com/");

        let target = Target::new("example.com", Scheme::Http, Some(8080));
        assert_eq!(target.root_url(), "http://example.com:8080/");
    }

    #[test]
    fn picks_scheme_from_port() {
        assert_eq!(Scheme::from_port(80), Scheme::Http);
        assert_eq!(Scheme::from_port(8080), Scheme::Http);
        assert_eq!(Scheme::from_port(8443), Scheme::Https);
    }
}
