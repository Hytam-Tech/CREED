use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
pub struct RequestMeter {
    count: AtomicUsize,
}

impl RequestMeter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, n: usize) {
        self.count.fetch_add(n, Ordering::Relaxed);
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}

/// Two-label public suffixes that would otherwise collapse a registrable domain
/// to a shared suffix (e.g. `co.uk`). Not the full PSL; covers the common cases
/// hunt dedupe actually hits. Extend the table rather than pulling a PSL crate.
const TWO_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "com.au",
    "net.au", "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "or.jp",
    "co.kr", "or.kr", "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn", "com.tw",
    "org.tw", "com.sg", "com.mx", "com.ar", "com.tr", "com.ru", "co.in", "net.in", "org.in",
    "co.za", "com.ua", "co.id", "co.th", "com.ph", "com.vn", "co.il", "com.hk", "go.id", "ac.id",
    "or.id", "web.id", "my.id", "biz.id", "sch.id", "mil.id", "net.id", "desa.id",
];

pub fn normalize_host(input: &str) -> Option<String> {
    let mut host = input.trim();
    if let Some((_, rest)) = host.split_once("://") {
        host = rest;
    }
    let host = host.split('/').next().unwrap_or(host);
    let host = host.split('?').next().unwrap_or(host);
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    let host = host.trim_end_matches('.').trim().to_ascii_lowercase();

    if host.is_empty()
        || host.len() > 253
        || host.parse::<Ipv4Addr>().is_ok()
        || host.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return None;
    }
    let valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }) && host.contains('.');
    valid.then_some(host)
}

pub fn registrable_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let keep = if TWO_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        3
    } else {
        2
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 || o[0] >= 224 {
        return false;
    }
    if o[0] == 10 || o[0] == 127 {
        return false;
    }
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return false;
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false;
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_discovered_hosts() {
        assert_eq!(
            normalize_host("HTTPS://Api.Example.com:8443/x?y=1").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_host("user:pw@example.com./").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_host("1.2.3.4"), None);
        assert_eq!(normalize_host("::1"), None);
        assert_eq!(normalize_host("localhost"), None);
        assert_eq!(normalize_host("not a host"), None);
    }

    #[test]
    fn reduces_to_registrable_domain() {
        assert_eq!(registrable_domain("api.shop.example.com"), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("deep.sub.example.org"), "example.org");
    }

    #[test]
    fn rejects_non_public_ipv4() {
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.10",
            "198.51.100.9",
            "203.0.113.5",
            "224.0.0.1",
        ] {
            assert!(
                !is_public_ipv4(ip.parse().unwrap()),
                "{} should be private",
                ip
            );
        }
        for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            assert!(
                is_public_ipv4(ip.parse().unwrap()),
                "{} should be public",
                ip
            );
        }
    }
}
