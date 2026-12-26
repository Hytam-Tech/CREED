use crate::domain::web::finding::{Confidence, Finding, FindingKind, Severity, fingerprint};
use crate::domain::web::now_iso;
use crate::domain::web::ports::Resolver;
use crate::domain::web::validation::{ValidationMethod, ValidationResult};

pub async fn email_posture(
    resolver: &dyn Resolver,
    engagement_id: &str,
    host: &str,
) -> Vec<Finding> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }

    let domain = organizational_domain(host);
    let dmarc_name = format!("_dmarc.{}", domain);

    // A failed lookup must not be read as "record absent" — that would invent a
    // finding. Both lookups have to succeed before any verdict is issued.
    let (Ok(spf), Ok(dmarc)) = (resolver.txt(&domain).await, resolver.txt(&dmarc_name).await)
    else {
        return Vec::new();
    };

    // Only chase the CNAME when DMARC TXT is already known to be absent: a
    // wildcard `*.domain` CNAME swallows `_dmarc.domain`, so the record resolves
    // to a provider host and no policy is served.
    let dmarc_cname = if dmarc.iter().any(|record| record.starts_with("v=DMARC1")) {
        Vec::new()
    } else {
        resolver.cname(&dmarc_name).await.unwrap_or_default()
    };

    analyze(engagement_id, host, &domain, &spf, &dmarc, &dmarc_cname)
}

pub fn analyze(
    engagement_id: &str,
    host: &str,
    domain: &str,
    spf: &[String],
    dmarc: &[String],
    dmarc_cname: &[String],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let spf_records: Vec<&String> = spf.iter().filter(|r| r.starts_with("v=spf1")).collect();
    match spf_records.len() {
        0 => findings.push(finding(
            engagement_id,
            host,
            domain,
            Severity::Low,
            format!("No SPF record for {}", domain),
            serde_json::json!({"check": "email", "record": "spf", "issue": "missing"}),
        )),
        1 => {
            let record = spf_records[0].to_ascii_lowercase();
            if record.contains("+all") || record.ends_with("?all") {
                findings.push(finding(
                    engagement_id,
                    host,
                    domain,
                    Severity::Medium,
                    format!("SPF allows all senders for {}", domain),
                    serde_json::json!({
                        "check": "email",
                        "record": "spf",
                        "issue": "permissive",
                        "value": spf_records[0],
                    }),
                ));
            }
        }
        _ => findings.push(finding(
            engagement_id,
            host,
            domain,
            Severity::Medium,
            format!("Multiple SPF records for {}", domain),
            serde_json::json!({
                "check": "email",
                "record": "spf",
                "issue": "multiple",
                "count": spf_records.len(),
            }),
        )),
    }

    let dmarc_records: Vec<&String> = dmarc.iter().filter(|r| r.starts_with("v=DMARC1")).collect();
    match dmarc_records.len() {
        0 => match dmarc_cname.first() {
            Some(target) => findings.push(dmarc_cause(engagement_id, host, domain, target)),
            None => findings.push(finding(
                engagement_id,
                host,
                domain,
                Severity::Low,
                format!("No DMARC record for {}", domain),
                serde_json::json!({"check": "email", "record": "dmarc", "issue": "missing"}),
            )),
        },
        _ => {
            let record = dmarc_records[0].to_ascii_lowercase();
            if record.contains("p=none") {
                findings.push(finding(
                    engagement_id,
                    host,
                    domain,
                    Severity::Low,
                    format!("DMARC policy is monitor-only for {}", domain),
                    serde_json::json!({
                        "check": "email",
                        "record": "dmarc",
                        "issue": "p=none",
                        "value": dmarc_records[0],
                    }),
                ));
            }
        }
    }

    findings
}

/// Registrable domain guess. ponytail: last two labels, wrong for multi-label
/// public suffixes (co.uk, com.br); swap in a public suffix list when a client
/// actually operates such a domain.
pub fn organizational_domain(host: &str) -> String {
    crate::domain::web::hunt::registrable_domain(host)
}

fn finding(
    engagement_id: &str,
    host: &str,
    domain: &str,
    severity: Severity,
    title: String,
    detail: serde_json::Value,
) -> Finding {
    let now = now_iso();
    let url = format!("https://{}/", domain);
    let mut detail = detail;
    if let Some(object) = detail.as_object_mut() {
        object.insert("url".to_string(), serde_json::json!(url));
        object.insert("class".to_string(), serde_json::json!("note"));
        object.insert(
            "out_of_scope".to_string(),
            serde_json::json!("Email spoofing / DMARC / SPF"),
        );
    }
    Finding {
        engagement_id: engagement_id.to_string(),
        hostname: host.to_string(),
        url,
        kind: FindingKind::Misconfig,
        severity,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["email", &title]),
        title,
        detail,
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            "DNS TXT record",
        )),
        first_seen: now.clone(),
        last_seen: now,
    }
}

/// A wildcard CNAME swallows the DMARC record, so no policy is served. This is
/// the cause of the missing DMARC, not a mere absence — name it and re-checkable
/// via the `dns_txt_absent` proof.
fn dmarc_cause(engagement_id: &str, host: &str, domain: &str, cname: &str) -> Finding {
    let now = now_iso();
    let dmarc_name = format!("_dmarc.{}", domain);
    let url = format!("https://{}/", domain);
    let title = format!(
        "DMARC unenforceable: {} is a CNAME to {} with no TXT record",
        dmarc_name, cname
    );
    Finding {
        engagement_id: engagement_id.to_string(),
        hostname: host.to_string(),
        url: url.clone(),
        kind: FindingKind::Misconfig,
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["email", &title]),
        title,
        detail: serde_json::json!({
            "check": "email",
            "record": "dmarc",
            "issue": "cname_swallowed",
            "cname": cname,
            "url": url,
            "class": "note",
            "out_of_scope": "Email spoofing / DMARC / SPF",
        }),
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            "CNAME resolves, no DMARC TXT served",
        )),
        first_seen: now.clone(),
        last_seen: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn organizational_domain_strips_subdomains() {
        assert_eq!(organizational_domain("example.com"), "example.com");
        assert_eq!(organizational_domain("www.example.com"), "example.com");
        assert_eq!(
            organizational_domain("api.staging.example.com"),
            "example.com"
        );
        assert_eq!(organizational_domain("example.com."), "example.com");
        assert_eq!(organizational_domain("pajak.go.id"), "pajak.go.id");
        assert_eq!(organizational_domain("www.pajak.go.id"), "pajak.go.id");
        assert_eq!(organizational_domain("api.pajak.go.id"), "pajak.go.id");
    }

    #[test]
    fn missing_spf_and_dmarc_are_flagged() {
        let findings = analyze("eng", "example.com", "example.com", &[], &[], &[]);
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"No SPF record for example.com"));
        assert!(titles.contains(&"No DMARC record for example.com"));
    }

    #[test]
    fn dmarc_swallowed_by_cname_is_reported_as_the_cause() {
        let cname = strings(&["app.vercel-dns.com"]);
        let findings = analyze("eng", "example.com", "example.com", &[], &[], &cname);
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(
            &"DMARC unenforceable: _dmarc.example.com is a CNAME to app.vercel-dns.com with no TXT record"
        ));
        assert!(!titles.contains(&"No DMARC record for example.com"));
        let cause = findings
            .iter()
            .find(|f| f.detail["issue"] == "cname_swallowed")
            .expect("cause finding");
        assert_eq!(cause.severity, Severity::High);
        // The whole email-posture category is program-excluded: carried as a
        // note, no exploit, and labelled with the reason.
        assert_eq!(cause.detail["class"], "note");
        assert_eq!(cause.detail["out_of_scope"], "Email spoofing / DMARC / SPF");
        assert!(cause.detail.get("exploit").is_none());
    }

    #[test]
    fn permissive_spf_and_monitor_dmarc_are_flagged() {
        let spf = strings(&["v=spf1 include:_spf.google.com +all"]);
        let dmarc = strings(&["v=DMARC1; p=none; rua=mailto:d@example.com"]);
        let findings = analyze("eng", "example.com", "example.com", &spf, &dmarc, &[]);
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"SPF allows all senders for example.com"));
        assert!(titles.contains(&"DMARC policy is monitor-only for example.com"));
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn strict_policy_is_quiet() {
        let spf = strings(&["v=spf1 include:_spf.google.com -all"]);
        let dmarc = strings(&["v=DMARC1; p=reject; rua=mailto:d@example.com"]);
        let findings = analyze("eng", "example.com", "example.com", &spf, &dmarc, &[]);
        assert!(findings.is_empty());
    }

    #[test]
    fn duplicate_spf_records_are_flagged() {
        let spf = strings(&["v=spf1 -all", "v=spf1 include:example.com ~all"]);
        let dmarc = strings(&["v=DMARC1; p=reject"]);
        let findings = analyze("eng", "example.com", "example.com", &spf, &dmarc, &[]);
        assert!(
            findings
                .iter()
                .any(|f| f.title.contains("Multiple SPF records"))
        );
    }
}
