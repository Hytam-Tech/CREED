//! Every probe asserts a provider-specific marker, so a random 200 or a login
//! page is never reported as an open store.

use std::time::Duration;

use crate::domain::web::checks::{CheckContext, CheckFinding, Exploit, Proof};
use crate::domain::web::finding::{Confidence, FindingKind, Severity};
use crate::domain::web::hunt::registrable_domain;
use crate::domain::web::ports::{FetchRequest, FetchResponse, HttpMethod, Transport};
use crate::domain::web::validation::{ValidationMethod, ValidationResult};

struct ServiceProbe {
    title: &'static str,
    scheme: &'static str,
    port: u16,
    path: &'static str,
    severity: Severity,
    markers: &'static [&'static str],
    detail: &'static str,
}

const SERVICE_PROBES: &[ServiceProbe] = &[
    ServiceProbe {
        title: "Elasticsearch cluster exposed",
        scheme: "http",
        port: 9200,
        path: "/",
        severity: Severity::Critical,
        markers: &["\"cluster_name\"", "\"version\""],
        detail: "elasticsearch",
    },
    ServiceProbe {
        title: "Docker daemon API exposed",
        scheme: "http",
        port: 2375,
        path: "/version",
        severity: Severity::Critical,
        markers: &["\"ApiVersion\"", "\"Version\""],
        detail: "docker",
    },
    ServiceProbe {
        title: "etcd API exposed",
        scheme: "http",
        port: 2379,
        path: "/version",
        severity: Severity::Critical,
        markers: &["\"etcdserver\"", "\"etcdcluster\""],
        detail: "etcd",
    },
    ServiceProbe {
        title: "Kubernetes API exposed",
        scheme: "https",
        port: 6443,
        path: "/version",
        severity: Severity::High,
        markers: &["\"gitVersion\"", "\"major\""],
        detail: "kubernetes",
    },
];

fn host_of(base_url: &str) -> Option<&str> {
    let rest = base_url.split_once("://").map(|(_, rest)| rest)?;
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    (!host.is_empty()).then_some(host)
}

pub async fn service_checks(
    context: &CheckContext<'_>,
    transport: &dyn Transport,
) -> Vec<CheckFinding> {
    let Some(host) = host_of(context.base_url).map(str::to_string) else {
        return Vec::new();
    };
    let mut findings = Vec::new();

    for probe in SERVICE_PROBES {
        let url = format!("{}://{}:{}{}", probe.scheme, host, probe.port, probe.path);
        let request = FetchRequest {
            method: HttpMethod::Get,
            body: None,
            url: url.clone(),
            timeout: context.timeout,
            max_body: context.max_body,
            headers: context.headers.to_vec(),
        };
        let Ok(response) = transport.fetch(&request).await else {
            continue;
        };
        if !is_positive(&response, probe.markers) {
            continue;
        }
        findings.push(
            CheckFinding {
                kind: FindingKind::Exposure,
                severity: probe.severity,
                confidence: Confidence::Confirmed,
                title: probe.title.to_string(),
                url: url.clone(),
                detail: serde_json::json!({
                    "check": "cloud",
                    "service": probe.detail,
                    "port": probe.port,
                }),
                validation: Some(ValidationResult::confirmed(
                    ValidationMethod::Structural,
                    "service banner returned its identifying document",
                )),
            }
            .with_exploit(
                Exploit::new(
                    "An internal infrastructure service API answers unauthenticated on the public network",
                    Proof::BodyContains {
                        marker: probe.markers[0].to_string(),
                    },
                )
                .curl(format!("curl -s '{url}'")),
            ),
        );
    }

    findings
}

fn is_positive(response: &FetchResponse, markers: &[&str]) -> bool {
    if response.status != 200 {
        return false;
    }
    let body = String::from_utf8_lossy(&response.body);
    markers.iter().all(|marker| body.contains(marker))
}

pub fn bucket_candidates(host: &str) -> Vec<String> {
    let host = host.trim().trim_start_matches("www.").to_string();
    let registrable = registrable_domain(&host);
    let label = registrable
        .split('.')
        .next()
        .unwrap_or(&registrable)
        .to_string();

    let mut names = vec![
        label.clone(),
        registrable.clone(),
        registrable.replace('.', "-"),
        host.clone(),
    ];
    for suffix in [
        "assets", "backup", "uploads", "media", "dev", "prod", "static",
    ] {
        if !label.is_empty() {
            names.push(format!("{label}-{suffix}"));
        }
    }
    names.retain(|name| !name.is_empty());
    names.sort();
    names.dedup();
    names.truncate(12);
    names
}

struct StoreProbe {
    provider: &'static str,
    title: &'static str,
    url: fn(&str) -> String,
    markers: &'static [&'static str],
}

const STORE_PROBES: &[StoreProbe] = &[
    StoreProbe {
        provider: "s3",
        title: "Public S3 bucket listing",
        url: |name| format!("https://{}.s3.amazonaws.com/?list-type=2&max-keys=5", name),
        markers: &["<ListBucketResult", "<Key>"],
    },
    StoreProbe {
        provider: "gcs",
        title: "Public GCS bucket listing",
        url: |name| {
            format!(
                "https://storage.googleapis.com/storage/v1/b/{}/o?maxResults=5",
                name
            )
        },
        markers: &["storage#objects", "\"items\""],
    },
    StoreProbe {
        provider: "azure",
        title: "Public Azure Blob listing",
        url: |name| format!("https://{}.blob.core.windows.net/?comp=list", name),
        markers: &["<EnumerationResults", "<Blob>"],
    },
];

pub async fn bucket_checks(
    transport: &dyn Transport,
    host: &str,
    timeout: Duration,
    max_body: usize,
) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    for name in bucket_candidates(host) {
        for probe in STORE_PROBES {
            let url = (probe.url)(&name);
            if let Some(finding) =
                probe_store(transport, &url, probe, &name, timeout, max_body).await
            {
                findings.push(finding);
            }
        }
        if let Some(finding) = probe_firebase(transport, &name, timeout, max_body).await {
            findings.push(finding);
        }
    }
    findings
}

async fn probe_store(
    transport: &dyn Transport,
    url: &str,
    probe: &StoreProbe,
    name: &str,
    timeout: Duration,
    max_body: usize,
) -> Option<CheckFinding> {
    let response = fetch(transport, url, timeout, max_body).await?;
    if !is_positive(&response, probe.markers) {
        return None;
    }
    Some(
        CheckFinding {
            kind: FindingKind::Exposure,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            title: format!("{}: {}", probe.title, name),
            url: url.to_string(),
            detail: serde_json::json!({
                "check": "cloud",
                "provider": probe.provider,
                "bucket": name,
            }),
            validation: Some(ValidationResult::confirmed(
                ValidationMethod::Structural,
                "provider listing document returned object keys",
            )),
        }
        .with_exploit(
            Exploit::new(
                "An object storage bucket allows unauthenticated listing, exposing stored files and backups",
                Proof::BodyContains {
                    marker: probe.markers[0].to_string(),
                },
            )
            .curl(format!("curl -s '{url}' | head")),
        ),
    )
}

/// Firebase Realtime Database: a readable root returns data, not an error. A
/// permission denial is a `{"error":...}` body and is not a finding.
async fn probe_firebase(
    transport: &dyn Transport,
    name: &str,
    timeout: Duration,
    max_body: usize,
) -> Option<CheckFinding> {
    let url = format!("https://{}.firebaseio.com/.json?shallow=true", name);
    let response = fetch(transport, &url, timeout, max_body).await?;
    if response.status != 200 {
        return None;
    }
    let body = String::from_utf8_lossy(&response.body);
    let body = body.trim();
    if body.is_empty() || body == "null" || body.contains("\"error\"") {
        return None;
    }
    Some(
        CheckFinding {
            kind: FindingKind::Exposure,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            title: format!("Public Firebase database: {}", name),
            url: url.clone(),
            detail: serde_json::json!({
                "check": "cloud",
                "provider": "firebase",
                "bucket": name,
            }),
            validation: Some(ValidationResult::confirmed(
                ValidationMethod::Structural,
                "unauthenticated read returned database keys",
            )),
        }
        .with_exploit(
            Exploit::new(
                "Firebase Realtime Database permits unauthenticated reads, exposing application records",
                Proof::JsonBody,
            )
            .curl(format!("curl -s '{url}' | head")),
        ),
    )
}

async fn fetch(
    transport: &dyn Transport,
    url: &str,
    timeout: Duration,
    max_body: usize,
) -> Option<FetchResponse> {
    let request = FetchRequest {
        method: HttpMethod::Get,
        body: None,
        url: url.to_string(),
        timeout,
        max_body,
        headers: Vec::new(),
    };
    transport.fetch(&request).await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_is_extracted_from_a_base_url() {
        assert_eq!(host_of("https://www.example.com/"), Some("www.example.com"));
        assert_eq!(host_of("http://example.com:8080/x"), Some("example.com"));
        assert_eq!(host_of("not-a-url"), None);
    }

    #[test]
    fn candidates_cover_label_and_domain() {
        let names = bucket_candidates("www.example.com");
        assert!(names.contains(&"example".to_string()));
        assert!(names.contains(&"example.com".to_string()));
        assert!(names.contains(&"example-com".to_string()));
    }

    #[test]
    fn candidates_are_bounded() {
        assert!(bucket_candidates("a.b.c.d.example.com").len() <= 12);
    }

    #[test]
    fn positive_requires_all_markers() {
        let ok = response(200, br#"{"cluster_name":"x","version":{"number":"8"}}"#);
        assert!(is_positive(&ok, &["\"cluster_name\"", "\"version\""]));
        let missing = response(200, br#"{"cluster_name":"x"}"#);
        assert!(!is_positive(&missing, &["\"cluster_name\"", "\"version\""]));
        let wrong_status = response(403, b"");
        assert!(!is_positive(&wrong_status, &["\"cluster_name\""]));
    }

    fn response(status: u16, body: &[u8]) -> FetchResponse {
        FetchResponse {
            status,
            final_url: String::new(),
            headers: Vec::new(),
            body: body.to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        }
    }

    use crate::domain::web::ports::FetchError;
    use async_trait::async_trait;
    use std::collections::HashMap;

    struct Stub(HashMap<String, FetchResponse>);

    #[async_trait]
    impl Transport for Stub {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            self.0
                .get(&request.url)
                .cloned()
                .ok_or_else(|| FetchError::Network("missing".to_string()))
        }
    }

    #[tokio::test]
    async fn bucket_check_confirms_a_public_listing() {
        let mut map = HashMap::new();
        map.insert(
            "https://example.s3.amazonaws.com/?list-type=2&max-keys=5".to_string(),
            response(200, b"<ListBucketResult><Key>a</Key></ListBucketResult>"),
        );
        let stub = Stub(map);
        let findings = bucket_checks(&stub, "example.com", Duration::from_secs(1), 4096).await;
        assert!(
            findings
                .iter()
                .any(|finding| finding.title.contains("S3") && finding.url.contains("example.s3"))
        );
    }

    #[tokio::test]
    async fn denied_buckets_are_not_findings() {
        let stub = Stub(HashMap::new());
        let findings = bucket_checks(&stub, "example.com", Duration::from_secs(1), 4096).await;
        assert!(findings.is_empty());
    }

    #[tokio::test]
    async fn firebase_error_body_is_not_a_finding() {
        let mut map = HashMap::new();
        map.insert(
            "https://example.firebaseio.com/.json?shallow=true".to_string(),
            response(200, b"{\"error\":\"Permission denied\"}"),
        );
        let stub = Stub(map);
        let findings = bucket_checks(&stub, "example.com", Duration::from_secs(1), 4096).await;
        assert!(findings.is_empty());
    }
}
