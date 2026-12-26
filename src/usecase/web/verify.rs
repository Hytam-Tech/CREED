//! Re-proves a stored finding against the live target. A proof is never trusted
//! from the original scan: it is re-derived here, so a finding that no longer
//! reproduces is reported stale or gone rather than carried forward.

use std::time::Duration;

use crate::domain::web::checks::{PathSignature, Proof};
use crate::domain::web::finding::Finding;
use crate::domain::web::ports::{FetchRequest, FetchResponse, HttpMethod, Resolver, Transport};

pub const VERIFY_ORIGIN: &str = "https://creed-verify.invalid";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Verified,
    Stale,
    Gone,
    Skipped,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Stale => "STALE",
            Self::Gone => "GONE",
            Self::Skipped => "SKIPPED",
        }
    }
}

pub struct Outcome {
    pub verdict: Verdict,
    pub reason: String,
}

impl Outcome {
    fn new(verdict: Verdict, reason: impl Into<String>) -> Self {
        Self {
            verdict,
            reason: reason.into(),
        }
    }
}

/// Wraps a transport so every request carries the operator's auth headers
/// (`--cookie` / `--bearer` / `--header`). A proof that sets a header itself —
/// the forged JWT, the second IDOR identity — keeps its own value; the decorator
/// only adds a header the request does not already set. This is what lets
/// `web verify` re-check a finding under the same session the scan used, instead
/// of a bare anonymous request that would report a false `GONE`.
pub struct AuthedTransport<'a> {
    inner: &'a dyn Transport,
    headers: Vec<(String, String)>,
}

impl<'a> AuthedTransport<'a> {
    pub fn new(inner: &'a dyn Transport, headers: Vec<(String, String)>) -> Self {
        Self { inner, headers }
    }
}

#[async_trait::async_trait]
impl Transport for AuthedTransport<'_> {
    async fn fetch(
        &self,
        request: &FetchRequest,
    ) -> Result<FetchResponse, crate::domain::web::ports::FetchError> {
        let mut request = request.clone();
        for (name, value) in &self.headers {
            if !request
                .headers
                .iter()
                .any(|(set, _)| set.eq_ignore_ascii_case(name))
            {
                request.headers.push((name.clone(), value.clone()));
            }
        }
        self.inner.fetch(&request).await
    }
}

pub async fn evaluate(
    finding: &Finding,
    transport: &dyn Transport,
    resolver: &dyn Resolver,
    timeout: Duration,
    max_body: usize,
    secondary: Option<&[(String, String)]>,
) -> Outcome {
    let Some(proof) = finding
        .detail
        .get("exploit")
        .and_then(|exploit| exploit.get("proof"))
        .and_then(|proof| serde_json::from_value::<Proof>(proof.clone()).ok())
    else {
        return Outcome::new(Verdict::Skipped, "no machine-checkable proof");
    };

    match proof {
        Proof::HeaderAbsent { header } => {
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) if header_value(&response.headers, &header).is_some() => {
                    Outcome::new(Verdict::Stale, format!("{} is now present", header))
                }
                Ok(_) => Outcome::new(Verdict::Verified, format!("{} still absent", header)),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::HeaderPresent { header, value } => {
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) => match header_value(&response.headers, &header) {
                    Some(current) if current == value => {
                        Outcome::new(Verdict::Verified, format!("{} still {}", header, value))
                    }
                    Some(_) => Outcome::new(Verdict::Stale, format!("{} value changed", header)),
                    None => Outcome::new(Verdict::Gone, format!("{} no longer present", header)),
                },
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::BodyContains { marker } => {
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) if body_text(&response).contains(&marker) => {
                    Outcome::new(Verdict::Verified, "marker still in body")
                }
                Ok(_) => Outcome::new(Verdict::Stale, "marker no longer in body"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::TimeDelay { seconds } => {
            let baseline_ms = if let Some(control_url) = finding
                .detail
                .get("control_url")
                .and_then(|value| value.as_str())
            {
                let control_body = finding
                    .detail
                    .get("control_body")
                    .and_then(|value| value.as_str())
                    .map(str::to_string);
                match request_with_body(
                    transport,
                    finding,
                    control_url,
                    control_body,
                    timeout,
                    max_body,
                    &[],
                )
                .await
                {
                    Ok(control) => control.elapsed_ms,
                    Err(error) => return Outcome::new(Verdict::Gone, error),
                }
            } else {
                0
            };
            let required_delta_ms = u128::from(seconds) * 1_000;
            let threshold_ms = if baseline_ms > 0 {
                baseline_ms + required_delta_ms.saturating_sub(500)
            } else {
                required_delta_ms
            };
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) if response.elapsed_ms >= threshold_ms => Outcome::new(
                    Verdict::Verified,
                    format!(
                        "still delayed {}ms (baseline {}ms)",
                        response.elapsed_ms, baseline_ms
                    ),
                ),
                Ok(response) => Outcome::new(
                    Verdict::Stale,
                    format!(
                        "no delay now ({}ms vs baseline {}ms)",
                        response.elapsed_ms, baseline_ms
                    ),
                ),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::JsonBody => match get(transport, finding, timeout, max_body, &[]).await {
            Ok(response) if json_body(&response) => {
                Outcome::new(Verdict::Verified, "still returns JSON")
            }
            Ok(_) => Outcome::new(Verdict::Stale, "no longer JSON"),
            Err(error) => Outcome::new(Verdict::Gone, error),
        },
        Proof::CookieMissingFlag { name, flag } => {
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) => match cookie_flag_state(&response, &name, &flag) {
                    Some(false) => {
                        Outcome::new(Verdict::Verified, format!("{name} still lacks {flag}"))
                    }
                    Some(true) => Outcome::new(Verdict::Stale, format!("{name} now has {flag}")),
                    None => Outcome::new(Verdict::Gone, format!("{name} no longer set")),
                },
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::CorsReflected => {
            let headers = [("Origin".to_string(), VERIFY_ORIGIN.to_string())];
            match get(transport, finding, timeout, max_body, &headers).await {
                Ok(response) => match cors_reflects(&response.headers) {
                    true => Outcome::new(Verdict::Verified, "origin still reflected"),
                    false => Outcome::new(Verdict::Stale, "origin no longer reflected"),
                },
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::RedirectTo { host } => match get(transport, finding, timeout, max_body, &[]).await {
            Ok(response) => {
                let landed = response
                    .out_of_scope_redirect
                    .as_deref()
                    .and_then(host_of)
                    .or_else(|| header_value(&response.headers, "location").and_then(host_of));
                match landed {
                    Some(found) if found == host => {
                        Outcome::new(Verdict::Verified, format!("still redirects to {}", host))
                    }
                    Some(found) => {
                        Outcome::new(Verdict::Stale, format!("now redirects to {}", found))
                    }
                    None => Outcome::new(Verdict::Gone, "no redirect observed"),
                }
            }
            Err(error) => Outcome::new(Verdict::Gone, error),
        },
        Proof::StatusIs { status } => match get(transport, finding, timeout, max_body, &[]).await {
            Ok(response) if response.status == status => {
                Outcome::new(Verdict::Verified, format!("status still {}", status))
            }
            Ok(response) => Outcome::new(
                Verdict::Stale,
                format!("status changed to {}", response.status),
            ),
            Err(error) => Outcome::new(Verdict::Gone, error),
        },
        Proof::PathSignature { signature } => {
            let Some(signature) = PathSignature::from_name(&signature) else {
                return Outcome::new(Verdict::Skipped, "unknown path signature");
            };
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response) if response.status != 200 => {
                    Outcome::new(Verdict::Gone, format!("status {}", response.status))
                }
                Ok(response) if signature.matches(&response) => {
                    Outcome::new(Verdict::Verified, "signature still matches")
                }
                Ok(_) => Outcome::new(Verdict::Stale, "body no longer matches signature"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::DnsTxtAbsent { name, prefix } => match resolver.txt(&name).await {
            Ok(records) if records.iter().any(|record| record.starts_with(&prefix)) => {
                Outcome::new(
                    Verdict::Stale,
                    format!("{} now has a {} record", name, prefix),
                )
            }
            Ok(_) => Outcome::new(
                Verdict::Verified,
                format!("{} still lacks {}", name, prefix),
            ),
            Err(error) => Outcome::new(Verdict::Gone, error.to_string()),
        },
        Proof::PortsOpen { ports } => {
            let host = finding
                .detail
                .get("host")
                .and_then(|value| value.as_str())
                .unwrap_or(&finding.hostname);
            let mut open = Vec::new();
            for port in &ports {
                if tcp_open(host, *port, timeout).await {
                    open.push(*port);
                }
            }
            if open.is_empty() {
                Outcome::new(
                    Verdict::Stale,
                    "no reported port still accepts a connection",
                )
            } else {
                Outcome::new(
                    Verdict::Verified,
                    format!("port {} still accepts a connection", open[0]),
                )
            }
        }
        Proof::EmailPosture { domain, title } => {
            let (Ok(spf), Ok(dmarc)) = (
                resolver.txt(&domain).await,
                resolver.txt(&format!("_dmarc.{}", domain)).await,
            ) else {
                return Outcome::new(Verdict::Gone, format!("DNS lookup failed for {}", domain));
            };
            let dmarc_name = format!("_dmarc.{}", domain);
            let dmarc_cname = if dmarc.iter().any(|record| record.starts_with("v=DMARC1")) {
                Vec::new()
            } else {
                resolver.cname(&dmarc_name).await.unwrap_or_default()
            };
            let findings = crate::usecase::web::email::analyze(
                &finding.engagement_id,
                &finding.hostname,
                &domain,
                &spf,
                &dmarc,
                &dmarc_cname,
            );
            if findings.iter().any(|found| found.title == title) {
                Outcome::new(Verdict::Verified, "email posture still weak")
            } else {
                Outcome::new(Verdict::Stale, "email posture changed")
            }
        }
        Proof::AuthBypass { marker } => {
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response)
                    if response.status == 200 && body_text(&response).contains(&marker) =>
                {
                    Outcome::new(
                        Verdict::Verified,
                        "private marker still served without a session",
                    )
                }
                Ok(_) => Outcome::new(Verdict::Stale, "private marker no longer exposed"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::CrossIdentity { marker } => {
            let Some(secondary) = secondary else {
                return Outcome::new(
                    Verdict::Skipped,
                    "needs the second identity (--cookie-b) at verify time",
                );
            };
            match get(transport, finding, timeout, max_body, secondary).await {
                Ok(response)
                    if response.status == 200 && body_text(&response).contains(&marker) =>
                {
                    Outcome::new(
                        Verdict::Verified,
                        "second identity still reads the private marker",
                    )
                }
                Ok(_) => Outcome::new(Verdict::Stale, "second identity no longer reads the marker"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::SsrfCanary { token } => {
            let probe = get(transport, finding, timeout, max_body, &[]).await;
            let control_url = finding
                .detail
                .get("control_url")
                .and_then(|value| value.as_str());
            match (probe, control_url) {
                (Ok(response), Some(control_url)) => {
                    let echoed = body_text(&response).contains(&token);
                    let control = request(transport, finding, control_url, timeout, max_body, &[])
                        .await
                        .map(|response| body_text(&response).contains(&token));
                    match control {
                        Ok(true) => Outcome::new(
                            Verdict::Stale,
                            "token echoed for a bare string too (reflection, not SSRF)",
                        ),
                        Ok(false) if echoed => {
                            Outcome::new(Verdict::Verified, "server still fetched the canary URL")
                        }
                        Ok(false) => Outcome::new(Verdict::Stale, "canary no longer echoed"),
                        Err(error) => Outcome::new(Verdict::Gone, error),
                    }
                }
                (Ok(_), None) => Outcome::new(Verdict::Skipped, "finding has no control URL"),
                (Err(error), _) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::JwtAlgNone { marker } => {
            let header = finding
                .detail
                .get("header")
                .and_then(|value| value.as_str())
                .unwrap_or("Cookie");
            let header_value = finding
                .detail
                .get("header_value")
                .and_then(|value| value.as_str());
            let Some(header_value) = header_value else {
                return Outcome::new(Verdict::Skipped, "finding has no forged token");
            };
            let headers = [(header.to_string(), header_value.to_string())];
            match get(transport, finding, timeout, max_body, &headers).await {
                Ok(response)
                    if response.status == 200 && body_text(&response).contains(&marker) =>
                {
                    Outcome::new(Verdict::Verified, "unsigned token still accepted")
                }
                Ok(response) if response.status == 200 => {
                    Outcome::new(Verdict::Stale, "accepted but no authenticated marker")
                }
                Ok(_) => Outcome::new(Verdict::Gone, "unsigned token rejected"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
        Proof::CertInvalid { reason } => match url_host_port(&finding.url) {
            Some((host, port)) => {
                match crate::usecase::web::tls::probe_problem(&host, port, timeout).await {
                    Some((_, current)) => Outcome::new(
                        Verdict::Verified,
                        format!("certificate still invalid: {}", current),
                    ),
                    None => Outcome::new(
                        Verdict::Gone,
                        format!("certificate now validates (was: {})", reason),
                    ),
                }
            }
            None => Outcome::new(Verdict::Skipped, "finding has no resolvable URL"),
        },
        Proof::Takeover { cname, marker } => {
            if let Ok(records) = resolver.cname(&finding.hostname).await
                && !records.is_empty()
            {
                let expected = cname.trim().trim_end_matches('.').to_ascii_lowercase();
                let still_delegated = records.iter().any(|record| {
                    record.trim().trim_end_matches('.').to_ascii_lowercase() == expected
                });
                if !still_delegated {
                    return Outcome::new(
                        Verdict::Stale,
                        format!("CNAME no longer points to {}", cname),
                    );
                }
            }
            match get(transport, finding, timeout, max_body, &[]).await {
                Ok(response)
                    if body_text(&response)
                        .to_ascii_lowercase()
                        .contains(&marker.to_ascii_lowercase()) =>
                {
                    Outcome::new(
                        Verdict::Verified,
                        format!("dangling marker '{}' still served for {}", marker, cname),
                    )
                }
                Ok(_) => Outcome::new(Verdict::Stale, "dangling provider marker no longer present"),
                Err(error) => Outcome::new(Verdict::Gone, error),
            }
        }
    }
}

fn url_host_port(url: &str) -> Option<(String, u16)> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default()?;
    Some((host, port))
}

async fn get(
    transport: &dyn Transport,
    finding: &Finding,
    timeout: Duration,
    max_body: usize,
    headers: &[(String, String)],
) -> Result<FetchResponse, String> {
    request(transport, finding, &finding.url, timeout, max_body, headers).await
}

async fn request(
    transport: &dyn Transport,
    finding: &Finding,
    url: &str,
    timeout: Duration,
    max_body: usize,
    headers: &[(String, String)],
) -> Result<FetchResponse, String> {
    let body = finding
        .detail
        .get("body")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    request_with_body(transport, finding, url, body, timeout, max_body, headers).await
}

async fn request_with_body(
    transport: &dyn Transport,
    finding: &Finding,
    url: &str,
    body: Option<String>,
    timeout: Duration,
    max_body: usize,
    headers: &[(String, String)],
) -> Result<FetchResponse, String> {
    let method = finding
        .detail
        .get("method")
        .and_then(|value| value.as_str())
        .and_then(HttpMethod::parse)
        .unwrap_or(HttpMethod::Get);
    let mut headers = headers.to_vec();
    if let Some(saved_headers) = finding.detail.get("headers").and_then(|v| v.as_array()) {
        for pair in saved_headers {
            if let (Some(name), Some(value)) = (
                pair.get(0).and_then(|v| v.as_str()),
                pair.get(1).and_then(|v| v.as_str()),
            ) && !headers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
            {
                headers.push((name.to_string(), value.to_string()));
            }
        }
    }
    if let Some(body) = &body
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        headers.push((
            "content-type".to_string(),
            crate::usecase::web::checks::infer_content_type(body).to_string(),
        ));
    }
    let fetch = FetchRequest {
        method,
        body,
        url: url.to_string(),
        timeout,
        max_body,
        headers,
    };
    transport
        .fetch(&fetch)
        .await
        .map_err(|error| error.to_string())
}

fn cors_reflects(headers: &[(String, String)]) -> bool {
    match header_value(headers, "access-control-allow-origin") {
        Some("*") => true,
        Some(value) => value == VERIFY_ORIGIN,
        None => false,
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

async fn tcp_open(host: &str, port: u16, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

fn body_text(response: &FetchResponse) -> String {
    String::from_utf8_lossy(&response.body).into_owned()
}

fn json_body(response: &FetchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&response.body).is_ok()
}

/// `None` when the cookie is not set at all; `Some(true/false)` for present/absent flag.
fn cookie_flag_state(response: &FetchResponse, name: &str, flag: &str) -> Option<bool> {
    for (header, value) in &response.headers {
        if !header.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let Some(cookie) = crate::domain::web::cookies::parse_set_cookie(value) else {
            continue;
        };
        if cookie.name != name {
            continue;
        }
        return Some(match flag {
            "secure" => cookie.secure,
            "httponly" => cookie.http_only,
            "samesite" => cookie.same_site.is_some(),
            _ => false,
        });
    }
    None
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    Some(
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or(rest)
            .split('@')
            .next_back()
            .unwrap_or(rest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::ports::{FetchError, ResolveError, ResolvedHost};
    use std::collections::HashMap;

    struct StubTransport {
        responses: HashMap<String, FetchResponse>,
    }

    #[async_trait::async_trait]
    impl Transport for StubTransport {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            self.responses
                .get(&request.url)
                .cloned()
                .ok_or_else(|| FetchError::Network("missing".to_string()))
        }
    }

    struct StubResolver {
        txt: HashMap<String, Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Resolver for StubResolver {
        async fn resolve(&self, _host: &str) -> Result<ResolvedHost, ResolveError> {
            Err(ResolveError::Lookup("unused".to_string()))
        }
        async fn txt(&self, name: &str) -> Result<Vec<String>, ResolveError> {
            Ok(self.txt.get(name).cloned().unwrap_or_default())
        }
        async fn cname(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
            Ok(Vec::new())
        }
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> FetchResponse {
        FetchResponse {
            status,
            final_url: String::new(),
            headers: headers
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            body: body.to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        }
    }

    fn finding(url: &str, exploit: serde_json::Value) -> Finding {
        Finding {
            engagement_id: "eng".to_string(),
            hostname: "example.com".to_string(),
            url: url.to_string(),
            kind: crate::domain::web::finding::FindingKind::Misconfig,
            severity: crate::domain::web::finding::Severity::Low,
            confidence: crate::domain::web::finding::Confidence::Confirmed,
            fingerprint: "fp".to_string(),
            title: "t".to_string(),
            detail: serde_json::json!({ "exploit": exploit }),
            validation: None,
            first_seen: "2026".to_string(),
            last_seen: "2026".to_string(),
        }
    }

    fn empty_resolver() -> StubResolver {
        StubResolver {
            txt: HashMap::new(),
        }
    }

    async fn run(finding: &Finding, responses: HashMap<String, FetchResponse>) -> Outcome {
        let transport = StubTransport { responses };
        let resolver = empty_resolver();
        evaluate(
            finding,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            None,
        )
        .await
    }

    fn finding_detail(url: &str, detail: serde_json::Value) -> Finding {
        let mut finding = finding(url, serde_json::json!({}));
        finding.detail = detail;
        finding
    }

    #[tokio::test]
    async fn header_absent_proof_verifies_and_goes_stale() {
        let proof = |header: &str| serde_json::json!({"impact":"x","proof":{"kind":"header_absent","header":header}});
        let url = "https://example.com/";
        let mut responses = HashMap::new();
        responses.insert(url.to_string(), response(200, &[], b"ok"));
        let outcome = run(&finding(url, proof("strict-transport-security")), responses).await;
        assert_eq!(outcome.verdict, Verdict::Verified);

        let mut responses = HashMap::new();
        responses.insert(
            url.to_string(),
            response(200, &[("strict-transport-security", "max-age=1")], b"ok"),
        );
        let outcome = run(&finding(url, proof("strict-transport-security")), responses).await;
        assert_eq!(outcome.verdict, Verdict::Stale);
    }

    #[tokio::test]
    async fn time_delay_proof_verifies_only_when_the_delay_repeats() {
        let url = "https://example.com/search?q=%27%20AND%20SLEEP(3)--%20-";
        let proof = serde_json::json!({"impact":"x","proof":{"kind":"time_delay","seconds":3}});

        let mut delayed = response(200, &[], b"ok");
        delayed.elapsed_ms = 3_200;
        let mut responses = HashMap::new();
        responses.insert(url.to_string(), delayed);
        assert_eq!(
            run(&finding(url, proof.clone()), responses).await.verdict,
            Verdict::Verified
        );

        let mut responses = HashMap::new();
        responses.insert(url.to_string(), response(200, &[], b"ok"));
        assert_eq!(
            run(&finding(url, proof), responses).await.verdict,
            Verdict::Stale
        );
    }

    #[tokio::test]
    async fn open_redirect_proof_verifies_when_still_offsite() {
        let url = "https://example.com/?next=//creed-redirect.invalid";
        let mut responses = HashMap::new();
        let mut redirected = response(302, &[], b"");
        redirected.out_of_scope_redirect = Some("https://creed-redirect.invalid/".to_string());
        responses.insert(url.to_string(), redirected);
        let proof = serde_json::json!({"impact":"x","proof":{"kind":"redirect_to","host":"creed-redirect.invalid"}});
        let outcome = run(&finding(url, proof), responses).await;
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[tokio::test]
    async fn cors_proof_verifies_only_when_origin_is_reflected() {
        let url = "https://example.com/";
        let proof = serde_json::json!({"impact":"x","proof":{"kind":"cors_reflected"}});
        let mut responses = HashMap::new();
        responses.insert(
            url.to_string(),
            response(
                200,
                &[
                    ("access-control-allow-origin", VERIFY_ORIGIN),
                    ("access-control-allow-credentials", "true"),
                ],
                b"",
            ),
        );
        assert_eq!(
            run(&finding(url, proof.clone()), responses).await.verdict,
            Verdict::Verified
        );

        let mut responses = HashMap::new();
        responses.insert(
            url.to_string(),
            response(200, &[("access-control-allow-origin", "*")], b""),
        );
        assert_eq!(
            run(&finding(url, proof.clone()), responses).await.verdict,
            Verdict::Verified
        );

        let mut responses = HashMap::new();
        responses.insert(
            url.to_string(),
            response(
                200,
                &[("access-control-allow-origin", "https://other.example")],
                b"",
            ),
        );
        assert_eq!(
            run(&finding(url, proof), responses).await.verdict,
            Verdict::Stale
        );
    }

    #[tokio::test]
    async fn path_signature_proof_verifies_and_detects_removal() {
        let url = "https://example.com/.env";
        let proof =
            serde_json::json!({"impact":"x","proof":{"kind":"path_signature","signature":"env"}});
        let mut responses = HashMap::new();
        responses.insert(url.to_string(), response(200, &[], b"APP_KEY=secret\n"));
        assert_eq!(
            run(&finding(url, proof.clone()), responses).await.verdict,
            Verdict::Verified
        );

        let mut responses = HashMap::new();
        responses.insert(url.to_string(), response(404, &[], b"not found"));
        assert_eq!(
            run(&finding(url, proof), responses).await.verdict,
            Verdict::Gone
        );
    }

    #[tokio::test]
    async fn email_posture_proof_detects_a_fixed_policy() {
        let f = finding(
            "https://example.com/",
            serde_json::json!({"impact":"x","proof":{
                "kind":"email_posture","domain":"example.com",
                "title":"No DMARC record for example.com"
            }}),
        );
        let mut txt = HashMap::new();
        txt.insert(
            "example.com".to_string(),
            vec!["v=spf1 include:_spf.google.com -all".to_string()],
        );
        let resolver = StubResolver { txt };
        let transport = StubTransport {
            responses: HashMap::new(),
        };
        let outcome = evaluate(
            &f,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            None,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Verified);

        let mut txt = HashMap::new();
        txt.insert(
            "example.com".to_string(),
            vec!["v=spf1 include:_spf.google.com -all".to_string()],
        );
        txt.insert(
            "_dmarc.example.com".to_string(),
            vec!["v=DMARC1; p=reject".to_string()],
        );
        let resolver = StubResolver { txt };
        let outcome = evaluate(
            &f,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            None,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Stale);
    }

    #[tokio::test]
    async fn cross_identity_verifies_only_with_a_second_identity() {
        let f = finding(
            "https://example.com/account",
            serde_json::json!({
                "impact": "x",
                "proof": { "kind": "cross_identity", "marker": "private-dash" }
            }),
        );
        let mut responses = HashMap::new();
        responses.insert(
            "https://example.com/account".to_string(),
            response(200, &[], b"private-dash"),
        );
        let transport = StubTransport { responses };
        let resolver = empty_resolver();

        let skipped = evaluate(
            &f,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            None,
        )
        .await;
        assert_eq!(skipped.verdict, Verdict::Skipped);

        let headers = [("Cookie".to_string(), "sid=b".to_string())];
        let verified = evaluate(
            &f,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            Some(&headers),
        )
        .await;
        assert_eq!(verified.verdict, Verdict::Verified);
    }

    /// The decorator is what makes `web verify` trustworthy under a session: it
    /// adds the operator's auth headers to every request, but a proof that sets
    /// its own header (the forged JWT) keeps its value.
    #[tokio::test]
    async fn authed_transport_adds_session_headers_but_keeps_proof_headers() {
        use std::sync::Mutex;

        struct Capture(Mutex<Vec<(String, String)>>);
        #[async_trait::async_trait]
        impl Transport for Capture {
            async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
                *self.0.lock().unwrap() = request.headers.clone();
                Ok(response(200, &[], b"ok"))
            }
        }

        let capture = Capture(Mutex::new(Vec::new()));
        let transport = AuthedTransport::new(
            &capture,
            vec![
                ("Cookie".to_string(), "session=abc".to_string()),
                ("X-Auth".to_string(), "1".to_string()),
            ],
        );
        let request = |headers: Vec<(String, String)>| FetchRequest {
            method: HttpMethod::Get,
            body: None,
            url: "https://x/".to_string(),
            timeout: Duration::from_secs(1),
            max_body: 1024,
            headers,
        };

        transport.fetch(&request(Vec::new())).await.unwrap();
        let seen = capture.0.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|(name, value)| name == "Cookie" && value == "session=abc")
        );
        assert!(seen.iter().any(|(name, _)| name == "X-Auth"));

        transport
            .fetch(&request(vec![(
                "Cookie".to_string(),
                "forged=none".to_string(),
            )]))
            .await
            .unwrap();
        let seen = capture.0.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|(name, value)| name == "Cookie" && value == "forged=none"),
            "the proof's own header must win"
        );
        assert!(
            !seen
                .iter()
                .any(|(name, value)| name == "Cookie" && value == "session=abc"),
            "the session cookie must not be added twice"
        );
    }

    #[tokio::test]
    async fn auth_bypass_verifies_without_credentials() {
        let f = finding(
            "https://example.com/private",
            serde_json::json!({
                "impact": "x",
                "proof": { "kind": "auth_bypass", "marker": "private-dash" }
            }),
        );
        let mut responses = HashMap::new();
        responses.insert(
            "https://example.com/private".to_string(),
            response(200, &[], b"private-dash"),
        );
        let outcome = run(&f, responses).await;
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[tokio::test]
    async fn cross_identity_is_skipped_without_a_second_identity() {
        let f = finding(
            "https://example.com/private",
            serde_json::json!({
                "proof": { "kind": "cross_identity", "marker": "private-dash" }
            }),
        );
        let outcome = run(&f, HashMap::new()).await;
        assert_eq!(outcome.verdict, Verdict::Skipped);
    }

    #[tokio::test]
    async fn ssrf_canary_is_stale_when_the_control_echoes_too() {
        let detail = || {
            serde_json::json!({
                "exploit": { "proof": { "kind": "ssrf_canary", "token": "tok123" } },
                "control_url": "https://example.com/fetch?url=tok123"
            })
        };
        let probe_url = "https://example.com/fetch?url=http%3A%2F%2F127.0.0.1%3A1%2Ftok123";
        let f = finding_detail(probe_url, detail());
        let mut responses = HashMap::new();
        responses.insert(
            probe_url.to_string(),
            response(200, &[], b"failed to fetch tok123"),
        );
        responses.insert(
            "https://example.com/fetch?url=tok123".to_string(),
            response(200, &[], b"no"),
        );
        let outcome = run(&f, responses).await;
        assert_eq!(outcome.verdict, Verdict::Verified);

        let f = finding_detail(probe_url, detail());
        let mut responses = HashMap::new();
        responses.insert(
            probe_url.to_string(),
            response(200, &[], b"failed to fetch tok123"),
        );
        responses.insert(
            "https://example.com/fetch?url=tok123".to_string(),
            response(200, &[], b"echo tok123"),
        );
        let outcome = run(&f, responses).await;
        assert_eq!(outcome.verdict, Verdict::Stale);
    }

    #[tokio::test]
    async fn jwt_alg_none_verifies_by_replaying_the_forged_token() {
        let f = finding_detail(
            "https://example.com/",
            serde_json::json!({
                "exploit": { "proof": { "kind": "jwt_alg_none", "marker": "private-dash" } },
                "header": "Cookie",
                "header_value": "token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0."
            }),
        );
        let mut responses = HashMap::new();
        responses.insert(
            "https://example.com/".to_string(),
            response(200, &[], b"private-dash"),
        );
        let outcome = run(&f, responses).await;
        assert_eq!(outcome.verdict, Verdict::Verified);
    }

    #[tokio::test]
    async fn takeover_proof_verifies_marker_and_goes_stale_when_reclaimed() {
        let f = finding(
            "https://sub.example.com/",
            serde_json::json!({
                "impact": "x",
                "proof": {
                    "kind": "takeover",
                    "cname": "cname.vercel-dns.com",
                    "marker": "DEPLOYMENT_NOT_FOUND"
                }
            }),
        );
        let mut responses = HashMap::new();
        responses.insert(
            "https://sub.example.com/".to_string(),
            response(404, &[], b"DEPLOYMENT_NOT_FOUND"),
        );
        assert_eq!(run(&f, responses).await.verdict, Verdict::Verified);

        let mut responses = HashMap::new();
        responses.insert(
            "https://sub.example.com/".to_string(),
            response(200, &[], b"<html>live app</html>"),
        );
        assert_eq!(run(&f, responses).await.verdict, Verdict::Stale);
    }

    #[tokio::test]
    async fn time_delay_with_control_rejects_consistently_slow_server() {
        let probe_url = "https://example.com/search?q=sleep";
        let control_url = "https://example.com/search?q=creed1";
        let f = finding_detail(
            probe_url,
            serde_json::json!({
                "exploit": { "proof": { "kind": "time_delay", "seconds": 3 } },
                "control_url": control_url,
            }),
        );
        let mut slow_probe = response(200, &[], b"ok");
        slow_probe.elapsed_ms = 3_400;
        let mut slow_control = response(200, &[], b"ok");
        slow_control.elapsed_ms = 3_200;
        let mut responses = HashMap::new();
        responses.insert(probe_url.to_string(), slow_probe);
        responses.insert(control_url.to_string(), slow_control);
        assert_eq!(
            run(&f, responses).await.verdict,
            Verdict::Stale,
            "uniformly slow server must not verify as blind SQLi"
        );
    }

    #[tokio::test]
    async fn verify_replays_saved_request_headers_from_detail() {
        use std::sync::Mutex;

        struct HeaderEcho(Mutex<Vec<(String, String)>>);
        #[async_trait::async_trait]
        impl Transport for HeaderEcho {
            async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
                *self.0.lock().unwrap() = request.headers.clone();
                let has_json = request
                    .headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("accept") && v == "application/json");
                let body: &[u8] = if has_json {
                    b"{\"exception\":\"Trace\"}"
                } else {
                    b"<html>404</html>"
                };
                Ok(response(500, &[], body))
            }
        }

        let f = finding_detail(
            "https://example.com/api/creed-debug-probe/1",
            serde_json::json!({
                "headers": [["Accept", "application/json"]],
                "exploit": { "proof": { "kind": "body_contains", "marker": "\"exception\":\"" } }
            }),
        );
        let transport = HeaderEcho(Mutex::new(Vec::new()));
        let resolver = empty_resolver();
        let outcome = evaluate(
            &f,
            &transport,
            &resolver,
            Duration::from_secs(2),
            4096,
            None,
        )
        .await;
        assert_eq!(outcome.verdict, Verdict::Verified);
    }
}
