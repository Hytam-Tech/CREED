use super::*;

/// Parameter names whose value a server commonly fetches. SSRF is only probed on
/// these, because guessing a fetch on every field is how a scanner drowns a
/// report in false positives.
const SSRF_PARAMS: &[&str] = &[
    "url",
    "uri",
    "link",
    "href",
    "next",
    "redirect",
    "return",
    "returnurl",
    "return_url",
    "callback",
    "webhook",
    "image",
    "img",
    "src",
    "source",
    "file",
    "path",
    "dest",
    "destination",
    "target",
    "site",
    "host",
    "domain",
    "feed",
    "proxy",
    "fetch",
    "load",
];

fn ssrf_points(context: &CheckContext<'_>) -> Vec<crate::domain::web::checks::InjectionPoint> {
    context
        .injection_points
        .iter()
        .filter(|point| {
            point.method == crate::domain::web::ports::HttpMethod::Get
                && SSRF_PARAMS.contains(&point.param.to_ascii_lowercase().as_str())
        })
        .take(MAX_PROBE_POINTS)
        .cloned()
        .collect()
}

pub struct SsrfCheck;

#[async_trait]
impl ExposureCheck for SsrfCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        for point in ssrf_points(context) {
            let token = ssrf_token(&point.url);
            let target = format!("http://127.0.0.1:1/{}", token);
            let probe = Probe::from_point(&point, &urlencode(&target));
            let Ok(response) = probe_fetch(transport, context, &probe).await else {
                continue;
            };
            if !String::from_utf8_lossy(&response.body).contains(&token) {
                continue;
            }
            // A page that echoes any value would show the token here too. The
            // bare token is not a URL, so a server that only fetches URLs must
            // stay silent — that difference is what separates SSRf from a
            // reflection, and it is re-checked by `web verify`.
            let control = Probe::from_point(&point, &urlencode(&token));
            let Ok(control_response) = probe_fetch(transport, context, &control).await else {
                continue;
            };
            if String::from_utf8_lossy(&control_response.body).contains(&token) {
                continue;
            }
            findings.push(
                CheckFinding {
                    kind: FindingKind::Exposure,
                    severity: Severity::High,
                    confidence: Confidence::Confirmed,
                    title: format!("Server-side request forgery via '{}' parameter", point.param),
                    url: probe.url.clone(),
                    detail: serde_json::json!({
                        "check": "ssrf",
                        "param": point.param,
                        "canary": token,
                        "control_url": control.url,
                        "method": method_label(probe.method),
                        "body": probe.body.clone(),
                    }),
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        "server fetched an attacker URL but not a bare string",
                    )),
                }
                .with_exploit(
                    Exploit::new(
                        "The server fetches a URL supplied by the attacker, reaching internal services and cloud metadata",
                        Proof::SsrfCanary { token: token.clone() },
                    )
                    .curl(match &probe.body {
                        Some(body) => format!(
                            "curl -s -X POST --data '{}' '{}' | grep -o '{}'",
                            body, probe.url, token
                        ),
                        None => format!("curl -s '{}' | grep -o '{}'", probe.url, token),
                    })
                    .steps(&[
                        "Point the parameter at `http://127.0.0.1:1/<canary>`",
                        "The 500 body echoes the fetched URL, while a bare string does not",
                    ]),
                ),
            );
        }
        findings
    }
}

fn method_label(method: crate::domain::web::ports::HttpMethod) -> &'static str {
    match method {
        crate::domain::web::ports::HttpMethod::Post => "POST",
        crate::domain::web::ports::HttpMethod::Trace => "TRACE",
        crate::domain::web::ports::HttpMethod::Get => "GET",
    }
}
