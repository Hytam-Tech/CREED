use super::*;

const REDIRECT_PARAMS: &[&str] = &[
    "next",
    "redirect",
    "url",
    "return",
    "returnUrl",
    "dest",
    "destination",
    "continue",
    "r",
    "u",
];
const REDIRECT_PAYLOADS: &[&str] = &[
    "//creed-redirect.invalid",
    "https://creed-redirect.invalid/",
];
const REDIRECT_HOST: &str = "creed-redirect.invalid";

/// Open-redirect probe: a redirect parameter that accepts an off-site value
/// turns the trusted domain into a phishing hop. Precision gate — a finding is
/// only emitted when the server's resolved redirect really lands on our probe
/// host, never when the payload is merely reflected in a 200 body.
pub struct OpenRedirectCheck;

#[async_trait]
impl ExposureCheck for OpenRedirectCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let base = context.base_url.trim_end_matches('/');
        for param in REDIRECT_PARAMS {
            for payload in REDIRECT_PAYLOADS {
                let url = format!("{}?{}={}", base, param, payload);
                let request = FetchRequest {
                    method: crate::domain::web::ports::HttpMethod::Get,
                    body: None,
                    url: url.clone(),
                    timeout: context.timeout,
                    max_body: context.max_body,
                    headers: context.headers.to_vec(),
                };
                let Ok(response) = transport.fetch(&request).await else {
                    continue;
                };
                let Some(next) = response.out_of_scope_redirect.as_deref() else {
                    continue;
                };
                if host_of(next) != Some(REDIRECT_HOST) {
                    continue;
                }
                return vec![
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        title: format!("Open redirect via '{}' parameter", param),
                        url: url.clone(),
                        detail: serde_json::json!({
                            "check": "open-redirect",
                            "param": param,
                            "location": next,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            format!("redirect resolves off-site to {}", REDIRECT_HOST),
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "Attacker crafts a trusted-domain URL that bounces victims to a phishing or malware page",
                            Proof::RedirectTo {
                                host: REDIRECT_HOST.to_string(),
                            },
                        )
                        .curl(format!("curl -s -D- '{}'", url))
                        .steps(&[
                            "Send the crafted trusted-domain URL to the victim",
                            "The victim lands on the attacker's site, trusting the origin they saw",
                        ]),
                    ),
                ];
            }
        }
        Vec::new()
    }
}
