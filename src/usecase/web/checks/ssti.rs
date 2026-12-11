use super::*;

/// Template payloads whose arithmetic the server must evaluate. Each is
/// percent-encoded so it survives both a query string and a form body.
const SSTI_PAYLOADS: &[&str] = &[
    "%7B%7B1337%2A1337%7D%7D",    // Jinja2 / Twig / Nunjucks: {{ }}
    "%24%7B1337%2A1337%7D",       // JSP EL / Freemarker / Thymeleaf: ${ }
    "%3C%25%3D1337%2A1337%25%3E", // ERB / EJS: <%= %>
];
/// 1337 * 1337 — a seven-digit product no page holds by accident.
const SSTI_MARKER: &str = "1787569";

/// Server-side template injection: a parameter is rendered through a template
/// engine, so the engine evaluates markup the caller supplied. Confirmation is
/// arithmetic — the payload `{{1337*1337}}` comes back as `1787569`, a value
/// reflection alone cannot produce — against a control that does not.
pub struct SstiCheck;

#[async_trait]
impl ExposureCheck for SstiCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        for point in fallback_points(context) {
            if let Some(finding) = probe_point(context, transport, &point).await {
                findings.push(finding);
            }
        }
        findings
    }
}

async fn probe_point(
    context: &CheckContext<'_>,
    transport: &dyn Transport,
    point: &crate::domain::web::checks::InjectionPoint,
) -> Option<CheckFinding> {
    let control = Probe::from_point(point, "creed1");
    let Ok(control_response) = probe_fetch(transport, context, &control).await else {
        return None;
    };
    if String::from_utf8_lossy(&control_response.body).contains(SSTI_MARKER) {
        return None;
    }

    for payload in SSTI_PAYLOADS {
        let probe = Probe::from_point(point, payload);
        let Ok(response) = probe_fetch(transport, context, &probe).await else {
            continue;
        };
        if !String::from_utf8_lossy(&response.body).contains(SSTI_MARKER) {
            continue;
        }
        let mut detail = serde_json::json!({
            "check": "ssti",
            "param": point.param,
            "payload": payload,
            "url": probe.url,
            "method": match probe.method {
                crate::domain::web::ports::HttpMethod::Post => "POST",
                _ => "GET",
            },
        });
        if let Some(body) = &probe.body {
            detail["body"] = serde_json::json!(body);
        }
        return Some(
            CheckFinding {
                kind: FindingKind::Exposure,
                severity: Severity::High,
                confidence: Confidence::Confirmed,
                title: format!("Server-side template injection via '{}' parameter", point.param),
                url: probe.url.clone(),
                detail,
                validation: Some(ValidationResult::confirmed(
                    ValidationMethod::Structural,
                    "the engine evaluated 1337*1337 and returned 1787569",
                )),
            }
            .with_exploit(
                Exploit::new(
                    "The input is evaluated by a server-side template engine; an attacker can often reach the object model and execute code on the host",
                    Proof::BodyContains {
                        marker: SSTI_MARKER.to_string(),
                    },
                )
                .curl(format!(
                    "curl -s '{}' | grep -o '1787569'",
                    probe.url
                ))
                .steps(&[
                    "Send a template expression that computes a value the server must evaluate",
                    "The response returns the computed result, not the literal payload",
                    "Escalate the engine's object access toward remote code execution",
                ]),
            ),
        );
    }
    None
}
