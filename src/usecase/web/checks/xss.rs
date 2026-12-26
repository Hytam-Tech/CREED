use super::*;

/// Reflected-XSS probe. Precision gate: the exact `<`/`"`-bearing payload must
/// appear unencoded in an executable region of an HTML response. A server that
/// escapes it is silent, and so is a reflection trapped inside `<script>`,
/// `<style>`, `<textarea>`, or `<title>` where this payload cannot create an
/// element.
pub struct ReflectedXssCheck;

const XSS_EXEC_MARKER: &str = "creedx777";
const XSS_EXEC_PAYLOAD: &str = "\"><script>document.title='creedx777'</script>";
/// Double-quote and single-quote breakouts: a reflection that only escapes one
/// quote character leaves the other attribute context injectable.
const XSS_PAYLOADS: &[(&str, &str, &str)] = &[
    (XSS_MARKER, XSS_EXEC_MARKER, XSS_EXEC_PAYLOAD),
    (
        "'><creedx>",
        "creedx778",
        "'><script>document.title='creedx778'</script>",
    ),
];

#[async_trait]
impl ExposureCheck for ReflectedXssCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for point in xss_points(context) {
            for (marker, exec_marker, exec_payload) in XSS_PAYLOADS {
                let probe = Probe::from_point(&point, &urlencode(marker));
                let dedup_key = (probe.method, probe.url.clone(), probe.body.clone());
                if !seen.insert(dedup_key) {
                    continue;
                }
                let Ok(response) = probe_fetch(transport, context, &probe).await else {
                    continue;
                };
                if response.status != 200 || !is_html(&response) {
                    continue;
                }
                let body = String::from_utf8_lossy(&response.body);
                if !reflection_executes(&body, marker) {
                    continue;
                }
                if context.headless
                    && point.method == crate::domain::web::ports::HttpMethod::Get
                    && let Some(dom) = crate::infra::web::fetch::headless::dump_dom(
                        &Probe::from_point(&point, &urlencode(exec_payload)).url,
                        context.timeout,
                    )
                    .await
                    && !dom.contains(exec_marker)
                {
                    continue;
                }
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        title: format!("Reflected XSS via '{}' parameter", point.param),
                        url: probe.url.clone(),
                        detail: serde_json::json!({
                            "check": "reflected-xss",
                            "param": point.param,
                            "payload": marker,
                            "method": match probe.method {
                                crate::domain::web::ports::HttpMethod::Post => "POST",
                                _ => "GET",
                            },
                            "body": probe.body.clone(),
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            "payload reflected unencoded in an executable HTML region",
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "Arbitrary JavaScript runs in a victim's authenticated session, enabling session theft, CSRF-free actions, and data exfiltration",
                            Proof::BodyContains {
                                marker: (*marker).to_string(),
                            },
                        )
                        .curl(match &probe.body {
                            Some(body) => format!(
                                "curl -s -X POST --data '{}' '{}' | grep -o 'creedx'",
                                body, probe.url
                            ),
                            None => format!("curl -s '{}' | grep -o 'creedx'", probe.url),
                        })
                        .poc(format!(
                            "<a href=\"{}\">click</a>",
                            probe.url.replace('&', "&amp;")
                        ))
                        .steps(&[
                            "Send the crafted link to a logged-in victim",
                            "The payload breaks out of the HTML context and executes in the target origin",
                        ]),
                    ),
                );
                break;
            }
        }
        findings
    }
}

fn xss_points(context: &CheckContext<'_>) -> Vec<crate::domain::web::checks::InjectionPoint> {
    fallback_points(context)
}

fn reflection_executes(body: &str, marker: &str) -> bool {
    let Some(index) = body.find(marker) else {
        return false;
    };
    let lower = body[..index].to_ascii_lowercase();
    let raw_open = ["<script", "<style", "<textarea", "<title"]
        .iter()
        .filter_map(|tag| lower.rfind(tag))
        .max();
    let raw_close = ["</script", "</style", "</textarea>", "</title>"]
        .iter()
        .filter_map(|tag| lower.rfind(tag))
        .max();
    let in_raw_text = match (raw_open, raw_close) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    };
    let comment_open = lower.rfind("<!--");
    let comment_close = lower.rfind("-->");
    let in_comment = match (comment_open, comment_close) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    };
    !in_raw_text && !in_comment
}

fn is_html(response: &FetchResponse) -> bool {
    header(&response.headers, "content-type")
        .map(|value| value.to_ascii_lowercase().contains("html"))
        .unwrap_or(true)
}
