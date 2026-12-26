use super::*;

/// Error substrings that only a database backend produces. A hit is the
/// difference between "the app returned a page" and "the app echoed a SQL
/// error", which is what makes error-based SQLi falsifiable.
const SQL_ERROR_SIGNATURES: &[&str] = &[
    "you have an error in your sql syntax",
    "sqlstate[",
    "syntax error at or near",
    "unclosed quotation mark",
    "mysqli_",
    "pg_query(",
    "sqlite3.operationalerror",
    "ora-01756",
    "microsoft ole db provider for sql server",
];

/// SQL-injection probe. Error-based: a single quote is appended to a discovered
/// parameter and a finding needs a database error string in the response.
/// Time-based (fallback): a `SLEEP` payload must add measurable latency over a
/// benign control request, which catches blind injection that prints no error.
pub struct SqlInjectionCheck;

/// Added latency the blind probe treats as a real delay, on top of the control.
const SQL_TIME_DELTA_MS: u128 = 2_500;
const SQL_SLEEP_SECONDS: u64 = 3;
const SQL_TIME_MAX_POINTS: usize = 3;

#[async_trait]
impl ExposureCheck for SqlInjectionCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for point in fallback_points(context) {
            let probe = Probe::from_point(&point, "%27");
            let dedup_key = (probe.method, probe.url.clone(), probe.body.clone());
            if !seen.insert(dedup_key) {
                continue;
            }
            let Ok(response) = probe_fetch(transport, context, &probe).await else {
                continue;
            };
            let body = String::from_utf8_lossy(&response.body).to_ascii_lowercase();
            let Some(signature) = SQL_ERROR_SIGNATURES
                .iter()
                .find(|signature| body.contains(**signature))
            else {
                continue;
            };
            let control = Probe::from_point(&point, "creed1");
            if let Ok(control_response) = probe_fetch(transport, context, &control).await {
                let control_body =
                    String::from_utf8_lossy(&control_response.body).to_ascii_lowercase();
                if control_body.contains(*signature) {
                    continue;
                }
            }
            findings.push(sql_finding(
                &probe,
                &point.param,
                "SQL injection error",
                Exploit::new(
                    "The parameter is concatenated into SQL; an attacker can read, alter, or delete data and often escalate to the underlying host",
                    Proof::BodyContains {
                        marker: signature.to_string(),
                    },
                )
                .curl(format!("curl -s '{}' | grep -i 'error in your sql'", probe.url))
                .steps(&[
                    "Append a single quote and read the database error",
                    "Widen with UNION/boolean payloads to extract data",
                ]),
                serde_json::json!({ "check": "sqli-error", "param": point.param, "signature": signature }),
            ));
        }

        if findings.is_empty() {
            findings.extend(time_based_sqli(context, transport).await);
        }
        findings
    }
}

async fn time_based_sqli(
    context: &CheckContext<'_>,
    transport: &dyn Transport,
) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    for point in context.injection_points.iter().take(SQL_TIME_MAX_POINTS) {
        if let Some((probe, control, payload)) = confirm_delay(context, transport, point).await {
            let mut detail = serde_json::json!({
                "check": "sqli-blind",
                "param": point.param,
                "payload": payload,
                "control_url": control.url,
            });
            if let Some(body) = &control.body {
                detail["control_body"] = serde_json::json!(body);
            }
            findings.push(sql_finding(
                &probe,
                &point.param,
                "Blind SQL injection (time-based)",
                Exploit::new(
                    "A blind SQL injection lets an attacker extract the whole database one bit at a time, without any visible error",
                    Proof::TimeDelay {
                        seconds: SQL_SLEEP_SECONDS,
                    },
                )
                .curl(format!("time curl -s -o /dev/null '{}'", probe.url))
                .steps(&[
                    "Send the SLEEP payload and compare latency with a benign value",
                    "Widen with boolean/UNION extraction once the delay is confirmed",
                ]),
                detail,
            ));
        }
    }
    findings
}

/// A delay must repeat on a second independent round with a fresh control, so a
/// one-off network spike or a rate-limit pause never becomes a finding.
async fn confirm_delay(
    context: &CheckContext<'_>,
    transport: &dyn Transport,
    point: &crate::domain::web::checks::InjectionPoint,
) -> Option<(Probe, Probe, String)> {
    for payload in [
        "%27%20AND%20SLEEP(3)--%20-",
        "%27%20AND%20pg_sleep(3)--%20-",
        "%27%3BWAITFOR%20DELAY%20%270%3A0%3A3%27--",
    ] {
        let mut confirmed = true;
        for _ in 0..2 {
            let control = Probe::from_point(point, "creed1");
            let Ok(control_response) = probe_fetch(transport, context, &control).await else {
                confirmed = false;
                break;
            };
            let probe = Probe::from_point(point, payload);
            let Ok(response) = probe_fetch(transport, context, &probe).await else {
                confirmed = false;
                break;
            };
            if response.elapsed_ms < control_response.elapsed_ms + SQL_TIME_DELTA_MS {
                confirmed = false;
                break;
            }
        }
        if confirmed {
            return Some((
                Probe::from_point(point, payload),
                Probe::from_point(point, "creed1"),
                payload.to_string(),
            ));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn sql_finding(
    probe: &Probe,
    param: &str,
    label: &str,
    exploit: Exploit,
    mut detail: serde_json::Value,
) -> CheckFinding {
    detail["url"] = serde_json::json!(probe.url);
    detail["method"] = serde_json::json!(match probe.method {
        crate::domain::web::ports::HttpMethod::Post => "POST",
        _ => "GET",
    });
    if let Some(body) = &probe.body {
        detail["body"] = serde_json::json!(body);
    }
    CheckFinding {
        kind: FindingKind::Exposure,
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        title: format!("{} via '{}' parameter", label, param),
        url: probe.url.clone(),
        detail,
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            "response proves the parameter reaches the database",
        )),
    }
    .with_exploit(exploit)
}
