use super::*;

/// Flags a production app that leaks its internals on the wire: a forced-error
/// request that returns a framework stack trace (debug mode / `display_errors`
/// left on), or a framework dev endpoint still routed from the internet.
pub struct DebugExposeCheck;

/// Substrings that only appear when an application renders its own internals.
const TRACE_MARKERS: &[&str] = &[
    "\"exception\":\"",
    "\"exception\": \"",
    "/var/www/",
    "Whoops\\",
    "\"stacktrace\"",
    "laravel_version",
];

/// Framework developer/server endpoints that must never be reachable in prod.
const DEV_PATHS: &[&str] = &[
    "/_ignition/health-check",
    "/_ignition/execute-solution",
    "/telescope",
    "/horizon",
    "/actuator/health",
    "/_profiler",
];

#[async_trait]
impl ExposureCheck for DebugExposeCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let base = context.base_url.trim_end_matches('/');
        // base_url is the post-redirect URL; a root redirect into a sub-path
        // (`/authenticateToSSO`) must not shift framework-root dev probes.
        let origin = match base.split_once("://") {
            Some((scheme, rest)) => {
                let host = rest.split('/').next().unwrap_or(rest);
                format!("{}://{}", scheme, host)
            }
            None => base.to_string(),
        };
        let mut findings = Vec::new();

        // Force an error on a route that cannot exist; a hardened app answers
        // with a short JSON message, a debug build answers with a stack trace.
        let mut headers = context.headers.to_vec();
        headers.push(("Accept".to_string(), "application/json".to_string()));
        let error_url = format!("{}/api/creed-debug-probe/1", origin);
        if let Ok(response) = transport
            .fetch(&FetchRequest {
                method: crate::domain::web::ports::HttpMethod::Get,
                body: None,
                url: error_url.clone(),
                timeout: context.timeout,
                max_body: context.max_body,
                headers,
            })
            .await
        {
            let body = String::from_utf8_lossy(&response.body);
            if let Some(marker) = TRACE_MARKERS.iter().find(|m| body.contains(*m)) {
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        title: "Verbose error trace discloses server internals".to_string(),
                        url: error_url.clone(),
                        detail: serde_json::json!({
                            "check": "debug-expose",
                            "status": response.status,
                            "marker": marker,
                            "headers": [["Accept", "application/json"]],
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            format!("response body contains {marker}"),
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "Absolute paths, framework/route structure and SQL are disclosed to anyone",
                            Proof::BodyContains {
                                marker: (*marker).to_string(),
                            },
                        )
                        .curl(format!(
                            "curl -s -H 'Accept: application/json' '{error_url}'"
                        )),
                    ),
                );
            }
        }

        for path in DEV_PATHS {
            let url = format!("{}{}", origin, path);
            let Ok(response) = transport
                .fetch(&FetchRequest {
                    method: crate::domain::web::ports::HttpMethod::Get,
                    body: None,
                    url: url.clone(),
                    timeout: context.timeout,
                    max_body: context.max_body,
                    headers: context.headers.to_vec(),
                })
                .await
            else {
                continue;
            };
            if response.status != 200 {
                continue;
            }
            // A SPA answers every unknown path with its shell; that 200 is a
            // decoy, not a reachable dev endpoint.
            if crate::domain::web::checks::looks_like_soft_404(&response, context.calibration) {
                continue;
            }
            let body = String::from_utf8_lossy(&response.body).to_ascii_lowercase();
            let can_execute = body.contains("\"can_execute_commands\":true");
            const DEV_MARKERS: &[&str] = &[
                "can_execute_commands",
                "ignition",
                "telescope",
                "horizon",
                "phpinfo()",
            ];
            let matched_marker = DEV_MARKERS
                .iter()
                .copied()
                .find(|marker| body.contains(*marker));
            // Only the health-check endpoint is unambiguous on its own; the
            // others need a marker so a SPA catch-all returning 200 is ignored.
            if *path != "/_ignition/health-check" && matched_marker.is_none() {
                continue;
            }
            let proof = match matched_marker {
                Some(marker) => Proof::BodyContains {
                    marker: marker.to_string(),
                },
                None if serde_json::from_slice::<serde_json::Value>(&response.body).is_ok() => {
                    Proof::JsonBody
                }
                None => Proof::StatusIs {
                    status: response.status,
                },
            };
            let severity = if can_execute {
                Severity::Critical
            } else if *path == "/_ignition/health-check" {
                Severity::Medium
            } else {
                Severity::High
            };
            findings.push(
                CheckFinding {
                    kind: FindingKind::Exposure,
                    severity,
                    confidence: Confidence::Confirmed,
                    title: format!("Framework dev endpoint reachable: {path}"),
                    url: url.clone(),
                    detail: serde_json::json!({
                        "check": "debug-expose",
                        "path": path,
                        "can_execute_commands": can_execute,
                        "marker": matched_marker,
                    }),
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        format!("{path} answered 200"),
                    )),
                }
                .with_exploit(
                    Exploit::new(
                        "Ignition < 2.5.2 is unauthenticated RCE (CVE-2021-3129); a reachable dev endpoint on prod is a direct takeover surface",
                        proof,
                    )
                    .curl(format!("curl -s '{url}'")),
                ),
            );
        }

        findings
    }
}
