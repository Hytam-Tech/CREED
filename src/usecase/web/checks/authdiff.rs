use super::*;

/// Pages worth an access-control check: the root plus every crawled page
/// (preserving query strings so parameterized object pages like `?id=42` are
/// tested), deduplicated and bounded.
fn auth_candidates(context: &CheckContext<'_>) -> Vec<String> {
    let mut urls = vec![context.base_url.trim_end_matches('/').to_string()];
    let mut seen: std::collections::HashSet<String> = urls.iter().cloned().collect();
    for page in context.pages.iter().take(MAX_PROBE_POINTS * 2) {
        let trimmed = page.trim().trim_end_matches('/');
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            urls.push(trimmed.to_string());
        }
        if let Some((bare, _)) = trimmed.split_once('?') {
            let bare = bare.trim_end_matches('/');
            if !bare.is_empty() && seen.insert(bare.to_string()) {
                urls.push(bare.to_string());
            }
        }
    }
    urls.truncate(32);
    urls
}

/// Broken access control: a marker that only an authenticated identity should
/// see is served to an unauthenticated request (`AuthBypass`), or to a second
/// identity on a page private to the first (`CrossIdentity`).
///
/// Only runs when the operator supplied the first identity and an
/// `--auth-marker`; without a known-private string there is nothing to prove.
pub struct AuthDiffCheck;

#[async_trait]
impl ExposureCheck for AuthDiffCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let (Some(marker), false) = (context.auth_marker, context.headers.is_empty()) else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        for url in auth_candidates(context) {
            let Some(auth) = fetch_with(transport, context, &url, context.headers).await else {
                continue;
            };
            if auth.status != 200 || !String::from_utf8_lossy(&auth.body).contains(marker) {
                continue;
            }
            let anon_reads =
                fetch_with(transport, context, &url, &[])
                    .await
                    .is_some_and(|response| {
                        response.status == 200
                            && String::from_utf8_lossy(&response.body).contains(marker)
                    });
            if anon_reads {
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        title: "Authentication bypass: private content served without a session"
                            .to_string(),
                        url: url.clone(),
                        detail: serde_json::json!({
                            "check": "auth-bypass",
                            "marker": marker,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            "the authenticated marker is present with no credentials",
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "Content gated for signed-in users is readable by anyone, exposing another user's data",
                            Proof::AuthBypass {
                                marker: marker.to_string(),
                            },
                        )
                        .curl(format!("curl -s '{}' | grep -o '{}'", url, marker))
                        .steps(&[
                            "Open the page in a private window with no cookies",
                            "The private marker is still in the response",
                        ]),
                    ),
                );
                continue;
            }
            let Some(secondary) = context.secondary else {
                continue;
            };
            let cross = fetch_with(transport, context, &url, secondary)
                .await
                .is_some_and(|response| {
                    response.status == 200
                        && String::from_utf8_lossy(&response.body).contains(marker)
                });
            if cross {
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::High,
                        confidence: Confidence::Confirmed,
                        title: "IDOR: a second identity can read a private page".to_string(),
                        url: url.clone(),
                        detail: serde_json::json!({
                            "check": "idor",
                            "marker": marker,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            "the second identity's request returns the first identity's marker",
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "An authenticated user can read another user's private object by reusing its identifier",
                            Proof::CrossIdentity {
                                marker: marker.to_string(),
                            },
                        )
                        .steps(&[
                            "Sign in as the second identity",
                            "Request the URL that is private to the first identity",
                            "The first identity's marker is returned",
                        ]),
                    ),
                );
            }
        }
        findings
    }
}

/// A JWT whose `alg` was downgraded to `none` is accepted without a signature.
/// Only runs with an `--auth-marker`, so "accepted" means the private content is
/// returned rather than merely a 200 shell.
pub struct JwtAlgNoneCheck;

const JWT_ALGS: &[&str] = &["none", "None", "NONE"];

#[async_trait]
impl ExposureCheck for JwtAlgNoneCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let Some(marker) = context.auth_marker else {
            return Vec::new();
        };
        let Some((header, token)) = find_jwt(context.headers) else {
            return Vec::new();
        };
        let mut target_url = context.base_url.to_string();
        for candidate in auth_candidates(context) {
            if let Some(auth_resp) =
                fetch_with(transport, context, &candidate, context.headers).await
                && auth_resp.status == 200
                && String::from_utf8_lossy(&auth_resp.body).contains(marker)
            {
                target_url = candidate;
                break;
            }
        }
        for alg in JWT_ALGS {
            let Some(forged) = forge_alg_none(&token, alg) else {
                continue;
            };
            let probe_headers = replace_header_value(context.headers, &token, &forged);
            let Some(response) = fetch_with(transport, context, &target_url, &probe_headers).await
            else {
                continue;
            };
            if response.status != 200 || !String::from_utf8_lossy(&response.body).contains(marker) {
                continue;
            }
            let header_value = probe_headers
                .iter()
                .find(|(name, _)| name == &header)
                .map(|(_, value)| value.clone())
                .unwrap_or_default();
            return vec![
                CheckFinding {
                    kind: FindingKind::Exposure,
                    severity: Severity::Critical,
                    confidence: Confidence::Confirmed,
                    title: format!("JWT accepts 'alg: {}' without a signature", alg),
                    url: target_url.clone(),
                    detail: serde_json::json!({
                        "check": "jwt-alg-none",
                        "header": header,
                        "header_value": header_value,
                        "marker": marker,
                        "alg": alg,
                    }),
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        "the unsigned token returns the authenticated marker",
                    )),
                }
                .with_exploit(
                    Exploit::new(
                        "Anyone can forge an unsigned token with any claims, impersonating any user including administrators",
                        Proof::JwtAlgNone {
                            marker: marker.to_string(),
                        },
                    )
                    .curl(format!(
                        "curl -s -H '{}' '{}' | grep -o '{}'",
                        header_value, target_url, marker
                    ))
                    .steps(&[
                        "Decode the token, set the header's alg to none, drop the signature",
                        "Send it as the original cookie/authorization header",
                        "The server accepts it and returns authenticated content",
                    ]),
                ),
            ];
        }
        Vec::new()
    }
}

fn find_jwt(headers: &[(String, String)]) -> Option<(String, String)> {
    for (name, value) in headers {
        for candidate in value.split(|c: char| c.is_whitespace() || c == ';' || c == ',') {
            let candidate = candidate.trim().trim_start_matches("Bearer").trim();
            let candidate = candidate.rsplit('=').next().unwrap_or(candidate).trim();
            if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                return Some((name.clone(), candidate.to_string()));
            }
        }
    }
    None
}

fn replace_header_value(
    headers: &[(String, String)],
    from: &str,
    to: &str,
) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.clone(), value.replace(from, to)))
        .collect()
}
