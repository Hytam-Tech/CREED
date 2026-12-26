use super::*;

pub struct CookieCheck;

#[async_trait]
impl ExposureCheck for CookieCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        _transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let https = context.base_url.starts_with("https://");
        let base = format!("{}/", context.base_url.trim_end_matches('/'));

        for (name, value) in &context.root.headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let Some(cookie) = crate::domain::web::cookies::parse_set_cookie(value) else {
                continue;
            };
            let cookie_name = cookie.name.clone();
            let raw_value = value
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .map(|(_, value)| value.trim())
                .unwrap_or("");

            for ip in crate::domain::web::cookie_intel::internal_ips(&cookie_name, raw_value) {
                let title = format!("Cookie '{}' discloses internal IP {}", cookie_name, ip);
                if !seen.insert(title.clone()) {
                    continue;
                }
                findings.push(CheckFinding {
                    kind: FindingKind::Exposure,
                    severity: Severity::Low,
                    confidence: Confidence::Confirmed,
                    title,
                    url: base.clone(),
                    detail: serde_json::json!({
                        "check": "cookie-topology",
                        "cookie": cookie_name,
                        "internal_ip": ip,
                    }),
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        "private IPv4 address embedded in cookie value",
                    )),
                });
            }

            let mut push = |severity: Severity,
                            title: String,
                            flag: Option<&str>,
                            detail: serde_json::Value| {
                if !seen.insert(title.clone()) {
                    return;
                }
                let finding = CheckFinding {
                    kind: FindingKind::Misconfig,
                    severity,
                    confidence: Confidence::Confirmed,
                    title,
                    url: base.clone(),
                    detail,
                    validation: Some(ValidationResult::confirmed(
                        ValidationMethod::Structural,
                        "Set-Cookie attributes",
                    )),
                };
                let finding = match flag {
                    Some(flag) => finding.with_exploit(
                        Exploit::new(
                            "A weakly-scoped cookie can be read by scripts or sent in the clear, defeating session protection",
                            Proof::CookieMissingFlag {
                                name: cookie_name.clone(),
                                flag: flag.to_string(),
                            },
                        )
                        .curl(format!(
                            "curl -s -D- '{}' | grep -i set-cookie",
                            base.trim_end_matches('/')
                        )),
                    ),
                    None => finding,
                };
                findings.push(finding);
            };

            if https && !cookie.secure {
                push(
                    Severity::Medium,
                    format!("Cookie '{}' missing Secure flag", cookie_name),
                    Some("secure"),
                    serde_json::json!({"check": "cookie", "cookie": cookie_name, "flag": "secure"}),
                );
            }
            if !cookie.http_only {
                push(
                    Severity::Low,
                    format!("Cookie '{}' missing HttpOnly flag", cookie_name),
                    Some("httponly"),
                    serde_json::json!({"check": "cookie", "cookie": cookie_name, "flag": "httponly"}),
                );
            }
            match cookie.same_site.as_deref() {
                None => push(
                    Severity::Low,
                    format!("Cookie '{}' missing SameSite", cookie_name),
                    Some("samesite"),
                    serde_json::json!({"check": "cookie", "cookie": cookie_name, "flag": "samesite"}),
                ),
                Some("none") if !cookie.secure => push(
                    Severity::High,
                    format!("Cookie '{}' uses SameSite=None without Secure", cookie_name),
                    None,
                    serde_json::json!({
                        "check": "cookie",
                        "cookie": cookie_name,
                        "flag": "samesite-none-insecure"
                    }),
                ),
                _ => {}
            }
            if cookie.name.starts_with("__Host-")
                && (!cookie.secure
                    || cookie.path.as_deref() != Some("/")
                    || cookie.domain.is_some())
            {
                push(
                    Severity::Medium,
                    format!("Cookie '{}' violates the __Host- prefix rules", cookie_name),
                    None,
                    serde_json::json!({"check": "cookie", "cookie": cookie_name, "flag": "__host__"}),
                );
            }
            if cookie.name.starts_with("__Secure-") && !cookie.secure {
                push(
                    Severity::Medium,
                    format!(
                        "Cookie '{}' violates the __Secure- prefix rules",
                        cookie_name
                    ),
                    None,
                    serde_json::json!({"check": "cookie", "cookie": cookie_name, "flag": "__secure__"}),
                );
            }
        }

        findings
    }
}

pub struct CookieSignatureCheck;

#[async_trait]
impl ExposureCheck for CookieSignatureCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let mut findings = Vec::new();
        let base = format!("{}/", context.base_url.trim_end_matches('/'));

        for (name, header) in &context.root.headers {
            if !name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let pair = header.split(';').next().unwrap_or(header);
            let Some((cookie_name, value)) = pair.split_once('=') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let matched = verify_cookie_value(value)
                .map(|matched| (matched, value.to_string()))
                .or_else(|| {
                    urlencoding::decode(value)
                        .ok()
                        .filter(|decoded| decoded != value)
                        .and_then(|decoded| {
                            let owned = decoded.into_owned();
                            verify_cookie_value(&owned).map(|matched| (matched, owned))
                        })
                });
            let Some((matched, matched_input)) = matched else {
                continue;
            };

            let session = (matched.scheme == "django")
                .then(|| crate::domain::web::cookie_verify::decode_django_session(&matched_input))
                .flatten();

            let (title, validation) =
                match replay_cookie(context, transport, cookie_name.trim(), value).await {
                    Some(marker) => (
                        format!(
                            "Cookie '{}' replay grants authenticated access ({})",
                            cookie_name.trim(),
                            matched.scheme
                        ),
                        ValidationResult::confirmed(
                            ValidationMethod::Replay,
                            format!("replayed cookie surfaced '{}'", marker),
                        ),
                    ),
                    None => (
                        format!(
                            "Cookie '{}' signed with a weak {} secret",
                            cookie_name.trim(),
                            matched.scheme
                        ),
                        ValidationResult::confirmed(
                            ValidationMethod::OfflineHmac,
                            format!(
                                "{} signature recomputed with a known secret",
                                matched.scheme
                            ),
                        ),
                    ),
                };

            findings.push(CheckFinding {
                kind: FindingKind::Misconfig,
                severity: Severity::Critical,
                confidence: Confidence::Confirmed,
                title,
                url: base.clone(),
                detail: serde_json::json!({
                    "check": "cookie-signature",
                    "cookie": cookie_name.trim(),
                    "scheme": matched.scheme,
                    "secret": matched.secret,
                    "session": session,
                }),
                validation: Some(validation),
            });
        }

        findings
    }
}

/// Replay a verified cookie against the target. Only claims a hit when replay is
/// enabled, an auth marker is configured, the marker is absent from the
/// unauthenticated root, and it appears in the replayed body — so a generic
/// "the response changed" never masquerades as access. Returns the marker on
/// success.
async fn replay_cookie(
    context: &CheckContext<'_>,
    transport: &dyn Transport,
    cookie_name: &str,
    value: &str,
) -> Option<String> {
    if !context.replay {
        return None;
    }
    let marker = context.auth_marker.filter(|marker| !marker.is_empty())?;
    if body_contains(context.root, marker) {
        return None;
    }

    let mut headers = context.headers.to_vec();
    headers.push(("Cookie".to_string(), format!("{}={}", cookie_name, value)));
    let request = FetchRequest {
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
        url: context.base_url.to_string(),
        timeout: context.timeout,
        max_body: context.max_body,
        headers,
    };
    let replayed = transport.fetch(&request).await.ok()?;
    (replayed.status == 200 && body_contains(&replayed, marker)).then(|| marker.to_string())
}
