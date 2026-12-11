use super::*;

const ADMIN_PATHS: &[&str] = &[
    "/admin",
    "/admin/login",
    "/administrator",
    "/wp-admin/",
    "/wp-login.php",
    "/studio",
    "/cms",
    "/dashboard",
];

/// External CMS/studio hosts a public site redirects its admin surface to.
/// A hit here is the "apple/admin → sanity.studio" class: the brand domain
/// hands anonymous visitors a live path into the content backend.
const CMS_HOSTS: &[&str] = &[
    "sanity.studio",
    "contentful.com",
    "strapi.io",
    "prismic.io",
    "storyblok.com",
    "wordpress.com",
    "wpengine.com",
    "ghost.io",
];

/// Admin-surface probe. Emits on a redirect into a known CMS/studio host, or a
/// real (non-soft-404) login form. A SPA that answers every path with 200 is
/// the decoy that must stay silent.
pub struct AdminExposeCheck;

#[async_trait]
impl ExposureCheck for AdminExposeCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        let base = context.base_url.trim_end_matches('/');
        let mut findings = Vec::new();

        for path in ADMIN_PATHS {
            let url = format!("{}{}", base, path);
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

            if (300..400).contains(&response.status) {
                let location = response
                    .out_of_scope_redirect
                    .as_deref()
                    .or_else(|| header(&response.headers, "location"));
                let Some(studio) = location.and_then(host_of).filter(|host| is_cms_host(host))
                else {
                    continue;
                };
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::Info,
                        confidence: Confidence::Confirmed,
                        title: format!(
                            "Admin surface '{}' redirects to external CMS '{}'",
                            path, studio
                        ),
                        url: url.clone(),
                        detail: serde_json::json!({
                            "check": "admin-expose",
                            "path": path,
                            "location": location,
                            "cms": studio,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            format!("{} redirects off-site to {}", response.status, studio),
                        )),
                    }
                    .note(),
                );
                continue;
            }

            if response.status == 200 && response_body_has_login_form(&response) {
                if looks_like_soft_404(&response, context.calibration) {
                    continue;
                }
                // The app answering `/admin` with a redirect to its SSO/login
                // gate is *protecting* the surface. The 200 login form that
                // follows belongs to the gate, not to an exposed panel.
                if is_auth_gate_redirect(&url, &response.final_url) {
                    continue;
                }
                findings.push(
                    CheckFinding {
                        kind: FindingKind::Exposure,
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        title: format!("Admin/login panel exposed at '{}'", path),
                        url: url.clone(),
                        detail: serde_json::json!({
                            "check": "admin-expose",
                            "path": path,
                            "status": response.status,
                        }),
                        validation: Some(ValidationResult::confirmed(
                            ValidationMethod::Structural,
                            "200 with a password login form",
                        )),
                    }
                    .with_exploit(
                        Exploit::new(
                            "An unlinked login panel is exposed to the internet; it is the credential-attack surface and often has weaker auth",
                            Proof::BodyContains {
                                marker: "type=\"password\"".to_string(),
                            },
                        )
                        .curl(format!("curl -s '{}' | grep -i password", url))
                        .steps(&[
                            "Open the admin path",
                            "Enumerate usernames and try default/leaked credentials (respect lockout)",
                        ]),
                    ),
                );
            }
        }

        findings
    }
}

/// True when the request was redirected onto an authentication gate instead of
/// served directly: the app is protecting the admin path, not exposing a panel.
fn is_auth_gate_redirect(requested: &str, final_url: &str) -> bool {
    if final_url.is_empty() || bare_url(final_url) == bare_url(requested) {
        return false;
    }
    let path = bare_url(final_url).to_ascii_lowercase();
    const GATES: &[&str] = &[
        "/authenticate",
        "/sso",
        "/login",
        "/signin",
        "/sign-in",
        "/oauth",
        "/saml",
        "/auth/",
        "/adfs",
        "/cas/",
    ];
    GATES.iter().any(|gate| path.contains(gate))
}

fn bare_url(u: &str) -> &str {
    u.split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
}

fn is_cms_host(host: &str) -> bool {
    CMS_HOSTS
        .iter()
        .any(|cms| host == *cms || host.ends_with(&format!(".{}", cms)))
}

fn response_body_has_login_form(response: &FetchResponse) -> bool {
    let body = String::from_utf8_lossy(&response.body).to_ascii_lowercase();
    let has_password = body.contains("type=\"password\"") || body.contains("type='password'");
    let has_label = ["sign in", "log in", "login", "admin", "dashboard"]
        .iter()
        .any(|word| body.contains(word));
    has_password && has_label
}
