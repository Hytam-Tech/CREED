use async_trait::async_trait;

use crate::domain::web::checks::{CheckContext, CheckFinding, Exploit, ExposureCheck, Proof};
use crate::domain::web::finding::{Confidence, FindingKind, Severity};
use crate::domain::web::ports::Transport;
use crate::domain::web::validation::{ValidationMethod, ValidationResult};

/// Fingerprints of a hostname that still points at a provider that no longer
/// hosts the site. A match means the resource is unclaimed and can be taken.
pub fn dangling_fingerprint(status: u16, body: &str) -> Option<&'static str> {
    if status == 0 {
        return None;
    }
    const SIGNS: &[(&str, &str)] = &[
        ("DEPLOYMENT_NOT_FOUND", "Vercel deployment not found"),
        (
            "There isn't a GitHub Pages site here",
            "GitHub Pages unclaimed",
        ),
        ("NoSuchBucket", "object-storage bucket unclaimed"),
        ("No such app", "platform app unclaimed"),
        (
            "This site is not currently available",
            "Netlify site unclaimed",
        ),
        ("project not found", "provider project not found"),
        ("Fastly error: unknown domain", "Fastly service unclaimed"),
        ("Web app not found", "Azure App Service unclaimed"),
        ("The gods are wise", "Pantheon site unclaimed"),
        (
            "Sorry, this shop is currently unavailable",
            "Shopify store unclaimed",
        ),
        ("Help Center Closed", "Zendesk help center unclaimed"),
        ("there's nothing here", "Tumblr blog unclaimed"),
        ("project doesn't exist", "Readme project unclaimed"),
        ("This page is unavailable", "Instapage page unclaimed"),
        ("Site not found", "static-host site unclaimed"),
        ("Repository not found", "Git provider repository unclaimed"),
    ];
    let lower = body.to_ascii_lowercase();
    SIGNS
        .iter()
        .find(|(needle, _)| lower.contains(&needle.to_ascii_lowercase()))
        .map(|(_, label)| *label)
}

pub fn served_dangling(status: u16, body: &[u8]) -> Option<&'static str> {
    dangling_fingerprint(status, &String::from_utf8_lossy(body))
}

pub struct TakeoverCheck;

#[async_trait]
impl ExposureCheck for TakeoverCheck {
    async fn run(
        &self,
        context: &CheckContext<'_>,
        _transport: &dyn Transport,
    ) -> Vec<CheckFinding> {
        // A dangling signature only means takeover when the name is delegated to a
        // third-party provider by CNAME; on an A-record host it is just a 404.
        let Some(cname) = context.profile.cname.clone() else {
            return Vec::new();
        };
        let Some(label) = served_dangling(context.root.status, &context.root.body) else {
            return Vec::new();
        };
        vec![
            CheckFinding {
                kind: FindingKind::Exposure,
                severity: Severity::High,
                confidence: Confidence::Likely,
                title: format!("Subdomain takeover candidate: {}", label),
                url: context.base_url.to_string(),
                detail: serde_json::json!({
                    "check": "takeover",
                    "cname": cname,
                    "signature": label,
                }),
                validation: Some(ValidationResult::confirmed(
                    ValidationMethod::Structural,
                    format!("served body matches a dangling-provider signature: {}", label),
                )),
            }
            .with_exploit(
                Exploit::new(
                    "The hostname still points at a provider that no longer serves it; whoever claims the resource at the provider takes over the exact hostname",
                    Proof::PathSignature {
                        signature: "takeover".to_string(),
                    },
                )
                .curl(format!("curl -s '{}'", context.base_url))
                .steps(&[
                    "Confirm the resource is unclaimed at the provider named by the CNAME",
                    "Register the same app, bucket, or site name there",
                    "The brand hostname then serves attacker-controlled content",
                ]),
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_dangling_provider_fingerprints() {
        assert_eq!(
            dangling_fingerprint(404, "<html>DEPLOYMENT_NOT_FOUND</html>"),
            Some("Vercel deployment not found")
        );
        assert_eq!(
            dangling_fingerprint(404, "There isn't a GitHub Pages site here."),
            Some("GitHub Pages unclaimed")
        );
        assert_eq!(
            dangling_fingerprint(403, "<Code>NoSuchBucket</Code>"),
            Some("object-storage bucket unclaimed")
        );
        assert_eq!(
            dangling_fingerprint(200, "deployment_not_found"),
            Some("Vercel deployment not found")
        );
        // Extended provider set.
        assert_eq!(
            dangling_fingerprint(500, "Fastly error: unknown domain: cdn.example.com"),
            Some("Fastly service unclaimed")
        );
        assert_eq!(
            dangling_fingerprint(404, "Error 404 - Web app not found."),
            Some("Azure App Service unclaimed")
        );
        assert_eq!(
            dangling_fingerprint(404, "Sorry, this shop is currently unavailable."),
            Some("Shopify store unclaimed")
        );
        assert_eq!(
            dangling_fingerprint(404, "The gods are wise, but do not know of the site"),
            Some("Pantheon site unclaimed")
        );
    }

    #[test]
    fn ignores_live_pages_and_status_zero() {
        assert_eq!(dangling_fingerprint(200, "<html>Welcome home</html>"), None);
        assert_eq!(dangling_fingerprint(0, "DEPLOYMENT_NOT_FOUND"), None);
    }
}
