use async_trait::async_trait;

use crate::domain::web::checks::{CheckContext, CheckFinding, Exploit, ExposureCheck, Proof};
use crate::domain::web::finding::{Confidence, FindingKind, Severity};
use crate::domain::web::ports::Transport;
use crate::domain::web::validation::{ValidationMethod, ValidationResult};

struct TakeoverSign {
    needle: &'static str,
    label: &'static str,
    cname_suffixes: &'static [&'static str],
}

const TAKEOVER_SIGNS: &[TakeoverSign] = &[
    TakeoverSign {
        needle: "DEPLOYMENT_NOT_FOUND",
        label: "Vercel deployment not found",
        cname_suffixes: &["vercel-dns.com", "vercel.app", "now.sh"],
    },
    TakeoverSign {
        needle: "There isn't a GitHub Pages site here",
        label: "GitHub Pages unclaimed",
        cname_suffixes: &["github.io", "githubusercontent.com"],
    },
    TakeoverSign {
        needle: "NoSuchBucket",
        label: "object-storage bucket unclaimed",
        cname_suffixes: &[
            "amazonaws.com",
            "storage.googleapis.com",
            "digitaloceanspaces.com",
        ],
    },
    TakeoverSign {
        needle: "No such app",
        label: "platform app unclaimed",
        cname_suffixes: &["herokuapp.com", "herokudns.com"],
    },
    TakeoverSign {
        needle: "This site is not currently available",
        label: "Netlify site unclaimed",
        cname_suffixes: &["netlify.app", "netlify.com"],
    },
    TakeoverSign {
        needle: "project not found",
        label: "provider project not found",
        cname_suffixes: &["surge.sh", "vercel.app", "railway.app", "render.com"],
    },
    TakeoverSign {
        needle: "Fastly error: unknown domain",
        label: "Fastly service unclaimed",
        cname_suffixes: &["fastly.net", "fastlylb.net"],
    },
    TakeoverSign {
        needle: "Web app not found",
        label: "Azure App Service unclaimed",
        cname_suffixes: &[
            "azurewebsites.net",
            "cloudapp.azure.com",
            "trafficmanager.net",
        ],
    },
    TakeoverSign {
        needle: "The gods are wise",
        label: "Pantheon site unclaimed",
        cname_suffixes: &["pantheonsite.io"],
    },
    TakeoverSign {
        needle: "Sorry, this shop is currently unavailable",
        label: "Shopify store unclaimed",
        cname_suffixes: &["myshopify.com", "shops.myshopify.com"],
    },
    TakeoverSign {
        needle: "Help Center Closed",
        label: "Zendesk help center unclaimed",
        cname_suffixes: &["zendesk.com"],
    },
    TakeoverSign {
        needle: "there's nothing here",
        label: "Tumblr blog unclaimed",
        cname_suffixes: &["domains.tumblr.com", "tumblr.com"],
    },
    TakeoverSign {
        needle: "project doesn't exist",
        label: "Readme project unclaimed",
        cname_suffixes: &["readme.io"],
    },
    TakeoverSign {
        needle: "This page is unavailable",
        label: "Instapage page unclaimed",
        cname_suffixes: &["pageserve.co", "secure.pageserve.co"],
    },
    TakeoverSign {
        needle: "Site not found",
        label: "static-host site unclaimed",
        cname_suffixes: &["netlify.app", "netlify.com", "surge.sh", "firebaseapp.com"],
    },
    TakeoverSign {
        needle: "Repository not found",
        label: "Git provider repository unclaimed",
        cname_suffixes: &["bitbucket.io"],
    },
];

fn cname_matches_provider(cname: &str, suffixes: &[&str]) -> bool {
    let normalized = cname.trim().trim_end_matches('.').to_ascii_lowercase();
    suffixes
        .iter()
        .any(|suffix| normalized == *suffix || normalized.ends_with(&format!(".{suffix}")))
}

/// Fingerprints of a hostname that still points at a provider that no longer
/// hosts the site. A match means the resource is unclaimed and can be taken.
#[cfg(test)]
pub fn dangling_fingerprint(status: u16, body: &str) -> Option<&'static str> {
    if status == 0 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    TAKEOVER_SIGNS
        .iter()
        .find(|sign| lower.contains(&sign.needle.to_ascii_lowercase()))
        .map(|sign| sign.label)
}

/// Provider-bound takeover match: requires the CNAME target to belong to the
/// same provider whose dangling body marker appeared, preventing generic 404
/// phrases on unrelated CDNs from firing false positives.
pub fn dangling_for_cname(
    cname: &str,
    status: u16,
    body: &[u8],
) -> Option<(&'static str, &'static str)> {
    if status == 0 {
        return None;
    }
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    TAKEOVER_SIGNS
        .iter()
        .find(|sign| {
            cname_matches_provider(cname, sign.cname_suffixes)
                && lower.contains(&sign.needle.to_ascii_lowercase())
        })
        .map(|sign| (sign.needle, sign.label))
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
        // matching third-party provider by CNAME; on an A-record or mismatched
        // provider it is just an ordinary 404.
        let Some(cname) = context.profile.cname.clone() else {
            return Vec::new();
        };
        let Some((marker, label)) =
            dangling_for_cname(&cname, context.root.status, &context.root.body)
        else {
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
                    "marker": marker,
                }),
                validation: Some(ValidationResult::confirmed(
                    ValidationMethod::Structural,
                    format!("CNAME {cname} matches dangling-provider signature: {label}"),
                )),
            }
            .with_exploit(
                Exploit::new(
                    "The hostname still points at a provider that no longer serves it; whoever claims the resource at the provider takes over the exact hostname",
                    Proof::Takeover {
                        cname,
                        marker: marker.to_string(),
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

    #[test]
    fn cname_binding_rejects_mismatched_providers() {
        assert!(
            dangling_for_cname("cname.vercel-dns.com.", 404, b"DEPLOYMENT_NOT_FOUND").is_some()
        );
        assert!(
            dangling_for_cname("edge.cloudflare.net", 404, b"Site not found").is_none(),
            "generic text on an unrelated CDN must not fire takeover"
        );
    }
}
