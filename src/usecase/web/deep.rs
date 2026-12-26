//! `--deep` directory brute: a curated path list probed against a calibrated
//! host. Every response is filtered through the soft-404 fingerprint so a
//! catch-all 200 never becomes a finding, and the list is hard-capped.

use crate::domain::web::checks::{
    CheckContext, CheckFinding, looks_like_block, looks_like_soft_404,
};
use crate::domain::web::finding::{Confidence, FindingKind, Severity};
use crate::domain::web::ports::{FetchRequest, HttpMethod, Transport};

pub const MAX_DEEP_PATHS: usize = 2000;

pub fn deep_ports() -> Vec<u16> {
    vec![80, 443, 8080, 8443, 22]
}

pub fn deep_paths() -> Vec<&'static str> {
    vec![
        "/admin",
        "/admin/",
        "/admin/login",
        "/admin.php",
        "/administrator",
        "/adminer.php",
        "/manage",
        "/management",
        "/manager",
        "/console",
        "/dashboard",
        "/portal",
        "/cpanel",
        "/webmail",
        "/wp-admin/",
        "/wp-json/",
        "/xmlrpc.php",
        "/user/login",
        "/account/login",
        "/.git/HEAD",
        "/.git/config",
        "/.gitignore",
        "/.svn/entries",
        "/.hg/store",
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.env.backup",
        "/config.json",
        "/config.yml",
        "/config.yaml",
        "/config.php",
        "/settings.py",
        "/appsettings.json",
        "/web.config",
        "/.htaccess",
        "/.htpasswd",
        "/composer.json",
        "/composer.lock",
        "/package.json",
        "/package-lock.json",
        "/yarn.lock",
        "/Dockerfile",
        "/docker-compose.yml",
        "/backup.zip",
        "/backup.sql",
        "/backup.tar.gz",
        "/db.sql",
        "/dump.sql",
        "/database.sql",
        "/site.zip",
        "/www.zip",
        "/app.zip",
        "/src.zip",
        "/backup/",
        "/backups/",
        "/api",
        "/api/",
        "/api/v1",
        "/api/v2",
        "/api/swagger.json",
        "/api-docs",
        "/openapi.json",
        "/swagger-ui.html",
        "/swagger/",
        "/graphql",
        "/graphiql",
        "/.well-known/security.txt",
        "/actuator",
        "/actuator/health",
        "/actuator/env",
        "/actuator/heapdump",
        "/actuator/mappings",
        "/server-status",
        "/server-info",
        "/nginx_status",
        "/phpinfo.php",
        "/info.php",
        "/test.php",
        "/debug",
        "/debug/default/view",
        "/_profiler",
        "/telescope",
        "/horizon",
        "/metrics",
        "/health",
        "/healthz",
        "/status",
        "/version",
        "/v2/api-docs",
        "/phpmyadmin/",
        "/pma/",
        "/mysql/",
        "/adminer/",
        "/dbadmin/",
        "/jenkins/",
        "/jenkins/login",
        "/hudson/",
        "/nacos/",
        "/solr/",
        "/druid/",
        "/grafana/",
        "/kibana/",
        "/prometheus/",
        "/alertmanager/",
        "/uploads/",
        "/files/",
        "/download/",
        "/static/",
        "/assets/",
        "/tmp/",
        "/logs/",
        "/log/",
        "/error.log",
        "/access.log",
        "/debug.log",
        "/app.log",
        "/.aws/credentials",
        "/.ssh/id_rsa",
        "/id_rsa",
        "/.bash_history",
        "/.npmrc",
        "/.dockercfg",
        "/crossdomain.xml",
        "/clientaccesspolicy.xml",
        "/sitemap.xml",
        "/robots.txt",
        "/.DS_Store",
        "/Thumbs.db",
        "/elmah.axd",
        "/trace.axd",
        "/web.config.bak",
    ]
}

pub async fn brute<S: AsRef<str>>(
    transport: &dyn Transport,
    context: &CheckContext<'_>,
    paths: &[S],
) -> Vec<CheckFinding> {
    use futures::StreamExt;
    let base = context.base_url.trim_end_matches('/');

    futures::stream::iter(paths.iter().take(MAX_DEEP_PATHS))
        .map(|path| async move {
            let path = path.as_ref();
            let url = format!("{}{}", base, path);
            let request = FetchRequest {
                method: HttpMethod::Get,
                body: None,
                url: url.clone(),
                timeout: context.timeout,
                max_body: context.max_body,
                headers: context.headers.to_vec(),
            };
            let response = transport.fetch(&request).await.ok()?;
            if looks_like_soft_404(&response, context.calibration) || looks_like_block(&response) {
                return None;
            }

            let (severity, confidence) = match response.status {
                200 => (Severity::Low, Confidence::Likely),
                401 | 403 => (Severity::Info, Confidence::Likely),
                301 | 302 | 307 | 308 => (Severity::Info, Confidence::Candidate),
                _ => return None,
            };

            Some(
                CheckFinding {
                    kind: FindingKind::Exposure,
                    severity,
                    confidence,
                    title: format!("Interesting path: {}", path),
                    url,
                    detail: serde_json::json!({
                        "check": "deep",
                        "path": path,
                        "status": response.status,
                        "size": response.body.len(),
                    }),
                    // A fuzz hit is a lead, not proof: no "confirmed" label until
                    // something independent backs it.
                    validation: None,
                }
                .note(),
            )
        })
        .buffer_unordered(8)
        .filter_map(|item| async move { item })
        .collect()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_paths_are_unique_and_bounded() {
        let paths = deep_paths();
        assert!(paths.len() >= 100);
        assert!(paths.len() <= MAX_DEEP_PATHS);
        let unique: std::collections::HashSet<_> = paths.iter().collect();
        assert_eq!(unique.len(), paths.len(), "duplicate deep path");
        assert!(paths.iter().all(|path| path.starts_with('/')));
    }

    use crate::domain::web::checks::Calibration;
    use crate::domain::web::checks::HostProfile;
    use crate::domain::web::ports::{FetchError, FetchResponse};
    use async_trait::async_trait;

    struct FixtureTransport;

    #[async_trait]
    impl Transport for FixtureTransport {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            let (status, body): (u16, &[u8]) = if request.url.ends_with("/admin") {
                (
                    200,
                    b"a real distinct admin panel page: dashboard, users, settings, and logs"
                        .as_slice(),
                )
            } else {
                (200, b"xxxxx")
            };
            Ok(FetchResponse {
                status,
                final_url: request.url.clone(),
                headers: Vec::new(),
                body: body.to_vec(),
                truncated: false,
                out_of_scope_redirect: None,
                elapsed_ms: 1,
            })
        }
    }

    fn calibration() -> Calibration {
        use sha2::{Digest, Sha256};
        Calibration {
            hostname: "example.com".to_string(),
            soft404_status: 200,
            soft404_size: 5,
            soft404_hash: hex::encode(Sha256::digest(b"xxxxx")),
            waf: None,
            auth_wall: false,
            calibrated_at: "2026-12-08T00:00:00Z".to_string(),
            expires_at: "2026-12-15T00:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn brute_drops_the_soft_404_and_keeps_the_real_hit() {
        let root = FetchResponse {
            status: 200,
            final_url: "https://example.com/".to_string(),
            headers: Vec::new(),
            body: b"root".to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        };
        let calibration = calibration();
        let context = CheckContext {
            base_url: "https://example.com",
            root: &root,
            calibration: &calibration,
            profile: HostProfile::default(),
            timeout: std::time::Duration::from_secs(5),
            max_body: 4096,
            injection_points: &[],
            headless: false,
            headers: &[],
            replay: false,
            auth_marker: None,
            secondary: None,
            pages: &[],
        };
        let findings = brute(&FixtureTransport, &context, &["/admin", "/random"]).await;
        assert_eq!(findings.len(), 1, "only the real page may surface");
        assert!(findings[0].url.ends_with("/admin"));
    }
}
