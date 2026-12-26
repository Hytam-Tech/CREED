use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use wiremock::matchers::{any, body_string_contains, header, header_regex, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::domain::web::auth::AuthContext;
use crate::domain::web::engagement::{Engagement, Profile};
use crate::domain::web::finding::FindingKind;
use crate::domain::web::ports::{FindingsStore, PortScanner, ResolveError, ResolvedHost, Resolver};
use crate::domain::web::scope::Scope;
use crate::domain::web::target::{Scheme, Target};
use crate::infra::web::fetch::http::HttpTransport;
use crate::infra::web::secrets::CreedSecrets;
use crate::infra::web::source::inventory::StaticSource;
use crate::infra::web::store::sqlite::SqliteStore;
use crate::usecase::web::run_scan::{ScanConfig, ScanDeps, scan_one};

const HOST: &str = "fixture.local";
const ENGAGEMENT_ID: &str = "accuracy";
const AUTH_MARKER: &str = "ACME ADMIN DASHBOARD";
const EXPRESS_SIGNED: &str = "s:alice.Q2DGe8gQJRFARFeNfE6ODwL9DK6Z8i1gM5Do+dyYiPg";
const TOMCAT_BASIC: &str = "Basic dG9tY2F0OnRvbWNhdA==";

/// Deliberately large so the fixed-size soft-404 tolerance (±5%) cannot swallow
/// any real 200 response byte-count.
fn soft_404_body() -> String {
    let filler = "<p>The page you requested could not be found on this server.</p>".repeat(20);
    format!(
        "<!doctype html><html><head><title>Not Found</title></head><body>{filler}</body></html>"
    )
}

fn root_body() -> String {
    "<!doctype html><html><head><title>Fixture Home</title></head><body>\
     <h1>Welcome</h1><p>Nothing sensitive here.</p>\
     <form action=\"/search\" method=\"get\"><input type=\"text\" name=\"q\"></form>\
     <script src=\"/app.js\"></script>\
     <pre>OPENAI_API_KEY=sk-your-key-here</pre>\
     </body></html>"
        .to_string()
}

fn env_body() -> String {
    "OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef\n".to_string()
}

struct FixtureResolver;

#[async_trait]
impl Resolver for FixtureResolver {
    async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError> {
        if host == HOST {
            Ok(ResolvedHost {
                host: HOST.to_string(),
                ip: Some("127.0.0.1".to_string()),
                cname: None,
            })
        } else {
            // Any other name (including the wildcard probe) must fail, or the
            // scan treats the fixture as wildcard DNS and skips the target.
            Err(ResolveError::Lookup("nxdomain".to_string()))
        }
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, ResolveError> {
        match name {
            "fixture.local" => Ok(vec!["v=spf1 +all".to_string()]),
            "_dmarc.fixture.local" => Ok(vec!["v=DMARC1; p=none".to_string()]),
            _ => Err(ResolveError::Lookup("nxdomain".to_string())),
        }
    }

    async fn cname(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(Vec::new())
    }
}

struct FixedPorts;

#[async_trait]
impl PortScanner for FixedPorts {
    async fn open_ports(&self, _host: &str, _ports: &[u16], _timeout: Duration) -> Vec<u16> {
        vec![22, 8080]
    }
}

async fn mount_fixture(server: &MockServer) {
    let soft = soft_404_body();
    let html = "text/html";

    Mock::given(method("GET"))
        .and(path("/"))
        .and(header_regex("cookie", "connect\\.sid="))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", html)
                .set_body_string(format!("<html><body>{AUTH_MARKER}</body></html>")),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", html)
                .insert_header("server", "nginx/1.15.0")
                .append_header("set-cookie", "sid=abc123; Path=/")
                .append_header("set-cookie", "__Host-token=abc123; Path=/")
                .append_header(
                    "set-cookie",
                    format!("connect.sid={EXPRESS_SIGNED}; Path=/"),
                )
                .insert_header("access-control-allow-origin", "*")
                .insert_header("access-control-allow-credentials", "true")
                .set_body_string(root_body()),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("TRACE"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("TRACE / HTTP/1.1\r\nHost: x"))
        .with_priority(1)
        .mount(server)
        .await;

    let files: Vec<(&str, Vec<u8>, &str)> = vec![
        ("/.env", env_body().into_bytes(), "text/plain"),
        (
            "/.git/HEAD",
            b"ref: refs/heads/main\n".to_vec(),
            "text/plain",
        ),
        (
            "/.git/config",
            b"[core]\n\trepositoryformatversion = 0\n".to_vec(),
            "text/plain",
        ),
        (
            "/actuator/env",
            br#"{"_links":{"self":{"href":"/actuator"},"env":{"href":"/actuator/env"}}}"#.to_vec(),
            "application/json",
        ),
        (
            "/server-status",
            b"Apache Server Status for fixture.local".to_vec(),
            "text/html",
        ),
        (
            "/.DS_Store",
            b"\x00\x00\x00\x01Bud1 fixture".to_vec(),
            "application/octet-stream",
        ),
    ];
    for (probe, body, content_type) in files {
        Mock::given(method("GET"))
            .and(path(probe))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", content_type)
                    .set_body_bytes(body),
            )
            .with_priority(1)
            .mount(server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/app.js"))
        .respond_with(ResponseTemplate::new(200).set_body_string(concat!(
            "const token = \"ghp_",
            "9kM4pW8qZ2rV5tB7yN3uC6eA1sD0fG2hJ4lK\";\nfetch(\"/api/products\");\n"
        )))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/app.js.map"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"version":3,"file":"app.js","mappings":"AAAA","sources":["app.js"]}"#,
        ))
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/products"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(r#"{"products":[{"id":1,"price":9}]}"#),
        )
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/missing"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", html)
                .set_body_string("<!doctype html><html><body>Page not found</body></html>"),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/search"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            "<html><body>results for \"><creedx></body></html>",
            "text/html",
        ))
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/studio"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "https://fixture.sanity.studio/"),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/manager/html"))
        .and(header("authorization", TOMCAT_BASIC))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<html><h1>Tomcat Web Application Manager</h1></html>"),
        )
        .with_priority(1)
        .expect(1..)
        .named("tomcat default credential accepted")
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/manager/html"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("www-authenticate", "Basic realm=\"Tomcat Manager\"")
                .set_body_string("401 Unauthorized"),
        )
        .with_priority(2)
        .expect(1..)
        .named("tomcat refuses anonymous access")
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/login"))
        .and(body_string_contains("user=admin&password=admin"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "grafana_session=abc123; Path=/")
                .set_body_string("<html>Grafana</html>"),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/nacos/v1/auth/login"))
        .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
        .with_priority(1)
        .expect(1..)
        .named("nacos refuses the default credential")
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/wp-login.php"))
        .respond_with(ResponseTemplate::new(429).set_body_string("locked out"))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/j_spring_security_check"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/login?error=1"))
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/admin"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("www-authenticate", "Basic realm=\"admin\"")
                .set_body_string("401 Unauthorized"),
        )
        .with_priority(1)
        .mount(server)
        .await;

    for decoy in ["/.env.production", "/backup.zip"] {
        Mock::given(method("GET"))
            .and(path(decoy))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", html)
                    .set_body_string("<!doctype html><html><body>Page not found</body></html>"),
            )
            .with_priority(1)
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/phpinfo.php"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cf-mitigated", "challenge")
                .set_body_string("Just a moment..."),
        )
        .with_priority(1)
        .mount(server)
        .await;

    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", html)
                .set_body_string(soft),
        )
        .with_priority(255)
        .mount(server)
        .await;
}

struct FixtureRun {
    stats: crate::usecase::web::run_scan::ScanStats,
    findings: Vec<crate::domain::web::finding::Finding>,
    store: Arc<SqliteStore>,
    _dir: tempfile::TempDir,
}

async fn run_fixture() -> FixtureRun {
    let server = MockServer::start().await;
    mount_fixture(&server).await;

    let anonymous = reqwest::get(format!("{}/manager/html", server.uri()))
        .await
        .expect("anonymous probe");
    assert_eq!(
        anonymous.status(),
        401,
        "fixture admin panel is not actually locked"
    );

    let run = run_on(&server).await;
    assert!(
        !run.findings.is_empty(),
        "baseline scan produced no findings"
    );
    run
}

async fn run_on(server: &MockServer) -> FixtureRun {
    run_on_with_seed(server, None).await
}

async fn run_on_with_seed(server: &MockServer, seed: Option<u64>) -> FixtureRun {
    let scope = Scope::from_hosts([HOST]);
    let target = Target::new(HOST, Scheme::Http, Some(server.address().port()));
    let transport = HttpTransport::with_origin(scope.clone(), HOST, &[*server.address()], false)
        .expect("origin-pinned transport");

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("creed.db")).expect("store"));
    let engagement = Engagement {
        id: ENGAGEMENT_ID.to_string(),
        client: "fixture".to_string(),
        profile: Profile::Client,
        scope,
    };
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");

    let secrets = Arc::new(CreedSecrets::new());
    let detector: Arc<dyn crate::domain::web::ports::SecretDetector> = secrets.clone();
    let verifier: Arc<dyn crate::domain::web::ports::SecretVerifier> = secrets;
    let deps = ScanDeps {
        source: Arc::new(StaticSource::new(target.clone())),
        resolver: Arc::new(FixtureResolver),
        transport: Arc::new(transport),
        store: store.clone(),
        detector,
        verifier,
        port_scan: Arc::new(FixedPorts),
        cloud_transport: Arc::new(HttpTransport::new(Scope::allow_all()).expect("cloud transport")),
    };
    let config = ScanConfig {
        engagement,
        concurrency: 1,
        timeout: Duration::from_secs(10),
        max_body: 1 << 20,
        verify_secrets: false,
        resume: false,
        checks: true,
        verbose: false,
        depth: 0,
        max_pages: 10,
        max_time: None,
        replay_cookies: true,
        auth_marker: Some(AUTH_MARKER.to_string()),
        auth: AuthContext::empty(),
        auth_b: AuthContext::empty(),
        intrusive: true,
        deep: true,
        cloud: false,
        headless: false,
        seed,
        throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
        only_checks: Vec::new(),
        exclude_checks: Vec::new(),
        exclude_paths: Vec::new(),
        wordlist: None,
        ports: None,
    };

    let stats = scan_one(&deps, &config, target.clone()).await;
    let findings = store
        .load_findings(ENGAGEMENT_ID)
        .await
        .expect("load findings");

    assert_eq!(stats.failed, 0, "scan failed: {:?}", stats.errors);
    // Every saved record is either a surfaced finding or a demoted note.
    assert_eq!(
        stats.findings + stats.notes,
        findings.len(),
        "stats and store disagree"
    );
    FixtureRun {
        stats,
        findings,
        store,
        _dir: dir,
    }
}

fn finding_keys(
    findings: &[crate::domain::web::finding::Finding],
) -> std::collections::BTreeSet<String> {
    findings
        .iter()
        .map(|finding| format!("{}|{}", finding.title, path_of(&finding.url)))
        .collect()
}

fn path_of(url: &str) -> &str {
    match url.find("://") {
        Some(scheme) => {
            let rest = &url[scheme + 3..];
            rest.find('/').map(|slash| &rest[slash..]).unwrap_or("/")
        }
        None => url,
    }
}

async fn scan_with_seed(seed: u64) -> std::collections::BTreeSet<String> {
    let server = MockServer::start().await;
    mount_fixture(&server).await;
    let _ = reqwest::get(format!("{}/manager/html", server.uri())).await;
    finding_keys(&run_on_with_seed(&server, Some(seed)).await.findings)
}

#[tokio::test]
async fn same_seed_yields_identical_findings() {
    let first = scan_with_seed(7).await;
    let second = scan_with_seed(7).await;
    assert_eq!(first, second, "same seed produced a different finding set");
    assert!(!first.is_empty(), "stability fixture produced no findings");
}

#[tokio::test]
async fn pipeline_recalls_every_planted_finding() {
    let run = run_fixture().await;
    assert_eq!(
        run.stats.skipped, 0,
        "target skipped: {:?}",
        run.stats.errors
    );
    let findings = run.findings;
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();

    let expected = [
        "Exposed .env file",
        "Exposed .git/HEAD",
        "Exposed .git/config",
        "Exposed Spring Boot actuator env",
        "Exposed Apache server-status",
        "Exposed .DS_Store",
        "Missing Content-Security-Policy",
        "Missing clickjacking protection",
        "Server header disclosed",
        "CORS allows credentialed cross-origin reads",
        "HTTP TRACE is enabled",
        "Cookie 'sid' missing HttpOnly flag",
        "Cookie '__Host-token' violates the __Host- prefix rules",
        "Cookie 'connect.sid' replay grants authenticated access (express)",
        "JavaScript source map exposed",
        "Unauthenticated API endpoint returns JSON",
        "Admin surface '/studio' redirects to external CMS",
        "Reflected XSS via 'q' parameter",
        "Default credentials accepted: Tomcat Manager",
        "Default credentials accepted: Grafana",
        "Open TCP ports: 2",
        "SPF allows all senders for fixture.local",
        "DMARC policy is monitor-only for fixture.local",
    ];

    let missing: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|want| !titles.iter().any(|have| have.contains(want)))
        .collect();
    assert!(
        missing.is_empty(),
        "recall miss: {missing:?}\nstored titles: {titles:#?}"
    );

    assert!(
        titles.iter().any(|t| t.contains("GraphQL introspection")),
        "GraphQL introspection finding missing: {titles:#?}"
    );

    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("replay grants authenticated access")),
        "cookie replay access not proven: {titles:#?}"
    );

    assert!(
        findings
            .iter()
            .any(|f| f.kind == FindingKind::Secret && f.url.ends_with("/app.js")),
        "JS bundle secret not detected"
    );

    println!(
        "accuracy: recall={}/{}",
        expected.len() + 2,
        expected.len() + 2
    );
}

#[tokio::test]
async fn pipeline_keeps_every_decoy_silent() {
    let run = run_fixture().await;
    assert_eq!(
        run.stats.skipped, 0,
        "target skipped: {:?}",
        run.stats.errors
    );
    let findings = run.findings;

    let decoys = ["/.env.production", "/backup.zip", "/admin"];
    for finding in &findings {
        if decoys.iter().any(|decoy| finding.url.ends_with(decoy)) {
            let deep_path = finding.detail.get("check").and_then(|v| v.as_str()) == Some("deep")
                && finding.title.starts_with("Interesting path:");
            assert!(
                deep_path,
                "decoy produced a real finding: {} @ {} ({:?})",
                finding.title, finding.url, finding.severity
            );
        }
    }

    assert!(
        !findings.iter().any(|f| f.url.ends_with("/phpinfo.php")),
        "CDN challenge page was reported"
    );

    assert!(
        !findings
            .iter()
            .any(|f| f.kind == FindingKind::Secret && f.url.ends_with('/')),
        "placeholder secret fired on the homepage"
    );

    for finding in &findings {
        if finding.title.contains("Default credentials accepted") {
            assert!(
                finding.title.ends_with("Tomcat Manager") || finding.title.ends_with("Grafana"),
                "fabricated bypass: {}",
                finding.title
            );
        }
    }
    assert!(
        !findings
            .iter()
            .any(|f| f.title.contains("Default credentials accepted: Nacos")
                || f.title.contains("Default credentials accepted: WordPress")
                || f.title.contains("Default credentials accepted: Jenkins")),
        "a locked panel was reported as bypassed"
    );

    let placeholder_leak = findings.iter().any(|f| {
        f.kind == FindingKind::Secret
            && f.detail
                .get("value_masked")
                .and_then(|v| v.as_str())
                .is_some_and(|masked| masked.contains("your-key-here"))
    });
    assert!(!placeholder_leak, "placeholder secret leaked into findings");

    println!(
        "accuracy: precision=decoy-free (findings={})",
        findings.len()
    );
}

fn titles(findings: &[crate::domain::web::finding::Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.title.as_str()).collect()
}

#[tokio::test]
async fn a_cloudflare_challenge_is_blocked_not_scanned() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cf-mitigated", "challenge")
                .insert_header("cf-ray", "8a1b2c3d4e5f")
                .insert_header("server", "cloudflare")
                .insert_header("content-type", "text/html")
                .set_body_string(
                    "<html><title>Just a moment...</title>Attention Required! | Cloudflare</html>",
                ),
        )
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert_eq!(run.stats.skipped, 1, "blocked host not counted as skipped");
    assert!(
        run.findings.is_empty(),
        "challenge page leaked findings: {:#?}",
        titles(&run.findings)
    );
    let status = run
        .store
        .target_status(ENGAGEMENT_ID, HOST)
        .await
        .expect("target status");
    assert_eq!(status.as_deref(), Some("blocked"));
}

#[tokio::test]
async fn an_akamai_block_is_skipped_while_real_exposures_still_land() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .insert_header("server", "nginx/1.24.0")
                .set_body_string("<html><body>ok</body></html>"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/.git/HEAD"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ref: refs/heads/main\n"))
        .with_priority(1)
        .mount(&server)
        .await;
    for blocked in ["/.env", "/actuator/env"] {
        Mock::given(method("GET"))
            .and(path(blocked))
            .respond_with(
                ResponseTemplate::new(403)
                    .insert_header("akamai-grn", "0.1")
                    .insert_header("server", "AkamaiGHost")
                    .insert_header("content-type", "text/html")
                    .set_body_string("<html>Access Denied</html>"),
            )
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string(soft_404_body()),
        )
        .with_priority(255)
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    let found = titles(&run.findings);
    assert!(
        found.iter().any(|t| t.contains("Exposed .git/HEAD")),
        "real exposure lost alongside a block: {found:#?}"
    );
    for blocked in ["/.env", "/actuator/env"] {
        assert!(
            !run.findings.iter().any(|f| f.url.ends_with(blocked)),
            "akamai block reported as a finding: {blocked}"
        );
    }
    assert_eq!(run.stats.failed, 0, "scan failed: {:?}", run.stats.errors);
}

#[tokio::test]
async fn a_waf_challenge_is_never_a_default_credential_bypass() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .insert_header("server", "nginx/1.24.0")
                .set_body_string("<html><body>ok</body></html>"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .and(path("/manager/html"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cf-mitigated", "challenge")
                .insert_header("cf-ray", "8a1b2c3d4e5f")
                .insert_header("server", "cloudflare")
                .set_body_string("Attention Required! | Cloudflare"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string(soft_404_body()),
        )
        .with_priority(255)
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert!(
        !run.findings
            .iter()
            .any(|f| f.title.contains("Default credentials accepted")),
        "WAF challenge read as a credential bypass: {:#?}",
        titles(&run.findings)
    );
    assert!(
        !run.findings
            .iter()
            .any(|f| f.url.ends_with("/manager/html")),
        "blocked admin path reported as a finding"
    );
}

/// A challenge served as 200 is the case `--headless` creates: the browser
/// overwrites the 403 with a rendered DOM, so the status and headers are gone.
/// The body must still be recognised as a challenge, or the pipeline scans the
/// challenge page and reports the checkpoint's own headers as the site's
/// misconfigurations. This is the example.com failure, pinned.
#[tokio::test]
async fn a_challenge_served_as_200_is_blocked_not_scanned() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .insert_header("server", "cloudflare")
                .set_body_string(
                    "<!DOCTYPE html><html lang=\"en\"><head><title>Vercel Security Checkpoint</title>\
                     </head><body><div class=\"spinner\">Vercel Security Checkpoint</div>\
                     </body></html>",
                ),
        )
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert_eq!(run.stats.skipped, 1, "challenge page not marked blocked");
    assert!(
        run.findings.is_empty(),
        "challenge page leaked findings: {:#?}",
        titles(&run.findings)
    );
    let status = run
        .store
        .target_status(ENGAGEMENT_ID, HOST)
        .await
        .expect("target status");
    assert_eq!(status.as_deref(), Some("blocked"));
}

#[tokio::test]
async fn a_non_wall_root_is_still_tested() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("content-type", "text/html")
                .set_body_string("<html><body>nope</body></html>"),
        )
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert_eq!(run.stats.skipped, 0, "a 404 root must not be skipped");
    let status = run
        .store
        .target_status(ENGAGEMENT_ID, HOST)
        .await
        .expect("target status");
    assert_eq!(status.as_deref(), Some("done"));
}

#[tokio::test]
async fn a_credential_wall_root_is_skipped_not_audited() {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("www-authenticate", "Basic realm=\"staff\"")
                .set_body_string("<html><body>Unauthorized</body></html>"),
        )
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert_eq!(run.stats.skipped, 1);
    assert!(
        run.findings.is_empty(),
        "wall headers leaked as findings: {:#?}",
        titles(&run.findings)
    );
    let status = run
        .store
        .target_status(ENGAGEMENT_ID, HOST)
        .await
        .expect("target status");
    assert_eq!(status.as_deref(), Some("auth_wall"));
}

#[tokio::test]
async fn origin_403_behind_cdn_still_probes_non_root_exposures() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cf-ray", "8a1b2c3d4e5f")
                .insert_header("server", "cloudflare")
                .insert_header("content-type", "application/json")
                .set_body_string(r#"{"error":"directory listing forbidden"}"#),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/.git/HEAD"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ref: refs/heads/main\n"))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(404)
                .insert_header("content-type", "text/html")
                .set_body_string("not found"),
        )
        .with_priority(255)
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    assert_eq!(run.stats.skipped, 0, "origin 403 must not abort host");
    let found = titles(&run.findings);
    assert!(
        found.iter().any(|t| t.contains("Exposed .git/HEAD")),
        "non-root exposure missed behind 403 root: {found:#?}"
    );
    assert!(
        !found
            .iter()
            .any(|t| t.contains("Missing Content-Security-Policy")),
        "root-only header check should stay quiet on 403 root: {found:#?}"
    );
    let status = run
        .store
        .target_status(ENGAGEMENT_ID, HOST)
        .await
        .expect("target status");
    assert_eq!(status.as_deref(), Some("partial"));
}

#[tokio::test]
async fn pipeline_flags_idor_and_jwt_alg_none() {
    let server = MockServer::start().await;
    let marker = format!("<html><body>{AUTH_MARKER}</body></html>");
    let login = "<html><body>login page</body></html>".to_string();

    Mock::given(method("GET"))
        .and(path("/"))
        .and(header_regex("cookie", r"session=[^;]*\.(;|$)"))
        .respond_with(ResponseTemplate::new(200).set_body_string(marker.clone()))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/"))
        .and(header_regex("cookie", r"sid=fixture-b(;|$)"))
        .respond_with(ResponseTemplate::new(200).set_body_string(marker.clone()))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/"))
        .and(header_regex("cookie", r"sid=fixture-a(;|$)"))
        .respond_with(ResponseTemplate::new(200).set_body_string(marker.clone()))
        .with_priority(3)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(login))
        .with_priority(6)
        .mount(&server)
        .await;

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig";
    let auth_a = AuthContext::from_parts(
        &[],
        &[format!("session={jwt}"), "sid=fixture-a".to_string()],
        None,
    )
    .expect("identity A");
    let auth_b =
        AuthContext::from_parts(&[], &["sid=fixture-b".to_string()], None).expect("identity B");

    let run = run_with_identities(&server, auth_a, auth_b).await;
    let titles: Vec<String> = run.findings.iter().map(|f| f.title.clone()).collect();
    assert!(
        titles.iter().any(|title| title.contains("IDOR")),
        "IDOR not reported: {titles:#?}"
    );
    assert!(
        titles.iter().any(|title| title.contains("JWT")),
        "JWT alg:none not reported: {titles:#?}"
    );
    assert!(
        !titles
            .iter()
            .any(|title| title.contains("Authentication bypass")),
        "false auth-bypass on an unauthenticated page: {titles:#?}"
    );
}

async fn run_with_identities(
    server: &MockServer,
    auth: AuthContext,
    auth_b: AuthContext,
) -> FixtureRun {
    let scope = Scope::from_hosts([HOST]);
    let target = Target::new(HOST, Scheme::Http, Some(server.address().port()));
    let transport = HttpTransport::with_origin(scope.clone(), HOST, &[*server.address()], false)
        .expect("origin-pinned transport");

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("creed.db")).expect("store"));
    let engagement = Engagement {
        id: ENGAGEMENT_ID.to_string(),
        client: "fixture".to_string(),
        profile: Profile::Client,
        scope,
    };
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");

    let secrets = Arc::new(CreedSecrets::new());
    let detector: Arc<dyn crate::domain::web::ports::SecretDetector> = secrets.clone();
    let verifier: Arc<dyn crate::domain::web::ports::SecretVerifier> = secrets;
    let deps = ScanDeps {
        source: Arc::new(StaticSource::new(target.clone())),
        resolver: Arc::new(FixtureResolver),
        transport: Arc::new(transport),
        store: store.clone(),
        detector,
        verifier,
        port_scan: Arc::new(FixedPorts),
        cloud_transport: Arc::new(HttpTransport::new(Scope::allow_all()).expect("cloud transport")),
    };
    let config = ScanConfig {
        engagement,
        concurrency: 1,
        timeout: Duration::from_secs(10),
        max_body: 1 << 20,
        verify_secrets: false,
        resume: false,
        checks: true,
        verbose: false,
        depth: 0,
        max_pages: 10,
        max_time: None,
        replay_cookies: false,
        auth_marker: Some(AUTH_MARKER.to_string()),
        auth,
        auth_b,
        intrusive: true,
        deep: false,
        cloud: false,
        headless: false,
        seed: Some(1),
        throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
        only_checks: Vec::new(),
        exclude_checks: Vec::new(),
        exclude_paths: Vec::new(),
        wordlist: None,
        ports: None,
    };

    let stats = scan_one(&deps, &config, target.clone()).await;
    let findings = store
        .load_findings(ENGAGEMENT_ID)
        .await
        .expect("load findings");
    assert_eq!(stats.failed, 0, "scan failed: {:?}", stats.errors);
    FixtureRun {
        stats,
        findings,
        store,
        _dir: dir,
    }
}

#[tokio::test]
async fn openapi_xml_endpoint_drives_xxe_and_verifies_live() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html><body>API host</body></html>"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/openapi.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(
                    r#"{"openapi":"3.0.0","paths":{"/api/import":{"post":{"requestBody":{"content":{"application/xml":{}}}}}}}"#,
                ),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/import"))
        .and(header("content-type", "application/xml"))
        .and(body_string_contains("<!ENTITY xxe"))
        .respond_with(ResponseTemplate::new(200).set_body_string("root:x:0:0:root:/root:/bin/bash"))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/import"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .with_priority(255)
        .mount(&server)
        .await;

    let run = run_on(&server).await;
    let xxe = run
        .findings
        .iter()
        .find(|f| f.title.contains("XML external entity"))
        .expect("XXE finding must be detected via OpenAPI XML endpoint");

    let scope = Scope::from_hosts([HOST]);
    let transport = HttpTransport::with_origin(scope, HOST, &[*server.address()], false)
        .expect("origin transport");
    let outcome = crate::usecase::web::verify::evaluate(
        xxe,
        &transport,
        &FixtureResolver,
        Duration::from_secs(5),
        1 << 20,
        None,
    )
    .await;
    assert_eq!(
        outcome.verdict,
        crate::usecase::web::verify::Verdict::Verified,
        "XXE proof must verify live: {}",
        outcome.reason
    );
}

#[tokio::test]
async fn authenticated_crawl_guards_logout_route() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string(
                    r#"<html><body><a href="/private">Private</a><a href="/logout">Out</a></body></html>"#,
                ),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/private"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>private</html>"))
        .expect(1..)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200).set_body_string("logged out"))
        .expect(0)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .with_priority(255)
        .mount(&server)
        .await;

    let scope = Scope::from_hosts([HOST]);
    let target = Target::new(HOST, Scheme::Http, Some(server.address().port()));
    let transport = HttpTransport::with_origin(scope.clone(), HOST, &[*server.address()], false)
        .expect("origin transport");
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("creed.db")).expect("store"));
    let engagement = Engagement {
        id: ENGAGEMENT_ID.to_string(),
        client: "fixture".to_string(),
        profile: Profile::Client,
        scope,
    };
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    let secrets = Arc::new(CreedSecrets::new());
    let deps = ScanDeps {
        source: Arc::new(StaticSource::new(target.clone())),
        resolver: Arc::new(FixtureResolver),
        transport: Arc::new(transport),
        store,
        detector: secrets.clone(),
        verifier: secrets,
        port_scan: Arc::new(FixedPorts),
        cloud_transport: Arc::new(HttpTransport::new(Scope::allow_all()).expect("cloud")),
    };
    let config = ScanConfig {
        engagement,
        concurrency: 1,
        timeout: Duration::from_secs(5),
        max_body: 1 << 20,
        verify_secrets: false,
        resume: false,
        checks: false,
        verbose: false,
        depth: 2,
        max_pages: 10,
        max_time: None,
        replay_cookies: false,
        auth_marker: None,
        auth: AuthContext::from_parts(&[], &["sid=live".to_string()], None).unwrap(),
        auth_b: AuthContext::empty(),
        intrusive: false,
        deep: false,
        cloud: false,
        headless: false,
        seed: Some(1),
        throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
        only_checks: Vec::new(),
        exclude_checks: Vec::new(),
        exclude_paths: Vec::new(),
        wordlist: None,
        ports: None,
    };
    let stats = scan_one(&deps, &config, target).await;
    assert_eq!(stats.crawled, 1, "only /private should be crawled");
}
