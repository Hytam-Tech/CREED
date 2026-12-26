use super::*;
use crate::domain::web::engagement::Profile;
use crate::domain::web::ports::{FetchResponse, ResolveError, ResolvedHost};
use crate::domain::web::scope::Scope;
use crate::infra::web::store::sqlite::SqliteStore;
use async_trait::async_trait;

#[test]
fn api_endpoint_sensitivity_gate() {
    let plain = br#"{"message":"hello","status":"ok"}"#;
    let pii = br#"{"user":{"email":"a@b.id","phone":"0812"},"token":"x"}"#;
    let public_key = br#"{"key":"-----BEGIN PUBLIC KEY-----","kty":"RSA"}"#;
    assert!(!json_has_sensitive_data(plain));
    assert!(json_has_sensitive_data(pii));
    // A bare public key is not a secret.
    assert!(!json_has_sensitive_data(public_key));
    // Prose values are not keys: "unik"/"teknik" must not look like "nik".
    let news = br#"{"data":[{"news_judul":"Teknik unik","news_isi":"berita"}]}"#;
    assert!(!json_has_sensitive_data(news));
    // A sensitive key holding null is a schema field, not a leak.
    let null_token = br#"{"callback_token":null,"callback_url":null}"#;
    assert!(!json_has_sensitive_data(null_token));
    let real_token = br#"{"callback_token":"eyJhbGciOi"}"#;
    assert!(json_has_sensitive_data(real_token));
}

#[test]
fn notes_do_not_inflate_the_finding_count() {
    let mut stats = ScanStats::default();
    let mut surfaced = Finding {
        engagement_id: "eng".to_string(),
        hostname: "h.example".to_string(),
        url: "https://h.example/".to_string(),
        kind: FindingKind::Exposure,
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        fingerprint: "fp".to_string(),
        title: "real".to_string(),
        detail: serde_json::json!({}),
        validation: None,
        first_seen: "2026-12-08T00:00:00Z".to_string(),
        last_seen: "2026-12-08T00:00:00Z".to_string(),
    };
    stats.count_saved(&surfaced);
    surfaced.demote_out_of_scope("Accepted baseline");
    stats.count_saved(&surfaced);
    assert_eq!(stats.findings, 1);
    assert_eq!(stats.notes, 1);
    assert_eq!(stats.exposures, 1);
}

#[test]
fn unverified_critical_secret_is_not_headline_critical() {
    let secret = crate::domain::web::ports::DetectedSecret {
        kind: "AWS Access Key".to_string(),
        value: "AKIAIOSFODNN7EXAMPLE".to_string(),
    };
    let response = FetchResponse {
        status: 200,
        final_url: String::new(),
        headers: Vec::new(),
        body: b"ok".to_vec(),
        truncated: false,
        out_of_scope_redirect: None,
        elapsed_ms: 1,
    };
    let unverified = ValidationResult {
        method: ValidationMethod::Structural,
        outcome: ValidationOutcome::Unverified,
        detail: "shape only".to_string(),
    };
    let soft = build_secret_finding(
        "eng",
        "h.example",
        "https://h.example/",
        "script",
        &secret,
        &response,
        Confidence::Likely,
        unverified,
    );
    assert_eq!(soft.severity, Severity::High);

    let confirmed = ValidationResult {
        method: ValidationMethod::LiveApi,
        outcome: ValidationOutcome::Confirmed,
        detail: "accepted by the live API".to_string(),
    };
    let hard = build_secret_finding(
        "eng",
        "h.example",
        "https://h.example/",
        "script",
        &secret,
        &response,
        Confidence::Confirmed,
        confirmed,
    );
    assert_eq!(hard.severity, Severity::Critical);
}

#[test]
fn severity_marks_database_and_keys_critical() {
    assert_eq!(severity_for("AWS Access Key"), Severity::Critical);
    assert_eq!(severity_for("PostgreSQL URI"), Severity::Critical);
    assert_eq!(severity_for("OpenAI Key"), Severity::High);
}

#[test]
fn stats_merge_and_bound_errors() {
    let mut a = ScanStats::default();
    let mut b = ScanStats {
        targets: 3,
        secrets: 2,
        ..ScanStats::default()
    };
    for i in 0..40 {
        b.record_error(format!("e{}", i));
    }
    a.merge(b);
    assert_eq!(a.targets, 3);
    assert_eq!(a.secrets, 2);
    assert_eq!(a.errors.len(), MAX_RECORDED_ERRORS);
}

#[test]
fn flags_registrar_parking_pages() {
    assert!(looks_parked("<html>This domain is for sale</html>"));
    assert!(looks_parked("SEDOPARKING"));
    assert!(!looks_parked("<html><body>welcome</body></html>"));
}

#[test]
fn parking_check_survives_a_multibyte_boundary() {
    // Byte 4096 lands inside the 'é' (2 bytes) so a raw slice would panic.
    let text = format!("{}é domain for sale", "a".repeat(4095));
    assert!(looks_parked(&text));
}

struct FixedResolver;

#[async_trait]
impl Resolver for FixedResolver {
    async fn resolve(&self, host: &str) -> Result<ResolvedHost, ResolveError> {
        Ok(ResolvedHost {
            host: host.to_string(),
            ip: Some("203.0.113.7".to_string()),
            cname: None,
        })
    }

    async fn txt(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(Vec::new())
    }

    async fn cname(&self, _name: &str) -> Result<Vec<String>, ResolveError> {
        Ok(Vec::new())
    }
}

struct LinkTransport;

#[async_trait]
impl Transport for LinkTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let path = request.url.rsplit("example.com").next().unwrap_or("");
        let path = path.trim_end_matches('/');
        let body: &[u8] = match path {
            "" => b"<a href=\"/a\">a</a><a href=\"/b\">b</a>",
            "/a" => b"<a href=\"/c\">c</a>",
            "/b" => b"<a href=\"/d\">d</a>",
            _ => b"<html>leaf</html>",
        };
        Ok(FetchResponse {
            status: 200,
            final_url: request.url.clone(),
            headers: Vec::new(),
            body: body.to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        })
    }
}

struct NoDetector;

impl SecretDetector for NoDetector {
    fn detect(&self, _text: &str) -> Vec<DetectedSecret> {
        Vec::new()
    }
}

struct NoVerifier;

#[async_trait]
impl SecretVerifier for NoVerifier {
    async fn verify(&self, _secret: &DetectedSecret, _context: &str) -> SecretVerdict {
        SecretVerdict::Unverified("none".to_string())
    }
}

struct NoPorts;

#[async_trait]
impl PortScanner for NoPorts {
    async fn open_ports(&self, _host: &str, _ports: &[u16], _timeout: Duration) -> Vec<u16> {
        Vec::new()
    }
}

async fn crawl_fixture(
    depth: usize,
    max_pages: usize,
) -> (ScanDeps, ScanConfig, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("creed.db")).expect("store");
    let engagement = Engagement {
        id: "crawl-test".to_string(),
        client: "test".to_string(),
        profile: Profile::Client,
        scope: Scope::allow_all(),
    };
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    let deps = ScanDeps {
        source: Arc::new(EmptySource),
        resolver: Arc::new(FixedResolver),
        transport: Arc::new(LinkTransport),
        store: Arc::new(store),
        detector: Arc::new(NoDetector),
        verifier: Arc::new(NoVerifier),
        port_scan: Arc::new(NoPorts),
        cloud_transport: Arc::new(LinkTransport),
    };
    let config = ScanConfig {
        engagement,
        concurrency: 1,
        timeout: Duration::from_secs(5),
        max_body: 4096,
        verify_secrets: false,
        resume: false,
        checks: false,
        verbose: false,
        depth,
        max_pages,
        max_time: None,
        replay_cookies: false,
        auth_marker: None,
        auth: AuthContext::empty(),
        auth_b: AuthContext::empty(),
        intrusive: false,
        deep: false,
        cloud: false,
        headless: false,
        seed: None,
        throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
        only_checks: Vec::new(),
        exclude_checks: Vec::new(),
        exclude_paths: Vec::new(),
        wordlist: None,
        ports: None,
    };
    (deps, config, dir)
}

#[tokio::test]
async fn crawl_follows_links_up_to_depth() {
    let (deps, config, _dir) = crawl_fixture(2, 100).await;
    let stats = scan_one(
        &deps,
        &config,
        Target::new(
            "example.com",
            crate::domain::web::target::Scheme::Https,
            None,
        ),
    )
    .await;
    assert_eq!(stats.fetched, 5);
    assert_eq!(stats.crawled, 4);
}

#[tokio::test]
async fn crawl_stops_at_the_page_budget() {
    let (deps, config, _dir) = crawl_fixture(5, 2).await;
    let stats = scan_one(
        &deps,
        &config,
        Target::new(
            "example.com",
            crate::domain::web::target::Scheme::Https,
            None,
        ),
    )
    .await;
    assert_eq!(stats.crawled, 2);
}

struct PanicTransport;

#[async_trait]
impl Transport for PanicTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        panic!("resume fetched a completed target: {}", request.url);
    }
}

struct FlakyTransport;

#[async_trait]
impl Transport for FlakyTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        if request.url.contains("bad.") {
            return Err(FetchError::Network("boom".to_string()));
        }
        Ok(FetchResponse {
            status: 200,
            final_url: request.url.clone(),
            headers: vec![("content-type".to_string(), "text/html".to_string())],
            body: b"<html>ok</html>".to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        })
    }
}

async fn pipeline_deps(
    source: Arc<dyn TargetSource>,
    transport: Arc<dyn Transport>,
    resume: bool,
    concurrency: usize,
) -> (ScanDeps, ScanConfig, Arc<SqliteStore>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("creed.db")).expect("store"));
    let engagement = Engagement {
        id: "pipeline".to_string(),
        client: "test".to_string(),
        profile: Profile::Client,
        scope: Scope::allow_all(),
    };
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    let deps = ScanDeps {
        source,
        resolver: Arc::new(FixedResolver),
        transport,
        store: store.clone(),
        detector: Arc::new(NoDetector),
        verifier: Arc::new(NoVerifier),
        port_scan: Arc::new(NoPorts),
        cloud_transport: Arc::new(PanicTransport),
    };
    let config = ScanConfig {
        engagement,
        concurrency,
        timeout: Duration::from_secs(5),
        max_body: 4096,
        verify_secrets: false,
        resume,
        checks: false,
        verbose: false,
        depth: 0,
        max_pages: 10,
        max_time: None,
        replay_cookies: false,
        auth_marker: None,
        auth: AuthContext::empty(),
        auth_b: AuthContext::empty(),
        intrusive: false,
        deep: false,
        cloud: false,
        headless: false,
        seed: None,
        throttled: Arc::new(crate::infra::web::fetch::pace::ThrottleTracker::default()),
        only_checks: Vec::new(),
        exclude_checks: Vec::new(),
        exclude_paths: Vec::new(),
        wordlist: None,
        ports: None,
    };
    (deps, config, store, dir)
}

#[tokio::test]
async fn resume_skips_a_completed_target_without_fetching_it() {
    use crate::infra::web::source::inventory::StaticSource;

    let target = Target::new(
        "done.example",
        crate::domain::web::target::Scheme::Https,
        None,
    );
    let (deps, config, store, _dir) = pipeline_deps(
        Arc::new(StaticSource::new(target.clone())),
        Arc::new(PanicTransport),
        true,
        2,
    )
    .await;
    store
        .mark_target(&config.engagement.id, "done.example", "done")
        .await
        .expect("mark done");

    let stats = execute(&deps, &config).await.expect("scan");
    assert_eq!(stats.targets, 1);
    assert_eq!(stats.skipped, 1);
    assert_eq!(stats.fetched, 0);
    assert_eq!(stats.findings, 0);
    assert!(stats.errors.is_empty(), "{:?}", stats.errors);
}

#[tokio::test]
async fn one_failing_target_does_not_stop_the_others() {
    use crate::infra::web::source::inventory::InventorySource;

    let source = InventorySource::from_text("ok-a.example\nok-b.example\nbad.example");
    let (deps, config, store, _dir) =
        pipeline_deps(Arc::new(source), Arc::new(FlakyTransport), false, 8).await;

    let stats = execute(&deps, &config).await.expect("scan");
    assert_eq!(stats.targets, 3);
    assert_eq!(stats.failed, 1, "error isolation: {:?}", stats.errors);
    assert_eq!(stats.fetched, 2);
    assert!(!stats.errors.is_empty());

    for host in ["ok-a.example", "ok-b.example"] {
        let status = store
            .target_status(&config.engagement.id, host)
            .await
            .expect("status");
        assert_eq!(status.as_deref(), Some("done"), "{host}");
    }
    let status = store
        .target_status(&config.engagement.id, "bad.example")
        .await
        .expect("status");
    assert_eq!(status.as_deref(), Some("failed"));
}

#[test]
fn deep_restatement_of_a_confirmed_url_is_dropped() {
    use crate::domain::web::checks::CheckFinding;
    use crate::domain::web::finding::{Confidence, FindingKind, Severity};
    let candidate = |confidence: Confidence, kind: FindingKind| CheckFinding {
        kind,
        severity: Severity::Low,
        confidence,
        title: "Interesting path: /admin".to_string(),
        url: "https://example.com/admin".to_string(),
        detail: serde_json::json!({}),
        validation: None,
    };
    let confirmed: HashSet<String> = ["https://example.com/admin".to_string()]
        .into_iter()
        .collect();
    assert!(
        weaker_duplicate(
            &confirmed,
            &candidate(Confidence::Likely, FindingKind::Exposure)
        ),
        "a likely restatement of a confirmed URL is noise"
    );
    let slash = CheckFinding {
        url: "https://example.com/admin/".to_string(),
        ..candidate(Confidence::Likely, FindingKind::Exposure)
    };
    assert!(
        weaker_duplicate(&confirmed, &slash),
        "a trailing slash is the same surface"
    );
    assert!(
        !weaker_duplicate(
            &confirmed,
            &candidate(Confidence::Confirmed, FindingKind::Exposure)
        ),
        "confirmed findings are never dropped"
    );
    assert!(
        !weaker_duplicate(
            &HashSet::new(),
            &candidate(Confidence::Likely, FindingKind::Exposure)
        ),
        "an unconfirmed-first finding still gets reported"
    );
}

#[test]
fn post_injection_points_require_intrusive_testing() {
    use crate::domain::web::checks::InjectionPoint;
    use crate::domain::web::ports::HttpMethod;
    let get = InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: HttpMethod::Get,
        body: None,
    };
    let post = InjectionPoint {
        url: "https://example.com/feedback".to_string(),
        param: "comments".to_string(),
        method: HttpMethod::Post,
        body: Some("comments=__creed_probe__".to_string()),
    };
    let plain = probeable_points(vec![get.clone(), post.clone()], false);
    assert_eq!(plain, vec![get.clone()], "POST is opt-in only");
    let intrusive = probeable_points(vec![get.clone(), post.clone()], true);
    assert_eq!(intrusive.len(), 2);
}

#[tokio::test]
async fn check_filters_and_authenticated_logout_guard_work() {
    let (_, mut config, _dir) = crawl_fixture(1, 10).await;
    config.only_checks = vec!["path".to_string(), "headers".to_string()];
    config.exclude_checks = vec!["headers".to_string()];
    assert!(config.check_enabled("path"));
    assert!(!config.check_enabled("headers"));
    assert!(!config.check_enabled("sqli"));

    // Unauthenticated scan may visit /logout unless explicitly excluded.
    assert!(!config.is_excluded_path("https://example.com/logout"));
    // Authenticated scan automatically guards session-killing logout paths.
    config.auth = AuthContext::from_parts(&[], &["sid=live".to_string()], None).unwrap();
    assert!(config.is_excluded_path("https://example.com/logout"));
    assert!(config.is_excluded_path("https://example.com/sign-out/now"));
    config.exclude_paths = vec!["/billing/delete".to_string()];
    assert!(config.is_excluded_path("https://example.com/billing/delete?id=1"));
    assert!(!config.is_excluded_path("https://example.com/dashboard"));
}

struct OriginTransport;

#[async_trait]
impl Transport for OriginTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let origin_header = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("origin"))
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        let response = |status: u16, headers: Vec<(&str, &str)>, body: &str| FetchResponse {
            status,
            final_url: request.url.clone(),
            headers: headers
                .into_iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        };
        if request.url == "https://example.com/" {
            return Ok(response(
                200,
                vec![
                    ("content-type", "text/html"),
                    (
                        "content-security-policy",
                        "default-src 'self'; connect-src 'self' https://api.example.com https://cdn.other.net",
                    ),
                ],
                r#"<html><body>ok<script src="/app.js"></script></body></html>"#,
            ));
        }
        if request.url == "https://example.com/app.js" {
            return Ok(response(
                200,
                vec![("content-type", "application/javascript")],
                r#"fetch("https://api.example.com/v1");fetch("https://cdn.other.net/x.js")"#,
            ));
        }
        if request.url.starts_with("https://api.example.com/") {
            if request.method == crate::domain::web::ports::HttpMethod::Options {
                return Ok(response(
                    204,
                    vec![
                        ("access-control-allow-origin", "https://example.com"),
                        ("access-control-allow-methods", "POST, OPTIONS"),
                    ],
                    "",
                ));
            }
            if origin_header == "https://creed-cors.invalid" {
                return Ok(response(
                    200,
                    vec![
                        ("content-type", "application/json"),
                        ("access-control-allow-origin", origin_header),
                        ("access-control-allow-credentials", "true"),
                    ],
                    r#"{"ok":true}"#,
                ));
            }
            return Ok(response(200, vec![("content-type", "text/plain")], "ok"));
        }
        Ok(response(404, Vec::new(), "not found"))
    }
}

#[tokio::test]
async fn discovers_csp_and_js_origins_and_flags_their_cors_misconfig() {
    use crate::infra::web::source::inventory::StaticSource;

    let target = Target::new(
        "example.com",
        crate::domain::web::target::Scheme::Https,
        None,
    );
    let (mut deps, mut config, store, _dir) = pipeline_deps(
        Arc::new(StaticSource::new(target.clone())),
        Arc::new(OriginTransport),
        false,
        1,
    )
    .await;
    config.checks = true;
    config.engagement.scope = Scope::from_domain("example.com");
    deps.resolver = Arc::new(FixedResolver);

    let stats = scan_one(&deps, &config, target).await;
    assert_eq!(stats.errors, Vec::<String>::new());
    let findings = store
        .load_findings(&config.engagement.id)
        .await
        .expect("findings");

    let origin_note = findings
        .iter()
        .find(|f| f.title == "Client-referenced origin api.example.com")
        .expect("hidden origin note");
    assert_eq!(origin_note.detail["check"], "asset-origin");
    assert_eq!(
        origin_note.detail["cors_allow_origin"],
        "https://example.com"
    );
    assert_eq!(origin_note.class(), FindingClass::Note);

    let cors = findings
        .iter()
        .find(|f| f.title.contains("credentialed cross-origin"))
        .expect("CORS finding on discovered origin");
    assert_eq!(cors.hostname, "api.example.com");
    assert_eq!(cors.severity, Severity::High);
    assert_eq!(cors.detail["exploit"]["proof"]["kind"], "cors_reflected");

    assert!(
        !findings.iter().any(|f| f.hostname == "cdn.other.net"),
        "out-of-scope third-party origins must not be probed or reported"
    );
}
