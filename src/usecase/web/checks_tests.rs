use super::*;
use crate::domain::web::checks::HostProfile;
use crate::domain::web::checks::PathSignature;
use crate::domain::web::finding::Severity;
use crate::domain::web::ports::FetchError;
use async_trait::async_trait;
use std::collections::HashMap;

struct StubTransport {
    responses: HashMap<String, FetchResponse>,
}

#[async_trait]
impl Transport for StubTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        self.responses
            .get(&request.url)
            .cloned()
            .ok_or_else(|| FetchError::Network("missing fixture".to_string()))
    }
}

fn response(status: u16, body: &[u8]) -> FetchResponse {
    FetchResponse {
        status,
        final_url: String::new(),
        headers: Vec::new(),
        body: body.to_vec(),
        truncated: false,
        out_of_scope_redirect: None,
        elapsed_ms: 1,
    }
}

fn timed_response(status: u16, body: &[u8], elapsed_ms: u128) -> FetchResponse {
    let mut response = response(status, body);
    response.elapsed_ms = elapsed_ms;
    response
}

#[test]
fn finding_carries_reproducible_evidence() {
    let check = CheckFinding {
        kind: FindingKind::Exposure,
        severity: Severity::Low,
        confidence: Confidence::Confirmed,
        title: "T".to_string(),
        url: "https://h.example/x".to_string(),
        detail: serde_json::json!({"check": "path", "status": 200}),
        validation: Some(ValidationResult::confirmed(
            ValidationMethod::Structural,
            "sig",
        )),
    };
    let finding = finding_from_check("eng", "h.example", &check);
    assert_eq!(
        finding.detail["evidence"]["request"]["url"],
        "https://h.example/x"
    );
    assert_eq!(finding.detail["evidence"]["status"], 200);
    assert_eq!(finding.detail["evidence"]["matched"], "sig");
}

#[test]
fn note_demotes_and_drops_the_exploit() {
    let finding = CheckFinding {
        kind: FindingKind::Exposure,
        severity: Severity::Low,
        confidence: Confidence::Confirmed,
        title: "Interesting path: /x".to_string(),
        url: "https://h.example/x".to_string(),
        detail: serde_json::json!({"check": "deep"}),
        validation: None,
    }
    .with_exploit(Exploit::new("impact", Proof::CorsReflected))
    .note();
    assert_eq!(finding.detail["class"], serde_json::json!("note"));
    assert!(finding.detail.get("exploit").is_none());
}

fn calibration(size: usize) -> Calibration {
    Calibration {
        hostname: "example.com".to_string(),
        soft404_status: 404,
        soft404_size: size,
        soft404_hash: hash_body(&vec![b'x'; size]),
        waf: None,
        auth_wall: false,
        calibrated_at: "2026-12-08T00:00:00Z".to_string(),
        expires_at: "2026-12-15T00:00:00Z".to_string(),
    }
}

fn context<'a>(calibration: &'a Calibration, root: &'a FetchResponse) -> CheckContext<'a> {
    CheckContext {
        base_url: "https://example.com/",
        root,
        calibration,
        profile: HostProfile::default(),
        timeout: Duration::from_secs(2),
        max_body: 4096,
        injection_points: &[],
        headless: false,
        headers: &[],
        replay: false,
        auth_marker: None,
        secondary: None,
        pages: &[],
    }
}

fn context_with_points<'a>(
    calibration: &'a Calibration,
    root: &'a FetchResponse,
    points: &'a [crate::domain::web::checks::InjectionPoint],
) -> CheckContext<'a> {
    let mut context = context(calibration, root);
    context.injection_points = points;
    context
}

#[tokio::test]
async fn reports_only_real_exposures() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/.env".to_string(),
        response(200, b"APP_KEY=base64:abc123\n"),
    );
    responses.insert(
        "https://example.com/.git/HEAD".to_string(),
        response(200, b"<html>soft 404</html>"),
    );
    let transport = StubTransport { responses };
    let check = PathCheck::from_probes(vec![
        PathProbe {
            path: "/.env",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env file",
        },
        PathProbe {
            path: "/.git/HEAD",
            signature: PathSignature::GitHead,
            severity: Severity::High,
            title: "Exposed .git/HEAD",
        },
    ]);
    let calibration = calibration(19);
    let root = response(200, b"root");
    let findings = check.run(&context(&calibration, &root), &transport).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].url, "https://example.com/.env");
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[tokio::test]
async fn rejects_a_soft_404_page() {
    let mut responses = HashMap::new();
    let soft = b"<html>not found</html>";
    responses.insert("https://example.com/.env".to_string(), response(200, soft));
    let transport = StubTransport { responses };
    let check = PathCheck::from_probes(vec![PathProbe {
        path: "/.env",
        signature: PathSignature::EnvFile,
        severity: Severity::Critical,
        title: "Exposed .env file",
    }]);
    let calibration = calibration(soft.len());
    let root = response(200, b"root");
    let findings = check.run(&context(&calibration, &root), &transport).await;
    assert!(findings.is_empty());
}

struct MethodStub {
    responses: HashMap<String, FetchResponse>,
}

#[async_trait]
impl Transport for MethodStub {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let key = format!("{} {}", request.method.as_str(), request.url);
        self.responses
            .get(&key)
            .cloned()
            .ok_or_else(|| FetchError::Network("missing fixture".to_string()))
    }
}

fn with_headers(status: u16, headers: &[(&str, &str)], body: &[u8]) -> FetchResponse {
    let mut response = response(status, body);
    response.headers = headers
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    response
}

#[tokio::test]
async fn header_check_flags_cors_credentials_and_trace() {
    let root = with_headers(
        200,
        &[
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("server", "nginx/1.18.0"),
        ],
        b"ok",
    );
    let mut responses = HashMap::new();
    responses.insert(
        "GET https://example.com/".to_string(),
        with_headers(
            200,
            &[
                ("access-control-allow-origin", "https://creed-cors.invalid"),
                ("access-control-allow-credentials", "true"),
            ],
            b"",
        ),
    );
    responses.insert(
        "TRACE https://example.com/".to_string(),
        response(200, b"TRACE / HTTP/1.1\r\nHost: example.com\r\n"),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;

    assert!(
        findings
            .iter()
            .any(|finding| finding.title.contains("CORS") && finding.severity == Severity::High)
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.title.contains("TRACE") && finding.severity == Severity::Medium)
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.title.contains("Server"))
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.title.contains("HSTS"))
    );
}

#[tokio::test]
async fn header_check_reports_missing_protections() {
    let root = with_headers(200, &[], b"ok");
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let titles: Vec<&str> = findings
        .iter()
        .map(|finding| finding.title.as_str())
        .collect();
    assert!(titles.contains(&"Missing Strict-Transport-Security"));
    assert!(titles.contains(&"Missing Content-Security-Policy"));
    assert!(titles.contains(&"Missing clickjacking protection"));
    // Program-excluded: demoted to notes with a stated reason, no exploit.
    for finding in &findings {
        if finding.title.contains("Missing") {
            assert_eq!(finding.detail["class"], serde_json::json!("note"));
            assert!(finding.detail.get("out_of_scope").is_some());
            assert!(finding.detail.get("exploit").is_none());
        }
    }
}

#[tokio::test]
async fn cookie_flag_findings_are_reported_and_topology_is_decoded() {
    let root = with_headers(
        200,
        &[
            ("set-cookie", "sid=abc; Path=/; SameSite=Lax"),
            (
                "set-cookie",
                "BIGipServer~pajakgoid_tenant~pajakgoid_app~pajakgoid-web_pool=rd1256o00000000000000000000ffff0a82053bo8080; Path=/; Secure; HttpOnly; SameSite=Lax",
            ),
        ],
        b"ok",
    );
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let findings = CookieCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let httponly = findings
        .iter()
        .find(|f| f.title.contains("missing HttpOnly"))
        .expect("httponly finding");
    assert!(httponly.detail.get("out_of_scope").is_none());
    assert!(httponly.detail.get("class").is_none());
    let topology = findings
        .iter()
        .find(|f| f.title.contains("discloses internal IP"))
        .expect("topology finding");
    assert_eq!(topology.detail["internal_ip"], "10.130.5.59");
    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("BIGipServer") && f.title.contains("discloses")),
        "full BIGipServer header must decode"
    );
}

#[tokio::test]
async fn robots_txt_is_a_note() {
    let root = response(200, b"root");
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/robots.txt".to_string(),
        response(200, b"User-agent: *\nDisallow: /admin\n"),
    );
    let transport = StubTransport { responses };
    let cal = calibration(4096);
    let findings = PathCheck::default_checks()
        .run(&context(&cal, &root), &transport)
        .await;
    let robots = findings
        .iter()
        .find(|f| f.title == "robots.txt present")
        .expect("robots reported");
    assert_eq!(robots.detail["class"], serde_json::json!("note"));
}

#[tokio::test]
async fn edge_server_header_is_a_note() {
    let root = with_headers(200, &[("server", "cloudflare")], b"ok");
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let mut ctx = context(&calibration, &root);
    ctx.profile = HostProfile {
        fronted: Some("cloudflare".to_string()),
        ..Default::default()
    };
    let findings = HeaderCheck.run(&ctx, &transport).await;
    let server = findings
        .iter()
        .find(|f| f.title == "Server header disclosed")
        .expect("server header reported");
    assert_eq!(server.detail["class"], serde_json::json!("note"));
}

#[tokio::test]
async fn server_header_without_a_front_is_a_policy_note() {
    let root = with_headers(200, &[("server", "nginx")], b"ok");
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let server = findings
        .iter()
        .find(|f| f.title == "Server header disclosed")
        .expect("server header reported");
    // Version disclosure is a program-excluded fingerprint, not a finding.
    assert_eq!(server.detail["class"], serde_json::json!("note"));
    assert_eq!(server.detail["out_of_scope"], "Technology fingerprint");
}

#[tokio::test]
async fn cors_any_origin_is_a_note() {
    let root = with_headers(200, &[], b"ok");
    let mut responses = HashMap::new();
    responses.insert(
        "GET https://example.com/".to_string(),
        with_headers(200, &[("access-control-allow-origin", "*")], b"ok"),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let cors = findings
        .iter()
        .find(|f| f.title == "CORS allows any origin")
        .expect("cors note");
    assert_eq!(cors.detail["class"], serde_json::json!("note"));
}

#[tokio::test]
async fn header_check_flags_graphql_introspection() {
    let root = with_headers(200, &[], b"ok");
    let mut responses = HashMap::new();
    responses.insert(
        "POST https://example.com/graphql".to_string(),
        response(
            200,
            br#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#,
        ),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        findings
            .iter()
            .any(|finding| finding.title == "GraphQL introspection enabled"
                && finding.severity == Severity::Medium)
    );
}

#[tokio::test]
async fn cookie_check_flags_insecure_and_unprotected_cookies() {
    let root = with_headers(
        200,
        &[
            ("set-cookie", "session=abc; Path=/; SameSite=None"),
            ("set-cookie", "safe=1; Secure; HttpOnly; SameSite=Strict"),
        ],
        b"ok",
    );
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let findings = CookieCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let titles: Vec<&str> = findings
        .iter()
        .map(|finding| finding.title.as_str())
        .collect();
    assert!(
        titles
            .iter()
            .any(|title| title.contains("'session'") && title.contains("Secure"))
    );
    assert!(
        titles
            .iter()
            .any(|title| title.contains("SameSite=None without Secure"))
    );
    assert!(!titles.iter().any(|title| title.contains("'safe'")));
}

#[tokio::test]
async fn cookie_signature_check_flags_weak_secrets() {
    let root = with_headers(
        200,
        &[
            (
                "set-cookie",
                "connect.sid=s%3Aabc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0; Path=/; Secure",
            ),
            (
                "set-cookie",
                "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.8qZF8vbN3UpcanXFc-mPXJkOPN01-bRch8XX3rToP1U; Path=/; Secure; HttpOnly",
            ),
            ("set-cookie", "plain=opaque-value; Path=/; Secure"),
        ],
        b"ok",
    );
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let findings = CookieSignatureCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .all(|finding| finding.severity == Severity::Critical)
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.title.contains("express"))
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.title.contains("jwt-hs256"))
    );
}

struct ReplayStub;

#[async_trait]
impl Transport for ReplayStub {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let authed = request
            .headers
            .iter()
            .any(|(name, value)| name == "Cookie" && value.starts_with("connect.sid="));
        let body: &[u8] = if authed {
            b"welcome, admin-panel"
        } else {
            b"login"
        };
        Ok(response(200, body))
    }
}

fn replay_context<'a>(calibration: &'a Calibration, root: &'a FetchResponse) -> CheckContext<'a> {
    CheckContext {
        base_url: "https://example.com/",
        root,
        calibration,
        profile: HostProfile::default(),
        timeout: Duration::from_secs(2),
        max_body: 4096,
        injection_points: &[],
        headless: false,
        headers: &[],
        replay: true,
        auth_marker: Some("admin-panel"),
        secondary: None,
        pages: &[],
    }
}

#[tokio::test]
async fn replay_confirms_a_session_cookie_that_grants_access() {
    let root = with_headers(
        200,
        &[(
            "set-cookie",
            "connect.sid=s%3Aabc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0; Path=/; Secure",
        )],
        b"login",
    );
    let calibration = calibration(0);
    let findings = CookieSignatureCheck
        .run(&replay_context(&calibration, &root), &ReplayStub)
        .await;

    assert_eq!(findings.len(), 1);
    assert!(
        findings[0]
            .title
            .contains("replay grants authenticated access")
    );
    assert_eq!(
        findings[0].validation.as_ref().map(|v| v.method),
        Some(ValidationMethod::Replay)
    );
}

#[tokio::test]
async fn replay_stays_offline_when_the_baseline_already_has_the_marker() {
    let root = with_headers(
        200,
        &[(
            "set-cookie",
            "connect.sid=s%3Aabc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0; Path=/; Secure",
        )],
        b"admin-panel",
    );
    let calibration = calibration(0);
    let findings = CookieSignatureCheck
        .run(&replay_context(&calibration, &root), &ReplayStub)
        .await;

    assert_eq!(
        findings[0].validation.as_ref().map(|v| v.method),
        Some(ValidationMethod::OfflineHmac)
    );
}

#[tokio::test]
async fn replay_confirms_access_against_a_real_server() {
    use crate::domain::web::scope::Scope;
    use crate::infra::web::fetch::http::HttpTransport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let replayed = request.contains("cookie:") && request.contains("connect.sid=");
            let (extra, body) = if replayed {
                (String::new(), "welcome, admin-panel")
            } else {
                (
                        "Set-Cookie: connect.sid=s%3Aabc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0; Path=/; Secure\r\n".to_string(),
                        "login",
                    )
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
                body.len(),
                extra,
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let base = format!("http://127.0.0.1:{}/", addr.port());
    let cookie =
        "connect.sid=s%3Aabc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0; Path=/; Secure";
    let root = with_headers(200, &[("set-cookie", cookie)], b"login");
    let calibration = calibration(0);
    let context = CheckContext {
        base_url: &base,
        root: &root,
        calibration: &calibration,
        profile: HostProfile::default(),
        timeout: Duration::from_secs(5),
        max_body: 4096,
        injection_points: &[],
        headless: false,
        headers: &[],
        replay: true,
        auth_marker: Some("admin-panel"),
        secondary: None,
        pages: &[],
    };
    let transport = HttpTransport::new(Scope::allow_all()).expect("transport");
    let findings = CookieSignatureCheck.run(&context, &transport).await;

    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].validation.as_ref().map(|v| v.method),
        Some(ValidationMethod::Replay)
    );
}

/// Calibration is reproducible when a seed is given: the soft-404 reference
/// that every later check compares against must not move between runs.
#[test]
fn probe_paths_are_deterministic_under_a_seed() {
    let a = random_probe_paths(42);
    let b = random_probe_paths(42);
    assert_eq!(a, b);
    assert_ne!(random_probe_paths(42), random_probe_paths(43));

    let unique: std::collections::HashSet<_> = a.iter().collect();
    assert_eq!(unique.len(), 3);
    assert!(a.iter().all(|p| p.starts_with("/.creed-")));

    let max = random_probe_paths(u64::MAX);
    assert_eq!(max[0], "/.creed-18446744073709551615-1");
}

#[tokio::test]
async fn calibration_probes_are_reproducible_under_a_seed() {
    use std::sync::Mutex;

    struct Recording {
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Transport for Recording {
        async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
            self.seen.lock().expect("lock").push(request.url.clone());
            Ok(response(404, b"not found"))
        }
    }

    async fn probes(seed: u64) -> Vec<String> {
        let transport = Recording {
            seen: Mutex::new(Vec::new()),
        };
        let root = response(200, b"<html>home</html>");
        let _ = calibrate(
            &transport,
            "example.com",
            &root,
            Duration::from_secs(2),
            4096,
            &[],
            Some(seed),
        )
        .await;
        transport.seen.lock().expect("lock").clone()
    }

    let first = probes(99).await;
    let second = probes(99).await;
    assert_eq!(first, second, "same seed fetched different probe paths");
    assert_eq!(first.len(), 3);

    let other = probes(100).await;
    assert_ne!(first, other, "a different seed reused the same probe paths");
}

fn redirect_response(location: &str) -> FetchResponse {
    let mut response = response(302, b"");
    response.out_of_scope_redirect = Some(location.to_string());
    response
}

#[tokio::test]
async fn open_redirect_verifies_only_a_real_offsite_redirect() {
    let calibration = calibration(0);
    let root = response(200, b"root");

    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?next=//creed-redirect.invalid".to_string(),
        redirect_response("https://creed-redirect.invalid/"),
    );
    let transport = StubTransport { responses };
    let findings = OpenRedirectCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "open-redirect");
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "redirect_to"
    );

    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?next=//creed-redirect.invalid".to_string(),
        redirect_response("https://example.com/other"),
    );
    let transport = StubTransport { responses };
    let findings = OpenRedirectCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(findings.is_empty());

    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?next=//creed-redirect.invalid".to_string(),
        response(200, b"<a href=//creed-redirect.invalid>go</a>"),
    );
    let transport = StubTransport { responses };
    let findings = OpenRedirectCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(findings.is_empty());
}

#[tokio::test]
async fn admin_redirect_to_cms_is_a_note_but_spa_soft_404_is_not() {
    let mut redirect = response(307, b"");
    redirect.headers = vec![(
        "location".to_string(),
        "https://example.sanity.studio/".to_string(),
    )];
    redirect.out_of_scope_redirect = Some("https://example.sanity.studio/".to_string());
    let mut responses = HashMap::new();
    responses.insert("https://example.com/admin".to_string(), redirect);
    let transport = StubTransport { responses };
    let cal = calibration(0);
    let root = response(200, b"root");
    let findings = AdminExposeCheck
        .run(&context(&cal, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "admin-expose");
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].detail["class"], serde_json::json!("note"));
    assert!(findings[0].detail.get("exploit").is_none());

    let soft = b"<html>not found page</html>";
    let mut responses = HashMap::new();
    responses.insert("https://example.com/admin".to_string(), response(200, soft));
    let transport = StubTransport { responses };
    let mut spa_calibration = calibration(soft.len());
    spa_calibration.soft404_status = 200;
    spa_calibration.soft404_size = soft.len();
    spa_calibration.soft404_hash = hash_body(soft);
    let findings = AdminExposeCheck
        .run(&context(&spa_calibration, &root), &transport)
        .await;
    assert!(findings.is_empty());
}

#[tokio::test]
async fn admin_login_form_is_detected_and_carries_body_proof() {
    let form = b"<html><body><form><h1>Admin sign in</h1><input type=\"password\" name=\"p\"></form></body></html>";
    let mut responses = HashMap::new();
    responses.insert("https://example.com/admin".to_string(), response(200, form));
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = AdminExposeCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "body_contains"
    );
}

#[tokio::test]
async fn admin_path_redirecting_to_sso_gate_is_not_an_exposure() {
    // `/admin` 302 → the SSO gate; the 200 that follows is the gate's login
    // form, which belongs to a *protected* path, not an exposed panel.
    let form =
        b"<html><body><h1>SSO sign in</h1><input type=\"password\" name=\"p\"></body></html>";
    let mut sso = response(200, form);
    sso.final_url = "https://example.com/authenticateToSSO".to_string();
    let mut responses = HashMap::new();
    responses.insert("https://example.com/admin".to_string(), sso);
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = AdminExposeCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        findings.is_empty(),
        "SSO-gated admin path must stay silent, got {findings:?}"
    );
}

#[tokio::test]
async fn reflected_xss_flags_only_unencoded_reflection() {
    let payload = urlencode(XSS_MARKER);
    let reflected = format!("<html><body>results for {}</body></html>", XSS_MARKER);

    let mut responses = HashMap::new();
    responses.insert(
        format!("https://example.com?q={}", payload),
        with_headers(200, &[("content-type", "text/html")], reflected.as_bytes()),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = ReflectedXssCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "body_contains"
    );

    let escaped = "<html><body>results for &quot;&gt;&lt;creedx&gt;</body></html>";
    let mut responses = HashMap::new();
    responses.insert(
        format!("https://example.com?q={}", payload),
        with_headers(200, &[("content-type", "text/html")], escaped.as_bytes()),
    );
    let transport = StubTransport { responses };
    let findings = ReflectedXssCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(findings.is_empty());

    let in_script = format!("<html><script>var x = '{}';</script></html>", XSS_MARKER);
    let mut responses = HashMap::new();
    responses.insert(
        format!("https://example.com?q={}", payload),
        with_headers(200, &[("content-type", "text/html")], in_script.as_bytes()),
    );
    let transport = StubTransport { responses };
    let findings = ReflectedXssCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        findings.is_empty(),
        "inert <script> reflection must stay silent"
    );

    let in_comment = format!("<html><body><!-- {} --></body></html>", XSS_MARKER);
    let mut responses = HashMap::new();
    responses.insert(
        format!("https://example.com?q={}", payload),
        with_headers(200, &[("content-type", "text/html")], in_comment.as_bytes()),
    );
    let transport = StubTransport { responses };
    let findings = ReflectedXssCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        findings.is_empty(),
        "a reflection inside a comment must stay silent"
    );
}

#[tokio::test]
async fn injection_runs_against_a_discovered_endpoint_not_the_base_url() {
    let payload = urlencode(XSS_MARKER);
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let reflected = format!("<html><body>results for {}</body></html>", XSS_MARKER);
    let mut responses = HashMap::new();
    responses.insert(
        format!("https://example.com/search?q={}", payload),
        with_headers(200, &[("content-type", "text/html")], reflected.as_bytes()),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [point];
    let findings = ReflectedXssCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert!(findings[0].url.contains("/search?q="));
}

#[tokio::test]
async fn xss_probes_a_post_form_with_its_body() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/comment".to_string(),
        param: "text".to_string(),
        method: crate::domain::web::ports::HttpMethod::Post,
        body: Some("text=__creed_probe__&id=".to_string()),
    };
    let reflected = format!("<html><body>posted {}</body></html>", XSS_MARKER);
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/comment".to_string(),
        with_headers(200, &[("content-type", "text/html")], reflected.as_bytes()),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [point];
    let findings = ReflectedXssCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["method"], "POST");
    assert!(
        findings[0].detail["body"]
            .as_str()
            .unwrap()
            .contains("text=")
    );
}

#[tokio::test]
async fn time_based_sqli_flags_a_delayed_response_only() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/search?q=creed1".to_string(),
        timed_response(200, b"ok", 10),
    );
    responses.insert(
        "https://example.com/search?q=%27%20AND%20SLEEP(3)--%20-".to_string(),
        timed_response(200, b"ok", 3_100),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [point];
    let findings = SqlInjectionCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1, "blind sqli must surface on a delay");
    assert_eq!(findings[0].detail["check"], "sqli-blind");
    assert_eq!(findings[0].detail["exploit"]["proof"]["kind"], "time_delay");

    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/search?q=creed1".to_string(),
        timed_response(200, b"ok", 10),
    );
    responses.insert(
        "https://example.com/search?q=%27%20AND%20SLEEP(3)--%20-".to_string(),
        timed_response(200, b"ok", 40),
    );
    let transport = StubTransport { responses };
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let points = [point];
    let findings = SqlInjectionCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &transport,
        )
        .await;
    assert!(findings.is_empty(), "an instant response is not blind sqli");
}

#[tokio::test]
async fn error_based_sqli_flags_a_database_error_and_ignores_a_clean_page() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?id=%27".to_string(),
        response(
            200,
            b"Warning: You have an error in your SQL syntax near ''",
        ),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = SqlInjectionCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "sqli-error");
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "body_contains"
    );

    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?id=%27".to_string(),
        response(200, b"<html>no results found</html>"),
    );
    let transport = StubTransport { responses };
    let findings = SqlInjectionCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(findings.is_empty());

    let docs = b"You have an error in your SQL syntax is the classic MySQL error";
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com?id=%27".to_string(),
        response(200, docs),
    );
    responses.insert(
        "https://example.com?id=creed1".to_string(),
        response(200, docs),
    );
    let transport = StubTransport { responses };
    let findings = SqlInjectionCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(findings.is_empty(), "static error text is not injection");
}

#[tokio::test]
async fn cors_finding_carries_a_reflected_proof() {
    let root = with_headers(200, &[], b"ok");
    let mut responses = HashMap::new();
    responses.insert(
        "GET https://example.com/".to_string(),
        with_headers(
            200,
            &[
                ("access-control-allow-origin", "https://creed-cors.invalid"),
                ("access-control-allow-credentials", "true"),
            ],
            b"",
        ),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let cors = findings
        .iter()
        .find(|finding| finding.title.contains("CORS"))
        .expect("cors finding");
    assert_eq!(cors.detail["exploit"]["proof"]["kind"], "cors_reflected");
    assert!(cors.detail["exploit"]["poc"].as_str().is_some());
}

struct IdentityTransport {
    anon: HashMap<String, FetchResponse>,
    a: HashMap<String, FetchResponse>,
    b: HashMap<String, FetchResponse>,
}

#[async_trait]
impl Transport for IdentityTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let cookie = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        let table = if cookie.contains("sid=b") {
            &self.b
        } else if cookie.contains("sid=a") {
            &self.a
        } else {
            &self.anon
        };
        table
            .get(&request.url)
            .cloned()
            .ok_or_else(|| FetchError::Network("missing fixture".to_string()))
    }
}

#[tokio::test]
async fn auth_diff_flags_anonymous_reads_and_cross_identity_idor() {
    let calibration = calibration(0);
    let root = response(200, b"root");
    let base = "https://example.com";
    let headers = [("Cookie".to_string(), "sid=a".to_string())];
    let secondary = [("Cookie".to_string(), "sid=b".to_string())];
    let mut ctx = context(&calibration, &root);
    ctx.headers = &headers;
    ctx.auth_marker = Some("private-dash");
    ctx.secondary = Some(&secondary);

    let transport = IdentityTransport {
        anon: HashMap::from([(
            base.to_string(),
            with_headers(200, &[("content-type", "text/html")], b"private-dash"),
        )]),
        a: HashMap::from([(
            base.to_string(),
            with_headers(200, &[("content-type", "text/html")], b"private-dash"),
        )]),
        b: HashMap::new(),
    };
    let findings = AuthDiffCheck.run(&ctx, &transport).await;
    assert!(
        findings.iter().any(|f| f.detail["check"] == "auth-bypass"),
        "anon-visible marker is an auth bypass"
    );
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "auth_bypass"
    );

    let transport = IdentityTransport {
        anon: HashMap::from([(base.to_string(), response(200, b"login"))]),
        a: HashMap::from([(base.to_string(), response(200, b"private-dash"))]),
        b: HashMap::from([(base.to_string(), response(200, b"private-dash"))]),
    };
    let findings = AuthDiffCheck.run(&ctx, &transport).await;
    assert!(
        findings.iter().any(|f| f.detail["check"] == "idor"),
        "second identity reading a private page is IDOR"
    );
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "cross_identity"
    );

    ctx.secondary = None;
    let transport = IdentityTransport {
        anon: HashMap::from([(base.to_string(), response(200, b"login"))]),
        a: HashMap::from([(base.to_string(), response(200, b"private-dash"))]),
        b: HashMap::new(),
    };
    assert!(AuthDiffCheck.run(&ctx, &transport).await.is_empty());
}

struct JwtTransport;

#[async_trait]
impl Transport for JwtTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let cookie = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        if cookie.trim_end().ends_with('.') {
            Ok(with_headers(
                200,
                &[("content-type", "text/html")],
                b"private-dash",
            ))
        } else {
            Ok(response(200, b"login"))
        }
    }
}

#[tokio::test]
async fn jwt_alg_none_flags_only_a_forged_token() {
    let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.abc";
    let headers = [("Cookie".to_string(), format!("token={}", token))];
    let calibration = calibration(0);
    let root = response(200, b"root");
    let mut ctx = context(&calibration, &root);
    ctx.headers = &headers;
    ctx.auth_marker = Some("private-dash");

    let findings = JwtAlgNoneCheck.run(&ctx, &JwtTransport).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "jwt-alg-none");
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "jwt_alg_none"
    );

    let headers = [("Cookie".to_string(), "token=not-a-jwt".to_string())];
    ctx.headers = &headers;
    assert!(JwtAlgNoneCheck.run(&ctx, &JwtTransport).await.is_empty());
}

#[test]
fn forge_alg_none_drops_the_signature() {
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig";
    let forged = forge_alg_none(token, "none").expect("forge");
    assert!(forged.ends_with('.'));
    let parts: Vec<&str> = forged.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[2], "");
    use base64::Engine as _;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .expect("decode header");
    let json: serde_json::Value = serde_json::from_slice(&header).expect("header json");
    assert_eq!(json["alg"], "none");
}

#[tokio::test]
async fn ssrf_flags_a_fetched_canary_but_not_a_reflection() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/fetch?url=__creed_probe__".to_string(),
        param: "url".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let token = ssrf_token(&point.url);
    let probe_url = point
        .with_payload(&urlencode(&format!("http://127.0.0.1:1/{token}")))
        .0;
    let control_url = point.with_payload(&urlencode(&token)).0;
    let calibration = calibration(0);
    let root = response(200, b"root");

    let fetched = format!("could not fetch http://127.0.0.1:1/{token}");
    let mut responses = HashMap::new();
    responses.insert(
        probe_url.clone(),
        with_headers(200, &[("content-type", "text/plain")], fetched.as_bytes()),
    );
    responses.insert(
        control_url.clone(),
        with_headers(200, &[("content-type", "text/plain")], b"no"),
    );
    let transport = StubTransport { responses };
    let findings = SsrfCheck
        .run(
            &context_with_points(&calibration, &root, std::slice::from_ref(&point)),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "ssrf");
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "ssrf_canary"
    );

    let mut responses = HashMap::new();
    responses.insert(
        probe_url,
        with_headers(200, &[("content-type", "text/plain")], fetched.as_bytes()),
    );
    responses.insert(
        control_url,
        with_headers(200, &[("content-type", "text/plain")], token.as_bytes()),
    );
    let transport = StubTransport { responses };
    assert!(
        SsrfCheck
            .run(
                &context_with_points(&calibration, &root, &[point]),
                &transport
            )
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn debug_check_flags_a_forced_laravel_trace() {
    let mut responses = HashMap::new();
    responses.insert(
            "https://example.com/api/creed-debug-probe/1".to_string(),
            with_headers(
                404,
                &[("content-type", "application/json")],
                br#"{"message":"x","exception":"Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException","file":"/var/www/html/vendor/laravel/framework/x.php","line":44}"#,
            ),
        );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = DebugExposeCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "debug-expose");
    assert_eq!(findings[0].kind, FindingKind::Exposure);
}

#[tokio::test]
async fn debug_check_flags_ignition_execute_endpoint() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/_ignition/health-check".to_string(),
        response(200, br#"{"can_execute_commands":true}"#),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = DebugExposeCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "debug-expose");
    assert_eq!(findings[0].severity, Severity::Critical);
}

#[tokio::test]
async fn debug_check_probes_dev_paths_at_the_origin_not_the_redirect_path() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/_ignition/health-check".to_string(),
        response(200, br#"{"can_execute_commands":true}"#),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let mut ctx = context(&calibration, &root);
    // A root redirect into a sub-path must not shift the dev-path probes.
    ctx.base_url = "https://example.com/authenticateToSSO";
    let findings = DebugExposeCheck.run(&ctx, &transport).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(
        findings[0].url,
        "https://example.com/_ignition/health-check"
    );
}

#[tokio::test]
async fn debug_check_silent_on_plain_404() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/api/creed-debug-probe/1".to_string(),
        response(404, br#"{"message":"The route could not be found."}"#),
    );
    responses.insert(
        "https://example.com/telescope".to_string(),
        response(404, b"not found"),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    assert!(
        DebugExposeCheck
            .run(&context(&calibration, &root), &transport)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn ssti_confirms_on_evaluated_arithmetic() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/search?q=creed1".to_string(),
        with_headers(200, &[("content-type", "text/html")], b"no results"),
    );
    responses.insert(
        "https://example.com/search?q=%7B%7B1337%2A1337%7D%7D".to_string(),
        with_headers(
            200,
            &[("content-type", "text/html")],
            b"you searched 1787569",
        ),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [point];
    let findings = SstiCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "ssti");
    assert_eq!(findings[0].severity, Severity::High);
}

#[tokio::test]
async fn ssti_stays_silent_when_the_payload_is_only_reflected() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/search?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let mut responses = HashMap::new();
    responses.insert(
        "https://example.com/search?q=creed1".to_string(),
        with_headers(200, &[("content-type", "text/html")], b"no results"),
    );
    for payload in [
        "%7B%7B1337%2A1337%7D%7D",
        "%24%7B1337%2A1337%7D",
        "%3C%25%3D1337%2A1337%25%3E",
    ] {
        responses.insert(
            format!("https://example.com/search?q={}", payload),
            with_headers(
                200,
                &[("content-type", "text/html")],
                format!("echoed {}", payload).as_bytes(),
            ),
        );
    }
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [point];
    assert!(
        SstiCheck
            .run(
                &context_with_points(&calibration, &root, &points),
                &transport
            )
            .await
            .is_empty(),
        "a reflected payload is not template evaluation"
    );
}

struct BodyTransport;

#[async_trait]
impl Transport for BodyTransport {
    async fn fetch(&self, request: &FetchRequest) -> Result<FetchResponse, FetchError> {
        let body = request.body.clone().unwrap_or_default();
        if body.contains("&xxe;") {
            Ok(with_headers(
                200,
                &[("content-type", "text/xml")],
                b"<r>root:x:0:0:root:/root:/bin/bash</r>",
            ))
        } else {
            Ok(with_headers(
                200,
                &[("content-type", "text/xml")],
                b"<r>ok</r>",
            ))
        }
    }
}

#[tokio::test]
async fn xxe_confirms_only_on_an_xml_body() {
    let xml_point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/soap".to_string(),
        param: "payload".to_string(),
        method: crate::domain::web::ports::HttpMethod::Post,
        body: Some("<?xml version=\"1.0\"?><req>__creed_probe__</req>".to_string()),
    };
    let form_point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/form".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Post,
        body: Some("q=__creed_probe__".to_string()),
    };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let points = [xml_point, form_point];
    let findings = XxeCheck
        .run(
            &context_with_points(&calibration, &root, &points),
            &BodyTransport,
        )
        .await;
    assert_eq!(findings.len(), 1, "only the XML body is injectable");
    assert_eq!(findings[0].detail["check"], "xxe");
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].url, "https://example.com/soap");
}

#[tokio::test]
async fn lfi_confirms_traversal_reading_passwd_but_not_a_reflection() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/download?file=__creed_probe__".to_string(),
        param: "file".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let control_url = point.with_payload(&urlencode("creed-lfi-control")).0;
    let probe_url = point
        .with_payload(&urlencode("../../../../../../etc/passwd"))
        .0;
    let calibration = calibration(0);
    let root = response(200, b"root");

    let mut responses = HashMap::new();
    responses.insert(
        probe_url.clone(),
        with_headers(
            200,
            &[("content-type", "text/plain")],
            b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:",
        ),
    );
    responses.insert(
        control_url.clone(),
        with_headers(200, &[("content-type", "text/plain")], b"no such file"),
    );
    let transport = StubTransport { responses };
    let findings = LfiCheck
        .run(
            &context_with_points(&calibration, &root, std::slice::from_ref(&point)),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["check"], "lfi");
    assert_eq!(
        findings[0].detail["exploit"]["proof"]["kind"],
        "body_contains"
    );

    let mut responses = HashMap::new();
    responses.insert(
        probe_url,
        with_headers(200, &[("content-type", "text/plain")], b"root:x:0:0:"),
    );
    responses.insert(
        control_url,
        with_headers(200, &[("content-type", "text/plain")], b"root:x:0:0:"),
    );
    let transport = StubTransport { responses };
    assert!(
        LfiCheck
            .run(
                &context_with_points(&calibration, &root, &[point]),
                &transport
            )
            .await
            .is_empty(),
        "a marker the control also returns is not LFI"
    );
}

#[tokio::test]
async fn reflected_xss_flags_single_quote_breakout_only_when_that_variant_is_raw() {
    let point = crate::domain::web::checks::InjectionPoint {
        url: "https://example.com/view?q=__creed_probe__".to_string(),
        param: "q".to_string(),
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
    };
    let marker = "'><creedx>";
    let probe_url = point.with_payload(&urlencode(marker)).0;
    let mut responses = HashMap::new();
    responses.insert(
        probe_url,
        with_headers(
            200,
            &[("content-type", "text/html")],
            format!("<input value='{}'>", marker).as_bytes(),
        ),
    );
    let transport = StubTransport { responses };
    let calibration = calibration(0);
    let root = response(200, b"root");
    let findings = ReflectedXssCheck
        .run(
            &context_with_points(&calibration, &root, std::slice::from_ref(&point)),
            &transport,
        )
        .await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].detail["payload"], marker);
}

#[tokio::test]
async fn header_check_flags_csp_inline_scripts_unless_a_nonce_is_present() {
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let root = with_headers(
        200,
        &[
            ("strict-transport-security", "max-age=31536000"),
            ("x-frame-options", "DENY"),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'",
            ),
        ],
        b"ok",
    );
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        findings
            .iter()
            .any(|f| f.title.contains("inline scripts") && f.severity == Severity::Low)
    );

    let root = with_headers(
        200,
        &[
            ("strict-transport-security", "max-age=31536000"),
            ("x-frame-options", "DENY"),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc123'",
            ),
        ],
        b"ok",
    );
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        !findings.iter().any(|f| f.title.contains("inline scripts")),
        "a nonce makes browsers ignore 'unsafe-inline'"
    );
}

#[tokio::test]
async fn header_check_flags_csp_eval_broad_sources_and_missing_restrictions() {
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let root = with_headers(
        200,
        &[
            ("strict-transport-security", "max-age=31536000"),
            ("x-frame-options", "DENY"),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self' 'unsafe-eval' * http: data:",
            ),
        ],
        b"ok",
    );
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert!(titles.iter().any(|t| t.contains("'unsafe-eval'")));
    assert!(titles.iter().any(|t| t.contains("broad script sources")));
    assert!(titles.iter().any(|t| t.contains("object embeds")));
    assert!(titles.iter().any(|t| t.contains("base-uri")));

    let root = with_headers(
        200,
        &[
            ("strict-transport-security", "max-age=31536000"),
            ("x-frame-options", "DENY"),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
        ],
        b"ok",
    );
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        !findings
            .iter()
            .any(|f| f.title.contains("Content-Security-Policy")),
        "a hardened CSP should produce no CSP findings"
    );
}

#[tokio::test]
async fn header_check_flags_weak_hsts_and_missing_modern_headers() {
    let transport = MethodStub {
        responses: HashMap::new(),
    };
    let calibration = calibration(0);
    let root = with_headers(
        200,
        &[
            ("strict-transport-security", "max-age=31536000"),
            ("x-frame-options", "DENY"),
            (
                "content-security-policy",
                "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("permissions-policy", "camera=*, geolocation=(self)"),
            ("x-xss-protection", "1; mode=block"),
        ],
        b"<html><script src=\"/_next/static/chunks/a.js?dpl=abc123\"></script></html>",
    );
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
    assert!(titles.iter().any(|t| t.contains("includeSubDomains")));
    assert!(titles.iter().any(|t| t.contains("missing preload")));
    assert!(titles.iter().any(|t| t.contains("wildcard camera")));
    assert!(titles.iter().any(|t| t.contains("Next.js deployment")));
    assert!(
        !titles.iter().any(|t| t.contains("max-age is weak")),
        "max-age=31536000 is above the weak threshold"
    );
}

#[tokio::test]
async fn trace_waf_reject_page_is_not_flagged() {
    let root = with_headers(
        200,
        &[
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
        ],
        b"ok",
    );
    let mut responses = HashMap::new();
    responses.insert(
        "TRACE https://example.com/".to_string(),
        response(
            200,
            b"Request Rejected support ID 123456 - the requested URL was rejected",
        ),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    assert!(
        !findings.iter().any(|f| f.title.contains("TRACE")),
        "WAF rejection page is not a TRACE echo"
    );
}

#[tokio::test]
async fn header_check_notes_http_plain_fingerprint_divergence() {
    let root = with_headers(
        200,
        &[
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains; preload",
            ),
            (
                "content-security-policy",
                "default-src 'self'; frame-ancestors 'none'",
            ),
            ("server", "nginx"),
        ],
        b"ok",
    );
    let mut responses = HashMap::new();
    responses.insert(
        "GET http://example.com/".to_string(),
        with_headers(302, &[("server", "BigIP")], b""),
    );
    let transport = MethodStub { responses };
    let calibration = calibration(0);
    let findings = HeaderCheck
        .run(&context(&calibration, &root), &transport)
        .await;
    let note = findings
        .iter()
        .find(|f| f.title.contains("HTTP:80 fingerprint differs"))
        .expect("plain HTTP note");
    assert_eq!(note.detail["http_server"], "BigIP");
    assert_eq!(note.detail["https_server"], "nginx");
}
