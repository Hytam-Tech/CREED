use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::finding::{Confidence, FindingKind, Severity};
use super::ports::{FetchResponse, HttpMethod, Transport};
use super::validation::ValidationResult;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calibration {
    pub hostname: String,
    pub soft404_status: u16,
    pub soft404_size: usize,
    pub soft404_hash: String,
    pub waf: Option<String>,
    pub auth_wall: bool,
    pub calibrated_at: String,
    pub expires_at: String,
}

impl Calibration {
    pub fn is_current(&self, now: &str) -> bool {
        self.expires_at.as_str() > now
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSignature {
    EnvFile,
    GitHead,
    GitConfig,
    DsStore,
    ConfigJson,
    Archive,
    PhpInfo,
    ServerStatus,
    SpringActuator,
    Swagger,
    Pprof,
    SqlDump,
    SvnEntries,
    PhpMyAdmin,
    Hprof,
    GenericBody,
}

impl PathSignature {
    pub fn name(self) -> &'static str {
        match self {
            Self::EnvFile => "env",
            Self::GitHead => "git-head",
            Self::GitConfig => "git-config",
            Self::DsStore => "ds-store",
            Self::ConfigJson => "json",
            Self::Archive => "archive",
            Self::PhpInfo => "phpinfo",
            Self::ServerStatus => "server-status",
            Self::SpringActuator => "spring-actuator",
            Self::Swagger => "swagger",
            Self::Pprof => "pprof",
            Self::SqlDump => "sql-dump",
            Self::SvnEntries => "svn-entries",
            Self::PhpMyAdmin => "phpmyadmin",
            Self::Hprof => "hprof",
            Self::GenericBody => "body",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "env" => Self::EnvFile,
            "git-head" => Self::GitHead,
            "git-config" => Self::GitConfig,
            "ds-store" => Self::DsStore,
            "json" => Self::ConfigJson,
            "archive" => Self::Archive,
            "phpinfo" => Self::PhpInfo,
            "server-status" => Self::ServerStatus,
            "spring-actuator" => Self::SpringActuator,
            "swagger" => Self::Swagger,
            "pprof" => Self::Pprof,
            "sql-dump" => Self::SqlDump,
            "svn-entries" => Self::SvnEntries,
            "phpmyadmin" => Self::PhpMyAdmin,
            "hprof" => Self::Hprof,
            "body" => Self::GenericBody,
            _ => return None,
        })
    }

    pub fn matches(self, response: &FetchResponse) -> bool {
        let body = String::from_utf8_lossy(&response.body);
        let content_type = header_value(&response.headers, "content-type").unwrap_or_default();

        match self {
            Self::EnvFile => {
                let trimmed = body.trim_start();
                if content_type.contains("html")
                    || trimmed.starts_with("<!")
                    || trimmed.starts_with("<html")
                {
                    return false;
                }
                body.lines().any(|line| {
                    let line = line.trim();
                    !line.is_empty()
                        && !line.starts_with('#')
                        && line
                            .split_once('=')
                            .map(|(key, value)| {
                                !key.is_empty()
                                    && !value.trim().is_empty()
                                    && key.chars().all(|c| {
                                        c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()
                                    })
                            })
                            .unwrap_or(false)
                })
            }
            Self::GitHead => {
                let head = body.trim();
                head.starts_with("ref: refs/")
                    || (head.len() >= 40 && head.chars().all(|c| c.is_ascii_hexdigit()))
            }
            Self::GitConfig => body.contains("[core]") && body.contains("repositoryformatversion"),
            Self::DsStore => response.body.starts_with(b"\x00\x00\x00\x01Bud1"),
            Self::ConfigJson => content_type.contains("json") || body.trim_start().starts_with('{'),
            Self::Archive => {
                content_type.contains("zip")
                    || content_type.contains("gzip")
                    || response.body.starts_with(b"PK\x03\x04")
                    || response.body.starts_with(b"\x1f\x8b")
            }
            Self::PhpInfo => body.contains("PHP Version") && body.contains("phpinfo()"),
            Self::ServerStatus => {
                body.contains("Server Status") || body.contains("Apache Server Status")
            }
            Self::SpringActuator => {
                content_type.contains("json")
                    && body.contains("\"_links\"")
                    && (body.contains("\"self\"")
                        || body.contains("\"health\"")
                        || body.contains("\"env\""))
            }
            Self::Swagger => {
                let lower = body.to_ascii_lowercase();
                (lower.contains("swagger") || lower.contains("openapi"))
                    && (lower.contains("openapi")
                        || lower.contains("swagger-ui")
                        || lower.contains("\"paths\""))
            }
            Self::Pprof => {
                body.contains("Types of profiles available")
                    || body.contains("/debug/pprof/goroutine")
            }
            Self::SqlDump => {
                let lower = body.to_ascii_lowercase();
                lower.contains("create table") && lower.contains("insert into")
            }
            Self::SvnEntries => body.contains("<wc-entries") || body.contains("svn://"),
            Self::PhpMyAdmin => body.contains("phpMyAdmin") && body.contains("pma_"),
            Self::Hprof => response.body.starts_with(b"JAVA PROFILE"),
            Self::GenericBody => !body.trim().is_empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathProbe {
    pub path: &'static str,
    pub signature: PathSignature,
    pub severity: Severity,
    pub title: &'static str,
}

pub fn default_path_probes() -> Vec<PathProbe> {
    vec![
        PathProbe {
            path: "/.env",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env file",
        },
        PathProbe {
            path: "/.env.local",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env.local file",
        },
        PathProbe {
            path: "/.env.production",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env.production file",
        },
        PathProbe {
            path: "/.git/HEAD",
            signature: PathSignature::GitHead,
            severity: Severity::High,
            title: "Exposed .git/HEAD",
        },
        PathProbe {
            path: "/.git/config",
            signature: PathSignature::GitConfig,
            severity: Severity::High,
            title: "Exposed .git/config",
        },
        PathProbe {
            path: "/.DS_Store",
            signature: PathSignature::DsStore,
            severity: Severity::Low,
            title: "Exposed .DS_Store",
        },
        PathProbe {
            path: "/config.json",
            signature: PathSignature::ConfigJson,
            severity: Severity::Medium,
            title: "Exposed config.json",
        },
        PathProbe {
            path: "/backup.zip",
            signature: PathSignature::Archive,
            severity: Severity::High,
            title: "Exposed backup archive",
        },
        PathProbe {
            path: "/backup.tar.gz",
            signature: PathSignature::Archive,
            severity: Severity::High,
            title: "Exposed backup archive",
        },
        PathProbe {
            path: "/phpinfo.php",
            signature: PathSignature::PhpInfo,
            severity: Severity::High,
            title: "Exposed phpinfo()",
        },
        PathProbe {
            path: "/server-status",
            signature: PathSignature::ServerStatus,
            severity: Severity::Medium,
            title: "Exposed Apache server-status",
        },
        PathProbe {
            path: "/.env.bak",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env backup",
        },
        PathProbe {
            path: "/.env.dev",
            signature: PathSignature::EnvFile,
            severity: Severity::Critical,
            title: "Exposed .env.dev file",
        },
        PathProbe {
            path: "/.svn/entries",
            signature: PathSignature::SvnEntries,
            severity: Severity::Medium,
            title: "Exposed .svn metadata",
        },
        PathProbe {
            path: "/actuator",
            signature: PathSignature::SpringActuator,
            severity: Severity::High,
            title: "Exposed Spring Boot actuator",
        },
        PathProbe {
            path: "/actuator/env",
            signature: PathSignature::SpringActuator,
            severity: Severity::Critical,
            title: "Exposed Spring Boot actuator env",
        },
        PathProbe {
            path: "/actuator/heapdump",
            signature: PathSignature::Hprof,
            severity: Severity::Critical,
            title: "Exposed JVM heap dump",
        },
        PathProbe {
            path: "/swagger-ui/index.html",
            signature: PathSignature::Swagger,
            severity: Severity::Info,
            title: "Exposed Swagger UI",
        },
        PathProbe {
            path: "/v3/api-docs",
            signature: PathSignature::Swagger,
            severity: Severity::Info,
            title: "Exposed OpenAPI document",
        },
        PathProbe {
            path: "/openapi.json",
            signature: PathSignature::Swagger,
            severity: Severity::Info,
            title: "Exposed OpenAPI document",
        },
        PathProbe {
            path: "/debug/pprof/",
            signature: PathSignature::Pprof,
            severity: Severity::High,
            title: "Exposed Go pprof",
        },
        PathProbe {
            path: "/backup.sql",
            signature: PathSignature::SqlDump,
            severity: Severity::Critical,
            title: "Exposed SQL dump",
        },
        PathProbe {
            path: "/dump.sql",
            signature: PathSignature::SqlDump,
            severity: Severity::Critical,
            title: "Exposed SQL dump",
        },
        PathProbe {
            path: "/db.sql",
            signature: PathSignature::SqlDump,
            severity: Severity::Critical,
            title: "Exposed SQL dump",
        },
        PathProbe {
            path: "/composer.json",
            signature: PathSignature::ConfigJson,
            severity: Severity::Low,
            title: "Exposed composer.json",
        },
        PathProbe {
            path: "/package.json",
            signature: PathSignature::ConfigJson,
            severity: Severity::Low,
            title: "Exposed package.json",
        },
        PathProbe {
            path: "/phpmyadmin/",
            signature: PathSignature::PhpMyAdmin,
            severity: Severity::Medium,
            title: "Exposed phpMyAdmin interface",
        },
        PathProbe {
            path: "/robots.txt",
            signature: PathSignature::GenericBody,
            severity: Severity::Info,
            title: "robots.txt present",
        },
    ]
}

pub fn looks_like_soft_404(response: &FetchResponse, calibration: &Calibration) -> bool {
    if response.status != calibration.soft404_status {
        return false;
    }
    if response.body.len() == calibration.soft404_size {
        return true;
    }
    let tolerance = (calibration.soft404_size / 20).max(64);
    let delta = response.body.len().abs_diff(calibration.soft404_size);
    if delta <= tolerance {
        return true;
    }
    use sha2::{Digest, Sha256};
    let hash = hex::encode(Sha256::digest(&response.body));
    hash == calibration.soft404_hash
}

/// True when a response is a CDN/WAF block or bot-challenge page rather than an
/// origin answer. A fronted host that answers every unknown path with a uniform
/// challenge (Cloudflare/Vercel 403) must not manufacture a finding per path,
/// while a real origin JSON/app 403 behind a CDN must not falsely block a host.
pub fn looks_like_block(response: &FetchResponse) -> bool {
    if !matches!(response.status, 403 | 503 | 429) {
        return false;
    }
    let has = |name: &str| {
        response
            .headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    if has("cf-mitigated")
        || has("x-vercel-mitigated")
        || has("x-sucuri-id")
        || has("x-amzn-waf-action")
    {
        return true;
    }
    let body = String::from_utf8_lossy(&response.body);
    if looks_like_challenge_page(&body) {
        return true;
    }
    if response.status == 429 {
        return true;
    }
    if fingerprint_waf(&response.headers, &body).is_none() {
        return false;
    }
    // A JSON API response from the origin (e.g. `{"error":"forbidden"}`) behind
    // Cloudflare/Vercel/CloudFront is an application 403, not a WAF block.
    let content_type = header_value(&response.headers, "content-type").unwrap_or_default();
    let trimmed = body.trim_start();
    if content_type.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    const WAF_BLOCK_MARKERS: &[&str] = &[
        "access denied",
        "request blocked",
        "blocked by",
        "forbidden by",
        "attention required",
        "error 1020",
        "error 1015",
        "reference #",
        "cloudflare",
        "sucuri",
        "incapsula",
        "imperva",
        "akamai",
        "cloudfront",
        "vercel",
        "edgecast",
        "ray id",
    ];
    body.trim().is_empty()
        || WAF_BLOCK_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
}

/// A challenge page judged by its body alone, status-independent. Needed after
/// `--headless`: the render overwrites the 403 with the rendered DOM, so the
/// status/header signals `looks_like_block` relies on are gone. If the browser
/// could not clear the gate, the DOM *is* the challenge page — and scanning it
/// would report the challenge's own headers as the site's misconfigurations.
pub fn looks_like_challenge_page(body: &str) -> bool {
    const MARKERS: &[&str] = &[
        "just a moment...",
        "attention required! | cloudflare",
        "vercel security checkpoint",
        "checking your browser before accessing",
        "enable javascript and cookies to continue",
        "/cdn-cgi/challenge-platform/",
        "cf-chl-",
        "ddos protection by",
        "please wait while we verify your browser",
    ];
    let body = body.to_ascii_lowercase();
    MARKERS.iter().any(|marker| body.contains(marker))
}

pub fn fingerprint_waf(headers: &[(String, String)], body: &str) -> Option<String> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.to_ascii_lowercase())
    };
    let server = header("server").unwrap_or_default();

    if header("cf-ray").is_some() || server.contains("cloudflare") {
        return Some("cloudflare".to_string());
    }
    if header("x-vercel-id").is_some() {
        return Some("vercel".to_string());
    }
    if header("x-fastly-request-id").is_some() {
        return Some("fastly".to_string());
    }
    if header("x-sucuri-id").is_some() {
        return Some("sucuri".to_string());
    }
    if header("x-iinfo").is_some() || header("x-cdn").is_some_and(|v| v.contains("imperva")) {
        return Some("imperva".to_string());
    }
    if header("x-amzn-waf-action").is_some() || header("x-amz-cf-id").is_some() {
        return Some("aws".to_string());
    }
    if server.contains("akamaighost") || header("akamai-grn").is_some() {
        return Some("akamai".to_string());
    }
    if header("x-netlify-id").is_some() || server.contains("netlify") {
        return Some("netlify".to_string());
    }
    if body.contains("Attention Required! | Cloudflare") {
        return Some("cloudflare".to_string());
    }
    let f5_cookie = headers.iter().any(|(key, value)| {
        if !key.eq_ignore_ascii_case("set-cookie") {
            return false;
        }
        let lower = value.to_ascii_lowercase();
        lower.starts_with("bigipserver")
            || lower
                .strip_prefix("ts")
                .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    });
    if f5_cookie || (body.contains("Request Rejected") && body.contains("support ID")) {
        return Some("f5".to_string());
    }
    None
}

pub fn detect_auth_wall(status: u16, headers: &[(String, String)], body: &str) -> bool {
    let challenge = headers
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case("www-authenticate") && !value.is_empty());
    if status == 401 || challenge {
        return true;
    }
    if status == 403 {
        return true;
    }
    body.contains("type=\"password\"") || body.contains("type='password'")
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.to_ascii_lowercase())
}

pub const INJECTION_PLACEHOLDER: &str = "__creed_probe__";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionPoint {
    pub url: String,
    pub param: String,
    pub method: HttpMethod,
    pub body: Option<String>,
}

impl InjectionPoint {
    pub fn with_payload(&self, payload: &str) -> (String, Option<String>) {
        (
            self.url.replace(INJECTION_PLACEHOLDER, payload),
            self.body
                .as_ref()
                .map(|body| body.replace(INJECTION_PLACEHOLDER, payload)),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostProfile {
    pub fronted: Option<String>,
    pub shell: bool,
    pub cname: Option<String>,
}

impl HostProfile {
    pub fn header_is_edge(&self, value: &str) -> bool {
        self.fronted.as_deref().is_some_and(|name| {
            value
                .to_ascii_lowercase()
                .contains(&name.to_ascii_lowercase())
        })
    }
}

pub struct CheckContext<'a> {
    pub base_url: &'a str,
    pub root: &'a FetchResponse,
    pub calibration: &'a Calibration,
    pub profile: HostProfile,
    pub timeout: std::time::Duration,
    pub max_body: usize,
    pub injection_points: &'a [InjectionPoint],
    pub headless: bool,
    pub headers: &'a [(String, String)],
    pub replay: bool,
    pub auth_marker: Option<&'a str>,
    pub secondary: Option<&'a [(String, String)]>,
    pub pages: &'a [String],
}

#[derive(Debug, Clone)]
pub struct CheckFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub url: String,
    pub detail: serde_json::Value,
    pub validation: Option<ValidationResult>,
}

impl CheckFinding {
    pub fn with_exploit(mut self, exploit: Exploit) -> Self {
        if let Some(object) = self.detail.as_object_mut() {
            object.insert(
                "exploit".to_string(),
                serde_json::to_value(&exploit).unwrap_or(serde_json::Value::Null),
            );
        }
        self
    }

    pub fn note(mut self) -> Self {
        if let Some(object) = self.detail.as_object_mut() {
            object.insert("class".to_string(), serde_json::json!("note"));
            object.remove("exploit");
        }
        self
    }

    /// Demote to a note that a bug-bounty program has declared out of scope.
    /// Kept in the report under its own heading so the fact is never hidden,
    /// but it must not inflate the finding counts a triager reads.
    pub fn out_of_scope(mut self, reason: &str) -> Self {
        if let Some(object) = self.detail.as_object_mut() {
            object.insert("class".to_string(), serde_json::json!("note"));
            object.insert("out_of_scope".to_string(), serde_json::json!(reason));
            object.remove("exploit");
        }
        self
    }
}

/// How a finding is turned into proof: the human steps plus a machine-checkable
/// [`Proof`] that `web verify` re-evaluates against the live target. A finding
/// with no reproducible proof cannot claim to be confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exploit {
    pub impact: String,
    pub proof: Proof,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poc: Option<String>,
}

impl Exploit {
    pub fn new(impact: impl Into<String>, proof: Proof) -> Self {
        Self {
            impact: impact.into(),
            proof,
            steps: Vec::new(),
            curl: None,
            poc: None,
        }
    }

    pub fn steps(mut self, steps: &[&str]) -> Self {
        self.steps = steps.iter().map(|step| step.to_string()).collect();
        self
    }

    pub fn curl(mut self, curl: impl Into<String>) -> Self {
        self.curl = Some(curl.into());
        self
    }

    pub fn poc(mut self, poc: impl Into<String>) -> Self {
        self.poc = Some(poc.into());
        self
    }
}

/// A proof is re-derived, never trusted from the original scan. `web verify`
/// re-issues the request (or DNS query) and evaluates the variant; a mismatch
/// means the finding is stale or gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Proof {
    HeaderAbsent { header: String },
    HeaderPresent { header: String, value: String },
    BodyContains { marker: String },
    JsonBody,
    CookieMissingFlag { name: String, flag: String },
    CorsReflected,
    TimeDelay { seconds: u64 },
    RedirectTo { host: String },
    StatusIs { status: u16 },
    PathSignature { signature: String },
    AuthBypass { marker: String },
    CrossIdentity { marker: String },
    SsrfCanary { token: String },
    JwtAlgNone { marker: String },
    DnsTxtAbsent { name: String, prefix: String },
    PortsOpen { ports: Vec<u16> },
    EmailPosture { domain: String, title: String },
    CertInvalid { reason: String },
    Takeover { cname: String, marker: String },
}

#[async_trait]
pub trait ExposureCheck: Send + Sync {
    async fn run(&self, context: &CheckContext<'_>, transport: &dyn Transport)
    -> Vec<CheckFinding>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> FetchResponse {
        FetchResponse {
            status,
            final_url: "https://example.com/.env".to_string(),
            headers: headers
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            body: body.to_vec(),
            truncated: false,
            out_of_scope_redirect: None,
            elapsed_ms: 1,
        }
    }

    fn calibration(size: usize) -> Calibration {
        use sha2::{Digest, Sha256};
        Calibration {
            hostname: "example.com".to_string(),
            soft404_status: 200,
            soft404_size: size,
            soft404_hash: hex::encode(Sha256::digest(vec![b'x'; size])),
            waf: None,
            auth_wall: false,
            calibrated_at: "2026-12-08T00:00:00Z".to_string(),
            expires_at: "2026-12-15T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn env_signature_accepts_real_pairs_and_rejects_html() {
        assert!(PathSignature::EnvFile.matches(&response(
            200,
            &[],
            b"APP_KEY=base64:abc123\nDB_PASSWORD=hunter2\n"
        )));
        assert!(!PathSignature::EnvFile.matches(&response(
            200,
            &[],
            b"<html><body>not found</body></html>"
        )));
        assert!(!PathSignature::EnvFile.matches(&response(200, &[], b"EMPTY=\n")));
    }

    #[test]
    fn git_signatures_reject_soft_404_style_pages() {
        assert!(PathSignature::GitHead.matches(&response(200, &[], b"ref: refs/heads/main\n")));
        assert!(PathSignature::GitHead.matches(&response(
            200,
            &[],
            b"0123456789abcdef0123456789abcdef01234567\n"
        )));
        assert!(!PathSignature::GitHead.matches(&response(200, &[], b"<html>nope</html>")));
        assert!(PathSignature::GitConfig.matches(&response(
            200,
            &[],
            b"[core]\n\trepositoryformatversion = 0\n"
        )));
    }

    #[test]
    fn archive_signature_uses_magic_bytes() {
        assert!(PathSignature::Archive.matches(&response(200, &[], b"PK\x03\x04rest")));
        assert!(PathSignature::Archive.matches(&response(200, &[], b"\x1f\x8b\x08rest")));
        assert!(!PathSignature::Archive.matches(&response(200, &[], b"plain text")));
    }

    #[test]
    fn debug_signatures_match_their_fingerprints() {
        assert!(PathSignature::SpringActuator.matches(&response(
            200,
            &[("content-type", "application/json")],
            br#"{"_links":{"self":{"href":"http://x/actuator"},"health":{"href":"http://x/actuator/health"}}}"#,
        )));
        assert!(!PathSignature::SpringActuator.matches(&response(
            200,
            &[("content-type", "text/html")],
            b"<html>not found</html>",
        )));
        assert!(PathSignature::Swagger.matches(&response(
            200,
            &[],
            br#"{"openapi":"3.0.0","paths":{}}"#,
        )));
        assert!(!PathSignature::Swagger.matches(&response(200, &[], b"<html>hello</html>")));
        assert!(PathSignature::Pprof.matches(&response(200, &[], b"Types of profiles available")));
        assert!(PathSignature::SqlDump.matches(&response(
            200,
            &[],
            b"CREATE TABLE x (id int);\nINSERT INTO x VALUES (1);"
        )));
        assert!(!PathSignature::SqlDump.matches(&response(200, &[], b"select 1")));
        assert!(PathSignature::SvnEntries.matches(&response(
            200,
            &[],
            b"<?xml version=\"1.0\"?><wc-entries></wc-entries>"
        )));
        assert!(PathSignature::PhpMyAdmin.matches(&response(
            200,
            &[],
            b"<title>phpMyAdmin</title><div class=\"pma_navigation\">"
        )));
        assert!(PathSignature::Hprof.matches(&response(200, &[], b"JAVA PROFILE 1.0.2")));
        assert!(!PathSignature::Hprof.matches(&response(200, &[], b"plain text")));
    }

    #[test]
    fn soft_404_matches_same_status_and_size() {
        let calibration = calibration(1000);
        assert!(looks_like_soft_404(
            &response(200, &[], &vec![b'x'; 1000]),
            &calibration
        ));
        assert!(!looks_like_soft_404(
            &response(200, &[], &vec![b'y'; 2000]),
            &calibration
        ));
    }

    #[test]
    fn soft_404_treats_different_status_as_real() {
        let calibration = calibration(1000);
        assert!(!looks_like_soft_404(
            &response(404, &[], &vec![b'y'; 2000]),
            &calibration
        ));
    }

    #[test]
    fn block_pages_are_not_paths() {
        assert!(looks_like_block(&response(
            403,
            &[("cf-mitigated", "challenge"), ("server", "cloudflare")],
            b"<html>challenge</html>"
        )));
        assert!(looks_like_block(&response(
            403,
            &[("x-vercel-mitigated", "challenge")],
            b"<html>challenge</html>"
        )));
        // An origin 403 with no WAF fingerprint is a real protected path.
        assert!(!looks_like_block(&response(403, &[], b"forbidden")));
        // A JSON API 403 behind a CDN is an origin response, not a WAF block.
        assert!(!looks_like_block(&response(
            403,
            &[
                ("cf-ray", "8a1b2c3d"),
                ("server", "cloudflare"),
                ("content-type", "application/json"),
            ],
            br#"{"error":"forbidden"}"#,
        )));
        // An app HTML 403 behind a CDN with no WAF block markers is origin, not WAF.
        assert!(!looks_like_block(&response(
            403,
            &[("x-vercel-id", "sin1::abc"), ("content-type", "text/html"),],
            b"<html><body><h1>Directory listing disabled</h1></body></html>",
        )));
        // A 200 is never a block.
        assert!(!looks_like_block(&response(200, &[], b"ok")));
    }

    #[test]
    fn waf_fingerprints_cloudflare_vercel_and_akamai() {
        assert_eq!(
            fingerprint_waf(&[("cf-ray".to_string(), "abc".to_string())], ""),
            Some("cloudflare".to_string())
        );
        assert_eq!(
            fingerprint_waf(&[("x-vercel-id".to_string(), "fra1::abc".to_string())], ""),
            Some("vercel".to_string())
        );
        assert_eq!(
            fingerprint_waf(&[("server".to_string(), "AkamaiGHost".to_string())], ""),
            Some("akamai".to_string())
        );
        assert_eq!(fingerprint_waf(&[], "hello"), None);
    }

    #[test]
    fn fingerprint_waf_recognizes_f5_cookies_and_reject_pages() {
        let headers = vec![(
            "Set-Cookie".to_string(),
            "TS01963b42=abc; Path=/".to_string(),
        )];
        assert_eq!(fingerprint_waf(&headers, ""), Some("f5".to_string()));
        let bigip = vec![(
            "set-cookie".to_string(),
            "BIGipServer~pool=rd1o0ffff0a82053bo8080".to_string(),
        )];
        assert_eq!(fingerprint_waf(&bigip, ""), Some("f5".to_string()));
        assert_eq!(
            fingerprint_waf(&[], "Request Rejected support ID 123"),
            Some("f5".to_string())
        );
        assert_eq!(fingerprint_waf(&[], "ok"), None);
    }

    #[test]
    fn header_is_edge_matches_the_fronted_name() {
        let profile = HostProfile {
            fronted: Some("cloudflare".to_string()),
            ..Default::default()
        };
        assert!(profile.header_is_edge("cloudflare"));
        assert!(profile.header_is_edge("Cloudflare"));
        assert!(!profile.header_is_edge("nginx"));
        assert!(!HostProfile::default().header_is_edge("nginx"));
    }

    #[test]
    fn auth_wall_detects_challenge_and_password_form() {
        assert!(detect_auth_wall(401, &[], ""));
        assert!(detect_auth_wall(
            403,
            &[],
            "<form><input type=\"password\"></form>"
        ));
        assert!(!detect_auth_wall(200, &[], "<p>hello</p>"));
    }

    #[test]
    fn default_probes_have_unique_paths() {
        let probes = default_path_probes();
        let mut paths: Vec<&str> = probes.iter().map(|probe| probe.path).collect();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), probes.len());
    }

    #[test]
    fn calibration_expiry_is_ordered() {
        let current = calibration(10);
        assert!(current.is_current("2026-12-10T00:00:00Z"));
        assert!(!current.is_current("2026-12-20T00:00:00Z"));
    }

    /// After `--headless`, the 403 is gone but the DOM may still be the
    /// challenge. Judging by body alone must catch every provider we know, and
    /// must not fire on ordinary content that merely mentions the WAF.
    #[test]
    fn challenge_pages_are_detected_by_body_alone() {
        for page in [
            "<html><title>Just a moment...</title></html>",
            "Attention Required! | Cloudflare",
            "<title>Vercel Security Checkpoint</title>",
            "<h1>Checking your browser before accessing example.com</h1>",
            "Enable JavaScript and cookies to continue",
            "<script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate\"></script>",
            "<div class=\"cf-chl-xxx\"></div>",
            "DDoS protection by Cloudflare",
        ] {
            assert!(looks_like_challenge_page(page), "missed: {page}");
        }

        for page in [
            "<html><body><h1>Welcome to example.com</h1><p>Our blog.</p></body></html>",
            "<html><footer>Protected by a Web Application Firewall</footer></html>",
            "<html><body>Loading, just a moment please</body></html>",
        ] {
            assert!(!looks_like_challenge_page(page), "false positive: {page}");
        }
    }

    #[test]
    fn exploit_serializes_with_a_tagged_proof_and_injects_into_detail() {
        let exploit = Exploit::new("any site can read authenticated data", Proof::CorsReflected)
            .curl("curl -H 'Origin: https://evil.example' -D- https://x/")
            .steps(&["host the PoC", "visit it"]);
        let value = serde_json::to_value(&exploit).expect("serialize");
        assert_eq!(value["proof"]["kind"], "cors_reflected");

        let finding = CheckFinding {
            kind: FindingKind::Misconfig,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            title: "CORS reflects arbitrary origins".to_string(),
            url: "https://x/".to_string(),
            detail: serde_json::json!({"check": "cors"}),
            validation: None,
        }
        .with_exploit(exploit);
        assert_eq!(finding.detail["exploit"]["proof"]["kind"], "cors_reflected");
        assert_eq!(finding.detail["check"], "cors");
    }

    #[test]
    fn path_signature_names_round_trip() {
        for signature in [
            PathSignature::EnvFile,
            PathSignature::Archive,
            PathSignature::SpringActuator,
            PathSignature::GenericBody,
        ] {
            assert_eq!(PathSignature::from_name(signature.name()), Some(signature));
        }
        assert_eq!(PathSignature::from_name("nope"), None);
    }
}
