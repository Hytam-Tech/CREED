use async_trait::async_trait;
use std::time::Duration;

use crate::domain::web::checks::{
    Calibration, CheckContext, CheckFinding, Exploit, ExposureCheck, PathProbe, PathSignature,
    Proof, default_path_probes, detect_auth_wall, fingerprint_waf, looks_like_soft_404,
};
use crate::domain::web::cookie_verify::verify_cookie_value;
use crate::domain::web::finding::{Confidence, FindingKind, Severity};
use crate::domain::web::ports::{FetchRequest, FetchResponse, Transport};
use crate::domain::web::validation::{ValidationMethod, ValidationResult};
use crate::domain::web::{iso_in_days, now_iso};

pub async fn calibrate(
    transport: &dyn Transport,
    hostname: &str,
    root: &FetchResponse,
    timeout: Duration,
    max_body: usize,
    headers: &[(String, String)],
    seed: Option<u64>,
) -> Calibration {
    let seed = seed.unwrap_or_else(rand::random);
    let probe_paths = random_probe_paths(seed);
    let root_url = root.final_url.trim_end_matches('/');
    let mut probes: Vec<FetchResponse> = Vec::with_capacity(probe_paths.len());

    for path in &probe_paths {
        let request = FetchRequest {
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
            url: format!("{}{}", root_url, path),
            timeout,
            max_body,
            headers: headers.to_vec(),
        };
        if let Ok(response) = transport.fetch(&request).await {
            probes.push(response);
        }
    }

    // Use the median-sized response across the 3 probes so a single transient
    // outlier does not skew the soft-404 baseline.
    probes.sort_by_key(|response| response.body.len());
    let reference = probes.get(probes.len() / 2).unwrap_or(root);
    let soft404_size = reference.body.len();
    let soft404_hash = hash_body(&reference.body);

    Calibration {
        hostname: hostname.to_string(),
        soft404_status: reference.status,
        soft404_size,
        soft404_hash,
        waf: fingerprint_waf(&root.headers, &String::from_utf8_lossy(&root.body)),
        auth_wall: detect_auth_wall(
            root.status,
            &root.headers,
            &String::from_utf8_lossy(&root.body),
        ),
        calibrated_at: now_iso(),
        expires_at: iso_in_days(7),
    }
}

/// Three probe paths that must never collide with a real resource. The seed
/// picks them: `None` uses the clock (unpredictable, the production default),
/// `Some(n)` is deterministic so a run can be reproduced byte for byte.
fn random_probe_paths(seed: u64) -> [String; 3] {
    [
        format!("/.creed-{}-1", seed),
        format!("/.creed-{}-2", seed.wrapping_add(7)),
        format!("/.creed-{}-3", seed.wrapping_add(13)),
    ]
}

fn hash_body(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(body))
}

pub fn finding_from_check(
    engagement_id: &str,
    hostname: &str,
    check: &CheckFinding,
) -> crate::domain::web::finding::Finding {
    use crate::domain::web::finding::{Finding, fingerprint};

    let fingerprint = fingerprint(&[
        check.kind.as_str(),
        check.title.as_str(),
        hostname,
        check.url.as_str(),
    ]);
    let mut detail = check.detail.clone();
    if let Some(object) = detail.as_object_mut() {
        let method = object
            .get("method")
            .and_then(|value| value.as_str())
            .unwrap_or("GET")
            .to_string();
        object.insert("url".to_string(), serde_json::json!(check.url));
        object.insert(
            "evidence".to_string(),
            serde_json::json!({
                "request": { "method": method, "url": check.url },
                "status": check.detail.get("status").cloned().unwrap_or(serde_json::Value::Null),
                "matched": check.validation.as_ref().map(|v| v.detail.clone()),
                "why": check
                    .detail
                    .get("exploit")
                    .and_then(|exploit| exploit.get("impact"))
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            }),
        );
    }
    let now = now_iso();
    Finding {
        engagement_id: engagement_id.to_string(),
        hostname: hostname.to_string(),
        url: check.url.clone(),
        kind: check.kind.clone(),
        severity: check.severity,
        confidence: check.confidence,
        fingerprint,
        title: check.title.clone(),
        detail,
        validation: check.validation.clone(),
        first_seen: now.clone(),
        last_seen: now,
    }
}

fn body_contains(response: &FetchResponse, marker: &str) -> bool {
    String::from_utf8_lossy(&response.body).contains(marker)
}

const INJECTION_PARAMS: &[&str] = &[
    "q", "s", "search", "query", "name", "id", "page", "lang", "view", "file",
];

/// A payload whose presence verbatim in an HTML body proves the input was not
/// encoded. If the server escapes `<`/`"` the marker never appears.
const XSS_MARKER: &str = "\"><creedx>";
/// Upper bound on distinct injection points probed per check, so a page full of
/// form fields cannot turn one check into a hundred requests.
const MAX_PROBE_POINTS: usize = 16;

#[derive(Debug, Clone)]
struct Probe {
    url: String,
    method: crate::domain::web::ports::HttpMethod,
    body: Option<String>,
}

impl Probe {
    fn from_point(point: &crate::domain::web::checks::InjectionPoint, payload: &str) -> Self {
        let (url, body) = point.with_payload(payload);
        Self {
            url,
            method: point.method,
            body,
        }
    }
}

fn fallback_points(context: &CheckContext<'_>) -> Vec<crate::domain::web::checks::InjectionPoint> {
    if !context.injection_points.is_empty() {
        return context
            .injection_points
            .iter()
            .take(MAX_PROBE_POINTS)
            .cloned()
            .collect();
    }
    let base = context.base_url.trim_end_matches('/');
    INJECTION_PARAMS
        .iter()
        .map(|param| crate::domain::web::checks::InjectionPoint {
            url: format!(
                "{}?{}={}",
                base,
                param,
                crate::domain::web::checks::INJECTION_PLACEHOLDER
            ),
            param: (*param).to_string(),
            method: crate::domain::web::ports::HttpMethod::Get,
            body: None,
        })
        .collect()
}

async fn probe_fetch(
    transport: &dyn Transport,
    context: &CheckContext<'_>,
    probe: &Probe,
) -> Result<FetchResponse, crate::domain::web::ports::FetchError> {
    let mut headers = context.headers.to_vec();
    if let Some(body) = &probe.body
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        headers.push((
            "content-type".to_string(),
            infer_content_type(body).to_string(),
        ));
    }
    let request = FetchRequest {
        method: probe.method,
        body: probe.body.clone(),
        url: probe.url.clone(),
        timeout: context.timeout,
        max_body: context.max_body,
        headers,
    };
    transport.fetch(&request).await
}

pub(crate) fn infer_content_type(body: &str) -> &'static str {
    let trimmed = body.trim_start();
    if trimmed.starts_with('<') {
        "application/xml"
    } else if trimmed.starts_with('{') || trimmed.starts_with('[') {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    }
}

/// Deterministic per-point canary token, so a finding and a test can name the
/// exact string that must (and must not) be echoed.
fn ssrf_token(point_url: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in point_url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("creedssrf{:016x}", hash)
}

async fn fetch_with(
    transport: &dyn Transport,
    context: &CheckContext<'_>,
    url: &str,
    headers: &[(String, String)],
) -> Option<FetchResponse> {
    let request = FetchRequest {
        method: crate::domain::web::ports::HttpMethod::Get,
        body: None,
        url: url.to_string(),
        timeout: context.timeout,
        max_body: context.max_body,
        headers: headers.to_vec(),
    };
    transport.fetch(&request).await.ok()
}

fn forge_alg_none(token: &str, alg: &str) -> Option<String> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    parts.next()?;
    let header_bytes = engine.decode(header_b64).ok()?;
    let mut header: serde_json::Value = serde_json::from_slice(&header_bytes).ok()?;
    header["alg"] = serde_json::json!(alg);
    let encoded = engine.encode(serde_json::to_vec(&header).ok()?);
    Some(format!("{}.{}.", encoded, payload_b64))
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                (byte as char).to_string()
            } else {
                format!("%{:02X}", byte)
            }
        })
        .collect()
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    Some(
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or(rest)
            .split('@')
            .next_back()
            .unwrap_or(rest),
    )
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub use admin::AdminExposeCheck;
pub use authdiff::{AuthDiffCheck, JwtAlgNoneCheck};
pub use cookies::{CookieCheck, CookieSignatureCheck};
pub use debug::DebugExposeCheck;
pub use headers::HeaderCheck;
pub use lfi::LfiCheck;
pub use path::PathCheck;
pub use redirect::OpenRedirectCheck;
pub use sqli::SqlInjectionCheck;
pub use ssrf::SsrfCheck;
pub use ssti::SstiCheck;
pub use xss::ReflectedXssCheck;
pub use xxe::XxeCheck;

mod admin;
mod authdiff;
mod cookies;
mod debug;
mod headers;
mod lfi;
mod path;
mod redirect;
mod sqli;
mod ssrf;
mod ssti;
mod xss;
mod xxe;

#[cfg(test)]
#[path = "../checks_tests.rs"]
mod tests;
