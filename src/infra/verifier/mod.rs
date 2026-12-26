use crate::infra::live_probe::{
    DbTarget, RedisProbe, TcpProbe, parse_db_target, probe_redis, probe_redis_tls, probe_tcp,
    require_public_host,
};
use crate::infra::regex_parser::has_placeholder_markers;
use crate::infra::signing::{
    aws_authorization_header, aws_signature, aws_signing_key, aws_string_to_sign,
    azure_authorization_header, azure_signature, azure_string_to_sign, sha256_hex,
};
use base64::{Engine as _, engine::general_purpose};
use regex::Regex;
use reqwest::{Client, StatusCode};
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    Valid(String),
    Invalid(String),
    Unverified(String),
    Retry(String),
}

#[derive(Default)]
pub struct VerifyContext<'a> {
    pub text: &'a str,
}

pub struct CredentialVerifier {
    client: Client,
}

impl CredentialVerifier {
    pub fn new() -> Self {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .user_agent("creed-audit/0.1")
            .build()
            .expect("failed to build verifier HTTP client");

        Self { client }
    }
}

fn find_vault_addr(text: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)vault[_-]?addr\s*[:=]\s*["']?(https?://[^\s"'`]+)"#).ok()?;
    re.captures(text)
        .map(|c| c[1].trim_end_matches('/').to_string())
}

fn find_shopify_domain(text: &str) -> Option<String> {
    let re = Regex::new(r"(?i)\b([a-z0-9][a-z0-9-]*\.myshopify\.com)\b").ok()?;
    re.captures(text).map(|c| c[1].to_lowercase())
}

fn find_docker_username(text: &str) -> Option<String> {
    let re = Regex::new(
        r#"(?i)(?:docker(?:hub)?[_-]?(?:user(?:name)?|login)|registry[_-]?user(?:name)?)\s*[:=]\s*["']?([A-Za-z0-9][A-Za-z0-9._-]{2,})"#,
    )
    .ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

fn redis_outcome(probe: RedisProbe, target: &DbTarget) -> VerificationStatus {
    match probe {
        RedisProbe::Accepted(detail) => VerificationStatus::Valid(format!(
            "Active Redis credentials ({}@{}) - {}",
            target.user.as_deref().unwrap_or("default"),
            target.host,
            detail
        )),
        RedisProbe::Rejected(detail) => {
            VerificationStatus::Invalid(format!("Redis rejected: {}", detail))
        }
        RedisProbe::Reachable(detail) => VerificationStatus::Unverified(format!(
            "Redis {} reachable, auth not proven: {}",
            target.host, detail
        )),
        RedisProbe::Unreachable(detail) => {
            VerificationStatus::Retry(format!("Redis unreachable: {}", detail))
        }
        RedisProbe::Blocked(detail) => {
            VerificationStatus::Unverified(format!("Redis probe blocked: {}", detail))
        }
    }
}

async fn reachability_only(cred_type: &str, target: &DbTarget) -> VerificationStatus {
    match probe_tcp(target, Duration::from_secs(3)).await {
        TcpProbe::Reachable => VerificationStatus::Unverified(format!(
            "{}: {}:{} reachable, auth not attempted",
            cred_type, target.host, target.port
        )),
        TcpProbe::Unreachable(detail) => VerificationStatus::Unverified(format!(
            "{}: {}:{} unreachable ({})",
            cred_type, target.host, target.port, detail
        )),
        TcpProbe::Blocked(detail) => {
            VerificationStatus::Unverified(format!("{}: probe blocked ({})", cred_type, detail))
        }
    }
}

fn classify_postgres_error(e: &tokio_postgres::Error) -> VerificationStatus {
    if let Some(db) = e.as_db_error() {
        let code = db.code().code();
        if code.starts_with("28") {
            return VerificationStatus::Invalid(format!(
                "PostgreSQL auth failed (SQLSTATE {})",
                code
            ));
        }
        if code == "3D000" {
            // Authentication happens before catalog lookup, so this proves the
            // password was accepted even though the database name is wrong.
            return VerificationStatus::Valid(
                "PostgreSQL password accepted (database does not exist)".to_string(),
            );
        }
        return VerificationStatus::Unverified(format!(
            "PostgreSQL server error {}: {}",
            code,
            db.message()
        ));
    }
    VerificationStatus::Retry(format!("PostgreSQL connection error: {}", e))
}

struct AzureConnection {
    account: String,
    key: String,
    endpoint_suffix: String,
}

fn parse_azure_connection_string(value: &str) -> Option<AzureConnection> {
    let mut account = None;
    let mut key = None;
    let mut suffix = "core.windows.net".to_string();
    for part in value.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "accountname" => account = Some(v.trim().to_string()),
            "accountkey" => key = Some(v.trim().to_string()),
            "endpointsuffix" => {
                let v = v.trim();
                if !v.is_empty() {
                    suffix = v.to_string();
                }
            }
            _ => {}
        }
    }
    let account = account?;
    let key = key?;
    if account.is_empty() || key.is_empty() {
        return None;
    }
    Some(AzureConnection {
        account,
        key,
        endpoint_suffix: suffix,
    })
}

fn supabase_project_ref(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| general_purpose::URL_SAFE.decode(payload))
        .or_else(|_| general_purpose::STANDARD.decode(payload))
        .ok()?;
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    json["ref"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn find_aws_secret(text: &str) -> Option<String> {
    let re = Regex::new(
        r#"(?i)(?:aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|secretAccessKey|aws[_-]?secret[_-]?key)\s*["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)"#,
    )
    .ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

fn find_aws_session_token(text: &str) -> Option<String> {
    let re = Regex::new(
        r#"(?i)(?:aws[_-]?session[_-]?token|session[_-]?token|sessionToken|security[_-]?token)\s*["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{16,})"#,
    )
    .ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

fn find_twilio_account(text: &str) -> Option<String> {
    let re = Regex::new(r"\b(AC[0-9a-fA-F]{32})\b").ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

fn find_twilio_secret(text: &str) -> Option<String> {
    let re = Regex::new(
        r#"(?i)twilio[_-]?(?:api[_-]?key[_-]?secret|api[_-]?secret|auth[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9]{16,64})"#,
    )
    .ok()?;
    re.captures(text).map(|c| c[1].to_string())
}

async fn verify_aws_sigv4(
    client: &Client,
    access_key: &str,
    secret: &str,
    session_token: Option<&str>,
) -> VerificationStatus {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (amz_date, date) = format_amz_date(now);
    let region = "us-east-1";
    let service = "sts";
    let host = "sts.amazonaws.com";
    let body = "Action=GetCallerIdentity&Version=2011-06-15";
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";
    let (canonical_headers, signed_headers) = match session_token {
        Some(token) => (
            format!(
                "content-type:{}\nhost:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                content_type, host, amz_date, token
            ),
            "content-type;host;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "content-type:{}\nhost:{}\nx-amz-date:{}\n",
                content_type, host, amz_date
            ),
            "content-type;host;x-amz-date",
        ),
    };
    let canonical_request = format!(
        "POST\n/\n\n{}\n{}\n{}",
        canonical_headers,
        signed_headers,
        sha256_hex(body.as_bytes())
    );
    let scope = format!("{}/{}/{}/aws4_request", date, region, service);
    let string_to_sign =
        aws_string_to_sign(&amz_date, &scope, &sha256_hex(canonical_request.as_bytes()));
    let signing_key = aws_signing_key(secret, &date, region, service);
    let signature = aws_signature(&signing_key, &string_to_sign);
    let authorization = aws_authorization_header(
        access_key,
        &date,
        region,
        service,
        signed_headers,
        &signature,
    );

    let mut req = client
        .post(format!("https://{}/", host))
        .header("Content-Type", content_type)
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", authorization);
    if let Some(token) = session_token {
        req = req.header("X-Amz-Security-Token", token);
    }
    let res = req.body(body.to_string()).send().await;

    match res {
        Ok(r) if r.status().is_success() => {
            let text = r.text().await.unwrap_or_default();
            let account = extract_xml_tag(&text, "Account").unwrap_or_default();
            let arn = extract_xml_tag(&text, "Arn").unwrap_or_default();
            VerificationStatus::Valid(format!(
                "Active AWS credentials (account {}, identity {})",
                if account.is_empty() { "?" } else { &account },
                if arn.is_empty() { "?" } else { &arn }
            ))
        }
        Ok(r) if r.status() == StatusCode::FORBIDDEN || r.status() == StatusCode::BAD_REQUEST => {
            let text = r.text().await.unwrap_or_default();
            let code = extract_xml_tag(&text, "Code").unwrap_or_default();
            match code.as_str() {
                "InvalidClientTokenId" | "SignatureDoesNotMatch" | "AuthFailure" => {
                    VerificationStatus::Invalid(format!("AWS rejected credentials ({})", code))
                }
                "RequestTimeTooSkewed" | "ExpiredToken" | "TokenRefreshRequired" => {
                    VerificationStatus::Retry(format!("AWS transient: {}", code))
                }
                _ => VerificationStatus::Unverified(format!(
                    "AWS response: {}",
                    if code.is_empty() { "unknown" } else { &code }
                )),
            }
        }
        other => classify_non_success(other).await,
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_string())
}

fn format_amz_date(secs: u64) -> (String, String) {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let date = format!("{:04}{:02}{:02}", year, month, day);
    let amz = format!(
        "{}T{:02}{:02}{:02}Z",
        date,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    );
    (amz, date)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn google_restricted_reason(json: &Value) -> Option<String> {
    const RESTRICTED: &[&str] = &[
        "API_KEY_HTTP_REFERRER_BLOCKED",
        "API_KEY_IP_ADDRESS_BLOCKED",
        "API_KEY_SERVICE_BLOCKED",
        "API_KEY_ANDROID_APP_BLOCKED",
        "API_KEY_IOS_APP_BLOCKED",
    ];
    json["error"]["details"]
        .as_array()?
        .iter()
        .filter_map(|detail| detail["reason"].as_str())
        .find(|reason| RESTRICTED.contains(reason))
        .map(String::from)
}

async fn verify_json_response<F>(
    res: Result<reqwest::Response, reqwest::Error>,
    validator: F,
) -> VerificationStatus
where
    F: FnOnce(&Value) -> Option<String>,
{
    match res {
        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
            Ok(json) => match validator(&json) {
                Some(detail) => VerificationStatus::Valid(detail),
                None => VerificationStatus::Unverified(
                    "HTTP 200 but unexpected JSON schema".to_string(),
                ),
            },
            Err(e) => VerificationStatus::Retry(format!("Invalid JSON payload: {}", e)),
        },
        other => classify_non_success(other).await,
    }
}

async fn classify_non_success(
    res: Result<reqwest::Response, reqwest::Error>,
) -> VerificationStatus {
    match res {
        Ok(r) => {
            let status = r.status();
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST {
                VerificationStatus::Invalid(format!("HTTP {}", status.as_u16()))
            } else if status == StatusCode::FORBIDDEN {
                VerificationStatus::Invalid("HTTP 403 Forbidden".to_string())
            } else if status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::REQUEST_TIMEOUT
                || status.is_server_error()
            {
                VerificationStatus::Retry(format!("HTTP {} (transient)", status.as_u16()))
            } else {
                VerificationStatus::Unverified(format!("HTTP {}", status.as_u16()))
            }
        }
        Err(e) => VerificationStatus::Retry(format!("Network error: {}", e)),
    }
}

mod dispatch;
mod families;

#[cfg(test)]
#[path = "../verifier_tests.rs"]
mod tests;
