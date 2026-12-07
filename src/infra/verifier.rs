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
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .user_agent("creed-audit/0.1")
            .build()
            .expect("failed to build verifier HTTP client");

        Self { client }
    }

    pub async fn verify(
        &self,
        cred_type: &str,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
        if has_placeholder_markers(value) {
            return VerificationStatus::Invalid("Matched placeholder blacklist".to_string());
        }

        if cred_type.contains("Private Key") {
            if value.contains("-----BEGIN") && value.contains("-----END") && value.len() >= 160 {
                return VerificationStatus::Unverified(
                    "PEM format valid (manual review required)".to_string(),
                );
            }
            return VerificationStatus::Invalid("Malformed private key block".to_string());
        }

        if cred_type == "Slack Webhook" || cred_type == "Discord Webhook" {
            return VerificationStatus::Unverified(
                "webhook URL valid (not triggered to avoid side effects)".to_string(),
            );
        }
        if cred_type == "1Password Service Token" {
            return VerificationStatus::Unverified(
                "1Password service token format valid (no live check)".to_string(),
            );
        }
        if cred_type == "PyPI Token" {
            return VerificationStatus::Unverified(
                "PyPI token format valid (no whoami endpoint)".to_string(),
            );
        }
        if cred_type == "Google OAuth Client Secret" {
            return VerificationStatus::Unverified(
                "Google OAuth client secret format valid (no live check)".to_string(),
            );
        }

        match cred_type {
            "OpenAI Key" | "OpenAI Legacy" => {
                let res = self
                    .client
                    .get("https://api.openai.com/v1/models")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["data"].is_array() {
                        Some("Active OpenAI API key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Anthropic Key" => {
                let res = self
                    .client
                    .get("https://api.anthropic.com/v1/models")
                    .header("x-api-key", value)
                    .header("anthropic-version", "2023-06-01")
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["data"].is_array() {
                        Some("Active Anthropic API key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Google Cloud API" => {
                let url = format!(
                    "https://generativelanguage.googleapis.com/v1beta/models?key={}",
                    urlencoding::encode(value)
                );
                let res = self.client.get(&url).send().await;
                match res {
                    Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                        Ok(json) if json["models"].is_array() => VerificationStatus::Valid(
                            "Active Google Gemini/Cloud API key".to_string(),
                        ),
                        Ok(_) => VerificationStatus::Unverified(
                            "HTTP 200 but unexpected JSON schema".to_string(),
                        ),
                        Err(e) => VerificationStatus::Retry(format!("Invalid JSON payload: {}", e)),
                    },
                    Ok(r) if r.status() == StatusCode::FORBIDDEN => {
                        let json: Value = r.json().await.unwrap_or_default();
                        match google_restricted_reason(&json) {
                            Some(reason) => VerificationStatus::Valid(format!(
                                "Active Google API key (restricted: {})",
                                reason
                            )),
                            None => VerificationStatus::Invalid("HTTP 403 Forbidden".to_string()),
                        }
                    }
                    other => classify_non_success(other).await,
                }
            }
            "HuggingFace Token" => {
                let res = self
                    .client
                    .get("https://huggingface.co/api/whoami-v2")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let name = json["name"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active HuggingFace token (@{})", name))
                })
                .await
            }
            "Groq API Key" => {
                let res = self
                    .client
                    .get("https://api.groq.com/openai/v1/models")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["data"].is_array() {
                        Some("Active Groq API key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Replicate Token" => {
                let res = self
                    .client
                    .get("https://api.replicate.com/v1/account")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let user = json["username"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active Replicate token (@{})", user))
                })
                .await
            }
            "Stripe Live" | "Stripe Restricted" => {
                let encoded = general_purpose::STANDARD.encode(format!("{}:", value));
                let res = self
                    .client
                    .get("https://api.stripe.com/v1/account")
                    .header("Authorization", format!("Basic {}", encoded))
                    .send()
                    .await;
                match res {
                    Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                        Ok(json)
                            if json["id"]
                                .as_str()
                                .map(|id| id.starts_with("acct_"))
                                .unwrap_or(false) =>
                        {
                            let acct = json["id"].as_str().unwrap_or("acct");
                            VerificationStatus::Valid(format!("Active Stripe key ({})", acct))
                        }
                        _ => VerificationStatus::Unverified(
                            "Unexpected Stripe 200 payload".to_string(),
                        ),
                    },
                    Ok(r) if r.status() == StatusCode::FORBIDDEN => match r.json::<Value>().await {
                        Ok(json)
                            if json["error"]["type"].as_str() == Some("invalid_request_error") =>
                        {
                            VerificationStatus::Valid(
                                "Active Stripe restricted key (scoped permissions)".to_string(),
                            )
                        }
                        _ => VerificationStatus::Invalid("HTTP 403 Forbidden".to_string()),
                    },
                    other => classify_non_success(other).await,
                }
            }
            "SendGrid API Key" => {
                let res = self
                    .client
                    .get("https://api.sendgrid.com/v3/user/profile")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let email = json["email"]
                        .as_str()
                        .or_else(|| json["username"].as_str())
                        .filter(|s| !s.is_empty())?;
                    Some(format!("Active SendGrid API key ({})", email))
                })
                .await
            }
            "Discord Token" => {
                let res = self
                    .client
                    .get("https://discord.com/api/v10/users/@me")
                    .header("Authorization", format!("Bot {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["bot"].as_bool() == Some(true) {
                        let uname = json["username"].as_str().filter(|s| !s.is_empty())?;
                        Some(format!("Active Discord bot token (@{})", uname))
                    } else {
                        None
                    }
                })
                .await
            }
            "Slack Token" => {
                if value.starts_with("xapp-") {
                    let res = self
                        .client
                        .post("https://slack.com/api/apps.connections.open")
                        .header("Authorization", format!("Bearer {}", value))
                        .send()
                        .await;
                    return match res {
                        Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                            Ok(json) if json["ok"].as_bool() == Some(true) => {
                                VerificationStatus::Valid(
                                    "Active Slack app-level token".to_string(),
                                )
                            }
                            Ok(json) => {
                                let err = json["error"].as_str().unwrap_or("invalid_auth");
                                if err == "missing_scope" || err == "not_allowed_token_type" {
                                    VerificationStatus::Valid(format!(
                                        "Active Slack app-level token (limited: {})",
                                        err
                                    ))
                                } else if err == "invalid_auth" || err == "not_authed" {
                                    VerificationStatus::Invalid(format!("Slack rejected: {}", err))
                                } else {
                                    VerificationStatus::Unverified(format!(
                                        "Slack app token response: {}",
                                        err
                                    ))
                                }
                            }
                            Err(e) => VerificationStatus::Retry(format!("JSON parse error: {}", e)),
                        },
                        other => classify_non_success(other).await,
                    };
                }
                if value.starts_with("xoxe.") {
                    return VerificationStatus::Unverified(
                        "Slack refresh token format valid (manual review)".to_string(),
                    );
                }
                let res = self
                    .client
                    .post("https://slack.com/api/auth.test")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                match res {
                    Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                        Ok(json) if json["ok"].as_bool() == Some(true) => {
                            let team = json["team"].as_str().unwrap_or("unknown");
                            let user = json["user"].as_str().unwrap_or("unknown");
                            VerificationStatus::Valid(format!(
                                "Active Slack token ({}@{})",
                                user, team
                            ))
                        }
                        Ok(json) => {
                            let err = json["error"].as_str().unwrap_or("invalid_auth");
                            VerificationStatus::Invalid(format!("Slack rejected: {}", err))
                        }
                        Err(e) => VerificationStatus::Retry(format!("JSON parse error: {}", e)),
                    },
                    other => classify_non_success(other).await,
                }
            }
            "GitHub PAT" => {
                if value.starts_with("ghr_") {
                    return VerificationStatus::Unverified(
                        "GitHub refresh token format valid (requires client secret)".to_string(),
                    );
                }
                if value.starts_with("ghs_") {
                    let res = self
                        .client
                        .get("https://api.github.com/installation/repositories")
                        .header("Authorization", format!("Bearer {}", value))
                        .header("Accept", "application/vnd.github+json")
                        .send()
                        .await;
                    return verify_json_response(res, |json| {
                        if json["total_count"].is_u64() || json["repositories"].is_array() {
                            Some("Active GitHub App installation token".to_string())
                        } else {
                            None
                        }
                    })
                    .await;
                }
                let res = self
                    .client
                    .get("https://api.github.com/user")
                    .header("Authorization", format!("Bearer {}", value))
                    .header("Accept", "application/vnd.github+json")
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let login = json["login"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active GitHub token (@{})", login))
                })
                .await
            }
            "Telegram Bot" => {
                let url = format!("https://api.telegram.org/bot{}/getMe", value);
                let res = self.client.get(&url).send().await;
                match res {
                    Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                        Ok(json)
                            if json["ok"].as_bool() == Some(true)
                                && json["result"]["is_bot"].as_bool() == Some(true) =>
                        {
                            let uname =
                                json["result"]["username"].as_str().unwrap_or("unknown_bot");
                            VerificationStatus::Valid(format!("Active Telegram bot (@{})", uname))
                        }
                        Ok(_) => VerificationStatus::Invalid("Telegram rejected token".to_string()),
                        Err(e) => VerificationStatus::Retry(format!("JSON parse error: {}", e)),
                    },
                    other => classify_non_success(other).await,
                }
            }
            "Google OAuth Access Token" => {
                let url = format!(
                    "https://oauth2.googleapis.com/tokeninfo?access_token={}",
                    urlencoding::encode(value)
                );
                let res = self.client.get(&url).send().await;
                verify_json_response(res, |json| {
                    let aud = json["aud"]
                        .as_str()
                        .or_else(|| json["sub"].as_str())
                        .filter(|s| !s.is_empty())?;
                    Some(format!("Active Google OAuth access token (aud: {})", aud))
                })
                .await
            }
            "GitLab Token" => {
                let res = self
                    .client
                    .get("https://gitlab.com/api/v4/user")
                    .header("PRIVATE-TOKEN", value)
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let username = json["username"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active GitLab token (@{})", username))
                })
                .await
            }
            "npm Token" => {
                let res = self
                    .client
                    .get("https://registry.npmjs.org/-/whoami")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let username = json["username"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active npm token ({})", username))
                })
                .await
            }
            "DigitalOcean Token" => {
                let res = self
                    .client
                    .get("https://api.digitalocean.com/v2/account")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let email = json["account"]["email"]
                        .as_str()
                        .filter(|s| !s.is_empty())?;
                    Some(format!("Active DigitalOcean token ({})", email))
                })
                .await
            }
            "Notion Token" => {
                let res = self
                    .client
                    .get("https://api.notion.com/v1/users/me")
                    .header("Authorization", format!("Bearer {}", value))
                    .header("Notion-Version", "2022-06-28")
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let id = json["id"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active Notion token (bot {})", id))
                })
                .await
            }
            "OpenRouter Key" => {
                let res = self
                    .client
                    .get("https://openrouter.ai/api/v1/key")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let data = json.get("data")?;
                    if data.get("label").is_some() || data.get("usage").is_some() {
                        Some("Active OpenRouter key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Mailgun Key" => {
                let encoded = general_purpose::STANDARD.encode(format!("api:{}", value));
                let res = self
                    .client
                    .get("https://api.mailgun.net/v3/domains")
                    .header("Authorization", format!("Basic {}", encoded))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json.get("items").is_some() || json.get("total_count").is_some() {
                        Some("Active Mailgun key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Brevo API Key" => {
                let res = self
                    .client
                    .get("https://api.brevo.com/v3/account")
                    .header("api-key", value)
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let email = json["email"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active Brevo key ({})", email))
                })
                .await
            }
            "Airtable Token" => {
                let res = self
                    .client
                    .get("https://api.airtable.com/v0/meta/whoami")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let id = json["id"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active Airtable token (user {})", id))
                })
                .await
            }
            "Linear Token" => {
                let res = self
                    .client
                    .post("https://api.linear.app/graphql")
                    .header("Authorization", value)
                    .json(&serde_json::json!({"query": "{ viewer { id name } }"}))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let id = json["data"]["viewer"]["id"]
                        .as_str()
                        .filter(|s| !s.is_empty())?;
                    Some(format!("Active Linear token (viewer {})", id))
                })
                .await
            }
            "Vercel Token" => {
                let res = self
                    .client
                    .get("https://api.vercel.com/v2/user")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let user = json.get("user")?;
                    let name = user["username"].as_str().or_else(|| user["id"].as_str())?;
                    Some(format!("Active Vercel token ({})", name))
                })
                .await
            }
            "Heroku API Key" => {
                let res = self
                    .client
                    .get("https://api.heroku.com/account")
                    .header("Authorization", format!("Bearer {}", value))
                    .header("Accept", "application/vnd.heroku+json; version=3")
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let email = json["email"].as_str().filter(|s| !s.is_empty())?;
                    Some(format!("Active Heroku key ({})", email))
                })
                .await
            }
            "Resend Key" => {
                let res = self
                    .client
                    .get("https://api.resend.com/domains")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["data"].is_array() {
                        Some("Active Resend key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "New Relic API Key" => {
                let res = self
                    .client
                    .get("https://api.newrelic.com/v2/users.json")
                    .header("Api-Key", value)
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["users"].is_array() {
                        Some("Active New Relic API key".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "Terraform Cloud Token" => {
                let res = self
                    .client
                    .get("https://app.terraform.io/api/v2/account/details")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    let username = json["data"]["attributes"]["username"]
                        .as_str()
                        .filter(|s| !s.is_empty())?;
                    Some(format!("Active Terraform Cloud token (@{})", username))
                })
                .await
            }
            "MongoDB URI" | "PostgreSQL URI" | "MySQL URI" | "Redis URI" | "MSSQL URI"
            | "AMQP URI" | "SMTP URI" | "ClickHouse URI" => {
                self.verify_db_uri(cred_type, value).await
            }
            "Azure Storage Key" => self.verify_azure(value).await,
            "Supabase Service Key" => self.verify_supabase(value).await,
            "Doppler Token" => self.verify_doppler(value).await,
            "AWS Access Key" => self.verify_aws(value, ctx).await,
            "Twilio API Key" => self.verify_twilio(value, ctx).await,
            "HashiCorp Vault Token" => self.verify_vault(value, ctx).await,
            "Shopify Token" => self.verify_shopify(value, ctx).await,
            "Docker Token" => self.verify_docker(value, ctx).await,
            _ => VerificationStatus::Unverified(format!(
                "No live verifier implemented for {}",
                cred_type
            )),
        }
    }

    async fn verify_db_uri(&self, cred_type: &str, uri: &str) -> VerificationStatus {
        let Some(target) = parse_db_target(uri) else {
            return VerificationStatus::Invalid("URI could not be parsed".to_string());
        };
        match target.scheme.as_str() {
            "redis" => redis_outcome(probe_redis(&target, Duration::from_secs(3)).await, &target),
            "rediss" => redis_outcome(
                probe_redis_tls(&target, Duration::from_secs(3)).await,
                &target,
            ),
            "clickhouse" => self.verify_clickhouse(&target).await,
            "postgres" | "postgresql" => self.verify_postgres(&target).await,
            _ => reachability_only(cred_type, &target).await,
        }
    }

    async fn verify_clickhouse(&self, target: &DbTarget) -> VerificationStatus {
        if target.port != 8123 && target.port != 8443 {
            return reachability_only("ClickHouse URI", target).await;
        }
        let scheme = if target.port == 8443 { "https" } else { "http" };
        let user = target.user.clone().unwrap_or_else(|| "default".to_string());
        // The host is attacker-controlled; refuse to point the request at a
        // name that resolves inside the scanner's own network.
        if let Err(reason) = require_public_host(&target.host, target.port).await {
            return VerificationStatus::Unverified(format!("ClickHouse probe blocked: {}", reason));
        }
        let url = format!(
            "{}://{}:{}/?query=SELECT%201",
            scheme, target.host, target.port
        );
        let res = self
            .client
            .get(&url)
            .header("X-ClickHouse-User", &user)
            .header("X-ClickHouse-Key", &target.pass)
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => {
                let body = r.text().await.unwrap_or_default();
                if body.trim() == "1" {
                    VerificationStatus::Valid(format!(
                        "Active ClickHouse credentials ({})",
                        target.host
                    ))
                } else {
                    VerificationStatus::Unverified(format!(
                        "ClickHouse HTTP 200 unexpected body: {}",
                        body.chars().take(80).collect::<String>()
                    ))
                }
            }
            // ClickHouse answers 516 AUTHENTICATION_FAILED for bad credentials.
            Ok(r) if r.status().as_u16() == 516 => {
                VerificationStatus::Invalid("ClickHouse rejected credentials".to_string())
            }
            other => classify_non_success(other).await,
        }
    }

    async fn verify_postgres(&self, target: &DbTarget) -> VerificationStatus {
        let mut config = tokio_postgres::Config::new();
        config.host(&target.host);
        config.port(target.port);
        config.user(target.user.as_deref().unwrap_or("postgres"));
        config.password(&target.pass);
        config.dbname(target.dbname.as_deref().unwrap_or("postgres"));
        config.connect_timeout(Duration::from_secs(5));

        let connect = tokio::time::timeout(
            Duration::from_secs(8),
            config.connect(tokio_postgres::NoTls),
        )
        .await;

        match connect {
            Ok(Ok((client, connection))) => {
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                match client.simple_query("SELECT 1").await {
                    Ok(_) => VerificationStatus::Valid(format!(
                        "Active PostgreSQL credentials ({}@{})",
                        target.user.as_deref().unwrap_or("postgres"),
                        target.host
                    )),
                    Err(e) => classify_postgres_error(&e),
                }
            }
            Ok(Err(e)) => classify_postgres_error(&e),
            Err(_) => VerificationStatus::Retry("PostgreSQL connect timed out".to_string()),
        }
    }

    async fn verify_azure(&self, value: &str) -> VerificationStatus {
        let Some(conn) = parse_azure_connection_string(value) else {
            return VerificationStatus::Invalid("Malformed Azure connection string".to_string());
        };
        let date = httpdate::fmt_http_date(SystemTime::now());
        let resource = format!("/{}/\ncomp:list", conn.account);
        let string_to_sign =
            azure_string_to_sign("GET", "", "", &date, "x-ms-version:2021-08-06\n", &resource);
        let Some(signature) = azure_signature(&conn.key, &string_to_sign) else {
            return VerificationStatus::Invalid("Azure AccountKey is not valid base64".to_string());
        };
        let url = format!(
            "https://{}.blob.{}/?comp=list",
            conn.account, conn.endpoint_suffix
        );
        if let Err(reason) = require_public_host(
            &format!("{}.blob.{}", conn.account, conn.endpoint_suffix),
            443,
        )
        .await
        {
            return VerificationStatus::Unverified(format!("Azure probe blocked: {}", reason));
        }
        let res = self
            .client
            .get(&url)
            .header(
                "Authorization",
                azure_authorization_header(&conn.account, &signature),
            )
            .header("Date", &date)
            .header("x-ms-version", "2021-08-06")
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => VerificationStatus::Valid(format!(
                "Active Azure Storage account ({})",
                conn.account
            )),
            Ok(r)
                if r.status() == StatusCode::FORBIDDEN
                    || r.status() == StatusCode::UNAUTHORIZED =>
            {
                VerificationStatus::Invalid(format!(
                    "Azure rejected key (HTTP {})",
                    r.status().as_u16()
                ))
            }
            other => classify_non_success(other).await,
        }
    }

    async fn verify_supabase(&self, value: &str) -> VerificationStatus {
        let Some(reference) = supabase_project_ref(value) else {
            return VerificationStatus::Unverified(
                "Supabase JWT has no project ref; cannot build the project URL".to_string(),
            );
        };
        if !reference
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            || reference.len() < 10
        {
            return VerificationStatus::Unverified(
                "Supabase JWT ref is not a valid project subdomain".to_string(),
            );
        }
        let url = format!("https://{}.supabase.co/auth/v1/admin/users", reference);
        let res = self
            .client
            .get(&url)
            .header("apikey", value)
            .header("Authorization", format!("Bearer {}", value))
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => VerificationStatus::Valid(format!(
                "Active Supabase service_role key (project {})",
                reference
            )),
            Ok(r)
                if r.status() == StatusCode::UNAUTHORIZED
                    || r.status() == StatusCode::FORBIDDEN =>
            {
                VerificationStatus::Invalid("Supabase rejected service key".to_string())
            }
            Ok(r) if r.status() == StatusCode::NOT_FOUND => VerificationStatus::Unverified(
                "Supabase ref not found (project removed or self-hosted)".to_string(),
            ),
            other => classify_non_success(other).await,
        }
    }

    async fn verify_doppler(&self, value: &str) -> VerificationStatus {
        let res = self
            .client
            .get("https://api.doppler.com/v3/me")
            .header("Authorization", format!("Bearer {}", value))
            .send()
            .await;
        verify_json_response(res, |json| {
            let workplace = json["workplace"]["name"]
                .as_str()
                .or_else(|| json["type"].as_str())
                .filter(|s| !s.is_empty())?;
            Some(format!("Active Doppler token ({})", workplace))
        })
        .await
    }

    async fn verify_aws(&self, value: &str, ctx: &VerifyContext<'_>) -> VerificationStatus {
        if value.len() != 20 || !(value.starts_with("AKIA") || value.starts_with("ASIA")) {
            return VerificationStatus::Invalid("Invalid AWS key format".to_string());
        }
        let Some(secret) = find_aws_secret(ctx.text) else {
            return VerificationStatus::Unverified(
                "AWS Access Key ID format valid (no matching Secret Key in this file)".to_string(),
            );
        };
        verify_aws_sigv4(&self.client, value, &secret).await
    }

    async fn verify_twilio(&self, value: &str, ctx: &VerifyContext<'_>) -> VerificationStatus {
        if value.len() != 34 || !value.starts_with("SK") {
            return VerificationStatus::Invalid("Invalid Twilio key format".to_string());
        }
        let Some(account) = find_twilio_account(ctx.text) else {
            return VerificationStatus::Unverified(
                "Twilio API Key SID valid (no Account SID in this file)".to_string(),
            );
        };
        let Some(secret) = find_twilio_secret(ctx.text) else {
            return VerificationStatus::Unverified(
                "Twilio API Key SID valid (no API Secret/Auth Token in this file)".to_string(),
            );
        };
        let encoded = general_purpose::STANDARD.encode(format!("{}:{}", value, secret));
        let url = format!(
            "https://api.twilio.com/2010-04-01/Accounts/{}.json",
            account
        );
        let res = self
            .client
            .get(&url)
            .header("Authorization", format!("Basic {}", encoded))
            .send()
            .await;
        verify_json_response(res, |json| {
            let sid = json["sid"].as_str().filter(|s| !s.is_empty())?;
            Some(format!("Active Twilio account ({})", sid))
        })
        .await
    }

    async fn verify_vault(&self, value: &str, ctx: &VerifyContext<'_>) -> VerificationStatus {
        let Some(addr) = find_vault_addr(ctx.text) else {
            return VerificationStatus::Unverified(
                "Vault token format valid (no VAULT_ADDR in this file)".to_string(),
            );
        };
        let Some(target) = parse_db_target(&addr) else {
            return VerificationStatus::Unverified(format!(
                "Vault address not parseable: {}",
                addr
            ));
        };
        if let Err(reason) = require_public_host(&target.host, target.port).await {
            return VerificationStatus::Unverified(format!("Vault probe blocked: {}", reason));
        }
        let url = format!("{}/v1/auth/token/lookup-self", addr.trim_end_matches('/'));
        let res = self
            .client
            .get(&url)
            .header("X-Vault-Token", value)
            .send()
            .await;
        verify_json_response(res, |json| {
            json["data"]["id"].as_str().filter(|s| !s.is_empty())?;
            Some("Active Vault token".to_string())
        })
        .await
    }

    async fn verify_shopify(&self, value: &str, ctx: &VerifyContext<'_>) -> VerificationStatus {
        let Some(domain) = find_shopify_domain(ctx.text) else {
            return VerificationStatus::Unverified(
                "Shopify token format valid (no *.myshopify.com domain in this file)".to_string(),
            );
        };
        let url = format!("https://{}/admin/api/2024-01/shop.json", domain);
        let res = self
            .client
            .get(&url)
            .header("X-Shopify-Access-Token", value)
            .send()
            .await;
        verify_json_response(res, |json| {
            let name = json["shop"]["name"].as_str().filter(|s| !s.is_empty())?;
            Some(format!("Active Shopify store ({})", name))
        })
        .await
    }

    async fn verify_docker(&self, value: &str, ctx: &VerifyContext<'_>) -> VerificationStatus {
        let Some(username) = find_docker_username(ctx.text) else {
            return VerificationStatus::Unverified(
                "Docker PAT format valid (no username in this file)".to_string(),
            );
        };
        let body = serde_json::json!({ "username": &username, "password": value });
        let res = self
            .client
            .post("https://hub.docker.com/v2/users/login")
            .json(&body)
            .send()
            .await;
        verify_json_response(res, |json| {
            json["token"].as_str().filter(|s| !s.is_empty())?;
            Some(format!("Active Docker Hub PAT ({})", username))
        })
        .await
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
    let re =
        Regex::new(r#"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})"#)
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

async fn verify_aws_sigv4(client: &Client, access_key: &str, secret: &str) -> VerificationStatus {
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
    let canonical_headers = format!(
        "content-type:{}\nhost:{}\nx-amz-date:{}\n",
        content_type, host, amz_date
    );
    let signed_headers = "content-type;host;x-amz-date";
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

    let res = client
        .post(format!("https://{}/", host))
        .header("Content-Type", content_type)
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", authorization)
        .body(body.to_string())
        .send()
        .await;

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

/// UNIX timestamp to AWS `YYYYMMDDTHHMMSSZ` plus the `YYYYMMDD` scope date.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unverified_types_do_not_report_as_valid() {
        let verifier = CredentialVerifier::new();
        let aws_sample = format!("{}{}", "AKIA", "9X8M7P6Q5R4S3T2U");
        let aws = verifier
            .verify("AWS Access Key", &aws_sample, &VerifyContext::default())
            .await;
        assert!(matches!(aws, VerificationStatus::Unverified(_)));

        let pg = verifier
            .verify(
                "PostgreSQL URI",
                "postgresql://svc:K9x!mP2qR7vL@db.creedprobe-q7x2.invalid:5432/main",
                &VerifyContext::default(),
            )
            .await;
        assert!(
            matches!(
                pg,
                VerificationStatus::Unverified(_) | VerificationStatus::Retry(_)
            ),
            "postgres probe returned {:?}",
            pg
        );
    }

    #[tokio::test]
    async fn blacklist_rejects_placeholders() {
        let verifier = CredentialVerifier::new();
        let res = verifier
            .verify(
                "OpenAI Key",
                "sk-proj-your_example_placeholder_key_here_1234567890",
                &VerifyContext::default(),
            )
            .await;
        assert!(matches!(res, VerificationStatus::Invalid(_)));
    }

    #[tokio::test]
    async fn format_only_types_report_unverified_with_reason() {
        let verifier = CredentialVerifier::new();
        let cases = [
            (
                "HashiCorp Vault Token",
                concat!("hvs.", "aB3kL9mN2pQ7rS4tU8vW1xY6"),
                "VAULT_ADDR",
            ),
            (
                "1Password Service Token",
                concat!("ops_", "aB3kL9mN2pQ7rS4tU8vW1xY6zC5dF0gH2jK4mN6pQ8"),
                "1Password",
            ),
            (
                "Shopify Token",
                concat!("shpat_", "3f9a7c2e5d8b1a4f6c0e9d2b7a5f3c8e"),
                "myshopify.com",
            ),
            (
                "Docker Token",
                concat!("dckr_pat_", "aB3kL9mN2pQ7rS4tU8vW1xY6zC5"),
                "username",
            ),
            ("PyPI Token", concat!("pypi-", "AgEIcHlwaS5vcmc"), "PyPI"),
            (
                "Slack Webhook",
                concat!(
                    "https://hooks.slack.com/services/T01234567/B01234567/",
                    "aB3kL9mN2pQ7rS4tU8vW1xY6"
                ),
                "webhook",
            ),
            (
                "Discord Webhook",
                concat!(
                    "https://discord.com/api/webhooks/849204817263540981/",
                    "aB3kL9mN2pQ7rS4tU8vW1xY6zC5dF0gH2jK4mN6pQ8rS4tU8vW1xY6zC5dF0gH"
                ),
                "webhook",
            ),
        ];

        for (cred_type, value, expected_detail) in cases {
            match verifier
                .verify(cred_type, value, &VerifyContext::default())
                .await
            {
                VerificationStatus::Unverified(detail) => assert!(
                    detail
                        .to_lowercase()
                        .contains(&expected_detail.to_lowercase()),
                    "{} detail {:?} missing {:?}",
                    cred_type,
                    detail,
                    expected_detail
                ),
                other => panic!("{} returned {:?}", cred_type, other),
            }
        }
    }

    #[tokio::test]
    async fn github_refresh_tokens_are_not_checked_as_bearer_tokens() {
        let verifier = CredentialVerifier::new();
        let res = verifier
            .verify(
                "GitHub PAT",
                "ghr_aB3kL9mN2pQ7rS4tU8vW1xY6zC5dF0gH2jK4",
                &VerifyContext::default(),
            )
            .await;
        assert!(matches!(res, VerificationStatus::Unverified(_)));
    }

    #[test]
    fn recognizes_google_restricted_keys() {
        let json: Value = serde_json::from_str(
            r#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"reason":"API_KEY_HTTP_REFERRER_BLOCKED"}]}}"#,
        )
        .expect("valid test json");
        assert_eq!(
            google_restricted_reason(&json).as_deref(),
            Some("API_KEY_HTTP_REFERRER_BLOCKED")
        );

        let invalid: Value = serde_json::from_str(
            r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","details":[{"reason":"API_KEY_INVALID"}]}}"#,
        )
        .expect("valid test json");
        assert!(google_restricted_reason(&invalid).is_none());
    }

    #[test]
    fn finds_aws_secret_in_surrounding_text() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        assert_eq!(
            find_aws_secret(&format!("AWS_SECRET_ACCESS_KEY={}", secret)).as_deref(),
            Some(secret)
        );
        assert_eq!(
            find_aws_secret(&format!("aws_secret_access_key: \"{}\"", secret)).as_deref(),
            Some(secret)
        );
        assert!(find_aws_secret("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE").is_none());
    }

    #[test]
    fn finds_twilio_halves_in_surrounding_text() {
        let text = concat!(
            "TWILIO_ACCOUNT_SID=AC0123456789abcdef",
            "0123456789abcdef\n",
            "TWILIO_AUTH_TOKEN=0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            find_twilio_account(text).as_deref(),
            Some(concat!("AC0123456789abcdef", "0123456789abcdef"))
        );
        assert_eq!(
            find_twilio_secret(text).as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(find_twilio_account("no account here").is_none());
        assert!(find_twilio_secret("no secret here").is_none());
    }

    #[test]
    fn finds_vault_addr_shopify_domain_and_docker_user() {
        assert_eq!(
            find_vault_addr("VAULT_ADDR=https://vault.internal.example.com:8200").as_deref(),
            Some("https://vault.internal.example.com:8200")
        );
        assert_eq!(
            find_vault_addr("vault_addr: \"https://vault.example.com/\"").as_deref(),
            Some("https://vault.example.com")
        );
        assert!(find_vault_addr("VAULT_TOKEN=hvs.x").is_none());

        assert_eq!(
            find_shopify_domain("SHOPIFY_SHOP=acme-store.myshopify.com").as_deref(),
            Some("acme-store.myshopify.com")
        );
        assert!(find_shopify_domain("shop=example.com").is_none());

        let text = "DOCKER_USERNAME=octocat\nDOCKER_PASSWORD=dckr_pat_xxx";
        assert_eq!(find_docker_username(text).as_deref(), Some("octocat"));
        assert!(find_docker_username("DOCKER_TOKEN=dckr_pat_xxx").is_none());
    }

    #[test]
    fn parses_azure_connection_string() {
        let c = parse_azure_connection_string(
            "DefaultEndpointsProtocol=https;AccountName=acmeprod;\
             AccountKey=3f9a7c2e5d8b1a4f6c0e9d2b7a5f3c8e;EndpointSuffix=core.windows.net",
        )
        .expect("well-formed string");
        assert_eq!(c.account, "acmeprod");
        assert_eq!(c.endpoint_suffix, "core.windows.net");

        assert!(parse_azure_connection_string("AccountName=x").is_none());
        assert!(parse_azure_connection_string("garbage").is_none());
    }

    #[test]
    fn azure_string_to_sign_places_date_and_resource() {
        let s = azure_string_to_sign(
            "GET",
            "",
            "",
            "Mon, 01 Jan 2024 00:00:00 GMT",
            "x-ms-version:2021-08-06\n",
            "/acct/\ncomp:list",
        );
        assert!(s.starts_with("GET\n"));
        assert!(s.contains("Mon, 01 Jan 2024 00:00:00 GMT\n"));
        assert!(s.ends_with("/acct/\ncomp:list"));
    }

    #[test]
    fn amz_date_and_civil_from_days_are_correct() {
        let (amz, date) = format_amz_date(1_704_067_200);
        assert_eq!(amz, "20240101T000000Z");
        assert_eq!(date, "20240101");
        assert_eq!(
            format_amz_date(0),
            ("19700101T000000Z".to_string(), "19700101".to_string())
        );
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn supabase_ref_reads_jwt_payload() {
        use base64::{Engine as _, engine::general_purpose};
        let payload = general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"ref":"abcdefghijklmnop","role":"service_role"}"#);
        let jwt = format!("header.{}.sig", payload);
        assert_eq!(
            supabase_project_ref(&jwt).as_deref(),
            Some("abcdefghijklmnop")
        );
        assert!(supabase_project_ref("not.a.jwt").is_none());
    }
}
