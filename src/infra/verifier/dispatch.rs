use super::*;

impl CredentialVerifier {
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
            "Cloudflare API Token" => {
                let res = self
                    .client
                    .get("https://api.cloudflare.com/client/v4/user/tokens/verify")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["success"].as_bool() == Some(true)
                        && json["result"]["status"].as_str() == Some("active")
                    {
                        Some("Active Cloudflare API token".to_string())
                    } else {
                        None
                    }
                })
                .await
            }
            "DeepSeek API Key" => {
                let res = self
                    .client
                    .get("https://api.deepseek.com/models")
                    .header("Authorization", format!("Bearer {}", value))
                    .send()
                    .await;
                verify_json_response(res, |json| {
                    if json["data"].is_array() {
                        Some("Active DeepSeek API key".to_string())
                    } else {
                        None
                    }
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
}
