use super::*;

impl CredentialVerifier {
    pub(super) async fn verify_db_uri(&self, cred_type: &str, uri: &str) -> VerificationStatus {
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

    pub(super) async fn verify_clickhouse(&self, target: &DbTarget) -> VerificationStatus {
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
            Ok(r) if r.status().as_u16() == 516 => {
                VerificationStatus::Invalid("ClickHouse rejected credentials".to_string())
            }
            other => classify_non_success(other).await,
        }
    }

    pub(super) async fn verify_postgres(&self, target: &DbTarget) -> VerificationStatus {
        // Resolve and verify the host is public before connecting, and connect
        // directly to the verified IP to prevent SSRF / DNS rebinding into the
        // operator's localhost or private network.
        let addr = match require_public_host(&target.host, target.port).await {
            Ok(addr) => addr,
            Err(reason) => {
                return VerificationStatus::Unverified(format!(
                    "PostgreSQL probe blocked: {}",
                    reason
                ));
            }
        };
        let mut config = tokio_postgres::Config::new();
        config.host(addr.ip().to_string());
        config.port(addr.port());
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

    pub(super) async fn verify_azure(&self, value: &str) -> VerificationStatus {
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

    pub(super) async fn verify_supabase(&self, value: &str) -> VerificationStatus {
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

    pub(super) async fn verify_doppler(&self, value: &str) -> VerificationStatus {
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

    pub(super) async fn verify_aws(
        &self,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
        if value.len() != 20 || !(value.starts_with("AKIA") || value.starts_with("ASIA")) {
            return VerificationStatus::Invalid("Invalid AWS key format".to_string());
        }
        let Some(secret) = find_aws_secret(ctx.text) else {
            return VerificationStatus::Unverified(
                "AWS Access Key ID format valid (no matching Secret Key in this file)".to_string(),
            );
        };
        let session_token = find_aws_session_token(ctx.text);
        if value.starts_with("ASIA") && session_token.is_none() {
            return VerificationStatus::Unverified(
                "AWS temporary key (ASIA) requires AWS_SESSION_TOKEN in this file".to_string(),
            );
        }
        verify_aws_sigv4(&self.client, value, &secret, session_token.as_deref()).await
    }

    pub(super) async fn verify_twilio(
        &self,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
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

    pub(super) async fn verify_vault(
        &self,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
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

    pub(super) async fn verify_shopify(
        &self,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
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

    pub(super) async fn verify_docker(
        &self,
        value: &str,
        ctx: &VerifyContext<'_>,
    ) -> VerificationStatus {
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
