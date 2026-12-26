use base64::{Engine as _, engine::general_purpose};
use regex::Regex;
use std::collections::{HashMap, HashSet};

pub struct RegexParser {
    patterns: Vec<(&'static str, Regex)>,
}

impl RegexParser {
    pub fn new() -> Self {
        let raw_patterns: Vec<(&'static str, &'static str)> = vec![
            (
                "OpenAI Key",
                r"\b(sk-(?:proj|svcacct|admin)-[a-zA-Z0-9_-]{48,200})\b",
            ),
            ("OpenAI Legacy", r"\b(sk-[a-zA-Z0-9]{48})\b"),
            (
                "Anthropic Key",
                r"\b(sk-ant-api03-[a-zA-Z0-9\-_]{80,120})\b",
            ),
            ("Google Cloud API", r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
            ("Groq API Key", r"\b(gsk_[a-zA-Z0-9]{52})\b"),
            ("HuggingFace Token", r"\b(hf_[a-zA-Z0-9]{34})\b"),
            ("Replicate Token", r"\b(r8_[a-zA-Z0-9]{37})\b"),
            ("AWS Access Key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
            ("Stripe Live", r"\b(sk_live_[0-9a-zA-Z]{24,99})\b"),
            ("Stripe Restricted", r"\b(rk_live_[0-9a-zA-Z]{24,99})\b"),
            (
                "SendGrid API Key",
                r"\b(SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43})\b",
            ),
            ("Twilio API Key", r"\b(SK[0-9a-f]{32})\b"),
            (
                "Slack Token",
                r"\b(xox[baprs]-[0-9A-Za-z\-]{10,80}|xapp-[0-9A-Za-z\-]{10,80}|xoxe\.xoxp-[0-9A-Za-z\-]{10,80})\b",
            ),
            (
                "GitHub PAT",
                r"\b((?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})\b",
            ),
            (
                "Discord Token",
                r"\b([MN][A-Za-z\d]{23,27}\.[\w\-]{6}\.[\w\-]{27,38})\b",
            ),
            ("Telegram Bot", r"\b([0-9]{8,10}:AA[a-zA-Z0-9_\-]{33})\b"),
            (
                "MongoDB URI",
                r#"mongodb(?:\+srv)?://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?"#,
            ),
            (
                "PostgreSQL URI",
                r#"postgres(?:ql)?://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?"#,
            ),
            (
                "RSA Private Key",
                r"(?s)-----BEGIN RSA PRIVATE KEY-----[A-Za-z0-9+/=\s]{64,}-----END RSA PRIVATE KEY-----",
            ),
            (
                "OpenSSH Private Key",
                r"(?s)-----BEGIN OPENSSH PRIVATE KEY-----[A-Za-z0-9+/=\s]{64,}-----END OPENSSH PRIVATE KEY-----",
            ),
            (
                "PGP Private Key",
                r"(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----.{64,}?-----END PGP PRIVATE KEY BLOCK-----",
            ),
            (
                "EC Private Key",
                r"(?s)-----BEGIN EC PRIVATE KEY-----[A-Za-z0-9+/=\s]{64,}-----END EC PRIVATE KEY-----",
            ),
            (
                "PKCS8 Private Key",
                r"(?s)-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=\s]{64,}-----END PRIVATE KEY-----",
            ),
            (
                "Encrypted Private Key",
                r"(?s)-----BEGIN ENCRYPTED PRIVATE KEY-----[A-Za-z0-9+/=\s]{64,}-----END ENCRYPTED PRIVATE KEY-----",
            ),
            ("Mailgun Key", r"\b(key-[a-f0-9]{32})\b"),
            (
                "Azure Storage Key",
                r"(AccountName=[A-Za-z0-9]{3,24};AccountKey=[A-Za-z0-9+/=]{40,})",
            ),
            (
                "Google OAuth Client Secret",
                r"\b(GOCSPX-[A-Za-z0-9_\-]{28,})\b",
            ),
            (
                "Google OAuth Access Token",
                r"\b(ya29\.[A-Za-z0-9_\-]{20,})\b",
            ),
            ("GitLab Token", r"\b(glpat-[A-Za-z0-9_\-]{20,64})\b"),
            ("npm Token", r"\b(npm_[A-Za-z0-9]{36})\b"),
            ("PyPI Token", r"\b(pypi-[A-Za-z0-9_\-]{50,200})\b"),
            ("Docker Token", r"\b(dckr_pat_[A-Za-z0-9_\-]{27,})\b"),
            ("DigitalOcean Token", r"\b(dop_v1_[a-f0-9]{64})\b"),
            ("Shopify Token", r"\b(shp(?:at|ca|pa)_[a-fA-F0-9]{32})\b"),
            (
                "Notion Token",
                r"\b(secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b",
            ),
            ("Linear Token", r"\b(lin_api_[A-Za-z0-9]{40})\b"),
            ("OpenRouter Key", r"\b(sk-or-v1-[a-f0-9]{64})\b"),
            ("Perplexity Key", r"\b(pplx-[A-Za-z0-9]{48,})\b"),
            ("xAI Key", r"\b(xai-[A-Za-z0-9]{40,})\b"),
            ("Airtable Token", r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"),
            ("Resend Key", r"\b(re_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{16,})\b"),
            (
                "Brevo API Key",
                r"\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b",
            ),
            ("New Relic API Key", r"\b(NRAK-[A-Z0-9]{27})\b"),
            (
                "HashiCorp Vault Token",
                r"\b(hvs\.[A-Za-z0-9_\-]{24,}|hvb\.[A-Za-z0-9_\-]{24,})\b",
            ),
            (
                "Doppler Token",
                r"\b(dp\.(?:pt|st|sa)\.[A-Za-z0-9_\-]{40,})\b",
            ),
            ("1Password Service Token", r"\b(ops_[A-Za-z0-9_\-]{40,})\b"),
            (
                "Terraform Cloud Token",
                r"\b(atlasv1\.[A-Za-z0-9_\-]{60,})\b",
            ),
            (
                "Supabase Service Key",
                r"\b(eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b",
            ),
            (
                "MySQL URI",
                r#"mysql://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#;]*)?"#,
            ),
            (
                "Redis URI",
                r#"redis(?:s)?://[^\s"'<>:@]{0,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#;]*)?"#,
            ),
            (
                "MSSQL URI",
                r#"sqlserver://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:;[^\s"'<>]*)?"#,
            ),
            (
                "AMQP URI",
                r#"amqps?://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?"#,
            ),
            (
                "SMTP URI",
                r#"smtps?://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?"#,
            ),
            (
                "ClickHouse URI",
                r#"clickhouse://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?"#,
            ),
            (
                "Slack Webhook",
                r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
            ),
            (
                "Discord Webhook",
                r"https://(?:discord|discordapp)\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,}",
            ),
            (
                "Vercel Token",
                r#"(?i)\bVERCEL_TOKEN\s*[:=]\s*["']?([A-Za-z0-9_]{24,64})["']?"#,
            ),
            (
                "Heroku API Key",
                r#"(?i)\bHEROKU_API_KEY\s*[:=]\s*["']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|HRKU-[A-Za-z0-9_\-]{30,80})["']?"#,
            ),
            (
                "Cloudflare API Token",
                r#"(?i)\b(?:CLOUDFLARE|CF)_API_TOKEN\s*[:=]\s*["']?([A-Za-z0-9_\-]{36,64})["']?"#,
            ),
            (
                "DeepSeek API Key",
                r#"(?i)\bDEEPSEEK_API_KEY\s*[:=]\s*["']?(sk-[a-f0-9]{32})["']?"#,
            ),
            (
                "Mistral API Key",
                r#"(?i)\bMISTRAL_API_KEY\s*[:=]\s*["']?([A-Za-z0-9]{32,64})["']?"#,
            ),
            (
                "Cohere API Key",
                r#"(?i)\bCOHERE_API_KEY\s*[:=]\s*["']?([A-Za-z0-9]{32,64})["']?"#,
            ),
            (
                "Together API Key",
                r#"(?i)\bTOGETHER_API_KEY\s*[:=]\s*["']?([a-f0-9]{64}|tgp_v1_[A-Za-z0-9_\-]{32,})["']?"#,
            ),
            (
                "ElevenLabs API Key",
                r#"(?i)\bELEVENLABS_API_KEY\s*[:=]\s*["']?(sk_[a-f0-9]{40,}|[a-f0-9]{32})["']?"#,
            ),
            (
                "Atlassian API Token",
                r#"(?i)\b(?:ATLASSIAN|JIRA)_API_TOKEN\s*[:=]\s*["']?(ATATT3x[A-Za-z0-9_\-=]{40,}|[A-Za-z0-9]{24})["']?"#,
            ),
            (
                "Datadog API Key",
                r#"(?i)\b(?:DATADOG|DD)_API_KEY\s*[:=]\s*["']?([a-f0-9]{32})["']?"#,
            ),
            (
                "Snyk Token",
                r#"(?i)\bSNYK_TOKEN\s*[:=]\s*["']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})["']?"#,
            ),
            (
                "CircleCI Token",
                r#"(?i)\bCIRCLECI_TOKEN\s*[:=]\s*["']?([a-f0-9]{40}|CCIPAT_[A-Za-z0-9_\-]{30,})["']?"#,
            ),
            (
                "Postmark API Key",
                r#"(?i)\bPOSTMARK_API_KEY\s*[:=]\s*["']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})["']?"#,
            ),
            (
                "Pushover Token",
                r#"(?i)\bPUSHOVER_TOKEN\s*[:=]\s*["']?([a-zA-Z0-9]{30})["']?"#,
            ),
            (
                "Elasticsearch URI",
                r#"(?i)\bELASTICSEARCH_URL\s*[:=]\s*["']?(https?://[^\s"'<>:@]{1,64}:[^\s"'<>@]{1,128}@[a-zA-Z0-9.\-]{3,253}(?::[0-9]{1,5})?(?:/[^\s"'<>?#]*)?)["']?"#,
            ),
            (
                "Kafka SASL Password",
                r#"(?i)\bKAFKA_SASL_PASSWORD\s*[:=]\s*["']?([^\s"']{12,128})["']?"#,
            ),
        ];

        let patterns = raw_patterns
            .into_iter()
            .map(|(name, pat)| (name, Regex::new(pat).expect("invalid regex pattern")))
            .collect();

        Self { patterns }
    }

    pub fn extract(&self, text: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut seen = HashSet::new();

        for (name, regex) in &self.patterns {
            for caps in regex.captures_iter(text) {
                let Some(mat) = caps.get(1).or_else(|| caps.get(0)) else {
                    continue;
                };
                let raw = mat.as_str().trim();
                let value = raw.trim_end_matches(&['.', ',', ';', ')', ']', '}'][..]);

                if !is_plausible_secret(name, value) {
                    continue;
                }

                // An AKIA/ASIA id inside a presigned S3 URL is a public signer
                // id, not a leaked credential: `X-Amz-Credential=AKIA…%2F…%2Faws4_request`.
                // The secret half is never in the URL, so this is not a finding.
                if *name == "AWS Access Key"
                    && matches!(
                        text.get(..mat.start()),
                        Some(before) if before.ends_with("X-Amz-Credential=")
                    )
                {
                    continue;
                }

                let key = ((*name).to_string(), value.to_string());
                if seen.insert(key.clone()) {
                    found.push(key);
                }
            }
        }
        found
    }

    #[cfg(test)]
    pub fn detector_names(&self) -> Vec<&'static str> {
        self.patterns.iter().map(|(name, _)| *name).collect()
    }
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut len = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        len += 1;
    }
    let len_f = len as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / len_f;
        acc - p * p.log2()
    })
}

pub fn has_placeholder_markers(value: &str) -> bool {
    // Example-credential *phrases* only. Single words like `dev`/`test` are not
    // listed: a leaked dev/test token is still a live credential.
    const BLACKLIST: &[&str] = &[
        "example",
        "dummy",
        "sample",
        "fake",
        "mock",
        "placeholder",
        "redacted",
        "your_",
        "your_token",
        "your_secret",
        "your_key",
        "your_password",
        "put_your",
        "insert_your",
        "insert_",
        "_here",
        "change_me",
        "changeme",
        "replace_me",
        "notreal",
        "not_real",
        "not_a_real",
        "not_a_valid",
        "not_valid",
        "test_token",
        "dev_token",
        "e2e_token",
        "xxxxxxxx",
        "00000000",
        "11111111",
        "12345678",
        "abcdefgh",
        "deadbeef",
        "testkey",
        "test_key",
        "${",
        "{{",
        "<",
        ">",
    ];

    let folded = value.to_lowercase().replace(['-', '.', ' '], "_");
    BLACKLIST.iter().any(|&w| folded.contains(w))
}

fn has_long_repeated_run(s: &str, max_run: usize) -> bool {
    let mut prev: Option<char> = None;
    let mut run = 0usize;
    for c in s.chars() {
        if Some(c) == prev {
            run += 1;
            if run >= max_run {
                return true;
            }
        } else {
            prev = Some(c);
            run = 1;
        }
    }
    false
}

fn is_valid_external_db_uri(uri: &str) -> bool {
    let lower = uri.to_lowercase();
    let Some(after_scheme) = lower.split("://").nth(1) else {
        return false;
    };
    let Some((userinfo, host_and_rest)) = after_scheme.rsplit_once('@') else {
        return false;
    };
    let scheme = lower.split("://").next().unwrap_or("");
    let Some((user, pass)) = userinfo.split_once(':') else {
        return false;
    };

    if user.is_empty() && !(scheme.starts_with("redis") && !pass.is_empty()) {
        return false;
    }
    if pass.is_empty() {
        return false;
    }

    const DUMMY_PASSWORDS: &[&str] = &[
        "pass",
        "password",
        "passwd",
        "secret",
        "postgres",
        "root",
        "admin",
        "user",
        "test",
        "dev",
        "local",
        "1234",
        "12345",
        "123456",
        "changeme",
        "example",
        "mysecretpassword",
        "yourpassword",
        "your_password",
    ];
    if DUMMY_PASSWORDS.contains(&pass) || pass.contains("password") {
        return false;
    }

    let host_port = host_and_rest.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");

    if !host.contains('.') {
        return false;
    }

    if host == "127.0.0.1"
        || host == "0.0.0.0"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
        || host.ends_with(".example.com")
        || host == "example.com"
        || host == "host.docker.internal"
    {
        return false;
    }

    if is_private_ipv4(host) {
        return false;
    }

    true
}

fn is_private_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let Ok(a) = parts[0].parse::<u8>() else {
        return false;
    };
    let Ok(b) = parts[1].parse::<u8>() else {
        return false;
    };
    if parts[2].parse::<u8>().is_err() || parts[3].parse::<u8>().is_err() {
        return false;
    }
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
}

fn is_db_uri_type(cred_type: &str) -> bool {
    matches!(
        cred_type,
        "MongoDB URI"
            | "PostgreSQL URI"
            | "MySQL URI"
            | "Redis URI"
            | "MSSQL URI"
            | "AMQP URI"
            | "SMTP URI"
            | "ClickHouse URI"
            | "Elasticsearch URI"
    )
}

fn is_supabase_service_key(value: &str) -> bool {
    let Some(payload) = value.split('.').nth(1) else {
        return false;
    };
    let decoded = general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| general_purpose::URL_SAFE.decode(payload))
        .or_else(|_| general_purpose::STANDARD.decode(payload));
    let Ok(bytes) = decoded else {
        return false;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("\"role\":\"service_role\"")
}

fn is_plausible_secret(cred_type: &str, value: &str) -> bool {
    if cred_type.ends_with("Webhook") {
        let folded = value.to_lowercase().replace(['-', '.', ' '], "_");
        if folded.contains("example") || folded.contains("xxxx") || folded.contains("your_") {
            return false;
        }
        return value.len() >= 60 && !has_long_repeated_run(value, 7);
    }

    if has_placeholder_markers(value) {
        return false;
    }

    if cred_type.contains("Private Key") {
        return value.len() >= 160 && !has_long_repeated_run(value, 12);
    }

    if is_db_uri_type(cred_type) {
        return is_valid_external_db_uri(value);
    }

    if cred_type == "Supabase Service Key" {
        return value.len() >= 100 && is_supabase_service_key(value);
    }

    if cred_type == "Azure Storage Key" {
        return value.len() >= 60 && !has_long_repeated_run(value, 8);
    }

    let secret_body = match cred_type {
        "OpenAI Key" => value
            .strip_prefix("sk-proj-")
            .or_else(|| value.strip_prefix("sk-svcacct-"))
            .or_else(|| value.strip_prefix("sk-admin-"))
            .unwrap_or(value),
        "OpenAI Legacy" => value.strip_prefix("sk-").unwrap_or(value),
        "Anthropic Key" => value.strip_prefix("sk-ant-api03-").unwrap_or(value),
        "Google Cloud API" => value.strip_prefix("AIza").unwrap_or(value),
        "Groq API Key" => value.strip_prefix("gsk_").unwrap_or(value),
        "HuggingFace Token" => value.strip_prefix("hf_").unwrap_or(value),
        "Replicate Token" => value.strip_prefix("r8_").unwrap_or(value),
        "AWS Access Key" => &value[4..],
        "Stripe Live" => value.strip_prefix("sk_live_").unwrap_or(value),
        "Stripe Restricted" => value.strip_prefix("rk_live_").unwrap_or(value),
        "SendGrid API Key" => value.strip_prefix("SG.").unwrap_or(value),
        "Twilio API Key" => value.strip_prefix("SK").unwrap_or(value),
        "GitHub PAT" => value
            .strip_prefix("github_pat_")
            .or_else(|| value.strip_prefix("ghp_"))
            .or_else(|| value.strip_prefix("gho_"))
            .or_else(|| value.strip_prefix("ghu_"))
            .or_else(|| value.strip_prefix("ghs_"))
            .or_else(|| value.strip_prefix("ghr_"))
            .unwrap_or(value),
        "GitLab Token" => value.strip_prefix("glpat-").unwrap_or(value),
        "npm Token" => value.strip_prefix("npm_").unwrap_or(value),
        "PyPI Token" => value.strip_prefix("pypi-").unwrap_or(value),
        "Docker Token" => value.strip_prefix("dckr_pat_").unwrap_or(value),
        "DigitalOcean Token" => value.strip_prefix("dop_v1_").unwrap_or(value),
        "Shopify Token" => value.split_once('_').map(|(_, r)| r).unwrap_or(value),
        "OpenRouter Key" => value.strip_prefix("sk-or-v1-").unwrap_or(value),
        "Perplexity Key" => value.strip_prefix("pplx-").unwrap_or(value),
        "xAI Key" => value.strip_prefix("xai-").unwrap_or(value),
        "Notion Token" => value
            .strip_prefix("secret_")
            .or_else(|| value.strip_prefix("ntn_"))
            .unwrap_or(value),
        "Linear Token" => value.strip_prefix("lin_api_").unwrap_or(value),
        "HashiCorp Vault Token" => value
            .strip_prefix("hvs.")
            .or_else(|| value.strip_prefix("hvb."))
            .unwrap_or(value),
        "Doppler Token" => value
            .strip_prefix("dp.pt.")
            .or_else(|| value.strip_prefix("dp.st."))
            .or_else(|| value.strip_prefix("dp.sa."))
            .unwrap_or(value),
        "1Password Service Token" => value.strip_prefix("ops_").unwrap_or(value),
        "Terraform Cloud Token" => value.strip_prefix("atlasv1.").unwrap_or(value),
        "New Relic API Key" => value.strip_prefix("NRAK-").unwrap_or(value),
        "Google OAuth Client Secret" => value.strip_prefix("GOCSPX-").unwrap_or(value),
        "Google OAuth Access Token" => value.strip_prefix("ya29.").unwrap_or(value),
        "Mailgun Key" => value.strip_prefix("key-").unwrap_or(value),
        "Brevo API Key" => value.strip_prefix("xkeysib-").unwrap_or(value),
        "Resend Key" => value.rsplit('_').next().unwrap_or(value),
        "Telegram Bot" => value.split_once(':').map(|(_, r)| r).unwrap_or(value),
        _ => value,
    };

    if has_long_repeated_run(secret_body, 7) {
        return false;
    }

    let min_entropy = match cred_type {
        "AWS Access Key" => 2.8,
        "Slack Token" => 2.8,
        _ => 3.3,
    };

    shannon_entropy(secret_body) >= min_entropy
}

#[cfg(test)]
#[path = "regex_parser_tests.rs"]
mod tests;
