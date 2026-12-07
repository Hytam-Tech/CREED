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
            for mat in regex.find_iter(text) {
                let raw = mat.as_str().trim();
                let value = raw.trim_end_matches(&['.', ',', ';', ')', ']', '}'][..]);

                if !is_plausible_secret(name, value) {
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

    // Reject RFC1918 private IPs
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
mod tests {
    use super::*;

    #[test]
    fn filters_local_and_dummy_db_uris() {
        let parser = RegexParser::new();
        let text = r#"
            DATABASE_URL=postgres://postgres:postgres@localhost:5432/app
            DOCKER_DB=postgresql://admin:secret@db:5432/mydb
            LAN_DB=postgres://app:Str0ngP@ss!@192.168.1.50:5432/prod
            MONGO_LOCAL=mongodb://root:123456@mongo:27017/test
            PROD_PG=postgresql://app_user:K9x!mP2qR7vL@prod-db.us-east-1.rds.amazonaws.com:5432/billing
        "#;
        let results = parser.extract(text);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "PostgreSQL URI");
        assert!(results[0].1.contains("prod-db.us-east-1.rds.amazonaws.com"));
    }

    #[test]
    fn rejects_link_local_and_cgnat_db_hosts() {
        assert!(!is_valid_external_db_uri(
            "postgres://app:K9x!mP2qR7vL@169.254.1.1:5432/db"
        ));
        assert!(!is_valid_external_db_uri(
            "postgres://app:K9x!mP2qR7vL@100.64.0.1:5432/db"
        ));
        assert!(is_valid_external_db_uri(
            "postgres://app:K9x!mP2qR7vL@db.acme-corp.net:5432/db"
        ));
    }

    #[test]
    fn captures_full_slack_and_modern_stripe_tokens() {
        let parser = RegexParser::new();
        let slack = format!(
            "{}{}",
            "xoxb-", "847291046281-592047183920-K9mXpQ2vR7wL4nT8bJ6yH3cF"
        );
        let stripe = format!(
            "{}{}",
            "sk_live_", "51NxYzQ9mKpL4wR8vT2bJ7nH3cF6xD1sG9kM4pW8qZ2rV5tB7yN3uC6eA"
        );
        let text = format!("SLACK={}\nSTRIPE={}", slack, stripe);
        let results = parser.extract(&text);
        assert!(
            results
                .iter()
                .any(|(t, v)| t == "Slack Token" && v == &slack)
        );
        assert!(
            results
                .iter()
                .any(|(t, v)| t == "Stripe Live" && v == &stripe)
        );
    }

    #[test]
    fn rejects_separator_spelled_placeholders() {
        assert!(!has_placeholder_markers(concat!(
            "xoxb-",
            "847291046281-592047183920-K9mXpQ2vR7wL4nT8bJ6yH3cF"
        )));
        for placeholder in [
            "xoxb-PUT-YOUR-TOKEN-HERE",
            "xoxb-your-token-here-1234",
            "xoxp-slack-dev-token-change-me",
            "xapp-insert-your-token-here",
            "xoxb-e2e-test-token",
            "xoxb-not-a-real-token",
            "xoxb-not-real-token",
        ] {
            assert!(
                has_placeholder_markers(placeholder),
                "expected {placeholder:?} to be filtered"
            );
        }
    }

    #[test]
    fn extract_drops_example_slack_tokens() {
        let parser = RegexParser::new();
        let real = format!(
            "{}{}",
            "xoxb-", "847291046281-592047183920-K9mXpQ2vR7wL4nT8bJ6yH3cF"
        );
        let text = format!(
            "GOOD={}\nBAD=xoxb-PUT-YOUR-TOKEN-HERE\nBAD2=xoxb-e2e-test-token",
            real
        );
        let results = parser.extract(&text);
        let slack: Vec<_> = results.iter().filter(|(t, _)| t == "Slack Token").collect();
        assert_eq!(
            slack.len(),
            1,
            "expected only the real token, got {slack:?}"
        );
        assert_eq!(slack[0].1, real);
    }

    #[test]
    fn rejects_low_entropy_and_placeholder_keys() {
        let parser = RegexParser::new();
        let text = r#"
            OPENAI_API_KEY=sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
            GITHUB_TOKEN=ghp_111111111111111111111111111111111111
            AWS_KEY=AKIAIOSFODNN7EXAMPLE
            FAKE_TG=123456789:ZZnotAValidTelegramBotToken12345678
        "#;
        let results = parser.extract(text);
        assert!(results.is_empty(), "expected empty, got: {:?}", results);
    }

    #[test]
    fn deduplicates_identical_matches_in_same_file() {
        let parser = RegexParser::new();
        let ghp = format!("{}{}", "ghp_", "9kM4pW8qZ2rV5tB7yN3uC6eA1sD0fG2hJ4lK");
        let text = format!("A={}\nB={}\n", ghp, ghp);
        let results = parser.extract(&text);
        assert_eq!(results.len(), 1);
    }

    fn filler(n: usize) -> String {
        const ALPHABET: &[u8] = b"aB3kL9mN2pQ7rS4tU8vW1xY6zC5dF0gH2jK4mN6pQ8rS4tU8vW1xY6zC5dF0gH";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    fn hex_filler(n: usize) -> String {
        const HEX: &[u8] = b"3f9a7c2e5d8b1a4f6c0e9d2b7a5f3c8e1d4b6a9f2c7e0d5b8a3f6c1e9d4b7a2f";
        (0..n).map(|i| HEX[i % HEX.len()] as char).collect()
    }

    fn upper_filler(n: usize) -> String {
        const ALPHABET: &[u8] = b"A1B2C3D4E5F6G7H8J9K0L1M2N3P4Q5R6S7T8U9V0W1X2Y3Z4";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    #[test]
    fn detects_modern_provider_prefixes() {
        let parser = RegexParser::new();
        let cases = vec![
            ("GitLab Token", format!("glpat-{}", filler(20))),
            ("npm Token", format!("npm_{}", filler(36))),
            ("Docker Token", format!("dckr_pat_{}", filler(27))),
            ("DigitalOcean Token", format!("dop_v1_{}", hex_filler(64))),
            ("Shopify Token", format!("shpat_{}", hex_filler(32))),
            ("OpenRouter Key", format!("sk-or-v1-{}", hex_filler(64))),
            ("Perplexity Key", format!("pplx-{}", filler(48))),
            ("xAI Key", format!("xai-{}", filler(40))),
            ("Notion Token", format!("secret_{}", filler(43))),
            ("Linear Token", format!("lin_api_{}", filler(40))),
            ("HashiCorp Vault Token", format!("hvs.{}", filler(24))),
            ("Doppler Token", format!("dp.pt.{}", filler(40))),
            ("1Password Service Token", format!("ops_{}", filler(40))),
            ("Terraform Cloud Token", format!("atlasv1.{}", filler(60))),
            (
                "Airtable Token",
                format!("pat{}.{}", filler(14), hex_filler(64)),
            ),
            ("Resend Key", format!("re_{}_{}", filler(9), filler(24))),
            (
                "Brevo API Key",
                format!("xkeysib-{}-{}", hex_filler(64), filler(16)),
            ),
            ("New Relic API Key", format!("NRAK-{}", upper_filler(27))),
            (
                "Google OAuth Client Secret",
                format!("GOCSPX-{}", filler(30)),
            ),
            ("Google OAuth Access Token", format!("ya29.{}", filler(40))),
        ];

        for (expected, value) in cases {
            let found = parser.extract(&value);
            assert!(
                found
                    .iter()
                    .any(|(kind, captured)| kind == expected && captured == &value),
                "missed {} in {:?}",
                expected,
                found
            );
        }
    }

    #[test]
    fn detects_new_private_key_and_database_families() {
        let parser = RegexParser::new();
        let body = filler(220);
        let keys = [
            (
                "EC Private Key",
                format!("-----BEGIN EC PRIVATE KEY-----{body}-----END EC PRIVATE KEY-----"),
            ),
            (
                "PKCS8 Private Key",
                format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----"),
            ),
            (
                "Encrypted Private Key",
                format!(
                    "-----BEGIN ENCRYPTED PRIVATE KEY-----{body}-----END ENCRYPTED PRIVATE KEY-----"
                ),
            ),
        ];
        for (expected, value) in keys {
            let found = parser.extract(&value);
            assert!(
                found.iter().any(|(kind, _)| kind == expected),
                "missed {} in {:?}",
                expected,
                found
            );
        }

        let uris = [
            "mysql://app_user:K9x!mP2qR7vL@db.acme-corp.net:3306/billing",
            "redis://:K9x!mP2qR7vL@redis.acme-corp.net:6379/0",
            "rediss://app_user:K9x!mP2qR7vL@redis.acme-corp.net:6380/0",
            "sqlserver://app_user:K9x!mP2qR7vL@db.acme-corp.net:1433;database=billing",
            "amqp://app_user:K9x!mP2qR7vL@mq.acme-corp.net:5672/vhost",
            "smtp://app_user:K9x!mP2qR7vL@mail.acme-corp.net:587",
            "clickhouse://app_user:K9x!mP2qR7vL@ch.acme-corp.net:9440/default",
        ];
        for uri in uris {
            let found = parser.extract(uri);
            assert!(
                found.iter().any(|(_, captured)| captured == uri),
                "missed db uri {} in {:?}",
                uri,
                found
            );
        }
    }

    #[test]
    fn detects_slack_and_discord_webhooks() {
        let parser = RegexParser::new();
        let slack = format!(
            "https://hooks.slack.com/services/T01234567/B01234567/{}",
            filler(24)
        );
        let discord = format!(
            "https://discord.com/api/webhooks/123456789012345678/{}",
            filler(64)
        );
        let text = format!("SLACK={}\nDISCORD={}\n", slack, discord);
        let results = parser.extract(&text);
        assert!(
            results
                .iter()
                .any(|(kind, value)| kind == "Slack Webhook" && value == &slack)
        );
        assert!(
            results
                .iter()
                .any(|(kind, value)| kind == "Discord Webhook" && value == &discord)
        );
    }

    #[test]
    fn supabase_only_matches_service_role_tokens() {
        use base64::{Engine as _, engine::general_purpose};

        let parser = RegexParser::new();
        let header = general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let service = general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"iss":"supabase","ref":"acme","role":"service_role"}"#);
        let anon = general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"iss":"supabase","ref":"acme","role":"anon"}"#);
        let signature = filler(43);

        let service_token = format!("{}.{}.{}", header, service, signature);
        let anon_token = format!("{}.{}.{}", header, anon, signature);

        let service_found = parser.extract(&service_token);
        assert!(
            service_found
                .iter()
                .any(|(kind, value)| kind == "Supabase Service Key" && value == &service_token),
            "missed service_role JWT in {:?}",
            service_found
        );

        let anon_found = parser.extract(&anon_token);
        assert!(
            !anon_found
                .iter()
                .any(|(kind, _)| kind == "Supabase Service Key"),
            "anon JWT must not match: {:?}",
            anon_found
        );
    }

    #[test]
    fn rejects_placeholder_versions_of_new_patterns() {
        let parser = RegexParser::new();
        let text = format!(
            "GITLAB=glpat-your_token_here_1234567890\nDO=dop_v1_{}\nNPM=npm_000000000000000000000000000000000000\n",
            "0".repeat(64)
        );
        let results = parser.extract(&text);
        assert!(results.is_empty(), "expected empty, got: {:?}", results);
    }

    fn varied_from(alphabet: &[u8], n: usize) -> String {
        (0..n)
            .map(|i| alphabet[(i * 7 + 3) % alphabet.len()] as char)
            .collect()
    }

    fn varied(n: usize) -> String {
        varied_from(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            n,
        )
    }

    #[test]
    fn detection_precision_recall_harness() {
        struct Doc {
            name: &'static str,
            text: String,
            expected: Vec<String>,
        }
        let pos = |name: &'static str, text: String, expected: Vec<String>| Doc {
            name,
            text,
            expected,
        };

        let github_pat = format!("ghp_{}", varied(36));
        let openai = format!("sk-proj-{}", varied(60));
        let anthropic = format!("sk-ant-api03-{}", varied(90));
        let aws = format!(
            "AKIA{}",
            varied_from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16)
        );
        let stripe = format!("sk_live_{}", varied(30));
        let twilio = format!("SK{}", varied_from(b"0123456789abcdef", 32));
        let sendgrid = format!("SG.{}.{}", varied(22), varied(43));
        let vault = format!("hvs.{}", varied(30));
        let pg_uri =
            "postgresql://app_user:K9x!mP2qR7vL@prod-db.us-east-1.rds.amazonaws.com:5432/billing"
                .to_string();
        let redis_uri = "redis://:Str0ngP%40ss@cache.prod.acme-cloud.net:6379/0".to_string();

        let positives = vec![
            pos(
                "github_pat",
                format!("GITHUB_TOKEN={}", github_pat),
                vec![github_pat.clone()],
            ),
            pos(
                "openai",
                format!("OPENAI_API_KEY={}", openai),
                vec![openai.clone()],
            ),
            pos(
                "anthropic",
                format!("ANTHROPIC_API_KEY={}", anthropic),
                vec![anthropic.clone()],
            ),
            pos(
                "aws",
                format!("AWS_ACCESS_KEY_ID={}", aws),
                vec![aws.clone()],
            ),
            pos(
                "stripe",
                format!("STRIPE_SECRET_KEY={}", stripe),
                vec![stripe.clone()],
            ),
            pos(
                "twilio",
                format!("TWILIO_API_KEY={}", twilio),
                vec![twilio.clone()],
            ),
            pos(
                "sendgrid",
                format!("SENDGRID_API_KEY={}", sendgrid),
                vec![sendgrid.clone()],
            ),
            pos(
                "vault",
                format!("VAULT_TOKEN={}", vault),
                vec![vault.clone()],
            ),
            pos(
                "postgres_uri",
                format!("DATABASE_URL={}", pg_uri),
                vec![pg_uri.clone()],
            ),
            pos(
                "redis_uri",
                format!("REDIS_URL={}", redis_uri),
                vec![redis_uri.clone()],
            ),
        ];

        let negatives: Vec<Doc> = vec![
            pos(
                "placeholder_openai",
                "OPENAI_API_KEY=sk-proj-put_your_token_here_REPLACE_ME_0000000000000000"
                    .to_string(),
                vec![],
            ),
            pos(
                "local_postgres",
                "DATABASE_URL=postgres://postgres:postgres@localhost:5432/app".to_string(),
                vec![],
            ),
            pos(
                "dummy_host_postgres",
                "DOCKER_DB=postgresql://admin:secret@db:5432/mydb".to_string(),
                vec![],
            ),
            pos(
                "low_entropy_aws",
                "AWS_ACCESS_KEY_ID=AKIAAAAAAAAAAAAAAAAA".to_string(),
                vec![],
            ),
            pos(
                "example_slack",
                "SLACK=xoxb-EXAMPLE-TOKEN-EXAMPLE-TOKEN-1234".to_string(),
                vec![],
            ),
            pos(
                "plain_prose",
                "const note = \"a normal sentence with no credentials in it\";".to_string(),
                vec![],
            ),
        ];

        let parser = RegexParser::new();
        let (mut tp, mut fp, mut missed) = (0usize, Vec::new(), Vec::new());
        for doc in &positives {
            let got = parser.extract(&doc.text);
            for exp in &doc.expected {
                if got.iter().any(|(_, v)| v == exp) {
                    tp += 1;
                } else {
                    missed.push(format!("{}: {}", doc.name, exp));
                }
            }
            for (_, v) in &got {
                if !doc.expected.iter().any(|e| e == v) {
                    fp.push(format!("{}: {}", doc.name, v));
                }
            }
        }
        for doc in &negatives {
            for (_, v) in parser.extract(&doc.text) {
                fp.push(format!("{}: {}", doc.name, v));
            }
        }

        let precision = tp as f64 / (tp + fp.len()) as f64;
        let recall = tp as f64 / (tp + missed.len()) as f64;
        assert!(
            fp.is_empty(),
            "precision {:.3}: false positives {:#?}",
            precision,
            fp
        );
        assert!(
            missed.is_empty(),
            "recall {:.3}: missed {:#?}",
            recall,
            missed
        );
        assert_eq!((precision, recall), (1.0, 1.0));
    }
}
