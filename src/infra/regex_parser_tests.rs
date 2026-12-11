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
    let text = format!(
        r#"
            OPENAI_API_KEY={}
            GITHUB_TOKEN={}
            AWS_KEY=AKIAIOSFODNN7EXAMPLE
            FAKE_TG=123456789:ZZnotAValidTelegramBotToken12345678
        "#,
        concat!("sk-a", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        concat!("ghp_", "111111111111111111111111111111111111"),
    );
    let results = parser.extract(&text);
    assert!(results.is_empty(), "expected empty, got: {:?}", results);
}

#[test]
fn ignores_aws_key_ids_inside_presigned_urls() {
    let parser = RegexParser::new();
    // Signer id inside a presigned S3 URL — public, no secret half.
    let presigned = format!(
        "https://b.s3.ap-southeast-1.amazonaws.com/f.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}%2F20261211%2Fap-southeast-1%2Fs3%2Faws4_request&X-Amz-Signature=abc",
        concat!("AKIA", "U75RXJDFYVSYIV7V")
    );
    assert!(
        parser.extract(&presigned).is_empty(),
        "presigned signer id must not be a finding"
    );
    // A bare leaked key id (no leading credential=) still flags.
    let leaked = format!(
        "aws_access_key_id = {}",
        concat!("AKIA", "U75RXJDFYVSYIV7V")
    );
    let found = parser.extract(&leaked);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "AWS Access Key");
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
    let anon =
        general_purpose::URL_SAFE_NO_PAD.encode(r#"{"iss":"supabase","ref":"acme","role":"anon"}"#);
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
        "GITLAB={}\nDO=dop_v1_{}\nNPM=npm_000000000000000000000000000000000000\n",
        concat!("glpat-", "your_token_here_1234567890"),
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
            "OPENAI_API_KEY=sk-proj-put_your_token_here_REPLACE_ME_0000000000000000".to_string(),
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
            format!("AWS_ACCESS_KEY_ID={}", concat!("AKIA", "AAAAAAAAAAAAAAAA")),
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
