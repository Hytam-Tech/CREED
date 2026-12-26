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
            concat!("ghr_", "aB3kL9mN2pQ7rS4tU8vW1xY6zC5dF0gH2jK4"),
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

#[tokio::test]
async fn postgres_verifier_blocks_loopback_and_private_hosts() {
    let verifier = CredentialVerifier::new();
    let res = verifier
        .verify(
            "PostgreSQL URI",
            "postgresql://postgres:K9x!mP2qR7vL@127.0.0.1:5432/postgres",
            &VerifyContext::default(),
        )
        .await;
    match res {
        VerificationStatus::Unverified(msg) => assert!(
            msg.contains("blocked"),
            "expected SSRF block message, got: {msg}"
        ),
        other => panic!("expected SSRF block (Unverified), got: {other:?}"),
    }
}

#[tokio::test]
async fn aws_temporary_key_without_session_token_stays_unverified_and_finds_json_secrets() {
    let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9k3mQ2vR8";
    let json_text = format!(r#"{{"secretAccessKey": "{secret}"}}"#);
    assert_eq!(find_aws_secret(&json_text).as_deref(), Some(secret));

    let yaml_text = "sessionToken: IQoJb3JpZ2luX2VjEC4aCXVzLWVhc3QtMQ==";
    assert!(find_aws_session_token(yaml_text).is_some());

    let verifier = CredentialVerifier::new();
    let asia_key = format!("{}{}", "ASIA", "9X8M7P6Q5R4S3T2U");
    let ctx = VerifyContext { text: &json_text };
    let res = verifier.verify("AWS Access Key", &asia_key, &ctx).await;
    match res {
        VerificationStatus::Unverified(msg) => assert!(
            msg.contains("AWS_SESSION_TOKEN"),
            "expected session token requirement, got: {msg}"
        ),
        other => panic!("ASIA key without session token must not be marked invalid: {other:?}"),
    }
}
