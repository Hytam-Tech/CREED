use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Env,
    Prefix,
    KeyFile,
    Config,
}

impl Lane {
    pub fn label(self) -> &'static str {
        match self {
            Lane::Env => "env",
            Lane::Prefix => "prefix",
            Lane::KeyFile => "keyfile",
            Lane::Config => "config",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuerySpec {
    pub provider: &'static str,
    pub lane: Lane,
    pub query: String,
}

struct Provider {
    name: &'static str,
    aliases: &'static [&'static str],
    env_keys: &'static [&'static str],
    prefixes: &'static [&'static str],
}

const PROVIDERS: &[Provider] = &[
    Provider {
        name: "OpenAI",
        aliases: &["gpt"],
        env_keys: &["OPENAI_API_KEY"],
        prefixes: &["sk-proj-", "sk-svcacct-", "sk-admin-"],
    },
    Provider {
        name: "Anthropic",
        aliases: &["claude"],
        env_keys: &["ANTHROPIC_API_KEY"],
        prefixes: &["sk-ant-api03-"],
    },
    Provider {
        name: "Google",
        aliases: &["gemini", "gcp"],
        env_keys: &["GOOGLE_API_KEY", "GEMINI_API_KEY"],
        prefixes: &["AIza"],
    },
    Provider {
        name: "Groq",
        aliases: &[],
        env_keys: &["GROQ_API_KEY"],
        prefixes: &["gsk_"],
    },
    Provider {
        name: "HuggingFace",
        aliases: &["hf"],
        env_keys: &["HUGGING_FACE", "HF_TOKEN"],
        prefixes: &["hf_"],
    },
    Provider {
        name: "Replicate",
        aliases: &[],
        env_keys: &["REPLICATE_API_TOKEN"],
        prefixes: &["r8_"],
    },
    Provider {
        name: "OpenRouter",
        aliases: &[],
        env_keys: &["OPENROUTER_API_KEY"],
        prefixes: &["sk-or-v1-"],
    },
    Provider {
        name: "Perplexity",
        aliases: &[],
        env_keys: &["PERPLEXITY_API_KEY"],
        prefixes: &["pplx-"],
    },
    Provider {
        name: "xAI",
        aliases: &["grok"],
        env_keys: &["XAI_API_KEY"],
        prefixes: &["xai-"],
    },
    Provider {
        name: "DeepSeek",
        aliases: &[],
        env_keys: &["DEEPSEEK_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Mistral",
        aliases: &[],
        env_keys: &["MISTRAL_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Cohere",
        aliases: &[],
        env_keys: &["COHERE_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Together",
        aliases: &["togetherai"],
        env_keys: &["TOGETHER_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "ElevenLabs",
        aliases: &[],
        env_keys: &["ELEVENLABS_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "AWS",
        aliases: &["amazon"],
        env_keys: &["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
        prefixes: &["AKIA", "ASIA"],
    },
    Provider {
        name: "Stripe",
        aliases: &[],
        env_keys: &["STRIPE_SECRET_KEY", "STRIPE_LIVE"],
        prefixes: &["sk_live_", "rk_live_"],
    },
    Provider {
        name: "Google OAuth",
        aliases: &["oauth"],
        env_keys: &["GOOGLE_CLIENT_SECRET"],
        prefixes: &["GOCSPX-"],
    },
    Provider {
        name: "Azure",
        aliases: &["microsoft"],
        env_keys: &["AZURE_STORAGE_CONNECTION_STRING", "AZURE_STORAGE_KEY"],
        prefixes: &["AccountKey="],
    },
    Provider {
        name: "DigitalOcean",
        aliases: &["do"],
        env_keys: &["DIGITALOCEAN_TOKEN", "DO_API_TOKEN"],
        prefixes: &["dop_v1_"],
    },
    Provider {
        name: "Cloudflare",
        aliases: &["cf"],
        env_keys: &["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Vercel",
        aliases: &[],
        env_keys: &["VERCEL_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Heroku",
        aliases: &[],
        env_keys: &["HEROKU_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Supabase",
        aliases: &[],
        env_keys: &["SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SERVICE_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "GitHub",
        aliases: &["gh"],
        env_keys: &["GITHUB_TOKEN", "GH_TOKEN"],
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
    },
    Provider {
        name: "GitLab",
        aliases: &["gl"],
        env_keys: &["GITLAB_TOKEN", "CI_JOB_TOKEN"],
        prefixes: &["glpat-"],
    },
    Provider {
        name: "npm",
        aliases: &["node"],
        env_keys: &["NPM_TOKEN", "NODE_AUTH_TOKEN"],
        prefixes: &["npm_"],
    },
    Provider {
        name: "PyPI",
        aliases: &["python"],
        env_keys: &["PYPI_TOKEN", "TWINE_PASSWORD"],
        prefixes: &["pypi-"],
    },
    Provider {
        name: "Docker",
        aliases: &[],
        env_keys: &["DOCKER_PASSWORD", "DOCKERHUB_TOKEN"],
        prefixes: &["dckr_pat_"],
    },
    Provider {
        name: "Terraform",
        aliases: &["tfc"],
        env_keys: &["TFE_TOKEN"],
        prefixes: &["atlasv1."],
    },
    Provider {
        name: "HashiCorp Vault",
        aliases: &["vault", "hashicorp"],
        env_keys: &["VAULT_TOKEN"],
        prefixes: &["hvs.", "hvb."],
    },
    Provider {
        name: "Doppler",
        aliases: &[],
        env_keys: &["DOPPLER_TOKEN"],
        prefixes: &["dp.pt.", "dp.st."],
    },
    Provider {
        name: "1Password",
        aliases: &["onepassword"],
        env_keys: &["OP_SERVICE_ACCOUNT_TOKEN"],
        prefixes: &["ops_"],
    },
    Provider {
        name: "Atlassian",
        aliases: &["jira", "confluence"],
        env_keys: &["ATLASSIAN_API_TOKEN", "JIRA_API_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Notion",
        aliases: &[],
        env_keys: &["NOTION_TOKEN", "NOTION_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Linear",
        aliases: &[],
        env_keys: &["LINEAR_API_KEY"],
        prefixes: &["lin_api_"],
    },
    Provider {
        name: "Airtable",
        aliases: &[],
        env_keys: &["AIRTABLE_API_KEY", "AIRTABLE_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "New Relic",
        aliases: &["newrelic"],
        env_keys: &["NEW_RELIC_API_KEY", "NEW_RELIC_LICENSE_KEY"],
        prefixes: &["NRAK-"],
    },
    Provider {
        name: "Datadog",
        aliases: &["dd"],
        env_keys: &["DATADOG_API_KEY", "DD_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Snyk",
        aliases: &[],
        env_keys: &["SNYK_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "CircleCI",
        aliases: &["circle"],
        env_keys: &["CIRCLECI_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Slack",
        aliases: &[],
        env_keys: &["SLACK_BOT_TOKEN", "SLACK_TOKEN"],
        prefixes: &["xoxb-", "xoxp-", "xapp-"],
    },
    Provider {
        name: "Discord",
        aliases: &[],
        env_keys: &["DISCORD_TOKEN", "DISCORD_BOT_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Telegram",
        aliases: &[],
        env_keys: &["TELEGRAM_BOT_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "Twilio",
        aliases: &[],
        env_keys: &["TWILIO_AUTH_TOKEN", "TWILIO_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "SendGrid",
        aliases: &[],
        env_keys: &["SENDGRID_API_KEY"],
        prefixes: &["SG."],
    },
    Provider {
        name: "Mailgun",
        aliases: &[],
        env_keys: &["MAILGUN_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Brevo",
        aliases: &["sendinblue"],
        env_keys: &["BREVO_API_KEY", "SENDINBLUE_API_KEY"],
        prefixes: &["xkeysib-"],
    },
    Provider {
        name: "Resend",
        aliases: &[],
        env_keys: &["RESEND_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Postmark",
        aliases: &[],
        env_keys: &["POSTMARK_API_KEY"],
        prefixes: &[],
    },
    Provider {
        name: "Pushover",
        aliases: &[],
        env_keys: &["PUSHOVER_TOKEN"],
        prefixes: &[],
    },
    Provider {
        name: "MongoDB",
        aliases: &["mongo"],
        env_keys: &["MONGODB_URI", "MONGO_URL"],
        prefixes: &["mongodb+srv://", "mongodb://"],
    },
    Provider {
        name: "PostgreSQL",
        aliases: &["postgres", "pg"],
        env_keys: &["DATABASE_URL", "POSTGRES_URL"],
        prefixes: &["postgres://", "postgresql://"],
    },
    Provider {
        name: "MySQL",
        aliases: &["mariadb"],
        env_keys: &["MYSQL_URL", "DATABASE_URL"],
        prefixes: &["mysql://"],
    },
    Provider {
        name: "Redis",
        aliases: &[],
        env_keys: &["REDIS_URL"],
        prefixes: &["redis://", "rediss://"],
    },
    Provider {
        name: "MSSQL",
        aliases: &["sqlserver"],
        env_keys: &["MSSQL_URL", "DATABASE_URL"],
        prefixes: &["sqlserver://"],
    },
    Provider {
        name: "AMQP",
        aliases: &["rabbitmq", "cloudamqp"],
        env_keys: &["AMQP_URL", "CLOUDAMQP_URL"],
        prefixes: &["amqp://"],
    },
    Provider {
        name: "SMTP",
        aliases: &["mail"],
        env_keys: &["SMTP_URL", "MAIL_URL"],
        prefixes: &["smtp://"],
    },
    Provider {
        name: "ClickHouse",
        aliases: &[],
        env_keys: &["CLICKHOUSE_URL"],
        prefixes: &["clickhouse://"],
    },
    Provider {
        name: "Elasticsearch",
        aliases: &["elastic"],
        env_keys: &["ELASTICSEARCH_URL"],
        prefixes: &[],
    },
    Provider {
        name: "Kafka",
        aliases: &[],
        env_keys: &["KAFKA_SASL_PASSWORD"],
        prefixes: &[],
    },
    Provider {
        name: "Shopify",
        aliases: &[],
        env_keys: &["SHOPIFY_ACCESS_TOKEN"],
        prefixes: &["shpat_", "shpca_", "shppa_"],
    },
    Provider {
        name: "Private Keys",
        aliases: &["pem", "ssh"],
        env_keys: &["PRIVATE_KEY", "SSH_PRIVATE_KEY"],
        prefixes: &[
            "BEGIN RSA PRIVATE KEY",
            "BEGIN PRIVATE KEY",
            "BEGIN EC PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
            "BEGIN PGP PRIVATE KEY BLOCK",
        ],
    },
    Provider {
        name: "Generic",
        aliases: &["config"],
        env_keys: &["SECRET_KEY"],
        prefixes: &[
            "hooks.slack.com/services",
            "discord.com/api/webhooks",
            "AccountKey=",
        ],
    },
];

const CONFIG_QUERIES: &[(&str, &str)] = &[
    ("Generic", "filename:.npmrc _auth"),
    ("Generic", "filename:.pypirc password"),
    ("Generic", "filename:wp-config.php DB_PASSWORD"),
    ("Generic", "filename:settings.py SECRET_KEY"),
    ("Generic", "filename:credentials aws_access_key_id"),
    ("Generic", "path:.github/workflows password"),
    ("Generic", "filename:.gitlab-ci.yml password"),
    ("Generic", "filename:docker-compose.yml password"),
    ("Generic", "filename:terraform.tfvars password"),
    ("Generic", "filename:kubeconfig server"),
    ("Generic", "filename:.netrc password"),
    ("Generic", "filename:.pgpass"),
    ("Generic", "path:.docker filename:config.json auth"),
    ("Generic", "filename:application.yml password"),
    ("Generic", "filename:appsettings.json password"),
    ("Generic", "filename:config.json password"),
    ("Private Keys", "filename:id_rsa"),
    ("Private Keys", "filename:id_ed25519"),
    ("Private Keys", "extension:pem \"BEGIN PRIVATE KEY\""),
    ("Private Keys", "extension:pem \"BEGIN EC PRIVATE KEY\""),
    (
        "Private Keys",
        "extension:pem \"BEGIN OPENSSH PRIVATE KEY\"",
    ),
    (
        "Private Keys",
        "extension:asc \"BEGIN PGP PRIVATE KEY BLOCK\"",
    ),
];

pub fn provider_names() -> Vec<&'static str> {
    PROVIDERS.iter().map(|provider| provider.name).collect()
}

fn resolve_providers(filter: &[String]) -> Result<Vec<&'static str>, Vec<String>> {
    if filter.is_empty() {
        return Ok(provider_names());
    }

    let mut selected = Vec::new();
    let mut unknown = Vec::new();

    for raw in filter {
        let needle = raw.trim().to_lowercase();
        if needle.is_empty() {
            continue;
        }
        let mut matched = false;
        for provider in PROVIDERS {
            if provider.name.to_lowercase() == needle
                || provider
                    .aliases
                    .iter()
                    .any(|alias| alias.to_lowercase() == needle)
            {
                selected.push(provider.name);
                matched = true;
            }
        }
        if !matched {
            unknown.push(raw.clone());
        }
    }

    if unknown.is_empty() {
        selected.sort_unstable();
        selected.dedup();
        Ok(selected)
    } else {
        Err(unknown)
    }
}

fn push_query(
    out: &mut Vec<QuerySpec>,
    seen: &mut HashSet<String>,
    provider: &'static str,
    lane: Lane,
    query: String,
) {
    if seen.insert(query.clone()) {
        out.push(QuerySpec {
            provider,
            lane,
            query,
        });
    }
}

pub fn build_query_matrix(filter: &[String]) -> Result<Vec<QuerySpec>, Vec<String>> {
    let selected = resolve_providers(filter)?;
    let selected: HashSet<&str> = selected.into_iter().collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for provider in PROVIDERS.iter().filter(|p| selected.contains(p.name)) {
        for key in provider.env_keys {
            push_query(
                &mut out,
                &mut seen,
                provider.name,
                Lane::Env,
                format!("filename:.env {}", key),
            );
        }
        for prefix in provider.prefixes {
            push_query(
                &mut out,
                &mut seen,
                provider.name,
                Lane::Prefix,
                format!("\"{}\"", prefix),
            );
        }
    }

    for (provider, query) in CONFIG_QUERIES {
        let Some(spec) = PROVIDERS.iter().find(|p| p.name == *provider) else {
            continue;
        };
        if selected.contains(spec.name) {
            push_query(
                &mut out,
                &mut seen,
                spec.name,
                if query.starts_with("filename:") || query.starts_with("path:") {
                    Lane::KeyFile
                } else {
                    Lane::Config
                },
                (*query).to_string(),
            );
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn matrix_has_no_duplicate_queries() {
        let matrix = build_query_matrix(&[]).expect("default matrix resolves");
        let mut seen = HashSet::new();
        for spec in &matrix {
            assert!(
                seen.insert(spec.query.clone()),
                "duplicate query: {}",
                spec.query
            );
        }
    }

    #[test]
    fn every_provider_contributes_an_env_query() {
        let matrix = build_query_matrix(&[]).expect("default matrix resolves");
        for provider in provider_names() {
            assert!(
                matrix
                    .iter()
                    .any(|spec| spec.provider == provider && spec.lane == Lane::Env),
                "provider {} has no env query",
                provider
            );
        }
    }

    #[test]
    fn provider_filter_selects_canonical_names_and_aliases() {
        let openai = build_query_matrix(&["openai".to_string()]).expect("known provider");
        assert!(!openai.is_empty());
        assert!(openai.iter().all(|spec| spec.provider == "OpenAI"));

        let claude = build_query_matrix(&["claude".to_string()]).expect("alias resolves");
        assert!(claude.iter().all(|spec| spec.provider == "Anthropic"));
    }

    #[test]
    fn unknown_provider_is_reported() {
        let err = build_query_matrix(&["not-a-real-provider".to_string()])
            .expect_err("unknown provider must fail");
        assert_eq!(err, vec!["not-a-real-provider".to_string()]);
    }

    #[test]
    fn matrix_covers_new_prefix_and_key_lanes() {
        let matrix = build_query_matrix(&[]).expect("default matrix resolves");
        let queries: HashSet<&str> = matrix.iter().map(|spec| spec.query.as_str()).collect();
        for needle in [
            "glpat-",
            "dckr_pat_",
            "dop_v1_",
            "hvs.",
            "BEGIN PRIVATE KEY",
            "hooks.slack.com/services",
        ] {
            assert!(
                queries.iter().any(|query| query.contains(needle)),
                "missing query terms for {}",
                needle
            );
        }
    }

    #[test]
    fn every_queried_provider_has_a_matching_regex_detector() {
        let parser = crate::infra::regex_parser::RegexParser::new();
        let detectors: Vec<String> = parser
            .detector_names()
            .into_iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        for provider in PROVIDERS {
            if provider.name == "Generic" {
                continue;
            }
            let needle = provider.name.to_ascii_lowercase();
            let covered = detectors.iter().any(|detector| {
                detector.contains(&needle)
                    || (needle == "private keys" && detector.contains("private key"))
                    || (needle == "google" && detector.contains("google cloud"))
            });
            assert!(
                covered,
                "provider '{}' is queried in queries.rs but has no matching detector in regex_parser.rs",
                provider.name
            );
        }
    }
}
