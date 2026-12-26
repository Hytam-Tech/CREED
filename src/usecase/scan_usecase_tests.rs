use super::*;

#[test]
fn skips_lockfiles_tests_docs_and_env_examples() {
    assert!(should_skip_path(Path::new(".env.example")));
    assert!(should_skip_path(Path::new("sub/.env.sample")));
    assert!(should_skip_path(Path::new("wp-config-sample.php")));
    assert!(should_skip_path(Path::new("package-lock.json")));
    assert!(should_skip_path(Path::new("dist/app.min.js")));
    assert!(should_skip_path(Path::new("node_modules/a/index.js")));
    assert!(should_skip_path(Path::new("tests/test_security.py")));
    assert!(should_skip_path(Path::new("docs/setup.env")));
    assert!(should_skip_path(Path::new("src/auth.test.ts")));
    assert!(!should_skip_path(Path::new(".env")));
    assert!(!should_skip_path(Path::new("backend/.env.production")));
    assert!(!should_skip_path(Path::new("src/config.py")));
}

#[test]
fn identifies_high_signal_files_and_rejects_tooling_configs() {
    assert!(is_high_signal_file(Path::new(".env")));
    assert!(is_high_signal_file(Path::new("api/.env.production")));
    assert!(is_high_signal_file(Path::new("docker-compose.yml")));
    assert!(is_high_signal_file(Path::new("app/config.json")));
    assert!(is_high_signal_file(Path::new("keys/server.pem")));
    assert!(!is_high_signal_file(Path::new("tsconfig.json")));
    assert!(!is_high_signal_file(Path::new("jsconfig.json")));
    assert!(!is_high_signal_file(Path::new("wp-config-sample.php")));
    assert!(!is_high_signal_file(Path::new("src/utils/math.py")));
    assert!(!is_high_signal_file(Path::new("README.md")));
}

#[test]
fn filters_git_diff_sections_and_strips_markers() {
    let fake_tok = format!("{}{}", "ghp_", "9kM4pW8qZ2rV5tB7yN3uC6eA1sD0fG2hJ4lK");
    let diff = format!(
        "diff --git a/package-lock.json b/package-lock.json\n\
             --- a/package-lock.json\n\
             +++ b/package-lock.json\n\
             @@ -1,2 +1,2 @@\n\
             -\"secret\": \"{tok}\"\n\
             diff --git a/.env b/.env\n\
             --- a/.env\n\
             +++ b/.env\n\
             @@ -1,2 +1,2 @@\n\
             -GITHUB_TOKEN={tok}\n\
             +GITHUB_TOKEN=redacted\n\
             diff --git a/tests/test_auth.py b/tests/test_auth.py\n\
             --- a/tests/test_auth.py\n\
             +++ b/tests/test_auth.py\n\
             @@ -1 +1 @@\n\
             +TOKEN = \"{tok}\"\n",
        tok = fake_tok
    );
    let sections = filter_diff_by_path(&diff);
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].0, ".env");
    assert!(
        sections[0]
            .1
            .contains(&format!("GITHUB_TOKEN={}", fake_tok))
    );
}

#[test]
fn classifies_permanent_fetch_errors_cleanly() {
    assert!(
        FetchError::Oversized {
            kind: "diff",
            bytes: 3_000_000
        }
        .is_permanent_skip()
    );
    assert!(
        FetchError::Http {
            status: 422,
            body: "too large".into()
        }
        .is_permanent_skip()
    );
    assert!(!FetchError::Network("timeout".into()).is_permanent_skip());
    assert_eq!(
        FetchError::Http {
            status: 422,
            body: "too large".into()
        }
        .category(),
        "DiffTooLarge(422)"
    );
}

#[test]
fn strict_cache_keys_do_not_leak_into_non_strict_runs() {
    let mut cache = HashSet::new();
    cache.insert(strict_cache_key("abc123"));
    assert!(cache_contains(&cache, "abc123", true));
    assert!(!cache_contains(&cache, "abc123", false));
    assert!(!cache_contains(&cache, "missing", false));
}

fn unique_cache_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "creed-test-{}-{}-{}.txt",
        tag,
        std::process::id(),
        nanos
    ))
}

#[test]
fn legacy_cache_is_set_aside_and_reloaded_as_empty() {
    let path = unique_cache_path("legacy");
    std::fs::write(&path, "oldsha1\noldsha2\n").expect("write legacy cache");
    let cache = load_sha_cache(path.to_str().expect("utf8 path"));
    assert!(cache.is_empty());
    assert!(!path.exists());
    assert!(std::path::Path::new(&format!("{}.pre-v2", path.display())).exists());

    let backup = format!("{}.pre-v2", path.display());
    let _ = std::fs::remove_file(backup);
}

#[test]
fn versioned_cache_roundtrips_and_keeps_header() {
    let path = unique_cache_path("roundtrip");
    append_sha_cache(
        path.to_str().expect("utf8 path"),
        &["sha-one".to_string(), "commit:abc".to_string()],
    );
    let cache = load_sha_cache(path.to_str().expect("utf8 path"));
    assert!(cache.contains("sha-one"));
    assert!(cache.contains("commit:abc"));
    let content = std::fs::read_to_string(&path).expect("read cache");
    assert!(content.starts_with(CACHE_HEADER));
    let _ = std::fs::remove_file(path);
}

#[test]
fn diff_path_parsing_strips_b_prefix() {
    assert_eq!(parse_diff_path("a/src/.env b/src/.env"), "src/.env");
    assert_eq!(parse_diff_path("a/old b/new"), "new");
    assert_eq!(parse_diff_path(""), "");
}

#[test]
fn repo_name_validation_blocks_flags_and_traversal() {
    assert!(is_valid_repo_name("Hytam-Tech/CREED"));
    assert!(is_valid_repo_name("acme.org/app_1-2"));
    assert!(!is_valid_repo_name("--upload-pack=sh/repo"));
    assert!(!is_valid_repo_name("owner/-bad"));
    assert!(!is_valid_repo_name("../etc/passwd"));
    assert!(!is_valid_repo_name("a/b/c"));
    assert!(!is_valid_repo_name("onlyowner"));
}

#[test]
fn diff_filter_respects_include_docs_and_keeps_hunk_context() {
    let diff = "\
diff --git a/docs/runbook.md b/docs/runbook.md
@@ -1,2 +1,3 @@
 AWS_ACCESS_KEY_ID=AKIA9X8M7P6Q5R4S3T2U
+AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9k3mQ2vR8
";
    assert!(filter_diff_by_path_with(diff, false).is_empty());
    let sections = filter_diff_by_path_with(diff, true);
    assert_eq!(sections.len(), 1);
    assert!(sections[0].1.contains("AWS_ACCESS_KEY_ID=AKIA"));
    assert!(sections[0].1.contains("AWS_SECRET_ACCESS_KEY="));
}

#[test]
fn plural_test_files_are_skipped_by_default_and_repo_urls_normalize() {
    assert!(should_skip_path(Path::new(
        "src/infra/regex_parser_tests.rs"
    )));
    assert!(should_skip_path(Path::new("pkg/auth_tests.go")));
    assert!(should_skip_path(Path::new("web/app.tests.ts")));
    assert!(should_skip_path(Path::new("spec/user_spec.rb")));
    assert!(!should_skip_path_with(
        Path::new("src/infra/regex_parser_tests.rs"),
        true
    ));

    assert_eq!(
        normalize_repo_name("https://github.com/luciaans/PoseStrip.git"),
        "luciaans/PoseStrip"
    );
    assert_eq!(
        normalize_repo_name("git@github.com:Hytam-Tech/CREED.git"),
        "Hytam-Tech/CREED"
    );
    assert_eq!(normalize_repo_name("owner/repo/"), "owner/repo");
}
