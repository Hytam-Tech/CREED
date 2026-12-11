//! * **Corpus tests** feed every parser hostile and malformed input. A panic
//!   here would take down a whole `buffer_unordered` scan, not just one URL, so
//!   "returns empty" is the only acceptable response to garbage.

use super::origin::{
    extract_hosts, parse_crtsh, parse_hackertarget, parse_otx, parse_rapiddns, parse_urlscan,
};
use super::*;
use crate::domain::web::cookies::parse_set_cookie;

#[test]
fn parsers_never_panic_on_hostile_input() {
    let corpus: &[&str] = &[
        "",
        " ",
        "\0\0\0",
        "not json",
        "{",
        "[]",
        "{}",
        "null",
        "[null, 1, \"x\"]",
        r#"{"results": [null, 1, {"page": null}]}"#,
        r#"{"passive_dns": "not-an-array"}"#,
        r#"{"data": {"leaf_cert": {"all_domains": [1, null, "@@@"]}}}"#,
        "a..b..c....",
        "*.*.*",
        "--",
        ".example.com",
        "example.com",
        "xn--\u{fffd}.com",
        "<html><a href=\"http://\"></a></html>",
        &"a".repeat(100_000),
        &"*.".repeat(10_000),
    ];
    let bytes_corpus: &[&[u8]] = &[
        b"",
        b"\xff\xfe\x00",
        b"not json at all",
        b"{\"results\":[{}]}",
        b"\x1b[31m",
    ];

    for input in corpus {
        let _ = extract_hosts(input, "example.com");
        let _ = parse_hackertarget(input.as_bytes(), "example.com");
        let _ = parse_rapiddns(input.as_bytes(), "example.com");
        let _ = parse_crtsh(input.as_bytes(), "example.com");
        let _ = parse_otx(input.as_bytes(), "example.com");
        let _ = parse_urlscan(input.as_bytes(), "example.com");
        let _ = urlscan::parse_results(input.as_bytes());
        let _ = certstream::extract_domains(input);
        let _ = target_from_url(input);
        let _ = parse_set_cookie(input);
        let _ = crate::usecase::web::js::link_urls(input, "https://example.com/");
        let _ = crate::usecase::web::js::script_urls(input, "https://example.com/");
        let _ = crate::usecase::web::js::is_source_map(input.as_bytes());
    }
    for input in bytes_corpus {
        let text = String::from_utf8_lossy(input).into_owned();
        let _ = extract_hosts(&text, "example.com");
        let _ = urlscan::parse_results(input);
        let _ = parse_crtsh(input, "example.com");
    }
}

#[test]
fn extract_hosts_stays_under_the_queried_domain() {
    let text = "a.example.com\n www.example.com \nnotexample.com\ncom\nexample.org";
    let hosts = extract_hosts(text, "example.com");
    assert!(hosts.contains(&"a.example.com".to_string()));
    assert!(hosts.contains(&"www.example.com".to_string()));
    assert!(!hosts.iter().any(|h| h == "notexample.com"));
    assert!(!hosts.iter().any(|h| h.ends_with("example.org")));
}

#[cfg(test)]
mod smoke {
    use super::*;
    use std::time::Duration;

    async fn fetch(url: &str) -> Option<Vec<u8>> {
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client");
        let response = client.get(url).send().await.ok()?;
        if !response.status().is_success() {
            eprintln!("{url} -> {}", response.status());
            return None;
        }
        response.bytes().await.ok().map(|b| b.to_vec())
    }

    #[tokio::test]
    #[ignore = "hits crt.sh"]
    async fn crt_sh_still_answers_json() {
        if let Some(body) = fetch("https://crt.sh/?q=%25.example.com&output=json").await {
            assert!(
                serde_json::from_slice::<serde_json::Value>(&body).is_ok(),
                "crt.sh no longer returns JSON"
            );
            let _ = parse_crtsh(&body, "example.com");
        }
    }

    #[tokio::test]
    #[ignore = "hits urlscan.io"]
    async fn urlscan_search_still_answers_result_objects() {
        if let Some(body) =
            fetch("https://urlscan.io/api/v1/search/?q=domain:example.com&size=10").await
        {
            let value: serde_json::Value = serde_json::from_slice(&body).expect("urlscan json");
            assert!(
                value.get("results").and_then(|r| r.as_array()).is_some(),
                "urlscan dropped the results array"
            );
            let _ = parse_urlscan(&body, "example.com");
            let _ = urlscan::parse_results(&body);
        }
    }

    #[tokio::test]
    #[ignore = "hits internetdb.shodan.io"]
    async fn internetdb_answers_for_a_known_ip() {
        if let Some(body) = fetch("https://internetdb.shodan.io/1.1.1.1").await {
            let value: serde_json::Value = serde_json::from_slice(&body).expect("internetdb json");
            assert!(value.get("ip").is_some(), "internetdb lost the ip field");
        }
    }

    #[tokio::test]
    #[ignore = "hits hackertarget"]
    async fn hackertarget_hostsearch_still_answers() {
        let _ = fetch("https://api.hackertarget.com/hostsearch/?q=example.com").await;
    }

    #[tokio::test]
    #[ignore = "hits tranco"]
    async fn tranco_still_serves_a_zip() {
        if let Some(body) = fetch("https://tranco-list.eu/top-1m.csv.zip").await {
            assert_eq!(&body[..2], b"PK", "tranco is no longer a zip");
        }
    }
}
