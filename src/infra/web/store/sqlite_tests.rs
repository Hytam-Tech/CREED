use super::*;
use crate::domain::web::engagement::Profile;
use crate::domain::web::finding::{FindingKind, fingerprint};
use crate::domain::web::scope::Scope;
use crate::domain::web::validation::{ValidationMethod, ValidationOutcome, ValidationResult};

fn store() -> (tempfile::TempDir, SqliteStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("creed.db")).expect("open");
    (dir, store)
}

fn engagement() -> Engagement {
    Engagement {
        id: "eng-1".to_string(),
        client: "example".to_string(),
        profile: Profile::Client,
        scope: Scope::from_domain("example.com"),
    }
}

#[tokio::test]
async fn round_trips_host_url_and_finding() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");

    store
        .save_host(
            &engagement.id,
            &Host {
                hostname: "www.example.com".to_string(),
                ip: Some("203.0.113.10".to_string()),
                cname: None,
                waf: None,
                scheme: Scheme::Https,
            },
        )
        .await
        .expect("host");

    store
        .save_url(
            &engagement.id,
            &UrlRecord {
                hostname: "www.example.com".to_string(),
                url: "https://www.example.com/".to_string(),
                status: 200,
                content_type: Some("text/html".to_string()),
                body_hash: "abc".to_string(),
                fetched_at: "2026-12-08T00:00:00Z".to_string(),
            },
        )
        .await
        .expect("url");

    let finding = Finding {
        engagement_id: engagement.id.clone(),
        hostname: "www.example.com".to_string(),
        url: "https://www.example.com/".to_string(),
        kind: FindingKind::Secret,
        severity: Severity::High,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["secret", "OpenAI Key", "value"]),
        title: "OpenAI Key exposed".to_string(),
        detail: serde_json::json!({"value_masked": "sk-a...zzzz"}),
        validation: Some(ValidationResult {
            method: ValidationMethod::LiveApi,
            outcome: ValidationOutcome::Confirmed,
            detail: "200 OK".to_string(),
        }),
        first_seen: "2026-12-08T00:00:00Z".to_string(),
        last_seen: "2026-12-08T00:00:00Z".to_string(),
    };

    store.save_finding(&finding).await.expect("finding");
    store.save_finding(&finding).await.expect("idempotent");

    let findings = store.load_findings(&engagement.id).await.expect("load");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].url, "https://www.example.com/");

    let hosts = store.load_hosts(&engagement.id).await.expect("hosts");
    assert_eq!(hosts.len(), 1);
}

#[tokio::test]
async fn keeps_url_from_detail_when_no_url_row_exists() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    store
        .save_host(
            &engagement.id,
            &Host {
                hostname: "www.example.com".to_string(),
                ip: None,
                cname: None,
                waf: None,
                scheme: Scheme::Https,
            },
        )
        .await
        .expect("host");

    let url = "https://www.example.com/.env".to_string();
    let finding = Finding {
        engagement_id: engagement.id.clone(),
        hostname: "www.example.com".to_string(),
        url: url.clone(),
        kind: FindingKind::Exposure,
        severity: Severity::Critical,
        confidence: Confidence::Confirmed,
        fingerprint: fingerprint(&["exposure", "Exposed .env file", &url]),
        title: "Exposed .env file".to_string(),
        detail: serde_json::json!({"url": url}),
        validation: None,
        first_seen: "2026-12-08T00:00:00Z".to_string(),
        last_seen: "2026-12-08T00:00:00Z".to_string(),
    };

    store.save_finding(&finding).await.expect("finding");
    let loaded = store.load_findings(&engagement.id).await.expect("load");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].url, url);
}

#[tokio::test]
async fn dedupes_findings_and_records_each_url_as_an_instance() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    store
        .save_host(
            &engagement.id,
            &Host {
                hostname: "www.example.com".to_string(),
                ip: None,
                cname: None,
                waf: None,
                scheme: Scheme::Https,
            },
        )
        .await
        .expect("host");

    let fingerprint = fingerprint(&["exposure", "Exposed .env file"]);
    for url in [
        "https://www.example.com/.env",
        "https://www.example.com/.env.local",
    ] {
        let finding = Finding {
            engagement_id: engagement.id.clone(),
            hostname: "www.example.com".to_string(),
            url: url.to_string(),
            kind: FindingKind::Exposure,
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint.clone(),
            title: "Exposed .env file".to_string(),
            detail: serde_json::json!({"url": url}),
            validation: None,
            first_seen: "2026-12-08T00:00:00Z".to_string(),
            last_seen: "2026-12-08T00:00:00Z".to_string(),
        };
        store.save_finding(&finding).await.expect("finding");
    }

    let loaded = store.load_findings(&engagement.id).await.expect("load");
    assert_eq!(loaded.len(), 1);
    let instances = store
        .load_instances(&engagement.id)
        .await
        .expect("instances");
    assert_eq!(instances.len(), 2);
    assert!(
        instances
            .iter()
            .all(|instance| instance.fingerprint == fingerprint)
    );
}

#[tokio::test]
async fn round_trips_calibration() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");
    store
        .save_host(
            &engagement.id,
            &Host {
                hostname: "www.example.com".to_string(),
                ip: None,
                cname: None,
                waf: None,
                scheme: Scheme::Https,
            },
        )
        .await
        .expect("host");

    let calibration = Calibration {
        hostname: "www.example.com".to_string(),
        soft404_status: 404,
        soft404_size: 512,
        soft404_hash: "abc".to_string(),
        waf: Some("cloudflare".to_string()),
        auth_wall: true,
        calibrated_at: "2026-12-08T00:00:00Z".to_string(),
        expires_at: "2026-12-15T00:00:00Z".to_string(),
    };
    store
        .save_calibration(&engagement.id, &calibration)
        .await
        .expect("save");
    let loaded = store
        .load_calibration(&engagement.id, "www.example.com")
        .await
        .expect("load")
        .expect("present");
    assert_eq!(loaded, calibration);
}

#[tokio::test]
async fn tracks_target_status_for_resume() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");

    assert!(
        store
            .target_status(&engagement.id, "www.example.com")
            .await
            .expect("status")
            .is_none()
    );

    store
        .mark_target(&engagement.id, "www.example.com", "done")
        .await
        .expect("mark");
    store
        .mark_target(&engagement.id, "www.example.com", "done")
        .await
        .expect("remark");

    assert_eq!(
        store
            .target_status(&engagement.id, "www.example.com")
            .await
            .expect("status")
            .as_deref(),
        Some("done")
    );

    let run_id = store.start_run(&engagement.id).await.expect("run");
    store
        .finish_run(run_id, r#"{"errors":["timeout"]}"#)
        .await
        .expect("finish");
    assert_eq!(
        store
            .latest_stats(&engagement.id)
            .await
            .expect("stats")
            .as_deref(),
        Some(r#"{"errors":["timeout"]}"#)
    );
}

#[tokio::test]
async fn requeues_only_failed_hosts_past_cooldown() {
    let (_dir, store) = store();
    let engagement = engagement();
    store
        .ensure_engagement(&engagement)
        .await
        .expect("engagement");

    store
        .mark_target(&engagement.id, "blocked.example.com", "blocked")
        .await
        .expect("blocked");
    store
        .mark_target(&engagement.id, "done.example.com", "done")
        .await
        .expect("done");

    let candidates = store
        .requeue_candidates(&engagement.id, 0, 3)
        .await
        .expect("requeue");
    assert_eq!(candidates, vec!["blocked.example.com".to_string()]);

    let candidates = store
        .requeue_candidates(&engagement.id, 3600, 3)
        .await
        .expect("requeue");
    assert!(candidates.is_empty());

    let candidates = store
        .requeue_candidates(&engagement.id, 0, 1)
        .await
        .expect("requeue");
    assert!(candidates.is_empty());
}

#[test]
fn migrates_a_legacy_database_forward() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&path).expect("legacy db");
        conn.execute_batch(
            "CREATE TABLE calibration (
                   engagement_id TEXT NOT NULL,
                   hostname TEXT NOT NULL,
                   soft404_status INTEGER NOT NULL DEFAULT 0,
                   soft404_hash TEXT NOT NULL DEFAULT '',
                   waf TEXT,
                   expires_at TEXT
                 );",
        )
        .expect("legacy schema");
    }

    let store = SqliteStore::open(&path).expect("open migrates");
    drop(store);

    let conn = rusqlite::Connection::open(&path).expect("reopen");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("version");
    assert_eq!(version, SCHEMA_VERSION);

    let columns: Vec<String> = conn
        .prepare("PRAGMA table_info(calibration)")
        .expect("prepare")
        .query_map([], |row| row.get::<_, String>(1))
        .expect("columns")
        .collect::<Result<_, _>>()
        .expect("collect");
    for expected in ["soft404_size", "auth_wall", "calibrated_at"] {
        assert!(
            columns.iter().any(|column| column == expected),
            "missing column {expected}"
        );
    }
}

#[test]
fn refuses_a_database_from_a_newer_build() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("future.db");
    {
        let conn = rusqlite::Connection::open(&path).expect("future db");
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("bump");
    }
    assert!(SqliteStore::open(&path).is_err());
}
