use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::domain::web::checks::Calibration;
use crate::domain::web::engagement::Engagement;
use crate::domain::web::finding::{Confidence, Finding, FindingKind, Severity};
use crate::domain::web::now_iso;
use crate::domain::web::ports::{FindingsStore, StoreError};
use crate::domain::web::target::{Host, Scheme, UrlRecord};
use crate::domain::web::validation::ValidationResult;

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    current_run: Arc<AtomicI64>,
}

#[derive(serde::Serialize)]
pub struct ReportHistory {
    pub scope_matches_database: bool,
    pub missing_url_links: i64,
    pub runs: Vec<RecordedRun>,
}

#[derive(serde::Serialize)]
pub struct RecordedRun {
    pub id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub findings: Option<u64>,
    pub notes: Option<u64>,
    pub fetched: Option<u64>,
    pub requests: Option<u64>,
    pub linked_findings: Option<u64>,
}

impl SqliteStore {
    pub fn open_report(
        path: &Path,
        engagement: &Engagement,
    ) -> Result<(Self, ReportHistory), StoreError> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sql)?;
        conn.execute_batch("BEGIN").map_err(sql)?;
        check_version(&conn)?;
        let scope: String = conn
            .query_row(
                "SELECT scope_json FROM engagements WHERE id = ?1",
                [&engagement.id],
                |row| row.get(0),
            )
            .map_err(sql)?;
        let scope_matches_database =
            serde_json::from_str::<crate::domain::web::scope::Scope>(&scope)
                .map_err(|e| StoreError::Sqlite(e.to_string()))?
                == engagement.scope;
        let missing_url_links = conn.query_row(
            "SELECT COUNT(*) FROM findings f LEFT JOIN urls u ON u.id=f.url_id AND u.host_id=f.host_id
             WHERE f.engagement_id=?1 AND u.id IS NULL AND coalesce(json_extract(f.detail_json,'$.check'),'') <> 'email'
             AND (json_extract(f.detail_json,'$.url') LIKE 'https://%' OR json_extract(f.detail_json,'$.url') LIKE 'http://%')",
            [&engagement.id], |row| row.get(0)).map_err(sql)?;
        let has_finding_runs: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='finding_runs'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(sql)?
            > 0;
        let mut runs = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT id, started_at, finished_at, stats_json FROM runs WHERE engagement_id=?1 ORDER BY id DESC").map_err(sql)?;
            let mut rows = stmt.query([&engagement.id]).map_err(sql)?;
            while let Some(row) = rows.next().map_err(sql)? {
                let raw: Option<String> = row.get(3).map_err(sql)?;
                let stats: serde_json::Value = serde_json::from_str(raw.as_deref().unwrap_or("{}"))
                    .map_err(|e| StoreError::Sqlite(format!("invalid run statistics: {e}")))?;
                let id: i64 = row.get(0).map_err(sql)?;
                let linked_findings = if has_finding_runs {
                    Some(
                        conn.query_row(
                            "SELECT COUNT(*) FROM finding_runs WHERE run_id = ?1",
                            [id],
                            |row| row.get::<_, i64>(0),
                        )
                        .map_err(sql)? as u64,
                    )
                } else {
                    None
                };
                runs.push(RecordedRun {
                    id,
                    started_at: row.get(1).map_err(sql)?,
                    finished_at: row.get(2).map_err(sql)?,
                    findings: stats["findings"].as_u64(),
                    notes: stats["notes"].as_u64(),
                    fetched: stats["fetched"].as_u64(),
                    requests: stats["requests"].as_u64(),
                    linked_findings,
                });
            }
        }
        Ok((
            Self {
                conn: Arc::new(Mutex::new(conn)),
                current_run: Arc::new(AtomicI64::new(0)),
            },
            ReportHistory {
                scope_matches_database,
                missing_url_links,
                runs,
            },
        ))
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| StoreError::Sqlite(error.to_string()))?;
        }
        let mut conn = open_conn(&path)?;
        check_version(&conn)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
            .map_err(sql)?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        tx.execute_batch(include_str!("schema.sql")).map_err(sql)?;
        migrate(&tx)?;
        tx.commit().map_err(sql)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            current_run: Arc::new(AtomicI64::new(0)),
        })
    }
}

#[async_trait]
impl FindingsStore for SqliteStore {
    async fn ensure_engagement(&self, engagement: &Engagement) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let id = engagement.id.clone();
        let client = engagement.client.clone();
        let profile = engagement.profile.as_str().to_string();
        let scope_json = serde_json::to_string(&engagement.scope)
            .map_err(|error| StoreError::Sqlite(error.to_string()))?;
        let created_at = now_iso();

        with_conn(path, move |conn| {
            conn.execute(
                "INSERT INTO engagements (id, client, scope_json, profile, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   client = excluded.client,
                   scope_json = excluded.scope_json,
                   profile = excluded.profile",
                params![id, client, scope_json, profile, created_at],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await
    }

    async fn save_host(&self, engagement_id: &str, host: &Host) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let hostname = host.hostname.clone();
        let ip = host.ip.clone();
        let cname = host.cname.clone();
        let waf = host.waf.clone();
        let scheme = host.scheme.as_str().to_string();
        let now = now_iso();

        with_conn(path, move |conn| {
            conn.execute(
                "INSERT INTO hosts (engagement_id, hostname, ip, cname, waf, scheme, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
                 ON CONFLICT(engagement_id, hostname) DO UPDATE SET
                   ip = excluded.ip,
                   cname = excluded.cname,
                   waf = excluded.waf,
                   scheme = excluded.scheme,
                   last_seen = excluded.last_seen",
                params![engagement_id, hostname, ip, cname, waf, scheme, now],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await
    }

    async fn save_url(&self, engagement_id: &str, url: &UrlRecord) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let hostname = url.hostname.clone();
        let record = url.clone();

        with_conn(path, move |conn| {
            let host_id: i64 = conn
                .query_row(
                    "SELECT id FROM hosts WHERE engagement_id = ?1 AND hostname = ?2",
                    params![engagement_id, hostname],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or_else(|| {
                    StoreError::NotFound(format!("host not stored: {}", record.hostname))
                })?;

            conn.execute(
                "INSERT INTO urls (host_id, path, status, content_type, body_hash, fetched_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(host_id, path) DO UPDATE SET
                   status = excluded.status,
                   content_type = excluded.content_type,
                   body_hash = excluded.body_hash,
                   fetched_at = excluded.fetched_at",
                params![
                    host_id,
                    record.url,
                    record.status,
                    record.content_type,
                    record.body_hash,
                    record.fetched_at
                ],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await
    }

    async fn save_finding(&self, finding: &Finding) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let finding = finding.clone();
        let run_id = self.current_run.load(Ordering::SeqCst);

        with_conn(path, move |conn| {
            let host_id: i64 = conn
                .query_row(
                    "SELECT id FROM hosts WHERE engagement_id = ?1 AND hostname = ?2",
                    params![finding.engagement_id, finding.hostname],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or_else(|| {
                    StoreError::NotFound(format!("host not stored: {}", finding.hostname))
                })?;

            let url_id: Option<i64> = conn
                .query_row(
                    "SELECT id FROM urls WHERE host_id = ?1 AND path = ?2",
                    params![host_id, finding.url],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;

            let detail_json = serde_json::to_string(&finding.detail)
                .map_err(|error| StoreError::Sqlite(error.to_string()))?;
            let validation_json = finding
                .validation
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| StoreError::Sqlite(error.to_string()))?;

            conn.execute(
                "INSERT INTO findings
                   (engagement_id, host_id, url_id, kind, severity, confidence,
                    fingerprint, title, detail_json, validation_json, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(engagement_id, fingerprint) DO UPDATE SET
                   severity = excluded.severity,
                   confidence = excluded.confidence,
                   title = excluded.title,
                   detail_json = excluded.detail_json,
                   validation_json = excluded.validation_json,
                   last_seen = excluded.last_seen",
                params![
                    finding.engagement_id,
                    host_id,
                    url_id,
                    finding.kind.as_str(),
                    finding.severity.as_str(),
                    finding.confidence.as_str(),
                    finding.fingerprint,
                    finding.title,
                    detail_json,
                    validation_json,
                    finding.first_seen,
                    finding.last_seen
                ],
            )
            .map_err(sql)?;

            let finding_id: i64 = conn
                .query_row(
                    "SELECT id FROM findings WHERE engagement_id = ?1 AND fingerprint = ?2",
                    params![finding.engagement_id, finding.fingerprint],
                    |row| row.get(0),
                )
                .map_err(sql)?;

            conn.execute(
                "INSERT INTO finding_instances (finding_id, url, detail_json, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(finding_id, url) DO UPDATE SET
                   detail_json = excluded.detail_json,
                   last_seen = excluded.last_seen",
                params![
                    finding_id,
                    finding.url,
                    detail_json,
                    finding.first_seen,
                    finding.last_seen
                ],
            )
            .map_err(sql)?;
            if run_id > 0 {
                conn.execute(
                    "INSERT INTO finding_runs (finding_id, run_id, first_seen, last_seen)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(finding_id, run_id) DO UPDATE SET
                       last_seen = excluded.last_seen",
                    params![finding_id, run_id, finding.first_seen, finding.last_seen],
                )
                .map_err(sql)?;
            }
            Ok(())
        })
        .await
    }

    async fn start_run(&self, engagement_id: &str) -> Result<i64, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let started_at = now_iso();

        let run_id = with_conn(path, move |conn| {
            conn.execute(
                "INSERT INTO runs (engagement_id, started_at) VALUES (?1, ?2)",
                params![engagement_id, started_at],
            )
            .map_err(sql)?;
            Ok(conn.last_insert_rowid())
        })
        .await?;
        self.current_run.store(run_id, Ordering::SeqCst);
        Ok(run_id)
    }

    async fn finish_run(&self, run_id: i64, stats_json: &str) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let stats_json = stats_json.to_string();
        let finished_at = now_iso();

        let result = with_conn(path, move |conn| {
            conn.execute(
                "UPDATE runs SET finished_at = ?1, stats_json = ?2 WHERE id = ?3",
                params![finished_at, stats_json, run_id],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await;
        if self.current_run.load(Ordering::SeqCst) == run_id {
            self.current_run.store(0, Ordering::SeqCst);
        }
        result
    }

    async fn load_hosts(&self, engagement_id: &str) -> Result<Vec<Host>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();

        with_conn(path, move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT hostname, ip, cname, waf, scheme
                     FROM hosts WHERE engagement_id = ?1 ORDER BY hostname",
                )
                .map_err(sql)?;
            let rows = statement
                .query_map(params![engagement_id], |row| {
                    let scheme: Option<String> = row.get(4)?;
                    Ok(Host {
                        hostname: row.get(0)?,
                        ip: row.get(1)?,
                        cname: row.get(2)?,
                        waf: row.get(3)?,
                        scheme: parse_scheme(scheme.as_deref()),
                    })
                })
                .map_err(sql)?;

            let mut hosts = Vec::new();
            for row in rows {
                hosts.push(row.map_err(sql)?);
            }
            Ok(hosts)
        })
        .await
    }

    async fn load_findings(&self, engagement_id: &str) -> Result<Vec<Finding>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();

        with_conn(path, move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT f.engagement_id, h.hostname, COALESCE(u.path, ''), f.kind,
                            f.severity, f.confidence, f.fingerprint, f.title, f.detail_json,
                            f.validation_json, f.first_seen, f.last_seen
                     FROM findings f
                     JOIN hosts h ON h.id = f.host_id
                     LEFT JOIN urls u ON u.id = f.url_id AND u.host_id = f.host_id
                     WHERE f.engagement_id = ?1
                     ORDER BY f.first_seen DESC",
                )
                .map_err(sql)?;

            let rows = statement
                .query_map(params![engagement_id], |row| {
                    Ok(FindingRow {
                        engagement_id: row.get(0)?,
                        hostname: row.get(1)?,
                        url: row.get(2)?,
                        kind: row.get(3)?,
                        severity: row.get(4)?,
                        confidence: row.get(5)?,
                        fingerprint: row.get(6)?,
                        title: row.get(7)?,
                        detail_json: row.get(8)?,
                        validation_json: row.get(9)?,
                        first_seen: row.get(10)?,
                        last_seen: row.get(11)?,
                    })
                })
                .map_err(sql)?;

            let mut findings = Vec::new();
            for row in rows {
                findings.push(row.map_err(sql)?.into_finding()?);
            }
            Ok(findings)
        })
        .await
    }

    async fn load_instances(
        &self,
        engagement_id: &str,
    ) -> Result<Vec<crate::domain::web::finding::FindingInstance>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();

        with_conn(path, move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT f.fingerprint, i.url, i.last_seen
                     FROM finding_instances i
                     JOIN findings f ON f.id = i.finding_id
                     WHERE f.engagement_id = ?1
                     ORDER BY f.fingerprint, i.url",
                )
                .map_err(sql)?;
            let rows = statement
                .query_map(params![engagement_id], |row| {
                    Ok(crate::domain::web::finding::FindingInstance {
                        fingerprint: row.get(0)?,
                        url: row.get(1)?,
                        last_seen: row.get(2)?,
                    })
                })
                .map_err(sql)?;

            let mut instances = Vec::new();
            for row in rows {
                instances.push(row.map_err(sql)?);
            }
            Ok(instances)
        })
        .await
    }

    async fn latest_stats(&self, engagement_id: &str) -> Result<Option<String>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();

        with_conn(path, move |conn| {
            conn.query_row(
                "SELECT stats_json FROM runs
                 WHERE engagement_id = ?1 AND stats_json IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                params![engagement_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)
        })
        .await
    }

    async fn load_calibration(
        &self,
        engagement_id: &str,
        hostname: &str,
    ) -> Result<Option<Calibration>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let hostname = hostname.to_string();

        with_conn(path, move |conn| {
            let host_id: i64 = conn
                .query_row(
                    "SELECT id FROM hosts WHERE engagement_id = ?1 AND hostname = ?2",
                    params![engagement_id, hostname],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or_else(|| StoreError::NotFound(format!("host not stored: {}", hostname)))?;

            conn.query_row(
                "SELECT soft404_status, soft404_size, soft404_hash, waf, auth_wall,
                        calibrated_at, expires_at
                 FROM calibration WHERE host_id = ?1",
                params![host_id],
                |row| {
                    Ok(Calibration {
                        hostname: hostname.clone(),
                        soft404_status: row.get::<_, Option<u16>>(0)?.unwrap_or(404),
                        soft404_size: row.get::<_, Option<i64>>(1)?.unwrap_or(0) as usize,
                        soft404_hash: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        waf: row.get(3)?,
                        auth_wall: row.get::<_, i64>(4)? != 0,
                        calibrated_at: row
                            .get::<_, Option<String>>(5)?
                            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
                        expires_at: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(sql)
        })
        .await
    }

    async fn save_calibration(
        &self,
        engagement_id: &str,
        calibration: &Calibration,
    ) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let value = calibration.clone();

        with_conn(path, move |conn| {
            let host_id: i64 = conn
                .query_row(
                    "SELECT id FROM hosts WHERE engagement_id = ?1 AND hostname = ?2",
                    params![engagement_id, value.hostname],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or_else(|| {
                    StoreError::NotFound(format!("host not stored: {}", value.hostname))
                })?;

            conn.execute(
                "INSERT INTO calibration
                   (host_id, soft404_hash, soft404_status, soft404_size, waf,
                    auth_wall, calibrated_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(host_id) DO UPDATE SET
                   soft404_hash = excluded.soft404_hash,
                   soft404_status = excluded.soft404_status,
                   soft404_size = excluded.soft404_size,
                   waf = excluded.waf,
                   auth_wall = excluded.auth_wall,
                   calibrated_at = excluded.calibrated_at,
                   expires_at = excluded.expires_at",
                params![
                    host_id,
                    value.soft404_hash,
                    value.soft404_status,
                    value.soft404_size as i64,
                    value.waf,
                    value.auth_wall as i64,
                    value.calibrated_at,
                    value.expires_at
                ],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await
    }

    async fn target_status(
        &self,
        engagement_id: &str,
        hostname: &str,
    ) -> Result<Option<String>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let hostname = hostname.to_string();

        with_conn(path, move |conn| {
            conn.query_row(
                "SELECT status FROM seen_targets WHERE engagement_id = ?1 AND hostname = ?2",
                params![engagement_id, hostname],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)
        })
        .await
    }

    async fn load_target_statuses(
        &self,
        engagement_id: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();

        with_conn(path, move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT hostname, status FROM seen_targets
                     WHERE engagement_id = ?1 ORDER BY hostname",
                )
                .map_err(sql)?;
            let rows = statement
                .query_map(params![engagement_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sql)?;
            let mut statuses = Vec::new();
            for row in rows {
                statuses.push(row.map_err(sql)?);
            }
            Ok(statuses)
        })
        .await
    }

    async fn mark_target(
        &self,
        engagement_id: &str,
        hostname: &str,
        status: &str,
    ) -> Result<(), StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let hostname = hostname.to_string();
        let status = status.to_string();
        let now = now_iso();

        with_conn(path, move |conn| {
            conn.execute(
                "INSERT INTO seen_targets
                   (engagement_id, hostname, first_seen, last_attempt, attempts, status)
                 VALUES (?1, ?2, ?3, ?3, 1, ?4)
                 ON CONFLICT(engagement_id, hostname) DO UPDATE SET
                   last_attempt = excluded.last_attempt,
                   attempts = seen_targets.attempts + 1,
                   status = excluded.status",
                params![engagement_id, hostname, now, status],
            )
            .map_err(sql)?;
            Ok(())
        })
        .await
    }

    async fn requeue_candidates(
        &self,
        engagement_id: &str,
        cooldown_seconds: i64,
        max_attempts: u32,
    ) -> Result<Vec<String>, StoreError> {
        let path = Arc::clone(&self.conn);
        let engagement_id = engagement_id.to_string();
        let cutoff = (time::OffsetDateTime::now_utc() - time::Duration::seconds(cooldown_seconds))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

        with_conn(path, move |conn| {
            let mut statement = conn
                .prepare(
                    "SELECT hostname FROM seen_targets
                     WHERE engagement_id = ?1
                       AND status IN ('failed', 'blocked')
                       AND attempts < ?2
                       AND (last_attempt IS NULL OR last_attempt < ?3)
                     ORDER BY last_attempt ASC",
                )
                .map_err(sql)?;
            let rows = statement
                .query_map(params![engagement_id, max_attempts, cutoff], |row| {
                    row.get(0)
                })
                .map_err(sql)?;
            let mut hosts = Vec::new();
            for row in rows {
                hosts.push(row.map_err(sql)?);
            }
            Ok(hosts)
        })
        .await
    }
}

struct FindingRow {
    engagement_id: String,
    hostname: String,
    url: String,
    kind: String,
    severity: String,
    confidence: String,
    fingerprint: String,
    title: String,
    detail_json: String,
    validation_json: Option<String>,
    first_seen: String,
    last_seen: String,
}

impl FindingRow {
    fn into_finding(self) -> Result<Finding, StoreError> {
        let detail: serde_json::Value = serde_json::from_str(&self.detail_json)
            .map_err(|error| StoreError::Sqlite(format!("detail_json: {}", error)))?;
        let validation = match self.validation_json {
            Some(ref raw) => Some(
                serde_json::from_str::<ValidationResult>(raw)
                    .map_err(|error| StoreError::Sqlite(format!("validation_json: {}", error)))?,
            ),
            None => None,
        };
        let url = if self.url.is_empty() {
            detail
                .get("url")
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string()
        } else {
            self.url
        };

        Ok(Finding {
            engagement_id: self.engagement_id,
            hostname: self.hostname,
            url,
            kind: FindingKind::parse(&self.kind)
                .ok_or_else(|| StoreError::Sqlite(format!("bad kind: {}", self.kind)))?,
            severity: Severity::parse(&self.severity)
                .ok_or_else(|| StoreError::Sqlite(format!("bad severity: {}", self.severity)))?,
            confidence: Confidence::parse(&self.confidence).ok_or_else(|| {
                StoreError::Sqlite(format!("bad confidence: {}", self.confidence))
            })?,
            fingerprint: self.fingerprint,
            title: self.title,
            detail,
            validation,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
        })
    }
}

fn parse_scheme(value: Option<&str>) -> Scheme {
    match value {
        Some("http") => Scheme::Http,
        _ => Scheme::Https,
    }
}

fn open_conn(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open(path).map_err(sql)?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(sql)?;
    Ok(conn)
}

/// Bumped whenever a migration step below changes the on-disk schema. A database
/// written by a newer build is refused rather than silently misread.
const SCHEMA_VERSION: i64 = 2;

fn check_version(conn: &Connection) -> Result<i64, StoreError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(sql)?;

    if version > SCHEMA_VERSION {
        return Err(StoreError::Sqlite(format!(
            "database schema version {version} is newer than this build ({SCHEMA_VERSION})"
        )));
    }
    Ok(version)
}

fn migrate(conn: &Connection) -> Result<(), StoreError> {
    if check_version(conn)? == SCHEMA_VERSION {
        return Ok(());
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS finding_runs (
           finding_id INTEGER NOT NULL,
           run_id INTEGER NOT NULL,
           first_seen TEXT NOT NULL,
           last_seen TEXT NOT NULL,
           PRIMARY KEY (finding_id, run_id)
         );
         CREATE INDEX IF NOT EXISTS idx_finding_runs_run ON finding_runs(run_id);",
    )
    .map_err(sql)?;

    let mut statement = conn
        .prepare("PRAGMA table_info(calibration)")
        .map_err(sql)?;
    let columns: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sql)?
        .collect::<Result<_, _>>()
        .map_err(sql)?;

    let additions = [
        (
            "soft404_size",
            "ALTER TABLE calibration ADD COLUMN soft404_size INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "auth_wall",
            "ALTER TABLE calibration ADD COLUMN auth_wall INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "calibrated_at",
            "ALTER TABLE calibration ADD COLUMN calibrated_at TEXT",
        ),
    ];

    for (name, ddl) in additions {
        if !columns.iter().any(|column| column == name) {
            conn.execute(ddl, []).map_err(sql)?;
        }
    }

    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(sql)?;
    Ok(())
}

fn sql(error: rusqlite::Error) -> StoreError {
    StoreError::Sqlite(error.to_string())
}

async fn with_conn<T, F>(conn: Arc<Mutex<Connection>>, work: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let guard = conn
            .lock()
            .map_err(|_| StoreError::Sqlite("database mutex poisoned".to_string()))?;
        work(&guard)
    })
    .await
    .map_err(|error| StoreError::Join(error.to_string()))?
}

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;
