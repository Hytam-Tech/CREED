CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  client TEXT NOT NULL,
  scope_json TEXT NOT NULL,
  profile TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  ip TEXT,
  cname TEXT,
  waf TEXT,
  auth_wall INTEGER NOT NULL DEFAULT 0,
  scheme TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(engagement_id, hostname)
);

CREATE TABLE IF NOT EXISTS urls (
  id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  status INTEGER,
  content_type TEXT,
  body_hash TEXT,
  etag TEXT,
  last_modified TEXT,
  fetched_at TEXT NOT NULL,
  UNIQUE(host_id, path)
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  host_id INTEGER,
  url_id INTEGER,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  title TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  validation_json TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(engagement_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  stats_json TEXT
);

CREATE TABLE IF NOT EXISTS calibration (
  host_id INTEGER PRIMARY KEY,
  soft404_hash TEXT,
  soft404_status INTEGER,
  soft404_size INTEGER NOT NULL DEFAULT 0,
  waf TEXT,
  auth_wall INTEGER NOT NULL DEFAULT 0,
  calibrated_at TEXT,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS seen_targets (
  engagement_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_attempt TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  PRIMARY KEY (engagement_id, hostname)
);

CREATE TABLE IF NOT EXISTS finding_instances (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL,
  url TEXT NOT NULL,
  detail_json TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE(finding_id, url)
);

CREATE TABLE IF NOT EXISTS finding_runs (
  finding_id INTEGER NOT NULL,
  run_id INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (finding_id, run_id)
);

CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id);
CREATE INDEX IF NOT EXISTS idx_urls_host ON urls(host_id);
CREATE INDEX IF NOT EXISTS idx_hosts_engagement ON hosts(engagement_id);
CREATE INDEX IF NOT EXISTS idx_finding_runs_run ON finding_runs(run_id);