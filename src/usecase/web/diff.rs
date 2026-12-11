use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::domain::web::finding::{Finding, FindingClass, Severity};

/// Fingerprints the operator has reviewed and accepted. A listed finding is
/// demoted to a note so it stops re-alerting on every rescan, while the report
/// still records that it was observed.
pub const BASELINE_FILE: &str = "baseline.json";

pub fn baseline_path(dir: &Path) -> std::path::PathBuf {
    dir.join(BASELINE_FILE)
}

/// Read the previous snapshot. A missing or unreadable file is an empty
/// snapshot, so the first run reports every finding as NEW.
pub fn load_snapshot(path: &Path) -> Snapshot {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Read a baseline file: a bare array of fingerprint strings, or a full
/// snapshot (so a previous `findings_snapshot.json` can be adopted as-is). A
/// missing file is an empty baseline, not an error.
pub fn baseline_fingerprints(path: &Path) -> Result<Vec<String>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {}", path.display(), error))?;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Baseline {
        Fingerprints(Vec<String>),
        Snapshot(Vec<SnapshotEntry>),
    }

    let parsed: Baseline = serde_json::from_str(&text)
        .map_err(|error| format!("cannot parse {}: {}", path.display(), error))?;
    Ok(match parsed {
        Baseline::Fingerprints(list) => list,
        Baseline::Snapshot(entries) => entries.into_iter().map(|entry| entry.fingerprint).collect(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffStatus {
    New,
    Still,
    Fixed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub fingerprint: String,
    pub title: String,
    pub hostname: String,
    pub severity: Severity,
    pub url: String,
    pub status: DiffStatus,
}

pub type Snapshot = Vec<SnapshotEntry>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub fingerprint: String,
    pub title: String,
    pub hostname: String,
    pub severity: Severity,
    pub url: String,
}

impl SnapshotEntry {
    pub fn from_finding(finding: &Finding) -> Self {
        Self {
            fingerprint: finding.fingerprint.clone(),
            title: finding.title.clone(),
            hostname: finding.hostname.clone(),
            severity: finding.severity,
            url: finding.url.clone(),
        }
    }
}

/// Compare a previous snapshot against the current findings. Order is by
/// severity (worst first) then host, so NEW/FIXED stay grouped and stable.
pub fn diff(previous: &Snapshot, current: &[Finding]) -> Vec<DiffEntry> {
    let previous_ids: std::collections::HashSet<&str> = previous
        .iter()
        .map(|entry| entry.fingerprint.as_str())
        .collect();
    let current_ids: std::collections::HashSet<&str> = current
        .iter()
        .map(|finding| finding.fingerprint.as_str())
        .collect();

    let mut entries = Vec::new();
    for finding in current {
        // Notes (recon context, program-excluded rows) are never diffed as
        // findings; only what actually surfaced belongs in NEW/STILL/FIXED.
        if finding.class() == FindingClass::Note {
            continue;
        }
        entries.push(DiffEntry {
            fingerprint: finding.fingerprint.clone(),
            title: finding.title.clone(),
            hostname: finding.hostname.clone(),
            severity: finding.severity,
            url: finding.url.clone(),
            status: if previous_ids.contains(finding.fingerprint.as_str()) {
                DiffStatus::Still
            } else {
                DiffStatus::New
            },
        });
    }
    for entry in previous {
        if !current_ids.contains(entry.fingerprint.as_str()) {
            entries.push(DiffEntry {
                fingerprint: entry.fingerprint.clone(),
                title: entry.title.clone(),
                hostname: entry.hostname.clone(),
                severity: entry.severity,
                url: entry.url.clone(),
                status: DiffStatus::Fixed,
            });
        }
    }

    entries.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.title.cmp(&b.title))
    });
    entries
}

pub fn snapshot_of(findings: &[Finding]) -> Snapshot {
    let mut snapshot: Snapshot = findings
        .iter()
        .filter(|finding| finding.class() == FindingClass::Finding)
        .map(SnapshotEntry::from_finding)
        .collect();
    snapshot.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    snapshot
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::web::finding::{Confidence, FindingKind};

    fn finding(fingerprint: &str, title: &str) -> Finding {
        Finding {
            engagement_id: "eng".to_string(),
            hostname: "a.example.com".to_string(),
            url: "https://a.example.com/".to_string(),
            kind: FindingKind::Misconfig,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint.to_string(),
            title: title.to_string(),
            detail: serde_json::json!({}),
            validation: None,
            first_seen: "2026-12-08T00:00:00Z".to_string(),
            last_seen: "2026-12-08T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn classifies_new_still_and_fixed() {
        let previous = vec![
            SnapshotEntry::from_finding(&finding("keep", "Keep")),
            SnapshotEntry::from_finding(&finding("gone", "Gone")),
        ];
        let current = vec![finding("keep", "Keep"), finding("fresh", "Fresh")];
        let entries = diff(&previous, &current);

        let status = |fp: &str| {
            entries
                .iter()
                .find(|entry| entry.fingerprint == fp)
                .map(|entry| entry.status)
        };
        assert_eq!(status("fresh"), Some(DiffStatus::New));
        assert_eq!(status("keep"), Some(DiffStatus::Still));
        assert_eq!(status("gone"), Some(DiffStatus::Fixed));
    }

    #[test]
    fn baseline_reads_fingerprints_or_a_snapshot() {
        let dir = std::env::temp_dir().join(format!("creed-baseline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");

        let missing = baseline_path(&dir.join("nope"));
        assert!(
            baseline_fingerprints(&missing)
                .expect("missing ok")
                .is_empty()
        );

        std::fs::write(baseline_path(&dir), "[\"fp1\",\"fp2\"]").expect("write");
        assert_eq!(
            baseline_fingerprints(&baseline_path(&dir)).expect("list"),
            vec!["fp1".to_string(), "fp2".to_string()]
        );

        let snapshot = serde_json::to_string(&vec![
            SnapshotEntry::from_finding(&finding("keep", "Keep")),
            SnapshotEntry::from_finding(&finding("seen", "Seen")),
        ])
        .expect("snapshot json");
        std::fs::write(baseline_path(&dir), snapshot).expect("write snapshot");
        assert_eq!(
            baseline_fingerprints(&baseline_path(&dir)).expect("snapshot"),
            vec!["keep".to_string(), "seen".to_string()]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_run_reports_no_spurious_new() {
        let current = vec![finding("a", "A"), finding("b", "B")];
        let snapshot = snapshot_of(&current);
        let entries = diff(&snapshot, &current);
        assert!(
            entries
                .iter()
                .all(|entry| entry.status == DiffStatus::Still)
        );
    }

    #[test]
    fn notes_are_never_diffed_or_snapshotted() {
        let mut note = finding("note", "Just a note");
        note.demote_out_of_scope("missing-security-header");
        let mut accepted = finding("accepted", "Accepted");
        accepted.demote_out_of_scope("accepted-baseline");

        let snapshot = snapshot_of(&[finding("real", "Real"), note.clone()]);
        assert_eq!(snapshot.len(), 1, "a note must not enter the snapshot");
        assert_eq!(snapshot[0].fingerprint, "real");

        let entries = diff(&Snapshot::new(), &[finding("real", "Real"), note, accepted]);
        assert!(
            entries.iter().all(|entry| entry.fingerprint == "real"),
            "notes must not surface as NEW/STILL/FIXED: {entries:?}"
        );
    }
}
