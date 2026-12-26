use crate::infra::web::store::sqlite::ReportHistory;
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

use crate::domain::web::engagement::Engagement;
use crate::domain::web::finding::{Finding, FindingClass, FindingInstance, Severity};
use crate::domain::web::now_iso;
use crate::domain::web::target::Host;

pub struct RenderedReport {
    pub markdown: String,
    pub json: String,
    pub html: String,
}

pub fn render(
    engagement: &Engagement,
    hosts: &[Host],
    findings: &[Finding],
    instances: &[FindingInstance],
    statuses: &[(String, String)],
    errors: &[String],
) -> RenderedReport {
    render_with_history(
        engagement, hosts, findings, instances, statuses, errors, None,
    )
}

pub fn render_with_history(
    engagement: &Engagement,
    hosts: &[Host],
    findings: &[Finding],
    instances: &[FindingInstance],
    statuses: &[(String, String)],
    errors: &[String],
    history: Option<&ReportHistory>,
) -> RenderedReport {
    let generated_at = now_iso();
    let quality = ReportQuality::inspect(findings, instances);
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut counts = [0usize; 5];
    for finding in &sorted {
        if finding.class() == FindingClass::Note {
            continue;
        }
        counts[severity_index(finding.severity)] += 1;
    }

    let (notes, findings): (Vec<&Finding>, Vec<&Finding>) = sorted
        .into_iter()
        .partition(|finding| finding.class() == FindingClass::Note);

    let mut instance_counts: HashMap<&str, usize> = HashMap::new();
    for instance in instances {
        *instance_counts
            .entry(instance.fingerprint.as_str())
            .or_default() += 1;
    }

    let coverage = host_coverage(engagement, hosts, &findings, statuses);
    let sections = ReportSections {
        history,
        generated_at: &generated_at,
        quality: &quality,
        findings: &findings,
        notes: &notes,
        instance_counts: &instance_counts,
        counts: &counts,
    };
    let markdown = build_markdown(engagement, hosts, sections, &coverage, errors);
    let html = build_html(engagement, hosts, sections, &coverage, errors);
    let mut data = json!({
        "engagement": engagement,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "generated_at": generated_at,
        "report_quality": quality,
        "summary": {
            "hosts": hosts.len(),
            "findings": findings.len(),
            "notes": notes.len(),
            "instances": instances.len(),
            "critical": counts[severity_index(Severity::Critical)],
            "high": counts[severity_index(Severity::High)],
            "medium": counts[severity_index(Severity::Medium)],
            "low": counts[severity_index(Severity::Low)],
            "info": counts[severity_index(Severity::Info)],
        },
        "hosts": hosts,
        "target_statuses": statuses,
        "host_coverage": coverage,
        "summary_basis": "engagement_history",
        "findings": findings,
        "surface_notes": notes,
        "instances": instances,
        "errors": errors,
    });
    if let Some(history) = history {
        data["recorded_history"] = json!(history);
    }
    let json = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());

    RenderedReport {
        markdown,
        json,
        html,
    }
}

pub fn write(dir: &Path, report: &RenderedReport) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    use std::io::Write;
    let mut staged = Vec::with_capacity(3);
    for (name, contents) in [
        ("report.md", &report.markdown),
        ("report.json", &report.json),
        ("report.html", &report.html),
    ] {
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(contents.as_bytes())?;
        file.as_file().sync_all()?;
        staged.push((name, file));
    }
    for (name, file) in staged {
        file.persist(dir.join(name)).map_err(|err| err.error)?;
    }
    Ok(())
}

#[derive(Default, serde::Serialize)]
struct ReportQuality {
    records_without_rationale: usize,
    notes_without_reason: usize,
    records_without_last_seen: usize,
    orphan_instances: usize,
    duplicate_fingerprints: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attribution_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cors_description_conflicts: Vec<String>,
}

impl ReportQuality {
    fn inspect(records: &[Finding], instances: &[FindingInstance]) -> Self {
        let mut result = Self::default();
        let mut fingerprints = std::collections::HashSet::new();
        for record in records {
            if !fingerprints.insert(record.fingerprint.as_str()) {
                result.duplicate_fingerprints += 1;
            }
            if record.last_seen.trim().is_empty() {
                result.records_without_last_seen += 1;
            }
            if record.detail["check"] == "email"
                && let Ok(url) = reqwest::Url::parse(&record.url)
                && let Some(domain) = url.host_str()
                && matches!(
                    domain,
                    "web.id"
                        | "my.id"
                        | "ac.id"
                        | "or.id"
                        | "co.id"
                        | "go.id"
                        | "sch.id"
                        | "net.id"
                        | "biz.id"
                        | "desa.id"
                        | "ponpes.id"
                )
                && record
                    .hostname
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{domain}"))
            {
                result.attribution_warnings.push(record.fingerprint.clone());
            }
            if record.detail["check"] == "cors"
                && record.detail["allow_origin"] == "*"
                && record
                    .validation
                    .as_ref()
                    .is_some_and(|v| v.detail.contains("probe origin reflected"))
            {
                result
                    .cors_description_conflicts
                    .push(record.fingerprint.clone());
            }
            let has_text = |path: &str| {
                record
                    .detail
                    .pointer(path)
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
            };
            let reason = has_text("/note_reason") || has_text("/out_of_scope");
            if record.class() == FindingClass::Note && !reason {
                result.notes_without_reason += 1;
            }
            if !reason
                && !has_text("/evidence/why")
                && record
                    .validation
                    .as_ref()
                    .is_none_or(|v| v.detail.trim().is_empty())
            {
                result.records_without_rationale += 1;
            }
        }
        result.orphan_instances = instances
            .iter()
            .filter(|i| !fingerprints.contains(i.fingerprint.as_str()))
            .count();
        result
    }

    fn summary(&self) -> String {
        let mut text = format!(
            "Report data gaps — {} records without validation detail or rationale, {} notes without a classification reason, {} records without a last observation time, {} unmatched instances and {} repeated fingerprints.",
            self.records_without_rationale,
            self.notes_without_reason,
            self.records_without_last_seen,
            self.orphan_instances,
            self.duplicate_fingerprints
        );
        if !self.attribution_warnings.is_empty() {
            text.push_str(&format!(" Check domain attribution for {} email records referring to a shared Indonesian suffix.", self.attribution_warnings.len()));
        }
        if !self.cors_description_conflicts.is_empty() {
            text.push_str(&format!(
                " Wildcard values conflict with reflection descriptions in {} CORS records.",
                self.cors_description_conflicts.len()
            ));
        }
        text
    }
}

#[derive(Clone, Copy)]
struct ReportSections<'a> {
    history: Option<&'a ReportHistory>,
    generated_at: &'a str,
    quality: &'a ReportQuality,
    findings: &'a [&'a Finding],
    notes: &'a [&'a Finding],
    instance_counts: &'a HashMap<&'a str, usize>,
    counts: &'a [usize; 5],
}

fn render_history(out: &mut String, history: &ReportHistory, html: bool) {
    let scope = if history.scope_matches_database {
        "matches"
    } else {
        "differs from"
    };
    let linked = history.runs.iter().any(|run| run.linked_findings.is_some());
    let relation = if linked {
        "Findings recorded in a run are linked to it by run ID."
    } else {
        "Individual findings have no stored run ID in this older database."
    };
    let notice = format!(
        "The configured scope {scope} the stored scope. HTTP records missing a URL link — {}. A dash means the value was not recorded. Fetched counts pages. Requests count HTTP transactions. {relation}",
        history.missing_url_links
    );
    let headings = [
        "Run", "Started", "Finished", "Findings", "Notes", "Fetched", "Requests", "Linked",
    ];
    if html {
        out.push_str(&format!("<h2>Recorded runs</h2><p>{notice}</p><table><thead><tr><th>{}</th></tr></thead><tbody>\n", headings.join("</th><th>")));
    } else {
        out.push_str(&format!(
            "## Recorded runs\n\n{notice}\n\n| {} |\n|---|---|---|---|---|---|---|---|\n",
            headings.join(" | ")
        ));
    }
    let count = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |n| n.to_string());
    for run in &history.runs {
        let cells = [
            run.id.to_string(),
            run.started_at.clone(),
            run.finished_at.clone().unwrap_or_else(|| "-".into()),
            count(run.findings),
            count(run.notes),
            count(run.fetched),
            count(run.requests),
            count(run.linked_findings),
        ];
        if html {
            out.push_str(&format!(
                "<tr><td>{}</td></tr>\n",
                cells.map(|s| html_escape(&s)).join("</td><td>")
            ));
        } else {
            out.push_str(&format!(
                "| {} |\n",
                cells.map(|s| escape_markdown(&html_escape(&s))).join(" | ")
            ));
        }
    }
    out.push_str(if html { "</tbody></table>\n" } else { "\n" });
}

fn build_markdown(
    engagement: &Engagement,
    hosts: &[Host],
    sections: ReportSections<'_>,
    coverage: &[HostCoverage<'_>],
    errors: &[String],
) -> String {
    let ReportSections {
        history,
        generated_at,
        quality,
        findings,
        notes,
        instance_counts,
        counts,
    } = sections;
    let mut out = String::new();
    out.push_str(&format!("# Creed Web Report — {}\n\n", engagement.client));
    out.push_str(&format!("- Engagement: `{}`\n", engagement.id));
    out.push_str(&format!("- Profile: `{}`\n", engagement.profile.as_str()));
    out.push_str(&format!("- Creed: `{}`\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!(
        "- Scope: `{}`\n",
        serde_json::to_string(&engagement.scope).unwrap_or_else(|_| "{}".to_string())
    ));
    out.push_str(&format!("- Generated: `{generated_at}`\n\n"));

    out.push_str("## Summary\n\n");
    out.push_str("| Severity | Count |\n|---|---|\n");
    out.push_str(&format!(
        "| Critical | {} |\n| High | {} |\n| Medium | {} |\n| Low | {} |\n| Info | {} |\n\n",
        counts[severity_index(Severity::Critical)],
        counts[severity_index(Severity::High)],
        counts[severity_index(Severity::Medium)],
        counts[severity_index(Severity::Low)],
        counts[severity_index(Severity::Info)],
    ));
    out.push_str(&format!("Hosts scanned: {}\n\n", hosts.len()));

    out.push_str(&format!("{}\n\n", quality.summary()));
    out.push_str(HISTORY_NOTICE);
    out.push_str("\n\n");
    if let Some(history) = history {
        render_history(&mut out, history, false);
    }
    if !coverage.is_empty() {
        out.push_str("## Host Status\n\n");
        out.push_str(COVERAGE_NOTICE);
        out.push_str("\n\n| Host | Coverage | Findings | Current scope |\n|---|---|---|---|\n");
        for row in coverage {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_markdown(row.host),
                row.coverage,
                row.findings,
                row.scope_label()
            ));
        }
        out.push('\n');
    }

    if !hosts.is_empty() {
        out.push_str("## Assets\n\n");
        out.push_str("| Host | IP | Scheme | WAF |\n|---|---|---|---|\n");
        for host in hosts {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                escape_markdown(&host.hostname),
                escape_markdown(host.ip.as_deref().unwrap_or("-")),
                host.scheme.as_str(),
                escape_markdown(host.waf.as_deref().unwrap_or("-")),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if findings.is_empty() {
        out.push_str("No findings.\n\n");
    } else {
        out.push_str(
            "| Severity | Confidence | Type | Title | Host | URL | Instances | Validation | Detail | Last seen |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|---|---|---|\n");
        for finding in findings {
            let credential_type = finding
                .detail
                .get("credential_type")
                .and_then(|value| value.as_str())
                .unwrap_or(finding.kind.as_str());
            let detail = finding
                .detail
                .get("value_masked")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let validation = finding
                .validation
                .as_ref()
                .map(|result| format!("{:?}/{:?}", result.method, result.outcome))
                .unwrap_or_else(|| "none".to_string());
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                finding.severity.as_str(),
                finding.confidence.as_str(),
                escape_markdown(credential_type),
                escape_markdown(&finding.title),
                escape_markdown(&finding.hostname),
                escape_markdown(&finding.url),
                instance_counts
                    .get(finding.fingerprint.as_str())
                    .copied()
                    .unwrap_or(1),
                escape_markdown(&validation),
                escape_markdown(detail),
                escape_markdown(&finding.last_seen),
            ));
        }
        out.push('\n');
    }

    if !notes.is_empty() {
        let (excluded, surface): (Vec<&&Finding>, Vec<&&Finding>) = notes
            .iter()
            .partition(|finding| finding.detail.get("out_of_scope").is_some());
        if !surface.is_empty() {
            out.push_str("## Surface Notes\n\n");
            out.push_str("Recon and context, not vulnerabilities. Listed so the reader sees what was observed; none of these is an exposure on its own.\n\n");
            out.push_str("| Severity | Type | Note | Host | URL |\n|---|---|---|---|---|\n");
            for finding in &surface {
                out.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    finding.severity.as_str(),
                    escape_markdown(finding.kind.as_str()),
                    escape_markdown(&finding.title),
                    escape_markdown(&finding.hostname),
                    escape_markdown(&finding.url),
                ));
            }
            out.push('\n');
        }
        if !excluded.is_empty() {
            out.push_str("## Excluded by Program Policy\n\n");
            out.push_str("Observed but excluded by the program's rules (do not submit):\n\n");
            out.push_str("| Reason | Severity | Note | Host |\n|---|---|---|---|\n");
            for finding in &excluded {
                let reason = finding
                    .detail
                    .get("out_of_scope")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    escape_markdown(reason),
                    finding.severity.as_str(),
                    escape_markdown(&finding.title),
                    escape_markdown(&finding.hostname),
                ));
            }
            out.push('\n');
        }
    }

    out.push_str(&exploit_section(findings));

    if !errors.is_empty() {
        out.push_str("## Errors\n\n");
        for error in errors {
            out.push_str(&format!("- {}\n", escape_markdown(error)));
        }
    }

    out
}

const HISTORY_NOTICE: &str = "Counts include saved findings from earlier runs and hosts outside the current scope. Check Last seen before treating a finding as current.";
const COVERAGE_NOTICE: &str = "Completed means the run finished. Partial means coverage was incomplete. Unknown means no recognized status was recorded. Finding counts are independent of coverage.";

#[derive(serde::Serialize)]
struct HostCoverage<'a> {
    host: &'a str,
    coverage: &'static str,
    findings: usize,
    in_scope: bool,
}

impl HostCoverage<'_> {
    fn scope_label(&self) -> &'static str {
        if self.in_scope { "included" } else { "outside" }
    }
}

fn host_coverage<'a>(
    engagement: &Engagement,
    hosts: &'a [Host],
    findings: &[&Finding],
    statuses: &'a [(String, String)],
) -> Vec<HostCoverage<'a>> {
    let mut counts = HashMap::new();
    for finding in findings {
        *counts.entry(finding.hostname.as_str()).or_default() += 1;
    }
    let status_of: HashMap<_, _> = statuses
        .iter()
        .map(|(host, status)| (host.as_str(), status.as_str()))
        .collect();
    let mut seen = std::collections::HashSet::new();
    hosts
        .iter()
        .map(|h| h.hostname.as_str())
        .chain(statuses.iter().map(|(host, _)| host.as_str()))
        .filter(|host| seen.insert(*host))
        .map(|host| HostCoverage {
            host,
            coverage: coverage_label(status_of.get(host).copied()),
            findings: counts.get(host).copied().unwrap_or(0),
            in_scope: engagement.scope.permits(host),
        })
        .collect()
}

fn coverage_label(status: Option<&str>) -> &'static str {
    match status {
        Some("done") => "completed",
        Some("partial") => "partial",
        Some("blocked") => "blocked",
        Some("auth_wall") => "needs-auth",
        Some("throttled") => "throttled",
        Some("failed") => "error",
        Some("spa") => "untestable",
        Some("wildcard" | "parked") => "skipped",
        _ => "unknown",
    }
}

fn exploit_section(findings: &[&Finding]) -> String {
    let with_exploit: Vec<&&Finding> = findings
        .iter()
        .filter(|finding| finding.detail.get("exploit").is_some())
        .collect();
    if with_exploit.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    out.push_str("## Exploit / Reproduce\n\n");
    out.push_str("Each recipe is re-checkable with `creed web verify`.\n\n");
    for finding in with_exploit {
        let exploit = &finding.detail["exploit"];
        out.push_str(&format!(
            "### {} — {}\n\n",
            escape_markdown(&finding.title),
            escape_markdown(&finding.hostname)
        ));
        out.push_str(&format!("- URL: `{}`\n", finding.url));
        if let Some(impact) = exploit.get("impact").and_then(|value| value.as_str()) {
            out.push_str(&format!("- Impact: {}\n", escape_markdown(impact)));
        }
        if let Some(proof) = exploit.get("proof") {
            out.push_str(&format!("- Proof (re-run by `web verify`): `{}`\n", proof));
        }
        if let Some(curl) = exploit.get("curl").and_then(|value| value.as_str()) {
            out.push_str(&format!("- Reproduce: `{curl}`\n"));
        }
        if let Some(steps) = exploit.get("steps").and_then(|value| value.as_array()) {
            out.push_str("- Steps:\n");
            for (index, step) in steps.iter().enumerate() {
                if let Some(step) = step.as_str() {
                    out.push_str(&format!("  {}. {}\n", index + 1, escape_markdown(step)));
                }
            }
        }
        if let Some(poc) = exploit.get("poc").and_then(|value| value.as_str()) {
            out.push_str("- PoC:\n\n```html\n");
            out.push_str(poc);
            out.push_str("\n```\n");
        }
        out.push('\n');
    }
    out
}

fn escape_markdown(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_css(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// Self-contained HTML report (no external assets), so it opens and shares as a
/// single file. It renders the same partition as the Markdown: real findings
/// separate from program-excluded and surface notes.
fn build_html(
    engagement: &Engagement,
    hosts: &[Host],
    sections: ReportSections<'_>,
    coverage: &[HostCoverage<'_>],
    errors: &[String],
) -> String {
    let ReportSections {
        history,
        generated_at,
        quality,
        findings,
        notes,
        instance_counts,
        counts,
    } = sections;

    let mut out = String::new();
    out.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(&format!(
        "<title>Creed Web Report — {}</title>\n",
        html_escape(&engagement.client)
    ));
    out.push_str(
        "<style>\n\
:root{--bg:#0f1117;--panel:#171a23;--line:#262b38;--fg:#e6e8ee;--muted:#8b93a7;\n\
--critical:#ff4d6d;--high:#ff7a45;--medium:#ffb020;--low:#3ea6ff;--info:#7a8699}\n\
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);\n\
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}\n\
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}\n\
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 12px;\n\
text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}\n\
.meta{color:var(--muted);font-size:12px;margin-bottom:20px}\n\
.badges{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0 8px}\n\
.badge{border:1px solid var(--line);border-radius:8px;padding:8px 12px;background:var(--panel)}\n\
.badge b{display:block;font-size:20px}.badge span{color:var(--muted);font-size:11px;\n\
text-transform:uppercase;letter-spacing:.06em}\n\
table{width:100%;border-collapse:collapse;background:var(--panel);border-radius:10px;\n\
overflow:hidden;margin:8px 0}\n\
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);\n\
vertical-align:top;font-size:13px}th{color:var(--muted);font-weight:600;font-size:11px;\n\
text-transform:uppercase;letter-spacing:.05em}\n\
tr:last-child td{border-bottom:none}code{background:#0b0d13;padding:1px 5px;\n\
border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;\n\
word-break:break-all}\n\
.sev{display:inline-block;border-radius:6px;padding:1px 8px;font-size:11px;font-weight:700;\n\
text-transform:uppercase;color:#0b0d13}\n\
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}\n\
.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}\n\
.sev.info{background:var(--info)}\n\
details{margin-top:6px}summary{cursor:pointer;color:var(--muted);font-size:12px}\n\
pre{background:#0b0d13;padding:10px;border-radius:8px;overflow:auto;font-size:12px}\n\
.empty{color:var(--muted)}\n\
</style></head><body><main>\n",
    );

    out.push_str(&format!(
        "<h1>Creed Web Report — {}</h1>\n<div class=\"meta\">engagement <code>{}</code> &middot; \
profile <code>{}</code> &middot; creed <code>{}</code> &middot; generated <code>{}</code> &middot; \
scope <code>{}</code></div>\n",
        html_escape(&engagement.client),
        html_escape(&engagement.id),
        engagement.profile.as_str(),
        env!("CARGO_PKG_VERSION"),
        generated_at,
        html_escape(&serde_json::to_string(&engagement.scope).unwrap_or_else(|_| "{}".to_string())),
    ));

    out.push_str("<h2>Summary</h2>\n<div class=\"badges\">\n");
    for (label, index) in [
        ("Critical", severity_index(Severity::Critical)),
        ("High", severity_index(Severity::High)),
        ("Medium", severity_index(Severity::Medium)),
        ("Low", severity_index(Severity::Low)),
        ("Info", severity_index(Severity::Info)),
    ] {
        out.push_str(&format!(
            "<div class=\"badge\"><b>{}</b><span>{}</span></div>\n",
            counts[index], label
        ));
    }
    out.push_str(&format!(
        "<div class=\"badge\"><b>{}</b><span>Hosts</span></div>\n</div>\n",
        hosts.len()
    ));

    out.push_str(&format!("<p>{}</p>", quality.summary()));
    out.push_str(&format!("<p>{HISTORY_NOTICE}</p>"));
    if let Some(history) = history {
        render_history(&mut out, history, true);
    }
    out.push_str("<h2>Host Coverage</h2>\n");
    if coverage.is_empty() {
        out.push_str("<p class=\"empty\">No hosts recorded.</p>\n");
    } else {
        out.push_str(&format!("<p>{COVERAGE_NOTICE}</p>"));
        out.push_str("<table><thead><tr><th>Host</th><th>Coverage</th><th>Findings</th><th>Current scope</th></tr></thead><tbody>\n");
        for row in coverage {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                html_escape(row.host),
                row.coverage,
                row.findings,
                row.scope_label()
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Findings</h2>\n");
    if findings.is_empty() {
        out.push_str("<p class=\"empty\">No findings.</p>\n");
    } else {
        out.push_str(
            "<table><thead><tr><th>Sev</th><th>Title</th><th>Host</th><th>URL</th>\
<th>Conf</th><th>Inst</th><th>Last seen</th></tr></thead><tbody>\n",
        );
        for finding in findings {
            out.push_str(&format!(
                "<tr><td><span class=\"sev {}\">{}</span></td><td>{}{}</td><td>{}</td>\
<td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                severity_css(finding.severity),
                finding.severity.as_str(),
                html_escape(&finding.title),
                html_exploit(finding),
                html_escape(&finding.hostname),
                html_escape(&finding.url),
                finding.confidence.as_str(),
                instance_counts
                    .get(finding.fingerprint.as_str())
                    .copied()
                    .unwrap_or(1),
                html_escape(&finding.last_seen),
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    if !notes.is_empty() {
        let (excluded, surface): (Vec<&&Finding>, Vec<&&Finding>) = notes
            .iter()
            .partition(|finding| finding.detail.get("out_of_scope").is_some());
        if !surface.is_empty() {
            out.push_str("<h2>Surface Notes</h2>\n");
            out.push_str("<p class=\"meta\">Recon and context, not vulnerabilities.</p>\n");
            out.push_str("<table><thead><tr><th>Sev</th><th>Type</th><th>Note</th><th>Host</th><th>URL</th></tr></thead><tbody>\n");
            for finding in &surface {
                out.push_str(&format!(
                    "<tr><td><span class=\"sev {}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td>\
<td><code>{}</code></td></tr>\n",
                    severity_css(finding.severity),
                    finding.severity.as_str(),
                    html_escape(finding.kind.as_str()),
                    html_escape(&finding.title),
                    html_escape(&finding.hostname),
                    html_escape(&finding.url),
                ));
            }
            out.push_str("</tbody></table>\n");
        }
        if !excluded.is_empty() {
            out.push_str("<h2>Excluded by Program Policy</h2>\n");
            out.push_str("<p class=\"meta\">Observed but excluded by the program's rules (do not submit).</p>\n");
            out.push_str("<table><thead><tr><th>Reason</th><th>Sev</th><th>Note</th><th>Host</th></tr></thead><tbody>\n");
            for finding in &excluded {
                let reason = finding
                    .detail
                    .get("out_of_scope")
                    .and_then(|value| value.as_str())
                    .unwrap_or("");
                out.push_str(&format!(
                    "<tr><td>{}</td><td><span class=\"sev {}\">{}</span></td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(reason),
                    severity_css(finding.severity),
                    finding.severity.as_str(),
                    html_escape(&finding.title),
                    html_escape(&finding.hostname),
                ));
            }
            out.push_str("</tbody></table>\n");
        }
    }

    if !errors.is_empty() {
        out.push_str("<h2>Errors</h2>\n<ul>\n");
        for error in errors {
            out.push_str(&format!("<li>{}</li>\n", html_escape(error)));
        }
        out.push_str("</ul>\n");
    }

    out.push_str("</main></body></html>\n");
    out
}

/// Collapsible PoC under a finding row, when an exploit recipe was recorded.
fn html_exploit(finding: &Finding) -> String {
    let Some(exploit) = finding.detail.get("exploit") else {
        return String::new();
    };
    let mut out = String::from("<details><summary>reproduce</summary>");
    if let Some(impact) = exploit.get("impact").and_then(|value| value.as_str()) {
        out.push_str(&format!("<p>{}</p>", html_escape(impact)));
    }
    if let Some(curl) = exploit.get("curl").and_then(|value| value.as_str()) {
        out.push_str(&format!("<pre>{}</pre>", html_escape(curl)));
    }
    if let Some(steps) = exploit.get("steps").and_then(|value| value.as_array()) {
        out.push_str("<ol>");
        for step in steps.iter().filter_map(|step| step.as_str()) {
            out.push_str(&format!("<li>{}</li>", html_escape(step)));
        }
        out.push_str("</ol>");
    }
    out.push_str("</details>");
    out
}

fn severity_index(severity: Severity) -> usize {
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
    use crate::domain::web::engagement::Profile;
    use crate::domain::web::finding::{Confidence, FindingKind, fingerprint};
    use crate::domain::web::scope::Scope;
    use crate::domain::web::validation::{ValidationMethod, ValidationOutcome, ValidationResult};

    fn engineering_fixture() -> (Engagement, Vec<Host>, Vec<Finding>, Vec<FindingInstance>) {
        let engagement = Engagement {
            id: "eng-1".to_string(),
            client: "example".to_string(),
            profile: Profile::Client,
            scope: Scope::from_domain("example.com"),
        };
        let hosts = vec![Host {
            hostname: "www.example.com".to_string(),
            ip: Some("203.0.113.10".to_string()),
            cname: None,
            waf: None,
            scheme: crate::domain::web::target::Scheme::Https,
        }];
        let findings = vec![Finding {
            engagement_id: engagement.id.clone(),
            hostname: "www.example.com".to_string(),
            url: "https://www.example.com/".to_string(),
            kind: FindingKind::Secret,
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            fingerprint: fingerprint(&["secret", "OpenAI Key", "value"]),
            title: "OpenAI Key exposed in response body".to_string(),
            detail: serde_json::json!({
                "credential_type": "OpenAI Key",
                "value_masked": "sk-a...zzzz"
            }),
            validation: Some(ValidationResult {
                method: ValidationMethod::LiveApi,
                outcome: ValidationOutcome::Confirmed,
                detail: "200 OK".to_string(),
            }),
            first_seen: "2026-12-08T00:00:00Z".to_string(),
            last_seen: "2026-12-08T00:00:00Z".to_string(),
        }];
        let instances = vec![
            FindingInstance {
                fingerprint: findings[0].fingerprint.clone(),
                url: "https://www.example.com/".to_string(),
                last_seen: "2026-12-08T00:00:00Z".to_string(),
            },
            FindingInstance {
                fingerprint: findings[0].fingerprint.clone(),
                url: "https://www.example.com/app.js".to_string(),
                last_seen: "2026-12-08T00:00:00Z".to_string(),
            },
        ];
        (engagement, hosts, findings, instances)
    }

    #[test]
    fn markdown_lists_findings_without_raw_secret() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let errors = vec!["www.example.com: timeout".to_string()];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &errors);
        assert!(report.markdown.contains("Creed Web Report — example"));
        assert!(report.markdown.contains("## Assets"));
        assert!(report.markdown.contains("www.example.com"));
        assert!(report.markdown.contains("OpenAI Key"));
        assert!(report.markdown.contains("sk-a...zzzz"));
        assert!(report.markdown.contains("## Errors"));
        assert!(report.markdown.contains("| 2 |"));
        assert!(!report.markdown.contains("sk-live-real-secret"));
    }

    #[test]
    fn policy_excluded_notes_get_their_own_section() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let mut excluded = findings[0].clone();
        excluded.title = "Cookie 'sid' missing HttpOnly flag".to_string();
        excluded.fingerprint = fingerprint(&["cookie", "excluded"]);
        excluded.detail = serde_json::json!({
            "check": "cookie",
            "class": "note",
            "out_of_scope": "Cookie flag hygiene",
        });
        let findings = vec![findings[0].clone(), excluded];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);

        assert!(report.markdown.contains("## Excluded by Program Policy"));
        assert!(report.markdown.contains("Cookie flag hygiene"));
        assert!(!report.markdown.contains("## Surface Notes"));
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["findings"], 1);
        assert_eq!(parsed["summary"]["notes"], 1);
    }

    #[test]
    fn notes_are_listed_apart_from_findings() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let mut note = findings[0].clone();
        note.title = "Interesting path: /x".to_string();
        note.fingerprint = fingerprint(&["deep", "note"]);
        note.detail = serde_json::json!({"check": "deep", "class": "note"});
        let findings = vec![findings[0].clone(), note];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);

        assert!(report.markdown.contains("## Surface Notes"));
        let (before, after) = report
            .markdown
            .split_once("## Surface Notes")
            .expect("notes section");
        assert!(before.contains("OpenAI Key"), "finding stays in Findings");
        assert!(
            !before.contains("Interesting path: /x"),
            "a note never sits in the Findings block"
        );
        assert!(
            after.contains("Interesting path: /x"),
            "note renders on its own"
        );

        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["notes"], 1);
        assert_eq!(parsed["summary"]["high"], 1, "notes do not inflate counts");
    }

    #[test]
    fn json_is_valid_and_contains_summary() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["summary"]["high"], 1);
        assert_eq!(parsed["summary"]["instances"], 2);
        assert_eq!(parsed["engagement"]["client"], "example");
    }

    #[test]
    fn exploit_section_renders_only_when_a_recipe_exists() {
        let (engagement, hosts, mut findings, instances) = engineering_fixture();
        let without = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        assert!(!without.markdown.contains("## Exploit / Reproduce"));

        findings[0].detail["exploit"] = serde_json::json!({
            "impact": "any site reads the response",
            "proof": {"kind": "cors_reflected"},
            "curl": "curl -H 'Origin: https://evil.example' -D- https://x/",
            "steps": ["host the PoC", "victim visits it"],
            "poc": "<script>fetch('https://x/')</script>"
        });
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        assert!(report.markdown.contains("## Exploit / Reproduce"));
        assert!(report.markdown.contains("any site reads the response"));
        assert!(report.markdown.contains("cors_reflected"));
        assert!(report.markdown.contains("curl -H 'Origin"));
        assert!(report.markdown.contains("<script>fetch"));
    }

    /// A host the scan could not actually test must never read as `clean`; the
    /// wall/throttle statuses map to their own labels, not to a finding count.
    #[test]
    fn coverage_labels_never_call_an_untested_host_clean() {
        assert_eq!(coverage_label(Some("done")), "completed");
        assert_eq!(coverage_label(Some("partial")), "partial");
        assert_eq!(coverage_label(Some("blocked")), "blocked");
        assert_eq!(coverage_label(Some("auth_wall")), "needs-auth");
        assert_eq!(coverage_label(Some("throttled")), "throttled");
        assert_eq!(coverage_label(Some("spa")), "untestable");
        assert_eq!(coverage_label(Some("failed")), "error");
    }

    /// Strip the wall-clock timestamp so a rendered report is byte-stable across
    /// runs; everything else in the report is deterministic.
    fn normalize_markdown(markdown: &str) -> String {
        markdown
            .lines()
            .filter(|line| !line.starts_with("- Generated:"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn normalize_json(json: &str) -> String {
        let mut value: serde_json::Value = serde_json::from_str(json).expect("json");
        value["generated_at"] = serde_json::json!("SNAPSHOT");
        serde_json::to_string_pretty(&value).expect("json")
    }

    #[test]
    fn host_status_reports_blocked_hosts_as_not_clean() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let blocked = hosts[0].hostname.clone();
        let statuses = vec![
            (blocked.clone(), "blocked".to_string()),
            ("api.example.com".to_string(), "done".to_string()),
        ];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        assert!(report.markdown.contains("## Host Status"));
        let blocked_row = report
            .markdown
            .lines()
            .find(|line| line.contains(&blocked))
            .expect("blocked row");
        assert!(blocked_row.contains("blocked"), "row: {blocked_row}");
        let completed_row = report
            .markdown
            .lines()
            .find(|line| line.contains("api.example.com"))
            .expect("completed row");
        assert!(completed_row.contains("completed"), "row: {completed_row}");
        let parsed: serde_json::Value = serde_json::from_str(&report.json).expect("json");
        assert_eq!(parsed["target_statuses"][0][0], blocked);
    }

    #[test]
    fn spa_host_is_labelled_untestable_not_clean() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let statuses = vec![("shell.example.test".to_string(), "spa".to_string())];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        let row = report
            .markdown
            .lines()
            .find(|line| line.contains("shell.example.test"))
            .expect("spa row");
        assert!(row.contains("untestable"), "row: {row}");
        assert!(
            !row.contains("clean"),
            "a catch-all shell is not clean: {row}"
        );

        let statuses = vec![(hosts[0].hostname.clone(), "spa".to_string())];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        let row = report
            .markdown
            .lines()
            .find(|line| line.contains(&hosts[0].hostname))
            .expect("spa-with-findings row");
        assert!(row.contains("untestable"), "row: {row}");
    }

    #[test]
    fn history_preserves_findings_without_expanding_scope() {
        let (mut engagement, hosts, findings, instances) = engineering_fixture();
        engagement.scope = Scope::from_domain("other.test");
        let statuses = vec![(hosts[0].hostname.clone(), "done".to_string())];
        let report = render(&engagement, &hosts, &findings, &instances, &statuses, &[]);
        assert!(
            report
                .markdown
                .contains("| www.example.com | completed | 1 | outside |")
        );
        assert!(
            report
                .html
                .contains("<td>completed</td><td>1</td><td>outside</td>")
        );
        let json: serde_json::Value = serde_json::from_str(&report.json).unwrap();
        assert_eq!(json["host_coverage"][0]["in_scope"], false);
        assert_eq!(json["summary"]["high"], 1);
        assert!(report.html.contains(&findings[0].last_seen));
        assert!(report.markdown.contains(&findings[0].last_seen));
    }

    #[cfg(unix)]
    #[test]
    fn report_replaces_symlink_without_writing_through_it() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        std::fs::write(&original, "keep").unwrap();
        symlink(&original, dir.path().join("report.md")).unwrap();
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let report = render(&engagement, &hosts, &findings, &instances, &[], &[]);
        write(dir.path(), &report).unwrap();
        assert_eq!(std::fs::read_to_string(original).unwrap(), "keep");
        for name in ["report.md", "report.html", "report.json"] {
            let meta = dir.path().join(name).symlink_metadata().unwrap();
            assert!(meta.is_file());
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn report_quality_preserves_incomplete_history() {
        let (engagement, hosts, mut records, mut instances) = engineering_fixture();
        records[0].last_seen.clear();
        records.push(records[0].clone());
        records[1].detail = json!({"class":"note","note_reason":" "});
        instances[0].fingerprint = "unmatched".into();
        let report = render(&engagement, &hosts, &records, &instances, &[], &[]);
        let data: serde_json::Value = serde_json::from_str(&report.json).unwrap();
        let generated = data["generated_at"].as_str().unwrap();
        for text in [&report.markdown, &report.html] {
            assert!(text.contains(generated));
            assert!(text.contains("Report data gaps"));
        }
        assert_eq!(
            data["report_quality"],
            json!({
                "records_without_rationale":0, "notes_without_reason":1,
                "records_without_last_seen":2, "orphan_instances":1, "duplicate_fingerprints":1
            })
        );
        assert_eq!(data["summary"]["findings"], 1);
        assert_eq!(data["summary"]["notes"], 1);
        assert_eq!(data["instances"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn inconsistent_metadata_is_flagged_without_rewriting_history() {
        let (_, _, mut rows, _) = engineering_fixture();
        rows[0].hostname = "example.web.id".into();
        rows[0].detail = json!({"check":"email"});
        rows[0].url = "https://web.id/".into();
        assert_eq!(
            ReportQuality::inspect(&rows, &[])
                .attribution_warnings
                .len(),
            1
        );
        rows[0].url = "https://example.web.id/".into();
        assert!(
            ReportQuality::inspect(&rows, &[])
                .attribution_warnings
                .is_empty()
        );
        rows[0].detail = json!({"check":"cors","allow_origin":"*"});
        rows[0].validation.as_mut().unwrap().detail =
            "probe origin reflected in CORS response".into();
        assert_eq!(
            ReportQuality::inspect(&rows, &[])
                .cors_description_conflicts
                .len(),
            1
        );
        rows[0].validation.as_mut().unwrap().detail = "wildcard".into();
        assert!(
            ReportQuality::inspect(&rows, &[])
                .cors_description_conflicts
                .is_empty()
        );
    }

    #[test]
    fn missing_rationale_benchmark() {
        let (engagement, hosts, records, _) = engineering_fixture();
        let cases = [
            (json!({}), None, true),
            (json!({"evidence":{"why":null}}), Some(" "), true),
            (json!({"class":"note","note_reason":" "}), None, true),
            (json!({"evidence":{"why":42}}), None, true),
            (json!({"evidence":{"why":"observed"}}), None, false),
            (
                json!({"class":"note","note_reason":"archived"}),
                None,
                false,
            ),
            (
                json!({"class":"note","out_of_scope":"accepted"}),
                None,
                false,
            ),
            (json!({}), Some("observed"), false),
        ];
        let (mut tp, mut fp, mut missed, mut tn) = (0, 0, 0, 0);
        for (detail, validation, expected) in cases {
            let mut row = records[0].clone();
            row.detail = detail;
            row.validation =
                validation.map(|text| ValidationResult::unverified(ValidationMethod::None, text));
            let report = render(&engagement, &hosts, &[row], &[], &[], &[]);
            let data: serde_json::Value = serde_json::from_str(&report.json).unwrap();
            let flagged = data["report_quality"]["records_without_rationale"]
                .as_u64()
                .unwrap()
                == 1;
            match (expected, flagged) {
                (true, true) => tp += 1,
                (true, false) => missed += 1,
                (false, true) => fp += 1,
                (false, false) => tn += 1,
            }
        }
        assert_eq!((tp, fp, missed, tn), (4, 0, 0, 4));
    }

    /// Golden snapshot: the exact Markdown/JSON the fixture must produce. Run
    /// with `CREED_UPDATE_SNAPSHOT=1` to regenerate after an intentional report
    /// format change, then review the diff before committing.
    #[test]
    fn report_matches_golden_snapshot() {
        let (engagement, hosts, findings, instances) = engineering_fixture();
        let errors = vec!["www.example.com: timeout".to_string()];
        let report = render(&engagement, &hosts, &findings, &instances, &[], &errors);

        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/infra/web/report/snapshots");
        let update = std::env::var("CREED_UPDATE_SNAPSHOT").is_ok();

        for (name, actual) in [
            ("report.md", normalize_markdown(&report.markdown)),
            ("report.json", normalize_json(&report.json)),
        ] {
            let path = base.join(name);
            if update {
                std::fs::create_dir_all(&base).expect("mkdir snapshots");
                std::fs::write(&path, &actual).expect("write snapshot");
            }
            let expected = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("missing snapshot {}: {}", path.display(), error));
            let expected = if name.ends_with(".md") {
                normalize_markdown(&expected)
            } else {
                expected
            };
            assert_eq!(actual, expected, "golden mismatch in {}", name);
        }
    }
}
