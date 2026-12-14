use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::Serialize;

use crate::baseline::{self, BaselineFile};
use crate::compare::{
    ComparisonReport, ComparisonSummary, DetectedChange, ExpectationStatus, PlannedNotObserved,
};
use crate::error::{TamperTraceError, exit_codes};

#[derive(Serialize)]
struct JsonReport<'a> {
    tool_version: &'a str,
    scan_time: &'a str,
    target_dir: &'a str,
    baseline_created_at: &'a str,
    outcome: &'a str,
    exit_code: u8,
    summary: &'a ComparisonSummary,
    skipped_symlinks: &'a [String],
    changes: &'a [DetectedChange],
    planned_not_observed: &'a [PlannedNotObserved],
}

fn outcome_label(exit_code: u8) -> &'static str {
    match exit_code {
        exit_codes::NO_CHANGES => "NO_CHANGES",
        exit_codes::EXPECTED_ONLY => "EXPECTED_ONLY",
        _ => "UNEXPECTED_CHANGES",
    }
}

/// Escape HTML special characters so untrusted filenames and reasons render strictly as plain text.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_text_file(path: &Path, content: &[u8], label: &str) -> Result<(), TamperTraceError> {
    if path.is_dir() {
        return Err(TamperTraceError::Operational(format!(
            "{label} path '{}' is a directory",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(TamperTraceError::Operational(format!(
            "parent directory '{}' for {label} does not exist",
            parent.display()
        )));
    }

    let mut file = File::create(path).map_err(|err| {
        TamperTraceError::Operational(format!("cannot create {label} '{}': {err}", path.display()))
    })?;
    file.write_all(content).map_err(|err| {
        TamperTraceError::Operational(format!(
            "failed writing {label} '{}': {err}",
            path.display()
        ))
    })?;
    file.sync_all().map_err(|err| {
        TamperTraceError::Operational(format!(
            "failed flushing {label} '{}': {err}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Write the structured JSON integrity report to `path`.
pub fn write_json_report(path: &Path, report: &ComparisonReport) -> Result<(), TamperTraceError> {
    let code = report.exit_code();
    let payload = JsonReport {
        tool_version: &report.tool_version,
        scan_time: &report.scan_time,
        target_dir: &report.target_dir,
        baseline_created_at: &report.baseline_created_at,
        outcome: outcome_label(code),
        exit_code: code,
        summary: &report.summary,
        skipped_symlinks: &report.skipped_symlinks,
        changes: &report.changes,
        planned_not_observed: &report.planned_not_observed,
    };

    let mut bytes = serde_json::to_vec_pretty(&payload).map_err(|err| {
        TamperTraceError::Operational(format!("failed to serialize JSON report: {err}"))
    })?;
    bytes.push(b'\n');

    write_text_file(path, &bytes, "JSON report")
}

/// Render a self-contained, offline, printable HTML report.
pub fn render_html_report(report: &ComparisonReport) -> String {
    let code = report.exit_code();
    let (verdict_class, verdict_text) = match code {
        exit_codes::NO_CHANGES => ("badge-ok", "NO CHANGES DETECTED (Exit Code 0)"),
        exit_codes::EXPECTED_ONLY => ("badge-warn", "ONLY EXPECTED CHANGES DETECTED (Exit Code 1)"),
        _ => ("badge-alert", "UNEXPECTED CHANGES DETECTED (Exit Code 2)"),
    };

    let mut rows = String::new();
    if report.changes.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"6\" class=\"muted\">No file additions, modifications, or deletions were observed.</td></tr>\n",
        );
    } else {
        for change in &report.changes {
            let status_class = match change.status {
                ExpectationStatus::Expected => "badge-warn",
                ExpectationStatus::Unexpected => "badge-alert",
            };
            let old_hash = change.old_hash.as_deref().unwrap_or("-");
            let new_hash = change.new_hash.as_deref().unwrap_or("-");
            let _ = writeln!(
                rows,
                "<tr>\
                 <td class=\"mono\">{}</td>\
                 <td><span class=\"pill\">{}</span></td>\
                 <td class=\"mono hash\">{}</td>\
                 <td class=\"mono hash\">{}</td>\
                 <td><span class=\"pill {status_class}\">{}</span></td>\
                 <td>{}</td>\
                 </tr>",
                escape_html(&change.path),
                escape_html(&change.change.to_string()),
                escape_html(old_hash),
                escape_html(new_hash),
                escape_html(&change.status.to_string()),
                escape_html(&change.reason),
            );
        }
    }

    let mut planned_section = String::new();
    if !report.planned_not_observed.is_empty() {
        planned_section.push_str(
            "<section><h2>Planned Changes Not Observed</h2>\
             <table><thead><tr><th>Path</th><th>Planned Change</th><th>Pinned SHA-256</th><th>Reason</th></tr></thead><tbody>",
        );
        for item in &report.planned_not_observed {
            let pinned = item.sha256.as_deref().unwrap_or("-");
            let _ = writeln!(
                planned_section,
                "<tr><td class=\"mono\">{}</td><td><span class=\"pill\">{}</span></td><td class=\"mono hash\">{}</td><td>{}</td></tr>",
                escape_html(&item.path),
                escape_html(&item.change.to_string()),
                escape_html(pinned),
                escape_html(&item.reason),
            );
        }
        planned_section.push_str("</tbody></table></section>");
    }

    let mut symlinks_section = String::new();
    if !report.skipped_symlinks.is_empty() {
        symlinks_section.push_str("<section><h2>Skipped Symbolic Links</h2><ul>");
        for link in &report.skipped_symlinks {
            let _ = writeln!(
                symlinks_section,
                "<li class=\"mono\">{}</li>",
                escape_html(link)
            );
        }
        symlinks_section.push_str("</ul></section>");
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TamperTrace Integrity Report</title>
<style>
  :root {{
    color-scheme: light;
    --bg: #ffffff;
    --fg: #111827;
    --muted: #4b5563;
    --border: #d1d5db;
    --surface: #f9fafb;
    --ok-bg: #ecfdf5;
    --ok-fg: #065f46;
    --warn-bg: #fffbeb;
    --warn-fg: #92400e;
    --alert-bg: #fef2f2;
    --alert-fg: #991b1b;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
    color: var(--fg);
    background: var(--bg);
    max-width: 1120px;
    margin: 24px auto;
    padding: 0 20px;
  }}
  header {{
    border-bottom: 2px solid var(--fg);
    padding-bottom: 12px;
    margin-bottom: 20px;
  }}
  h1 {{ margin: 0 0 8px 0; font-size: 1.6rem; }}
  h2 {{ margin: 24px 0 10px 0; font-size: 1.15rem; }}
  .meta {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 10px;
    background: var(--surface);
    border: 1px solid var(--border);
    padding: 12px 14px;
    border-radius: 6px;
    margin-bottom: 16px;
    font-size: 0.92rem;
  }}
  .meta-label {{ font-weight: 600; color: var(--muted); display: block; font-size: 0.8rem; text-transform: uppercase; }}
  .counts {{
    display: grid;
    grid-template-columns: repeat(4, minmax(120px, 1fr));
    gap: 10px;
    margin-bottom: 20px;
  }}
  .count-box {{
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    background: var(--surface);
  }}
  .count-num {{ font-size: 1.5rem; font-weight: 700; display: block; }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    border: 1px solid var(--border);
    font-size: 0.8rem;
    font-weight: 700;
    letter-spacing: 0.02em;
  }}
  .badge-ok {{ background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-fg); }}
  .badge-warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-fg); }}
  .badge-alert {{ background: var(--alert-bg); color: var(--alert-fg); border-color: var(--alert-fg); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.88rem; }}
  th, td {{ border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: var(--surface); font-weight: 700; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }}
  .hash {{ font-size: 0.78rem; max-width: 220px; }}
  .muted {{ color: var(--muted); }}
  @media print {{
    body {{ margin: 0; max-width: none; font-size: 10pt; }}
    .pill {{ border: 1px solid #000; color: #000 !important; background: #fff !important; }}
    tr {{ page-break-inside: avoid; }}
    thead {{ display: table-header-group; }}
  }}
</style>
</head>
<body>
  <header>
    <h1>TamperTrace File-Integrity Verification Report</h1>
    <span class="pill {verdict_class}">{verdict_text}</span>
  </header>

  <section class="meta">
    <div><span class="meta-label">Tool Version</span>tampertrace v{tool_version}</div>
    <div><span class="meta-label">Scan Time</span>{scan_time}</div>
    <div><span class="meta-label">Baseline Created</span>{baseline_created}</div>
    <div><span class="meta-label">Target Folder</span><span class="mono">{target_dir}</span></div>
  </section>

  <section class="counts" aria-label="Summary counts">
    <div class="count-box"><span class="meta-label">Unchanged</span><span class="count-num">{unchanged}</span></div>
    <div class="count-box"><span class="meta-label">Added</span><span class="count-num">{added}</span></div>
    <div class="count-box"><span class="meta-label">Modified</span><span class="count-num">{modified}</span></div>
    <div class="count-box"><span class="meta-label">Deleted</span><span class="count-num">{deleted}</span></div>
  </section>

  <section>
    <h2>Detected Changes</h2>
    <table>
      <thead>
        <tr>
          <th>Path</th>
          <th>Change Type</th>
          <th>Old SHA-256</th>
          <th>New SHA-256</th>
          <th>Classification</th>
          <th>Reason</th>
        </tr>
      </thead>
      <tbody>
        {rows}
      </tbody>
    </table>
  </section>

  {planned_section}
  {symlinks_section}
</body>
</html>
"#,
        tool_version = escape_html(&report.tool_version),
        scan_time = escape_html(&report.scan_time),
        baseline_created = escape_html(&report.baseline_created_at),
        target_dir = escape_html(&report.target_dir),
        unchanged = report.summary.unchanged,
        added = report.summary.added,
        modified = report.summary.modified,
        deleted = report.summary.deleted,
    )
}

/// Write the single-file offline printable HTML report to `path`.
pub fn write_html_report(path: &Path, report: &ComparisonReport) -> Result<(), TamperTraceError> {
    let html = render_html_report(report);
    write_text_file(path, html.as_bytes(), "HTML report")
}

/// Format a verified baseline as standard `sha256sum` lines with LF line endings.
pub fn format_sha256sum_export(baseline: &BaselineFile) -> String {
    let mut out = String::with_capacity(baseline.entries.len() * 80);
    for entry in &baseline.entries {
        let _ = writeln!(out, "{}  {}", entry.sha256, entry.path);
    }
    out
}

/// Implement `tampertrace export --baseline <FILE> --out <FILE>`.
pub fn cmd_export(baseline_path: &Path, out_path: &Path) -> Result<(), TamperTraceError> {
    let baseline = baseline::load_and_verify(baseline_path)?;
    let content = format_sha256sum_export(&baseline);
    write_text_file(out_path, content.as_bytes(), "export file")?;

    let display_out = fs::canonicalize(out_path)
        .map(|p| crate::scan::display_canonical_path(&p))
        .unwrap_or_else(|_| out_path.display().to_string());
    println!(
        "Exported {} hash(es) in sha256sum format to '{display_out}'.",
        baseline.entries.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{BaselineEntry, KdfParams};
    use crate::compare::ChangeKind;

    #[test]
    fn html_escapes_script_tags_in_filenames_and_reasons() {
        let report = ComparisonReport {
            tool_version: "0.1.0".to_string(),
            scan_time: "2026-12-14T21:15:00+05:30".to_string(),
            target_dir: "C:\\lab\\<script>dir</script>".to_string(),
            baseline_created_at: "2026-12-14T21:00:00+05:30".to_string(),
            summary: ComparisonSummary {
                unchanged: 1,
                added: 1,
                modified: 0,
                deleted: 0,
            },
            skipped_symlinks: vec![],
            changes: vec![DetectedChange {
                path: "<script>alert('xss')</script>.txt".to_string(),
                change: ChangeKind::Added,
                old_hash: None,
                new_hash: Some("a".repeat(64)),
                status: ExpectationStatus::Unexpected,
                reason: "Reason with <img src=x onerror=\"alert(1)\"> & quotes".to_string(),
            }],
            planned_not_observed: vec![],
        };

        let html = render_html_report(&report);
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;.txt"));
        assert!(html.contains("&lt;img src=x onerror=&quot;alert(1)&quot;&gt; &amp; quotes"));
        assert!(html.contains("UNEXPECTED"));
        assert!(html.contains("ADDED"));
    }

    #[test]
    fn export_uses_standard_sha256sum_format_with_lf() {
        let baseline = BaselineFile {
            version: 1,
            created_at: "2026-12-14T21:00:00+05:30".to_string(),
            target_dir: "/tmp/lab".to_string(),
            kdf: KdfParams {
                algorithm: "argon2id".to_string(),
                version: 19,
                memory_kib: 19456,
                iterations: 2,
                parallelism: 1,
                salt_hex: "00".repeat(16),
            },
            entries: vec![
                BaselineEntry {
                    path: "config/app.conf".to_string(),
                    sha256: "a".repeat(64),
                },
                BaselineEntry {
                    path: "my notes.txt".to_string(),
                    sha256: "b".repeat(64),
                },
            ],
            hmac_sha256: "c".repeat(64),
        };

        let exported = format_sha256sum_export(&baseline);
        let expected = format!(
            "{}  config/app.conf\n{}  my notes.txt\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(exported, expected);
        assert!(!exported.contains("\r\n"));
    }
}
