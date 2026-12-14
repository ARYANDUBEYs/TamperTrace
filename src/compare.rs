use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

use chrono::{Local, SecondsFormat};
use serde::{Deserialize, Serialize};

use crate::baseline::{self, BaselineEntry};
use crate::error::{TamperTraceError, exit_codes};
use crate::report;
use crate::scan::{self, ScannedFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

impl fmt::Display for ChangeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Added => "ADDED",
            Self::Modified => "MODIFIED",
            Self::Deleted => "DELETED",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ExpectationStatus {
    Expected,
    Unexpected,
}

impl fmt::Display for ExpectationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Expected => "EXPECTED",
            Self::Unexpected => "UNEXPECTED",
        };
        f.write_str(label)
    }
}

/// Entry loaded from `--expected <FILE>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedChange {
    pub path: String,
    pub change: ChangeKind,
    #[serde(default)]
    pub sha256: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedChange {
    pub path: String,
    pub change: ChangeKind,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub status: ExpectationStatus,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedNotObserved {
    pub path: String,
    pub change: ChangeKind,
    pub sha256: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparisonSummary {
    pub unchanged: usize,
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComparisonReport {
    pub tool_version: String,
    pub scan_time: String,
    pub target_dir: String,
    pub baseline_created_at: String,
    pub summary: ComparisonSummary,
    pub skipped_symlinks: Vec<String>,
    pub changes: Vec<DetectedChange>,
    pub planned_not_observed: Vec<PlannedNotObserved>,
}

impl ComparisonReport {
    /// Compute the CLI exit code from observed changes.
    /// Planned-but-not-observed entries do not affect the exit code.
    pub fn exit_code(&self) -> u8 {
        if self.changes.is_empty() {
            exit_codes::NO_CHANGES
        } else if self
            .changes
            .iter()
            .any(|change| change.status == ExpectationStatus::Unexpected)
        {
            exit_codes::UNEXPECTED_CHANGES
        } else {
            exit_codes::EXPECTED_ONLY
        }
    }
}

/// Normalize an optional 64-character hex SHA-256 string to lowercase.
fn normalize_optional_sha256(
    raw: Option<String>,
    path: &str,
    change: ChangeKind,
) -> Result<Option<String>, TamperTraceError> {
    let Some(hash) = raw else {
        return Ok(None);
    };
    if change == ChangeKind::Deleted {
        return Err(TamperTraceError::Operational(format!(
            "expected entry for '{path}' has change DELETED and cannot pin a sha256 hash"
        )));
    }
    let lowered = hash.to_ascii_lowercase();
    if !scan::is_valid_sha256_hex(&lowered) {
        return Err(TamperTraceError::Operational(format!(
            "invalid sha256 digest '{hash}' in expected changes for '{path}'"
        )));
    }
    Ok(Some(lowered))
}

/// Load and validate the user-supplied expected-changes JSON file.
pub fn load_expected_changes(path: &Path) -> Result<Vec<ExpectedChange>, TamperTraceError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot read expected changes file '{}': {err}",
            path.display()
        ))
    })?;

    let mut entries: Vec<ExpectedChange> = serde_json::from_str(&raw).map_err(|err| {
        TamperTraceError::Operational(format!(
            "invalid expected changes JSON '{}': {err}",
            path.display()
        ))
    })?;

    let mut seen_paths = HashSet::with_capacity(entries.len());
    for entry in &mut entries {
        scan::validate_relative_posix_path(&entry.path)?;
        if !seen_paths.insert(entry.path.clone()) {
            return Err(TamperTraceError::Operational(format!(
                "duplicate path '{}' in expected changes file",
                entry.path
            )));
        }
        if entry.reason.trim().is_empty() {
            return Err(TamperTraceError::Operational(format!(
                "expected change for '{}' must include a non-empty reason",
                entry.path
            )));
        }
        entry.sha256 = normalize_optional_sha256(entry.sha256.take(), &entry.path, entry.change)?;
    }

    Ok(entries)
}

fn classify_observed_change(
    path: String,
    change: ChangeKind,
    old_hash: Option<String>,
    new_hash: Option<String>,
    expected_by_path: &BTreeMap<String, ExpectedChange>,
    observed_expected_paths: &mut HashSet<String>,
    has_expected_file: bool,
) -> DetectedChange {
    let (status, reason) = match expected_by_path.get(&path) {
        Some(exp) if exp.change == change => {
            observed_expected_paths.insert(path.clone());
            match &exp.sha256 {
                Some(pinned) => {
                    if new_hash.as_deref() == Some(pinned.as_str()) {
                        (ExpectationStatus::Expected, exp.reason.clone())
                    } else {
                        let actual = new_hash.as_deref().unwrap_or("<none>");
                        (
                            ExpectationStatus::Unexpected,
                            format!(
                                "SHA-256 mismatch (planned reason: {}; expected {pinned}, got {actual})",
                                exp.reason
                            ),
                        )
                    }
                }
                None => (ExpectationStatus::Expected, exp.reason.clone()),
            }
        }
        Some(exp) => (
            ExpectationStatus::Unexpected,
            format!(
                "Change type mismatch (planned {} with reason '{}', observed {change})",
                exp.change, exp.reason
            ),
        ),
        None => {
            let reason = if has_expected_file {
                "Not listed in expected changes".to_string()
            } else {
                "No expected-changes file provided".to_string()
            };
            (ExpectationStatus::Unexpected, reason)
        }
    };

    DetectedChange {
        path,
        change,
        old_hash,
        new_hash,
        status,
        reason,
    }
}

/// Pure comparison of sorted baseline entries against sorted current scanned files.
pub fn compare_entries(
    target_dir: String,
    baseline_created_at: String,
    baseline_entries: &[BaselineEntry],
    current_files: &[ScannedFile],
    skipped_symlinks: Vec<String>,
    expected: &[ExpectedChange],
    has_expected_file: bool,
) -> ComparisonReport {
    let mut expected_by_path = BTreeMap::new();
    for item in expected {
        expected_by_path.insert(item.path.clone(), item.clone());
    }
    let mut observed_expected_paths = HashSet::new();

    let mut unchanged = 0usize;
    let mut added = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut changes = Vec::new();

    let mut bi = 0usize;
    let mut ci = 0usize;

    while bi < baseline_entries.len() && ci < current_files.len() {
        let b = &baseline_entries[bi];
        let c = &current_files[ci];

        match b.path.cmp(&c.path) {
            Ordering::Equal => {
                if b.sha256 == c.sha256 {
                    unchanged += 1;
                } else {
                    modified += 1;
                    changes.push(classify_observed_change(
                        b.path.clone(),
                        ChangeKind::Modified,
                        Some(b.sha256.clone()),
                        Some(c.sha256.clone()),
                        &expected_by_path,
                        &mut observed_expected_paths,
                        has_expected_file,
                    ));
                }
                bi += 1;
                ci += 1;
            }
            Ordering::Less => {
                deleted += 1;
                changes.push(classify_observed_change(
                    b.path.clone(),
                    ChangeKind::Deleted,
                    Some(b.sha256.clone()),
                    None,
                    &expected_by_path,
                    &mut observed_expected_paths,
                    has_expected_file,
                ));
                bi += 1;
            }
            Ordering::Greater => {
                added += 1;
                changes.push(classify_observed_change(
                    c.path.clone(),
                    ChangeKind::Added,
                    None,
                    Some(c.sha256.clone()),
                    &expected_by_path,
                    &mut observed_expected_paths,
                    has_expected_file,
                ));
                ci += 1;
            }
        }
    }

    while bi < baseline_entries.len() {
        let b = &baseline_entries[bi];
        deleted += 1;
        changes.push(classify_observed_change(
            b.path.clone(),
            ChangeKind::Deleted,
            Some(b.sha256.clone()),
            None,
            &expected_by_path,
            &mut observed_expected_paths,
            has_expected_file,
        ));
        bi += 1;
    }

    while ci < current_files.len() {
        let c = &current_files[ci];
        added += 1;
        changes.push(classify_observed_change(
            c.path.clone(),
            ChangeKind::Added,
            None,
            Some(c.sha256.clone()),
            &expected_by_path,
            &mut observed_expected_paths,
            has_expected_file,
        ));
        ci += 1;
    }

    let mut planned_not_observed = Vec::new();
    for item in expected {
        if !observed_expected_paths.contains(&item.path) {
            planned_not_observed.push(PlannedNotObserved {
                path: item.path.clone(),
                change: item.change,
                sha256: item.sha256.clone(),
                reason: item.reason.clone(),
            });
        }
    }

    ComparisonReport {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scan_time: Local::now().to_rfc3339_opts(SecondsFormat::Secs, false),
        target_dir,
        baseline_created_at,
        summary: ComparisonSummary {
            unchanged,
            added,
            modified,
            deleted,
        },
        skipped_symlinks,
        changes,
        planned_not_observed,
    }
}

fn short_hash(hash: Option<&str>) -> String {
    match hash {
        Some(h) if h.len() >= 12 => format!("{}...", &h[..12]),
        Some(h) => h.to_string(),
        None => "-".to_string(),
    }
}

fn print_summary(report: &ComparisonReport) {
    println!("Target directory : {}", report.target_dir);
    println!("Baseline created : {}", report.baseline_created_at);
    println!("Scan time        : {}", report.scan_time);
    println!(
        "Summary          : {} unchanged, {} added, {} modified, {} deleted",
        report.summary.unchanged,
        report.summary.added,
        report.summary.modified,
        report.summary.deleted
    );

    if !report.skipped_symlinks.is_empty() {
        println!("Skipped symlinks : {}", report.skipped_symlinks.join(", "));
    }

    if !report.changes.is_empty() {
        println!();
        for change in &report.changes {
            println!(
                "[{}] {:8} {} (old={}, new={}) -- {}",
                change.status,
                change.change,
                change.path,
                short_hash(change.old_hash.as_deref()),
                short_hash(change.new_hash.as_deref()),
                change.reason
            );
        }
    }

    if !report.planned_not_observed.is_empty() {
        println!();
        println!("Planned but not observed:");
        for item in &report.planned_not_observed {
            println!(
                "  [PLANNED] {:8} {} -- {}",
                item.change, item.path, item.reason
            );
        }
    }

    println!();
    match report.exit_code() {
        exit_codes::NO_CHANGES => println!("Result: No changes detected."),
        exit_codes::EXPECTED_ONLY => println!("Result: Only expected changes detected."),
        _ => println!("Result: UNEXPECTED changes detected!"),
    }
}

/// Implement `tampertrace check <DIR> --baseline <FILE> [--expected <FILE>] [--json <FILE>] [--html <FILE>]`.
pub fn cmd_check(
    dir: &Path,
    baseline_path: &Path,
    expected_path: Option<&Path>,
    json_path: Option<&Path>,
    html_path: Option<&Path>,
) -> Result<u8, TamperTraceError> {
    scan::ensure_outside_target_dir(dir, baseline_path, "baseline")?;
    if let Some(path) = json_path {
        scan::ensure_outside_target_dir(dir, path, "JSON report")?;
    }
    if let Some(path) = html_path {
        scan::ensure_outside_target_dir(dir, path, "HTML report")?;
    }

    let baseline = baseline::load_and_verify(baseline_path)?;
    let scan_result = scan::scan_directory(dir)?;
    for symlink in &scan_result.skipped_symlinks {
        eprintln!("skipped symlink: {symlink}");
    }

    let expected = match expected_path {
        Some(path) => load_expected_changes(path)?,
        None => Vec::new(),
    };

    let canonical_target = fs::canonicalize(dir).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot resolve target directory '{}': {err}",
            dir.display()
        ))
    })?;
    let target_label = scan::display_canonical_path(&canonical_target);

    let report = compare_entries(
        target_label,
        baseline.created_at,
        &baseline.entries,
        &scan_result.files,
        scan_result.skipped_symlinks,
        &expected,
        expected_path.is_some(),
    );

    if let Some(path) = json_path {
        report::write_json_report(path, &report)?;
    }
    if let Some(path) = html_path {
        report::write_html_report(path, &report)?;
    }

    print_summary(&report);
    Ok(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn b(path: &str, hash: &str) -> BaselineEntry {
        BaselineEntry {
            path: path.to_string(),
            sha256: hash.to_string(),
        }
    }

    fn s(path: &str, hash: &str) -> ScannedFile {
        ScannedFile {
            path: path.to_string(),
            sha256: hash.to_string(),
        }
    }

    #[test]
    fn no_changes_and_planned_not_observed_still_exit_0() {
        let base = vec![b("a.txt", &"1".repeat(64))];
        let curr = vec![s("a.txt", &"1".repeat(64))];
        let expected = vec![ExpectedChange {
            path: "b.txt".to_string(),
            change: ChangeKind::Added,
            sha256: None,
            reason: "Planned deployment".to_string(),
        }];

        let report = compare_entries(
            "lab".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            &base,
            &curr,
            vec![],
            &expected,
            true,
        );

        assert_eq!(report.summary.unchanged, 1);
        assert!(report.changes.is_empty());
        assert_eq!(report.planned_not_observed.len(), 1);
        assert_eq!(report.exit_code(), exit_codes::NO_CHANGES);
    }

    #[test]
    fn classifies_expected_wrong_hash_and_unexpected_changes() {
        let old_h = "a".repeat(64);
        let pinned_h = "b".repeat(64);
        let rogue_h = "c".repeat(64);

        let base = vec![
            b("config/app.conf", &old_h),
            b("deleted.txt", &old_h),
            b("same.txt", &old_h),
        ];
        let curr = vec![
            s("config/app.conf", &pinned_h),
            s("extra.txt", &rogue_h),
            s("same.txt", &old_h),
        ];
        let expected = vec![
            ExpectedChange {
                path: "config/app.conf".to_string(),
                change: ChangeKind::Modified,
                sha256: Some(pinned_h.clone()),
                reason: "Maintenance port change".to_string(),
            },
            ExpectedChange {
                path: "deleted.txt".to_string(),
                change: ChangeKind::Deleted,
                sha256: None,
                reason: "Retired file".to_string(),
            },
        ];

        // With extra.txt unexpected -> exit code 2
        let report = compare_entries(
            "lab".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            &base,
            &curr,
            vec![],
            &expected,
            true,
        );
        assert_eq!(report.exit_code(), exit_codes::UNEXPECTED_CHANGES);
        assert_eq!(report.summary.unchanged, 1);
        assert_eq!(report.summary.added, 1);
        assert_eq!(report.summary.modified, 1);
        assert_eq!(report.summary.deleted, 1);

        // Remove extra.txt -> only expected changes -> exit code 1
        let curr_expected_only = vec![s("config/app.conf", &pinned_h), s("same.txt", &old_h)];
        let report_ok = compare_entries(
            "lab".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            &base,
            &curr_expected_only,
            vec![],
            &expected,
            true,
        );
        assert_eq!(report_ok.exit_code(), exit_codes::EXPECTED_ONLY);

        // Wrong hash on config/app.conf -> UNEXPECTED -> exit code 2
        let curr_wrong_hash = vec![s("config/app.conf", &rogue_h), s("same.txt", &old_h)];
        let report_wrong = compare_entries(
            "lab".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            &base,
            &curr_wrong_hash,
            vec![],
            &expected,
            true,
        );
        assert_eq!(report_wrong.exit_code(), exit_codes::UNEXPECTED_CHANGES);
        assert_eq!(
            report_wrong.changes[0].status,
            ExpectationStatus::Unexpected
        );
    }

    #[test]
    fn expected_file_rejects_path_traversal() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("expected.json");
        fs::write(
            &path,
            r#"[{"path":"../etc/passwd","change":"MODIFIED","reason":"bad"}]"#,
        )
        .unwrap();

        let err = load_expected_changes(&path).unwrap_err();
        assert_eq!(err.exit_code(), exit_codes::USAGE_OR_OPERATIONAL);
    }

    #[test]
    fn no_pinned_hash_marks_modification_expected() {
        let old_h = "a".repeat(64);
        let any_new_h = "d".repeat(64);

        let base = vec![b("config/app.conf", &old_h)];
        let curr = vec![s("config/app.conf", &any_new_h)];
        let expected = vec![ExpectedChange {
            path: "config/app.conf".to_string(),
            change: ChangeKind::Modified,
            sha256: None,
            reason: "Scheduled edit without pinned hash".to_string(),
        }];

        let report = compare_entries(
            "lab".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            &base,
            &curr,
            vec![],
            &expected,
            true,
        );

        assert_eq!(report.exit_code(), exit_codes::EXPECTED_ONLY);
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].status, ExpectationStatus::Expected);
        assert_eq!(
            report.changes[0].reason,
            "Scheduled edit without pinned hash"
        );
    }
}
