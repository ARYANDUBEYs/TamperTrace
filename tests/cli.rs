use std::fs;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::Value;
use tempfile::tempdir;

const PASS: &str = "integration-test-passphrase";

fn cmd() -> assert_cmd::Command {
    let mut c = cargo_bin_cmd!("tampertrace");
    c.env("TAMPERTRACE_PASSPHRASE", PASS);
    c
}

#[test]
fn init_known_abc_show_export_and_force_guard() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("notes.txt"), b"abc").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let export_out = tmp.path().join("SHA256SUMS");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    // Refuses overwrite without --force (exit code 4)
    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(4);

    // Allows overwrite with --force
    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--force")
        .assert()
        .code(0);

    let abc_line = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  notes.txt";

    let show_assert = cmd()
        .args(["show", "--baseline"])
        .arg(&baseline)
        .assert()
        .code(0);
    let show_stdout = String::from_utf8_lossy(&show_assert.get_output().stdout);
    assert!(show_stdout.contains(abc_line));

    cmd()
        .args(["export", "--baseline"])
        .arg(&baseline)
        .arg("--out")
        .arg(&export_out)
        .assert()
        .code(0);
    let exported = fs::read_to_string(&export_out).unwrap();
    assert_eq!(exported, format!("{abc_line}\n"));

    // Unchanged check returns exit code 0
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);
}

#[test]
fn check_detects_added_modified_deleted_and_writes_reports() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("keep.txt"), b"keep").unwrap();
    fs::write(target.join("mod.txt"), b"v1").unwrap();
    fs::write(target.join("del.txt"), b"gone").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let json_report = tmp.path().join("report.json");
    let html_report = tmp.path().join("report.html");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    let baseline_before = fs::read(&baseline).unwrap();

    fs::write(target.join("mod.txt"), b"v2").unwrap();
    fs::remove_file(target.join("del.txt")).unwrap();
    fs::write(target.join("add.txt"), b"new").unwrap();

    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--json")
        .arg(&json_report)
        .arg("--html")
        .arg(&html_report)
        .assert()
        .code(2);

    // check must never modify baseline or scanned files
    assert_eq!(fs::read(&baseline).unwrap(), baseline_before);
    assert_eq!(fs::read(target.join("mod.txt")).unwrap(), b"v2");

    let json: Value = serde_json::from_str(&fs::read_to_string(&json_report).unwrap()).unwrap();
    assert_eq!(json["exit_code"], 2);
    assert_eq!(json["summary"]["unchanged"], 1);
    assert_eq!(json["summary"]["added"], 1);
    assert_eq!(json["summary"]["modified"], 1);
    assert_eq!(json["summary"]["deleted"], 1);

    let changes = json["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    assert!(
        changes.iter().any(|c| c["path"] == "add.txt"
            && c["change"] == "ADDED"
            && c["status"] == "UNEXPECTED")
    );
    assert!(changes.iter().any(|c| c["path"] == "del.txt"
        && c["change"] == "DELETED"
        && c["status"] == "UNEXPECTED"));
    assert!(changes.iter().any(|c| c["path"] == "mod.txt"
        && c["change"] == "MODIFIED"
        && c["status"] == "UNEXPECTED"));

    let html = fs::read_to_string(&html_report).unwrap();
    assert!(html.contains("UNEXPECTED"));
    assert!(html.contains("ADDED"));
    assert!(html.contains("MODIFIED"));
    assert!(html.contains("DELETED"));
    assert!(html.contains("add.txt"));
}

#[test]
fn check_expected_wrong_hash_and_planned_not_observed() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(target.join("config")).unwrap();
    fs::write(target.join("config/app.conf"), b"port=8080").unwrap();
    fs::write(target.join("notes.txt"), b"hello").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let expected = tmp.path().join("expected.json");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    // Planned-but-not-observed when no actual changes exist -> exit code 0
    fs::write(
        &expected,
        r#"[{"path":"config/app.conf","change":"MODIFIED","reason":"Planned maintenance"}]"#,
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(0);

    // Modify config/app.conf to "abc" (known SHA-256)
    fs::write(target.join("config/app.conf"), b"abc").unwrap();
    let abc_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    // Matching pinned hash -> EXPECTED -> exit code 1
    fs::write(
        &expected,
        format!(
            r#"[{{"path":"config/app.conf","change":"MODIFIED","sha256":"{abc_hash}","reason":"Approved change"}}]"#
        ),
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(1);

    // No pinned hash -> still EXPECTED -> exit code 1
    fs::write(
        &expected,
        r#"[{"path":"config/app.conf","change":"MODIFIED","reason":"Unpinned change"}]"#,
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(1);

    // Wrong pinned hash -> UNEXPECTED -> exit code 2
    let wrong_hash = "0".repeat(64);
    fs::write(
        &expected,
        format!(
            r#"[{{"path":"config/app.conf","change":"MODIFIED","sha256":"{wrong_hash}","reason":"Approved change"}}]"#
        ),
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(2);
}

#[test]
fn edited_baseline_and_wrong_passphrase_give_exit_code_3() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("a.txt"), b"alpha").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let export_out = tmp.path().join("SHA256SUMS");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    // Wrong passphrase fails with exit code 3 across check, show, and export
    for sub_args in [
        vec![
            "check".to_string(),
            target.display().to_string(),
            "--baseline".to_string(),
            baseline.display().to_string(),
        ],
        vec![
            "show".to_string(),
            "--baseline".to_string(),
            baseline.display().to_string(),
        ],
        vec![
            "export".to_string(),
            "--baseline".to_string(),
            baseline.display().to_string(),
            "--out".to_string(),
            export_out.display().to_string(),
        ],
    ] {
        let mut wrong = cargo_bin_cmd!("tampertrace");
        wrong.env("TAMPERTRACE_PASSPHRASE", "wrong-passphrase");
        wrong.args(&sub_args).assert().code(3);
    }

    // Tampering with the baseline file gives exit code 3 even with the right passphrase
    let edited = fs::read_to_string(&baseline)
        .unwrap()
        .replace("a.txt", "b.txt");
    fs::write(&baseline, edited).unwrap();

    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(3);
    cmd()
        .args(["show", "--baseline"])
        .arg(&baseline)
        .assert()
        .code(3);
    cmd()
        .args(["export", "--baseline"])
        .arg(&baseline)
        .arg("--out")
        .arg(&export_out)
        .assert()
        .code(3);
}

#[test]
fn rejects_path_traversal_containment_and_usage_errors_with_exit_4() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("a.txt"), b"alpha").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let expected = tmp.path().join("expected.json");

    // Baseline inside target dir -> exit code 4
    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(target.join("baseline.json"))
        .assert()
        .code(4);

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    // Report inside target dir -> exit code 4
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--html")
        .arg(target.join("report.html"))
        .assert()
        .code(4);

    // Path traversal in expected.json -> exit code 4
    fs::write(
        &expected,
        r#"[{"path":"../secret.txt","change":"MODIFIED","reason":"traversal"}]"#,
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(4);

    // Absolute path in expected.json -> exit code 4
    fs::write(
        &expected,
        r#"[{"path":"/etc/passwd","change":"MODIFIED","reason":"abs"}]"#,
    )
    .unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .assert()
        .code(4);

    // Clap usage error must return 4 instead of clap's default 2
    cmd().arg("unknown-subcommand").assert().code(4);
}

#[test]
fn html_escapes_untrusted_reason_and_special_names() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("note.txt"), b"v1").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let expected = tmp.path().join("expected.json");
    let html_report = tmp.path().join("report.html");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    fs::write(target.join("note.txt"), b"v2").unwrap();
    fs::write(
        &expected,
        r#"[{"path":"note.txt","change":"MODIFIED","reason":"<script>alert('xss')</script> & test"}]"#,
    )
    .unwrap();

    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .arg("--expected")
        .arg(&expected)
        .arg("--html")
        .arg(&html_report)
        .assert()
        .code(1);

    let html = fs::read_to_string(&html_report).unwrap();
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt; &amp; test"));
}

#[test]
fn empty_files_nested_folders_and_spaces_in_names() {
    let tmp = tempdir().unwrap();
    let target = tmp.path().join("lab");
    let nested = target.join("sub folder").join("deep dir");
    fs::create_dir_all(&nested).unwrap();
    fs::write(target.join("empty log.txt"), b"").unwrap();
    fs::write(nested.join("app config.conf"), b"mode=prod").unwrap();

    let baseline = tmp.path().join("baseline.json");
    let export_out = tmp.path().join("SHA256SUMS");

    cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);

    cmd()
        .args(["export", "--baseline"])
        .arg(&baseline)
        .arg("--out")
        .arg(&export_out)
        .assert()
        .code(0);

    let exported = fs::read_to_string(&export_out).unwrap();
    assert!(exported.contains(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty log.txt\n"
    ));
    assert!(exported.contains("  sub folder/deep dir/app config.conf\n"));

    fs::write(nested.join("app config.conf"), b"mode=dev").unwrap();
    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(2);
}

fn try_create_file_symlink(original: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(original, link).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (original, link);
        false
    }
}

#[test]
fn symlinks_are_skipped_when_os_allows_creating_them() {
    let tmp = tempdir().unwrap();
    let outside_secret = tmp.path().join("outside_secret.txt");
    fs::write(&outside_secret, b"do not follow").unwrap();

    let target = tmp.path().join("lab");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("real.txt"), b"real").unwrap();

    let link_path = target.join("link_to_secret.txt");
    if !try_create_file_symlink(&outside_secret, &link_path) {
        eprintln!(
            "skipping symlink integration test: OS/user privileges do not permit creating symlinks"
        );
        return;
    }

    let baseline = tmp.path().join("baseline.json");
    let init_out = cmd()
        .args(["init"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);
    let stderr = String::from_utf8_lossy(&init_out.get_output().stderr);
    assert!(stderr.contains("skipped symlink: link_to_secret.txt"));

    let show_out = cmd()
        .args(["show", "--baseline"])
        .arg(&baseline)
        .assert()
        .code(0);
    let stdout = String::from_utf8_lossy(&show_out.get_output().stdout);
    assert!(stdout.contains("real.txt"));
    assert!(!stdout.contains("link_to_secret.txt"));

    cmd()
        .args(["check"])
        .arg(&target)
        .arg("--baseline")
        .arg(&baseline)
        .assert()
        .code(0);
}
