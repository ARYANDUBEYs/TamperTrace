use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{Local, SecondsFormat};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::TamperTraceError;
use crate::scan::{self, ScannedFile};

type HmacSha256 = Hmac<Sha256>;

pub const BASELINE_VERSION: u32 = 1;
pub const PASSPHRASE_ENV: &str = "TAMPERTRACE_PASSPHRASE";

const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const HMAC_DOMAIN_TAG: &[u8] = b"TAMPERTRACE-BASELINE-V1\0";

// Safe upper and lower bounds for Argon2id parameters loaded from an untrusted file.
const MIN_MEMORY_KIB: u32 = 1024;
const MAX_MEMORY_KIB: u32 = 262_144; // 256 MiB
const MIN_ITERATIONS: u32 = 1;
const MAX_ITERATIONS: u32 = 20;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;
const MIN_SALT_BYTES: usize = 16;
const MAX_SALT_BYTES: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineEntry {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineFile {
    pub version: u32,
    pub created_at: String,
    pub target_dir: String,
    pub kdf: KdfParams,
    pub entries: Vec<BaselineEntry>,
    pub hmac_sha256: String,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    for pair in raw.chunks_exact(2) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return None,
        };
        bytes.push((hi << 4) | lo);
    }
    Some(bytes)
}

/// Read the passphrase from `TAMPERTRACE_PASSPHRASE` (for automated tests/demos)
/// or prompt securely without echoing characters.
pub fn read_passphrase(confirm: bool) -> Result<Zeroizing<String>, TamperTraceError> {
    if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV) {
        let secret = Zeroizing::new(env_pass);
        if secret.is_empty() {
            return Err(TamperTraceError::Operational(format!(
                "{PASSPHRASE_ENV} must not be empty"
            )));
        }
        return Ok(secret);
    }

    let first = Zeroizing::new(
        rpassword::prompt_password("Enter baseline passphrase: ").map_err(|err| {
            TamperTraceError::Operational(format!("failed to read passphrase: {err}"))
        })?,
    );
    if first.is_empty() {
        return Err(TamperTraceError::Operational(
            "passphrase must not be empty".to_string(),
        ));
    }

    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm baseline passphrase: ").map_err(|err| {
                TamperTraceError::Operational(format!("failed to read confirmation: {err}"))
            })?,
        );
        if first.as_bytes() != second.as_bytes() {
            return Err(TamperTraceError::Operational(
                "passphrases do not match".to_string(),
            ));
        }
    }

    Ok(first)
}

fn validate_kdf_and_decode_salt(kdf: &KdfParams) -> Result<(Params, Vec<u8>), TamperTraceError> {
    if kdf.algorithm != "argon2id" {
        return Err(TamperTraceError::Operational(format!(
            "unsupported KDF algorithm '{}' in baseline",
            kdf.algorithm
        )));
    }
    if kdf.version != (Version::V0x13 as u32) {
        return Err(TamperTraceError::Operational(format!(
            "unsupported Argon2 version '{}' in baseline",
            kdf.version
        )));
    }
    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&kdf.memory_kib) {
        return Err(TamperTraceError::Operational(format!(
            "refusing unsafe Argon2id memory_kib {} (allowed {MIN_MEMORY_KIB}..={MAX_MEMORY_KIB})",
            kdf.memory_kib
        )));
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&kdf.iterations) {
        return Err(TamperTraceError::Operational(format!(
            "refusing unsafe Argon2id iterations {} (allowed {MIN_ITERATIONS}..={MAX_ITERATIONS})",
            kdf.iterations
        )));
    }
    if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&kdf.parallelism) {
        return Err(TamperTraceError::Operational(format!(
            "refusing unsafe Argon2id parallelism {} (allowed {MIN_PARALLELISM}..={MAX_PARALLELISM})",
            kdf.parallelism
        )));
    }
    if kdf.memory_kib < 8 * kdf.parallelism {
        return Err(TamperTraceError::Operational(
            "invalid Argon2id parameters: memory_kib must be at least 8 * parallelism".to_string(),
        ));
    }

    let salt = decode_hex(&kdf.salt_hex).ok_or_else(|| {
        TamperTraceError::Operational("invalid salt hex encoding in baseline".to_string())
    })?;
    if !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt.len()) {
        return Err(TamperTraceError::Operational(format!(
            "invalid salt length {} bytes in baseline (allowed {MIN_SALT_BYTES}..={MAX_SALT_BYTES})",
            salt.len()
        )));
    }

    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| TamperTraceError::Operational(format!("invalid Argon2id parameters: {err}")))?;

    Ok((params, salt))
}

fn derive_key(
    passphrase: &str,
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, TamperTraceError> {
    let (params, salt) = validate_kdf_and_decode_salt(kdf)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, key.as_mut())
        .map_err(|err| {
            TamperTraceError::Operational(format!("Argon2id key derivation failed: {err}"))
        })?;
    Ok(key)
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u64).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Deterministic, length-prefixed serialization of all authenticated baseline fields.
fn canonical_auth_bytes(baseline: &BaselineFile, salt_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + baseline.entries.len() * 96);
    buf.extend_from_slice(HMAC_DOMAIN_TAG);
    buf.extend_from_slice(&baseline.version.to_be_bytes());
    push_len_prefixed(&mut buf, baseline.created_at.as_bytes());
    push_len_prefixed(&mut buf, baseline.target_dir.as_bytes());
    push_len_prefixed(&mut buf, baseline.kdf.algorithm.as_bytes());
    buf.extend_from_slice(&baseline.kdf.version.to_be_bytes());
    buf.extend_from_slice(&baseline.kdf.memory_kib.to_be_bytes());
    buf.extend_from_slice(&baseline.kdf.iterations.to_be_bytes());
    buf.extend_from_slice(&baseline.kdf.parallelism.to_be_bytes());
    push_len_prefixed(&mut buf, salt_bytes);
    buf.extend_from_slice(&(baseline.entries.len() as u64).to_be_bytes());
    for entry in &baseline.entries {
        push_len_prefixed(&mut buf, entry.path.as_bytes());
        push_len_prefixed(&mut buf, entry.sha256.as_bytes());
    }
    buf
}

fn compute_hmac_hex(key: &[u8; KEY_LEN], message: &[u8]) -> Result<String, TamperTraceError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|err| {
        TamperTraceError::Operational(format!("failed to initialize HMAC: {err}"))
    })?;
    mac.update(message);
    let tag = mac.finalize().into_bytes();
    Ok(encode_hex(&tag))
}

fn verify_hmac_hex(
    key: &[u8; KEY_LEN],
    message: &[u8],
    expected_hex: &str,
) -> Result<(), TamperTraceError> {
    let auth_err = || {
        TamperTraceError::BaselineAuthFailed(
            "wrong passphrase or tampered baseline file (HMAC verification failed; both look the same)"
                .to_string(),
        )
    };

    let expected_bytes = decode_hex(expected_hex).ok_or_else(auth_err)?;
    if expected_bytes.len() != 32 {
        return Err(auth_err());
    }

    let mut mac = HmacSha256::new_from_slice(key).map_err(|err| {
        TamperTraceError::Operational(format!("failed to initialize HMAC: {err}"))
    })?;
    mac.update(message);
    mac.verify_slice(&expected_bytes).map_err(|_| auth_err())
}

fn validate_entries(entries: &[BaselineEntry]) -> Result<(), TamperTraceError> {
    let mut seen = HashSet::with_capacity(entries.len());
    let mut prev: Option<&str> = None;

    for entry in entries {
        scan::validate_relative_posix_path(&entry.path)?;
        if !scan::is_valid_sha256_hex(&entry.sha256) {
            return Err(TamperTraceError::Operational(format!(
                "invalid SHA-256 hex digest for '{}' in baseline",
                entry.path
            )));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(TamperTraceError::Operational(format!(
                "duplicate path '{}' in baseline",
                entry.path
            )));
        }
        if let Some(prev_path) = prev
            && entry.path.as_str() < prev_path
        {
            return Err(TamperTraceError::Operational(
                "baseline entries are not sorted".to_string(),
            ));
        }
        prev = Some(entry.path.as_str());
    }

    Ok(())
}

/// Build an authenticated `BaselineFile` from scanned files and a passphrase.
pub fn build_baseline(
    target_dir_label: String,
    scanned_files: Vec<ScannedFile>,
    passphrase: &str,
) -> Result<BaselineFile, TamperTraceError> {
    if passphrase.is_empty() {
        return Err(TamperTraceError::Operational(
            "passphrase must not be empty".to_string(),
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|err| {
        TamperTraceError::Operational(format!("failed to generate OS random salt: {err}"))
    })?;

    let kdf = KdfParams {
        algorithm: "argon2id".to_string(),
        version: Version::V0x13 as u32,
        memory_kib: Params::DEFAULT_M_COST,
        iterations: Params::DEFAULT_T_COST,
        parallelism: Params::DEFAULT_P_COST,
        salt_hex: encode_hex(&salt),
    };

    let mut entries: Vec<BaselineEntry> = scanned_files
        .into_iter()
        .map(|f| BaselineEntry {
            path: f.path,
            sha256: f.sha256,
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    validate_entries(&entries)?;

    let created_at = Local::now().to_rfc3339_opts(SecondsFormat::Secs, false);
    let mut baseline = BaselineFile {
        version: BASELINE_VERSION,
        created_at,
        target_dir: target_dir_label,
        kdf,
        entries,
        hmac_sha256: String::new(),
    };

    let key = derive_key(passphrase, &baseline.kdf)?;
    let auth_bytes = canonical_auth_bytes(&baseline, &salt);
    baseline.hmac_sha256 = compute_hmac_hex(&key, &auth_bytes)?;

    Ok(baseline)
}

fn write_baseline_atomic(
    path: &Path,
    baseline: &BaselineFile,
    force: bool,
) -> Result<(), TamperTraceError> {
    if path.exists() {
        if path.is_dir() {
            return Err(TamperTraceError::Operational(format!(
                "baseline path '{}' is a directory",
                path.display()
            )));
        }
        if !force {
            return Err(TamperTraceError::Operational(format!(
                "baseline file '{}' already exists (pass --force to overwrite)",
                path.display()
            )));
        }
    }

    let parent: &Path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(TamperTraceError::Operational(format!(
            "baseline parent directory '{}' does not exist",
            parent.display()
        )));
    }

    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix).map_err(|err| {
        TamperTraceError::Operational(format!("failed to generate temporary filename: {err}"))
    })?;
    let tmp_path: PathBuf = parent.join(format!(".tampertrace.{}.tmp", encode_hex(&rand_suffix)));

    let mut bytes = serde_json::to_vec_pretty(baseline).map_err(|err| {
        TamperTraceError::Operational(format!("failed to serialize baseline JSON: {err}"))
    })?;
    bytes.push(b'\n');

    let write_res = (|| -> Result<(), TamperTraceError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                TamperTraceError::Operational(format!(
                    "cannot create temporary baseline '{}': {err}",
                    tmp_path.display()
                ))
            })?;
        file.write_all(&bytes).map_err(|err| {
            TamperTraceError::Operational(format!(
                "failed writing temporary baseline '{}': {err}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            TamperTraceError::Operational(format!(
                "failed flushing temporary baseline '{}': {err}",
                tmp_path.display()
            ))
        })?;
        drop(file);

        fs::rename(&tmp_path, path).map_err(|err| {
            TamperTraceError::Operational(format!(
                "failed to move baseline into place at '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

/// Load a baseline file and verify its KDF bounds, HMAC-SHA256 tag, and entry invariants.
pub fn load_and_verify_with_passphrase(
    path: &Path,
    passphrase: &str,
) -> Result<BaselineFile, TamperTraceError> {
    if passphrase.is_empty() {
        return Err(TamperTraceError::Operational(
            "passphrase must not be empty".to_string(),
        ));
    }

    let raw = fs::read_to_string(path).map_err(|err| {
        TamperTraceError::Operational(format!("cannot read baseline '{}': {err}", path.display()))
    })?;

    let baseline: BaselineFile = serde_json::from_str(&raw).map_err(|err| {
        TamperTraceError::Operational(format!("invalid baseline JSON '{}': {err}", path.display()))
    })?;

    let (_, salt_bytes) = validate_kdf_and_decode_salt(&baseline.kdf)?;
    let key = derive_key(passphrase, &baseline.kdf)?;
    let auth_bytes = canonical_auth_bytes(&baseline, &salt_bytes);
    verify_hmac_hex(&key, &auth_bytes, &baseline.hmac_sha256)?;

    if baseline.version != BASELINE_VERSION {
        return Err(TamperTraceError::Operational(format!(
            "unsupported baseline version {} (expected {BASELINE_VERSION})",
            baseline.version
        )));
    }

    validate_entries(&baseline.entries)?;
    Ok(baseline)
}

/// Prompt for a passphrase (or read `TAMPERTRACE_PASSPHRASE`) and verify the baseline.
pub fn load_and_verify(path: &Path) -> Result<BaselineFile, TamperTraceError> {
    let passphrase = read_passphrase(false)?;
    load_and_verify_with_passphrase(path, &passphrase)
}

/// Implement `tampertrace init <DIR> --baseline <FILE> [--force]`.
pub fn cmd_init(dir: &Path, baseline_path: &Path, force: bool) -> Result<(), TamperTraceError> {
    scan::ensure_outside_target_dir(dir, baseline_path, "baseline")?;

    if baseline_path.exists() {
        if baseline_path.is_dir() {
            return Err(TamperTraceError::Operational(format!(
                "baseline path '{}' is a directory",
                baseline_path.display()
            )));
        }
        if !force {
            return Err(TamperTraceError::Operational(format!(
                "baseline file '{}' already exists (pass --force to overwrite)",
                baseline_path.display()
            )));
        }
    }

    let scan_result = scan::scan_directory(dir)?;
    for symlink in &scan_result.skipped_symlinks {
        eprintln!("skipped symlink: {symlink}");
    }

    let canonical_target = fs::canonicalize(dir).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot resolve target directory '{}': {err}",
            dir.display()
        ))
    })?;
    let target_label = scan::display_canonical_path(&canonical_target);

    let passphrase = read_passphrase(true)?;
    let baseline = build_baseline(target_label, scan_result.files, &passphrase)?;
    write_baseline_atomic(baseline_path, &baseline, force)?;

    println!(
        "Baseline written to '{}' ({} file(s), {} symlink(s) skipped).",
        baseline_path.display(),
        baseline.entries.len(),
        scan_result.skipped_symlinks.len()
    );
    Ok(())
}

/// Implement `tampertrace show --baseline <FILE>`.
pub fn cmd_show(baseline_path: &Path) -> Result<(), TamperTraceError> {
    let baseline = load_and_verify(baseline_path)?;

    println!("Baseline version : {}", baseline.version);
    println!("Created at       : {}", baseline.created_at);
    println!("Target directory : {}", baseline.target_dir);
    println!(
        "KDF              : {} (v{}, m={} KiB, t={}, p={})",
        baseline.kdf.algorithm,
        baseline.kdf.version,
        baseline.kdf.memory_kib,
        baseline.kdf.iterations,
        baseline.kdf.parallelism
    );
    println!("Files recorded   : {}", baseline.entries.len());
    println!("HMAC-SHA256      : {} (verified)", baseline.hmac_sha256);
    println!();
    for entry in &baseline.entries {
        println!("{}  {}", entry.sha256, entry.path);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_entries() -> Vec<ScannedFile> {
        vec![
            ScannedFile {
                path: "notes.txt".to_string(),
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    .to_string(),
            },
            ScannedFile {
                path: "config/app.conf".to_string(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            },
        ]
    }

    #[test]
    fn round_trip_hmac_verification_and_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let baseline_path = dir.path().join("baseline.json");

        let baseline =
            build_baseline("/tmp/lab".to_string(), sample_entries(), "correct horse").unwrap();
        write_baseline_atomic(&baseline_path, &baseline, false).unwrap();

        let loaded = load_and_verify_with_passphrase(&baseline_path, "correct horse").unwrap();
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].path, "config/app.conf");

        let wrong_pw = load_and_verify_with_passphrase(&baseline_path, "wrong pass");
        assert!(matches!(
            wrong_pw,
            Err(TamperTraceError::BaselineAuthFailed(_))
        ));
    }

    #[test]
    fn tampered_baseline_fails_authentication() {
        let dir = tempdir().unwrap();
        let baseline_path = dir.path().join("baseline.json");

        let baseline = build_baseline("/tmp/lab".to_string(), sample_entries(), "secret").unwrap();
        write_baseline_atomic(&baseline_path, &baseline, false).unwrap();

        let mut tampered: BaselineFile =
            serde_json::from_str(&fs::read_to_string(&baseline_path).unwrap()).unwrap();
        tampered.entries[0].sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        fs::write(
            &baseline_path,
            serde_json::to_vec_pretty(&tampered).unwrap(),
        )
        .unwrap();

        let res = load_and_verify_with_passphrase(&baseline_path, "secret");
        assert!(matches!(res, Err(TamperTraceError::BaselineAuthFailed(_))));
    }

    #[test]
    fn rejects_absurd_kdf_parameters_before_running_argon2() {
        let dir = tempdir().unwrap();
        let baseline_path = dir.path().join("baseline.json");

        let mut baseline =
            build_baseline("/tmp/lab".to_string(), sample_entries(), "secret").unwrap();
        baseline.kdf.memory_kib = u32::MAX;
        fs::write(
            &baseline_path,
            serde_json::to_vec_pretty(&baseline).unwrap(),
        )
        .unwrap();

        let res = load_and_verify_with_passphrase(&baseline_path, "secret");
        assert!(matches!(res, Err(TamperTraceError::Operational(_))));
    }

    #[test]
    fn refuses_overwrite_without_force() {
        let dir = tempdir().unwrap();
        let baseline_path = dir.path().join("baseline.json");

        let baseline = build_baseline("/tmp/lab".to_string(), sample_entries(), "secret").unwrap();
        write_baseline_atomic(&baseline_path, &baseline, false).unwrap();

        let second = write_baseline_atomic(&baseline_path, &baseline, false);
        assert!(matches!(second, Err(TamperTraceError::Operational(_))));

        let forced = write_baseline_atomic(&baseline_path, &baseline, true);
        assert!(forced.is_ok());
    }

    #[test]
    fn rejects_path_traversal_even_in_signed_baseline() {
        let dir = tempdir().unwrap();
        let baseline_path = dir.path().join("baseline.json");

        let mut baseline =
            build_baseline("/tmp/lab".to_string(), sample_entries(), "secret").unwrap();
        baseline.entries[0].path = "../escape.txt".to_string();
        let salt = decode_hex(&baseline.kdf.salt_hex).unwrap();
        let key = derive_key("secret", &baseline.kdf).unwrap();
        let auth_bytes = canonical_auth_bytes(&baseline, &salt);
        baseline.hmac_sha256 = compute_hmac_hex(&key, &auth_bytes).unwrap();
        fs::write(
            &baseline_path,
            serde_json::to_vec_pretty(&baseline).unwrap(),
        )
        .unwrap();

        let res = load_and_verify_with_passphrase(&baseline_path, "secret");
        assert!(matches!(res, Err(TamperTraceError::Operational(_))));
    }

    #[test]
    fn tampering_each_field_separately_returns_exit_code_3() {
        let dir = tempdir().unwrap();
        let original = build_baseline("/tmp/lab".to_string(), sample_entries(), "secret").unwrap();

        type Mutator = (&'static str, fn(&mut BaselineFile));
        let mutations: &[Mutator] = &[
            ("version", |b| b.version = 2),
            ("created_at", |b| {
                b.created_at = "2026-01-01T00:00:00+00:00".to_string()
            }),
            ("target_dir", |b| b.target_dir = "/tmp/other".to_string()),
            ("kdf.memory_kib", |b| b.kdf.memory_kib = 1024),
            ("kdf.iterations", |b| b.kdf.iterations = 3),
            ("kdf.parallelism", |b| b.kdf.parallelism = 2),
            ("kdf.salt_hex", |b| {
                let mut chars: Vec<char> = b.kdf.salt_hex.chars().collect();
                chars[0] = if chars[0] == '0' { '1' } else { '0' };
                b.kdf.salt_hex = chars.into_iter().collect();
            }),
            ("entries[0].path", |b| {
                b.entries[0].path = "config/other.conf".to_string()
            }),
            ("entries[0].sha256", |b| {
                let mut chars: Vec<char> = b.entries[0].sha256.chars().collect();
                chars[0] = if chars[0] == '0' { '1' } else { '0' };
                b.entries[0].sha256 = chars.into_iter().collect();
            }),
        ];

        for (field, mutate) in mutations {
            let mut tampered = original.clone();
            mutate(&mut tampered);

            let path = dir.path().join(format!("tampered_{field}.json"));
            fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

            let err = load_and_verify_with_passphrase(&path, "secret").unwrap_err();
            assert_eq!(
                err.exit_code(),
                3,
                "tampering field '{field}' must return exit code 3, got {}",
                err.exit_code()
            );
        }
    }

    #[test]
    fn strips_windows_verbatim_prefix_for_display() {
        assert_eq!(
            scan::display_canonical_path(Path::new(r"\\?\C:\Users\HP\Desktop\lab")),
            r"C:\Users\HP\Desktop\lab"
        );
        assert_eq!(
            scan::display_canonical_path(Path::new(r"\\?\UNC\server\share\lab")),
            r"\\server\share\lab"
        );
        assert_eq!(
            scan::display_canonical_path(Path::new("/home/user/lab")),
            "/home/user/lab"
        );
    }
}
