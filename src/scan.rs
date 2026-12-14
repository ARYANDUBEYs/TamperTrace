use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::error::TamperTraceError;

/// Fixed 64 KiB read buffer so large files are streamed rather than loaded into memory.
const HASH_CHUNK_SIZE: usize = 64 * 1024;

/// A single regular file entry produced by scanning a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFile {
    pub path: String,
    pub sha256: String,
}

/// Complete result of scanning a target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    pub files: Vec<ScannedFile>,
    pub skipped_symlinks: Vec<String>,
}

/// Format a 32-byte SHA-256 digest as 64 lowercase hexadecimal characters.
fn format_digest_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Compute the SHA-256 hex digest of an in-memory byte slice (used in tests).
#[cfg(test)]
pub fn hash_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    format_digest_hex(&digest)
}

/// Stream a file in 64 KiB chunks and return its lowercase SHA-256 hex digest.
pub fn hash_file(path: &Path) -> Result<String, TamperTraceError> {
    let mut file = File::open(path).map_err(|err| {
        TamperTraceError::Operational(format!("cannot open '{}': {err}", path.display()))
    })?;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; HASH_CHUNK_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer).map_err(|err| {
            TamperTraceError::Operational(format!("cannot read '{}': {err}", path.display()))
        })?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let digest = hasher.finalize();
    Ok(format_digest_hex(&digest))
}

/// Convert a relative path inside the scanned directory into a sorted, UTF-8 `/` path.
fn relative_path_to_posix(rel: &Path) -> Result<String, TamperTraceError> {
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| {
                    TamperTraceError::Operational(format!(
                        "path contains invalid UTF-8: '{}'",
                        rel.display()
                    ))
                })?;
                if text.is_empty() || text.contains('/') || text.contains('\\') {
                    return Err(TamperTraceError::Operational(format!(
                        "unsupported path component in '{}'",
                        rel.display()
                    )));
                }
                parts.push(text);
            }
            _ => {
                return Err(TamperTraceError::Operational(format!(
                    "unexpected non-relative component in '{}'",
                    rel.display()
                )));
            }
        }
    }

    if parts.is_empty() {
        return Err(TamperTraceError::Operational(
            "empty relative path encountered during scan".to_string(),
        ));
    }

    Ok(parts.join("/"))
}

/// Validate a relative `/` path loaded from a baseline or expected-changes JSON file.
pub fn validate_relative_posix_path(path: &str) -> Result<(), TamperTraceError> {
    if path.is_empty() {
        return Err(TamperTraceError::Operational(
            "loaded file contains an empty path".to_string(),
        ));
    }
    if path.contains('\0') {
        return Err(TamperTraceError::Operational(
            "loaded file contains a NUL byte in path".to_string(),
        ));
    }
    if path.starts_with('/') || path.contains('\\') {
        return Err(TamperTraceError::Operational(format!(
            "loaded path must be relative with '/' separators: '{path}'"
        )));
    }

    let mut segments = path.split('/');
    let Some(first) = segments.next() else {
        return Err(TamperTraceError::Operational(
            "loaded file contains an empty path".to_string(),
        ));
    };

    // Reject Windows-style drive prefixes like "C:foo" on all operating systems.
    if first.len() >= 2 && first.as_bytes()[1] == b':' {
        return Err(TamperTraceError::Operational(format!(
            "loaded path must not contain a drive prefix: '{path}'"
        )));
    }

    for segment in std::iter::once(first).chain(segments) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(TamperTraceError::Operational(format!(
                "loaded path contains invalid or traversal segment: '{path}'"
            )));
        }
    }

    Ok(())
}

/// Check that a SHA-256 string consists of 64 lowercase hexadecimal digits.
pub fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Format a canonical path for human-readable display/storage without the Windows `\\?\` prefix.
pub fn display_canonical_path(path: &Path) -> String {
    let raw = path.display().to_string();
    if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc_rest}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        raw
    }
}

/// Resolve a path that may not exist yet by canonicalizing its deepest existing ancestor.
fn resolve_for_containment_check(path: &Path) -> Result<PathBuf, TamperTraceError> {
    if path.as_os_str().is_empty() {
        return Err(TamperTraceError::Operational(
            "output path must not be empty".to_string(),
        ));
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| {
                TamperTraceError::Operational(format!("cannot read current directory: {err}"))
            })?
            .join(path)
    };

    let mut existing = absolute.as_path();
    let mut missing_tail = Vec::new();

    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            TamperTraceError::Operational(format!(
                "cannot resolve parent directory for '{}'",
                path.display()
            ))
        })?;
        missing_tail.push(name.to_os_string());
        existing = existing.parent().ok_or_else(|| {
            TamperTraceError::Operational(format!(
                "cannot resolve existing ancestor for '{}'",
                path.display()
            ))
        })?;
    }

    let mut resolved = fs::canonicalize(existing).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot resolve path '{}': {err}",
            existing.display()
        ))
    })?;

    for part in missing_tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

/// Ensure an output artifact (baseline or report) does not lie inside the scanned folder.
pub fn ensure_outside_target_dir(
    target_dir: &Path,
    output_path: &Path,
    label: &str,
) -> Result<(), TamperTraceError> {
    let canonical_target = fs::canonicalize(target_dir).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot resolve target directory '{}': {err}",
            target_dir.display()
        ))
    })?;
    let resolved_output = resolve_for_containment_check(output_path)?;

    if resolved_output.starts_with(&canonical_target) {
        return Err(TamperTraceError::Operational(format!(
            "{label} path '{}' must not lie inside the scanned directory '{}'",
            output_path.display(),
            target_dir.display()
        )));
    }

    Ok(())
}

/// Recursively scan `target_dir` without following symbolic links, hashing every regular file.
pub fn scan_directory(target_dir: &Path) -> Result<ScanResult, TamperTraceError> {
    let root_meta = fs::symlink_metadata(target_dir).map_err(|err| {
        TamperTraceError::Operational(format!(
            "cannot access target directory '{}': {err}",
            target_dir.display()
        ))
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(TamperTraceError::Operational(format!(
            "target path '{}' is a symbolic link; pass the real directory instead",
            target_dir.display()
        )));
    }
    if !root_meta.is_dir() {
        return Err(TamperTraceError::Operational(format!(
            "target path '{}' is not a directory",
            target_dir.display()
        )));
    }

    let mut files = Vec::new();
    let mut skipped_symlinks = Vec::new();

    let walker = WalkDir::new(target_dir)
        .follow_links(false)
        .sort_by_file_name();

    for entry_res in walker {
        let entry = entry_res.map_err(|err| {
            TamperTraceError::Operational(format!("directory traversal failed: {err}"))
        })?;

        if entry.depth() == 0 {
            continue;
        }

        let rel_posix = relative_path_to_posix(entry.relative_path())?;

        if entry.path_is_symlink() {
            skipped_symlinks.push(rel_posix);
            continue;
        }

        let file_type = entry.file_type();
        if file_type.is_dir() {
            continue;
        }
        if !file_type.is_file() {
            return Err(TamperTraceError::Operational(format!(
                "unsupported non-regular file encountered: '{rel_posix}'"
            )));
        }

        let sha256 = hash_file(entry.path())?;
        files.push(ScannedFile {
            path: rel_posix,
            sha256,
        });
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    skipped_symlinks.sort();

    Ok(ScanResult {
        files,
        skipped_symlinks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn known_sha256_abc() {
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn empty_file_and_multichunk_file_hashes() {
        let dir = tempdir().unwrap();

        let empty_path = dir.path().join("empty.txt");
        fs::write(&empty_path, b"").unwrap();
        assert_eq!(
            hash_file(&empty_path).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let large_data: Vec<u8> = (0..(HASH_CHUNK_SIZE * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let large_path = dir.path().join("large.bin");
        fs::write(&large_path, &large_data).unwrap();
        assert_eq!(hash_file(&large_path).unwrap(), hash_bytes(&large_data));
    }

    #[test]
    fn scan_nested_and_spaces_sorted_with_posix_slashes() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("sub folder");
        fs::create_dir_all(&nested).unwrap();
        fs::write(dir.path().join("z file.txt"), b"zeta").unwrap();
        fs::write(nested.join("a note.txt"), b"alpha").unwrap();

        let result = scan_directory(dir.path()).unwrap();
        assert!(result.skipped_symlinks.is_empty());
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].path, "sub folder/a note.txt");
        assert_eq!(result.files[0].sha256, hash_bytes(b"alpha"));
        assert_eq!(result.files[1].path, "z file.txt");
        assert_eq!(result.files[1].sha256, hash_bytes(b"zeta"));
    }

    #[test]
    fn rejects_output_path_inside_scanned_directory() {
        let dir = tempdir().unwrap();
        let inside = dir.path().join("baseline.json");
        assert!(ensure_outside_target_dir(dir.path(), &inside, "baseline").is_err());

        let nested_inside = dir.path().join("reports").join("report.html");
        assert!(ensure_outside_target_dir(dir.path(), &nested_inside, "HTML report").is_err());

        let outside_dir = tempdir().unwrap();
        let outside = outside_dir.path().join("baseline.json");
        assert!(ensure_outside_target_dir(dir.path(), &outside, "baseline").is_ok());
    }
}
