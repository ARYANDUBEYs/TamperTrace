# TamperTrace: File-Integrity Verification Using SHA-256

## 1. Abstract

File integrity verification ensures that critical configuration files, scripts, and lab artifacts have not been unexpectedly modified, deleted, or injected. While standard operating system utilities such as `Get-FileHash` (Windows) and `sha256sum` (Linux) compute accurate SHA-256 digests, manual hash comparison is error-prone: checking a saved hash list ignores newly added files, offers no built-in way to distinguish planned maintenance from tampering, and fails silently if an attacker edits the hash list itself. **TamperTrace** is a single-binary Rust command-line tool designed to automate and strengthen this workflow. It computes chunked SHA-256 hashes compatible with `Get-FileHash` and `sha256sum`, authenticates the baseline file using **Argon2id** key derivation and **HMAC-SHA256**, scans entire directory trees for additions, modifications, and deletions, classifies each change as `EXPECTED` or `UNEXPECTED` against a change manifest, and produces terminal, JSON, and printable HTML audit reports.

---

## 2. Objective

The project implements and documents the file-integrity verification task:

> *"Use an existing file-integrity or hashing utility to record and compare hashes of selected lab files. Document any changes and explain whether they were expected."*

Specifically, TamperTrace satisfies every part of this objective:
1. Demonstrates native OS utilities (`Get-FileHash` on Windows, `sha256sum` on Linux) and proves byte-for-byte hash parity via `tampertrace export`.
2. Operates on a selected target directory stored independently of the baseline file.
3. Detects all filesystem changes — **ADDED**, **MODIFIED**, and **DELETED** — without overlooking newly dropped files.
4. Documents every change and classifies whether it was **EXPECTED** or **UNEXPECTED** with explicit operator reasons and pinned expected hashes.

---

## 3. Tools Used

| Component | Version / Details | Role in Project |
| :--- | :--- | :--- |
| **Rust Toolchain** | `rustc 1.92.0`, `cargo 1.92.0` (`stable-x86_64-pc-windows-gnu`) | Compiles a single native CLI binary with `#![forbid(unsafe_code)]` |
| **Windows OS Utility** | PowerShell `5.1` (`Get-FileHash -Algorithm SHA256`) | Native baseline reference and verification comparison on Windows |
| **Linux OS Utility** | `sha256sum` (`demo/demo.sh`) | Standard Linux hash utility interoperable with `tampertrace export` |
| **Cryptographic Crates** | `sha2 0.11.3`, `hmac 0.13.0`, `argon2 0.6.0`, `getrandom 0.4.4`, `zeroize 1.9.2` | SHA-256 hashing, HMAC-SHA256 authentication, Argon2id KDF, OS CSPRNG, memory zeroization |
| **CLI & Data Crates** | `clap 4.6.10`, `serde 1.0.230`, `serde_json 1.0.157`, `walkdir 3.1.1`, `chrono 0.4.46`, `rpassword 7.5.5`, `thiserror 2.0.21` | CLI parsing, JSON serialization, non-following directory walk, hidden prompt, structured errors |

---

## 4. Theory

### 4.1 Cryptographic Hash Functions (SHA-256)
A cryptographic hash function $H(m)$ maps an arbitrary-length byte stream $m$ to a fixed 256-bit (32-byte, 64-hex-character) digest. SHA-256 (FIPS 180-4) provides three core properties needed for integrity checking:
- **Preimage resistance:** Given a digest $h$, it is computationally infeasible to find any input $m$ with $H(m) = h$.
- **Second-preimage resistance:** Given a legitimate file $m_1$, it is infeasible to craft a modified file $m_2 \ne m_1$ with $H(m_2) = H(m_1)$.
- **Collision resistance & avalanche effect:** Flipping a single bit anywhere in a file dramatically changes roughly half the output bits.

TamperTrace streams each file in 64 KiB chunks into SHA-256 rather than loading entire files into RAM, producing identical digests while maintaining bounded memory usage.

### 4.2 Message Authentication Codes (HMAC-SHA256)
A plain SHA-256 baseline protects files only if the baseline itself cannot be altered. An attacker with access to an unauthenticated `baseline.sha256` file could modify `scripts/deploy.sh` and replace its recorded digest in the baseline. **HMAC-SHA256** (RFC 2104) computes a keyed tag:

$$\text{HMAC}(K, \text{data}) = \text{SHA-256}\big((K' \oplus \text{opad}) \,\|\, \text{SHA-256}((K' \oplus \text{ipad}) \,\|\, \text{data})\big)$$

Without the secret key $K$, an attacker cannot recompute a valid tag after modifying the baseline's `version`, `created_at`, `target_dir`, KDF settings, salt, file paths, or recorded hashes. TamperTrace serializes these fields in a deterministic binary format with length prefixes before computing and constant-time verifying (`verify_slice`) the tag.

### 4.3 Password-Based Key Derivation (Argon2id)
Humans choose passphrases rather than random 256-bit keys. Deriving $K = \text{SHA-256}(\text{passphrase})$ would let an attacker with a copy of `baseline.json` brute-force billions of guesses per second on GPUs. **Argon2id** (RFC 9106) is a memory-hard KDF combining data-dependent and data-independent memory passes alongside a 16-byte random OS salt (`getrandom`), forcing attackers to pay significant memory and time cost per guess (`m = 19456` KiB, `t = 2`, `p = 1`). Before running Argon2id on untrusted file metadata, TamperTrace enforces safe parameter bounds (`memory_kib` 1024–262144, `iterations` 1–20, `parallelism` 1–8) to prevent denial-of-service via tampered KDF parameters.

---

## 5. System Design

```text
+-----------------------------------------------------------------------------+
|                               TamperTrace CLI                               |
|  Commands: init | check | show | export    (Exit codes: 0, 1, 2, 3, 4)      |
+--------+---------------------+------------------------+---------------------+
         |                     |                        |
         v                     v                        v
  [Directory Scanner]   [Baseline Auth Layer]    [Change Classifier]
  - WalkDir (no symlink)- Validate KDF bounds    - Compare baseline vs disk
  - 64 KiB SHA-256      - Argon2id(pass, salt)   - Match against expected.json
  - POSIX rel paths     - Canonical byte stream    (path, kind, optional sha256)
  - Outside-target chk  - Verify HMAC-SHA256     - Mark EXPECTED / UNEXPECTED
         |                     |                        |
         +---------------------+------------------------+
                               |
                               v
                      [Report & Export Layer]
                      - Terminal summary (exit 0/1/2/3/4)
                      - Structured JSON report (--json)
                      - Escaped offline HTML report (--html)
                      - Verified sha256sum export (export --out)
```

---

## 6. Procedure

An isolated sample workspace was created via `demo/demo.ps1` (without modifying any real user files) containing four files: `config/app.conf`, `data/empty.log`, `notes/readme.txt`, and `scripts/deploy.sh`.

1. **Native Utility Baseline (`Get-FileHash`) & `tampertrace init` / `export`:**
   - Computed SHA-256 digests directly with PowerShell `Get-FileHash -Algorithm SHA256`.
   - Initialized `baseline.json` using `tampertrace init` and exported `baseline.sha256` using `tampertrace export`.
   - `[INSERT SCREENSHOT: Step 1 & Step 2 showing Get-FileHash output matching tampertrace export]`
2. **Baseline Verification (`check` clean state):**
   - Ran `tampertrace check` against the unmodified folder and confirmed exit code `0`.
3. **Planned Change (`expected.json`):**
   - Updated `config/app.conf` (`port=8080` to `port=9090`), pinned its new SHA-256 (`c637d1cc42b67408ddd3fc25bc61de255d5a3ac5225f7926fe777ff44eaed440`) and maintenance reason in `expected.json`, and ran `tampertrace check --expected` (exit code `1`).
   - `[INSERT SCREENSHOT: Step 4 showing config/app.conf marked EXPECTED with exit code 1]`
4. **Unplanned Changes (Modify, Delete, Add):**
   - Modified `scripts/deploy.sh`, deleted `data/empty.log`, and added `scripts/rogue_script.txt`.
   - Ran `tampertrace check --expected ... --json ... --html ...` and observed exit code `2`.
   - `[INSERT SCREENSHOT: Step 5 terminal output with EXPECTED and UNEXPECTED entries and exit code 2]`
5. **Baseline Authentication & Tamper Detection:**
   - Verified `tampertrace show` (exit code `0`), then replaced `notes/readme.txt` with `notes/forged.txt` in a copy of `baseline.json` and confirmed exit code `3`.
   - `[INSERT SCREENSHOT: Step 6 HMAC verification failure with exit code 3]`
6. **Printable Audit Report:**
   - Opened `report.html` in a browser to inspect color/text status badges and print layout.
   - `[INSERT SCREENSHOT: report.html opened in browser]`

*(Note: `demo/demo.sh` provides the equivalent Linux procedure using `sha256sum -c`; `sha256sum` was not executed directly because testing was performed on Windows 11.)*

---

## 7. Results

The following real output was captured verbatim from executing `powershell -ExecutionPolicy Bypass -File .\demo\demo.ps1 -NoOpen` on Windows:

```text
[Step 2] Native Get-FileHash output vs TamperTrace init & export:
fb3f95323c4853dfd59209e46e3d872c3e0027ed73718fca83b83e48856ee635  config/app.conf
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  data/empty.log
db38cd6225d81314702e770e88f514651adc9056f14ab79d72acc34dde7d857d  notes/readme.txt
f06780cea5d2adda12fcadf13003031e1577023d11f2d6c0555862e7aed74561  scripts/deploy.sh
Baseline written to 'C:\Users\HP\AppData\Local\Temp\tampertrace-demo-20261214-212153\baseline.json' (4 file(s), 0 symlink(s) skipped).
-> Exit code: 0 (expected: 0)
Exported 4 hash(es) in sha256sum format to 'C:\Users\HP\AppData\Local\Temp\tampertrace-demo-20261214-212153\baseline.sha256'.
-> Exit code: 0 (expected: 0)

Exported sha256sum-format file:
fb3f95323c4853dfd59209e46e3d872c3e0027ed73718fca83b83e48856ee635  config/app.conf
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  data/empty.log
db38cd6225d81314702e770e88f514651adc9056f14ab79d72acc34dde7d857d  notes/readme.txt
f06780cea5d2adda12fcadf13003031e1577023d11f2d6c0555862e7aed74561  scripts/deploy.sh

[Step 3] Initial check (expect exit 0 - no changes):
Summary          : 4 unchanged, 0 added, 0 modified, 0 deleted
Result: No changes detected.
-> Exit code: 0 (expected: 0)

[Step 4] Applying planned change to config/app.conf (expect exit 1):
Get-FileHash config/app.conf -> c637d1cc42b67408ddd3fc25bc61de255d5a3ac5225f7926fe777ff44eaed440
Summary          : 3 unchanged, 0 added, 1 modified, 0 deleted
[EXPECTED] MODIFIED config/app.conf (old=fb3f95323c48..., new=c637d1cc42b6...) -- Updated server port from 8080 to 9090 during scheduled maintenance
Result: Only expected changes detected.
-> Exit code: 1 (expected: 1)

[Step 5] Applying unplanned changes (modify + delete + new file) (expect exit 2):
Summary          : 1 unchanged, 1 added, 2 modified, 1 deleted
[EXPECTED] MODIFIED config/app.conf (old=fb3f95323c48..., new=c637d1cc42b6...) -- Updated server port from 8080 to 9090 during scheduled maintenance
[UNEXPECTED] DELETED data/empty.log (old=e3b0c44298fc..., new=-) -- Not listed in expected changes
[UNEXPECTED] MODIFIED scripts/deploy.sh (old=f06780cea5d2..., new=7e40d73947de...) -- Not listed in expected changes
[UNEXPECTED] ADDED scripts/rogue_script.txt (old=-, new=0146796fd7c8...) -- Not listed in expected changes
Result: UNEXPECTED changes detected!
-> Exit code: 2 (expected: 2)

[Step 6] Verifying baseline display and HMAC tamper detection (expect exit 3):
HMAC-SHA256      : 1e432679ebb0ad24faa81f02997a15c57c32ec6e4e47c94bc0d48b45a5359dfc (verified)
-> Exit code: 0 (expected: 0)
error: baseline authentication failed: wrong passphrase or tampered baseline file (HMAC verification failed; both look the same)
-> Exit code: 3 (expected: 3)
```

Every `Get-FileHash` digest matched TamperTrace's `export` and `show` output identically (for example, `empty.log` hashed to the standard SHA-256 empty-input digest `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).

---

## 8. Explanation of Each Change

| File Path | Change Type | Old SHA-256 (prefix) | New SHA-256 (prefix) | Classification | Explanation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `config/app.conf` | `MODIFIED` | `fb3f95323c48...` | `c637d1cc42b6...` | **EXPECTED** | Server port intentionally changed from `8080` to `9090`; path, change type, and exact post-change digest matched `expected.json`. |
| `data/empty.log` | `DELETED` | `e3b0c44298fc...` | `-` | **UNEXPECTED** | File disappeared from target folder and no `DELETED` entry existed in `expected.json`. |
| `scripts/deploy.sh` | `MODIFIED` | `f06780cea5d2...` | `7e40d73947de...` | **UNEXPECTED** | Unauthorized script edit (`echo deploying` replaced with `echo tampered`); not approved in `expected.json`. |
| `scripts/rogue_script.txt` | `ADDED` | `-` | `0146796fd7c8...` | **UNEXPECTED** | Newly created file not present in baseline and not declared in `expected.json`; classic blind spot of `sha256sum -c`. |

---

## 9. Limitations

1. **Point-in-time detection (TOCTOU gap):** TamperTrace is an on-demand scanner, not a kernel/filesystem audit daemon. Modifications made and reverted between two `check` runs are not observed.
2. **Passphrase & `TAMPERTRACE_PASSPHRASE` dependency:** Baseline tamper evidence depends on keeping the passphrase secret and strong; weak passphrases remain vulnerable to offline brute force, and supplying `TAMPERTRACE_PASSPHRASE` via environment variables exposes it to processes/logs reading the environment.
3. **Unpinned `expected.json` limitation:** If an operator omits the optional `sha256` field in `expected.json`, any malicious edit matching the approved `(path, change)` is labeled `EXPECTED` (exit code `1`).
4. **Content-only verification (no metadata or symlinks):** TamperTrace hashes regular file bytes only. It deliberately skips symbolic links and does not monitor POSIX permissions, Windows ACLs, ownership, or timestamps.
5. **Detection rather than prevention:** A user or attacker with write access can still edit or delete files or replace `baseline.json` (causing exit code `3`); TamperTrace detects tampering rather than blocking writes, and cannot distinguish a mistyped passphrase from a modified baseline file.

---

## 10. Recommendations

- Store `baseline.json` and `expected.json` on read-only or separate administrative storage (for example, write-once media or a central admin server) rather than on the same writable host directory.
- Always pin the approved `"sha256"` digest in `expected.json` whenever a planned change's exact file bytes are known.
- Use a long, unique passphrase entered interactively via terminal prompt rather than `TAMPERTRACE_PASSPHRASE` in production, and run scheduled `tampertrace check` jobs with automated alerting on exit codes `2`, `3`, and `4`.

---

## 11. References

1. National Institute of Standards and Technology (NIST), *FIPS PUB 180-4: Secure Hash Standard (SHS)*, 2015.
2. H. Krawczyk, M. Bellare, R. Canetti, *RFC 2104: HMAC: Keyed-Hashing for Message Authentication*, IETF, 1997.
3. A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, *RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, IETF, 2021.
4. Rust Language Documentation, *The Rust Programming Language*, [https://doc.rust-lang.org/](https://doc.rust-lang.org/).
5. Microsoft PowerShell Documentation, *Get-FileHash*, Microsoft Learn, and GNU Coreutils Manual, *sha256sum*.
