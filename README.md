# TamperTrace

TamperTrace is a single-binary file-integrity verification CLI written in Rust for cybersecurity labs and audits. It builds on standard OS hashing tools (`Get-FileHash` on Windows, `sha256sum` on Linux) by adding:

- **Full-directory scanning** (detects **added** files, **modified** files, and **deleted** files — whereas `sha256sum -c` only checks files already listed).
- **Tamper-evident baselines** authenticated with **Argon2id + HMAC-SHA256** so an attacker cannot silently edit the saved hash list.
- **Expected-change classification** via an `expected.json` manifest (with optional pinned SHA-256 hashes and human-readable reasons).
- **Readable reports** in terminal output, structured JSON, and a standalone printable HTML report, plus **`sha256sum`-compatible export**.

---

## Quick Start (Install from Zero)

### Windows
1. Install the Rust toolchain (`rustup`, `rustc`, `cargo`) from [rust-lang.org/tools/install](https://www.rust-lang.org/tools/install).
2. Open PowerShell in the project folder and build the release binary:
   ```powershell
   cargo build --release
   ```
3. Run the tool:
   ```powershell
   .\target\release\tampertrace.exe --help
   ```
4. Run the interactive Windows demo (uses an isolated temporary folder under `%TEMP%`, never your real files):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\demo\demo.ps1
   ```

### Linux
1. Install `build-essential` (or equivalent C linker/gcc) and Rust via `rustup`:
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
2. Build the release binary:
   ```bash
   cargo build --release
   ```
3. Run the tool:
   ```bash
   ./target/release/tampertrace --help
   ```
4. Run the Linux demo script (uses a temporary `mktemp -d` folder and compares directly with `sha256sum -c`):
   ```bash
   chmod +x ./demo/demo.sh
   ./demo/demo.sh
   ```

---

## Commands & Examples

> **Important:** Store the baseline file **outside** the folder you are scanning. `tampertrace init` and `tampertrace check` refuse baselines placed inside the target folder (exit code `4`).

### 1. `init` — Record a signed baseline
Prompts twice (hidden input) for a passphrase, hashes all regular files in 64 KiB chunks (skipping symbolic links), derives an Argon2id key, and writes the HMAC-SHA256-protected baseline atomically:
```bash
tampertrace init ./lab --baseline ./baseline.json
```
Pass `--force` to overwrite an existing baseline file:
```bash
tampertrace init ./lab --baseline ./baseline.json --force
```

### 2. `check` — Scan, compare, and document changes
Authenticates the baseline first (does not modify the baseline or scanned files), scans the folder, compares against the baseline, and optionally classifies expected changes and writes JSON/HTML reports:
```bash
tampertrace check ./lab --baseline ./baseline.json
```
With planned changes and reports:
```bash
tampertrace check ./lab \
  --baseline ./baseline.json \
  --expected ./expected.json \
  --json ./report.json \
  --html ./report.html
```

### 3. `show` — Verify and print baseline contents
Prompts for the passphrase, verifies the HMAC-SHA256 tag, and displays baseline metadata plus every recorded hash:
```bash
tampertrace show --baseline ./baseline.json
```

### 4. `export` — Export hashes in `sha256sum` format
Prompts for the passphrase, **verifies the HMAC-SHA256 tag first**, and writes `<64-hex-hash>  <relative-posix-path>` lines with Unix LF (`\n`) endings so Linux `sha256sum -c` can check them directly:
```bash
tampertrace export --baseline ./baseline.json --out ./baseline.sha256
# On Linux inside the target folder:
sha256sum -c ../baseline.sha256
```

---

## `expected.json` Format

`--expected` takes a JSON array of planned changes:

```json
[
  {
    "path": "config/app.conf",
    "change": "MODIFIED",
    "sha256": "c637d1cc42b67408ddd3fc25bc61de255d5a3ac5225f7926fe777ff44eaed440",
    "reason": "Updated server port from 8080 to 9090 during scheduled maintenance"
  }
]
```

- `path`: Relative POSIX-style path inside the target folder (`.` / `..` / absolute paths are rejected).
- `change`: `"ADDED"`, `"MODIFIED"`, or `"DELETED"`.
- `sha256` *(optional for `ADDED`/`MODIFIED`, must be omitted/`null` for `DELETED`)*: Exact 64-character lowercase hex digest expected after the change.
- `reason`: Non-empty explanation shown in CLI, JSON, and HTML reports.

> **Security Warning (Unpinned `expected.json`):**  
> If you omit `sha256` on a `MODIFIED` or `ADDED` entry, TamperTrace matches only on `(path, change)`. An attacker who tampers with that approved file during the change window would still be classified as `EXPECTED` (exit code `1`). Always pin the approved `sha256` whenever the resulting file content is known ahead of time.

---

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | No changes detected (baseline verified cleanly) |
| `1` | Only **expected** changes detected |
| `2` | At least one **unexpected** change detected (`ADDED`, `MODIFIED`, or `DELETED`) |
| `3` | Baseline authentication failed (wrong passphrase **or** tampered baseline file) |
| `4` | Usage or operational error (invalid CLI arguments, missing files, invalid JSON, baseline inside target directory, path traversal) |

*(Note: `clap` normally exits with code `2` on CLI syntax errors; TamperTrace remaps argument errors to `4` so scripts never mistake a typo for file tampering.)*

---

## Passphrase Handling & `TAMPERTRACE_PASSPHRASE`

By default, TamperTrace reads the passphrase interactively with terminal echo disabled (`rpassword`).

For automated scripts and demos, you can set the `TAMPERTRACE_PASSPHRASE` environment variable. **Security trade-off:** environment variables can be visible to other processes running under the same user, inherited by child processes, or saved in shell history/scripts. Use interactive hidden prompts for real deployments, and reserve `TAMPERTRACE_PASSPHRASE` for automated testing or disposable demos.

---

## Troubleshooting

- **Exit code `3` ("wrong passphrase or tampered baseline file"):**  
  TamperTrace deliberately returns the exact same error and exit code whether you mistyped the passphrase or someone edited a byte of `baseline.json`. Verify you are using the original passphrase and an unmodified baseline file.
- **Exit code `4` ("baseline file must be outside the target directory"):**  
  Move `--baseline` into a parent or sibling folder outside the folder being verified.
- **Exit code `4` when overwriting a baseline with `init`:**  
  Add `--force` only if you intentionally want to replace an older baseline.
- **Windows vs Linux line endings (`\r\n` vs `\n`):**  
  SHA-256 hashes raw bytes. If a text file is saved with CRLF on Windows and LF on Linux, its hash will differ even when the text looks identical.
- **Symbolic links skipped:**  
  TamperTrace deliberately skips symbolic links (`follow_links(false)`) to avoid hashing files outside the chosen directory or following symlink loops.
