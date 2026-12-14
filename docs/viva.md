# TamperTrace Viva Preparation (Q&A)

### 1. What problem does TamperTrace solve in plain English?
It takes a tamper-evident cryptographic snapshot (baseline) of all files inside a folder and later checks whether any file was added, changed, or deleted. It also lets you document planned maintenance changes in `expected.json` so expected updates are clearly separated from suspicious tampering.

### 2. Why didn't you just use `sha256sum -c` or `Get-FileHash` alone?
`sha256sum` and `Get-FileHash` are great at hashing individual files, and TamperTrace produces the exact same SHA-256 hashes. However, `sha256sum -c` only verifies files already listed in its input file: it completely ignores newly dropped files (like `rogue_script.txt` in our demo), doesn't separate expected vs unexpected changes with explanations, and has no built-in HMAC to detect if someone edited the saved hash list itself.

### 3. Why did you choose SHA-256 instead of MD5 or SHA-1?
Both MD5 and SHA-1 have practical collision attacks: an attacker can create two different files that produce the exact same MD5 or SHA-1 hash. If a file-integrity tool uses MD5 or SHA-1, a forged malicious file could match the baseline digest. SHA-256 has no known practical collision attacks and is standard across FIPS 180-4, `sha256sum`, and `Get-FileHash`.

### 4. What is the difference between a hash, an HMAC, and encryption?
- **Hash (SHA-256):** One-way fingerprint of bytes. Anyone can recompute it without a secret key.
- **HMAC (HMAC-SHA256):** A keyed integrity tag computed from data plus a secret key. Anyone can still read the file if it isn't encrypted, but nobody without the key can forge a valid tag after editing it.
- **Encryption:** Scrambles data so only someone with the key can read it (confidentiality).  
TamperTrace needs **integrity and authenticity** for the baseline, not secrecy of filenames, so it uses HMAC-SHA256 rather than encryption. (Inspecting filenames in `baseline.json` doesn't hurt, while editing them breaks the HMAC.)

### 5. Why use Argon2id to derive the HMAC key instead of `SHA-256(passphrase)`?
A fast hash like plain SHA-256 lets an attacker test billions of passphrase guesses per second on a GPU if they steal `baseline.json`. Argon2id is memory-hard and deliberately slow (`19456` KiB RAM, `2` iterations, plus a random 16-byte OS salt), making offline brute-force vastly slower and more expensive.

### 6. Why did you choose Rust for this project?
Rust gives compile-time memory safety without a garbage collector, compiles into one portable native binary, forces explicit handling of every I/O and crypto failure via `Result`, and supports `#![forbid(unsafe_code)]` (we disallow `unsafe` across the whole crate). That eliminates whole classes of buffer-overflow and use-after-free bugs, though it does **not** make software "unhackable" — logic bugs, weak passphrases, or compromised hosts can still defeat any tool.

### 7. Why does TamperTrace validate Argon2id parameters before running Argon2id?
The `kdf` fields (`memory_kib`, `iterations`, `parallelism`, `salt_hex`) sit inside `baseline.json`, which is **untrusted input until after HMAC verification**. If we trusted huge values before verifying the HMAC, a crafted file claiming `memory_kib = 4000000` could exhaust system RAM or freeze the machine before we even reached the HMAC check.

### 8. Why do wrong passphrase and tampered baseline give the exact same exit code (`3`) and message?
Because both situations fail at the exact same mathematical check: the computed HMAC does not match `hmac_sha256` in the file. The tool genuinely cannot tell which one happened, and returning one uniform message also avoids leaking oracle details to an attacker.

### 9. Why are there five specific exit codes (`0`, `1`, `2`, `3`, `4`), and why move `clap` errors from `2` to `4`?
Automation scripts inspect exit codes without parsing text:
- `0`: clean / no change
- `1`: expected changes only
- `2`: unexpected changes detected
- `3`: baseline authentication failed
- `4`: usage or operational error  
By default `clap` exits with code `2` for CLI typos. Leaving `clap` at `2` would make a mistyped flag look like unexpected file tampering to a script, so `main.rs` overrides `clap` parse errors (keeping `0` for `--help` and `--version`) to `4`.

### 10. Why read files in 64 KiB chunks instead of `std::fs::read`?
`std::fs::read` loads the entire file into RAM at once, so scanning a multi-gigabyte disk image could exhaust memory. Streaming 64 KiB chunks bounds memory to a few kilobytes regardless of file size, and produces the exact same SHA-256 digest because SHA-256 processes a stream sequentially chunk by chunk.

### 11. Why does TamperTrace skip symbolic links (`follow_links(false)`)?
A symlink inside the target directory could point outside the intended lab folder (even to huge virtual files like `/dev/zero`), or form a directory loop that causes infinite recursion. Skipping symlinks keeps scanning bounded to real regular files inside the chosen folder and records how many symlinks were skipped.

### 12. Why must the baseline live outside the target directory?
If `baseline.json` lived inside the scanned folder, `tampertrace init` couldn't hash the baseline before writing it, and on `check` the baseline itself would show up as an `ADDED` unexpected file. Keeping it outside also supports separating permissions (e.g., read-only backup storage).

### 13. Why does `tampertrace export` verify the HMAC before writing `baseline.sha256`?
Because an unverified `baseline.json` is untrusted. If `export` skipped HMAC verification, an attacker could inject forged hashes into `baseline.json`, wait for an admin to export it, and then `sha256sum -c` would say `"OK"` on compromised files.

### 14. Why compute HMAC over a custom binary format instead of hashing the JSON text directly?
JSON formatting (whitespace, indentation, key order) can change if someone pretty-prints or re-saves a file. Defining `canonical_auth_bytes` with fixed-width fields (`version`, lengths, UTF-8 bytes of `created_at`, `target_dir`, KDF params, salt, and sorted entries) guarantees unambiguous binding of every security-relevant field without length-extension/concatenation ambiguity.

### 15. What happens if someone omits `sha256` in `expected.json`?
That is a deliberate trade-off and known limitation: when `sha256` is omitted on a `MODIFIED` or `ADDED` rule, TamperTrace matches on `(path, change)` alone. An attacker altering that file during the change window would be classified `EXPECTED` (exit `1`). Pinning `sha256` fixes this because only exact approved content matches.

### 16. What if an `expected.json` change did NOT occur on disk (`planned_not_observed`)?
If the file is unchanged from the baseline, the folder is still in its known-good state. TamperTrace lists those planned-but-unapplied entries separately in the output/report without changing the exit code away from `0` (or whatever other real changes occurred), avoiding false tampering alarms.

### 17. Why does HTML reporting escape file names and reasons?
An attacker who can create a file or inject an `expected.json` reason could include HTML/JavaScript like `<script>alert(1)</script>` or quotes inside attributes. Opening an unescaped HTML report in a browser would execute that script (stored XSS). `escape_html` converts `&`, `<`, `>`, `"`, and `'` into safe HTML entities so they render strictly as text.

### 18. Why does `init` write to a temporary file first and rename, and require `--force`?
Writing directly to `baseline.json` could leave a truncated/corrupt JSON file if power fails or the process crashes mid-write. Writing to a sibling temp file first and renaming makes updates atomic at the directory entry level, and `--force` prevents accidentally wiping an existing good baseline.

### 19. How do you ensure `check` never silently modifies `baseline.json`?
In code, `cmd_check` only opens `baseline.json` with `fs::read` and never opens it for writing. In our integration test suite (`tests/cli.rs`), we capture the exact bytes of `baseline.json` before `check` and assert byte-for-byte equality after `check`.

### 20. Why does the canonical path helper strip `\\?\` on Windows?
`std::fs::canonicalize` on Windows returns extended-length verbatim paths like `\\?\C:\Users\...`. Those paths work internally, but look confusing in reports and fail some naive comparisons. `display_canonical_path` strips `\\?\` (and turns `\\?\UNC\` into `\\`) for clean, human-readable output while keeping canonical resolution.

### 21. Why does `tampertrace export` always write LF (`\n`) line endings even on Windows?
Linux `sha256sum -c` expects Unix LF line endings and can reject or misparse trailing `\r` characters as part of the filename if exported with CRLF (`\r\n`). Writing `\n` makes exported files work cleanly with `sha256sum -c`.

### 22. Why do both unit tests and integration tests exist in TamperTrace?
Unit tests inside `src/*.rs` test single functions fast (like SHA-256 of `"abc"`, KDF bounds, HTML escaping, and per-field HMAC tampering). Integration tests in `tests/cli.rs` execute the compiled `tampertrace` binary in real temporary folders to verify CLI wiring, exit codes `0`–`4`, stdin/env passphrase handling, and generated JSON/HTML files.

### 23. Why do empty files hash to `e3b0c44298fc1c14...` instead of all zeros?
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` is the mathematical SHA-256 digest of a zero-byte input after SHA-256's padding and initial hash constants (`IV`) are processed. Getting that exact hash proves our chunk loop handles zero iterations cleanly.

### 24. Why is `Zeroizing` used for the passphrase and derived key?
Normal Rust `String` and `[u8; 32]` variables leave secret bytes sitting in freed heap/stack memory until overwritten later. Wrapping them in `zeroize::Zeroizing` explicitly zeroes those bytes when they go out of scope, reducing the window where secrets remain in memory.

### 25. Could TamperTrace detect tampering if an attacker compromises root/Administrator on the machine?
Not reliably if the attacker also controls the verification environment or steals the passphrase from memory/env vars. Like any user-space integrity checker, TamperTrace works best when the baseline and verification happen from a trusted store or read-only snapshot, using an interactive passphrase unknown to the attacker.

### 26. Why does `load_expected_changes` reject duplicate paths and `..` path traversal?
Allowing `../outside.txt` or `/etc/passwd` makes no sense inside a baseline keyed by relative POSIX paths inside the target folder and could trick parsers or reports. Rejecting traversal, absolute paths, empty reasons, invalid hashes, and duplicate `(path, change)` rules keeps `expected.json` unambiguous and strict.

### 27. Why does `baseline.json` store `salt_hex` in plaintext? Doesn't that weaken Argon2id?
No — salts are not secrets; their job is to prevent precomputed rainbow tables and make identical passphrases derive completely different HMAC keys across different baselines. Even knowing the salt, an attacker still has to guess the secret passphrase through Argon2id.

### 28. What happens if two folders are compared on Windows vs Linux and a text file has the "same" text?
If Git or an editor converted line endings between CRLF (`\r\n`) on Windows and LF (`\n`) on Linux, the SHA-256 hashes will differ because SHA-256 hashes exact bytes. That is why our cross-platform demo explicitly writes UTF-8 with LF (`\n`) bytes so the hashes match identically on both OSes.
