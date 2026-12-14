#!/usr/bin/env bash
set -euo pipefail

NO_OPEN=0
if [ "${1:-}" = "--no-open" ]; then
    NO_OPEN=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EXPECTED_SRC="$SCRIPT_DIR/expected.json"

BIN="$REPO_ROOT/target/release/tampertrace"
if [ ! -x "$BIN" ]; then
    echo "Building tampertrace (debug)..."
    (cd "$REPO_ROOT" && cargo build --quiet)
    BIN="$REPO_ROOT/target/debug/tampertrace"
fi

run_tt() {
    local expected_exit="$1"
    shift
    local rc=0
    "$BIN" "$@" || rc=$?
    echo "-> Exit code: $rc (expected: $expected_exit)"
    if [ "$rc" -ne "$expected_exit" ]; then
        echo "ERROR: expected exit code $expected_exit, got $rc" >&2
        exit 1
    fi
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tampertrace-demo.XXXXXX")"
LAB_DIR="$WORK_DIR/lab"
BASELINE="$WORK_DIR/baseline.json"
TAMPERED_BASELINE="$WORK_DIR/baseline_tampered.json"
EXPORT_FILE="$WORK_DIR/baseline.sha256"
JSON_REPORT="$WORK_DIR/report.json"
HTML_REPORT="$WORK_DIR/report.html"
EXPECTED_FILE="$WORK_DIR/expected.json"

PREV_SET=0
PREV_PASS=""
if [ "${TAMPERTRACE_PASSPHRASE+x}" = "x" ]; then
    PREV_SET=1
    PREV_PASS="$TAMPERTRACE_PASSPHRASE"
fi
cleanup_env() {
    if [ "$PREV_SET" -eq 1 ]; then
        export TAMPERTRACE_PASSPHRASE="$PREV_PASS"
    else
        unset TAMPERTRACE_PASSPHRASE || true
    fi
}
trap cleanup_env EXIT
export TAMPERTRACE_PASSPHRASE="demo-lab-passphrase"

echo "=== TamperTrace Interactive Demo (Linux / Bash) ==="
echo "Workspace (temporary sample folder): $WORK_DIR"

# Step 1: Create sample lab folder
mkdir -p "$LAB_DIR/config" "$LAB_DIR/notes" "$LAB_DIR/scripts" "$LAB_DIR/data"
cp "$EXPECTED_SRC" "$EXPECTED_FILE"

printf 'port=8080\nhost=127.0.0.1\n' > "$LAB_DIR/config/app.conf"
printf 'Lab verification target folder.\n' > "$LAB_DIR/notes/readme.txt"
printf '#!/bin/sh\necho deploying\n' > "$LAB_DIR/scripts/deploy.sh"
: > "$LAB_DIR/data/empty.log"

echo ""
echo "[Step 1] Sample lab files created:"
(cd "$LAB_DIR" && find . -type f | sort | sed 's|^\./|  |')

# Step 2: Native sha256sum vs TamperTrace init & export
echo ""
echo "[Step 2] Native sha256sum output vs TamperTrace init & export:"
(cd "$LAB_DIR" && find . -type f | sort | sed 's|^\./||' | xargs sha256sum)

run_tt 0 init "$LAB_DIR" --baseline "$BASELINE"
run_tt 0 export --baseline "$BASELINE" --out "$EXPORT_FILE"

echo ""
echo "Verifying exported hashes with native sha256sum -c:"
(cd "$LAB_DIR" && sha256sum -c "$EXPORT_FILE")

# Step 3: Clean check (expect exit 0)
echo ""
echo "[Step 3] Initial check (expect exit 0 - no changes):"
run_tt 0 check "$LAB_DIR" --baseline "$BASELINE"

# Step 4: Planned change (expect exit 1)
echo ""
echo "[Step 4] Applying planned change to config/app.conf (expect exit 1):"
printf 'port=9090\nhost=127.0.0.1\n' > "$LAB_DIR/config/app.conf"
(cd "$LAB_DIR" && sha256sum config/app.conf)
run_tt 1 check "$LAB_DIR" --baseline "$BASELINE" --expected "$EXPECTED_FILE"

# Step 5: Unplanned changes: modify + delete + new file (expect exit 2)
echo ""
echo "[Step 5] Applying unplanned changes (modify + delete + new file) (expect exit 2):"
printf '#!/bin/sh\necho tampered\n' > "$LAB_DIR/scripts/deploy.sh"
rm "$LAB_DIR/data/empty.log"
printf 'unexpected added file\n' > "$LAB_DIR/scripts/rogue_script.txt"

echo "Showing what native sha256sum -c reports (notice it does NOT report scripts/rogue_script.txt):"
(cd "$LAB_DIR" && sha256sum -c "$EXPORT_FILE" || true)

run_tt 2 check "$LAB_DIR" \
    --baseline "$BASELINE" \
    --expected "$EXPECTED_FILE" \
    --json "$JSON_REPORT" \
    --html "$HTML_REPORT"

# Step 6: Show baseline & tamper baseline copy (expect exit 3)
echo ""
echo "[Step 6] Verifying baseline display and HMAC tamper detection (expect exit 3):"
run_tt 0 show --baseline "$BASELINE"

sed 's|notes/readme.txt|notes/forged.txt|' "$BASELINE" > "$TAMPERED_BASELINE"
run_tt 3 check "$LAB_DIR" --baseline "$TAMPERED_BASELINE"

# Step 7 & 8: Summarize & open HTML report
echo ""
echo "[Step 7] Generated artifacts:"
echo "  Baseline   : $BASELINE"
echo "  Export     : $EXPORT_FILE"
echo "  JSON Report: $JSON_REPORT"
echo "  HTML Report: $HTML_REPORT"

if [ "$NO_OPEN" -eq 0 ] && command -v xdg-open >/dev/null 2>&1; then
    echo ""
    echo "[Step 8] Opening HTML report..."
    xdg-open "$HTML_REPORT" >/dev/null 2>&1 &
else
    echo ""
    echo "[Step 8] Skipping browser open (run without --no-open with xdg-open available to open automatically)."
fi

echo ""
echo "Demo completed successfully with all expected exit codes (0, 1, 2, 3)."
