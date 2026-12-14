param(
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ExpectedSrc = Join-Path $PSScriptRoot "expected.json"

$Bin = Join-Path $RepoRoot "target\release\tampertrace.exe"
if (-not (Test-Path $Bin)) {
    Write-Host "Building tampertrace (debug)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        & cargo build --quiet
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    $Bin = Join-Path $RepoRoot "target\debug\tampertrace.exe"
}

function Write-Utf8Lf {
    param(
        [string]$Path,
        [string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Invoke-TamperTrace {
    param(
        [string[]]$Arguments,
        [int]$ExpectedExit
    )
    & $Bin @Arguments
    $rc = $LASTEXITCODE
    Write-Host "-> Exit code: $rc (expected: $ExpectedExit)" -ForegroundColor Yellow
    if ($rc -ne $ExpectedExit) {
        throw "Unexpected exit code $rc (expected $ExpectedExit) for: tampertrace $($Arguments -join ' ')"
    }
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("tampertrace-demo-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
$LabDir = Join-Path $WorkDir "lab"
$BaselinePath = Join-Path $WorkDir "baseline.json"
$TamperedBaselinePath = Join-Path $WorkDir "baseline_tampered.json"
$ExportPath = Join-Path $WorkDir "baseline.sha256"
$JsonReportPath = Join-Path $WorkDir "report.json"
$HtmlReportPath = Join-Path $WorkDir "report.html"
$ExpectedPath = Join-Path $WorkDir "expected.json"

$PrevPassphrase = $env:TAMPERTRACE_PASSPHRASE
$env:TAMPERTRACE_PASSPHRASE = "demo-lab-passphrase"

try {
    Write-Host "=== TamperTrace Interactive Demo (Windows / PowerShell) ===" -ForegroundColor Cyan
    Write-Host "Workspace (temporary sample folder): $WorkDir"

    # Step 1: Create sample lab folder (never touching real files)
    New-Item -ItemType Directory -Path $LabDir -Force | Out-Null
    Copy-Item -Path $ExpectedSrc -Destination $ExpectedPath

    Write-Utf8Lf -Path (Join-Path $LabDir "config\app.conf") -Content "port=8080`nhost=127.0.0.1`n"
    Write-Utf8Lf -Path (Join-Path $LabDir "notes\readme.txt") -Content "Lab verification target folder.`n"
    Write-Utf8Lf -Path (Join-Path $LabDir "scripts\deploy.sh") -Content "#!/bin/sh`necho deploying`n"
    Write-Utf8Lf -Path (Join-Path $LabDir "data\empty.log") -Content ""

    Write-Host "`n[Step 1] Sample lab files created:" -ForegroundColor Green
    Get-ChildItem -Path $LabDir -Recurse -File | Sort-Object FullName | ForEach-Object {
        Write-Host ("  " + $_.FullName.Substring($LabDir.Length + 1))
    }

    # Step 2: Record baseline with OS utility (Get-FileHash) and TamperTrace
    Write-Host "`n[Step 2] Native Get-FileHash output vs TamperTrace init & export:" -ForegroundColor Green
    $nativeHashes = @{}
    Get-ChildItem -Path $LabDir -Recurse -File | Sort-Object FullName | ForEach-Object {
        $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $rel = $_.FullName.Substring($LabDir.Length + 1).Replace('\', '/')
        $nativeHashes[$rel] = $h
        Write-Host "$h  $rel"
    }

    Invoke-TamperTrace -Arguments @("init", $LabDir, "--baseline", $BaselinePath) -ExpectedExit 0
    Invoke-TamperTrace -Arguments @("export", "--baseline", $BaselinePath, "--out", $ExportPath) -ExpectedExit 0
    Write-Host "`nExported sha256sum-format file:" -ForegroundColor Cyan
    Get-Content -Path $ExportPath

    Write-Host "`nComparing Get-FileHash against TamperTrace export:" -ForegroundColor Cyan
    $matched = 0
    $mismatched = 0
    $exportedSeen = @{}
    foreach ($line in (Get-Content -Path $ExportPath)) {
        if ($line -match '^([0-9a-f]{64})  (.+)$') {
            $expHash = $Matches[1]
            $rel = $Matches[2]
            $exportedSeen[$rel] = $true
            if ($nativeHashes.ContainsKey($rel) -and $nativeHashes[$rel] -eq $expHash) {
                Write-Host "  MATCH     $rel ($($expHash.Substring(0, 12))...)"
                $matched++
            } else {
                $got = if ($nativeHashes.ContainsKey($rel)) { $nativeHashes[$rel] } else { "<missing>" }
                Write-Host "  MISMATCH  $rel (Get-FileHash=$got, export=$expHash)" -ForegroundColor Red
                $mismatched++
            }
        }
    }
    foreach ($rel in ($nativeHashes.Keys | Sort-Object)) {
        if (-not $exportedSeen.ContainsKey($rel)) {
            Write-Host "  MISMATCH  $rel (missing from export)" -ForegroundColor Red
            $mismatched++
        }
    }
    Write-Host "Comparison summary: $matched MATCH, $mismatched MISMATCH (out of $($nativeHashes.Count) files)." -ForegroundColor Cyan
    if ($mismatched -ne 0) {
        throw "Hash mismatch between Get-FileHash and TamperTrace export."
    }

    # Step 3: Clean check (expect exit code 0)
    Write-Host "`n[Step 3] Initial check (expect exit 0 - no changes):" -ForegroundColor Green
    Invoke-TamperTrace -Arguments @("check", $LabDir, "--baseline", $BaselinePath) -ExpectedExit 0

    # Step 4: Planned change (config/app.conf port 8080 -> 9090) (expect exit code 1)
    Write-Host "`n[Step 4] Applying planned change to config/app.conf (expect exit 1):" -ForegroundColor Green
    Write-Utf8Lf -Path (Join-Path $LabDir "config\app.conf") -Content "port=9090`nhost=127.0.0.1`n"
    $newConfHash = (Get-FileHash -LiteralPath (Join-Path $LabDir "config\app.conf") -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "Get-FileHash config/app.conf -> $newConfHash"
    Invoke-TamperTrace -Arguments @("check", $LabDir, "--baseline", $BaselinePath, "--expected", $ExpectedPath) -ExpectedExit 1

    # Step 5: Unplanned changes: edit, delete, and add a new file (expect exit code 2)
    Write-Host "`n[Step 5] Applying unplanned changes (modify + delete + new file) (expect exit 2):" -ForegroundColor Green
    Write-Utf8Lf -Path (Join-Path $LabDir "scripts\deploy.sh") -Content "#!/bin/sh`necho tampered`n"
    Remove-Item -Path (Join-Path $LabDir "data\empty.log")
    Write-Utf8Lf -Path (Join-Path $LabDir "scripts\rogue_script.txt") -Content "unexpected added file`n"

    Write-Host "`nChecking files listed in baseline.sha256 with Get-FileHash:" -ForegroundColor Cyan
    foreach ($line in (Get-Content -Path $ExportPath)) {
        if ($line -match '^([0-9a-f]{64})  (.+)$') {
            $expectedHash = $Matches[1]
            $rel = $Matches[2]
            $filePath = Join-Path $LabDir ($rel.Replace('/', '\'))
            if (-not (Test-Path -LiteralPath $filePath)) {
                Write-Host "  ${rel}: missing"
            } else {
                $actualHash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actualHash -eq $expectedHash) {
                    Write-Host "  ${rel}: OK"
                } else {
                    Write-Host "  ${rel}: FAILED"
                }
            }
        }
    }
    Write-Host "Notice: checking only baseline.sha256 misses scripts/rogue_script.txt, which is why TamperTrace scans the whole folder." -ForegroundColor DarkYellow

    Invoke-TamperTrace -Arguments @(
        "check", $LabDir,
        "--baseline", $BaselinePath,
        "--expected", $ExpectedPath,
        "--json", $JsonReportPath,
        "--html", $HtmlReportPath
    ) -ExpectedExit 2

    # Step 6: Show baseline metadata & tamper baseline copy to test HMAC (expect exit code 3)
    Write-Host "`n[Step 6] Verifying baseline display and HMAC tamper detection (expect exit 3):" -ForegroundColor Green
    Invoke-TamperTrace -Arguments @("show", "--baseline", $BaselinePath) -ExpectedExit 0

    $rawBaseline = Get-Content -Path $BaselinePath -Raw
    $tamperedBaseline = $rawBaseline.Replace("notes/readme.txt", "notes/forged.txt")
    Write-Utf8Lf -Path $TamperedBaselinePath -Content $tamperedBaseline
    Invoke-TamperTrace -Arguments @("check", $LabDir, "--baseline", $TamperedBaselinePath) -ExpectedExit 3

    # Step 7 & 8: Summarize outputs and open HTML report unless -NoOpen
    Write-Host "`n[Step 7] Generated artifacts:" -ForegroundColor Green
    Write-Host "  Baseline   : $BaselinePath"
    Write-Host "  Export     : $ExportPath"
    Write-Host "  JSON Report: $JsonReportPath"
    Write-Host "  HTML Report: $HtmlReportPath"

    if (-not $NoOpen) {
        Write-Host "`n[Step 8] Opening HTML report in default browser..." -ForegroundColor Green
        Start-Process $HtmlReportPath
    } else {
        Write-Host "`n[Step 8] -NoOpen specified; skipping browser launch." -ForegroundColor Cyan
    }

    Write-Host "`nDemo completed successfully with all expected exit codes (0, 1, 2, 3)." -ForegroundColor Cyan
}
finally {
    if ($null -eq $PrevPassphrase) {
        Remove-Item Env:TAMPERTRACE_PASSPHRASE -ErrorAction SilentlyContinue
    } else {
        $env:TAMPERTRACE_PASSPHRASE = $PrevPassphrase
    }
}
