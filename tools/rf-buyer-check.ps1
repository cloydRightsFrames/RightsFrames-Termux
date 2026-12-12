# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  One-command check of the RightsFrames node's published record, for Windows.

.DESCRIPTION
  Sets up a private Python environment for the verifier (cryptography only,
  hash-pinned, kept in %LOCALAPPDATA%\RightsFrames, outside the checkout),
  fetches the node's rf-node-pins branch, verifies every daily append-only proof
  against every pin and every RFC 3161 time-stamp against the pinned authority
  roots, checks the witness-cosigned checkpoints of the anchor log against the
  pins, checks that the branch was only ever appended to, runs the tamper demo,
  and opens an HTML report. The report says which evidence rests on which
  signature algorithms, and which of it holds against a quantum computer.

  Everything runs on this computer. Nothing is uploaded; the only network use is
  git fetch, the package download on first run, and reading GitHub's public
  branch rules.

  Needs Git for Windows and Python 3.10 or later:
    winget install --id Git.Git -e
    winget install --id Python.Python.3.12 -e

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1

.EXAMPLE
  # Later: show that nothing published up to the last check was rewritten
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -Since 0123abcd...

.EXAMPLE
  # Require cosignatures from the witnesses you trust (their verifier keys)
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -Witness KEY1,KEY2

.EXAMPLE
  # Also fail when the node has not published a time-stamped anchor for 36 hours
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -MaxAgeHours 36

.EXAMPLE
  # Count only evidence a quantum computer could not forge
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -PqOnly

.EXAMPLE
  # Count only time-stamps whose authority's certificate is shown to be unrevoked
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -RequireRevocationEvidence

.EXAMPLE
  # Fail on any replacement of a lost next-key kit other than the one at anchor 120
  powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -KnownKitReplacements 120

.NOTES
  Exit codes: 0 the record verifies; 1 a check failed (with -MaxAgeHours: or the
  record is out of date) or there is nothing to verify yet; 2 the check could not
  run.
#>
[CmdletBinding()]
param(
    # Checkout to check from (default: the one holding this script).
    [string]$Repo,
    # The tip a previous check reported; it must still be in the history.
    [string]$Since,
    # A python.exe (3.10+) to use instead of searching for one.
    [string]$Python,
    # Report directory (default: <repo>\.rf-buyer-check).
    [string]$OutDir,
    # Pinned time-stamping authority roots, PEM (default: verifier\tsa-roots.pem).
    [string]$TsaRoots,
    # Verifier keys of the witnesses you trust, comma-separated: -Witness KEY1,KEY2.
    [string[]]$Witness,
    # How many of the -Witness witnesses must have cosigned (default: all of them).
    [int]$WitnessQuorum,
    # Fail unless the newest signed anchor, and the newest time-stamped one, are at
    # most this many hours old.
    [double]$MaxAgeHours,
    # Count only post-quantum evidence: time-stamps and witness cosignatures, which
    # rest on classical signatures, are shown but can only fail the check.
    [switch]$PqOnly,
    # Count only time-stamps published with revocation evidence (an OCSP response or
    # CRL) showing the authority's certificate was good when it signed.
    [switch]$RequireRevocationEvidence,
    # The lost-kit replacements you know the owner made (anchor numbers, comma-separated),
    # or none: any other replacement fails the check.
    [string]$KnownKitReplacements,
    # Use the Python as it is: no private environment, no package install.
    [switch]$SkipInstall,
    [switch]$SkipDemo,
    [switch]$SkipGitHub,
    [switch]$NoFetch,
    # Do not open the HTML report.
    [switch]$NoOpen,
    # Print the JSON report instead of the summary.
    [switch]$Json
)

Set-StrictMode -Version 2.0
# Native tools report through exit codes, which are checked one by one. 'Stop'
# would turn harmless stderr output into errors on Windows PowerShell 5.1.
$ErrorActionPreference = 'Continue'

$MinMajor = 3
$MinMinor = 10

function Write-Step([string]$Text) { Write-Host "  - $Text" }
function Stop-Check([string]$Text) {
    Write-Host "rf-buyer-check: $Text" -ForegroundColor Red
    exit 2
}

function Test-OnWindows {
    return [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
}

# Returns @{ Exe; Args; Version } for a Python 3.10+ interpreter, or $null.
function Find-Python {
    $candidates = @()
    if ($Python) {
        $candidates += , @($Python)
    } else {
        if (Get-Command py -ErrorAction SilentlyContinue) { $candidates += , @('py', '-3') }
        foreach ($name in @('python', 'python3')) {
            if (Get-Command $name -ErrorAction SilentlyContinue) { $candidates += , @($name) }
        }
    }
    # No double quotes: Windows PowerShell 5.1 does not escape them for native programs.
    $probe = 'import sys; print(''%d %d'' % sys.version_info[:2]); print(sys.executable)'
    foreach ($candidate in $candidates) {
        $exe = $candidate[0]
        $pre = @()
        if ($candidate.Count -gt 1) { $pre = $candidate[1..($candidate.Count - 1)] }
        # The Microsoft Store stub prints a hint and exits 9009; it fails this probe.
        $out = & $exe @pre -c $probe 2>$null
        if ($LASTEXITCODE -ne 0 -or $null -eq $out) { continue }
        $lines = @($out)
        if ($lines.Count -lt 2) { continue }
        $parts = $lines[0].Trim().Split(' ')
        $major = [int]$parts[0]
        $minor = [int]$parts[1]
        if ($major -gt $MinMajor -or ($major -eq $MinMajor -and $minor -ge $MinMinor)) {
            return @{ Exe = $lines[1].Trim(); Version = "$major.$minor" }
        }
        Write-Step "skipping $exe (Python $major.$minor; $MinMajor.$MinMinor or later is needed)"
    }
    return $null
}

# A trailing backslash would escape the closing quote Windows puts around the
# argument; a drive or filesystem root keeps its slash.
function Remove-TrailingSlash([string]$Path) {
    if ($Path.Length -gt 3) { return $Path.TrimEnd('\', '/') }
    return $Path
}

# The private environment lives outside the checkout, so the repository stays exactly
# as cloned (its own tests scan every .py file in it).
function Get-VenvDir {
    if ($env:LOCALAPPDATA) { $base = $env:LOCALAPPDATA }
    elseif ($env:XDG_CACHE_HOME) { $base = $env:XDG_CACHE_HOME }
    else { $base = Join-Path $HOME '.cache' }
    return Join-Path (Join-Path (Join-Path $base 'RightsFrames') 'rf-buyer-check') 'venv'
}

function Get-VenvPython([string]$Venv) {
    $windows = Join-Path (Join-Path $Venv 'Scripts') 'python.exe'
    $posix = Join-Path (Join-Path $Venv 'bin') 'python'
    if (Test-Path -LiteralPath $windows) { return $windows }
    if (Test-Path -LiteralPath $posix) { return $posix }
    return $null
}

# ------------------------------------------------------------------ setup ---
if (-not $Repo) { $Repo = Split-Path -Parent $PSScriptRoot }
if (-not (Test-Path -LiteralPath $Repo -PathType Container)) { Stop-Check "no directory $Repo" }
$Repo = Remove-TrailingSlash (Resolve-Path -LiteralPath $Repo).Path
# The checker comes from this script's own checkout; -Repo is only where git fetches.
$tool = Join-Path $PSScriptRoot 'rf_buyer_check.py'
$requirements = Join-Path $PSScriptRoot 'requirements-buyer-check.txt'
if (-not (Test-Path -LiteralPath $tool)) { Stop-Check "$tool not found; run this from a RightsFrames checkout" }
if (-not $OutDir) { $OutDir = Join-Path $Repo '.rf-buyer-check' }
# Relative to the current PowerShell location, as the user typed it.
$OutDir = Remove-TrailingSlash $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
if ($Since -and $Since -notmatch '^[0-9a-fA-F]{7,64}$') { Stop-Check '-Since takes a commit id (7 to 64 hex characters)' }

Write-Host 'RightsFrames buyer check'
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Stop-Check 'git is not installed. Install it with: winget install --id Git.Git -e  (then open a new PowerShell window)'
}

$found = Find-Python
if ($null -eq $found) {
    Stop-Check "Python $MinMajor.$MinMinor or later was not found. Install it with: winget install --id Python.Python.3.12 -e  (then open a new PowerShell window)"
}
Write-Step "Python $($found.Version): $($found.Exe)"

$runPython = $found.Exe
if (-not $SkipInstall) {
    if (-not (Test-Path -LiteralPath $requirements)) { Stop-Check "$requirements not found" }
    $venv = Get-VenvDir
    $runPython = Get-VenvPython $venv
    if ($null -ne $runPython) {
        # An environment whose Python was uninstalled or upgraded away no longer runs.
        & $runPython -c 'import sys' 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Step "rebuilding the private Python environment in $venv"
            Remove-Item -LiteralPath $venv -Recurse -Force
            $runPython = $null
        }
    }
    if ($null -eq $runPython) {
        Write-Step "creating a private Python environment in $venv"
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $venv) | Out-Null
        & $found.Exe -m venv $venv
        if ($LASTEXITCODE -ne 0) { Stop-Check "python -m venv failed (exit $LASTEXITCODE)" }
        $runPython = Get-VenvPython $venv
        if ($null -eq $runPython) { Stop-Check "the new environment in $venv has no python" }
    }
    # Reinstall only when the pinned requirements change.
    $marker = Join-Path $venv 'rf-requirements.sha256'
    $want = (Get-FileHash -Algorithm SHA256 -LiteralPath $requirements).Hash
    $have = ''
    if (Test-Path -LiteralPath $marker) { $have = (Get-Content -LiteralPath $marker -Raw).Trim() }
    if ($have -ne $want) {
        Write-Step 'installing the verifier dependency (cryptography, hash-pinned)'
        & $runPython -m pip install --disable-pip-version-check --quiet --require-hashes -r $requirements
        if ($LASTEXITCODE -ne 0) { Stop-Check "pip install failed (exit $LASTEXITCODE); check the network and try again" }
        Set-Content -LiteralPath $marker -Value $want -Encoding Ascii
    }
}

# -------------------------------------------------------------------- run ---
$pyArgs = @($tool, '--repo', $Repo, '--out-dir', $OutDir, '--rerun-style', 'powershell',
    '--rerun', 'powershell -ExecutionPolicy Bypass -File tools\rf-buyer-check.ps1 -Since')
if ($Since) { $pyArgs += @('--since', $Since) }
if ($TsaRoots) {
    $TsaRoots = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TsaRoots)
    if (-not (Test-Path -LiteralPath $TsaRoots -PathType Leaf)) { Stop-Check "no file $TsaRoots" }
    $pyArgs += @('--tsa-roots', $TsaRoots)
}
# With -File, PowerShell passes KEY1,KEY2 as one string: split it here.
foreach ($item in @($Witness)) {
    if (-not $item) { continue }
    foreach ($key in ($item -split ',')) {
        if ($key.Trim()) { $pyArgs += @('--witness', $key.Trim()) }
    }
}
if ($WitnessQuorum -gt 0) { $pyArgs += @('--witness-quorum', [string]$WitnessQuorum) }
# Invariant culture: 36.5, never 36,5, whatever the Windows region settings are.
if ($PSBoundParameters.ContainsKey('MaxAgeHours')) {
    $pyArgs += @('--max-age-hours', $MaxAgeHours.ToString([Globalization.CultureInfo]::InvariantCulture))
}
if ($PqOnly) { $pyArgs += '--pq-only' }
if ($RequireRevocationEvidence) { $pyArgs += '--require-revocation-evidence' }
if ($PSBoundParameters.ContainsKey('KnownKitReplacements')) {
    $pyArgs += @('--known-kit-replacements', $KnownKitReplacements)
}
if ($SkipDemo) { $pyArgs += '--skip-demo' }
if ($SkipGitHub) { $pyArgs += '--skip-github' }
if ($NoFetch) { $pyArgs += '--no-fetch' }
if ($Json) { $pyArgs += '--json' }

$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
Write-Host ''
& $runPython @pyArgs
$code = $LASTEXITCODE

$report = Join-Path $OutDir 'rf-buyer-report.html'
if ($code -ne 2 -and -not $NoOpen -and (Test-OnWindows) -and (Test-Path -LiteralPath $report)) {
    Invoke-Item -LiteralPath $report
}
exit $code
