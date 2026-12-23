<#
.SYNOPSIS
  Keeps the RightsFrames next-key kits safe: on this PC and in Google Drive, never on the phone.

.DESCRIPTION
  A next-key kit (tools/rf_rotate_keys.py) holds the private keys of the node's next key
  rotation: with the key passphrase it rotates the keys even when the ones in force are
  stolen. It lives OFF the phone, in two places (docs/CONTINUITY.md): on this PC, in
  RightsFrames-keys in your user folder, and in Google Drive. termux/rf-kit.sh is the
  phone's half. The two meet in the phone's Download folder, which this tool reaches over
  USB with adb (downloaded from Google on first use).

    rf-kit save             take the kit the phone put in its Download folder
                            (bash termux/rf-kit.sh send ...): keep it here, put it in
                            Google Drive, compare both copies byte for byte, then tell the
                            phone, which deletes its copy
    rf-kit send [rf-kit-N]  put the kit the public record commits to in the phone's
                            Download folder, for bash termux/rf-kit.sh rotate (or take).
                            Without a good copy here, it restores one from Google Drive
    rf-kit check            is the kit the public record commits to here, complete, sealed
                            and unchanged? Has the record moved on without it, or replaced
                            it? (every week, once installed; a window pops up on a problem)
    rf-kit drive rf-kit-N   check the Google Drive copy: download it, this compares it with
                            the copy here (and restores the copy here from it if that one
                            is missing or damaged)
    rf-kit retire           delete the used kits, whose keys the node signs with now (the
                            record says so), here and in Google Drive: after the key
                            passphrase changed (bash termux/rf-kit.sh rekey), the old one
                            still opens them. Otherwise a used kit is kept, as a backup of
                            the keys in force
    rf-kit install          copy this tool to RightsFrames-keys\tools, make the rf-kit
                            command, and run rf-kit check every week (Task Scheduler)
    rf-kit update           replace this tool with the one on GitHub main

  The check reads the public record (the rf-node-pins branch on GitHub). It recomputes
  every kit's key ids from its public keys, and the commitment from those, so it needs no
  passphrase and opens no private key. The phone checks that the private keys open and
  match (rf_rotate_keys.py check-kit) before a kit leaves it.

  Exit codes: 0 fine, 1 a problem (it says which), 3 waited in vain.
  Runs on Windows PowerShell 5.1 and PowerShell 7.

  Environment (all optional): RF_KIT_KEYS (default RightsFrames-keys in your user folder),
  RF_KIT_DOWNLOADS (where the browser saves downloads), RF_KIT_DRIVE (Google Drive for
  desktop's My Drive folder, or none), RF_KIT_RECORD (the public record: a URL or a folder),
  RF_KIT_ADB (adb.exe), RF_KIT_WAIT_MINUTES (default 30), RF_KIT_NO_OPEN (open no windows),
  RF_KIT_ALERT_FILE (the weekly check writes problems here instead of a window),
  RF_KIT_SOURCE (where update gets the tool).

.EXAMPLE
  rf-kit save
.EXAMPLE
  rf-kit check
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)][string]$Command = 'help',
  [Parameter(Position = 1)][string]$Target = '',
  [switch]$Scheduled
)

$ProgressPreference = 'SilentlyContinue'
$Repo = 'cloydRightsFrames/RightsFrames-Termux'
$Keys = if ($env:RF_KIT_KEYS) { $env:RF_KIT_KEYS } else { Join-Path $env:USERPROFILE 'RightsFrames-keys' }
$RecordBase = if ($env:RF_KIT_RECORD) { $env:RF_KIT_RECORD } else { "https://raw.githubusercontent.com/$Repo/rf-node-pins" }
$Source = if ($env:RF_KIT_SOURCE) { $env:RF_KIT_SOURCE } else { "https://raw.githubusercontent.com/$Repo/main/tools/rf-kit.ps1" }
$WaitMinutes = 30
if ($env:RF_KIT_WAIT_MINUTES) { $WaitMinutes = [double]$env:RF_KIT_WAIT_MINUTES }
$OnWindows = $env:OS -eq 'Windows_NT'
$Phone = '/sdcard/Download'
$SealedMark = 'BEGIN RF SEALED PRIVATE KEY'
$NamePattern = '^rf-kit-[1-9][0-9]{0,5}$'
$StaleDays = 3          # the record grows every day; older than this, rf-daily has stopped
$OfflineDays = 21       # the record unreadable this long is a problem, not a hiccup
$DriveRecheckDays = 180 # check the Google Drive copy again after this long (it is not watched)
$StatePath = Join-Path $Keys 'rf-kit-state.json'
$LogPath = Join-Path $Keys 'rf-kit.log'
$TaskName = 'RightsFrames kit check'
# Each key role: private key file, public key file, raw public key length, key id prefix.
$KeyFiles = @{
  ed25519 = @('signing_key.pem', 'signing_key.pub.pem', 32, 'ed25519:')
  mldsa65 = @('signing_key_mldsa65.pem', 'signing_key_mldsa65.pub.pem', 1952, 'mldsa65:')
  mldsa87 = @('signing_key_mldsa87.pem', 'signing_key_mldsa87.pub.pem', 2592, 'mldsa87:')
  slhdsa = @('signing_key_slhdsa.pem', 'signing_key_slhdsa.pub.pem', 64, 'slhdsa-sha2-256s:')
}
# Kit manifest schema: the key roles of its suite.
$Schemas = @{ 'rf.next-key.v1' = @('ed25519', 'mldsa65'); 'rf.next-key.v2' = @('ed25519', 'mldsa87', 'slhdsa') }
$script:Adb = $null

# ------------------------------------------------------------------ helpers ---
function Say([string]$Text, [string]$Color = '') {
  if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

function Get-HexSha256([byte[]]$Bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLower() } finally { $sha.Dispose() }
}

# .NET, not Get-FileHash: Windows PowerShell 5.1 started from PowerShell 7 inherits 7's module
# path and then cannot load Get-FileHash, a script function in 5.1.
function Get-FileSha256([string]$Path) {
  $stream = [IO.File]::OpenRead($Path)
  $sha = [Security.Cryptography.SHA256]::Create()
  try { ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLower() } finally { $sha.Dispose(); $stream.Dispose() }
}

function ConvertTo-Utc($Value) {
  if ($null -eq $Value -or '' -eq $Value) { return $null }
  if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
  try {
    return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
      [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
  } catch { return $null }
}

function Format-Utc($Time) {
  if ($null -eq $Time) { return '' }
  $Time.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Format-Local($Time) {
  if ($null -eq $Time) { return '?' }
  $Time.ToLocalTime().ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-Short([string]$Digest) { if ($Digest.Length -gt 12) { $Digest.Substring(0, 12) } else { $Digest } }

# Every file directly in a folder: name -> SHA-256 (hidden files too), or $null if unreadable.
function Get-DirSums([string]$Dir) {
  try {
    $sums = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $Dir -File -Force -ErrorAction Stop)) {
      if ($f.Name -in 'desktop.ini', 'Thumbs.db') { continue }
      $sums[$f.Name] = Get-FileSha256 $f.FullName
    }
    return $sums
  } catch { return $null }
}

function Test-SameSums($A, $B) {
  if ($null -eq $A -or $null -eq $B -or $A.Count -ne $B.Count) { return $false }
  return -not @($A.Keys | Where-Object { $B[$_] -ne $A[$_] }).Count
}

# sha256sum's format, which the phone checks with sha256sum -c.
function Get-ReceiptText($Sums) {
  (@($Sums.Keys | Sort-Object | ForEach-Object { $Sums[$_] + '  ' + $_ }) -join "`n") + "`n"
}

function Get-Fingerprint($Sums) { Get-HexSha256 ([Text.Encoding]::UTF8.GetBytes((Get-ReceiptText $Sums))) }

# The raw key of a SubjectPublicKeyInfo PEM: SEQUENCE { AlgorithmIdentifier, BIT STRING { 0, key } }.
function Get-RawPublicKey([string]$Path, [int]$Size) {
  try { $text = [IO.File]::ReadAllText($Path) } catch { return $null }
  $m = [regex]::Match($text, '-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----')
  if (-not $m.Success) { return $null }
  try { $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')) } catch { return $null }
  $tlv = {
    param([int]$At)
    if ($At + 2 -gt $der.Length) { return $null }
    $len = [int]$der[$At + 1]; $start = $At + 2
    if ($len -ge 0x80) {
      $n = $len - 0x80
      if ($n -lt 1 -or $n -gt 3 -or $start + $n -gt $der.Length) { return $null }
      $len = 0
      for ($i = 0; $i -lt $n; $i++) { $len = $len * 256 + [int]$der[$start + $i] }
      $start += $n
    }
    if ($start + $len -gt $der.Length) { return $null }
    return , @([int]$der[$At], $start, $len)
  }
  $outer = & $tlv 0
  if ($null -eq $outer -or $outer[0] -ne 0x30 -or $outer[1] + $outer[2] -ne $der.Length) { return $null }
  $alg = & $tlv $outer[1]
  if ($null -eq $alg -or $alg[0] -ne 0x30) { return $null }
  $bits = & $tlv ($alg[1] + $alg[2])
  if ($null -eq $bits -or $bits[0] -ne 0x03 -or $bits[2] -ne $Size + 1 -or $der[$bits[1]] -ne 0 -or
      $bits[1] + $bits[2] -ne $der.Length) { return $null }
  $raw = New-Object byte[] $Size
  [Array]::Copy($der, $bits[1] + 1, $raw, 0, $Size)
  return , $raw
}

# What a kit folder holds, checked against itself. Opens no private key.
function Read-Kit([string]$Dir) {
  $kit = [pscustomobject]@{ Name = (Split-Path -Leaf $Dir); Path = $Dir; Problems = @(); Digest = $null
    Claimed = $null; Suite = $null; Ids = @(); CreatedAt = $null }
  $m = $null
  try { $m = [IO.File]::ReadAllText((Join-Path $Dir 'rf-next-key.json')) | ConvertFrom-Json } catch { }
  if ($null -eq $m) { $kit.Problems += 'rf-next-key.json is missing or not JSON'; return $kit }
  $kit.Claimed = [string]$m.next_key_digest
  $kit.CreatedAt = ConvertTo-Utc $m.created_at
  $kitRoles = $Schemas[[string]$m.schema]
  if (-not $kitRoles) { $kit.Problems += "rf-next-key.json has an unknown schema"; return $kit }
  $kit.Suite = if ($kitRoles.Count -eq 3) { 'v6' } else { 'v5' }
  $expected = @('rf-next-key.json')
  $ids = @()
  # As rf_core: no custody map means every key is a file; a map names each key, file or device.
  $hasCustody = @($m.PSObject.Properties | Where-Object { $_.Name -eq 'custody' }).Count -gt 0
  if ($hasCustody) {
    $named = @(if ($m.custody -is [pscustomobject]) { $m.custody.PSObject.Properties | ForEach-Object { $_.Name } })
    $bad = @($named | Where-Object { $_ -notin $kitRoles -or [string]$m.custody.$_ -notin 'file', 'device' })
    if ($bad.Count -or @($kitRoles | Where-Object { $_ -notin $named }).Count) {
      $kit.Problems += 'rf-next-key.json does not say for each key whether a file or a device holds it'
      return $kit
    }
  }
  foreach ($role in $kitRoles) {
    $private, $public, $size, $prefix = $KeyFiles[$role]
    $custody = 'file'
    if ($hasCustody) { $custody = [string]$m.custody.$role }
    $expected += $public
    $raw = Get-RawPublicKey (Join-Path $Dir $public) $size
    if ($null -eq $raw) { $kit.Problems += "$public is missing or not a $role public key"; continue }
    $ids += $prefix + (Get-HexSha256 $raw)
    $privatePath = Join-Path $Dir $private
    if ($custody -eq 'file') {
      $expected += $private
      if (-not (Test-Path -LiteralPath $privatePath -PathType Leaf)) { $kit.Problems += "$private is missing" }
      elseif (-not (Select-String -LiteralPath $privatePath -SimpleMatch $SealedMark -Quiet)) { $kit.Problems += "$private is NOT SEALED" }
    } elseif (Test-Path -LiteralPath $privatePath) {
      $kit.Problems += "$private exists, but the kit says a device holds that key"
    }
  }
  if (-not $kit.Problems.Count) {
    $claimed = @([string]$m.key_id, [string]$m.pq_key_id)
    if ($kitRoles.Count -eq 3) { $claimed += [string]$m.slh_key_id }
    if (($ids -join ' ') -ne ($claimed -join ' ')) { $kit.Problems += 'its public keys do not match rf-next-key.json' }
    else {
      $json = '{"key_id":"' + $ids[0] + '","pq_key_id":"' + $ids[1] + '"'
      if ($kitRoles.Count -eq 3) { $json += ',"slh_key_id":"' + $ids[2] + '"' }
      $json += '}'
      $kit.Digest = Get-HexSha256 ([Text.Encoding]::UTF8.GetBytes($json))
      $kit.Ids = $ids
      if ($kit.Claimed -ne $kit.Digest) { $kit.Problems += 'rf-next-key.json names another commitment than its keys make' }
    }
  }
  $present = @(Get-ChildItem -LiteralPath $Dir -File -Force -ErrorAction SilentlyContinue |
      ForEach-Object { $_.Name } | Where-Object { $_ -notin 'desktop.ini', 'Thumbs.db' })
  foreach ($extra in @($present | Where-Object { $_ -notin $expected })) { $kit.Problems += "unexpected file $extra" }
  return $kit
}

function Get-Kits {
  @(Get-ChildItem -LiteralPath $Keys -Directory -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -match $NamePattern } | Sort-Object Name | ForEach-Object { Read-Kit $_.FullName })
}

function Initialize-Keys {
  New-Item -ItemType Directory -Path $Keys -Force | Out-Null
  # Left by a run that stopped half way: copies of kits that are kept elsewhere.
  Get-ChildItem -LiteralPath $Keys -Directory -Force -Filter '.incoming-*' -ErrorAction SilentlyContinue |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
}

function Write-Log([string]$Text) {
  try { Add-Content -LiteralPath $LogPath -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm') + '  ' + $Text) } catch { }
}

function Read-State {
  $state = @{ drive = @(); record_ok_at = '' }
  try {
    $s = [IO.File]::ReadAllText($StatePath) | ConvertFrom-Json
    $state.drive = @($s.drive | Where-Object { $_ } | ForEach-Object {
        @{ kit = [string]$_.kit; fingerprint = [string]$_.fingerprint; checked_at = (Format-Utc (ConvertTo-Utc $_.checked_at)) } })
    $state.record_ok_at = Format-Utc (ConvertTo-Utc $s.record_ok_at)
  } catch { }
  return $state
}

function Write-State($State) {
  $out = [pscustomobject]@{ drive = @($State.drive | ForEach-Object { [pscustomobject]$_ }); record_ok_at = $State.record_ok_at }
  try { [IO.File]::WriteAllText($StatePath, ($out | ConvertTo-Json -Depth 4)) } catch { }
}

function Set-DriveChecked([string]$Name, [string]$Fingerprint) {
  $state = Read-State
  $state.drive = @(@($state.drive | Where-Object { $_.kit -ne $Name }) +
    @(@{ kit = $Name; fingerprint = $Fingerprint; checked_at = (Format-Utc ([datetime]::UtcNow)) }))
  Write-State $state
}

function Get-DriveChecked([string]$Name, [string]$Fingerprint) {
  @((Read-State).drive | Where-Object { $_.kit -eq $Name -and $_.fingerprint -eq $Fingerprint }) | Select-Object -First 1
}

function Show-Alert([string]$Text) {
  if ($env:RF_KIT_ALERT_FILE) { Add-Content -LiteralPath $env:RF_KIT_ALERT_FILE -Value $Text; return }
  try {
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Text, $TaskName, 'OK', 'Warning', 'Button1', 'DefaultDesktopOnly')
  } catch { }
}

$OpenWindows = $OnWindows -and -not $env:RF_KIT_NO_OPEN

function Open-Page([string]$Url) { if ($OpenWindows) { Start-Process $Url } else { Say "(open $Url)" } }

function Show-Folder([string]$Path) {
  if ($OpenWindows) { Start-Process explorer.exe -ArgumentList ('/select,"' + $Path + '"') } else { Say "(show $Path)" }
}

# ---------------------------------------------------------- the public record ---
function Get-RecordText([string]$Path) {
  if ($RecordBase -match '^https?://') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $r = Invoke-WebRequest -Uri "$RecordBase/$Path" -UseBasicParsing -TimeoutSec 60
    if ($r.Content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($r.Content) }
    return [string]$r.Content
  }
  return [IO.File]::ReadAllText((Join-Path $RecordBase $Path))
}

# The newest anchor of the public record: what it commits to, and the keys in force.
function Get-Record {
  $pins = @((Get-RecordText 'node-pins.jsonl') -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
  if ($pins.Count -lt 2) { throw 'the public record has fewer than two anchors' }
  $last = $pins[$pins.Count - 1]; $prev = $pins[$pins.Count - 2]
  $name = 'proofs/{0:D8}-{1:D8}.json' -f [int]$prev.seq, [int]$last.seq
  $a = (Get-RecordText $name | ConvertFrom-Json).second_anchor
  if ($null -eq $a -or [int]$a.seq -ne [int]$last.seq -or [string]$a.anchor_hash -ne [string]$last.anchor_hash) {
    throw "$name does not end at the newest pin"
  }
  $replacement = $null
  if ($a.kit_replacement) {
    $replacement = [pscustomobject]@{ At = [int]$a.kit_replacement.replaced_at; Replaces = [string]$a.kit_replacement.replaces
      EffectiveAt = (ConvertTo-Utc $a.kit_replacement.effective_at) }
  }
  [pscustomobject]@{ Seq = [int]$a.seq; CreatedAt = (ConvertTo-Utc $a.created_at); Next = [string]$a.next_key_digest
    Schema = [string]$a.schema; InForce = @([string]$a.key_id, [string]$a.pq_key_id, [string]$a.slh_key_id)
    Replacement = $replacement }
}

function Get-RecordOrNote([string]$Then) {
  try { return Get-Record } catch {
    Say "Note: could not read the public record ($($_.Exception.Message)): $Then." 'Yellow'
    return $null
  }
}

function Get-RecordOrStop {
  try { return Get-Record } catch {
    Say "STOP: could not read the public record ($($_.Exception.Message)). Check the internet connection, then run this again." 'Red'
    return $null
  }
}

function Test-InForce($KitInfo, $Record) {
  if ($null -eq $Record -or -not $KitInfo.Ids.Count) { return $false }
  $ids = @($KitInfo.Ids) + @('', '', '') | Select-Object -First 3
  return ($ids -join ' ') -eq ($Record.InForce -join ' ')
}

# A kit whose keys the public record says are in force: the node holds those keys, and the kit
# is their backup. After the key passphrase changed, the old one still opens it: then it is
# deleted here and in Google Drive for desktop's folder, with its -old- copies, and only while
# the kit the record commits to is here and intact. Never another kit: this goes by key ids,
# which a kit's manifest holds and the record shows only once the kit is used.
function Remove-UsedKits($Record) {
  $next = @(Get-Kits | Where-Object { -not $_.Problems.Count -and $_.Digest -eq $Record.Next })
  if (-not $next.Count) {
    Say "STOP: the kit the public record commits to ($(Get-Short $Record.Next)) is not on this PC, so no kit is deleted. Run  rf-kit check" 'Red'
    return 1
  }
  $pattern = '^rf-kit-[1-9][0-9]{0,5}(-old-[0-9]{14})?$'
  $gd = Find-DriveFolder
  $roots = @($Keys)
  if ($gd) { $roots += $gd }
  $names = @(); $failed = @()
  foreach ($root in $roots) {
    $where = if ($root -eq $Keys) { 'this PC' } else { 'Google Drive for desktop' }
    foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern })) {
      $k = Read-Kit $d.FullName
      if ($k.Problems.Count -or -not (Test-InForce $k $Record)) { continue }
      Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $d.FullName) { $failed += $d.FullName; continue }
      Say "Deleted $($d.Name) from ${where}: the node signs with its keys now (anchor #$($Record.Seq))." 'Green'
      Write-Log "deleted the used kit $($d.Name) from $($d.FullName)"
      $names += ($d.Name -replace '-old-[0-9]{14}$', '')
    }
  }
  $names = @($names | Select-Object -Unique)
  if ($names.Count) {
    $state = Read-State
    $state.drive = @($state.drive | Where-Object { $_.kit -notin $names })
    Write-State $state
    $list = $names -join ', '
    if ($gd) {
      Say "Google Drive keeps deleted folders in its Trash for 30 days: in the Google Drive page that opens, delete $list forever there." 'Yellow'
      Open-Page 'https://drive.google.com/drive/trash'
    } else {
      Say "Now delete $list from Google Drive too: in the Google Drive page that opens, right-click each $list folder, click Move to trash, then open Trash and delete it forever." 'Yellow'
      Open-Page 'https://drive.google.com/drive/my-drive'
    }
  } elseif (-not $failed.Count) {
    Say "No used kit here: none holds the keys the node signs with now (anchor #$($Record.Seq))." 'Green'
  }
  foreach ($f in $failed) { Say "Could not delete $f (is a file in it open?): close it, then run  rf-kit retire" 'Red' }
  if ($failed.Count) { return 1 }
  return 0
}

# ------------------------------------------------------------------ the phone ---
function Get-Adb {
  $candidates = @()
  if ($env:RF_KIT_ADB) { $candidates += $env:RF_KIT_ADB }
  $candidates += @(Get-Command adb -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object { $_.Path })
  if ($env:LOCALAPPDATA) {
    $candidates += Join-Path (Join-Path $env:LOCALAPPDATA 'platform-tools') 'adb.exe'
    $candidates += Join-Path (Join-Path (Join-Path (Join-Path $env:LOCALAPPDATA 'Android') 'Sdk') 'platform-tools') 'adb.exe'
  }
  $adb = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) | Select-Object -First 1
  if (-not $adb -and $OnWindows -and $env:LOCALAPPDATA) {
    Say 'Downloading adb (Android platform-tools) from Google...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $zip = Join-Path ([IO.Path]::GetTempPath()) 'platform-tools-latest-windows.zip'
    try {
      Invoke-WebRequest -Uri 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zip -UseBasicParsing
      Expand-Archive -LiteralPath $zip -DestinationPath $env:LOCALAPPDATA -Force
    } catch { Say "Could not download adb: $($_.Exception.Message)" 'Red' }
    Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    $adb = Join-Path (Join-Path $env:LOCALAPPDATA 'platform-tools') 'adb.exe'
    if (-not (Test-Path -LiteralPath $adb)) { $adb = $null }
  }
  return $adb
}

function Connect-Phone([switch]$Quiet) {
  $script:Adb = Get-Adb
  if (-not $script:Adb) { if (-not $Quiet) { Say 'adb is not available: install Android platform-tools, then run this again.' 'Red' }; return $false }
  & $script:Adb start-server 2>$null | Out-Null
  $devices = @(& $script:Adb devices 2>$null | Select-Object -Skip 1 | Where-Object { $_ -match '\S' })
  $ready = @($devices | Where-Object { $_ -match '\tdevice$' })
  if ($ready.Count -eq 1) { return $true }
  if ($Quiet) { return $false }
  if ($ready.Count -gt 1) { Say 'More than one Android device is connected: unplug the others and run this again.' 'Yellow' }
  elseif (@($devices | Where-Object { $_ -match '\tunauthorized$' }).Count) { Say 'Unlock the phone and tap Allow on the USB debugging prompt, then run this again.' 'Yellow' }
  else { Say 'Phone not found. Plug it in with USB, set USB to File transfer, turn on USB debugging (Settings > Developer options), tap Allow, and run this again.' 'Yellow' }
  return $false
}

# No double quotes in phone commands: Windows PowerShell 5.1 does not pass them through.
function Invoke-Phone([string]$ShellCommand) { @(& $script:Adb shell $ShellCommand 2>$null) }

function Test-PhoneFile([string]$Name) { [bool]@(Invoke-Phone "ls $Phone/$Name 2>/dev/null").Count }

# The phone's kits for this PC, from its rf-kit-N.to-pc markers (bash termux/rf-kit.sh send
# writes one once its copy in Download is complete): Staged, still in Download; Waiting,
# taken from Download already (by an earlier rf-kit save), the phone still waits for the receipt.
function Get-PhoneKits {
  $kits = @(Invoke-Phone "ls -d $Phone/rf-kit-*/rf-next-key.json 2>/dev/null" |
      ForEach-Object { $p = ([string]$_).Trim() -split '/'; if ($p.Count -ge 2) { $p[$p.Count - 2] } })
  $listed = @(Invoke-Phone "ls $Phone 2>/dev/null" | ForEach-Object { ([string]$_).Trim() })
  $sent = @($listed | Where-Object { $_ -like 'rf-kit-*.to-pc' } | ForEach-Object { $_ -replace '\.to-pc$', '' } |
      Where-Object { $_ -match $NamePattern } | Sort-Object -Unique)
  [pscustomobject]@{
    Staged = @($sent | Where-Object { $_ -in $kits })
    Waiting = @($sent | Where-Object { $_ -notin $kits -and "$_.sha256" -notin $listed -and
        (Test-Path -LiteralPath (Join-Path (Join-Path $Keys $_) 'rf-next-key.json')) })
    Confirmed = @($sent | Where-Object { $_ -notin $kits -and "$_.sha256" -in $listed })
  }
}

function Get-PhoneSums([string]$Name) {
  $sums = @{}
  foreach ($line in (Invoke-Phone "sha256sum $Phone/$Name/*")) {
    $p = -split ([string]$line).Trim()
    if ($p.Count -ge 2) { $sums[$p[-1].Substring($p[-1].LastIndexOf('/') + 1)] = $p[0].ToLower() }
  }
  return $sums
}

function Push-Text([string]$Name, [string]$Text) {
  $file = Join-Path ([IO.Path]::GetTempPath()) ('rf-kit-' + [guid]::NewGuid().ToString('N'))
  [IO.File]::WriteAllText($file, $Text)
  & $script:Adb push $file "$Phone/$Name" 2>$null | Out-Null
  $ok = $LASTEXITCODE -eq 0
  Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
  return $ok
}

# ---------------------------------------------------------------- Google Drive ---
function Get-Downloads {
  if ($env:RF_KIT_DOWNLOADS) { return $env:RF_KIT_DOWNLOADS }
  $dl = ''
  if ($OnWindows) { try { $dl = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path } catch { } }
  if (-not $dl -or -not (Test-Path -LiteralPath $dl)) { $dl = Join-Path $env:USERPROFILE 'Downloads' }
  return $dl
}

# Google Drive for desktop's My Drive folder, if it is installed.
function Find-DriveFolder {
  if ($env:RF_KIT_DRIVE -eq 'none') { return $null }
  if ($env:RF_KIT_DRIVE) { return $env:RF_KIT_DRIVE }
  $candidates = @()
  if ($OnWindows) { $candidates += @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady } | ForEach-Object { Join-Path $_.RootDirectory.FullName 'My Drive' }) }
  $candidates += Join-Path $env:USERPROFILE 'My Drive'
  return @($candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Container }) | Select-Object -First 1
}

function Get-ZipSums([string]$Path, [switch]$NamesOnly) {
  try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $sums = @{}; $sha = [Security.Cryptography.SHA256]::Create(); $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
      foreach ($e in @($zip.Entries)) {
        if (-not $e.Name -or $e.Name -in 'desktop.ini', 'Thumbs.db') { continue }
        if ($NamesOnly) { $sums[$e.Name] = ''; continue }
        $s = $e.Open()
        try { $sums[$e.Name] = ([BitConverter]::ToString($sha.ComputeHash($s)) -replace '-', '').ToLower() } finally { $s.Dispose() }
      }
    } finally { $zip.Dispose(); $sha.Dispose() }
    return $sums
  } catch { return $null }
}

# Downloads of a kit from Google Drive (a zip, or a folder as some browsers save it), newest first.
function Find-KitDownloads([string]$Like, [datetime]$Since = [datetime]::MinValue) {
  $dl = Get-Downloads
  $recent = (Get-Date).AddDays(-1)
  $found = @()
  foreach ($i in @(Get-ChildItem -LiteralPath $dl -ErrorAction SilentlyContinue | Where-Object {
          ($_.PSIsContainer -or $_.Extension -eq '.zip') -and $_.LastWriteTime -ge $Since -and
          ($_.Name -like $Like -or ($_.Name -like 'drive-download-*' -and $_.LastWriteTime -gt $recent)) } |
        Sort-Object LastWriteTime -Descending)) {
    if ($i.PSIsContainer) {
      # Still being filled: a file added in the last seconds changes the folder's own time,
      # also when the files keep older times (an unzip, a copy).
      if ((Get-Item -LiteralPath $i.FullName -Force).LastWriteTime -gt (Get-Date).AddSeconds(-5)) { continue }
      $files = @(Get-ChildItem -LiteralPath $i.FullName -File -Recurse -Force -ErrorAction SilentlyContinue |
          Where-Object { $_.Name -notin 'desktop.ini', 'Thumbs.db' })
      if (-not @($files | Where-Object { $_.Name -eq 'rf-next-key.json' }).Count) { continue }
      # Still being written: the browser's temporary files, or files a moment old.
      if (@($files | Where-Object { $_.Extension -in '.crswap', '.crdownload', '.part', '.tmp' -or
            $_.LastWriteTime -gt (Get-Date).AddSeconds(-5) }).Count) { continue }
      $sums = @{}
      try { foreach ($f in $files) { $sums[$f.Name] = Get-FileSha256 $f.FullName } } catch { continue }
      $count = $files.Count
    } else {
      $names = Get-ZipSums $i.FullName -NamesOnly
      if ($null -eq $names -or -not $names.ContainsKey('rf-next-key.json')) { continue }
      $sums = Get-ZipSums $i.FullName
      if ($null -eq $sums) { continue }
      $count = $sums.Count
    }
    $found += [pscustomobject]@{ Item = $i; Sums = $sums; Count = $count }
  }
  return , $found
}

function Wait-KitDownloads([string]$Like, [datetime]$Since = [datetime]::MinValue) {
  $found = Find-KitDownloads $Like $Since
  $until = (Get-Date).AddMinutes($WaitMinutes)
  while (-not $found.Count -and (Get-Date) -lt $until) { Start-Sleep -Seconds 2; $found = Find-KitDownloads $Like $Since }
  return , $found
}

# Delete each download that holds only copies of the kit's files; keep any other.
function Remove-KitDownloads($Found, $Sums) {
  $gone = @(); $kept = @()
  foreach ($c in $Found) {
    $same = @($c.Sums.Keys | Where-Object { $Sums.ContainsKey($_) -and $c.Sums[$_] -eq $Sums[$_] }).Count
    if ($same -eq $c.Sums.Count -and $c.Count -eq $c.Sums.Count) { Remove-Item -LiteralPath $c.Item.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $c.Item.FullName) { $kept += $c.Item.Name } else { $gone += $c.Item.Name }
  }
  if ($gone.Count) { Say ('Deleted the download(s) used for the check: ' + ($gone -join ', ')) 'Green' }
  if ($kept.Count) { Say ('Kept in ' + (Get-Downloads) + ' (they hold other files; send me this output): ' + ($kept -join ', ')) 'Yellow' }
}

# Compare the newest download of the kit from Google Drive with the copy on this PC.
function Test-DriveDownload([string]$Name, $Sums, [datetime]$Since = [datetime]::MinValue) {
  $found = Find-KitDownloads "$Name*" $Since
  if (-not $found.Count) {
    Say "This window waits for the download of $Name (up to $WaitMinutes minutes)..."
    $found = Wait-KitDownloads "$Name*" $Since
  }
  if (-not $found.Count) {
    Say "No download of $Name arrived in $(Get-Downloads). Run  rf-kit drive $Name  once it has downloaded." 'Red'
    return $false
  }
  $gd = $found[0].Sums
  $missing = @($Sums.Keys | Where-Object { -not $gd.ContainsKey($_) } | Sort-Object)
  $differ = @($Sums.Keys | Where-Object { $gd.ContainsKey($_) -and $gd[$_] -ne $Sums[$_] } | Sort-Object)
  $extra = @($gd.Keys | Where-Object { -not $Sums.ContainsKey($_) } | Sort-Object)
  $ok = -not ($missing.Count + $differ.Count + $extra.Count)
  if ($ok) {
    Say "Google Drive copy OK: all $($Sums.Count) files of $Name match the copy on this PC byte for byte." 'Green'
    Set-DriveChecked $Name (Get-Fingerprint $Sums)
    Write-Log "checked the Google Drive copy of $Name"
  } else {
    $why = @()
    if ($missing.Count) { $why += 'missing: ' + ($missing -join ', ') }
    if ($differ.Count) { $why += 'different: ' + ($differ -join ', ') }
    if ($extra.Count) { $why += 'extra: ' + ($extra -join ', ') }
    Say ('STOP: the Google Drive copy of ' + $Name + ' is not right (' + ($why -join '; ') + ').') 'Red'
    Say "In Google Drive, remove $Name, drag the $Name folder from the window that opens into My Drive again, then run  rf-kit drive $Name" 'Yellow'
    Open-Page 'https://drive.google.com/drive/my-drive'
    Show-Folder (Join-Path $Keys $Name)
  }
  Remove-KitDownloads $found $Sums
  return $ok
}

# Put the kit in Google Drive, then check the copy Google Drive holds: downloaded from the
# Google Drive page, every file is compared with the copy here, byte for byte.
function Save-ToDrive([string]$Name, [switch]$Existing) {
  $src = Join-Path $Keys $Name
  $sums = Get-DirSums $src
  $copied = $false
  $gd = Find-DriveFolder
  if ($gd) {
    # Google Drive for desktop uploads what is in its My Drive folder.
    $dst = Join-Path $gd $Name
    if (-not (Test-SameSums (Get-DirSums $dst) $sums)) {
      if (Test-Path -LiteralPath $dst) {
        $old = "$Name-old-" + (Get-Date -Format 'yyyyMMddHHmmss')
        Rename-Item -LiteralPath $dst -NewName $old
        Say "An older $Name in Google Drive is kept as $old" 'Yellow'
      }
      Copy-Item -LiteralPath $src -Destination $dst -Recurse -ErrorAction SilentlyContinue
    }
    $copied = Test-SameSums (Get-DirSums $dst) $sums
    if ($copied) { Say "Copied $Name into Google Drive for desktop ($dst), which uploads it." 'Green'; Write-Log "copied $Name to $dst" }
    else { Say "Could not copy $Name into $dst; put it in Google Drive by hand, as below." 'Yellow' }
  }
  $since = (Get-Date).AddSeconds(-2)
  if ($copied) {
    Say "Now check the copy Google Drive holds: once the upload has finished, right-click $Name in the Google Drive page that opens and click Download." 'Yellow'
  } elseif ($Existing) {
    Say "In the Google Drive page that opens, right-click $Name and click Download." 'Yellow'
    Say "If $Name is not there, first drag the $Name folder from the window that opens into My Drive." 'Yellow'
  } else {
    Say "Now put $Name in Google Drive:" 'Yellow'
    Say "  1. Drag the $Name folder from the window that opens into the Google Drive page that opens (My Drive)." 'Yellow'
    Say "  2. When the upload has finished, right-click $Name in Google Drive and click Download." 'Yellow'
  }
  Open-Page 'https://drive.google.com/drive/my-drive'
  if (-not $copied) { Show-Folder $src }
  return [bool](@(Test-DriveDownload $Name $sums $since)[-1])
}

# ------------------------------------------------------------------- commands ---
function Invoke-Save {
  Initialize-Keys
  if (-not (Connect-Phone)) { return 1 }
  $record = Get-RecordOrNote 'the phone checked the kit against its own record; rf-kit check compares it with the public record later'
  $onPhone = Get-PhoneKits
  foreach ($name in $onPhone.Confirmed) {
    Say "This PC confirmed $name already. On the phone, run:  bash termux/rf-kit.sh send $name" 'Green'
  }
  if ($onPhone.Confirmed.Count -and -not ($onPhone.Staged.Count + $onPhone.Waiting.Count)) { return 0 }
  if (-not ($onPhone.Staged.Count + $onPhone.Waiting.Count)) {
    Say 'Waiting for the phone to put a kit in its Download folder. On the phone, run:  bash termux/rf-kit.sh send rf-kit-N' 'Yellow'
    $until = (Get-Date).AddMinutes($WaitMinutes)
    while (-not ($onPhone.Staged.Count + $onPhone.Waiting.Count) -and (Get-Date) -lt $until) {
      Start-Sleep -Seconds 3
      $onPhone = Get-PhoneKits
    }
    if (-not ($onPhone.Staged.Count + $onPhone.Waiting.Count)) { Say 'No kit arrived from the phone. Run this again after the phone has sent it.' 'Red'; return 3 }
  }
  $code = 0
  foreach ($name in $onPhone.Staged) {
    $r = [int](@(Save-OneKit $name $record)[-1])
    if ($r -gt $code) { $code = $r }
  }
  foreach ($name in $onPhone.Waiting) {
    $r = [int](@(Resume-Save $name)[-1])
    if ($r -gt $code) { $code = $r }
  }
  return $code
}

function Save-OneKit([string]$Name, $Record) {
  $incoming = Join-Path $Keys ('.incoming-' + [guid]::NewGuid().ToString('N'))
  & $script:Adb pull "$Phone/$Name" $incoming 2>$null | Out-Null
  if (-not (Test-Path -LiteralPath (Join-Path $incoming 'rf-next-key.json'))) {
    Remove-Item -LiteralPath $incoming -Recurse -Force -ErrorAction SilentlyContinue
    Say "STOP: could not copy $Name from the phone. Nothing was changed. Send me this output." 'Red'
    return 1
  }
  $kit = Read-Kit $incoming
  $sums = Get-DirSums $incoming
  $why = @($kit.Problems)
  if (-not (Test-SameSums $sums (Get-PhoneSums $Name))) { $why += 'the copy differs from the phone' }
  $agrees = ''
  if (-not $why.Count -and $null -ne $Record) {
    if ($kit.Digest -eq $Record.Next) { $agrees = ', matches the public record' }
    elseif ($null -ne $kit.CreatedAt -and $null -ne $Record.CreatedAt -and $kit.CreatedAt -gt $Record.CreatedAt) {
      Say "Note: the public record does not show $Name yet (its newest anchor, #$($Record.Seq), is older than the kit). It is saved anyway; rf-kit check confirms it once the phone has published." 'Yellow'
    } else {
      $why += "it is not the kit the public record commits to (anchor #$($Record.Seq) commits to $(Get-Short $Record.Next))"
    }
  }
  if ($why.Count) {
    Remove-Item -LiteralPath $incoming -Recurse -Force -ErrorAction SilentlyContinue
    Say ("STOP: the phone's $Name is not right (" + ($why -join '; ') + '). Nothing was changed. Send me this output.') 'Red'
    return 1
  }
  $dst = Join-Path $Keys $Name
  if ((Test-Path -LiteralPath $dst) -and (Test-SameSums (Get-DirSums $dst) $sums)) {
    Remove-Item -LiteralPath $incoming -Recurse -Force
  } else {
    if (Test-Path -LiteralPath $dst) {
      $old = "$Name-old-" + (Get-Date -Format 'yyyyMMddHHmmss')
      Rename-Item -LiteralPath $dst -NewName $old
      Say "An older $Name on this PC is kept as $old" 'Yellow'
    }
    Rename-Item -LiteralPath $incoming -NewName $Name
  }
  Say "PC copy OK ($($sums.Count) files, private keys sealed$agrees): $dst" 'Green'
  Write-Log "saved $Name on this PC (commitment $($kit.Digest))"
  # The phone keeps ~/rf-kit-N until the receipt; the copy in Download is not needed any more.
  Invoke-Phone "rm -rf $Phone/$Name" | Out-Null
  return [int](@(Complete-Save $Name $sums)[-1])
}

# The phone waits for a kit this PC saved already (rf-kit save stopped at the Google Drive step).
function Resume-Save([string]$Name) {
  $kit = Read-Kit (Join-Path $Keys $Name)
  $sent = (@(Invoke-Phone "cat $Phone/$Name.to-pc 2>/dev/null") -join '').Trim()
  if ($kit.Problems.Count -or $kit.Digest -ne $sent) {
    Say "The phone waits for this PC to confirm $Name, but $Name here is not the same kit. On the phone, run  bash termux/rf-kit.sh send $Name  again, then  rf-kit save  here." 'Yellow'
    return 1
  }
  Say "$Name is on this PC already ($($kit.Path)); the phone waits for the Google Drive check."
  return [int](@(Complete-Save $Name (Get-DirSums $kit.Path) -Existing)[-1])
}

# Check the Google Drive copy unless done for exactly these files, then tell the phone.
function Complete-Save([string]$Name, $Sums, [switch]$Existing) {
  if ($null -ne (Get-DriveChecked $Name (Get-Fingerprint $Sums))) { Say "Google Drive copy of ${Name}: already checked." 'Green' }
  elseif (-not [bool](@(Save-ToDrive $Name -Existing:$Existing)[-1])) {
    Say "The phone keeps its copy of $Name until the Google Drive copy is checked: run  rf-kit save  again." 'Yellow'
    return 1
  }
  if (-not (Push-Text "$Name.sha256" (Get-ReceiptText $Sums))) {
    Say "Could not tell the phone (is it still plugged in?): run  rf-kit save  again with the phone connected." 'Red'
    return 1
  }
  Write-Log "told the phone that this PC and Google Drive hold $Name"
  Say "Done: $Name is on this PC and in Google Drive. The phone deletes its copy now." 'Green'
  Say "(If the phone stopped waiting, run there:  bash termux/rf-kit.sh send $Name)"
  return 0
}

function Invoke-Send([string]$Name) {
  Initialize-Keys
  if ($Name -and $Name -notmatch $NamePattern) { Say 'Usage: rf-kit send [rf-kit-N]' 'Red'; return 1 }
  $record = Get-RecordOrNote 'the phone checks the kit against its own record'
  $kit = $null
  if ($Name) {
    $kit = Read-Kit (Join-Path $Keys $Name)
    if ($kit.Problems.Count) { Say ("The copy of $Name on this PC is not right (" + ($kit.Problems -join '; ') + ').') 'Yellow'; $kit = $null }
    elseif ($null -ne $record -and $kit.Digest -ne $record.Next) {
      Say "STOP: $Name is not the kit the public record commits to (anchor #$($record.Seq) commits to $(Get-Short $record.Next)). Nothing was sent." 'Red'
      return 1
    }
  } elseif ($null -ne $record) {
    $kit = @(Get-Kits | Where-Object { -not $_.Problems.Count -and $_.Digest -eq $record.Next }) | Select-Object -First 1
  } else {
    $kit = @(Get-Kits | Where-Object { -not $_.Problems.Count } | Sort-Object { $_.CreatedAt } -Descending) | Select-Object -First 1
  }
  if ($null -eq $kit) {
    if ($null -eq $record) {
      Say 'STOP: without the public record this cannot tell which kit to restore from Google Drive. Check the internet connection, then run this again.' 'Red'
      return 1
    }
    $kit = Restore-FromDrive $record
    if ($null -eq $kit) { return 3 }
  }
  if (-not (Connect-Phone)) { return 1 }
  $n = $kit.Name
  if (Test-PhoneFile "$n.to-pc") {
    Say "The phone is sending $n to this PC, so it holds it already: run  rf-kit save" 'Yellow'
    return 1
  }
  Invoke-Phone "rm -rf $Phone/$n $Phone/$n.to-phone $Phone/$n.sha256" | Out-Null
  & $script:Adb push $kit.Path "$Phone/" 2>$null | Out-Null
  if (-not (Test-SameSums (Get-PhoneSums $n) (Get-DirSums $kit.Path))) {
    Invoke-Phone "rm -rf $Phone/$n" | Out-Null
    Say "STOP: the copy on the phone differs from $($kit.Path). Nothing was sent. Send me this output." 'Red'
    return 1
  }
  # The phone takes the kit only once this is there: the copy above is complete.
  if (-not (Push-Text "$n.to-phone" ($kit.Digest + "`n"))) {
    Invoke-Phone "rm -rf $Phone/$n" | Out-Null
    Say "STOP: could not finish sending $n (is the phone still plugged in?). Run this again." 'Red'
    return 1
  }
  Write-Log "sent $n to the phone"
  Say "$n is in the phone's Download folder. On the phone, run:  bash termux/rf-kit.sh rotate" 'Green'
  if ($null -ne $record -and $record.Replacement -and $null -ne $record.Replacement.EffectiveAt -and
      $record.Replacement.EffectiveAt -gt [datetime]::UtcNow) {
    Say "(The phone can rotate with it from $(Format-Local $record.Replacement.EffectiveAt), time on this PC.)" 'Yellow'
  }
  return 0
}

# Take the kit the record commits to from a Google Drive download, into RightsFrames-keys.
function Restore-FromDrive($Record) {
  Say "The kit the public record commits to ($(Get-Short $Record.Next)) is not on this PC, or not intact." 'Yellow'
  Say 'In the Google Drive page that opens, right-click that kit (rf-kit-N) and click Download. This window waits for it...' 'Yellow'
  Open-Page 'https://drive.google.com/drive/my-drive'
  $until = (Get-Date).AddMinutes($WaitMinutes)
  $tried = @{}
  while ((Get-Date) -lt $until) {
    foreach ($c in (Find-KitDownloads 'rf-kit-*')) {
      $key = $c.Item.FullName + '|' + $c.Item.LastWriteTime.Ticks
      if ($tried.ContainsKey($key)) { continue }
      $tried[$key] = $true
      $tmp = Join-Path $Keys ('.incoming-' + [guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $tmp -Force | Out-Null
      try {
        if ($c.Item.PSIsContainer) { Copy-Item -LiteralPath $c.Item.FullName -Destination $tmp -Recurse }
        else { Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($c.Item.FullName, $tmp) }
      } catch { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue; continue }
      $manifest = @(Get-ChildItem -LiteralPath $tmp -Recurse -File -Filter 'rf-next-key.json' -ErrorAction SilentlyContinue) | Select-Object -First 1
      $kit = if ($manifest) { Read-Kit $manifest.DirectoryName } else { $null }
      if ($null -eq $kit -or $kit.Problems.Count -or $kit.Digest -ne $Record.Next) {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        Say "$($c.Item.Name) is not the kit the public record commits to." 'Yellow'
        continue
      }
      $name = $kit.Name
      if ($name -notmatch $NamePattern -and $c.Item.Name -match '^(rf-kit-[1-9][0-9]{0,5})') { $name = $Matches[1] }
      if ($name -notmatch $NamePattern) {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        Say "$($c.Item.Name) holds the kit, but not in a folder named rf-kit-N: download the rf-kit-N folder itself." 'Yellow'
        continue
      }
      $dst = Join-Path $Keys $name
      if (Test-Path -LiteralPath $dst) {
        $old = "$name-old-" + (Get-Date -Format 'yyyyMMddHHmmss')
        Rename-Item -LiteralPath $dst -NewName $old
        Say "The damaged $name on this PC is kept as $old" 'Yellow'
      }
      Move-Item -LiteralPath $kit.Path -Destination $dst
      Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
      Say "Restored $name on this PC from Google Drive: $dst" 'Green'
      Write-Log "restored $name on this PC from Google Drive"
      $sums = Get-DirSums $dst
      Set-DriveChecked $name (Get-Fingerprint $sums)
      Remove-KitDownloads @($c) $sums
      return (Read-Kit $dst)
    }
    Start-Sleep -Seconds 2
  }
  Say 'No download of the kit arrived. Run this again once it has downloaded.' 'Red'
  return $null
}

function Invoke-Drive([string]$Name) {
  Initialize-Keys
  if ($Name -notmatch $NamePattern) { Say 'Usage: rf-kit drive rf-kit-N' 'Red'; return 1 }
  $kit = Read-Kit (Join-Path $Keys $Name)
  if ($kit.Problems.Count) {
    Say ("The copy of $Name on this PC is not right (" + ($kit.Problems -join '; ') + ').') 'Yellow'
    $record = Get-RecordOrStop
    if ($null -eq $record) { return 1 }
    $restored = Restore-FromDrive $record
    if ($null -eq $restored) { return 3 }
    return 0
  }
  $ok = [bool](@(Save-ToDrive $Name -Existing)[-1])
  if (-not $ok) { return 1 }
  # The phone waits for this before it deletes its copy (bash termux/rf-kit.sh send).
  if ((Connect-Phone -Quiet) -and (Test-PhoneFile "$Name.to-pc")) {
    if (Push-Text "$Name.sha256" (Get-ReceiptText (Get-DirSums $kit.Path))) {
      Write-Log "told the phone that this PC and Google Drive hold $Name"
      Say "Told the phone: it deletes its copy of $Name now." 'Green'
    }
  }
  return 0
}

function Invoke-Check {
  $problems = @(); $notes = @()
  Say ('RightsFrames kit check, ' + (Get-Date).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture))
  if (-not (Test-Path -LiteralPath $Keys -PathType Container)) {
    $problems += "there is no $Keys folder, so no kit on this PC"
  }
  $state = Read-State
  $record = $null
  try { $record = Get-Record } catch { $offline = $_.Exception.Message }
  if ($record) {
    $state.record_ok_at = Format-Utc ([datetime]::UtcNow)
    Say ("record    anchor #{0} of {1} (time on this PC); the next keys: {2}" -f $record.Seq, (Format-Local $record.CreatedAt), (Get-Short $record.Next))
    if ($record.Replacement -and $null -ne $record.Replacement.EffectiveAt -and $record.Replacement.EffectiveAt -gt [datetime]::UtcNow) {
      Say ("          a lost-kit replacement made at anchor #{0} takes effect {1}" -f $record.Replacement.At, (Format-Local $record.Replacement.EffectiveAt))
    }
    if ($null -ne $record.CreatedAt -and ([datetime]::UtcNow - $record.CreatedAt).TotalDays -gt $StaleDays) {
      $problems += "the public record has not grown since $(Format-Local $record.CreatedAt): is rf-daily still running on the phone?"
    }
  } else {
    Say "record    could not be read: $offline" 'Yellow'
    $last = ConvertTo-Utc $state.record_ok_at
    if ($null -eq $last -or ([datetime]::UtcNow - $last).TotalDays -gt $OfflineDays) {
      $problems += "the public record could not be read for $OfflineDays days or more ($offline)"
    } else { $notes += 'the public record could not be read this time; the next check tries again' }
  }
  $kits = @(Get-Kits)  # one kit alone has no Count on Windows PowerShell 5.1
  $holder = $null
  foreach ($k in $kits) {
    if ($k.Problems.Count) {
      $role = 'DAMAGED'
      if ($record -and $k.Claimed -eq $record.Next) { $problems += ("$($k.Name), the kit the public record commits to, is damaged: " + ($k.Problems -join '; ') + ". Restore it:  rf-kit drive $($k.Name)") }
      else { $notes += ("$($k.Name) is damaged: " + ($k.Problems -join '; ')) }
    } elseif ($record -and $k.Digest -eq $record.Next) {
      $role = 'OK   the next keys: complete, sealed, matches the record'; $holder = $k
    } elseif ($record -and $record.Replacement -and $k.Digest -eq $record.Replacement.Replaces) {
      $role = 'REPLACED by the record'
    } elseif (Test-InForce $k $record) {
      $role = 'used: the keys the node signs with now'
    } elseif ($record) { $role = 'old: the record no longer refers to it' }
    else { $role = 'intact' }
    Say ('{0,-9} {1}' -f $k.Name, $role)
  }
  if (-not $kits.Count) { Say 'kits      none' }
  if ($record -and -not $holder -and -not @($kits | Where-Object { $_.Problems.Count -and $_.Claimed -eq $record.Next }).Count) {
    $replaced = @($kits | Where-Object { -not $_.Problems.Count -and $record.Replacement -and $_.Digest -eq $record.Replacement.Replaces }) | Select-Object -First 1
    if ($replaced) {
      $problems += ("anchor #$($record.Replacement.At) replaces your kit $($replaced.Name) with one that is not on this PC, from " +
        "$(Format-Local $record.Replacement.EffectiveAt). If you did not make that replacement, the node's keys are stolen: " +
        "rotate with $($replaced.Name) before then (docs/CONTINUITY.md)")
    } else {
      $problems += ("the kit the public record commits to ($(Get-Short $record.Next)) is not on this PC. If the phone made a new kit, " +
        "save it (bash termux/rf-kit.sh send, then rf-kit save); if nobody rotated, upgraded or replaced the kit, see docs/CONTINUITY.md")
    }
  }
  $intact = @($kits | Where-Object { -not $_.Problems.Count })
  if ($null -eq $record -and -not $intact.Count) { $problems += "there is no intact kit on this PC ($Keys)" }
  if ($holder) {
    $checked = Get-DriveChecked $holder.Name (Get-Fingerprint (Get-DirSums $holder.Path))
    $when = if ($checked) { ConvertTo-Utc $checked.checked_at } else { $null }
    if ($null -ne $when -and ([datetime]::UtcNow - $when).TotalDays -gt $DriveRecheckDays) {
      $notes += "the Google Drive copy of $($holder.Name) was last checked $(Format-Local $when): check it again with  rf-kit drive $($holder.Name)"
    } elseif ($null -ne $when) { Say "Google Drive copy of $($holder.Name): checked $(Format-Local $when)" }
    else { $notes += "the Google Drive copy of $($holder.Name) has not been checked by rf-kit yet:  rf-kit drive $($holder.Name)" }
  }
  if (Test-Path -LiteralPath $Keys -PathType Container) { Write-State $state }
  foreach ($n in $notes) { Say "note: $n" 'Yellow' }
  if ($problems.Count) {
    foreach ($p in $problems) { Say "PROBLEM: $p" 'Red' }
    Write-Log ('check: ' + ($problems -join ' | '))
    if ($Scheduled) { Show-Alert (($problems -join "`n`n") + "`n`nRun  rf-kit check  for details.") }
    return 1
  }
  if ($null -eq $record) {
    Say ('OK for now: intact kit(s) on this PC: ' + (@($intact | ForEach-Object { $_.Name }) -join ', ') +
      ' (which one the record commits to is checked once it can be read)') 'Green'
    Write-Log 'check: OK without the record'
    return 0
  }
  Say "OK: the kit the public record commits to is on this PC: $($holder.Path)" 'Green'
  Write-Log "check: OK ($($holder.Name))"
  return 0
}

function Invoke-Retire {
  Initialize-Keys
  $record = Get-RecordOrStop
  if ($null -eq $record) { return 1 }
  return [int](@(Remove-UsedKits $record)[-1])
}

function Invoke-Install {
  Initialize-Keys
  $dir = Join-Path $Keys 'tools'
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $target = Join-Path $dir 'rf-kit.ps1'
  if ($PSCommandPath -and ([IO.Path]::GetFullPath($PSCommandPath) -ne [IO.Path]::GetFullPath($target))) {
    Copy-Item -LiteralPath $PSCommandPath -Destination $target -Force
  }
  [IO.File]::WriteAllText((Join-Path $dir 'rf-kit.cmd'),
    "@powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$target`" %*`r`n", [Text.Encoding]::ASCII)
  Say "Installed: $target" 'Green'
  if ($OnWindows) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not (@("$userPath" -split ';') -contains $dir)) {
      [Environment]::SetEnvironmentVariable('Path', ((("$userPath").TrimEnd(';') + ';' + $dir).TrimStart(';')), 'User')
    }
    if (-not (@($env:Path -split ';') -contains $dir)) { $env:Path += ";$dir" }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$target`" check -Scheduled"
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At '12:00'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force `
      -Description 'Checks that the RightsFrames next-key kit the public record commits to is on this PC (rf-kit check).' | Out-Null
    Say "The rf-kit command works in new windows. Every Sunday at 12:00 (or when the PC is next on) '$TaskName' runs rf-kit check; a window pops up if something is wrong." 'Green'
  } else {
    Say 'No Task Scheduler on this system: run  rf-kit check  every week yourself.' 'Yellow'
  }
  Write-Log 'installed'
  return [int](@(Invoke-Check)[-1])
}

function Invoke-Update {
  $dir = Join-Path $Keys 'tools'
  $target = Join-Path $dir 'rf-kit.ps1'
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('rf-kit-' + [guid]::NewGuid().ToString('N') + '.ps1')
  try {
    if ($Source -match '^https?://') {
      [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest -Uri $Source -OutFile $tmp -UseBasicParsing
    } else { Copy-Item -LiteralPath $Source -Destination $tmp }
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($tmp, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw 'the downloaded tool does not parse' }
    Copy-Item -LiteralPath $tmp -Destination $target -Force
  } catch {
    Say "STOP: could not update ($($_.Exception.Message)). The tool is unchanged." 'Red'
    return 1
  } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
  Say "Updated: $target" 'Green'
  Write-Log 'updated'
  return 0
}

function Show-Usage {
  Say 'rf-kit save             take the kit the phone sent (bash termux/rf-kit.sh send ...): PC + Google Drive'
  Say 'rf-kit send [rf-kit-N]  put the committed kit in the phone''s Download folder (for rf-kit.sh rotate)'
  Say 'rf-kit check            is the kit the public record commits to here and intact?'
  Say 'rf-kit drive rf-kit-N   check the Google Drive copy (download it; this compares it)'
  Say 'rf-kit retire           delete the used kits (after rf-kit.sh rekey), here and in Google Drive'
  Say 'rf-kit install          the rf-kit command and a weekly check'
  Say 'rf-kit update           the newest rf-kit from GitHub main'
}

switch ($Command.ToLower()) {
  'save' { $code = @(Invoke-Save)[-1] }
  'send' { $code = @(Invoke-Send $Target)[-1] }
  'check' { $code = @(Invoke-Check)[-1] }
  'drive' { $code = @(Invoke-Drive $Target)[-1] }
  'retire' { $code = @(Invoke-Retire)[-1] }
  'install' { $code = @(Invoke-Install)[-1] }
  'update' { $code = @(Invoke-Update)[-1] }
  default { Show-Usage; $code = if ($Command -in 'help', '-h', '--help', '/?') { 0 } else { 1 } }
}
exit ([int]$code)
