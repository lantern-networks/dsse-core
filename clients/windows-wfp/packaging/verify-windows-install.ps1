<#
.SYNOPSIS
  Did the install actually produce a steering device? Run after installing DsseAgent.msi.

.DESCRIPTION
  .\verify-windows-install.ps1 [-ExpectInterceptionCA <substring>] [-Probe <url>]

  WHY THIS EXISTS (2026-09-04, written from the first walk of this lane from the published tree).
  The MSI returned exit 0, four services appeared, the driver loaded, the device enrolled, and the agent
  reported enforcement=healthy (filters=6/6). Every indicator an installer can check was green. On that same
  box `curl https://example.com` failed with "unable to get local issuer certificate" - because the profile
  carried no interception root, so nothing on the machine could verify the authority that was inspecting it.

  Nothing in the Windows lane would have told anyone. macOS has verify_macos_install.sh; this side had four
  build scripts and no way to ask a finished machine whether it works. The person who installed it could only
  find out by reading the agent log, running openssl by hand, and enumerating the certificate store - which is
  what was done to discover the defect, and is not something a reader of the published tree can be asked to do.

  So the last checks here are the ones the ENDPOINT performs: real TLS to a real host, and look at who signed
  it - measured against the root THE PROFILE ANNOUNCES, not against a name.

  AND BOTH TRUST PATHS ARE ASKED, because on Windows they disagree. Programs that use the OS certificate store
  (Edge, Chrome, Git built against schannel, Invoke-WebRequest) and programs that carry their own CA bundle
  (curl, openssl, python-requests, node) can give opposite answers on the same machine at the same second.
  Measured on win-dev-1: OS path 200, curl "SSL certificate problem". Asking only one would have reported a
  healthy device.

  Exit 0 only if the device is genuinely steering. Every check prints what it observed, because a verifier
  that only says PASS/FAIL is a verifier nobody can debug.
#>
param(
  [string] $ExpectInterceptionCA = $env:DSSE_EXPECT_INTERCEPTION_CA,
  [string] $Probe = "https://example.com",
  # After `msiexec /x`: say what the uninstall left behind, why, and when it is safe to remove.
  [switch] $AfterUninstall
)

$ErrorActionPreference = 'Continue'
$script:fail = 0
$script:unanswered = 0
$script:unansweredList = @()
function ok   { param($m) Write-Host ("  ok   " + $m) }
function bad  { param($m) Write-Host ("  FAIL " + $m); $script:fail++ }
function note { param($m) Write-Host ("       " + $m) }
# A THIRD STATE, because "could not be measured" is neither. Folding it into the passing side makes a
# verifier that reports green for a question it never asked - which is the shape this whole lane keeps
# producing. Counted separately and named in the summary, so a PASS says what it did NOT answer.
function na   { param($m) Write-Host ("  n/a  " + $m); $script:unanswered++; $script:unansweredList += $m }

# THE INSTALLER'S FAIL-CLOSED HOLD (2026-12-05). A version change on a fail-closed endpoint places persistent
# WFP filters that admit only loopback, dsse-steer.exe and DHCP until the new agent arms (package
# failclosedhold). They are meant to exist for the minute an upgrade takes. Read through netsh so the answer
# does not depend on any DSSE binary still being installed - after an uninstall none is. Returns the number of
# hold filters, or $null when the filter table could not be read.
function Get-FailClosedHoldCount {
  $tmp = Join-Path $env:TEMP ("dsse-wfp-filters-" + [guid]::NewGuid().ToString('N') + ".xml")
  try {
    & netsh wfp show filters file="$tmp" | Out-Null
    if (-not (Test-Path $tmp)) { return $null }
    return ([regex]::Matches((Get-Content $tmp -Raw), '<name>DsseFailClosedHold[A-Za-z0-9]*</name>')).Count
  } catch { return $null }
  finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
}

# THE WITHDRAWN-EXCLUSION BLOCKS (2026-12-19, R4-1). While the agent takes a signature exclusion away, it blocks new
# connections of that program's path until the driver confirms a table without it. On a fail-closed endpoint they
# outlive a dead agent on purpose (the driver keeps its table). An administrator's stop of the service, recover and
# the uninstall lift them. Counted apart from the hold. Returns the number of block filters, or $null when the
# filter table could not be read.
function Get-WithdrawnExclusionBlockCount {
  $tmp = Join-Path $env:TEMP ("dsse-wfp-filters-" + [guid]::NewGuid().ToString('N') + ".xml")
  try {
    & netsh wfp show filters file="$tmp" | Out-Null
    if (-not (Test-Path $tmp)) { return $null }
    return ([regex]::Matches((Get-Content $tmp -Raw), '<name>DsseWithdrawnExclusionBlock[A-Za-z0-9]*</name>')).Count
  } catch { return $null }
  finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
}

function Get-Sha256Hex {
  param([byte[]] $Der)
  $h = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($h.ComputeHash($Der)) -replace '-', '').ToLowerInvariant() } finally { $h.Dispose() }
}

# WHICH INTERCEPTION ROOTS COUNT AS THIS DEPLOYMENT'S (2026-12-06, W-VERIFY). This used to be the root in the
# install profile, or interception-root.pem - both written once, at install. After the organization switched to
# its next root (12-05, sa.lab051) the device was inspected correctly under the new root and this script FAILED
# it, because it was still comparing against the root of the install. The agent keeps the deployment's current
# list - in force, staged and retiring - in trust_anchor_pointer.json (interception_root_sha256), adopted from a
# signed trust bundle; it is the same list the agent reports from. When that list exists it is the answer, and
# the install-time root is not added to it: a root the deployment no longer announces must not keep passing.
# Returns $null when neither source names a root.
function Get-AnnouncedInterceptionRoots {
  param([string] $DataDir, $Payload)
  foreach ($p in @((Join-Path $DataDir 'trust_anchor_pointer.json'), (Join-Path $DataDir 'enroll\trust_anchor_pointer.json'))) {
    if (-not (Test-Path $p)) { continue }
    try { $ptr = Get-Content $p -Raw | ConvertFrom-Json } catch { continue }
    $fps = @($ptr.interception_root_sha256 | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($fps.Count -gt 0) {
      return [pscustomobject]@{ Source = "the roots the deployment announces now ($p)"; Sha256 = $fps }
    }
  }
  $pem = $null; $src = $null
  if ($Payload -and $Payload.deployment.interception_root_pem) { $pem = $Payload.deployment.interception_root_pem; $src = 'the root in the install profile' }
  elseif (Test-Path (Join-Path $DataDir 'interception-root.pem')) { $pem = Get-Content (Join-Path $DataDir 'interception-root.pem') -Raw; $src = 'interception-root.pem' }
  if (-not $pem) { return $null }
  $m = [regex]::Match($pem, '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----')
  if (-not $m.Success) { return $null }
  $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
  return [pscustomobject]@{ Source = "$src (no announced list from the agent yet)"; Sha256 = @(Get-Sha256Hex $der) }
}

$progFiles = Join-Path $env:ProgramFiles "DSSE"
$progData  = Join-Path $env:ProgramData  "DSSE"
$icRoot    = Join-Path $progData "interception-root.pem"

if ($AfterUninstall) {
  # WHY THIS MODE EXISTS (2026-09-04). `msiexec /x` returned 0, removed all four services, and left the
  # deployment's root trusted machine-wide plus the device identity, its sealed private key, the profile and
  # the signing key on disk - with no line in the uninstall log saying a certificate removal had even been
  # attempted. The uninstall is deliberately not allowed to fail, so it also says nothing; that silence is
  # what this mode replaces. The macOS uninstaller says what it left and why, and this is the same sentence.
  Write-Host "== after uninstall: what is left on this machine =="

  $svc = Get-Service DsseSteer,DsseWfp,DsseWatchdog,DsseUpdater -ErrorAction SilentlyContinue
  if ($svc) { foreach ($s in $svc) { bad "$($s.Name) still exists ($($s.Status)) - the uninstall did not complete" } }
  else { ok "all four services are gone" }
  $hold = Get-FailClosedHoldCount
  if ($null -eq $hold) { na "whether the installer's fail-closed hold is gone could not be read (netsh wfp show filters; run elevated)" }
  elseif ($hold -gt 0) {
    bad "the installer's fail-closed hold is STILL IN PLACE ($hold filter(s) named DsseFailClosedHold*) - this machine reaches nothing but loopback, and no DSSE agent is left to lift it"
    note "  install the agent again and uninstall it (the uninstall lifts the hold), or run dsse-steer.exe --mode recover from the package"
  }
  else { ok "no fail-closed hold is left: outbound traffic is not blocked by anything this install placed" }
  $wblock = Get-WithdrawnExclusionBlockCount
  if ($null -eq $wblock) { na "whether the withdrawn-exclusion blocks are gone could not be read (netsh wfp show filters; run elevated)" }
  elseif ($wblock -gt 0) {
    bad "withdrawn-exclusion blocks are STILL IN PLACE ($wblock filter(s) named DsseWithdrawnExclusionBlock*) - a program whose signature exclusion was being withdrawn cannot open new connections, and no DSSE agent is left to lift them"
    note "  install the agent again and uninstall it, or run dsse-steer.exe --mode recover from the package"
  }
  else { ok "no withdrawn-exclusion block is left" }
  # 2026-12-19: an empty folder is still something the uninstall left (a lock file created after Windows Installer
  # had decided what to remove kept it there, and this used to pass as a note).
  if (Test-Path $progFiles) {
    $left = @(Get-ChildItem $progFiles -Force -Recurse -ErrorAction SilentlyContinue)
    bad "$progFiles is still there after the uninstall ($($left.Count) item(s)$(if ($left.Count -gt 0) { ': ' + (($left | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ') }))"
  }
  else { ok "$progFiles is gone" }
  # 0.5.2 A10 (2026-12-19): the uninstall removes the updater's files (update\ but the administrator's plan.json) and
  # the release tool folder (fail-closed-hold\). It keeps them only while an update is in progress or the hold is in
  # place, so anything left here otherwise is a removal that did not happen.
  $updLeft = @()
  $updDir = Join-Path $progData 'update'
  if (Test-Path $updDir) { $updLeft = @(Get-ChildItem $updDir -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'plan.json' }) }
  if ($updLeft.Count -gt 0) { bad "the updater's files are still in $updDir after the uninstall ($($updLeft.Count) item(s): $(($updLeft | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', '))" }
  else { ok "the updater's files are gone$(if (Test-Path (Join-Path $updDir 'plan.json')) { ' (the local plan.json is kept)' })" }
  $holdDir = Join-Path $progData 'fail-closed-hold'
  if (Test-Path $holdDir) {
    $hl = @(Get-ChildItem $holdDir -Force -Recurse -ErrorAction SilentlyContinue)
    bad "$holdDir is still there after the uninstall ($($hl.Count) item(s)$(if ($hl.Count -gt 0) { ': ' + (($hl | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ') }))"
    if ($hold -gt 0) { note "  it holds the tool that lifts the hold: lift the hold first" }
  }
  else { ok "$holdDir is gone" }

  # MATCHED BY FINGERPRINT, NEVER BY SUBJECT. A torn-down deployment and the one that replaced it can hold
  # roots with the SAME name and different keys - measured on the macOS side, two same-subject roots in one
  # keychain, one of them from a deployment that no longer existed and valid until 2036. Removing by name
  # takes the wrong one and the machine keeps trusting the dead authority.
  # KEYED BY FINGERPRINT, NOT BY FILE. One certificate is routinely carried by more than one artefact - a
  # deployment whose step-up portal runs on its own transport certificate writes the same root as both
  # step_up_portal_ca.pem and transport_ca.pem. Listing per file printed it twice and printed the removal
  # command twice, which reads as two problems and invites running a destructive command a second time.
  # ONLY WHAT PROVISIONING ADDED (2026-11-04). Provisioning records, beside each PEM it trusts, the SHA-256 of
  # every certificate it actually added (<pem>.added-by-provisioning). A certificate that was trusted BEFORE -
  # typically the deployment anchor an administrator imported to reach the Console - is not the agent's to take
  # back, and is reported as kept rather than as a failure.
  # DECIDED THE WAY THE UNINSTALL DECIDES, PER FILE (2026-11-08, review C2R1 of acceptance C). The uninstall
  # takes trust back from three files only - interception-root.pem, interception_root.pem and
  # step_up_portal_ca.pem - and for each it owns what that file's record names (<pem>.added-by-provisioning);
  # with no record, what the note an upgrade left says the older package trusted (<pem>.trusted-by-older-package);
  # with neither, every certificate in the file, as an older package's removal would (onlyWhatProvisioningAdded
  # in packaging/cmd/profileapply/trust_added_record.go). A root one of those files owns and the store still holds
  # is a failed removal. transport_ca.pem and trust_anchors_adopted.pem are written for the agent's own
  # verification, never put in a trust store by provisioning and never taken back, so a root only they carry - the
  # deployment anchor an administrator imported to reach the Console - is kept, not failed.
  # Two earlier answers were each wrong once: judging transport_ca.pem by the old expectation FAILED a correct
  # uninstall on the administrator's anchor (acceptance C, 2026-11-08); then reading "any record on the machine" as
  # "this package recorded everything" let an interception root survive when an upgrade stopped between files.
  $takenBack = @('interception-root.pem','interception_root.pem','step_up_portal_ca.pem')
  $seen = @{}
  foreach ($pem in $takenBack + @('transport_ca.pem','trust_anchors_adopted.pem')) {
    $p = Join-Path $progData $pem
    if (-not (Test-Path $p)) { continue }
    $ownsAll = $false
    $owned = @()
    if ($takenBack -contains $pem) {
      if (Test-Path "$p.added-by-provisioning") {
        $owned = @(Get-Content "$p.added-by-provisioning" | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
      } elseif (Test-Path "$p.trusted-by-older-package") {
        $owned = @(Get-Content "$p.trusted-by-older-package" | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
      } else {
        $ownsAll = $true
      }
    }
    $raw = Get-Content $p -Raw
    foreach ($blk in ([regex]::Matches($raw, '(?s)-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----'))) {
      try {
        $der = [Convert]::FromBase64String(($blk.Groups[1].Value -replace '\s',''))
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,$der)
        $inStore = Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root -ErrorAction SilentlyContinue |
                   Where-Object { $_.Thumbprint -eq $c.Thumbprint }
        if (-not $inStore) { continue }
        $sha = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($der)) -replace '-','').ToLowerInvariant()
        if (-not $seen.ContainsKey($c.Thumbprint)) {
          $seen[$c.Thumbprint] = [pscustomobject]@{ Cert = $c; Files = @(); Owned = $false }
        }
        $e = $seen[$c.Thumbprint]
        $e.Files += $pem
        if (($takenBack -contains $pem) -and ($ownsAll -or ($owned -contains $sha))) { $e.Owned = $true }
      } catch { }
    }
  }
  $left = @{}
  $kept = @{}
  foreach ($k in $seen.Keys) {
    $e = $seen[$k]
    if ($e.Owned) { $left[$k] = $e } else { $kept[$k] = $e.Cert }
  }
  foreach ($k in $left.Keys) {
    $e = $left[$k]
    bad "still TRUSTED: $($e.Cert.Subject)"
    note "  fingerprint $k, carried by $($e.Files -join ' and '), valid until $($e.Cert.NotAfter.ToString('yyyy-MM-dd'))"
  }
  if ($left.Count -eq 0) { ok "no certificate this install carried is still in a trust store" }
  foreach ($k in $kept.Keys) {
    if (-not $left.ContainsKey($k)) { note "kept: $($kept[$k].Subject) - not a certificate this install put in the trust store, so the uninstall left it" }
  }

  # KEPT ON PURPOSE, SO NOT A FAILURE (2026-11-07). The uninstall keeps the device identity under enroll\ with
  # the signed install profile and its key, so that reinstalling for the same organization restores the device
  # (windows-agent.md, "Removing it"). This check used to count the identity as a failure, and nothing could
  # clear it: removing the device at the Console does not touch this disk. Every uninstall on the 0.4.1
  # acceptance runs ended "1 thing(s) remain", and a check that cannot pass teaches its reader to skip its last
  # line. What it still has to say: what was kept, where, and that the identity stays enrolled at the
  # deployment until an administrator removes the device.
  $kept = @()
  if (Test-Path (Join-Path $progData "enroll\device.key.dpapi")) { $kept += "the device identity ($progData\enroll)" }
  foreach ($f in 'install-profile.json','profile_signing_key.txt') {
    if (Test-Path (Join-Path $progData $f)) { $kept += "$f" }
  }
  if ($kept.Count -gt 0) {
    note "kept on purpose, so a reinstall for the same organization restores this device: $($kept -join ', ')"
    note "  the device identity stays enrolled at the deployment until an administrator removes the device;"
    note "  device.key.dpapi is sealed to this machine's SYSTEM account, so it is not portable"
  }

  Write-Host ""
  Write-Host "what to do, and what NOT to do:"
  note "at the Console: Devices > this device > Remove device. The machine cannot revoke its own enrolment."
  if ($left.Count -gt 0) {
    note "take each certificate BY FINGERPRINT - never by subject, another deployment can share the name:"
    foreach ($k in $left.Keys) {
      Write-Host ("       Get-ChildItem Cert:\LocalMachine\Root | Where-Object { `$_.Thumbprint -eq '" + $k + "' } | Remove-Item")
    }
  }
  if ($kept.Count -gt 0) {
    note "when this PC leaves DSSE, or before installing it for another deployment or organization, and only"
    note "after confirming the kept files are this deployment's: Remove-Item -Recurse `"`$env:ProgramData\DSSE`""
  } else {
    note "then: Remove-Item -Recurse `"`$env:ProgramData\DSSE`""
  }
  note "DO NOT remove a CA bundle other programs were pointed at while this agent was running: shells and"
  note "daemons started before the uninstall still hold that path, and taking it removes TLS from them"
  note "entirely. After a reboot nothing holds it and it can go."

  Write-Host ""
  if ($script:unanswered -gt 0) { foreach ($u in $script:unansweredList) { Write-Host ("  not answered: " + $u) } }
  if ($script:fail -eq 0) {
    if ($kept.Count -gt 0) {
      Write-Host "verify-windows-install: PASS - the uninstall removed what it runs and trusts; it kept the registration listed above on purpose."
    } else {
      Write-Host "verify-windows-install: PASS - the uninstall left nothing behind."
    }
    exit 0
  }
  Write-Host "verify-windows-install: $($script:fail) thing(s) remain after an uninstall that returned 0."
  exit 1
}

Write-Host "== 1. installed files =="
foreach ($f in 'dsse-steer.exe','dsse-watchdog.exe','dsse-updater.exe','profileapply.exe','dsse-wfp.sys') {
  $p = Join-Path $progFiles $f
  if (Test-Path $p) { ok "$f" } else { bad "$f is missing from $progFiles" }
}
foreach ($f in 'install-profile.json','transport_ca.pem') {
  $p = Join-Path $progData $f
  if (Test-Path $p) { ok "$f" } else { bad "$f is missing from $progData - provisioning did not complete" }
}
if (Test-Path $icRoot) { ok "interception-root.pem" } else { note "no interception-root.pem - see section 6" }

Write-Host "== 2. code identity =="
foreach ($f in 'dsse-steer.exe','dsse-wfp.sys') {
  $p = Join-Path $progFiles $f
  if (-not (Test-Path $p)) { continue }
  $sig = Get-AuthenticodeSignature $p
  if ($sig.Status -eq 'Valid') { ok "$f signed by $($sig.SignerCertificate.Subject)" }
  else { note "$f signature status: $($sig.Status) - unsigned builds run, but nothing vouches for them" }
}
# The driver's signer decides whether this machine can load it at all. A self-signed TEST driver - which is
# what clients/windows-wfp/driver/BUILD.md produces - requires Secure Boot OFF. That is a property of the
# machine, not of the install, so it is measured here rather than assumed.
$sysPath = Join-Path $progFiles "dsse-wfp.sys"
if (Test-Path $sysPath) {
  $dsig = Get-AuthenticodeSignature $sysPath
  $attested = $dsig.SignerCertificate.Subject -match 'Windows Hardware Compatibility Publisher'
  $sb = $null
  try { $sb = Confirm-SecureBootUEFI } catch { }
  if ($attested) { ok "driver is attestation-signed by Microsoft - it loads with Secure Boot on" }
  elseif ($sb -eq $true) {
    bad "driver is NOT attestation-signed and Secure Boot is ON - this driver cannot load on this machine"
    note "a driver built from driver/BUILD.md is test-signed; attestation needs an EV certificate and a Partner Center submission"
  }
  else { na "whether this driver can load was not established: it is not attestation-signed and the Secure Boot state could not be read" }
}

Write-Host "== 3. the driver and the services =="
foreach ($svc in 'DsseWfp','DsseSteer') {
  $s = Get-Service $svc -ErrorAction SilentlyContinue
  if (-not $s) { bad "$svc does not exist"; continue }
  if ($s.Status -eq 'Running') { ok "$svc is $($s.Status) (start=$($s.StartType))" }
  else { bad "$svc is $($s.Status) (start=$($s.StartType)) - the device is not steering" }
}
foreach ($svc in 'DsseWatchdog','DsseUpdater') {
  $s = Get-Service $svc -ErrorAction SilentlyContinue
  if ($s) { note "$svc is $($s.Status) (start=$($s.StartType))" } else { note "$svc does not exist" }
}

Write-Host "== 4. the device's own record of the install =="
$enrolled = Join-Path $progData "enroll\enrolled.json"
if (Test-Path $enrolled) {
  try {
    $e = Get-Content $enrolled -Raw | ConvertFrom-Json
    ok "enrolled as '$($e.device_id)' in organization '$($e.tenant)' (group '$($e.group)') at $($e.enrolled_at)"
  } catch { bad "enrolled.json is present but unreadable: $($_.Exception.Message)" }
}
else {
  bad "no enrolled.json - this device has an install but no identity, so it cannot open the tunnel"
  note "the agent enrols on its FIRST START. If DsseSteer has never run, start it and re-run this."
}
foreach ($f in 'device.crt','device.key.dpapi') {
  $p = Join-Path $progData "enroll\$f"
  if (Test-Path $p) { ok "enroll\$f" } else { bad "enroll\$f is missing - the identity is incomplete" }
}

Write-Host "== 4b. can this device ever be updated? =="
# An agent that cannot accept a signed update is a machine that will hold today's defects forever, and nothing
# else in the install reports it.
$profilePath = Join-Path $progData "install-profile.json"
$payload = $null
if (Test-Path $profilePath) {
  try {
    $env0 = Get-Content $profilePath -Raw | ConvertFrom-Json
    $payload = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env0.payload_b64)) | ConvertFrom-Json
  } catch { na "install-profile.json could not be decoded, so nothing it carries was checked: $($_.Exception.Message)" }
}
if ($payload) {
  $keys = @($payload.deployment.update_signing_keys) | Where-Object { $_ }
  if ($keys.Count -gt 0) { ok "$($keys.Count) update-signing key(s) - a signed update can be accepted" }
  else { bad "no update-signing keys in the profile - this device can never be updated" }
  # The profile's update_publisher_team_id is the macOS package identity (an Apple Team ID) and says nothing about
  # Windows (found 2026-11-04: this line printed it as the Windows publisher). The Windows updater checks the
  # Authenticode publisher and the signing-key pins it is GIVEN on its command line, so those are what is read.
  $updSvc = Get-CimInstance Win32_Service -Filter "Name='DsseUpdater'" -ErrorAction SilentlyContinue
  if (-not $updSvc) { na "DsseUpdater is not installed, so the publisher and keys it checks were not read" }
  else {
    $updArgs = [string]$updSvc.PathName
    # Read the way Windows splits a command line: a value is quoted only when it has a space in it, so
    # "subject:LANTERN NETWORKS, INC." arrives quoted and subject:Lantern or thumbprint:<hex> do not - and the
    # updater's arguments are rewritten without quotes when pins are restored. Both forms, and --flag=value.
    $pubs = @([regex]::Matches($updArgs, '--update-publisher(?:=|\s+)(?:"([^"]*)"|([^\s"]+))') | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } })
    $pins = @([regex]::Matches($updArgs, '--update-pin(?:=|\s+)"?([0-9a-fA-F]{64})"?') | ForEach-Object { $_.Groups[1].Value })
    # An empty value (--update-publisher "") is read by the updater as no publisher at all.
    if ($pubs.Count -eq 1 -and "$($pubs[0])".Trim()) { ok "DsseUpdater accepts update packages signed by '$($pubs[0])'" }
    elseif ($pubs.Count -eq 1) { bad "DsseUpdater's --update-publisher is empty - the updater reads that as no publisher, so this device refuses every update and rollback until it is reinstalled from an MSI built with -UpdatePublisher" }
    elseif ($pubs.Count -eq 0) { bad "DsseUpdater has no --update-publisher - this device refuses every update and rollback until it is reinstalled from an MSI built with -UpdatePublisher (0.4.1 installs set one)" }
    else { bad "DsseUpdater has $($pubs.Count) --update-publisher arguments - it is ambiguous which publisher is checked" }
    if ($pins.Count -gt 0) { ok "DsseUpdater holds $($pins.Count) update-signing key pin(s)" }
    else { bad "DsseUpdater holds no --update-pin - it cannot verify an update manifest" }
  }
}
else { na "the update path was not judged - there is no decodable profile to read it from" }

Write-Host "== 5. steering is configured AND armed =="
$hold = Get-FailClosedHoldCount
if ($null -eq $hold) { na "whether the installer's fail-closed hold is in place could not be read (netsh wfp show filters; run elevated)" }
elseif ($hold -gt 0) {
  bad "the installer's fail-closed hold is in place ($hold filter(s)): nothing but loopback and the agent leaves this machine. Normal for the minute a version change takes; the agent lifts it when its redirect arms. Still here means the agent never armed"
  note "  look in dsse-steer.log for 'fail_closed_hold'; dsse-steer.exe --mode recover (elevated) lifts it, and so does uninstalling"
}
else { ok "no installer fail-closed hold is in place" }
# FAIL-CLOSED WITH NO AGENT (2026-12-05, E6). On a fail-closed device a dead agent's redirect is left in place on
# purpose and the watchdog starts the agent again; if it cannot, the device refuses every connection, by
# design, until a person acts. That must be said plainly, not left to look like a network fault.
$steerSvc = Get-Service DsseSteer -ErrorAction SilentlyContinue
if ($payload -and "$($payload.posture)" -eq 'fail-closed' -and $steerSvc -and $steerSvc.Status -ne 'Running') {
  bad "FAIL-CLOSED and DsseSteer is $($steerSvc.Status) (start: $($steerSvc.StartType)): this device refuses connections until the agent is back. The watchdog starts it on its own after a crash (Application log, source DsseWatchdog, events 109/110 say whether it could)"
  note "  if it does not come back: read dsse-steer.log for why; uninstalling the agent, or dsse-steer.exe --mode recover (elevated), restores the network"
}
if ($payload) {
  ok "profile v$($payload.version) posture=$($payload.posture) transport=$($payload.transport_url)"
  $eps = @($payload.transport_endpoints) | Where-Object { $_ }
  if ($eps.Count -gt 0) { note "$($eps.Count) door(s): $($eps -join ', ')" }
  # The profile says what the machine SHOULD do. Below is what it IS doing; they are different questions and
  # this tree has shipped installs where they disagreed.
  if ($payload.start_mode -eq 'auto') {
    $s = Get-Service DsseSteer -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -ne 'Automatic') {
      bad "profile says start_mode=auto but DsseSteer start type is $($s.StartType) - the device will not steer after a reboot"
    }
    else { ok "start_mode=auto matches the service start type" }
  }
}
else { na "what this device was CONFIGURED to do was not checked - the profile could not be read, so the machine's state could not be compared against it" }
$log = Join-Path $progFiles "dsse-steer.log"
if (Test-Path $log) {
  $tail = Get-Content $log -Tail 400 -ErrorAction SilentlyContinue
  $hb = $tail | Select-String 'heartbeat sent' | Select-Object -Last 1
  # AND HOW OLD IT IS. A verifier that reads the last heartbeat without asking when it was written reports a
  # stopped agent as healthy - the log still holds the line the agent wrote just before it stopped. Measured
  # on win-dev-1 while writing this file: the box was disarmed and this check said ok. That is the same shape
  # this whole lane keeps producing - a photograph taken once that nobody retakes.
  if ($hb) {
    $ts = $null
    if ($hb.Line -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
      try { $ts = [datetime]::ParseExact($matches[1], 'yyyy-MM-dd HH:mm:ss', $null) } catch { }
    }
    if ($ts) {
      $age = ((Get-Date) - $ts).TotalSeconds
      if ($age -le 120) { ok (("last heartbeat {0:N0}s ago: " -f $age) + $hb.Line.Substring([Math]::Max(0, $hb.Line.IndexOf('heartbeat')))) }
      else { bad ("the last heartbeat is {0:N0}s old - the agent has stopped talking to the deployment" -f $age) }
    }
    else { note ("a heartbeat line exists but its timestamp could not be read: " + $hb.Line) }
  }
  else { bad "no heartbeat in the recent log - the agent is not talking to the deployment" }
  $reg = $tail | Select-String 'steering through region' | Select-Object -Last 1
  if ($reg) { note $reg.Line.Substring([Math]::Max(0, $reg.Line.IndexOf('steering through region'))) }
}
else { bad "no agent log at $log" }

Write-Host "== 6. the endpoint test - is traffic actually steered and inspected? =="
# MEASURED AGAINST THE ROOT THE PROFILE ANNOUNCES, NOT AGAINST A NAME. Every organization with its own
# interception authority is issued under its OWN name, so a name match reports "not inspected" on a device that
# is inspecting perfectly. The question asked is whether the chain the server PRESENTS leads to the root the
# profile carries - which needs no name and no trust store, so it cannot be fooled by a root this machine
# happens to trust either.
$leafIssuer = $null
$chainRoot = $null
# THE INTERMEDIATES COME FROM THE HANDSHAKE, NOT FROM THIS MACHINE. The first version built the chain from
# the leaf alone. The issuing CAs are sent by the server and are in no store here, so X509Chain had nothing
# to build THROUGH: it returned a one-element chain whose "root" was the leaf, and this check reported "not
# inspected" on a device that was inspecting perfectly. That is the exact failure its own comment warns
# about - a verifier that fails on the product working correctly sends the next person to fix a device that
# is not broken. Measured on win-dev-1 the first time this ran against an organization that owns its
# interception authority.
#
# schannel validates using what the server sent; a standalone Build cannot see it. The certificates ARE
# reachable, in the validation callback's ChainPolicy.ExtraStore, so they are taken from there and the chain
# is built with them. Warming the OS cache with a prior request does not help - measured, still one element.
$leafIssuer = $null
$chainRoot = $null
$chainLen = 0
# AuthenticateAsClientAsync can call validation on a worker thread. Keep that
# callback in managed code: a PowerShell scriptblock requires a runspace.
if (-not ('DsseStrictTlsObservation' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public sealed class DsseStrictTlsObservation {
  public readonly List<X509Certificate2> Served = new List<X509Certificate2>();
  public SslPolicyErrors Errors;
  public string[] ChainStatus = new string[0];
  public RemoteCertificateValidationCallback Callback { get { return Validate; } }
  public bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
    Errors = errors;
    if (chain != null) {
      // Copied from the certificate object, not from its bytes: the byte[] constructor is obsolete in .NET 9
      // (SYSLIB0057), and Add-Type in PowerShell 7 refuses to compile it. This one works in 5.1 and 7.
      foreach (X509Certificate2 cert in chain.ChainPolicy.ExtraStore)
        Served.Add(new X509Certificate2(cert));
      var statuses = new List<string>();
      foreach (X509ChainStatus status in chain.ChainStatus) statuses.Add(status.Status.ToString());
      ChainStatus = statuses.ToArray();
    }
    return errors == SslPolicyErrors.None;
  }
}
'@
}
$observation = New-Object DsseStrictTlsObservation
# Set in 6 when the certificate presented for the probe names nowhere to ask about revocation. 6b reads it.
$script:revocationUnpublished = $false
$ssl = $null
$tcp = $null
$ch = $null
try {
  $u = [Uri]$Probe
  if ($u.Scheme -ne 'https') { throw 'the inspection probe must use HTTPS' }
  $tcp = New-Object Net.Sockets.TcpClient
  $connect = $tcp.ConnectAsync($u.Host, $u.Port)
  if (-not $connect.Wait(5000)) { throw 'TCP connection timed out' }
  # An async method's Task is a Task<VoidTaskResult> underneath, so GetResult() returns that object and
  # PowerShell printed "System.Threading.Tasks.VoidTaskResult" into the report (0.4.1 acceptance B rerun).
  $null = $connect.GetAwaiter().GetResult()
  $cb = $observation.Callback
  $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, $cb)
  $auth = $ssl.AuthenticateAsClientAsync($u.Host, (New-Object Security.Cryptography.X509Certificates.X509CertificateCollection), [Security.Authentication.SslProtocols]::None, $true)
  if (-not $auth.Wait(20000)) { throw 'strict TLS authentication timed out' }
  $null = $auth.GetAwaiter().GetResult()
  $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
  $leafIssuer = $leaf.Issuer
  $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
  $ch.ChainPolicy.RevocationMode = 'Online'
  $ch.ChainPolicy.RevocationFlag = 'ExcludeRoot'
  $ch.ChainPolicy.VerificationFlags = 'NoFlag'
  $ch.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(5)
  foreach ($x in $observation.Served) { [void]$ch.ChainPolicy.ExtraStore.Add($x) }
  if (-not $ch.Build($leaf)) {
    throw ("strict online chain validation failed: " + (($ch.ChainStatus | ForEach-Object { "$($_.Status)" }) -join ', '))
  }
  $chainLen = $ch.ChainElements.Count
  if ($chainLen -gt 0) { $chainRoot = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ch.ChainElements[$chainLen - 1].Certificate) }
  ok "SslStream validated the hostname, OS trust and online revocation status"
} catch {
  $strictError = $_.Exception.Message
  $strictStatus = @($observation.ChainStatus)
  # WHEN THE ONLY THING MISSING IS A REVOCATION ANSWER, ASK THE REST OF THE QUESTION. A certificate that names
  # no revocation list and no responder cannot be checked for revocation by anybody, and the strict handshake
  # above stops there - before the leaf is read, so the check below (does the chain lead to the announced
  # interception root) was never asked on exactly the devices that are being inspected. The hostname and the
  # OS trust decision are validated again here without the revocation requirement; revocation itself is
  # reported as not checked, never as passed.
  $onlyRevocation = ($strictStatus.Count -gt 0) -and (@($strictStatus | Where-Object { $_ -notin 'RevocationStatusUnknown', 'OfflineRevocation' }).Count -eq 0)
  $second = $null; $ssl2 = $null; $tcp2 = $null; $ch2 = $null
  if ($onlyRevocation) {
    try {
      $second = New-Object DsseStrictTlsObservation
      $tcp2 = New-Object Net.Sockets.TcpClient
      $connect2 = $tcp2.ConnectAsync($u.Host, $u.Port)
      if (-not $connect2.Wait(5000)) { throw 'TCP connection timed out' }
      $null = $connect2.GetAwaiter().GetResult()
      $ssl2 = New-Object Net.Security.SslStream($tcp2.GetStream(), $false, $second.Callback)
      $auth2 = $ssl2.AuthenticateAsClientAsync($u.Host, (New-Object Security.Cryptography.X509Certificates.X509CertificateCollection), [Security.Authentication.SslProtocols]::None, $false)
      if (-not $auth2.Wait(20000)) { throw 'TLS authentication timed out' }
      $null = $auth2.GetAwaiter().GetResult()
      $leaf = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl2.RemoteCertificate)
      $leafIssuer = $leaf.Issuer
      $ch2 = New-Object Security.Cryptography.X509Certificates.X509Chain
      $ch2.ChainPolicy.RevocationMode = 'NoCheck'
      $ch2.ChainPolicy.VerificationFlags = 'NoFlag'
      foreach ($x in $second.Served) { [void]$ch2.ChainPolicy.ExtraStore.Add($x) }
      if (-not $ch2.Build($leaf)) {
        throw ("chain validation failed: " + (($ch2.ChainStatus | ForEach-Object { "$($_.Status)" }) -join ', '))
      }
      $chainLen = $ch2.ChainElements.Count
      if ($chainLen -gt 0) { $chainRoot = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ch2.ChainElements[$chainLen - 1].Certificate) }
      # 2.5.29.31 = CRL distribution points, 1.3.6.1.5.5.7.1.1 = authority information access (OCSP).
      $namesRevocation = @($leaf.Extensions | Where-Object { $_.Oid.Value -in '2.5.29.31', '1.3.6.1.5.5.7.1.1' }).Count -gt 0
      if ($namesRevocation) {
        bad "the certificate for $Probe names where its revocation status is published, and that could not be obtained: $strictError"
      }
      else {
        $script:revocationUnpublished = $true
        ok "SslStream validated the hostname and OS trust for $Probe"
        na "revocation of the certificate for $Probe was not checked - it names no revocation list and no responder, so no client can check it (documented limitation under inspection; a deployment that publishes revocation lists does not have it)"
      }
    } catch {
      bad "could not complete TLS to $Probe even without the revocation requirement: $($_.Exception.Message)"
      note "the strict attempt had failed with: $strictError"
    } finally {
      if ($ssl2) { $ssl2.Dispose() }
      if ($tcp2) { $tcp2.Dispose() }
      if ($ch2) { $ch2.Dispose() }
      if ($second) { foreach ($x in $second.Served) { $x.Dispose() } }
    }
  }
  else {
    bad "could not complete strict TLS to $Probe : $strictError"
    note ("TLS policy errors: " + $observation.Errors)
  }
  if ($strictStatus.Count) { note ("chain status of the strict attempt: " + ($strictStatus -join ', ')) }
} finally {
  if ($ssl) { $ssl.Dispose() }
  if ($tcp) { $tcp.Dispose() }
  if ($ch) { $ch.Dispose() }
  foreach ($x in $observation.Served) { $x.Dispose() }
}
if ($chainLen -eq 1) { na "the chain could not be built past the leaf, so where it leads was not established" }

if ($leafIssuer) {
  note "$Probe leaf issued by: $leafIssuer"
  $announced = Get-AnnouncedInterceptionRoots -DataDir $progData -Payload $payload
  if ($announced) {
    $chainRootSha = $null
    if ($chainRoot) { $chainRootSha = Get-Sha256Hex $chainRoot.RawData }
    if ($chainRootSha -and ($announced.Sha256 -contains $chainRootSha)) {
      ok "the presented chain leads to an interception root this deployment announces (sha256 $chainRootSha, from $($announced.Source))"
    }
    else {
      bad "the presented chain does NOT lead to an interception root this deployment announces - this traffic is not inspected by this deployment"
      note "announced, from $($announced.Source): $($announced.Sha256 -join ', ')"
      if ($chainRoot) { note "presented chain ends at: $($chainRoot.Subject) sha256 $chainRootSha" }
    }
  }
  elseif ($ExpectInterceptionCA) {
    if ($leafIssuer -match [Regex]::Escape($ExpectInterceptionCA)) { ok "issuer matches the expected substring '$ExpectInterceptionCA'" }
    else { bad "issuer does not match '$ExpectInterceptionCA' - traffic is NOT inspected" }
  }
  else {
    # This is the state that shipped on 2026-09-04 and that nothing reported.
    bad "this device has NO announced interception root, so it cannot verify the authority inspecting it"
    note "the profile carries no deployment.interception_root_pem and no $icRoot is present"
    note "if this traffic IS being inspected, every program that carries its own CA bundle is now broken (see 6b)"
  }
}

Write-Host "== 6b. both trust paths, because on Windows they disagree =="
# The OS store and a program's own CA bundle are different trust decisions. A device can be perfectly usable in
# a browser and completely broken for curl, pip, npm and every build script on the machine - and nothing on the
# machine reports it. Measured on win-dev-1, 2026-09-04: OS path 200, curl "SSL certificate problem".
$osOk = $false
$strictHandler = $null
$strictHttp = $null
$strictResponse = $null
try {
  Add-Type -AssemblyName System.Net.Http
  $strictHandler = New-Object Net.Http.HttpClientHandler
  $strictHandler.CheckCertificateRevocationList = $true
  $strictHttp = New-Object Net.Http.HttpClient($strictHandler)
  $strictHttp.Timeout = [TimeSpan]::FromSeconds(15)
  $strictResponse = $strictHttp.GetAsync($Probe).GetAwaiter().GetResult()
  $osOk = ([int]$strictResponse.StatusCode -eq 200)
} catch {
  # The innermost exception is the one that names the cause; the outer one only says a method call threw.
  $cause = $_.Exception
  while ($cause.InnerException) { $cause = $cause.InnerException }
  note "strict HttpClient: $($cause.Message)"
}
finally {
  if ($strictResponse) { $strictResponse.Dispose() }
  if ($strictHttp) { $strictHttp.Dispose() }
  elseif ($strictHandler) { $strictHandler.Dispose() }
}
if ($osOk) { ok "OS certificate store with online revocation (HttpClient): $Probe -> 200" }
elseif ($script:revocationUnpublished) {
  # The same request without the revocation requirement, so that "cannot be checked for revocation" is not
  # reported as "the OS does not trust it".
  $plainOk = $false
  $plainHandler = $null; $plainHttp = $null; $plainResponse = $null
  try {
    $plainHandler = New-Object Net.Http.HttpClientHandler
    $plainHandler.CheckCertificateRevocationList = $false
    $plainHttp = New-Object Net.Http.HttpClient($plainHandler)
    $plainHttp.Timeout = [TimeSpan]::FromSeconds(15)
    $plainResponse = $plainHttp.GetAsync($Probe).GetAwaiter().GetResult()
    $plainOk = ([int]$plainResponse.StatusCode -eq 200)
  } catch { note "HttpClient without the revocation requirement: $($_.Exception.Message)" }
  finally {
    if ($plainResponse) { $plainResponse.Dispose() }
    if ($plainHttp) { $plainHttp.Dispose() }
    elseif ($plainHandler) { $plainHandler.Dispose() }
  }
  if ($plainOk) {
    ok "OS certificate store (HttpClient): $Probe -> 200"
    na "HttpClient with an online revocation requirement was not satisfied - the certificate names nowhere to ask (see 6)"
  }
  else { bad "OS certificate validation cannot reach $Probe, with or without the revocation requirement" }
}
else { bad "strict OS certificate validation cannot reach $Probe" }

$curl = (Get-Command curl.exe -ErrorAction SilentlyContinue).Source
if ($curl) {
  $code = (& $curl -sS -o NUL -w '%{http_code}' --max-time 15 $Probe 2>&1 | Select-Object -Last 1)
  $curlNoRevoke = ''
  if ("$code" -ne '200' -and $script:revocationUnpublished) {
    # curl.exe on Windows uses Schannel and requires a revocation answer by default. Asked again without that
    # requirement, to tell "this program cannot check revocation here" from "this program does not trust it".
    $curlNoRevoke = (& $curl -sS -o NUL -w '%{http_code}' --ssl-no-revoke --max-time 15 $Probe 2>&1 | Select-Object -Last 1)
  }
  if ("$code" -eq '200') { ok "own-CA-bundle path (curl): $Probe -> 200" }
  elseif ("$curlNoRevoke" -eq '200') {
    ok "own-CA-bundle path (curl --ssl-no-revoke): $Probe -> 200"
    na "curl.exe with its default revocation requirement does not reach $Probe - the certificate names nowhere to ask (see 6). Programs that require an online revocation result fail on inspected sites on this deployment"
  }
  else {
    bad "own-CA-bundle path (curl) cannot verify $Probe -> $code"
    note "programs that do not use the OS store - curl, openssl, python-requests, node - are broken on this device"
    note "nothing in this install provisions a CA bundle for them"
  }
}
else { na "the own-CA-bundle path was not asked - no curl.exe on PATH. A device can pass every other check here and still be broken for every program that does not use the OS store" }

Write-Host "== 7. plain reachability =="
$code = '000'
try {
  $r = Invoke-WebRequest -Uri $Probe -TimeoutSec 15 -UseBasicParsing
  $code = "$($r.StatusCode)"
} catch { }
if ($code -eq '200') { ok "$Probe -> $code" } else { bad "$Probe -> $code (the device cannot browse)" }

Write-Host ""
# A PASS SAYS WHAT IT DID NOT ANSWER. A check that could not run is not a check that passed, and a verifier
# that hides the difference reports green for questions it never asked.
if ($script:unanswered -gt 0) {
  Write-Host ""
  Write-Host "$($script:unanswered) question(s) were NOT answered on this machine:"
  foreach ($u in $script:unansweredList) { Write-Host ("  - " + $u) }
}
if ($script:fail -eq 0) {
  if ($script:unanswered -eq 0) {
    Write-Host "verify-windows-install: PASS - the device is installed, enrolled, and STEERING."
  }
  else {
    Write-Host "verify-windows-install: PASS for what was asked - $($script:unanswered) question(s) above were not."
    Write-Host "A device is ready only for the things that were checked."
  }
  exit 0
}
Write-Host "verify-windows-install: $($script:fail) check(s) FAILED - the install is NOT complete."
Write-Host "A green MSI and four running services prove the files are in place; they do not prove the device works."
exit 1
