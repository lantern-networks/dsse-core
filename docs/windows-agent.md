# Windows agent

The Windows agent combines the `DsseWfp` kernel callout driver, `DsseSteer` service,
watchdog, and updater in an MSI. It captures outbound TCP and carries it to the deployment.
This preview release is for a pilot: a small group of devices whose users can go back to direct
access by uninstalling the agent.

For user-facing authentication during internal access, see
[Windows and macOS authentication](east-west-policy.md#windows-and-macos-authentication).
The agent opens the signed Portal link in the originating user's default browser.
An embedded WebView2 helper is not installed.

## Prerequisites

- An administrator account on the Windows device and a working network connection.
- A running deployment and [customer organization](organizations.md) with its authorities configured.
- A package for the device's architecture with signatures accepted by its Windows security policy.
  For Secure Boot systems, use a suitable Microsoft-signed driver; signing an MSI does not sign its driver.
- DNS resolution for the regional transport and recovery URLs in the signed profile.
- The deployment's root certificate trusted in the machine store; see [Trust the deployment root](#trust-the-deployment-root).

The driver source build is x64-oriented. An ARM64 MSI requires a native ARM64 driver
supplied to the build; cross-compiling the Go services alone is insufficient. See
[Packaging](../clients/windows-wfp/packaging/README.md) and
[Driver build](../clients/windows-wfp/driver/BUILD.md).

### IPv4-only deployment

Read the operator's [address-family choice](deployment.md#choose-ipv4-only-or-dual-stack-before-enrolling-devices)
before installing. If every Edge has outbound IPv6, leave the device's normal IPv6
configuration in place. If every Edge is IPv4-only, configure this device to
prefer IPv4 **before** starting the DSSE service. Windows normally prefers IPv6;
Microsoft [recommends IPv4 preference over disabling IPv6](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/configure-ipv6-in-windows).

On the device, record any existing `DisabledComponents` value. In an elevated
PowerShell window, back up the registry key, set decimal `32` (`0x20`), and restart Windows:

```powershell
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
Get-ItemProperty -Path $key -Name DisabledComponents -ErrorAction SilentlyContinue |
  Select-Object DisabledComponents
reg export 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' .\tcpip6-parameters-before.reg
New-ItemProperty -Path $key -Name DisabledComponents -PropertyType DWord -Value 32 -Force
```

After restart, confirm the device prefers an IPv4 answer for a dual-stack name
(for example, `ping example.com`), then install and verify DSSE below. **Preference
is not a guarantee** that every application will avoid IPv6. With steering active,
test an actual browser page with embedded content, allowed HTTPS, denied traffic,
and the corresponding audit. If the browser still opens IPv6 flows and fails, do
not count this as a working installation. Supply IPv6 egress to every Edge, or use
an explicitly IPv4-only managed network/adapter for the pilot devices and verify it
again. Microsoft cautions that unbinding IPv6 can affect Windows components; do
not apply it fleet-wide as a silent installer default. A change to the active
adapter can disconnect a remote session.

If a device requires the adapter option, perform it **at the local console** on
the intended physical adapter only, with administrator privileges. Record its
name from `Get-NetAdapter` first; replace `Wi-Fi` below with that exact name:

```powershell
Get-NetAdapter | Select-Object Name,Status
Disable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_tcpip6
Get-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_tcpip6
Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue
```

There should be no remaining IPv6 Internet route through another active adapter
or tunnel. Before installing DSSE, `curl.exe -4 --fail https://example.com/`
must work; `curl.exe -6 --connect-timeout 5 https://ipv6.google.com/`
must not reach the IPv6-only site in this explicitly IPv4-only setup.
These network checks do not replace the post-install browser and audit checks.

To restore the adapter after moving to a dual-stack deployment, run
`Enable-NetAdapterBinding -Name 'Wi-Fi' -ComponentID ms_tcpip6` at the local
console. Restore the recorded `DisabledComponents` value (remove the property if
it was absent), then restart. Do not change the system's IPv6 loopback or turn
off DSSE capture to make an IPv4-only test pass. IPv6-only destinations remain
unavailable in IPv4-only mode.

## What a device is placed by

The MSI is a generic product package shared by independently operated deployments and
all their customer organizations. For a given release and supported platform/architecture,
its contents, signature, and SHA256 do not change with the deployment or tenant.
A deployment operator distributes the original signed file without rebuilding, modifying,
or signing it again. Obtain the other three files separately
from the administrator for the organization this device will join:

| File | Purpose |
|---|---|
| `DsseAgent-<version>-windows-x64.msi` | Signed installer for the device's architecture, under the name it was released with (for 0.4.2, `DsseAgent-0.4.2-windows-x64.msi`). Keep exactly one installer in the directory: the commands below find it by the `DsseAgent*.msi` pattern and stop if there is none or more than one |
| `install_profile.json` | Signed configuration and trust material |
| `enrolment_token.txt` | One-time authorization for this device to join |
| `profile_signing_key.txt` | Public key used to verify the profile |

Keep DSSE deployment and organization CAs, profile/policy/update verification keys,
endpoint and recovery addresses, region configuration, device identities, and enrolment
tokens outside the MSI. Apply the verified external configuration at
installation. A routine software upgrade preserves the enrolled device's protected state;
moving it to another organization requires an explicit migration and fresh enrolment.

### During an upgrade

On a device whose profile is **fail-closed** (the Console's default), an upgrade does not
let traffic out uninspected while the agent is being replaced. That holds whether an
administrator runs the installer or the agent updates itself. Before the running version is
stopped, the installer places a Windows Filtering Platform block that admits only loopback,
the DSSE agent itself and the Windows DHCP client. The DHCP exception admits only the
`Dhcp` service, sending from UDP port 68 to port 67 (546 to 547 for DHCPv6). The new agent
lifts the block once it is steering again.

**Expect one to two minutes with no network during the upgrade.** Connections opened in that
time are refused or time out, and names do not resolve. Excluded destinations and
applications are blocked too until the new agent is up. On a **fail-open** device nothing is
blocked: traffic goes out directly while the agent is replaced, as it does whenever the
agent is not running. Nothing is blocked either on a device that has not enrolled yet and
whose agent is not running, because nothing is steered there.

If an upgrade fails or is cancelled, the block stays in place until the previous version is
confirmed to be steering again. After the rollback, the installer starts the previous
version again, with the start types its services had. A previous version that knows the
block lifts it once it is steering. For one that does not, a helper the installer leaves
running lifts it once the callout driver shows that steering is back, and not before. It
waits up to 15 minutes. If steering does not come back, the block stays.

When the agent updates itself or rolls back to a stored version, it first records how the
DSSE services are set. If an administrator had disabled the watchdog or the updater, the
helper sets them back to disabled and stops them after the change, even when the other
version's installer turns them on. The record is removed only after Windows confirms that
they are disabled and stopped. On a fail-open device the agent places the copy of
`profileapply.exe` described below for this too, but no block.

Every decision about the block after a failed change is written to the Windows event log
(Application, source `DSSE`) and to `%ProgramData%\DSSE\fail-closed-hold\decisions.log`.

While the block is in place, the Start menu has an item that lifts the DSSE block, for
administrators. Its name is in Japanese, like the agent's other messages on Windows; it is
`ReleaseShortcutName` in `clients/windows-wfp/failclosedhold/spec.go`. It asks for an
administrator's credentials, and it lifts the block and nothing else. The item disappears when the block is lifted. The same
command, from an elevated PowerShell:

```powershell
& "$env:ProgramData\DSSE\fail-closed-hold\profileapply.exe" --release-fail-closed-hold
```

Only an elevated administrator can lift the block, by either way. A standard user cannot,
and nothing lifts it after a time limit. Before the upgrade starts, the installer copies its
signed `profileapply.exe` to `%ProgramData%\DSSE\fail-closed-hold\`. Only SYSTEM and
administrators can change that folder or the Start menu item, and a failed upgrade does not
remove the folder. Check the signature of the file first, if you want to, with
`Get-AuthenticodeSignature`. On a version that knows the block, the recovery command in
[Restore normal networking](#restore-normal-networking) lifts it too, and so does
uninstalling. If the block is ever still present after an upgrade, the post-install check
reports it (`the installer's fail-closed hold is in place`).

The same block covers a repair, an update the agent installs itself, and a rollback the
agent starts to a stored earlier version. The agent places the block before it starts the
installer, and does not start it if it cannot place it. If the update fails after the new
agent has started, the installer places the block again before it stops the new agent.

When the agent rolls back to a stored earlier version, it also leaves the helper running.
If the earlier version installs and is steering, the helper lifts the block, even if that
version does not know the block exists (0.5.0).

To go back to an earlier version, use the agent's own rollback, from an elevated prompt:
`dsse-updater.exe --rollback --rollback-to <version>` in the installation folder.
`dsse-updater.exe --status` lists the versions this device holds a package for: the three
it installed most recently, and always the version its last update came from. The agent
cannot roll back to any other version. These commands use the package publisher the
`DsseUpdater` service was installed with, so they need no `--update-publisher`; a value given
on the command line that differs from it is refused, and a device whose service names no
usable publisher rolls back to nothing (see [Build the MSI](#build-the-msi)). If you run
an older package yourself, the installer refuses it. It accepts it only with
`DSSEROLLBACK=1 REINSTALLMODE=amus` on the `msiexec` command line, and then nothing blocks
traffic while the versions are swapped.

To practise the way back, an administrator can place the block on purpose:
`profileapply.exe --drill-hold` (from the installation folder). It blocks every connection
until you lift it as above.

The installer keeps the release tool only in a folder that it creates, or that it can show
only SYSTEM and administrators could have created or changed. If an existing
`%ProgramData%\DSSE\fail-closed-hold` folder belongs to anyone else, the upgrade stops
before it changes anything. Remove or fix that folder, and run the upgrade again.

### When an administrator stops the agent

A fail-closed profile keeps the device closed when the agent dies and while it is being
replaced. It does not keep the device closed when an administrator stops the agent. Stopping
or restarting the `DsseSteer` service through Windows (for example
`Restart-Service DsseSteer`) is treated as an administrator's decision: the agent takes its
capture down before it exits, and until it is steering again, traffic goes out directly and
is not inspected. A restart measured on a lab device was uninspected for about 14 seconds.
Stopping the service needs an elevated administrator; a standard user cannot. Do not
restart the service on a fail-closed device to make it act sooner — wait for its next
check instead.

### When the deployment refuses this device

If the deployment refuses this device's certificate, it answers new connections with a TLS
alert such as `bad certificate`, or answers 401 or 403. This happens, for example, after the
deployment is restored from a backup taken before the device enrolled. The agent then waits
before it asks again: 1 second after the first refusal, doubling to 1 minute, until a
connection is accepted. DNS lookups and connections fail during that wait, as they do when
the deployment refuses. A fail-closed device still lets nothing out. The log line
`door_refusal_backoff` shows the wait. An unreachable deployment is not a refusal and is
retried without this wait.

If the refusal is `expired certificate`, the agent also checks its certificate at once,
instead of waiting for the next scheduled check, which can be up to 6 hours away. If the
certificate has expired, the agent renews it through the recovery address, as it does on
a scheduled check. The log line `certificate_renewal woken` shows the early check. The
agent checks early at most once a minute.

With the default WFP backend, destination exclusions in the signed profile accept IPv4 `address:port` and IPv6
`[address]:port`. A bare address or hostname explicitly excludes all ports to that
host. Hostname exclusions resolve both A and AAAA answers when capture starts;
they are not a continuously refreshed DNS policy. A port-specific exclusion does
not exclude other ports or an entire application. Interface-scoped IPv6 rules are
unsupported and are not broadened into exclusions for every interface.
The optional WinDivert backend does not apply IPv6 destination exclusions; use
WFP when those exclusions are required.

A program that opens dual-stack sockets (PowerShell, other .NET programs) reaches an
IPv4 destination as `::ffff:a.b.c.d`, so each IPv4 destination exclusion is also given
to the driver in that form. The driver holds 32 destination exclusions in all: the
exclusions as written come first, and the extra forms take what room is left. When
they do not all fit, the log says how many were left out
(`destination exclusion(s) have no IPv4-mapped IPv6 rule`), and a dual-stack program
connecting to those destinations is steered; keep the list short enough that the line
does not appear.

A newly created deployment may offer only the last three files: the operator must
[publish a signed package](agent-updates.md) or provide it separately. Do not assume
that the archive contains an installer until you check it.

Extract into an **empty directory**. Numbered browser downloads such as
`install_profile (1).json` are not substitutes for the filenames above. Check the
package signature against the expected publisher:

```powershell
$msi = @(Get-Item .\DsseAgent*.msi); if ($msi.Count -ne 1) { throw "expected exactly one DsseAgent MSI in this directory, found $($msi.Count)" }
Get-AuthenticodeSignature $msi[0].FullName | Format-List Status,SignerCertificate
```

`Valid` must refer to the publisher your administrator designated. Obtain the profile
pin through a trusted handoff and verify the profile with
[dsse-profileverify](operator-tools.md):

```powershell
dsse-profileverify -profile install_profile.json -pin profile_signing_key.txt
```

Confirm the customer organization, transport names, posture, device CA pin, and expected
interception root. A profile's date alone cannot establish authenticity or freshness;
check the intended deployment and validity as well as its signature. A failed signature
check must be resolved before installation.

Generating a device archive also creates an enrolment approval. If a download fails or
the token is lost, revoke the unused approval in **Enrolment Tokens** and issue a replacement.
One token is for one device; do not duplicate it across a fleet.

## The deployment's names have to resolve first

Devices dial the regional URLs in the profile. Configure DNS, or for a pilot with a few devices,
the Windows hosts file at `C:\Windows\System32\drivers\etc\hosts`, using the addresses
provided by the deployment operator. Include the recovery names the profile actually names.
Windows reads at most nine host names on one line of the hosts file and ignores the rest
without an error, so split a longer list across several lines with the same address.

In the standard multi-organization setup, every organization uses the deployment's
published regional transport and recovery hostnames. Tenant identity comes from the
signed profile and device certificate, not a separate DNS name. Older deployments may
have `organization.transport_server_name` and `organization.enrolment_server_name` in
their signed profiles. Those optional SNI names select dedicated transport identities;
keep their existing DNS and trust configuration until a planned migration is complete.

Do not infer the server's identity from its certificate issuer name. To diagnose a
regional address with OpenSSL, use the [anchor and hostname verification command](after-verify.md#1-trust-the-deployment-and-sign-in).

## Trust the deployment root

Every Windows device that runs the agent must trust the deployment's root certificate
(`deployment-anchor.pem`, the same file described in
[Certificates](deployment.md#certificates)) in `LocalMachine\Root`. The agent verifies its own
connections to the deployment against that root directly. Intercepted sites are different: for
an organization without its own interception CA, the package installs the deployment's
interception CA (signed by this root), and Windows accepts a site's certificate only when its
chain reaches a root in the machine store. Without the root there, the tunnel connects and the
device reports normally, while every intercepted HTTPS site fails with `SEC_E_UNTRUSTED_ROOT`.

When the step-up portal runs on the deployment's own certificate, the package already trusts this
root as the portal's authority. When the portal runs on the operator's certificate, nothing on the
device installs the deployment root. Put the root on every device in both cases.

How the certificate reaches the device is the administrator's choice: a Group Policy or device
management policy that adds it to the trusted root certification authorities, a script, or a
manual import. Whichever is used, first compare the SHA-256 fingerprint with the operator's record, as
described under [Certificates](deployment.md#certificates). By hand, in an administrator
PowerShell:

```powershell
Import-Certificate -FilePath deployment-anchor.pem -CertStoreLocation Cert:\LocalMachine\Root
```

Import only this root; do not import the interception CA yourself, because the package installs
it. Removing the agent keeps a root you imported before installing (see
[Removing it](#removing-it) for the exception on devices upgraded from 0.4.0).

## Install it

The following PowerShell commands start in the empty directory containing the four files.
Run with administrator privileges. Absolute paths avoid ambiguity in MSI custom actions:

```powershell
$msi = @(Get-Item .\DsseAgent*.msi); if ($msi.Count -ne 1) { throw "expected exactly one DsseAgent MSI in this directory, found $($msi.Count)" }
$msi = $msi[0].FullName
$config = (Resolve-Path .\install_profile.json).Path
$token = (Resolve-Path .\enrolment_token.txt).Path
$pin = (Resolve-Path .\profile_signing_key.txt).Path
$log = Join-Path $PWD 'install.log'
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /qn /l*v `"$log`" CONFIG=`"$config`" TOKEN=`"$token`" PIN=`"$pin`""
$p.ExitCode
```

Inspect nonzero exit codes and `install.log`; 3010 requests a reboot. If this and every other
installer end at once with 1603, install nothing, and the log stops soon after `Grabbed execution
mutex.`, Windows Installer could not start its work. Look in Event Viewer under Windows Logs >
System for an event from `Win32k` with ID 704, a failed desktop heap allocation in session 0:
another program's service has left processes running in session 0 until that memory ran out.
Restart Windows and install again. Installer success
alone does not prove enrolment or steering. The device identity is created on first
service start as SYSTEM, so its DPAPI-protected key belongs to the service account.
Do not enrol with a manually launched copy under a different account.

```powershell
Get-Service DsseSteer,DsseWfp
Start-Service DsseSteer
Get-CimInstance Win32_Service -Filter "Name='DsseSteer'" | Select-Object State,StartMode
```

If the first enrolment cannot reach the deployment, times out, or gets a 5xx answer, the
agent does not steer and leaves the network as it was (names still resolve). It asks again
5 seconds later, doubling the wait up to every 5 minutes. Once it enrols, it ends its process
so that the service recovery action starts it again, and the new process steers. A refused enrolment (for example a used or
withdrawn token) is not retried. `dsse-steer.log` gives the reason; issue a new token.

If the profile requests automatic start but the service remains Manual, treat reboot
persistence as unresolved and inspect the installation log. Do not count a manually
started service as a completed automatic-start installation.

### Restart the programs that are already open

From its first steered connection the device sees certificates issued by the organization's
interception CA. A program that read its trusted certificates when it started, before the
package installed that CA, refuses them until it is started again; command-line tools and
programs that run on Node.js are typical. After the installation, sign out of Windows and
in again, or restart the programs that were open. Signing in again also gives every new
program the environment variables the package sets.

## Then check it, on the machine

From the public repository root, or an administrator-provided copy of the verifier:

```powershell
.\clients\windows-wfp\packaging\verify-windows-install.ps1
```

The verifier checks that an inspected connection's chain ends at a root the deployment
announces now (the list the agent keeps in `trust_anchor_pointer.json`), so it still passes
after the organization switches to its next interception root. Before the agent has that
list, it compares against the root in the install profile.

Read all failed and `n/a` checks. Confirm recent heartbeats, active forwarding, the
customer organization in the Console, and an actual allowed HTTPS request with TLS
verification. Exercise a denied destination and check the recorded decision too.
A running driver and `enforcement=healthy` do not prove application TLS works.
For dual-stack deployments, also open an IPv6-only destination and a dual-stack
page with embedded content in the real browser. For IPv4-only deployments, apply
the procedure above and verify that the browser actually falls back to IPv4.

Useful log: `C:\Program Files\DSSE\dsse-steer.log`. Representative messages include
`heartbeat sent`, `enforcement=healthy`, and `steer_mux_forwarded`. Check timestamps;
a retained heartbeat from a stopped process is not current health. An upgrade keeps
the logs of the version it replaces in `C:\ProgramData\DSSE\logs-before-upgrade\`,
each named after the log and the time it was kept (for example
`dsse-steer-20261115T030405Z.log`); a full uninstall removes them. `kept.txt` in the same
folder records, one line per upgrade, what was kept and any log that could not be; the
installer's own log does not show this step. The folder is readable by administrators only.

With several regions, the agent also reports the refreshed region set and its selected
region. A single-region profile may disable region failover; absence of a selection
message alone is not a fault. The signed region map defines allowed regions;
`region_priority` only orders that set. Lower rank is preferred, and unnamed regions rank last.

### Before the agent is steering

From the moment the `DsseSteer` service starts until the agent has reached its Edge and
armed the redirect policy, connections leave the device unsteered: no policy applies
to them and nothing is inspected. Measured at between about five and sixteen seconds
after the first start following installation, and the same window opens after every
service restart and every reboot. A test of a denied destination run inside that window succeeds; check
`steer_capture backend=wfp armed=true` in the log first.

The device's network is deliberately not blocked before the agent runs. If the agent
could not start, such a block would leave the device with no network at all, and DSSE
does not take a device offline on its own — taking a device off the network is an
administrator's explicit act. A deployment that needs coverage from the first packet
has to provide it outside DSSE until this changes.

## Two trust paths

The OS certificate store and application-specific CA bundles are separate trust paths.
Browsers and tools using Schannel can use the Windows store. Other curl builds, Python,
Node, and similar programs may use their own CA bundles; check the particular program's
TLS backend and configuration rather than assuming from its name.

**Known limitation:** Windows provisioning does not automatically create and configure a
combined CA bundle for every such program. Browser success can coexist with command-line
certificate errors. Configure those programs to use a maintained public CA bundle plus
the intended organization's interception root, or a supported system-trust mode. Keep
TLS verification enabled. Recheck after certificate changes and agent upgrades.

**Known limitation: revocation checking under inspection.** Whether the certificates the
Edge issues for an inspected site name a place to check revocation depends on the
deployment. They do when the deployment publishes revocation lists (see "Publishing
revocation lists" in [deployment.md](deployment.md)); they do not when it publishes none.
Publishing is decided before the deployment is created. Without
that address, a client that requires an online revocation check fails on an
inspected site even when it trusts the organization's interception root: for example
`curl.exe` with Schannel reports `CRYPT_E_NO_REVOCATION_CHECK (0x80092012)`, and .NET
validation that demands revocation reports `RevocationStatusUnknown`. Browsers and
`Invoke-WebRequest` work. Leave such a program's destination uninspected with an Internet
Access rule, or use the program's documented option that does not require an online
revocation result; do not turn off certificate verification.

The installer writes `%ProgramData%\DSSE\ca-bundle-with-interception.pem` and points
`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO` and
`NODE_EXTRA_CA_CERTS` at it machine-wide. While the agent runs, it rewrites that file from
`LocalMachine\Root` about once a minute, so a switch of the interception root reaches these
programs once the new root is trusted machine-wide. It rewrites the file only when the file
exists, the deployment announces at least one root, and the whole store could be read. If
none of the announced roots is in `LocalMachine\Root` any more, for example because an
administrator removed the only one, the file is rewritten without it. If the store cannot be
read, the file is left as it is. A root trusted only in one user's store is not added. Programs
already running keep the file they read at start; start them again after a switch.

If you set these environment variables yourself, update them in the process's actual
launch environment. Already-running processes
may need restarting. Keep a shared bundle present while any process refers to it; remove
only the retired DSSE certificates, not the unrelated public roots.

## Proving the organizations are separate

Use the endpoint verifier and a controlled intercepted HTTPS destination. If investigating
manually with OpenSSL, capture the presented leaf and intermediate certificates, then
verify against one explicit trust anchor at a time:

```powershell
openssl verify -CAfile "$env:ProgramData\DSSE\interception-root.pem" -untrusted intermediates.pem leaf.pem
openssl verify -CAfile deployment-anchor.pem -untrusted intermediates.pem leaf.pem
openssl verify -CAfile public-ca-bundle.pem -untrusted intermediates.pem leaf.pem
```

For inspection under an independent customer root, verification should succeed with
that customer's root and fail with the deployment root and unrelated public roots.
A bypassed destination is unsuitable for this check. These three comparisons do not
prove all tenant isolation properties; also test that a different customer's identity
cannot access this customer's resources.

## Restore normal networking

If the deployment is unavailable or has been shut down, the installed agent
can restore direct networking **without contacting the deployment**. Keep the agent
installed until recovery has finished.

Open **PowerShell as administrator**. Run each command separately: press Enter and
wait for the `PS ...>` prompt before entering the next command. Do not type the prompt
itself or join separate commands with a space.

If steering must remain off after a restart, first disable its automatic startup:

```powershell
Set-Service -Name DsseSteer -StartupType Disabled
```

Then run the installed recovery command. Include the leading `&`; PowerShell otherwise
interprets the quoted path as text instead of running it:

```powershell
& "$env:ProgramFiles\DSSE\dsse-steer.exe" --mode recover
```

For a temporary recovery, omit the startup change. The recovery command stops the
agent and driver and attempts to restore the DNS, QUIC, WFP redirect, and connectivity
probe settings changed by DSSE, and lifts the upgrade block described in
[During an upgrade](#during-an-upgrade) if it is still present. It does not uninstall the package or revoke the device.
Do not add `--recover-keep-services` when the intention is to stop steering.

Check the complete output and exit status. `recover: done` is the completion message;
`recover completed with ... problem(s)` means the reported failures still need attention.
Confirm the services are stopped and retry a normal website with certificate verification
enabled. A completion message alone is not proof that the local network is working.

```powershell
Get-Service DsseSteer,DsseWfp | Select-Object Name,Status
```

### If PowerShell refuses the command

| Message or symptom | Meaning and action |
|---|---|
| `dsse-steer.exe` is not recognized | Use the full-path command above. In the installation folder, `.\dsse-steer.exe --mode recover` also works; a bare filename is not sufficient in PowerShell. |
| `UnexpectedToken`, or a message that token `mode` cannot be used | The quoted executable path needs a leading `&`. DSSE has not started yet. |
| `Set-Service` cannot accept argument `.\dsse-steer.exe` | Two commands were joined on one line. Execute each code block separately. |
| `StartupType` cannot be converted | Use the exact spelling `Disabled`. |
| Access is denied | Reopen PowerShell using **Run as administrator**. |
| The full path does not exist | Check the installed service's executable path with the command below; do not guess a different build or reinstall while steering remains active. |

```powershell
Get-CimInstance Win32_Service -Filter "Name='DsseSteer'" | Select-Object PathName
```

`PathName` may include service arguments. Use its executable path with `--mode recover`,
not the service's `--service-run` arguments. If recovery still fails, retain the exact
command and error text for [troubleshooting](troubleshooting.md#reporting-an-unresolved-problem).
Avoid resetting all Windows Firewall or adapter settings: those may belong to other software.

## Removing it

From the folder holding the original MSI, with administrator privileges:

```powershell
$msi = @(Get-Item .\DsseAgent*.msi); if ($msi.Count -ne 1) { throw "expected exactly one DsseAgent MSI in this directory, found $($msi.Count)" }
$msi = $msi[0].FullName
$log = Join-Path $PWD 'uninstall.log'
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/x `"$msi`" /qn /l*v `"$log`""
$p.ExitCode
```

Removal confirms the user-mode services stopped and recovers DNS, QUIC policy, WFP
filters, and any supported captive guard before removing the driver. Recovery and
cleanup failures return a failed MSI result. A failed removal can leave the product
registered with services disabled and some state already removed; fix the reported
failure and retry the same uninstall. Rollback does not re-trust removed certificates.
Do not manually start services in that partial state.

Certificates are matched against the retained DSSE PEM artifacts by fingerprint;
certificates without such evidence and enrolment material can remain. From 0.4.1, provisioning
records which certificates it actually added, and removal takes back only those: a certificate
that was already trusted, such as the deployment anchor an administrator imported to reach the
Console, stays trusted, and the post-uninstall check reports it as kept. A device upgraded
from 0.4.0, which kept no such record, is different: the upgrade records the certificates
0.4.0 was trusting as provisioning's own, so the uninstall removes them as 0.4.0 would have,
including the organization's interception root. A deployment anchor the administrator also
imported by hand cannot be told apart on such a device and is removed with them; import it
again if the Console is still needed. Successful MSI
exit alone is not proof that all deployment material is gone. The updated rollback
sequence still needs Windows cancellation, crash, reboot, and upgrade fault tests,
including its intended final disabled/STOPPED state. Native MSI rollback may restart
services temporarily before the finalizer; continuous shutdown is not guaranteed;
older packages do not acquire the new rollback helpers retroactively. See the
[installer recovery contract](../clients/windows-wfp/packaging/README.md#runtime-and-removal).
Run the post-uninstall check from the repository root:

```powershell
.\clients\windows-wfp\packaging\verify-windows-install.ps1 -AfterUninstall
```

Uninstall deliberately keeps a copy of the verified signed install profile at
`%ProgramData%\DSSE\install-profile.json`, with `profile_signing_key.txt`, the
adopted trust anchors and the device identity under `enroll\`, so that reinstalling
for the same organization restores its configuration: a later MSI installation reads
that copy when it is given no new profile. The post-uninstall check reports these
files. They name the deployment the PC belonged to. Before installing for another deployment or organization, or when
the PC leaves DSSE, remove them after confirming they are the old deployment's.

Review remaining certificates and identity files. Remove obsolete certificates by their
verified fingerprint, never by subject name: two deployments can use the same name with
different keys. Preserve certificates independently installed by the administrator if
still needed, including a Console trust anchor. Do not delete a CA bundle while a process
or persistent environment setting still refers to it.

Finally, remove or block the device in the Console. Uninstalling software does not revoke
its identity at the deployment.

## Build the MSI

For source builds, follow [Packaging](../clients/windows-wfp/packaging/README.md), including
signature checks, `-DriverSys`/`-DriverAttested`, and generic-package requirements.
Keep test signing confined to a dedicated driver-development machine. Microsoft's
[signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)
are separate from DSSE's package build; an attestation signature is not a compatibility
or production-readiness certification for the complete agent.

Automatic updates need the publisher named at build time: pass `-UpdatePublisher`
(`subject:<Subject O= of your code-signing certificate>`, or `thumbprint:<leaf certificate SHA-256>`).
The updater then installs a package only when it was signed by that publisher. A device installed from
an MSI built without `-UpdatePublisher`, or with a value it cannot use, refuses every update and every
rollback, and the Console shows the refusal once per version; reinstall the agent on it from an MSI
that names the publisher. The published MSIs from 0.4.1 on name it, and upgrading from 0.4.0 to one of
them adds it.
