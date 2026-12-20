# Acceptance

0.5.2 is a preview release. This page records what was installed and checked for 0.5.2
on December 20, 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

The acceptance ran the release builds themselves: the six server images, by digest, the
release installer and the release MSI. A deployment of the published 0.5.1, with a
Windows PC enrolled on the published 0.5.1 agent, was moved to the release images, and
the PC updated itself to the release MSI through the Console (see [Servers](#servers) and
[A Windows device](#a-windows-device)).

Earlier the same day, two deployments of nine machines each (three Regions, each with a
control plane and two DSSE Edges) ran earlier candidates of the release, with the same
Windows PC. The first found two defects, which were fixed before the release was built:
the steering service could stop while it checked a program's signature, and the Windows
agent guide did not say that a Windows device must trust the deployment root. The second
ran the candidate with the first fix. See [Earlier candidates](#earlier-candidates).

The servers were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and
nothing else. Ports 443 and 80 accepted every address; only SSH was limited to the
operator. The device was one Windows PC, set to fail closed unless stated otherwise. No
Mac was enrolled.

## Servers

| Check | How | Result |
|---|---|---|
| The release, from the published 0.5.1 | Three new machines, one in each Region, each holding a control plane and a DSSE Edge, installed with the published 0.5.1 (`-verify` 68 passed, 2 not checked). Each machine moved to the release images with the release installer's `-upgrade`, one at a time: region-b, region-c, then region-a, the PC's Region | 61, 57 and 44 seconds, no error. `-verify` afterwards: 68 passed, none failed; two were not checked because they did not apply. Every machine's service, Console, control plane and Edge reported the release's content identity, and ClickHouse 26.8.70.13 ran on each |
| The device during the server upgrade | A check through the PC every 5 seconds while each machine was replaced | Every check was inspected and answered; none went out uninspected. When region-a's machine was replaced, the PC's tunnels moved to region-b in about 2 seconds, between two checks, and stayed there afterwards |

## A Windows device

| Step | Result |
|---|---|
| First installation | The published 0.5.1 agent, after the deployment root was put in the machine store as [Trust the deployment root](../../windows-agent.md#trust-the-deployment-root) describes: inspected 14 seconds after the service started |
| Automatic update through the Console | The release MSI was published on **Agent Releases**; the PC was locked and on AC power. The updater was restarted once so that it looked before its next 30-minute check. It installed the release MSI: 68 seconds from the installer's start until the fail-closed block was lifted, about 50 to 60 seconds without network, none uninspected. The agent then reported 0.5.2, and its rollback store held 0.5.1 and 0.5.2 |
| An OS group | A group that includes every Windows device by platform, made after the update: the PC became a member from the OS it reported; its enrolment on 0.5.1 had sent none |
| Signature exclusions under load | `signed:curl.exe` for every device of the organization. Programs started in a loop (the signed `curl.exe` of System32, a copy an administrator placed under `C:\Program Files`, and `cmd`): 22,207 launches in 10 minutes, then 6,087 in 3 minutes right after an administrator restarted the steering service. The steering service did not stop (the same process throughout, no exception, no unexpected-stop event), and each sampled `curl` went out directly, as excluded |
| An administrator restarts the agent | During that restart, traffic went out uninspected until the agent steered again, about 62 seconds under that load, as designed |
| Fail-open | The device was permitted to enrol again and the release MSI installed with a fail-open setup. The steering service was killed: traffic went out directly 1.1 seconds later; the service started again by itself and inspection resumed 26 seconds after the kill. 6,406 more launches in 3 minutes followed with no stop |
| Removal | `msiexec /x` ended with 0; `verify-windows-install.ps1 -AfterUninstall` passed; no DSSE filter or firewall rule was left |

## Earlier candidates

| Check | Result |
|---|---|
| Install | Each deployment was installed from nothing with one `-up` command; `-verify` passed 70 checks, none failed, and 3 were not checked because they did not apply |
| Incoming Connections | With no exception, a test port on the PC was reachable from another machine. An allow exception, applied, became firewall rules in `DSSE Server-Initiated`; the same exception switched to block refused the connection, and no allow rule remained. A block covering the source refused it; moved off the source, it let it through. Deleting both exceptions removed every rule |
| Microsoft Copilot | A question sent from the PC's browser to `copilot.microsoft.com` was counted under Microsoft Copilot in AI service usage, with the bytes sent and received |
| Signature exclusions with the driver | With `signed:curl.exe`, the signed `curl.exe` of System32, and a copy an administrator placed under `C:\Program Files`, went out directly. A copy in a folder every user can change, and an unsigned program put in place of the excluded copy, went through the DSSE Edge; `dsse-steer.log` said why |
| DSSE Edge and Region failover | One of the Region's two Edges stopped: the PC carried on through the other without connecting again. Both stopped: the PC's tunnels moved to the next Region within 0.1 seconds of closing, none uninspected; it stayed there when the Edges returned |
| Fail-open | The steering service killed: traffic went out directly 1.3 seconds later. Then the service, started again, stopped once more about 30 seconds later, while it checked a program's signature: the defect fixed in this release (see [Changes](changes.md#windows)) |
| Automatic update | The published 0.5.1 agent updated itself to a candidate MSI through the Console in both deployments, with the fail-closed block held for 67 and 62 seconds and none uninspected |
| With the fix | On the second deployment, 27,388 launches of signature-excluded programs left the steering service running throughout; fail-open: traffic went out directly 2.4 seconds after the service was killed |
| The deployment root | On the first deployment, the PC tunnelled and reported normally but every inspected HTTPS site failed until the deployment root was put in the machine store; the Windows agent guide now says so |

## Packages and images

- The macOS package `LanternDsseAgent-0.5.2-20261220083539.pkg` (SHA-256
  `35fb25a48ad4696dc027c9ba7c279d11f633c0ebf6b4f43ab1f5b11c668f89be`) was built from the
  release source, Developer ID signed, notarized with the ticket stapled, and Gatekeeper
  accepted both the package and the app.
- The MSI `DsseAgent-0.5.2-windows-x64.msi` (SHA-256
  `82c2e08fe8bf33ecf6524f149027c3be04712b236dc5fbc49fd55b9193ff395d`, 40,013,824 bytes)
  carries EV Authenticode signatures and timestamps on the package and its six
  executables, which are built with Go 1.27.5; its driver is the Microsoft-signed file
  shipped in 0.4.0. The Windows packaging tests passed. On a PC with no deployment it was
  installed over the published 0.5.1 MSI and removed, then installed on its own and
  removed. In the acceptance it was the package the Console distributed.
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has
  a blocking high or critical finding. The PostgreSQL image carries the one accepted
  finding, CVE-2021-38599, reported against the WAL-G built from source, whose
  pseudo-version the scanner reads as an old release; see
  [Dependency versions](../../dependency-versions.md).
- On the release source, the full test suite passed, including the PostgreSQL tests run
  as the public CI runs them, with one shared database, and govulncheck as a blocking
  check.

## Not covered

- The release macOS package was not installed on an enrolled Mac, and no Mac took part in
  the acceptance. The changes to the macOS agent in this release (the updater's publisher
  and rollback checks, a package brought with its manifest, refusals before any change not
  counted) were checked by their tests, not on a Mac.
- One Windows PC was used; other Windows versions were not checked.
- The move from the published 0.5.1 was walked with one machine in each Region, each
  holding a control plane and an Edge; a layout with separate control-plane and Edge
  machines was not moved in this acceptance.
- Most changes to rules and to the Console (people and IdP groups on connections from
  devices, a person's source, published applications, DLP identifiers and datasets in use,
  the operator's entry into tenants, the screens listed under
  [Console](changes.md#console)) were checked by their tests, not walked in this
  acceptance.
- Backup and restore were not walked in this acceptance.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits of this release are listed in [Changes since 0.5.1](changes.md#known-limits).
These limits of earlier releases still apply:

- Tool-call decisions (`POST /decisions/evaluate`) and the connector-facing routes that
  record approvals and delegations exist only under `-lab-mode`.
- macOS: while the network extension process is restarted after an unexpected stop, new
  connections are refused on a device set to fail closed; about 6 seconds were measured.
- Windows: if the installer ends at once with error 1603 and nothing is installed, restart
  Windows and install again.
- Windows: replacing an installed agent by hand is started from an administrator prompt.
- An organization holds at most 200 unspent enrolment tokens. Issue and enrol in rounds.
