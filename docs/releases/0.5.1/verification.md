# Acceptance

0.5.1 is a preview release. This page records what was installed and checked for 0.5.1
between December 4 and December 9, 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

The acceptance installations ran candidates of 0.5.1: builds made during that week from
earlier commits of the release source, each carrying the content identity of the commit
it was built from. Defects found during the week were fixed in later candidates. The
release builds were made afterwards, from the final source, and their server images and
installer were then accepted on their own: a deployment of the published 0.5.0 was moved
to them (see [Servers](#servers)). The six server images of the release are the images,
by digest, that this acceptance ran.

These changes on the devices were made after the last candidate that was installed on a
device; they were checked by their tests and by the final test run below, not on a
device:

- macOS: the updater looks again within a minute at an update in progress, says when the
  package has not been brought to the Mac yet, and does not read a locked session in the
  background as the one at the display.
- Windows: a fail-closed block that a failed update placed and then lifted counts as a
  failure; the saved update conditions are restored even when the restart record cannot
  be trusted, and that record is kept where only SYSTEM and administrators can write.

On the servers, **Try again** requests reach the Edges in pages cut by size, a request for
a device name longer than 255 bytes is refused, and a request older than 30 days is not
put in a device's plan; these were checked by their tests.

The servers were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and
nothing else. Ports 443 and 80 accepted every address; only SSH was limited to the
operator. The devices were one Mac (Apple silicon, macOS 27.0.1) and one Windows PC, set
to fail closed unless stated otherwise.

## Servers

| Check | How | Result |
|---|---|---|
| The release, from the published 0.5.0 | Three new machines, one in each Region, installed with the published 0.5.0 (one `-up` command, 7 minutes; `-verify` 66 passed). Each moved to the release images with the release installer's `-upgrade`, one at a time; then a package published through the Console, and a backup (December 9) | 41, 41 and 47 seconds, no error. `-verify`: 68 passed, 2 not checked, none failed; every control plane and Edge pinned the same update-signing key. The package was stored once, with nothing left over. `-backup` took 3 seconds. An earlier build of the release had stopped on its first machine, because the HAProxy image was not written into the settings of a machine 0.5.0 installed; nothing was changed, and the release fixes it |
| Install | `-up` with a plan and `-ssh`: three Regions, one machine each, 18 steps (December 9) | `-verify`: 67 checks passed, none failed; two were not checked because they did not apply |
| Move from the published 0.5.0 | Three Regions installed with the published 0.5.0 release (one `-up` command, 7 minutes; `-verify` 66 passed), a Mac and a Windows PC enrolled on 0.5.0, and a Connector carrying an internal web application. Each machine was then moved to a 0.5.1 candidate with `-upgrade`, one at a time. Walked on December 5 and again on December 6 | Every machine finished with no error, in under a minute. `-verify` afterwards: 66 passed, as before |
| Devices during the server upgrade | New connections every 2 seconds from both devices while each machine was replaced (December 6) | The Mac, attached to the Region being replaced, was refused for 25 seconds and then for 13 seconds; the Windows PC lost no inspected request and two single checks of the internal application. No connection went out uninspected |
| Upgrades between candidates | `-upgrade`, one machine at a time, on every acceptance day from December 5 to December 9 | No error. After the upgrades of the evening of December 8 and of December 9, every machine pinned the same update-signing key, and `-verify` (68 checks on December 9) passed |
| The update-key check | One Region's pinned key changed on purpose (December 8) | `-verify` failed and named that Region's control plane and Edge; it passed again once the key was put back |
| Restore onto new machines | A backup (about 130 MB: 202 files and the database), the three machines deleted, three new machines made with the same private addresses, `-restore` on the first, the others joined with the steps of `-order`, then `-restore-finish` (December 9) | `-verify`: 68 passed, 2 not checked, none failed. The revocation lists were published by `-restore` and answered from outside with no manual step. The Mac, enrolled before the backup, was inspected as before. The Console said at the top that the deployment had been restored |
| A device enrolled after the backup | A restore onto new machines with a Windows PC enrolled after the backup (December 6) | `-verify`: 66 passed, none failed. The PC was refused at every door, also after its name was permitted to enrol again. Installed again with a new token, it was admitted; inspected sites then failed its revocation check until the revocation lists were published by hand, which `-restore` now does (checked on December 9) |

On December 5, during the same move, the Windows PC's inspected requests were refused for
34.5 seconds after it moved to another Region, at a time when no control plane led;
nothing went out uninspected. An Edge now loads new interception material only after its revocation
list is published (see [Changes](changes.md#certificates-and-sessions)); that situation was
not walked again.

On December 9 the first `-restore` refused at its third step and started nothing: the
acceptance script had placed the images of an earlier candidate on the new machine. With
the right images it passed. The first `-restore-finish` could not sign in while the
control plane's leader changed after the database's quorum settings; run again, it
passed, as [Backup and restore](../../backup-and-restore.md#then) describes.

## A Mac and a Windows device

| Step | macOS | Windows |
|---|---|---|
| First installation | Inspection began about 30 seconds after the package was installed; every name resolved throughout (December 9) | – |
| Installed while the deployment could not be reached | Names resolved; the enrolment was tried again after 5, 10, 20 and 40 seconds and succeeded 25 seconds after the deployment could be reached (December 6) | The same intervals; enrolled 29 seconds after the deployment could be reached, inspected after 52 seconds (December 6) |
| 0.5.0 agent replaced by the 0.5.1 package | New connections every 0.5 seconds: 515, of which 514 inspected, 1 refused, none uninspected; closed for about 4 seconds (December 7) | From an administrator prompt: none uninspected; blocked for 56.6 seconds; the same device certificate, no new approval used (December 6) |
| The agent stops unexpectedly | The extension process killed three times: none uninspected; new connections refused for 6.3, 6.0 and 5.9 seconds (December 5) | The agent process killed: none uninspected; started again by the service's recovery action and inspected after 26.9 seconds. With the recovery action removed, the watchdog started it (29.3 seconds). When it could not be started, the PC stayed closed (December 5) |
| Automatic update through the Console | A test release built from the same source: installed while the Mac was locked and idle; 179 checks, of which 177 inspected, 2 refused, none uninspected; the Console then showed it up to date (December 9) | A test release: installed with none uninspected; the installer ran for 39 seconds; the Console showed it up to date (December 9) |
| Failures that changed nothing | – | Three attempts that could not place the fail-closed block were not counted, and the version was not stopped (December 9) |
| Try again | – | Three counted failures, from a cause that could be removed, stopped a version; the Console offered **Try again** from the first failure. After the cause was removed, **Try again** cleared it at the device's next check and the version installed. The update let nothing out uninspected and left the PC without network for about 50 seconds; the three uninspected checks in that measurement came from an administrator's restart of the agent service (below) (December 9) |
| A version rolled back from | – | After the agent was rolled back from a version, the Console showed the refusal and offered no **Try again** (December 9) |
| Rollback to 0.5.0 by the updater | – | With the watchdog disabled by an administrator: the block was placed before the 0.5.0 installer ran and lifted once steering was confirmed, about 35 seconds without network, none uninspected; the watchdog was disabled and stopped again afterwards (December 9) |
| Fail-open | – | No block was placed; traffic went out directly while the agent was replaced, as designed (December 9) |
| An administrator restarts the agent | – | `Restart-Service DsseSteer`: about 14 seconds uninspected, as designed (December 9) |
| An administrator's block | – | During two long transfers: the download stopped after 8.4 seconds, 11 connections were closed and 126 flows ended, none uninspected; inspection was back 6.8 seconds after the block was lifted (December 7) |
| Certificate expiry on open connections | With a 10-minute device certificate: the door closed 7 connections at their certificate's expiry, with no failed check (December 7) | With a 10-minute device certificate: 28 connections closed at expiry; the PC connected again in 0.5 to 4.2 seconds with its renewed certificate, none refused, none uninspected. The Connector's tunnel was closed the same way and connected again in about 2 seconds (December 7) |
| An expired certificate | Agent stopped past its certificate's expiry and started again: recovered, and inspected 77 seconds after it started; closed until then (December 6) | The same: recovered after 38 seconds, inspected after 56 seconds. Asleep past its certificate's expiry: recovered 4.1 seconds after waking, inspected after 5.3 seconds (December 6 and 7) |

## Inspection authorities

| Check | Result |
|---|---|
| Replacing an authority 0.5.0 made, on a deployment upgraded from 0.5.0 (December 5, twice, and December 6) | On December 6 the new root was put on both devices, the switch was offered once both held it, and neither device had a failed request across the switch. On the Mac, the root installed by hand from the Console's profile for Macs was not trusted for TLS by macOS, and the Mac was rightly not counted until the root was installed with the command in [PKI](../../pki.md#importing-and-replacing-a-tenant-interception-ca). One more manual step was needed on the Mac to take the organization's new trust bundle; that was fixed, and on the evening of December 6 the Mac took it 92 seconds after the next authority was made, with no manual step |
| Renewing the issuing CA under the same root (December 6, renewal brought forward with the setting) | The leading control plane renewed it; the three Edges loaded the new material within a minute. The Mac was inspected under the new issuing CA with no failure in the ten minutes around it, and all 120 checks of the Windows PC were inspected. No root was installed again |

## Packages and images

- The macOS package `LanternDsseAgent-0.5.1-20261209210544.pkg` was built from the release
  source, Developer ID signed, notarized with the ticket stapled, and Gatekeeper accepted
  both the package and the app.
- The MSI carries EV Authenticode signatures and timestamps on the package and its six
  executables, which are built with Go 1.27.4; its driver is the Microsoft-signed file
  shipped in 0.4.0. The Windows packaging tests passed. On a PC with no deployment it was
  installed by double click, removed from Settings, and installed from an administrator
  prompt over the published 0.5.0 MSI.
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has
  a blocking high or critical finding. The PostgreSQL image carries the one accepted
  finding, CVE-2021-38599, reported against the WAL-G built from source, whose
  pseudo-version the scanner reads as an old release; see
  [Dependency versions](../../dependency-versions.md).
- On the release source, the full test suite passed, including the PostgreSQL tests run
  as the public CI runs them, with one shared database; govulncheck reported no known
  vulnerability in the release source's Go modules.

## Not covered

- The release macOS package and the release MSI were not installed on an enrolled
  device; the candidates before them were. The release server images and installer were
  (see [Servers](#servers)).
- One Mac and one Windows PC were used; other macOS and Windows versions were not
  checked.
- The move from the published 0.5.0 with enrolled devices and a Connector was walked with
  the candidates of December 5 and 6; the release builds were moved without devices.
- No production soak: no installation ran continuously under load for a sustained period.
- The audit log store is not in a backup, and a restore of the audit records was not
  checked.
- Recovery of an expired device certificate after sleep was checked on Windows only.

## Known limits

The limits of this release are listed in [Changes since 0.5.0](changes.md#known-limits).
These limits of 0.5.0 still apply:

- Tool-call decisions (`POST /decisions/evaluate`) and the connector-facing routes that
  record approvals and delegations exist only under `-lab-mode`.
- macOS: while the network extension process is restarted after an unexpected stop, new
  connections are refused on a device set to fail closed; about 6 seconds were measured.
- Windows: if the installer ends at once with error 1603 and nothing is installed, restart
  Windows and install again.
- Windows: replacing an installed agent is started from an administrator prompt.
- An organization holds at most 200 unspent enrolment tokens. Issue and enrol in rounds.
