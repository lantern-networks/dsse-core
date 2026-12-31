# Acceptance

0.6.0 is a preview release. This page records what was installed and checked for 0.6.0
in December 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

A deployment of three Regions with one machine each, and deployments of a single machine. The
servers were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and nothing else. A
Windows PC and a Mac were enrolled in a single-machine deployment with the published 0.5.5 agents.
The other devices were simulated: a program that enrols, holds a tunnel and sends traffic as an
agent does, by the site's name as the Mac does and by its address as Windows does. Settings were
made in the Console, and each result was read from what arrived at the destination and from the logs.

The tables name the build each check ran on: the **release build**, or an **earlier build** of 0.6.0.

## Main features

The checks cover enrolment, blocking a device, rules by site, person, group and device risk, access
through a connector, inspection, **SaaS Tenant Restriction** for the whole organization and rule by
rule, DLP, files that cannot be read, use of AI services, the DNS filter, sign-in, connections from
servers to devices, exclusions, administrator roles, API tokens, logs, the renewal of certificates
and the time of the last backup.

| Deployment | Build | Result |
|---|---|---|
| Three Regions, a fresh installation | Release build | All passed, also with one machine powered off and after it came back |
| One machine, moved from the published 0.5.5 | Release build | All passed, and the rules and DLP policy made under 0.5.5 applied |
| The same machine, after a backup and a restore | Release build | All passed, and the rules and DLP policy made under 0.5.5 applied |

## The move to PostgreSQL 19

| Check | Build | Result |
|---|---|---|
| The upgrade from the published 0.5.5, one machine | Release build | Ended without an error; 56 checks passed, with 1 that did not apply. The check at the end took 33 seconds |
| Three Regions, one machine at a time | Earlier build | All machines ended on PostgreSQL 19 with the deployment's data |
| Writing the data into PostgreSQL 19 made to fail | Earlier build | PostgreSQL 18 was started again, and the same command, run again, finished the upgrade; on one machine and on three Regions |
| Power cut in the middle, one machine | Earlier build | The same command, run again, finished the upgrade |
| Changes made while the data was moved, three Regions | Earlier build | None of the 2,750 changes that were accepted was missing afterwards |
| Going back to PostgreSQL 18 after the upgrade, and up again | Earlier build | Done with the commands the upgrade prints, on one machine and on three Regions. A machine that was off meanwhile did not open its PostgreSQL 19 data when it came back |
| A backup taken by 0.5.5, restored with the 0.6.0 installer and then upgraded | Earlier build | The data was there, and all checks passed |

## Windows PC and Mac

Release build, with the 0.5.5 agents.

| Check | Result |
|---|---|
| Rules, sites that share an address, sites that are not inspected, DLP, the DNS filter | As set in the Console, on both |
| A file that cannot be read | On both, it arrived, and **DLP Findings** recorded it as **Not inspected** |
| Slow transfers | On both, seven at a time, held to 300 KB or 1 MB a second, downloads and uploads: all arrived whole, compared by SHA-256, and another site opened meanwhile |
| Sign-in in Chrome | On both, asked once. The page, the requests it makes and its WebSocket worked afterwards |
| Blocking the device | On the Windows PC, its traffic stopped, and resumed when the device was allowed again |
| The DSSE Edge stopped for 50 seconds | No request left without going through the DSSE Edge, and traffic resumed afterwards, on both |
| Renewal of the devices' certificates | Requested from **Certificates** and issued within 20 seconds on both; on the Mac, the same checks passed again afterwards |
| An excluded application, the incoming exception | On the Windows PC, as set in the Console |

## Real services, from Chrome on the Mac

Release build, with the services' own sites. The restriction was set on a rule for this Mac alone.

| Service | Account outside the organization | Company account |
|---|---|---|
| Anthropic Claude | Refused. A conversation already open was refused at the next message | Used normally, on a Max plan. With **On the company account, record what DLP finds and do not block**, the list of 300 customers below arrived, and **DLP Findings** recorded it with **Company account** |
| ChatGPT | An account on a Plus plan was refused, although it had signed in before | Not checked |
| ChatGPT without signing in | Blocked by the DSSE Edge | |
| Google Workspace | Personal account: Google Drive refused it, although it had signed in before | Google Drive opened |
| Microsoft 365 | Personal account: refused at sign-in | Signed in |

For Anthropic Claude, the same account was used for both columns: it was refused under a made-up
organization ID and accepted under its own.

Without the restriction, an Excel file with a list of 300 made-up customers, under a **Block** policy that acts from
10 values, was blocked in ChatGPT, Anthropic Claude and Gemini, and **DLP Findings** showed each. Ordinary questions were
answered in all three.

## Packages and images

- The macOS and Windows packages are those of 0.5.5; see
  [0.5.5 Acceptance](../0.5.5/verification.md#packages-and-images).
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has a
  blocking high or critical finding. The PostgreSQL image carries the one accepted finding,
  CVE-2021-38599, reported against the WAL-G built from source; see
  [Dependency versions](../../dependency-versions.md).
- The full test suite passed.

## Not covered

- For ChatGPT the workspace ID was made up, so that a company workspace can still be used under the
  restriction was not checked.
- Anthropic Claude was not checked with a Team or Enterprise plan, nor with a personal account.
- Company SharePoint and OneDrive, and the synchronization applications of Google Drive and
  OneDrive, were not used.
- On the Mac, the device was not blocked from the Console.
- Deployments with machines of their own for the DSSE Edges were not upgraded.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits in [Changes since 0.5.5](changes.md#known-limits) and those listed for
[0.5.2](../0.5.2/verification.md#known-limits) apply.
