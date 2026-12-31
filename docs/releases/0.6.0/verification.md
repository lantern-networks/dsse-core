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

The tables name the build each check ran on: the **release build**, the **build before it**, or an
**earlier build** of 0.6.0. The release build differs from the build before it in what a suspended
tenant's administrator is told, by the Console, by the sign-in page and in the refusal itself, and
in nothing else.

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

## The corrections listed under Security

These corrections in [Changes since 0.5.5](changes.md#security) were checked on the release build,
each with the request it now refuses and the ordinary use beside it. The others are covered by the
test suite.

| Check | Deployment | Result |
|---|---|---|
| The entrances that are removed; a device's certificate at a connector's entrances | Three Regions | Refused; the same device went on using the internet as a device |
| A device's flow to the Patroni API of a machine of the deployment | Three Regions | Not carried by the DSSE Edge |
| The certificate of a name allowed to enrol again | Three Regions | Refused in every Region, also for renewal. The device that enrolled again connected, and its renewed certificate still named its enrolment |
| A certificate issued by 0.5.5, after the upgrade | The machine moved from 0.5.5 | Admitted, and refused once its name was allowed to enrol again; the device that enrolled again connected |
| The database's Patroni API | Three Regions, and the machine moved from 0.5.5 | Who the primary is was read without a credential; a change was refused without one and taken with it; nothing was answered in the clear, and each member checked the others' certificates |
| A suspended tenant | Three Regions | A signed-in administrator and an API token were refused from the next request, the Console and the sign-in page said why in the language of the screen, and both worked again once the tenant was active |

## The move to PostgreSQL 19

| Check | Build | Result |
|---|---|---|
| The upgrade from the published 0.5.5, one machine | Release build | Ended without an error; 57 checks passed, with 1 that did not apply. The check at the end took 55 seconds |
| Three Regions, one machine at a time | Earlier build | All machines ended on PostgreSQL 19 with the deployment's data |
| Writing the data into PostgreSQL 19 made to fail | Earlier build | PostgreSQL 18 was started again, and the same command, run again, finished the upgrade; on one machine and on three Regions |
| Power cut in the middle, one machine | Earlier build | The same command, run again, finished the upgrade |
| Changes made while the data was moved, three Regions | Earlier build | None of the 2,750 changes that were accepted was missing afterwards |
| Going back to PostgreSQL 18 after the upgrade, and up again | Earlier build | Done with the commands the upgrade prints, on one machine and on three Regions. A machine that was off meanwhile did not open its PostgreSQL 19 data when it came back |
| A backup taken by 0.5.5, restored with the 0.6.0 installer and then upgraded | Earlier build | The data was there, and all checks passed |

## Windows PC and Mac

The build before the release build, with the 0.5.5 agents.

| Check | Result |
|---|---|
| Rules, sites that share an address, sites that are not inspected, DLP, the DNS filter | As set in the Console, on both |
| A file that cannot be read | On both, it arrived, and **DLP Findings** recorded it as **Not inspected** |
| Slow transfers | On both, seven at a time, held to 300 KB or 1 MB a second, downloads and uploads: all arrived whole, compared by SHA-256, and another site opened meanwhile |
| Sign-in in Chrome | On the Windows PC, asked once; the page opened, and opened again later without asking. On the Mac, the page opened after the sign-in, and so did later requests on the same connection |
| An approval revoked in **Access Approvals** | On the Windows PC, the next connection waited for a new sign-in |
| Blocking the device, then the DSSE Edge stopped for 50 seconds | On the Windows PC, traffic stopped for both and resumed afterwards. On the Mac, the same for the stop. No request left without going through the DSSE Edge |
| Renewal of the devices' certificates | Requested from **Certificates** and issued within 40 seconds on both; on the Mac, the same checks passed again afterwards |
| **Allow re-enrolment** | On the Windows PC, the certificate it held was refused within 2 seconds, and no request left without going through the DSSE Edge. Installed again with a new token, it connected |
| An excluded application, the incoming exception | On the Windows PC, as set in the Console |

## Real services, from Chrome on the Mac

With the services' own sites, on a rule for this Mac alone. The checks with **On the company account,
record what DLP finds and do not block** ran on the build before the release build, and the checks
with **Company accounts only** on an earlier build, except where a row says otherwise.

An Excel file with a list of 300 made-up customers was used, under a **Block** policy that acts from
10 values.

| Service | With **On the company account, record what DLP finds and do not block** |
|---|---|
| Anthropic Claude, company account | The list arrived, and so did a message with 12 customer numbers. **DLP Findings** recorded both with **Company account** |
| Anthropic Claude, personal account | A question was answered. The same list and the same message were blocked, and **DLP Findings** recorded them as blocked |
| ChatGPT, personal account | A question was answered. The list was blocked |
| Gemini | The list was blocked |

| Service | With **Company accounts only** | Company account |
|---|---|---|
| Anthropic Claude | A personal account was refused by the service (the build before the release build). Under a made-up organization ID, the company account was refused too, and a conversation already open was refused at the next message | Used normally |
| ChatGPT | An account on a Plus plan was refused, although it had signed in before | Not checked |
| ChatGPT without signing in | Blocked by the DSSE Edge | |
| Google Workspace | Personal account: Google Drive refused it, although it had signed in before | Google Drive opened |
| Microsoft 365 | Personal account: refused at sign-in | Signed in |

## Packages and images

- The macOS and Windows packages are those of 0.5.5; see
  [0.5.5 Acceptance](../0.5.5/verification.md#packages-and-images).
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has a
  blocking high or critical finding. The PostgreSQL image carries the one accepted finding,
  CVE-2021-38599, reported against the WAL-G built from source; see
  [Dependency versions](../../dependency-versions.md).
- The full test suite passed.

## Not covered

- The Windows PC and the Mac were not enrolled in the release build itself.
- For ChatGPT the workspace ID was made up, so that a company workspace can still be used under the
  restriction, and that a list arrives there, was not checked.
- Anthropic Claude was not checked with a Team or Enterprise plan.
- Company SharePoint and OneDrive, and the synchronization applications of Google Drive and
  OneDrive, were not used.
- On the Mac, the device was not blocked from the Console, and **Allow re-enrolment** was not used.
- A deployment of several machines was not upgraded from 0.5.5 to the release build, and
  deployments with machines of their own for the DSSE Edges were not upgraded.
- Regions joined over public addresses were not installed.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits in [Changes since 0.5.5](changes.md#known-limits) and those listed for
[0.5.2](../0.5.2/verification.md#known-limits) apply.
