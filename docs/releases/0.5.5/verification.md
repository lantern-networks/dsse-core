# Acceptance

0.5.5 is a preview release. This page records what was installed and checked for 0.5.5
in December 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

A deployment of three Regions with one machine each, and deployments of a single machine. The
servers were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and nothing else. A
Windows PC and a Mac were enrolled in a single-machine deployment with the published 0.5.2 agents,
which then updated themselves to 0.5.5. The other devices were simulated: a program that enrols,
holds a tunnel and sends traffic as an agent does, by the site's name as the Mac does and by its
address as Windows does. Settings were made in the Console, and each result was read from what
arrived at the destination and from the logs.

The tables name the build each check ran on: the **release build**, or an **earlier build** of
0.5.5. The servers of the release build add corrections to the rules for web connections and to what a new
connection waits for; the agents are the same files.

## Main features

The checks cover enrolment, blocking a device, rules by site, person, group and device risk, access
through a connector, inspection, **SaaS Tenant Restriction**, DLP, use of AI services, the DNS
filter, sign-in, connections from servers to devices, exclusions, administrator roles, API tokens,
logs and the renewal of certificates.

| Deployment | Build | Result |
|---|---|---|
| Three Regions, a fresh installation | Release build | All passed. With one machine powered off, the settings made before applied in the other Regions and the Console could be used. The machine that came back applied a rule made while it was off, and an approval that was revoked was gone in every Region |
| One machine, moved from the published 0.5.4 | Release build | All passed, and the rules and DLP policy made under 0.5.4 applied |
| The same machine, after a backup and a restore | Release build | All passed, and the rules and DLP policy made under 0.5.4 applied |

## Installation and upgrade

| Check | Build | Result |
|---|---|---|
| The upgrade from the published 0.5.4, one machine | Release build | Ended without an error; 56 checks passed, with 1 that did not apply. The services were replaced in 49 seconds, and the check at the end took 4 minutes 43 seconds |
| The upgrade from an earlier build, one machine | Release build | Ended without an error; 56 checks passed, with 1 that did not apply, with a Windows PC and a Mac connected |
| The upgrade from the published 0.5.4, three Regions, one machine at a time | Earlier build | Each command ended without an error in 63 to 74 seconds. The entrance of the Region being upgraded did not answer for 18 to 22 seconds; the other two answered throughout. 68 checks passed afterwards, with 2 that did not apply |
| The 0.5.2 agents with 0.5.5 servers, and their own update to 0.5.5 | Earlier build | Ordinary traffic passed before and after. New connections waited for 55 seconds on Windows and about 13 seconds on the Mac during the update, and none left without going through the DSSE Edge |

## Windows PC and Mac

On the release build, with the 0.5.5 agents.

| Check | Result |
|---|---|
| Sites that share an address | On both, a denied site was not reached, by name or by address, over https or http, and another site at the same address was. On the Mac, two sites were looked up one after the other before each connection, and the rules, inspection and DLP of the site asked for applied |
| DLP, the DNS filter, sites that are not inspected, an excluded application | As set in the Console, on both |
| Slow transfers | On both, seven at a time, held to 300 KB or 1 MB a second, downloads and uploads: all arrived whole, compared by SHA-256, and another site opened meanwhile. In Chrome on the Mac, two downloads stopped for 200 seconds arrived whole |
| The end of a connection | On both, a site that ended its connection ended the application's at once |
| While the Console was used | Settings were saved and **Overview** was opened again and again; no new connection waited |
| Sign-in in Chrome | On both, asked once. Reloading, another tab and a restarted browser did not ask again |
| Blocking the device | On the Windows PC, its traffic stopped, and resumed when the device was allowed again |
| The DSSE Edge stopped for 50 seconds | No request left without going through the DSSE Edge, and traffic resumed afterwards, on both |
| Renewal of the devices' certificates | Requested from **Certificates** and installed within a minute on both; traffic continued |
| The incoming exception | On the Windows PC, the rule was in Windows Defender Firewall |

## Real services, from Chrome on the Mac

Release build, with the services' own sites.

| Check | Result |
|---|---|
| ChatGPT, Claude and Gemini | Ordinary questions were answered. An Excel file with a list of 300 made-up customers, under a **Block** policy that acts from 10 values, was blocked in all three, and **DLP Findings** showed each. A file with one customer was accepted |
| **SaaS Tenant Restriction**, Google Workspace | Google refused a personal account, and an account of the allowed domain used Google Docs |
| **SaaS Tenant Restriction**, Microsoft 365 | Microsoft refused a personal account, and an account of the allowed organization signed in |

## Packages and images

- The macOS and Windows packages were built for 0.5.5. The PKG is signed and notarized
  (SHA-256 `bec47fb1f39371f90a2e982fe86d4d2a19d15ee3bd48d3096ecdf3d34e050858`), and the MSI is signed
  (SHA-256 `25c5a08e0978f89222456ab829183e52cfcac371c07b10180f0938717c77bb4e`).
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has a
  blocking high or critical finding. The PostgreSQL image carries the one accepted finding,
  CVE-2021-38599, reported against the WAL-G built from source; see
  [Dependency versions](../../dependency-versions.md).
- The full test suite passed, with govulncheck as a blocking check.

## Not covered

- The restrictions for ChatGPT and Claude to a company's own workspace were not checked against
  those services: their tests check the header that is sent.
- Connections that offer ECH were checked by tests and not with a site that uses it.
- On the Mac, the device was not blocked from the Console.
- Deployments with machines of their own for the DSSE Edges were not upgraded, and no
  deployment was taken back to 0.5.4.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits in [Changes since 0.5.4](changes.md#known-limits) and those listed for
[0.5.2](../0.5.2/verification.md#known-limits) apply.
