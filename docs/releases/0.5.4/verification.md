# Acceptance

0.5.4 is a preview release. This page records what was installed and checked for 0.5.4
in December 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

A deployment of three Regions with one machine each, and one of a single machine. The servers
were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and nothing else. A
Windows PC with the 0.5.2 agent was enrolled in the single-machine deployment and used in
Chrome. The other devices were simulated: a program that enrols, holds a tunnel and sends
traffic as an agent does. No Mac took part.

The table names the build each check ran on: the **release build**, or the **build before** it,
which differs only in the correction of **SaaS Tenant Restriction**, or an **earlier build**
of the same month.

## The release build and the build before it

| Check | Build | Result |
|---|---|---|
| The upgrade from the published 0.5.3, three Regions, one machine at a time | Build before | Each command ended without an error in 64 to 72 seconds. The entrance of the Region being upgraded did not answer for 18 to 22 seconds; the other two answered throughout |
| The upgrade from the published 0.5.3, one machine | Build before | Ended without an error in 5 minutes 41 seconds, almost five of them the check at the end; 56 checks passed, with 1 that did not apply. The enrolled device's traffic was inspected afterwards |
| The upgrade from the build before | Release build, both deployments | Each command ended without an error; 68 checks passed on the three Regions, with 2 that did not apply |
| A fresh installation, three Regions | Release build, `-up -ssh` | Ended without an error in 5 minutes 33 seconds; 68 checks passed, with 2 that did not apply |
| Backup and restore onto the same server | Release build, one machine | Ended without an error in 76 seconds. The enrolled device, the tenant restriction and the DLP policy applied as before |
| **SaaS Tenant Restriction**, Google Workspace | Windows PC, Chrome, release build | Google refused a personal account for Gemini's sign-in and for Google Docs and named the allowed domain, and an account of the allowed domain used Gemini. The access log marked the requests that carried the header |
| **SaaS Tenant Restriction**, Microsoft 365 | Windows PC, Chrome, release build | With the restriction on, Microsoft refused a personal account that was signed in; with it off, the account's page opened |
| A list of 300 customers under a **Block** policy that acts from 10 values | Release build | Refused as an Excel file, as CSV, inside JSON and compressed. One customer, nine customers, and one number written 50 times were sent. **DLP Findings** held the number of different values and what was done for each, and no customer or card number |

## Earlier builds

| Check | Result |
|---|---|
| Lists sent to ChatGPT, Claude and Gemini in Chrome on a Windows PC | An Excel file with the list was blocked, and a file with one customer was sent |
| Messages over a WebSocket | From a simulated device to a test site: under **Block** a message with card numbers did not arrive, and under **Observe** it arrived and was recorded; an ordinary message arrived under both. In Chrome on a Windows PC, card numbers typed into Copilot, which uses a WebSocket, were blocked |

## Packages and images

- The macOS and Windows packages are the files published with 0.5.2, with the same SHA-256
  values: `35fb25a48ad4696dc027c9ba7c279d11f633c0ebf6b4f43ab1f5b11c668f89be` for the PKG and
  `82c2e08fe8bf33ecf6524f149027c3be04712b236dc5fbc49fd55b9193ff395d` for the MSI. The Go
  packages and modules that changed since 0.5.2 are in none of the agents' programs.
- The six server images and the pinned ClickHouse image were scanned with Trivy. None has a
  blocking high or critical finding. The PostgreSQL image carries the one accepted finding,
  CVE-2021-38599, reported against the WAL-G built from source; see
  [Dependency versions](../../dependency-versions.md).
- The full test suite passed, with govulncheck as a blocking check.

## Not covered

- The restriction to a company's own Microsoft 365 organization was not checked with a company
  account, and the restrictions for ChatGPT and Claude were not checked against those services:
  their tests check the header that is sent.
- No Mac took part.
- Deployments with machines of their own for the DSSE Edges were not upgraded, and no
  deployment was taken back to 0.5.3.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits in [Changes since 0.5.3](changes.md#known-limits) and those listed for
[0.5.2](../0.5.2/verification.md#known-limits) apply.
