# Acceptance

0.5.3 is a preview release. This page records what was installed and checked for 0.5.3
in December 2026. Read
[Release overview and known limitations](../../release-overview.md) before deciding where
to deploy it.

## What was installed

A deployment of three Regions with one machine each, and one of a single machine, were
made, upgraded, removed and restored several times. The devices were simulated: a program that enrols, holds a tunnel, renews its
certificate and sends traffic as an agent does. No Windows PC and no Mac took part. The
agents did not change since 0.5.2; for what was checked with them, see
[the 0.5.2 acceptance](../0.5.2/verification.md).

The servers were new Linux hosts (Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and
nothing else.

The build was made several times during this work, each time with corrections the checks or
a review had asked for. The table names the build each check ran on: the **release build**,
or the **build before** it, which differs in how the installer adds the third machine, or an
**earlier build** of the same day.

## The release builds

| Check | Build | Result |
|---|---|---|
| The upgrade from the published 0.5.2, one machine | Release build | Ended without an error; 56 checks passed, with 1 that did not apply. The final check took almost five minutes: it is repeated until the log store has caught up |
| The upgrade from the published 0.5.2, three Regions, one machine at a time | Earlier build | Each command ended without an error in 64 to 70 seconds, and the database kept its three members. In a run on another build the entrance of the Region being upgraded was unreachable for 17 to 26 seconds, the other two answered throughout, and no request passed without inspection |
| A deployment of three Regions made again after its directories were removed | Release build, `-up -ssh` | Started from the first step and ended without an error; 68 checks passed, with 2 that did not apply |
| A fresh installation, one machine | Earlier build, `-up` | Ended without an error; 56 checks passed, with 1 that did not apply |
| A device at **High** that is removed | Build before | All three Regions denied its requests until the removal and refused its connection after it, with no request let through in between (one attempt about every second or two in each Region). Allowed to enrol again, a new device of that name started at **Normal**, and a finding of its own raised it to **High** |
| Backup and restore of three Regions | Build before, every machine emptied first | The final check passed 68 checks, with 2 that did not apply, and all three Regions applied the restored risk. The store refused the third machine until one member had been started again; the release build does that by itself, which its tests checked |
| Backup and restore onto the same server | Release build | Ended without an error in 75 seconds, the final check passed, and the revocation lists were those of the restored deployment |
| Backup and restore onto another address | Release build, one machine, `-restore-address` | Ended without an error in 76 seconds, and the final check passed. The device at **High** was still denied; a device that had renewed its certificate after the backup was admitted; one that was only allowed to enrol again was refused. The ports of the database and the log store that only the machine itself uses stayed closed to others |

## Earlier candidates

| Check | Result |
|---|---|
| Upgrade from the published 0.5.2, with every server component replaced | One machine, a device enrolled and its risk set to **High** beforehand. `-upgrade` ended without an error and its check passed 56 checks, with 1 that did not apply. The enrolment, the risk, the administrators and the logs were kept, and the same device's traffic was inspected afterwards. Traffic stopped for about 36 seconds |
| Upgrade from the published 0.5.2, three Regions of one machine each | One machine at a time, the leading control plane second and the database's leader last. Each command ended without an error in 63 to 74 seconds. The entrance of the Region being upgraded was unreachable for 17 to 25 seconds; the other two answered throughout, and no request passed without inspection. The final check passed 68 checks, with 2 that did not apply |
| A risk raised by a DLP policy, across Regions | While the leading control plane was on 0.5.2, the Edge that raised the risk applied it alone; about 10 seconds after a control plane on the candidate took the lead, **Devices** showed **High**. With every machine on the candidate, all three Regions denied the device, and all three let it through after **Risk: Normal**. A detection one second after the risk was cleared raised it again |
| Uploads that wait for `100 Continue` | On 0.5.2 each such upload waited about 1 second. On the candidate they ended in 10 to 63 milliseconds and were inspected |
| A destination that answers early | Uploads whose body was sent at 12 different moments around the answer. Every body that arrived had its finding, on 0.5.2 and on the candidate: the case in which a body leaves without a finding was not reproduced here, and the fix for it was checked by its tests |
| A risk raised by a DLP policy | **Devices** showed **High**, and a rule that denies High or above answered 403 for an internal application. After **Risk: Normal** the application answered 200. A further finding raised the risk again. The audit log named the DLP policy |
| **Connector Access** in **Partial enforce** | An internal application answered 200 at **Normal**, 403 once a DLP policy had raised the risk, and 200 after **Risk: Normal** |
| A device whose name has capital letters | A **Deny** rule that names the device, and a rule that denies a risk of **Critical**, both answered 403, and 200 after **Risk: Normal**. The candidate before the fix let both through |
| **Check the connection** | Pressed right after an application was published, it reported that the application can be reached |

## Packages and images

- The macOS and Windows packages are the files published with 0.5.2, with the same SHA-256
  values: `35fb25a48ad4696dc027c9ba7c279d11f633c0ebf6b4f43ab1f5b11c668f89be` for the PKG and
  `82c2e08fe8bf33ecf6524f149027c3be04712b236dc5fbc49fd55b9193ff395d` for the MSI. The Go
  packages and modules that changed since 0.5.2 are in none of the agents' programs.
- The six server images and the pinned ClickHouse
  image were scanned with Trivy. None has a blocking high or critical finding. The
  PostgreSQL image carries the one accepted finding, CVE-2021-38599, reported against the
  WAL-G built from source; see [Dependency versions](../../dependency-versions.md).
- The full test suite passed, with govulncheck as a
  blocking check.

## Not covered

- No Windows PC and no Mac took part.
- Deployments with machines of their own for the Edges were not upgraded, and no deployment
  was taken back to 0.5.2.
- Three Regions were restored onto machines with the same addresses, not with other ones.
- Most corrections to the Console listed in [Changes since 0.5.2](changes.md#console) were
  checked by their tests and on its screens with sample data, not on a deployment.
- No production soak: no installation ran continuously under load for a sustained period.

## Known limits

The limits listed for 0.5.2, in [its changes](../0.5.2/changes.md#known-limits) and in
[its acceptance](../0.5.2/verification.md#known-limits), still apply.
