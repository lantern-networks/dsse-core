# Acceptance

0.5.0 is a preview release. This page records what was installed and checked with the
0.5.0 builds. Read [Release overview and known limitations](../../release-overview.md)
before deciding where to deploy it.

## The release builds

The release images and the release `dsse-install` were installed on new Linux hosts
(Ubuntu 24.04, x86-64, AWS Tokyo) that had Docker and nothing else. Port 443 accepted
every address; only SSH was limited to the operator.

| Layout | How | Checked |
|---|---|---|
| Three Regions, one machine each | `-up` with a plan and `-ssh`: 3 machines, 18 steps | `-verify`: 66 checks passed, none failed; two were not checked because they did not apply |

The organization, its certificates, inspection, rules, Site, network, Connector and the
device setup files were made in the administration Console. A Connector (the release
binary) on a fourth host carried an internal web application.

## A Mac and a Windows device

A Mac (Apple silicon) and a Windows PC were taken through the order a customer follows,
with the release packages, on that deployment.

| Step | macOS | Windows |
|---|---|---|
| Install by the package and enrol | `dsse-verify-install` passed | Installed by double click; `verify-windows-install.ps1` passed with no failure and no revocation question left unanswered; the three services running; the executables restricted to SYSTEM, Administrators and TrustedInstaller |
| An inspected site | Served under the organization's inspection authority | The same, verified with the OS certificate store and online revocation |
| Sites under an "allow, not inspected" rule | Served with their own certificates | The same |
| The internal application through the Connector | Opened | Opened |
| Uninstall, then install the same package again from the same folder | The Mac returned with the identity it kept; no new enrolment token was used | The PC returned with the same device certificate; the used token was not taken as a new approval |
| Uninstall | Steering and the app removed, the extension set to be removed at the next restart; HTTPS direct again | Services and the organization's inspection root removed; HTTPS direct again |

On Windows the release MSI was also installed and removed from an administrator prompt,
removed from Settings, and installed over an earlier build of 0.5.0: started by double
click it said that replacing needs administrator rights and changed nothing, and from an
administrator prompt it replaced the agent.

## Packages and images

- The MSI carries EV Authenticode signatures and timestamps on the package and its six
  executables, which are built with Go 1.27.4. The Windows packaging tests passed. Its
  driver is the Microsoft-signed file shipped in 0.4.0.
- The macOS package is built from the same source with Go 1.27.4, Developer ID signed,
  notarized with the ticket stapled, and accepted by Gatekeeper.
- The five server images were scanned with Trivy. None has a blocking high or critical
  finding; the one WAL-G version-mapping exception is described in
  [Dependency versions](../../dependency-versions.md).

## Known limits

- A deployment made by an earlier release is not moved to 0.5.0.
- Tool-call decisions (`POST /decisions/evaluate`) and the connector-facing routes that
  record approvals and delegations exist only under `-lab-mode`.
- macOS: if the network extension process stops unexpectedly, connections opened before it
  runs again are not steered or inspected, also on a device set to fail closed; about 6
  seconds were measured. See [macOS agent](../../macos-agent.md#known-limitations-and-troubleshooting).
- macOS: right after a first installation, name lookups can fail for a few minutes. Wait
  and run `dsse-verify-install` again.
- Windows: if the installer ends at once with error 1603 and nothing is installed, restart
  Windows and install again.
- Windows: replacing an installed agent is started from an administrator prompt.
- An organization holds at most 200 unspent enrolment tokens. Issue and enrol in rounds.
