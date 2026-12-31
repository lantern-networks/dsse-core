# Release overview and known limitations

**Status: preview.** The latest published version is
[0.6.0 preview](https://github.com/lantern-networks/dsse-core/releases/tag/v0.6.0-preview) (December 31, 2026).
Its notes and `release-manifest.json` identify the source, signed packages, server
images and checksums. The [0.6.0 documentation](releases/0.6.0/README.md) records what
was checked.
The evaluation records below identify their release and dates; use the documentation
from the revision you build.
The [documentation index](README.md) provides the full reading path.

## Evaluation scope

| Area | Current documented path | What remains deployment-specific |
|---|---|---|
| Services | Self-hosted Linux / Docker Compose; control plane, Edge, and persistent state | Host sizing, network reachability, storage, recovery, and availability measurements |
| Topology | Single-machine; one Region with three combined CP/L4/Edge Nodes and three entrances; three logical Regions with dedicated CP/L4 and Edge nodes. A separate single-entrance/two-Edge profile supports evaluation | Independent failure domains and tested quorum/failover; three names on one host give no regional redundancy |
| Windows endpoint | Native agent installation and default-browser authentication | Actual OS/CPU, signed package and driver acceptance, IdP method |
| macOS endpoint | Signed/notarized package, Network Extension, resident user agent and default-browser authentication | Actual OS/CPU, signing entitlements, approvals, steering, IdP method |
| Private resources | Outbound Connector tunnels and East-West policy | Each application's protocol, DNS, routing, and allowed/denied behavior |
| Internet access | Egress policy, TLS inspection, optional attached DLP | Client trust, application compatibility, bypasses, content coverage |

Windows and macOS are the endpoint installation paths covered by these guides. A Linux
service build or another binary in the tree is not a claim of equivalent packaged
endpoint support. See [Building](building.md), [Deployment](deployment.md),
[Windows](windows-agent.md), [macOS](macos-agent.md), and [Connectors](connector.md).
No tested minimum OS-version matrix or performance capacity is established by this page.

## Defaults to understand before enrolling devices

- A new customer's Internet Access policy explicitly allows and inspects broadly.
  Narrow it to your intended access. Connector access begins in **OBSERVE**.
- TLS inspection does not enable DLP by itself. Attach a DLP policy; Observe and Warn
  permit matching uploads. Uninspectable-file blocking is off by default.
- Standard upstream HTTP/TLS uses Go. The experimental browser-faithful broker is
  not packaged or qualified for the 0.4.0 release.
- Generated PKI uses software-held key material. PKCS#11/HSM integration exists, but
  SoftHSM is not part of the default generated deployment.

These defaults are operational choices to review, not acceptance results. Details are in
[Egress policy](egress-policy.md), [DLP](dlp.md), and [PKI](pki.md).

## Known implementation limits

| Area | Limit to account for |
|---|---|
| PKI | Short-lived material, the installer-issued node/service certificates ([PKI](pki.md#renewal-of-node-and-service-certificates)) and, from 0.5.1, the issuing CA of an inspection authority the deployment made ([PKI](pki.md#what-renews-automatically)) renew automatically; roots, and a CA an organization brings, are rotated by the operator. An inspection authority made by 0.5.0 is replaced once. Review key custody and expiry separately |
| IdP assurance | Provider, AMR, age, and destination scope checks exist, but real Google, Okta, and Entra assurance flows still require validation; unsupported requirements must not be silently weakened |
| Inspection bypass | Native TLS bypass host compilation does not preserve all source/service/risk constraints of a policy rule; it can exempt more traffic than the rule suggests |
| East-West enforcement | Observe permits traffic; Partial permits unmatched traffic. A Warn rule permits even in Full. Outbound source compilation does not handle shared IdP selectors equivalently to device selectors |
| Authentication availability | Shared evidence-backed grants and cross-Edge ceremony recovery require complete capability activation. Store freshness, database latency and whole-snapshot contention remain release-review items; an unavailable store must not be mistaken for a normal missing grant |
| Browser and native resume | Both agents open the default browser and the Portal confirms the destination. Keycloak Passkey acceptance on Mac does not certify every provider/platform. A completed sign-in does not by itself prove that a waiting application socket resumed |
| DLP | Limited methods, formats, and extraction; streaming interruption can follow delivery of earlier bytes. No finding is not proof of complete inspection |
| Audit and data | Finding writes can be best effort. Retention/hold settings do not cover all stores and copies; archive and object-lock behavior require operational verification |
| Administration | Role, home organization, customer delegation, and selected elevation checks are distinct. Host-level recovery remains a separate privileged authority |
| macOS agent restart window | If the macOS network extension process stops unexpectedly, connections opened before it is running again are not steered on a device set to fail open. On a device set to fail closed, from 0.5.1 the steering guard refuses new TCP connections and UDP 443 meanwhile (about 6 seconds measured when the process was killed); connections already open and name lookups continue ([macOS agent](macos-agent.md#known-limitations-and-troubleshooting)). The agent app restarts it automatically |

Read the relevant guides before treating a configured field as an enforced security
condition: [IdP](idp.md), [Egress](egress-policy.md), [East-West and OOB](east-west-policy.md),
[DLP](dlp.md), [Audit and data](audit-and-data.md), [Administration](administration.md).
These are documented constraints, not a complete security audit or vulnerability inventory.

## Release evidence

### 0.6.0 — December 31, 2026

The release includes the installer binaries, the source and English documentation
archives, a source SBOM, a source/artifact manifest and six server container images,
built from one public commit, and the signed macOS and Windows packages of 0.5.5; see
[Checking the images yourself](releases/0.6.0/README.md#checking-the-images-yourself).
It carries the source of
the GPL and LGPL components of its server images. The image vulnerability gate passed.
The [acceptance record](releases/0.6.0/verification.md) lists what was installed and
checked.

### 0.5.5 — December 28, 2026

The release includes the installer binaries, the source and English documentation
archives, a source SBOM, a source/artifact manifest, six server container images and
the signed macOS and Windows packages,
built from one public commit; see
[Checking the images yourself](releases/0.5.5/README.md#checking-the-images-yourself).
It carries the source of
the GPL and LGPL components of its server images. The image vulnerability gate passed.
The [acceptance record](releases/0.5.5/verification.md) lists what was installed and
checked.

### 0.5.4 — December 26, 2026

The release includes the installer binaries, the source and English documentation
archives, a source SBOM, a source/artifact manifest and six server container images,
built from one public commit; see
[Checking the images yourself](releases/0.5.4/README.md#checking-the-images-yourself).
It carries the signed macOS and Windows packages of 0.5.2 unchanged, and the source of
the GPL and LGPL components of its server images. The image vulnerability gate passed.
The [acceptance record](releases/0.5.4/verification.md) lists what was installed and
checked.

### 0.5.3 — December 23, 2026

The release includes the installer binaries, the source and English documentation
archives, a source SBOM, a source/artifact manifest and six server container images,
built from one public commit; see
[Checking the images yourself](releases/0.5.3/README.md#checking-the-images-yourself).
It carries the signed macOS and Windows packages of 0.5.2 unchanged, and the source of
the GPL and LGPL components of its server images. The image vulnerability gate passed.
The [acceptance record](releases/0.5.3/verification.md) lists what was installed and
checked.

### 0.5.2 — December 20, 2026

The release includes the installer binaries, signed generic macOS and Windows packages,
the source and English documentation archives, a source SBOM, a source/artifact manifest
and six server container images, all built from one public commit, whose content
identity the images, the installer and the signed packages carry; see
[Checking the images yourself](releases/0.5.2/README.md#checking-the-images-yourself).
It also carries the source of the GPL and LGPL components of every server image
published since 0.4.0. The image vulnerability gate passed. A deployment of the
published 0.5.1 on three new machines, with a Windows device enrolled, was moved to the
release images with `dsse-install -upgrade`, one machine at a time, with no traffic
left uninspected, and the device updated itself to the release MSI through the Console.
Candidates of the release, on nine machines, were checked with the same device for
incoming exceptions, signature exclusions, Edge and Region failover and fail-open. No
Mac took part. The [acceptance record](releases/0.5.2/verification.md) lists what each
covered.

### 0.5.1 — December 10, 2026

The release includes the installer binaries, signed generic macOS and Windows packages,
the source and English documentation archives, a source SBOM, a source/artifact manifest
and six server container images, all built from one public commit, whose content
identity the images and the signed packages carry; see
[Checking the images yourself](releases/0.5.1/README.md#checking-the-images-yourself).
The image vulnerability gate passed. A deployment of the published 0.5.0 on three new
machines was moved to the release images with `dsse-install -upgrade`, one machine at a
time. Candidates of the release were installed, upgraded, backed up and restored onto new
machines, and a Mac and a Windows device were checked while their agents were replaced,
stopped unexpectedly and updated automatically, and while an inspection authority was
replaced and renewed. The [acceptance record](releases/0.5.1/verification.md) lists what
each covered.

### 0.5.0 — November 30, 2026

The release includes the installer binaries, signed generic macOS and Windows packages,
the source and English documentation archives, a source SBOM, a source/artifact manifest
and five server container images, all built from one public commit, whose content
identity the images and the signed packages carry; see
[Checking the images yourself](releases/0.5.0/README.md#checking-the-images-yourself).
The image vulnerability gate passed. Three Regions were installed on new machines with
`dsse-install -up` from the release images, and a Mac and a Windows device were installed
with the release packages, checked against inspected and uninspected sites and an internal
application behind a Connector, removed, and installed again with the identity they kept.
The [acceptance record](releases/0.5.0/verification.md) lists what each covered.

### 0.4.3 — November 15, 2026

The release includes the installer binaries, signed generic macOS and Windows packages,
the source and English documentation archives, a source SBOM, a source/artifact manifest
and five server container images, all built from one public commit, whose content
identity the images and the signed packages carry; see
[Checking the images yourself](releases/0.4.3/README.md#checking-the-images-yourself).
The image vulnerability gate passed. A single machine was installed with `dsse-install -up`
from the published images and ran 1,000 simulated devices in five organizations; three
Regions installed with the published 0.4.2 were moved to 0.4.3 with `dsse-install -upgrade`,
one machine at a time, with devices connected; and a Mac and a Windows device were taken from
0.4.2 to 0.4.3. The [acceptance record](releases/0.4.3/verification.md) lists what each covered.

### 0.4.2 — November 13, 2026

The release includes the installer binaries, signed generic macOS and Windows packages,
the source and English documentation archives, a source SBOM, a source/artifact manifest
and five server container images, all built from one public commit, whose content
identity the images and the signed packages carry; see
[Checking the images yourself](releases/0.4.2/README.md#checking-the-images-yourself).
The image vulnerability gate passed. A single machine and three Regions were installed
with `dsse-install -up` from the published images; 1,000 simulated devices in ten
organizations ran on the single machine, and a Windows device was upgraded from 0.4.1.
The [acceptance record](releases/0.4.2/verification.md) lists what each covered.

### 0.4.1 — November 9, 2026

The release includes signed generic macOS and Windows packages, the source and English
documentation archives, a source SBOM, a source/artifact manifest and five server
container images, all built from one public commit whose content identity they carry;
see [Checking the images yourself](releases/0.4.1/README.md#checking-the-images-yourself).
The image vulnerability gate passed. Each layout in the guides was installed from its
published plan example on Linux hosts with a Windows endpoint; the
[acceptance record](releases/0.4.1/verification.md) lists what each covered.

### 0.4.0 — October 30, 2026

The release includes signed generic macOS and Windows packages, the source and
English documentation archives, a source SBOM, a source/artifact manifest and five
server container images. Each artifact's source is a public commit whose content
identity the artifact carries; see
[Checking the images yourself](releases/0.4.0/README.md#checking-the-images-yourself).
Release CI and the image vulnerability gate passed.

A fresh three-Region installation from the released installer and images ran on
Linux hosts with two organizations, two Connectors and real macOS and Windows
endpoints. Fleet verification, default-browser sign-in with resumption of held
native requests, and each agent's regular stop and uninstall were measured. The
[acceptance record](releases/0.4.0/verification.md) lists the results, the known
issue that the audit hot store is not replicated between control planes, and the
items that remain open, including database failover and backup/restore. A
one-Region, three-node installation was also built from the published guides,
images and packages alone, through Console setup and a steering macOS endpoint.

### 0.3.1 — September 29, 2026

The published release includes signed generic macOS and Windows packages, checksums,
a source SBOM and a source/artifact manifest. Release CI, package signatures and
binary vulnerability checks passed.

The 0.3.1 candidate evaluation used three logical DSSE Regions with two tenants,
macOS and Windows endpoints, and two Connectors.
It covered allowed and denied traffic, planned Edge-service failover, a 16-hour
common observation window, two natural Edge leaf renewals, and communication after
the preceding leaf certificates expired. DSSE Regions and cloud-provider regions
are separate topology dimensions.

See the [0.3.1 verification summary](maintenance.md#031-verification-scope-and-follow-up)
and [release notes](https://github.com/lantern-networks/dsse-core/releases/tag/v0.3.1-experimental)
for the scope and follow-up work, including the distinction between deployed
candidate evidence and final-package checks.

### Checking published artifacts

The [Experimental release notes](https://github.com/lantern-networks/dsse-core/releases)
record the exact tag, source revision, downloadable packages, signatures, checksums,
validation scope, and implementation limits. Use those artifact identities when
reproducing a result; installation success alone does not establish recovery.

### 0.3.0 — historical evaluation

The three-region evaluation for 0.3.0 collected two overlapping observation windows of approximately
30 hours each. Each window recorded
21,588 successful fresh TLS checks across two tenants and three regions, with five distinct
server certificates observed per region/tenant lane. The server-certificate lifetime was
12 hours. The windows overlap and are **not** a combined 60-hour test; they do not establish
60-day device-certificate endurance. Private-application probe failures associated with the
test HTTP server's execution timer are retained in the result record.

Service and endpoint fixes made after those windows receive separate regression and
short deployment checks. Their results must not be described as another completed
30-hour run. This includes Connector backend-refusal isolation, recovery on the main
agent port, recovery names in Console-issued profiles, and Windows identity selection
when changing organizations.

### Evidence references for operators

| Evidence | Where to check |
|---|---|
| Public source revision and tag | The release's tagged source and release notes |
| Downloaded package identity | Release asset checksums and the package's platform signature |
| Final source checks and service-image correspondence | Release notes and the source/artifact manifest |
| Endpoint installation and configuration | Platform guides and the verification scope in the release notes |
| Dependency inventory | Release SBOM; its stated scope excludes a full inventory of container OS packages, native code and drivers |
| Independent security audit, capacity guarantee, or recovery guarantee | Not claimed |

For macOS, same-version Network Extension replacement can finish before the runtime is
available. Restart the agent app once, then verify active steering and inspected
traffic; see [macOS troubleshooting](macos-agent.md#known-limitations-and-troubleshooting).

The [verification guide](verification.md) describes how to record topology, effective
lifetimes, start/end times, revisions, failures, and unrun cases. Keep deployment
credentials, private keys, and raw operational logs outside public release assets.

For a release that changes HTTPS inspection or egress, repeat the missing-intermediate
chain checks for the default Go path and, when enabled, the optional broker path.
Verify both implementations independently with an origin that omits an intermediate,
and confirm strict certificate validation and successful requests after chain completion.

An accelerated certificate test does not substitute for a full run at normal lifetimes.
Successful startup or package installation does not establish enforcement, renewal,
failure recovery, or uninterrupted service. Recovery procedures require an actual restore
exercise before being treated as proven; [Operations](operations.md) currently covers
preparation rather than a certified restore runbook.

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

## Hold and archive upgrade requirement

Stop all old hold/retention writers, including standby CPs, and upgrade them together before erasing tenant data with this version. Do not mix old and new writers. Erasure migrates hold storage to version 2; old binaries can misread it as an empty hold list. Rollback is prohibited until a coordinated maintenance procedure has verified compatible protection state, preserved every current hold and resolved every erasure marker. See [tenant erasure recovery](tenant-erasure-recovery.md) and [archive preflight](archive-recovery.md). Existing retention snapshots containing whitespace stream keys or days beyond 106751 require offline correction with all policy writers and deletion workers stopped; retain a backup and verify the intended protection before restart.

Migration 052 creates the hot-event retention index and blocks writes while building it. For a large existing table, reserve a maintenance window or create the index ahead of startup using `CREATE INDEX CONCURRENTLY IF NOT EXISTS hot_events_retention_idx ON hot_events (tenant_id, stream, received_at, event_id)` outside a transaction. Deployments with automatic PostgreSQL migrations disabled must apply 052 themselves. An unreadable hold snapshot or protection database failure now prevents CP startup, including default deployments; repair protection storage before restarting.
