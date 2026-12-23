# Documentation

DSSE is a self-hosted Secure Service Edge (SSE / ZTNA) implementation, published as preview releases.
These guides cover the source in this repository. Commands run from the repository root
unless a guide changes directory explicitly. Replace example names, addresses, and paths
with values from your deployment. Use the documentation from the revision you build.

## Current release

[0.5.2 preview](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.2-preview)
was published on December 20, 2026. Its release notes provide the installer, signed macOS and
Windows downloads, the server container images, the source of their GPL and LGPL
components and the artifact checksums. The
[0.5.2 documentation](releases/0.5.2/README.md) lists the assets and images,
[changes since 0.5.1](releases/0.5.2/changes.md), [moving from 0.5.1](releases/0.5.2/upgrade.md)
and [acceptance](releases/0.5.2/verification.md). 0.5.2 is accepted for moving a deployment
made with 0.5.1 with `-upgrade`, and for fresh server installations; a deployment made by an
earlier release is moved to 0.5.1 first. The help pages of the Console's screens are in
[help](help/), in English, and [help/ja](help/ja/), in Japanese. The
[multi-Edge installation guide](releases/0.4.0/install-multi-edge.md) from 0.4.0 explains the
three-entrance layouts; with 0.5.2, install every layout with `-up` as [Deployment](deployment.md)
describes, with the published release manifest, and move a deployment to a later release with
`-upgrade`.
[Maintenance history](maintenance.md) describes 0.3.1 and earlier.

## Choose a starting point

| Your task | Reading order |
|---|---|
| Follow maintenance and release history | [Maintenance and release history](maintenance.md) |
| Review release scope, defaults, and unresolved evidence | [Release overview and known limitations](release-overview.md) |
| Understand the system and its trust boundaries | [Architecture](architecture.md), [Threat model](threat-model.md), [Security policy](../SECURITY.md) |
| Understand certificates, keys, and their renewal | [PKI structure and lifecycle](pki.md) |
| Understand what a deployment survives, and why | [Redundancy and failure](redundancy.md) |
| Evaluate a small API example | [Local API quickstart](getting-started.md); this does not install a fleet |
| Install a deployment from source | [Building](building.md), [Deployment](deployment.md), [First use](after-verify.md) |
| Set up a customer and a device | [Organizations](organizations.md), [Windows](windows-agent.md) or [macOS](macos-agent.md) |
| Configure customer sign-in and assurance | [IdP integration](idp.md) |
| Control Internet traffic and content inspection | [Egress policy](egress-policy.md) |
| Configure upload detection and interruption | [DLP](dlp.md) |
| Manage administrators and customer delegation | [Administration](administration.md) |
| Register service accounts and review tool boundaries | [Service accounts](service-accounts.md), [Delegations and activity](delegations.md) |
| Locate audit evidence and manage its lifecycle | [Audit logs and data handling](audit-and-data.md) |
| Control internal access and out-of-band authentication | [East-West policy and step-up](east-west-policy.md) |
| Reach private applications | [Connectors](connector.md), then test both allowed and denied access |
| Operate or diagnose a deployment | [Operations](operations.md), [Troubleshooting](troubleshooting.md), [Verification](verification.md) |
| Back up a deployment, or put it back on the same or new machines | [Backup and restore guide](help/backup-and-restore.md), then the [reference](backup-and-restore.md) |
| Publish endpoint updates | [Agent updates](agent-updates.md), [Operator tools](operator-tools.md) |
| Contribute a change | [Contributing](../CONTRIBUTING.md), [Building](building.md) |

The standard deployment uses Go HTTP/TLS for outbound inspected traffic. Experimental
[egress broker](../egress-broker/README.md) source remains available but is not packaged
or qualified in the 0.4.0 release.
[Dependency versions](dependency-versions.md) records the selected build inputs.
[SaaS tenant restriction](saas-tenant-restriction.md) covers account restrictions separately
from DLP and access policy.

## Terms used in the guides

| Term | Meaning |
|---|---|
| Deployment | Services and trust material managed together by an operator |
| Organization / tenant | A customer scope for devices, policy, authorities, and audit records; the guides use both names |
| Operator context | Deployment administration, initially `tenant_default`; customer devices must join a customer organization |
| Control plane | Configuration and shared-state authority, served by `dsse-edge -control-plane` |
| Edge | Authenticates device traffic, evaluates and enforces policy, and forwards traffic |
| Connector | A service inside a private network that opens outbound tunnels to the deployment |
| Install profile | Signed device configuration; it does not itself provide a unique device identity |
| Enrolment token | One-time authorization to obtain a device identity |
| Deployment anchor | Trust anchor for deployment services; distinct from the customer's inspection authority |
| Inspection authority | CA trusted by the client for certificates used in TLS inspection |

## Before relying on a result

The policy evaluator is default-deny, but a new organization's Internet Access rule
explicitly allows and inspects broadly. Connector access starts in **OBSERVE**. Review
these [initial settings](organizations.md#what-the-organization-carries-from-the-moment-it-exists)
before testing enforcement. TLS inspection alone does not enable DLP.

A signed MSI or PKG is separate from source code and deployment configuration. Endpoint
packaging needs suitable platform signing identities; installing a package does not prove
that steering is active or that the client trusts inspected HTTPS.

Passing startup checks does not establish endurance, recovery, or audited isolation.
[Verification](verification.md) explains how to record those claims separately. Report vulnerabilities through the private channel in [SECURITY.md](../SECURITY.md).
