<img src="console/brand/lantern-symbol.svg" alt="Lantern Networks logo" width="72" height="72">

# Lantern DSSE

**Self-hosted network access and web inspection, built as one layer of ransomware defense.**

Lantern DSSE is an open-source Secure Service Edge (SSE / ZTNA) implementation that you
host yourself. Connect Windows and macOS devices to an Edge, inspect selected web
traffic, and reach private applications through outbound connectors. Configure customer
organizations and policies in the Admin Console.

Developed by [Lantern Networks, Inc.](https://lantern-networks.co.jp/).
This is the official `dsse-core` source repository, licensed under [Apache-2.0](LICENSE).
[Company information](https://lantern-networks.co.jp/company/).

[Try the local API](docs/getting-started.md) · [Deploy](docs/deployment.md) ·
[Download signed agents](https://github.com/lantern-networks/dsse-core/releases) ·
[Read the docs](docs/README.md)

**This is a preview release, not production-ready.** Interfaces, defaults, and configuration may
change without a migration path. It is ready for a pilot: a small group of real devices and
people, on a deployment you keep and move to later releases. Uninstalling the agent returns a
device to direct access. Do not put a whole fleet behind it yet.
A successful installation check is not evidence of long-duration reliability or of a
security audit. It has not been independently run at length by anyone who did not write it.
See the [threat model](docs/threat-model.md) and each platform's limitations.

## Latest release — 0.5.2 preview

[0.5.2 preview](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.2-preview) was released on December 20, 2026.
It applies rules that name people or IdP groups to connections from devices, decides requests
for a published application by the Connector Access rules alone, applies the Incoming
Connections exceptions on Windows devices, excludes a Windows program by its signature only when
administrators alone can change it, and publishes the Console's help in English and Japanese;
see [the 0.5.2 changes](docs/releases/0.5.2/changes.md). A deployment made by 0.5.1 is moved to
0.5.2 with `dsse-install -upgrade`, one machine at a time, and 0.5.1 agents update themselves
once 0.5.2 is published through the Console; [Moving from 0.5.1](docs/releases/0.5.2/upgrade.md)
lists what to check first. See the release notes for signed downloads, the
[0.5.2 documentation](docs/releases/0.5.2/README.md) for the assets, images and what was checked,
and the [0.4.0 documentation](docs/releases/0.4.0/README.md) for the layouts 0.4.0 introduced.

## Why we built it

Lantern DSSE grew out of work on ransomware defense: if a device is compromised,
which internal systems can it reach, and what can it send outside the organization?
The aim is to help limit the spread and impact of a compromise through explicit
network access policy and selected outbound content inspection.

[East-West policies](docs/east-west-policy.md) let operators evaluate and restrict
supported internal connections, including access to private applications through
connectors. [Internet Access](docs/egress-policy.md) and [DLP](docs/dlp.md) address
outbound access and supported upload content. These controls apply only to traffic
that reaches their enforcement paths; they are not a claim of ransomware prevention.
DSSE does not detect local file encryption, remove malware, or restore encrypted data.
It complements endpoint protection and recovery measures.

Start by observing legitimate traffic, then deliberately enable and verify enforcement.
The default Connector Access posture is **OBSERVE**, and DLP **Observe** permits uploads;
observation alone does not contain an attack.

## What can you explore?

| Your question | What to try in DSSE |
|---|---|
| If a device is compromised, which internal systems could it reach? | Review observed connections, narrow access to required destinations and services, then verify the intended East-West enforcement. [Internal access guide](docs/east-west-policy.md) |
| What sensitive content might devices send to an AI or web service? | Attach an **Observe** DLP policy to inspected web traffic and check the corresponding detections in **DLP Findings**. Observe permits the upload. [DLP guide](docs/dlp.md) |
| Can I restrict which organization accounts people use in supported SaaS services? | Configure provider-specific restriction headers for Google Workspace, Microsoft 365, ChatGPT, or Anthropic Claude. The request must be inspected, and enforcement depends on the provider. [SaaS tenant restriction](docs/saas-tenant-restriction.md) |
| How can enrolled devices reach a private application? | Publish it through an outbound connector, configure access policy, and verify the result from an enrolled device. [Connector guide](docs/connector.md) |

DLP inspects supported upload bodies that reach the decrypted HTTP path. It does not
cover every protocol or every AI application. SaaS providers start with account
restrictions **off**; configuring a provider is separate from configuring DLP.

## How it fits together

```mermaid
flowchart LR
    device[Windows / macOS agent] -->|Selected traffic over mTLS| edge[Edge]
    console[Admin Console] --> cp[Control plane]
    cp -. Signed configuration .-> edge
    edge -->|Web access and selected TLS inspection| web[Internet / SaaS]
    connector[Outbound connector] -->|Establishes tunnel| edge
    connector --> app[Private application]
```

The Edge handles traffic and policy decisions. The control plane distributes configuration;
connectors establish outbound tunnels from the private network. The diagram shows roles,
not a complete deployment topology. See [Architecture](docs/architecture.md) for the data
paths and [PKI](docs/pki.md) for device identity and certificate lifecycle.

## Choose your first step

- **Explore the code locally:** the [local API quickstart](docs/getting-started.md) runs
  one Edge on loopback and lets you query its policy API. It does not install an agent,
  steer your browser, or demonstrate DLP.
- **Evaluate the system:** follow [Deployment](docs/deployment.md), then enrol a device.
  The guide includes a single machine and three regions with one node each.
  Signed Windows and macOS packages, checksums, and release limitations are in
  [GitHub Releases](https://github.com/lantern-networks/dsse-core/releases).

Use the [verification guide](docs/verification.md) to distinguish a successful setup
step from a working end-to-end flow.

## Install and start a deployment

Follow these pages in order. All commands use this repository's root, where `go.mod`,
`cmd/`, `deploy/`, and `schemas/` live.

1. [Deployment](docs/deployment.md): prerequisites, build, plan, start, bootstrap the
   administrator, and verify. Includes plans for **three regions with one node each**
   and for a single machine. The topologies installed with the 0.4.0 images are in
   the [0.4.0 installation guide](docs/releases/0.4.0/install-multi-edge.md).
2. [First use](docs/after-verify.md): trust the Console certificate, sign in with MFA,
   and prepare the first customer organization.
3. [Organizations](docs/organizations.md): configure its authorities and policies,
   then obtain a signed device profile and one-time enrolment token.
4. Install an endpoint: [Windows](docs/windows-agent.md) or [macOS](docs/macos-agent.md).
   Both require a suitable signed package; source code alone does not supply signing identities.
5. [Connectors](docs/connector.md): publish a private application and test access from
   the enrolled endpoint.

Completion means the deployment checks pass, the administrator can sign in, and a real
endpoint passes its local verifier and can reach an allowed application. Review every
failed or unanswered check. Verify a denied flow as well before relying on a policy.

For a smaller code demonstration, the [local API quickstart](docs/getting-started.md)
runs one Edge on loopback. It is **not a deployment** and does not install an endpoint.

## Architecture and operations

| Guide | Contents |
|---|---|
| [Architecture](docs/architecture.md) | Control plane, Edge, identity, inspection, and configuration distribution |
| [PKI](docs/pki.md) | CA structure, key custody, automatic renewal, and operator-managed rotation |
| [IdP integration](docs/idp.md) | Customer sign-in, claims, TLS, and current assurance limits |
| [Egress policy](docs/egress-policy.md) | Internet Access rules, inspection, bypass, DLP, and verification |
| [East-West policy](docs/east-west-policy.md) | Internal access, enforcement stages, and out-of-band step-up |
| [DLP](docs/dlp.md) | Upload detectors, policy attachment, actions, and coverage limits |
| [Administration](docs/administration.md) | Roles, customer delegation, elevation, and recovery authority |
| [Audit and data](docs/audit-and-data.md) | Evidence, delivery, retention, exports, and data handling |
| [Release overview](docs/release-overview.md) | Evaluation scope, defaults, limitations, and release evidence status |
| [Building](docs/building.md) | Service images, native binaries, and endpoint packaging prerequisites |
| [Operator tools](docs/operator-tools.md) | Verify profiles and signing keys; sign update manifests |
| [Agent updates](docs/agent-updates.md) | Publish signed packages to enrolled devices |
| [Operations](docs/operations.md) | Routine checks, change control, state, and recovery preparation |
| [Troubleshooting](docs/troubleshooting.md) | Diagnose deployment, endpoint, policy, and update failures |
| [Egress broker](egress-broker/README.md) | Experimental source, not packaged or qualified in the 0.4.0 release; the standard deployment uses Go HTTP/TLS |

The policy evaluator is default-deny. The Console's initial organization policy can
explicitly allow and inspect all traffic, and connector access starts in OBSERVE mode;
[review these defaults](docs/organizations.md#what-the-organization-carries-from-the-moment-it-exists)
as part of setup.

## Use as a Go library

```sh
go get github.com/lantern-networks/dsse-core/...
```

Packages include `policy`, `decision`, `swg`, `inspection`, `tenantca`, `revocation`,
`dnsresolver`, and `connector`. From a checkout:

```sh
go build ./...
go test ./...
```

The [egress broker](egress-broker/README.md) is a nested module with native dependencies;
these commands do not build or test it, and 0.4.0 does not distribute its executable or
image. Platform-specific endpoint builds are described
in [Building](docs/building.md).

## Contributing and security

Running a pilot of DSSE is a useful contribution. Tell us what you tried,
which release and platform you used, and where the instructions or behavior differed
from your expectations. [Open an issue](https://github.com/lantern-networks/dsse-core/issues)
with sanitized details; keep tokens, private keys, and personal data out of reports.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the Developer Certificate of Origin and
contribution checks. Report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## Licensing behavior

With no vendor keys configured, the deployment has no licence-based seat limit. A signed
licence, when configured, declares a certified scope and may refuse new enrolments beyond
that scope. It must not stop existing traffic, halt an Edge, or disable features.
The source is available under Apache-2.0, including this logic.

## License

[Apache-2.0](LICENSE). Native components used by the egress broker have additional licence
terms; see [THIRD-PARTY.md](egress-broker/THIRD-PARTY.md) and the licence texts it links.
