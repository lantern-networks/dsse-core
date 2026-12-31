<img src="console/brand/lantern-symbol.svg" alt="Lantern Networks logo" width="72" height="72">

# Lantern DSSE

Lantern DSSE is an open-source, self-hosted Secure Service Edge (SSE). An agent on Windows and
macOS sends a device's traffic to an Edge server that you run. The Edge decides each connection:
it allows it, blocks it, or asks the person to sign in.

- **Web access:** rules by site and by person, TLS inspection, and DLP for what is uploaded.
- **Private applications:** reached through a connector that only dials out, with no inbound port.
- **Several customers on one deployment:** each with its own policies, administrators and
  certificate authority. An organization can also run it for itself alone.

[Try the Console in your browser](https://lantern-networks.co.jp/demo/) (sample data, no sign-up) ·
[Deploy](docs/deployment.md) ·
[Download](https://github.com/lantern-networks/dsse-core/releases) ·
[Read the docs](docs/README.md)

**This is a preview release.** Interfaces, defaults, and configuration may change between
releases; a deployment you keep is moved to later releases with `dsse-install -upgrade`. It has
had no independent security audit, and has not been run at length by anyone who did not write it.
See the [threat model](docs/threat-model.md) and each platform's limitations.

Developed by [Lantern Networks, Inc.](https://lantern-networks.co.jp/company/), and licensed under
[Apache-2.0](LICENSE). No feature is reserved for a paid edition.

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

## Latest release — 0.6.0 preview

[0.6.0 preview](https://github.com/lantern-networks/dsse-core/releases/tag/v0.6.0-preview) was released on December 31, 2026.
A rule can restrict Anthropic Claude, ChatGPT, Google Workspace and Microsoft 365 to the organization's
own accounts, together with a DLP policy, the database is PostgreSQL 19, and security problems
found in a review of 0.5.5 are corrected; see
[the 0.6.0 changes](docs/releases/0.6.0/changes.md). A deployment made by 0.5.5 is moved to 0.6.0
with `dsse-install -upgrade`, one machine at a time, and keeps its 0.5.5 agents.
[Moving from 0.5.5](docs/releases/0.6.0/upgrade.md) lists what to check first. See the release
notes for signed downloads, the [0.6.0 documentation](docs/releases/0.6.0/README.md) for the
assets, images and what was checked, and the
[0.4.0 documentation](docs/releases/0.4.0/README.md) for the layouts 0.4.0 introduced.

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
