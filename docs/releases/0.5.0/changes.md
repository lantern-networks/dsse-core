# Changes since 0.4.3

The baseline is the published `v0.4.3-experimental` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked.

## Installing and upgrading

| Area | 0.5.0 |
|---|---|
| A new deployment | 0.5.0 is installed on new machines with `-up`. A deployment keeps its registrations in a different form from 0.5.0, and no step carries the earlier form over; see [Moving from 0.4.3](upgrade.md) |
| `-upgrade` | On a machine an earlier release installed, `-upgrade` says so and changes nothing. A deployment made from 0.5.0 onward records its form in `deployment.env`, and `-upgrade` moves it to later releases; an upgrade replaces the services that read a file it rewrote |
| Service addresses | Every service a door names keeps an address the deployment decides, so a door reaches the same service after its containers are replaced |
| Revocation lists | Every plan says, before anything is made, where the deployment's revocation lists are published (`deployment_crl_origins`) or that it publishes none (`"deployment_crl_not_published": true`); a plan that says neither is refused. One machine without a plan publishes them at `http://crl.<deployment>`, and `-print-names` includes that name. See [Deployment](../../deployment.md#publishing-revocation-lists) |
| The fleet's credential | The Edges present a credential of their own, `FLEET_SECRET`, generated with the other secrets. Bootstrapping the first administrator recreates the control plane only. Replacing the credential is `dsse-install -new-fleet-secret`; see [Operations](../../operations.md) |
| The operator's token | The token the installer mints lasts 90 days, like every API token minted without an expiry. `-verify` says when it is no longer accepted, and takes another with `-admin-token-file` |
| `-verify` | Names each door of a Region with several Edge machines by its own name, reports whether every state machine holds every log record, and with `-client-hosts` checks the revocation lists' name by fetching the root's list |

## Certificates

| Area | 0.5.0 |
|---|---|
| Renewal | The one-year certificates the installer issues for the deployment's own services are renewed automatically. Every machine runs a `dsse-certificate-renewal` container that looks once a day, has a certificate signed again for the same key, and hands it in under the deployment root's signature; the services take up a renewed certificate without restarting. See [PKI](../../pki.md#renewal-of-node-and-service-certificates) |
| Revoking a certificate | A certificate the deployment issued is revoked with a command run from the deployment's image on the minting machine. See [PKI](../../pki.md#revoking-a-certificate) |
| An organization's inspection authority | The Console and the control plane say when an organization's issuing authority ends, from thirty days before. A deployment that made an organization's authority makes the next one, and devices are moved across while both are held |
| Internal site certificates | The authorities an organization adds for its internal sites are believed only for destinations behind its connectors. A site on the internet with a privately issued certificate is reached with an Internet Access rule that allows it without inspection; see [Identity providers](../../idp.md) |
| The deployment root on a Mac | Every Mac that runs the agent trusts the deployment's root for SSL in its System keychain; see [macOS agent](../../macos-agent.md#trust-the-deployment-root) |

## Redundancy

| Area | 0.5.0 |
|---|---|
| Guide | [Redundancy and failure](../../redundancy.md) explains what each layout survives and how each part behaves when a place is lost |
| Log store | Every machine that holds the deployment's state keeps a full copy of the log records in one replicated store. A query is answered from all records whichever machine leads, and a retention or manual deletion reaches every copy. In 0.4.3 each Region kept its own records. See [Audit and data](../../audit-and-data.md) |
| Shipping records | An Edge sends the records that are only stored to a control plane in its own Region; records that change the control plane's state still go to the leader |
| Database | The database is replicated with quorum synchronous commit on every layout with three places |
| Leadership | A control plane keeps its leadership when a caller gives up a request; a door follows a change of leadership within one check; with no leader anywhere, a door of a deployment of several Regions answers the administrator and says so |
| Connectors | A Connector leaves a door that completes no connection after one heartbeat, and an Edge looks for a Connector in the other Regions before it refuses a flow |

## What a deployment registers

| Area | 0.5.0 |
|---|---|
| Storage | Destinations, rules and enrolled devices are kept as one row for each record. A change writes and compares only what it changes |
| Delivery to Edges | An Edge is sent the records that changed instead of the whole section, in signed pages fetched beside its configuration. Administrative writes and the configuration the Edges pull take turns, so sustained writes do not hold the configuration back |
| Enrolment | An enrolment is recorded for the one device; it no longer writes every device again |
| How much | [Operations](../../operations.md) describes how much a deployment may register and how each kind is kept |

## Organizations

| Area | 0.5.0 |
|---|---|
| Lifetimes | Each lifetime of an organization has a name of its own. An erasure is approved for one lifetime: `POST /admin/tenants/{tenant_id}/purge` takes the footprint's `deleted_incarnation`, is refused without it (428) and refused for another (412). An organization is not made again under an id while the one deleted under it keeps its records |
| Grants | The control plane alone decides which grants hold, and an erasure reaches an Edge that was stopped while it happened |
| Network ids | Each organization has its own network ids |

## Identity providers

| Area | 0.5.0 |
|---|---|
| HTTPS only | An identity provider is registered with https URLs only, its discovery document is read over https only, and no request to an identity provider follows a redirect |

## Internet Access and Connector Access

| Area | 0.5.0 |
|---|---|
| Certificate errors | The page shown for an upstream certificate that cannot be verified tells a site behind a connector from one on the internet |
| Inspection readiness | Whether an organization's inspection is ready is judged from that organization's own profiles |

## Delegations, approvals and tool lists

| Area | 0.5.0 |
|---|---|
| Records | Delegations, approvals and an agent's allowed-tool list are records: they are stored, listed and revoked through the administration API and the Console. A flow is decided by the organization's rules where it is carried |
| Lab-only routes | `POST /decisions/evaluate`, and the routes through which a connector records an approval (`POST /human-approvals/events`) or a delegation (`POST /delegated-grants`), exist only on a node started with `-lab-mode`. A node started without it answers 404. See [Delegations](../../delegations.md) and [Getting started](../../getting-started.md) |
| Targets | The audience and resource of a delegation or an approval name a thing: a URL with user information, a query or a fragment, and a link of this product that carries a credential, are refused |

## macOS

| Area | 0.5.0 |
|---|---|
| Device identity | The device's key and certificate are kept in `/Library/Application Support/Dsse/device-identity`, which only root can open, and are in no keychain. Browsers never offer the device certificate |
| Installing again | Uninstalling keeps the identity. The same package installs again on that Mac with no new enrolment token; a new token or a profile issued again, placed beside the package, is taken |
| The agent app | The resident app has no quit item and declines quit requests; launchd starts it again. Starting it does not restart a running tunnel, and a tunnel that is down while its configuration is enabled is started again every 30 seconds |
| Sign-in pages | Requests for the same sign-in within 30 seconds share one page, as on Windows |
| System Settings | When the extension is turned off and on again in System Settings, the agent makes its proxy configurations again; uninstalling works while the extension is off |
| Uninstalling | The uninstaller stops the app, and says so and exits with status 3 when it cannot confirm that |

## Windows

| Area | 0.5.0 |
|---|---|
| Executables | The installer restricts the installed executables to SYSTEM, Administrators and TrustedInstaller as its last step, and an install that cannot do so fails and rolls back |
| Replacing an installed agent | Replacing an installed agent is started with administrator rights. Started by double click, the installer says so and changes nothing |
| A first install that fails | Leaves the machine as an uninstall does, including the trust it had added |
| Removal from Settings | Runs the same checked cleanup as the command-line removal |
| Logs | An upgrade keeps the logs of the version it replaces in `C:\ProgramData\DSSE\logs-before-upgrade\` |
| Sign-in pages | Unchanged: requests for the same resource within 30 seconds share one page |

## Dependencies

Every dependency is at its newest maintained release; see
[Dependency versions](../../dependency-versions.md). The binaries are built with Go 1.27.4.
The server images are published for linux/amd64.
