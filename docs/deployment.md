# Deployment

This guide installs a DSSE deployment from the public repository, starts its services, creates
an administrator, and checks the running deployment. Continue with [First use](after-verify.md)
to configure an organization and connect an endpoint. **This is a preview release.**

`dsse-install` generates the certificates, configuration, start scripts, and Compose files.
Its `-plan ... -order` output is the command reference for your topology: every step, the
machine it runs on, what it needs, and why it is in that place.

`dsse-install -up` runs that order for you — see [Run the order with `-up`](#run-the-order-with--up).
The numbered sections below are the same steps done by hand, and remain the reference for
what each one does.

## Run the order with `-up`

`-up` runs the steps `-order` prints, in the same order, and waits where the order tells a
person to wait. It takes one command on the first machine, and one command on each other
machine.

Before it, each machine needs Docker Engine with Compose v2 and the deployment's names
resolving (section 4). The first machine also needs `dsse-install` and the release's
`release-manifest.json`; `-release-manifest` takes the image references from that file, so
the plan does not have to carry them.

One machine, without writing a plan:

```sh
A='-up -deployment dsse.example.com -address 10.20.1.10 -admin-email admin@example.com
   -dir /opt/dsse/region-a -release-manifest release-manifest.json'
dsse-install $A -print-names | sudo tee -a /etc/hosts   # or create the same records in DNS
dsse-install $A
```

Any plan:

```sh
dsse-install -up -plan plan.json -dir /opt/dsse/region-a \
  -admin-email admin@example.com -release-manifest release-manifest.json
```

- Every plan says whether the deployment publishes revocation lists, before anything is
  made: `deployment_crl_origins` (the published plans use `http://crl.<deployment>`, served by
  the first machine on port 80), or `"deployment_crl_not_published": true`. A plan that says
  neither is refused. One machine without a plan publishes them at `http://crl.<deployment>`
  by default, and `-print-names` includes that name; `-no-revocation-lists` makes it without
  them. See [Publishing revocation lists](#publishing-revocation-lists).
- Add `-organization "Your Company"` to name the deployment's certificate authority, as in
  section 4.
- If the release manifest does not state them, pass `-agent-publisher` (who signs the agent
  packages) and `-postgres-major` (the PostgreSQL major of the database image).
- When the order reaches another machine, `-up` has already built that machine's package. It
  prints where the package is and the one command to run on that machine, and waits. At a
  terminal, press Enter when the command has finished; otherwise run the same `-up` command
  again with `-confirmed <machine>`. Delete the package from that machine when its command
  has finished.
- With `-ssh`, `-up` copies each package and starts each machine itself, using the `scp`
  and remote commands the order prints. The first machine must be able to `ssh` to the
  others without a prompt, and each must have Docker and a writable `/opt/dsse`. Where the
  order starts a machine with `dsse-install -start-node`, that machine needs `dsse-install`
  too. When a machine has started from its package, `-up` removes the copy it put on that
  machine; the packages it built stay in `<dir>.packages` on the first machine, readable
  only by you.
- Every machine needs the deployment's names resolving, not only the first: a machine that
  cannot resolve them starts and never joins. `-print-names` prints the lines for all of
  them.
- Where the order says to wait and ask again — for a started machine to join, and for the
  store to accept the next member after one was given its vote — `-up` waits and asks again.
- If a step fails, correct the cause and run the same command again. Completed steps are
  kept and not repeated.
- A plan with a `profile` (`one-region-three-nodes`, `one-region-multi-edge`,
  `three-regions-multi-edge`) starts each machine with `dsse-install -start-node`, which
  checks the machine first and fetches nothing itself. `-up` fetches the release's images
  on each machine just before that check.
- Those machines serve the browser Portal and need a certificate for the plan's Portal
  names that browsers already trust. Give it to `-up` with
  `-install-portal-certificate <full chain> -portal-key <key>` (add `-portal-ca <bundle>`
  when its issuer is not in the system trust store). Without it, `-up` says so and starts
  nothing. Which machine reads those paths depends on the first machine:
  - Where the first machine holds an Edge (`one-region-three-nodes`), the paths are files
    on the first machine. `-up` installs the certificate there, and the other machines
    receive it in their package.
  - Where the first machine holds no Edge (`one-region-multi-edge`,
    `three-regions-multi-edge`), the private key never passes through it. Put each Edge
    machine's certificate and key on that machine, at the same two paths on every Edge
    machine, and pass those paths. The machine's start runs as the user `-ssh` connects
    as, so that user must be able to read both files. Each Edge machine's start installs
    from its own files, so each Region's Edge machines can hold a certificate for that
    Region's Portal name.
    The `-portal-ca` bundle is read on every Edge machine and on the first machine, at one
    path. With `-ssh`, `-up` asks every Edge machine for its files before the first step
    and, if one is missing, names the machine and starts nothing.
- The first administrator's password and second factor are written to
  `admin-credentials.txt` in the deployment directory, readable only by you, and are not
  printed. Steps are logged to `<dir>.install.log`.
- If the first-administrator step fails, what it printed is in
  `admin-credentials.txt.pending`. Read it before running the command again: when the
  administrator was created before the step failed, that file holds the only copy of the
  credentials. Running again does not write over it; a later attempt writes to
  `admin-credentials.txt.pending.attempt-<time>` beside it.

`-up` keeps the plan it installed at `<dir>.plan.json`, also when you wrote none. To check the
deployment again later, print the order from that plan and run its last command, the
`dsse-install -verify` line:

```sh
dsse-install -order -plan /opt/dsse/region-a.plan.json -dir /opt/dsse/region-a
```

If the Portal's certificate is from a private CA and this machine holds no Edge, add the
`-portal-ca <bundle>` you gave `-up`. The check changes nothing in the deployment.

`-up` ends with `dsse-install -verify`, as the order does. It was used to install one
machine (56 checks passed, 1 not checked, with 0.5.2) and three Regions of one combined machine each
(61 passed, 2 not checked), the third of them over `-ssh`. Each layout with a profile
was installed over `-ssh` with one command: one Region of three machines that each hold a
control plane and Edges (`one-region-three-nodes`; 66 passed, 3 not checked), one Region
of one control-plane machine and two Edge machines (`one-region-multi-edge`; 51 passed,
2 not checked), and three Regions of one control-plane machine and two Edge machines each
(`three-regions-multi-edge`, nine machines; 64 passed, 3 not checked). Those installs
used a certificate from a private CA passed with `-portal-ca`. `one-region-multi-edge`
was also installed without `-ssh`, running each Edge machine's printed command by hand
and confirming it with `-confirmed` (51 passed, 2 not checked); for the other two layouts
with a profile, that flow is covered by tests.

The 0.4.0 images were installed in two topologies: three Regions with one CP+HAProxy
host and two Edge hosts each, and one Region with three combined nodes, the second
using only the published guides. Install either with the
[0.4.0 installation guide](releases/0.4.0/install-multi-edge.md); it uses a different
service layout and installation order from the combined-node examples below, which
have not been installed from the released images.
For a smaller authentication deployment with one CP/L4 machine and two or more dedicated
Edges, see [One region with dedicated Edges](one-region-multi-edge.md).

## 1. Prepare the machines

| Shape | Machines | Availability |
|---|---|---|
| Single machine | One region with one control plane and one Edge | No host redundancy; loss of the machine stops the deployment |
| Three regions | Three regions, one node each; each node holds a control plane, Edge, and state | Designed to retain quorum after one region is lost; requires independent failure domains and working peer links |

[Redundancy and failure](redundancy.md) explains what each layout survives and how the consensus
store, database, control plane, log store and Edges behave when a place is lost.

Three region IDs on one host do not provide regional fault tolerance. Certificate renewal,
failover, and recovery must also be tested on the deployed build; the topology alone does
not establish their reliability.

The control plane owns the shared configuration database. An Edge that receives
configuration through `-config-source-url` or `-config-source-endpoints` must use
node-local configuration stores and must not also set `-postgres-dsn`. The process
refuses this combination before connecting to the database, because applying an
older received bundle could overwrite newer control-plane configuration. This
also applies when the same process is marked `-control-plane` or has explicit
store overrides. The generated installer configuration already separates these roles.

Before starting, prepare:

- Linux hosts with Docker Engine and the Compose v2 plugin, persistent storage, and
  permission to run Docker and create the deployment directories. The examples use `/opt/dsse`.
- A build environment with Git and a patched Go toolchain; use Go 1.27.5 for this release
  as described in [Building](building.md). All nodes must run the same chosen revision.
- Synchronized clocks on the servers and endpoints. Certificate validity and MFA depend on time.
- Stable host addresses and DNS records that resolve from the hosts, containers,
  administrator's computer, connectors, and endpoint devices.
- Firewall access as described under [Network access](#network-access), and registry
  access for the generated stack's third-party images (or preloaded copies).
- Optional: an operator-managed S3-compatible bucket for cold audit segments. Enable versioning
  and Object Lock before writing audit data, and give every control plane outbound TLS
  access to it. Keep the bucket private: block public access, deny customer-tenant
  principals direct object access, and give archive credentials only to the control
  planes. A deployment uses one bucket and one credential scope across its tenants;
  S3 does not enforce per-tenant isolation for DSSE. The storage operator can read all
  archived tenants. DSSE does not install or operate an object-storage server.
  Without an archive, aged raw events remain in the persistent local hot store;
  size, back up and monitor that store accordingly. Object Lock and archived
  audit-chain verification are unavailable in this mode.
- Signed Windows/macOS packages if endpoints will join: the packages published with
  the release, or packages you build and sign yourself (see [Building](building.md)).
  Package signing is separate from the deployment's TLS authorities.

### Choose IPv4-only or dual-stack before enrolling devices

Choose one mode for **every Edge region** and check it before installing agents. This
procedure supports dual-stack or IPv4-only deployments; it does not establish an
IPv6-only installation. The generated Docker network has an IPv6 ULA, but that
alone does **not** give an Edge
outbound IPv6 Internet access. Endpoint capture includes IPv6 TCP. An IPv4-only Edge
reports that it cannot carry IPv6 and the Windows agent closes those captured flows;
some browsers do not recover by trying IPv4, even when the site has an A record.
Therefore an IPv4-only deployment is not an automatic, transparent fallback for a
dual-stack endpoint.

| Mode | Prepare before installing endpoints | Acceptance check |
|---|---|---|
| Dual-stack (use when endpoints have IPv6) | Give every Edge host working outbound IPv4 and a global IPv6 address, a `::/0` route, and firewall egress. Carry IPv6 from its container through host forwarding/NAT as needed; the container may use ULA. Keep regional transport names reachable by the address families actually used by endpoints; they need not have AAAA records merely because Edge egress is dual-stack. | Every Edge's `/healthz` reports `egress_address_family.ipv4=true` and `ipv6=true`; `dsse-install -verify` carries its IPv6-only test flow. Then test a real IPv6-only destination and a dual-stack page with an enrolled endpoint and TLS verification. |
| IPv4-only (step back when outbound IPv6 cannot be supplied) | Give every Edge working outbound IPv4. Before enabling DSSE on a device, use the [Windows](windows-agent.md#ipv4-only-deployment) or [macOS](macos-agent.md#ipv4-only-deployment) IPv4-only endpoint procedure. Keep transport/recovery DNS and peer addresses reachable over IPv4. | Every Edge reports `ipv4=true`, `ipv6=false`. The verifier's IPv6-only destination is explicitly unavailable; it is **not** an IPv6 pass. With the agent active, verify ordinary dual-stack sites in the actual browser, allowed HTTPS, denied traffic, and audit. |

For a dual-stack AWS VPC, associate IPv6 ranges with the VPC and each subnet, assign
IPv6 to each Edge instance, route `::/0` to the Internet gateway for a public subnet
or an egress-only Internet gateway for a private subnet, and allow required IPv6
**outbound** traffic in security groups and any custom network ACL. Do not add public
IPv6 inbound rules merely to enable egress. Check the host **and Edge container** for
an actual outbound IPv6 connection; a global address or Docker ULA alone is not a
reachability test. See [AWS's IPv6 VPC procedure](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-migrate-ipv6-add.html).

After starting each region, first confirm outbound IPv4 and IPv6 on its host with
`curl -4 --fail https://example.com/` and `curl -6 --fail https://ipv6.google.com/`.
Then run the printed fleet `dsse-install -verify` command in step 7: it checks each
Edge's measured family and sends a real flow through DSSE to an IPv6-only origin.
The host probes alone cannot establish container or DSSE reachability. If any
Edge reports `ipv6=false` or the DSSE flow fails, fix that region's address,
route, forwarding/NAT, or egress firewall before enrolling devices.

Do not publish an AAAA record for a regional front door until that address accepts
the intended TLS connection. Do not turn on fail-open, exempt IPv6 from steering, or
disable certificate checks to make a page load. If endpoint and Edge address families
do not match, correct the network mode and repeat the endpoint check before counting
the installation as successful.

Disk and memory needs depend on traffic, audit retention, and database workload. No
production sizing is claimed here. Monitor disk use for Postgres, ClickHouse, and
Edge audit spools during the pilot; do not treat an empty-stack startup as a capacity test.

## 2. Clone and build

On the founding node, or a build host targeting that node's architecture:

```sh
git clone https://github.com/lantern-networks/dsse-core.git
cd dsse-core
export GOTOOLCHAIN=go1.27.5
mkdir -p bin
go build -o bin/dsse-install ./cmd/dsse-install
go build -o bin/dsse-profileverify ./cmd/dsse-profileverify
export PATH="$PWD/bin:$PATH"
```

Use the revision associated with the release you are evaluating. Each node needs the
server images its generated Compose file names: either the images published with the
release (see [Server container images](releases/0.6.0/README.md#server-container-images)),
or both service images and the data-layer images built from this revision and loaded on
every node, following [Building](building.md#build-the-service-images).
Keep `dsse-install` on `PATH` when changing directories. If a separate build host is used,
copy the matching installer binary and the chosen plan to the founding node as well.

## 3. Write a plan

Copy one example, then edit it for your environment:

```sh
cp docs/plans/three-regions.json plan.json
# For a single machine, use docs/plans/single-region.json instead.
```

The examples are [three regions](plans/three-regions.json) and
[one region](plans/single-region.json). **Their names, addresses, and publisher are placeholders.**
Replace them before minting:

| Field | Value to supply |
|---|---|
| `deployment` | DNS suffix under your control; `example.test` is only a private test example |
| `agent_publisher` | Identity expected by the endpoint package verifier, matching your signed packages; not a display name or the example placeholder. For the published 0.4.0 and 0.4.1 packages use `M4U8GSBL6C` |
| `regions[].id` | Stable region identifier |
| `founding` | `true` on exactly one region, where authorities are first minted |
| `holds_state` | `true` on each of the three voting regions |
| `machines[].name` | Unique machine name |
| `holds` | `["control-plane", "edges"]` for each node in these examples |
| `addresses` | Address actually assigned to that host; Compose binds to it |
| `reachable` | Name other machines use to reach that host, also used for TLS |
| `reachable_address` | Explicit IP where peers reach that host; required for cross-region routing and may differ from its local bind address behind NAT |
| `mesh` | `true` to relay private-application traffic between regions; does not grant policy access |
| `archive` | Optional; omit the complete object for local-only hot-event retention |
| `archive.endpoint` | When configured: existing S3-compatible TLS `host:port` (for example, `s3.ap-northeast-1.amazonaws.com:443`), without `https://` |
| `archive.bucket` | Existing bucket with versioning and Object Lock enabled |
| `archive.region` | Bucket region when required by the provider |
| `archive.auth_mode` | `static` for a dedicated key pair in private `deployment.env`, or `iam` for workload identity available to the CP process |
| `archive.webhook_url` | Required with an archive: HTTPS receiver for archive failure and recovery alerts, without credentials, query or fragment. See [Operations](operations.md) |

The examples do not name the images to run, and the installer cannot generate a
startable deployment without them. Add `image_revision`, `service_image`,
`console_image` and `data_layer` before minting. For the published 0.6.0 images, copy
the values from [Using the published images](releases/0.6.0/README.md#using-the-published-images);
for images you built, see [Building](building.md). Without `data_layer`, Compose refuses
to start with `required variable DSSE_ETCD_IMAGE is missing a value`.

Behind NAT, the bind address and the DNS-visible address may differ. Do not put an
unassigned public/NAT address in `addresses`; provide working routing for `reachable` and `reachable_address`.
For macOS, the publisher is the Apple Team ID used for the package. Check the generated
profile against the intended platform's package before issuing it to a device.

Use an absolute plan path so later directory changes cannot break the commands:

```sh
export DSSE_PLAN="$PWD/plan.json"
export DSSE_DIR=/opt/dsse/region-a
umask 077
dsse-install -plan "$DSSE_PLAN" -dir "$DSSE_DIR" -order > install-order.txt
```

Set `DSSE_DIR` to the founding region's directory if you changed the example region name.
Review the order and assign the required host permissions before executing it.

### Reapply a plan to an existing machine

To refresh an existing machine's generated configuration, specify that machine:

```sh
dsse-install -plan "$DSSE_PLAN" -dir "$DSSE_DIR" -machine node-b
```

A carried node does not hold the consensus-store CA private key. Reapplying its
plan reuses its existing member certificate and key only when the pair is valid,
trusted by its store CA, and matches the planned member name and peer address.
An Edge-only machine does not require store-member material. If a state-bearing
node needs a new certificate, re-pack that machine on the issuing host and
replace its material through your maintenance procedure; do not copy the CA
private key onto it. A certificate preflight failure leaves `deployment.env`
unchanged. This is not a transaction across every generated file, and generation
does not restart running services.

## 4. Mint once and configure name resolution

Run the first printed command **on the founding node**, using your operator organization name:

```sh
dsse-install -plan "$DSSE_PLAN" -dir "$DSSE_DIR" -organization "Example Operator"
```

`-organization` sets the organization name in the deployment's initial certificates.
It does not create a customer or set its Console display name. Create customers later
in the Console. Record the printed names and trust-anchor fingerprint. Protect the
whole generated directory: it contains credentials and private keys. Keep an encrypted
backup of the founding authority material; do not commit it or copy it into an image.

Before carrying the deployment to other control planes, set
`DSSE_ARCHIVE_ACCESS_KEY` and `DSSE_ARCHIVE_SECRET_KEY` in the founding node's
private `deployment.env` when using `static`. Those credentials are carried to CP
nodes only. For `iam`, leave both fields empty and ensure the workload identity is
available inside each CP container. The `iam` mode accepts temporary workload
credentials set as `DSSE_ARCHIVE_AWS_ACCESS_KEY_ID`,
`DSSE_ARCHIVE_AWS_SECRET_ACCESS_KEY`, and `DSSE_ARCHIVE_AWS_SESSION_TOKEN` in the
private `deployment.env`, or a host IAM role whose metadata endpoint is reachable
from the CP container. The CP launcher exports AWS credentials only for `iam`;
Compose does not copy generic `AWS_*` values from the operator's shell. Rotate
temporary credentials before expiry and recreate the CP to reload them. A
web-identity token requires an operator-provided token mount and is not installed
by DSSE. Keep the file at
owner-only permissions and do not put these values in the plan or process
arguments. For an archive-enabled plan, every CP's setup preflight
checks the bucket's reachability, versioning, Object Lock and list permission without
modifying it. The read-only check does not prove Put permission or that host IAM
credentials work inside the CP container: verify a real archive batch and object
retrieval before treating the archive as accepted. It also
does not inspect provider-specific public-access blocks, bucket policies, ACLs, or IAM
policies. Inspect those controls with the storage provider before enrolling tenants;
never issue the bucket credentials or direct object access to a customer administrator.
For a local-only installation, leave every `DSSE_ARCHIVE_*` value empty. The CP starts
without S3 and never deletes aged hot events solely because a retention period elapsed.
This is a deliberate storage mode, not evidence of cold archival or immutable retention.
The Console reports this mode: **Retention (per stream)** and **Legal hold** say they need an
external archive, and the API refuses retention and legal-hold reads and changes until one is
configured.

If S3 becomes unavailable later, the retention worker keeps aged raw events in its
local persistent hot database and retries archival on later sweeps. It deletes only
after successful S3 write (and readback where that retention path requires it).
Monitor free space and backlog;
if the local store fills, ingestion can fail. Restore S3 connectivity or capacity
without deleting the pending journal, hot rows or audit chain state.

Minting a plan prints the names its clients dial, who dials each and the address that
answers for it. They include:

- `admin.<region>.<deployment>`, used by this machine for `-bootstrap-admin` and `-verify`;
- `authority.<region>.<deployment>`, used by the deployment's own machines;
- `console.<region>.<deployment>`, used by the administrator's browser;
- the agent doors in device and connector profiles: `agents.<region>.<deployment>`, or for the
  one-region three-node plan `agents.<node>.<deployment>` for each node;
- the step-up Portal names the user's browser opens during sign-in, for the plans that have them
  (the one-region three-node and multi-edge plans);
- `recovery.<deployment>`, used by a device whose certificate has expired;
- `agents.<deployment>`, which `-verify` resolves to check where the recovery name points;
- `console.<deployment>`, the origin of the links the Console sends (an administrator's
  invitation, the return after sign-in), opened by the administrator's browser;
- `node-a.<deployment>` and each other machine's `reachable` name.

Use the printed list rather than constructing an incomplete DNS zone from these examples.
Each regional name must reach that region's front door. Make the names resolve on the
host itself (the next steps call `admin.<region>.<deployment>`), on the administrator's
computer and on every device. For a pilot with a few devices, hosts entries work. A Windows hosts
file reads at most nine names on one line, so put a longer list on several lines.

On a single-machine plan the containers do not need anything more: minting writes
`DSSE_HOST_ALIAS_1` through `DSSE_HOST_ALIAS_4` in `deployment.env`, pointing the names the
containers use at the plan's address. Plans with more than one machine leave these
empty and use DNS, because a hosts entry inside a container silently overrides DNS.

Check `DSSE_IMAGE` and `DSSE_CONSOLE_IMAGE` in `deployment.env` and resolve any
[container subnet conflicts](building.md#container-network-conflicts) before starting.

## 5. Start the founding region and create an administrator

Follow the next commands in `install-order.txt`. Starting the founding region uses:

```sh
cd "$DSSE_DIR"
docker compose -p dsse --env-file deployment.env up -d
docker compose -p dsse --env-file deployment.env ps -a
```

Some initialization services exit successfully after their work; long-running services
must remain running and become healthy. Inspect failures with:

```sh
docker compose -p dsse --env-file deployment.env logs --tail=100
```

Wait for the control plane to answer over verified TLS. For the unmodified example names:

```sh
curl --fail --show-error --cacert "$DSSE_DIR/deployment-anchor.pem" \
  https://admin.region-a.example.test/healthz
```

Retry while services initialize. If it continues to fail, check DNS, clock, certificates,
and service logs. The installer's printed readiness hint may use `curl -k`; use the
`--cacert` form above so a successful probe also validates the expected deployment.

Then run the generated `-bootstrap-admin` command with your email address:

```sh
(umask 077; set -C; dsse-install -bootstrap-admin -dir "$DSSE_DIR" \
  -control-plane https://admin.region-a.example.test \
  -admin-email admin@example.test \
  -admin-token-file "$DSSE_DIR/authority/operator-api-token" \
  > "$DSSE_DIR/admin-credentials.txt" 2>&1)
```

Replace the example URL and email. Check the command's exit status before proceeding.
Nothing is printed: the output goes only to `admin-credentials.txt`, created readable by its
owner alone and never overwritten (`set -C`), and the named operator API token goes to its own
owner-only file, which `-verify` and `-activate-auth` read with `-admin-token-file` so the token
never appears on a command line. This token, like every API token minted without an explicit
expiry, lasts 90 days. When it has expired or been revoked, `-verify` says so in its line "the
operator's token is accepted"; mint a named API token in the Console (API Tokens & Roles), write it to
an owner-only file, and pass that file with `-admin-token-file`. Certificate renewal does not use this
token (see [pki.md](pki.md#renewal-of-node-and-service-certificates)). The credentials file contains the generated password, **TOTP
second-factor secret** and recovery codes. Read it on this host, store the values securely and
initialize an authenticator with the second-factor secret. Never paste this file into an issue or
attach it to diagnostics.

Run the printed recreation step for the control plane:

```sh
docker compose -p dsse --env-file deployment.env up -d --no-deps --force-recreate \
  dsse-control-plane-a
```

This closes the running break-glass session. The Edges are not recreated: they present the
fleet's credential, `FLEET_SECRET`, which the installer generated with the other secrets and
which bootstrap does not change. Wait for the control plane to become ready again before
joining regions or verifying.

## 6. Join the other two regions

Skip this section for the single-machine plan. Execute the remaining per-machine steps
from `install-order.txt` in order. The installer prints the exact membership commands.

1. On the founding node, add the next state member as a learner and generate its archive
   with `-plan ... -carry <machine>.tar.gz -machine <machine>`.
2. Copy that archive to the named host. Adapt the printed `scp` destination to your SSH
   user and key. Every image its Compose file names must be available there (pulled
   from the registry or loaded).
3. On that host, extract into the printed directory with `tar xzpf` and start its generated
   Compose project. The `p` preserves the archive's file permissions under a private
   `umask`: public HAProxy configuration and the store CA must remain readable to their
   non-owner container processes; private keys remain private.
4. Once the learner has caught up, run the printed promotion command on the founding node.
   A refusal because it is still catching up means wait and retry that promotion.
5. Repeat for the third region. Confirm three voting members in three failure domains.

**Do not run a fresh mint on the other nodes and do not use `-force`.** They must share
the founding deployment's trust. `-carry` excludes `authority/`; certificate-issuing
operations remain on the founding machine. The archive still contains runtime private
keys and fleet credentials: transfer it securely and remove transit copies after extraction.
Two voting members cannot tolerate the loss of either member; finish the third region.

## 7. Verify the whole fleet

Run the final `dsse-install -verify` command printed by `-order`. It reads the **named API
token** from bootstrap with `-admin-token-file`, so the token is never on a command line. Keep all entries in `-edge`, `-edge-admin`, and
`-control-plane-peers`; a check through one load-balanced name cannot observe every node.
Keep `-console` too: it sends a deliberately wrong sign-in through the Console and fails
unless the control plane refuses it, which is how a Console that cannot reach the
control plane is found before an administrator tries to sign in.

`NAME@ADDRESS` in these arguments preserves the TLS name while selecting the dial address.
It does not configure DNS for device-style checks. Run verification where all generated
names resolve normally.

Success requires **zero failed checks** and review of every **could not be answered** or
`n/a` result. Check counts vary with the installed resources. A fresh deployment has no
customer organization, so device enrolment cannot yet be proved. A single-machine plan
also reports its lack of redundancy as the selected shape; that is not a failover test.
For IPv4-only mode, record the verifier's IPv6-only flow as an expected limitation,
not a successful IPv6 test. For dual-stack mode, that flow and every Edge's measured
IPv6 egress must succeed before enrolling devices.

After these infrastructure checks, follow [First use](after-verify.md). Installation is
complete only after a customer endpoint has enrolled, passed its verifier, and exercised
both allowed and denied traffic. Keep default-TTL rotation and outage testing separate
from this startup check.

## Certificates

`deployment-anchor.pem` authenticates the deployment's TLS services. Compare its SHA-256
fingerprint with the securely obtained minting record **before trusting it**:

```sh
openssl x509 -in deployment-anchor.pem -noout -fingerprint -sha256
```

On the administrator's computer, import that verified certificate into the trust store
used by the browser. Examples (administrator privileges required):

```sh
# macOS
sudo security add-trusted-cert -d -r trustRoot -p ssl \
  -k /Library/Keychains/System.keychain deployment-anchor.pem

# Debian/Ubuntu
sudo cp deployment-anchor.pem /usr/local/share/ca-certificates/dsse-deployment.crt
sudo update-ca-certificates
```

```powershell
# Windows: first compare the SHA-256 fingerprint using the command above.
Import-Certificate -FilePath deployment-anchor.pem -CertStoreLocation Cert:\LocalMachine\Root
```

Every Mac and every Windows device that runs the agent needs this root as well: on a Mac in
its System keychain, see [Trust the deployment root (macOS)](macos-agent.md#trust-the-deployment-root);
on Windows in `LocalMachine\Root`, see
[Trust the deployment root (Windows)](windows-agent.md#trust-the-deployment-root).

A Windows certificate object's `Thumbprint` is not the SHA-256 fingerprint used above.
Tools with their own CA bundle may need `--cacert deployment-anchor.pem` even when the
browser trusts it. Never infer trust from an issuer name alone.

The customer organization's transport, device identity, and interception authorities
are configured separately under [Organizations](organizations.md). Do not distribute
private CA keys to endpoints.

### Publishing revocation lists

A client that requires an online revocation answer — `curl.exe` and Git for Windows with
Schannel, .NET with revocation checking — refuses a certificate that names nowhere to ask.
Every plan therefore says, **before the deployment is created**, where its revocation lists
are published, or that it publishes none; the addresses are written into the certificates and
cannot be added later. The published plans publish them at `http://crl.<deployment>`:

```json
"deployment_crl_origins": ["http://crl.dsse.example.com"],
"deployment_crl_http_listen": "0.0.0.0:80"
```

- `deployment_crl_origins`: one to eight plain-HTTP origins, each a name devices and the
  Edges can resolve and reach on port 80. No path, no credentials.
- `deployment_crl_http_listen`: optional. When set, the founding machine accepts HTTP on
  that address itself and hands it to the publisher, and `-print-names` points each origin's
  name at the founding machine. Leave it out when a load balancer or another front end routes
  the origins to the publisher on `127.0.0.1:18081`; then point the names there yourself.
- `"deployment_crl_not_published": true` instead of the two above makes the deployment
  without revocation lists. Its certificates name nowhere to ask, and the clients above refuse
  them. `-verify` says so on its line "the deployment's certificates name a revocation list";
  on a deployment whose certificates name nowhere and whose plan did not say this, that line
  fails.

`dsse-install -up` then adds one step, "publish this deployment's revocation lists". It
needs `sudo`: it installs the publisher program from the release's service image, a timer
that re-signs the lists every hour (each list is valid for 24 hours), and the publisher,
which holds no key and answers only the exact list paths for the declared host names.
The step runs before any service starts, and the start check fetches every published list.

This covers the deployment's own certificates and the certificates an Edge issues for
inspected sites, under the deployment's shared inspection authority and under an
inspection root made for an organization from its Certificates page ("Let this deployment
make one"). An organization that brings its own inspection PKI publishes its own lists.

An inspection root made for an organization keeps no key. When it is made it signs one
revocation list — empty, valid for as long as the issuing certificate beneath it, two
years — and nothing can sign for it again. To withdraw that issuing certificate, replace
the organization's inspection root. The lists of the issuing authority and of each Edge
are re-signed every few minutes and served from the same origins.

Walked on one machine from an empty directory: seven steps; the lists fetched from outside
with HTTP 200, any other path or host name refused; and on an enrolled Windows device,
with an inspection root made from the Certificates page, the installation check's strict
online-revocation validation and `curl.exe` with Schannel both reached an inspected site.
Further signing hosts for the deployment's own lists are described in
[deployment-crl-replica.md](deployment-crl-replica.md).

## Break-glass, and closing it

Before bootstrap, generated scripts arm the initial owner credential while
`runtime/admin-bootstrapped` is absent. Bootstrap creates the named administrator and writes
that marker. Recreating the control plane makes the running process load the new state.

Replacing the fleet's credential is a separate operation, described in
[operations.md](operations.md): `dsse-install -new-fleet-secret`, a carry to every machine,
a restart of the control planes and then the Edges, and `-verify`.

For lost administrator credentials, the recovery path requires access to the founding
control plane's deployment directory: move the marker aside, restart the control plane,
and run `-bootstrap-admin` to obtain replacement credentials. Then recreate the affected
services and verify again. This is an owner-level recovery operation; protect write access
to the deployment directory accordingly. Do not use re-minting as account recovery.

## Network access

The regional front door routes TLS by SNI on TCP 443 and passes client certificates
through to the Edge. Use the generated hostnames, not bare IP URLs.

| Connection | Access required |
|---|---|
| Endpoint/connector to regional front door | TCP 443 from any address — endpoints and connectors use dynamic addresses, so do not restrict this by source address |
| Endpoint, Edge and any other client that checks revocation to each host in `deployment_crl_origins`, if the plan publishes revocation lists | TCP 80 from any address, plain HTTP. In the published plans this is the first machine; it answers only the exact list paths. See [Publishing revocation lists](#publishing-revocation-lists) |
| Administrator to Console and admin names | TCP 443 on the same front door, from any address. Do not restrict it by source address: administrators, endpoints and connectors all arrive from changing addresses and share this port. The Console is protected by sign-in (password and a second factor, with sign-in rate limits); the admin names require the operator's credentials |
| Nodes to other regional doors | TCP 443 for authority and mesh paths |
| Multi-region plans: each region's front door to the other regions' control planes | Direct admin/data ports 19543 / 19545 on each control-plane machine's address (`reachable_address`), restricted to the other control-plane machines. The other regions' doors on 443 are a fallback used only while no direct listener answers |
| Peer nodes to published Edge ports | Generated agent/admin ports (defaults 8443 / 19443), restricted to deployment peers and verification hosts |
| `one-region-three-nodes` peer doorways to each Node's CP | Direct admin/data ports 19543 / 19545 on the Node address, restricted to the three Node addresses |
| `one-region-three-nodes` peer doorways to each Node's Console | Direct TLS port 19544 on the Node address, restricted to the three Node addresses; `/ready` accepts only the Console colocated with the CP leader |
| State-bearing nodes to one another | Generated etcd client/peer and database ports, restricted to deployment peers |
| Control planes to operator-managed S3, if configured | TLS to the archive endpoint declared in the plan; no S3 egress requirement for local-only storage |

Because 443 is open to every address, a node answers anybody only whether it takes traffic.
`GET /healthz` returns the status code and `{"status":"..."}` to every caller, which is what the
front door's health checks and the device agents read. The rest of that document (build, machine,
region, control channel, database replicas, counters) and `GET /metrics` are returned only to a
caller presenting an administrator credential of the operator organization. That credential can be
a session or a named API token. `-verify` presents the installation's read-only token, or the
fleet token in `deployment.env`. Give a metrics scraper its own named API token with
`admin.state.read` and send it as a bearer token. Without one, `/metrics` answers 401.

In a plan with more than one region, each region's front door reaches the other regions'
control planes at those control planes' own listeners on 19543 (admin) and 19545 (data), so
a stopped front door does not hide a control plane that is still leading. A control plane is
used for writes only while its admin listener says it leads and its data listener answers.

The other regions' doors on 443 are a separate fallback, taken only while no direct listener
answers, for example while machines are being re-rendered one at a time. Each door in the
fallback is asked about its own region's control plane only (by that node's name), so it is
used only while its own region leads, and re-rendered doors do not pass requests between
themselves. Doors not yet re-rendered behave as before and may hand a request to another
region's door before it reaches the leader; re-render every machine to finish.

`-verify` reports "the other control planes answer at their own listeners" and "the other
control planes' data listeners answer", and fails when a direct listener does not answer.
Open both ports between the control-plane machines rather than relying on the fallback.

Typical state ports between peers include 12379/12390 (etcd), 15433 (PostgreSQL member),
18008 (Patroni), 19234 (the log store's Keeper) and 19010 (log store replication). The
local database port 15432 binds to loopback and is not a peer port. On a deployment with
one machine that holds state, 19234 and 19010 bind to loopback.
Patroni's port is served over TLS with the database's certificate. It tells whoever reaches it
which member is the primary, and takes a change (a restart, a switchover, a new configuration)
only with the credential in `deployment.env` (`PATRONI_API_PASSWORD`); `-verify` checks both on
each machine that holds the database.
An Edge is one of the machines these rules let through, and it connects outward for every steered device. It
does not carry a device's connection to an address of the deployment's own machines on any port but 443 and 80,
whether those addresses are private or public; `-upgrade` gives an Edge installed by an earlier release the
addresses from the plan, and each Edge's log says at start how many it was told (`deployment_node_addresses`).
The generated `deployment.env` and Compose file are authoritative; inspect
them for every host rather than opening a range to the Internet. Direct Edge ports are
published for peer communication and verification; an unadvertised port still needs a firewall.
For `one-region-three-nodes`, the generated Edge admin/health port is TCP 9443 by default.
The generated Edge agent/portal port is TCP 8443. Both bind to the Node address and must be
allowed only between the three Node addresses; leaving either closed prevents peer doorway
traffic or health checks. Each doorway routes all three Node-specific portal names to their
owning Edge, so the names can share the Region's one public IP.
The profile also publishes each Node's CP admin/data listeners on its plan address only.
Both peer leader probes and forwarded admin/authority traffic use those listeners directly;
opening a peer doorway on 443 as the CP backend can produce false leader health and routing loops.

The Console is served only beside the control-plane leader, and it reaches sign-in, the control
plane and the Edge through the names it was generated with (`admin.<host>`,
`<node>.admin.<host>`), which resolve to the door on its own machine. When that door is stopped
while the browser still arrives through another one, the Console opens new connections through the
other doors instead: `DSSE_CONSOLE_DOOR_FALLBACKS` in `deployment.env` lists them. Only where it
connects changes; the TLS name, the Host and the certificate it checks stay those of the name.

What this keeps working depends on the profile:

- `one-region-three-nodes` lists the other Nodes on 443. Every door in the region routes every name
  the Console uses, so sign-in, the control plane and the Edge's own screens all continue.
- `three-regions-multi-edge` lists the other regions' control-plane machines on 443. Their doors
  route `admin.<deployment>` to the leader, so sign-in and everything the control plane answers
  continue. They do not route this region's per-node Edge names: those requests reach another
  region's data plane, which refuses `/admin/*` (404), so screens that ask one of this region's
  Edges directly are unavailable until this region's door is back.

The Edge and the control plane on the same machine reach the control plane's names
(`admin.<region>.<host>`, `authority.<region>.<host>`) through the same door, and do the same
thing: `DSSE_EDGE_LOCAL_DOORS` names the door those names resolve to on this machine, and
`DSSE_EDGE_DOOR_FALLBACKS` the others. Only a connection to that door can go elsewhere; an identity
provider, a connector or an Internet destination that does not answer fails as itself. Without it, an
Edge beside a stopped door cannot check an administrator's session, pull configuration or
revocations, or ship audit until the door is back, and a screen that asks it directly waits and is
refused (401). In `three-regions-multi-edge` every region's door routes every region's
control-plane names (`admin.<region>.<deployment>`, `authority.<region>.<deployment>`) to the
control plane, so an Edge whose region's door is stopped keeps reaching it through another region's
door. (The per-node Edge names described above are different: those stay with their own region's door.)

The door on the machine is tried first, with a one-second limit; after it refuses, new
connections try the other doors first for 15 seconds, then this machine's door again. A connection
already open (the Console's session checks reuse theirs) is not moved. Re-render the machine
(`dsse-install -plan … -dir … -machine …`) to add the settings to a deployment generated before they
existed.

## Secrets and the process command line

Every local user can read a process's command line through `ps` or
`/proc/<pid>/cmdline`. The control-plane, Edge and archive-publisher launch
scripts that `dsse-install` generates therefore pass secrets through environment
variables and name them with `-secret-env`, for example
`-secret-env=admin-token=ADMIN_TOKEN,postgres-dsn=DSSE_POSTGRES_DSN`.
`dsse-edge` reads each variable into its flag and then removes the variable from
its own environment, so child processes do not inherit it.

`-secret-env` accepts only these flags: `-admin-token`,
`-audit-ingest-receiver-token`, `-audit-ingest-token`, `-connector-secret`,
`-hot-store-clickhouse-password`, `-postgres-dsn`,
`-steer-exclusion-source-token`, `-step-up-binding-secret` and
`-workload-attestation-secret`. The process refuses to start when a listed
variable is not set, when the same flag is also given on the command line, or
when an entry names any other flag. Its error messages name flags and variables,
never values. Use the same form if you start `dsse-edge` yourself.

A generated launch script passes `-secret-env` only when `dsse-edge -help` lists
it. A binary that predates the option receives the secrets as command-line
arguments, as before.

## State, stopping, and restarting

The control plane owns Postgres and ClickHouse and, when an archive is configured, writes
cold audit segments to an operator-managed S3-compatible bucket. Edges retain local audit spools and ship records
to the control plane. Include the local stores and external bucket in backup and
capacity planning. If S3 is unavailable, aged hot rows stay in persistent local
storage until archival succeeds; plan disk headroom for that interval.

In a shared PostgreSQL deployment, east-west and policy-candidate observation
reports are committed with their receipt in the control-plane store. Receipts retain the most recent 4,096 sequence positions
per shipping identity, reporter process and stream, across all of that reporter's
tenants. Reports may arrive out of order within that window; duplicates there do
not add counts again. This is a sequence budget, not a duration or a delivery
guarantee derived from the sender queue size.

A report at or below the persisted retired prefix receives HTTP 422, whether it
was previously applied or never arrived. It is neither acknowledged as applied nor
counted again. The observation shipper appends refused bytes to its `.refused` spool once other
records demonstrate successful delivery, and reports the refusal in logs/health.
That refused file is append-only and is not bounded by the CP receipt window;
include it in disk and retention management. Spool writes are best effort, so keep
the original local JSONL available when investigating delivery failures.
Investigate the original local JSONL and CP counts before reconciling a very late
report; changing its reporter or sequence can double counts. A channel-wide outage
continues retrying until delivery can make progress. Queue overflow and hook drops
still require attention to the local JSONL and delivery health.

Rows carrying observation receipts now use `eastwest_observations.v4` and
`policy_candidates.v4`. New readers accept the original tenant-map shape and v2/v3
receipts; the next accepted report bounds that reporter's retained gaps. Older
readers reject v4: upgrade all CP readers/writers together before allowing writes,
and restore a compatible backup if rolling back. Do not rename the row version to
force an older reader to accept it. Inactive reporters still expire after 30 days
when another report triggers pruning; this is not indefinite deduplication or a
bound on the total number of reporter identities.

A backup is not proved until it can be restored with its matching authority material.

Audit ingestion authenticates each Edge with the operator-issued client certificate
(`edge-identity.crt`, verified against `management-ca.crt`) and authorizes tenant
records and device enrolment reports through `audit-ingest-authority.json`. The
generated fleet identity is mapped to `"*"`, so a new tenant does not require a
new mapping. If you replace it with per-Edge identities, explicitly include every
tenant that each Edge serves; verify delivery and receipt for a newly added tenant,
not only the operator tenant. An Edge can enforce traffic while its audit records
are refused by the control plane. Enrolment reports remain in the Edge outbox
during storage failures or a leader change. Authorization failures require fixing
the identity mapping before delivery resumes.

Connector-driven people-directory imports use the same Edge machine certificate
over the control-plane data channel (`/directory-import-report`), without an
administrator bearer. On the active control plane, register the connector for the
exact tenant and assign each enabled directory source to it with source-policy
`metadata.connector_id`. The control plane checks the operator-issued Edge
certificate, Edge-to-tenant mapping, connector registration and source assignment
before committing an import. An Edge following a control plane rejects imports
when its machine report channel is not configured. A temporarily unavailable
control plane leaves accepted imports in the Edge's durable report outbox for
retry. With a custom Edge identity or authority map, configure
`-audit-ingest-client-ca` and `-audit-ingest-authority` on every control plane and
restart those processes to load a changed map before accepting imports.

From the generated directory, stop a single-machine deployment without removing its volumes:

```sh
docker compose -p dsse --env-file deployment.env stop
# Start it again:
docker compose -p dsse --env-file deployment.env up -d
```

Joining regions use the project name printed for them (for example `dsse-region-b`).
For a three-region deployment, restart one region at a time and restore quorum/health
before proceeding. Do not use `down -v` to restart: it removes persistent volumes.

To retire a device, block or remove it in the Console, then uninstall its agent following
the platform guide. Removing a package does not revoke the enrolled identity.

An unreported enrolment may lose admission on a later configuration refresh;
check the Edge report outbox and the control-plane receipt after upgrading.
