# Operations

Use this guide after [deployment verification and first use](after-verify.md). It describes
routine operation of a preview deployment; it does not establish availability targets,
production sizing, or a tested disaster-recovery procedure for your environment.

For CA structure, key custody, automatic certificate renewal, and the lifecycles
that still need operator action, see [PKI structure and lifecycle](pki.md).

## Keep a deployment record

Keep a private record of the source revision, image references or digests, agent versions,
topology, generated plan, node names, deployment directories, and Compose project names.
Record who holds the founding authority material and how to recover it. Store credentials
separately from ordinary maintenance notes. The generated directory, carry archives,
bootstrap output, and enrolment files contain sensitive material.

Use the selected revision's `dsse-install -plan ... -order` output as the topology's
command reference. Founding and joining regions may use different Compose project names.
Do not copy the founding node's `-p dsse` into commands for a joining region without checking.

## Routine checks

For the founding node, replace the directory with the actual generated directory:

```sh
export DSSE_DIR=/opt/dsse/region-a
cd "$DSSE_DIR"
docker compose -p dsse --env-file deployment.env ps -a
docker compose -p dsse --env-file deployment.env logs --tail=100
df -h "$DSSE_DIR"
```

`df` measures the filesystem containing that directory. Check the filesystems actually
holding database volumes and audit spools too. Successful initialization jobs may have
exited; long-running services should remain healthy. Logs can contain deployment metadata;
review and redact them before sharing.

| Check | Evidence to inspect |
|---|---|
| Fleet state | Full topology-specific `dsse-install -verify` output, including each control plane and Edge |
| Configuration delivery | Each Edge has applied the control plane's configuration; compare epoch and generation together |
| Customer operation | Recent device report, allowed and denied test flows, correct customer in the Console |
| Audit delivery | Test decisions appear for the same customer and time window; look for ingestion refusals and spool growth |
| Certificates | Current validity and renewal state of deployment, transport, device, and inspection certificates |
| Storage | Free space and growth of Postgres, ClickHouse, and Edge audit spools. Without S3, hot-event history remains local and disk/backups must accommodate it. With external S3, the operator-only `GET /admin/archive-health` and Console retention view show the latest bucket probe/Put/Get failure class, rows due for archival, outbox delivery backlog, and last successful webhook delivery. Confirm the real outage, replay and webhook path before accepting an S3 deployment |
| Connectors | Run the connector verifier on its host; check every configured regional endpoint |
| Endpoint software | Actual running version, local verifier results, and rollout status |

An S3 deployment plan requires `archive.webhook_url`, an HTTPS receiver without
credentials or a query string. The installer generates the CP's PostgreSQL
domain-event outbox flag and a deployment-scoped webhook publisher service.
`DSSE_ARCHIVE_WEBHOOK_SIGNING_SECRET` is generated in private `deployment.env`;
configure the receiver with the same secret and verify one signed delivery.
The public plan contains only the receiver URL. Never copy the secret to an
Edge-only host or the public repository.
The health event stream is `cold_archive_health_events`. Its payload contains a
failure class and backlog counts, never a bucket name, endpoint or credential.
The `-retention-poll` setting controls the S3 probe as well as retention; its
default is one hour. An outage that starts just after a probe may therefore
take almost one hour to appear in the health state or webhook. Operators can
shorten that interval for faster detection. `-cold-archive-alert-after`
defaults to two hours for an overdue-backlog alert; this is separate from the
first S3 failure notification.
Outage/recovery transitions are durable in shared CP state until the outbox
accepts them. The Console shows pending/dead outbox deliveries and the last
successful webhook; no successful delivery means the path is unverified.
The real S3 fail/recover path still requires release acceptance.

Manual hot-log deletion is available on a CP with shared PostgreSQL job state
and a PostgreSQL hot store in that same database, or a ClickHouse hot store
with an insertion timestamp. It does not support a JSONL-only hot
store. `POST /admin/manual-hot-log-delete/preview` requires
`admin.retention.write` and an explicit `tenant_id`, `stream`, and UTC `before`
timestamp. A customer administrator can name only their effective tenant;
an operator must first select the target organization. PostgreSQL preview
freezes physical row receipts; ClickHouse preview freezes an insertion-time
predicate. Both select by event time (`occurred_at` in PostgreSQL, `ts` in
ClickHouse) and return a count and confirmation digest. If any
previewed row disappears before first confirmation, the job becomes stale and
requires a new preview. The
Console shows that deleting unarchived hot rows loses them permanently while
existing S3 objects, including Object Lock, remain unchanged. Confirm with
`POST /admin/manual-hot-log-delete/{job_id}/confirm` and the returned digest;
then poll `GET /admin/manual-hot-log-delete/{job_id}`. A queued response is not
completion. `GET /admin/manual-hot-log-delete` lists recent jobs for the
current tenant; an operator can use `/admin/manual-hot-log-delete/all` for
deployment history. The shared job ledger records requester, scope, cutoff, count,
progress and failure without storing it among the erasable hot rows. A legal
hold blocks preview and the start of each destructive operation. Confirmation
is refused if its audit request cannot be written. After a CP interruption the
new leader resumes PostgreSQL receipts or identifies the already-submitted
ClickHouse mutation; retry a failed job only after fixing its reported
condition. A definite ClickHouse rejection is marked failed and can be
reconfirmed after repair. Each ALTER carries the durable job ID as its
`query_id`. After an ambiguous response, the worker checks that query in
`system.processes` before consulting `system.mutations` on the same single-node
MergeTree authority. A query can still be waiting before mutation registration;
an unavailable observation is not evidence that it stopped. If no mutation has
ever been observed, absence from both tables (or a currently empty target)
leaves the job running for investigation. It is never automatically resubmitted.
A previously observed mutation that disappears with remaining rows becomes
failed after its issuing query is no longer running; an active mutation remains
running. This procedure does not establish distributed ClickHouse acceptance.
An operator can request cancellation of a stalled running ClickHouse job with
`POST /admin/manual-hot-log-delete/{job_id}/cancel`, supplying
`{"confirm":true,"reason":"..."}`. The request is audited before `KILL MUTATION`
is sent. Cancellation does not roll back rows already removed; keep the legal
hold fence until the worker reconciles ClickHouse and the job becomes terminal.
If the mutation has not been observed, cancellation reports that acceptance is
unconfirmed instead of claiming success: `KILL MUTATION` cannot cancel an ALTER
that has not registered a mutation. The unresolved job and its hold fence remain.
See [ClickHouse's KILL MUTATION reference](https://clickhouse.com/docs/reference/statements/kill#kill-mutation)
for the cancellation and partial-change semantics.
Other tenants' queued jobs continue while one mutation is stalled. A newly
requested legal hold is rejected while a ClickHouse mutation
is unresolved: deletion already submitted to ClickHouse cannot be promised away.
Wait for the job to reach a terminal state, then place the hold and verify the
remaining rows. An uncertain submission remains active for investigation and is
never automatically submitted again. ClickHouse previews count rows rather than copying receipts. One
asynchronous predicate mutation deletes rows inserted before the preview time,
and `completed` means a follow-up count for that same tenant, stream, cutoff,
and insertion-time predicate is zero. Later arrivals with older event times
remain outside the job. Physical disk reclamation can lag. The
`confirmed_absent_count` is the original preview count confirmed absent,
including rows removed by concurrent normal retention; it is not a count
attributable solely to the manual mutation.

Choose check frequency from the deployment's risk and workload. During an endurance run, record
start/end times, interruptions, workload, and certificate renewal events. Do not silently
restart the system and count the interval as uninterrupted operation.

The full fleet verifier includes active probes and can exercise enrolment using its
administrative credential. Treat it as a planned verification action and record it in
the test timeline; it is not a passive monitoring command.

## Upgrading persisted user risk

Before upgrading a deployment that uses manual user risk, read
[User risk state upgrades](user-risk-state-upgrade.md). User marks now include a tenant
and a distinct entity type. The state format and the fast risk feed both change;
all control planes and enforcing Edges must use the compatible revision.

## Change a policy or organization setting

1. Confirm the Console's organization context and the administrator's delegation.
2. Record the current setting and the intended allowed/denied result using synthetic data.
3. Save on the control plane. Allow its configuration synchronization cycle to reach the Edges.
4. Check the intended path through each relevant region and confirm the decision in audit records.
5. If the result differs, use [Troubleshooting](troubleshooting.md) before widening access.

A successful save proves persistence at the control plane; it does not prove fleet-wide
enforcement. Generation numbers from different epochs are not directly comparable.
Narrow the initial broad Internet Access rule and explicitly review Connector OBSERVE
mode. Configure and attach a DLP policy if upload inspection is required.

## Restarts and upgrades

For a single-machine deployment, the generated Compose project can be stopped without deleting volumes:

```sh
cd "$DSSE_DIR"
docker compose -p dsse --env-file deployment.env stop
docker compose -p dsse --env-file deployment.env up -d
```

This interrupts that machine's services. On a three-region deployment, maintain quorum:
operate on one region at a time and restore its health before proceeding. Follow the
actual project name on each host. `down -v` deletes volumes and is not a restart procedure.

### Moving a machine to another release

`dsse-install -upgrade` moves the machine it runs on to the release whose installer and
manifest you downloaded. Run it with that release's installer:

```sh
dsse-install -upgrade -dir "$DSSE_DIR" -release-manifest release-manifest.json
```

It does four things, in order:

| Step | What it does |
|---|---|
| 1 | Writes the release's image references into `deployment.env`, records them in the stored plan, and regenerates the files the installer derives (the Compose file, launch scripts, front-door configuration). It prints the files it changed |
| 2 | Fetches the release's images. Nothing that is running is touched yet; if the fetch fails, the previous files are put back |
| 3 | Replaces this machine's services and waits until they run. Devices and connectors attached to this machine are disconnected while this happens and reconnect by themselves |
| 4 | On a one-machine deployment, runs the deployment check (`-verify`). On a deployment of several machines it prints the check to run after the last machine |

A machine installed by a release before 0.5.0 cannot be moved this way. From 0.5.0 the
deployment keeps its registrations in a different form, and no step carries the earlier
form over. On such a machine the command says so and changes nothing; install the release
on new machines with `-up` and register again. A deployment made from 0.5.0 onward records
`DSSE_DEPLOYMENT_FORM` in `deployment.env` when it is made, and every carry — with a plan or
without — keeps the value as it is; that is what the command reads. A form it does not know is
refused in the same way.

Authorities, certificates, secrets and stored data are not changed. The files the command
replaced are kept in `$DSSE_DIR/upgrade-kept/<time>-from-<previous revision>/`; that
directory is private because the kept `deployment.env` holds secrets.

If the command stops after step 1 — step 3 or 4 failed, or the command was interrupted —
correct the cause and run the same command again. While an upgrade is unfinished the
machine holds `$DSSE_DIR/upgrade-unfinished.json`; a second run reads it, runs the
remaining steps, and removes it when the last one passes. The command says a machine
already runs the release, and changes and restarts nothing, only when the files are the
release's, no upgrade is recorded as unfinished, and the machine's services are all
running.

What is interrupted while step 3 runs:

- A one-machine deployment stops entirely until its services are back. In our lab that
  took under a minute for 300 connected devices.
- On a deployment of several regions, devices attached to the region being upgraded
  reconnect within about half a minute; devices attached to other regions stay connected.
- Connectors attached to the region being upgraded move to another region. New
  connections from the other regions to the private applications behind them fail
  until those regions learn where the connectors moved — about 20 seconds in our lab
  — and then succeed. An Edge still running a release older than this one refuses that
  traffic until its next configuration poll instead, about half a minute.
- That holds between Edges of this release. A new connection is refused when the Edge it
  would be relayed to runs an earlier release; see "While the machines of a deployment run
  different releases" below for which connections that is and the order that keeps it
  short.

On a deployment of several machines, run the same command on each machine, one machine at
a time, and let each machine's services come back before starting the next. Each machine
needs the installer and the manifest. Finish with the `-verify` command the founding
machine prints.

To return a machine to the previous release, copy the kept files back over the ones in
`$DSSE_DIR` and start the services again with the project name the command printed:

```sh
cd "$DSSE_DIR"
cp -p upgrade-kept/<time>-from-<previous revision>/* .
docker compose -p <project> --env-file deployment.env up -d
```

The command prints these lines with the paths filled in when it finishes.

Returning to older images does not undo a change a newer release made to stored data,
except for the move to PostgreSQL 19 described next.

#### The move from PostgreSQL 18 to 19

0.6.0 runs PostgreSQL 19, and an earlier release PostgreSQL 18. Upgrading the first machine
moves the deployment's data; there is no separate command. In step 3 the command:

1. brings the database's primary to this machine, when another machine holds it;
2. closes the PostgreSQL 18 database to the control planes, and writes its data out;
3. starts PostgreSQL 19 on a volume of its own (`<project>_pg19-a`) and writes the data into it;
4. compares the number of rows of every table, and only then opens the new database.

While it does this, the Console accepts no changes. If anything fails before step 4 ends,
the command starts the PostgreSQL 18 database again and puts the previous files back; correct
the cause and run the same command again. If the machine loses power in the middle, run the
same command again when it is back.

Each machine upgraded after the first copies the data from the PostgreSQL 19 primary. Until
the second machine is upgraded, the database has one copy, so upgrade the machines one after
another without a long pause.

The machine needs free disk space for a second copy of the database. The Compose file must
be the one the installer generated: if yours was edited by hand, the command stops before it
changes anything. Move the edits to `docker-compose.override.yml` first.

The PostgreSQL 18 data stays in the volume `<project>_pg-a`. The commands printed for
returning to the previous release open it again. **Changes made after the move are not in
it.** On a deployment of several machines, all upgraded machines go back together, and each
prints its commands in two steps: run the first step on every upgraded machine, and then the
second on each. The second waits, and names the machine, while one of them still runs
PostgreSQL 19. A machine that was off at the time runs the first step when it is back.

When you no longer need to go back, remove the old volume on each machine:

```sh
docker volume rm <project>_pg-a
```

The rest of this section applies to upgrades between 0.4 releases; the installer of 0.5.0
and later refuses a machine a 0.4 release installed, as described above.

An upgrade from 0.4.3 or earlier makes this machine's log store a member of the
deployment's replicated log store ([Redundancy and failure](redundancy.md)). The earlier
release's own files run the log store without its Keeper, and the replicated tables then
refuse every new record. So the kept files of such an upgrade include
`docker-compose.override.yml`, which keeps the log store server's Keeper settings and the
Keeper service, with this machine's values written in; `docker compose` reads it by its
name, and the commands above stay the same. The next `-upgrade` removes it.

When the machine already has a `docker-compose.override.yml` of its own, the command leaves
that file as it is and writes `log-store.override.yml` beside the kept files instead. Compose
reads that file only when it is named, so go back with all three files named:

```sh
cd "$DSSE_DIR"
cp -p upgrade-kept/<time>-from-<previous revision>/* .
docker compose -p <project> --env-file deployment.env \
  -f docker-compose.yml -f docker-compose.override.yml -f log-store.override.yml up -d
```

While the earlier release runs on that machine, name the same three files in every
`docker compose` command there, or add both the services and the volumes of
`log-store.override.yml` to your own override. The next `-upgrade` removes
`log-store.override.yml`. The command prints these lines with the paths filled in, also when it
finishes an upgrade that an earlier run left unfinished.

`-up` installs a deployment and does not upgrade one: run over a directory that already
holds a deployment, it stops and names this command.

**While the machines of a deployment run different releases.** An Edge of this release
carries a flow that another Edge relays to it only through a
connector it holds, of the Site the flow was decided for, and says so in its answer; an
Edge that relays a flow keeps the connection only when it receives that answer. An Edge of an earlier release does not
give it. While the machines of a deployment run different releases, a new connection to a
private application is therefore refused when the device's Edge runs this release and the
only Edge holding the application's connector runs an earlier one. Connections through a
connector attached to the device's own Edge, and connections whose relaying Edge still
runs the earlier release, are not affected. To keep that time short, upgrade first the
Regions whose Edges connectors attach to, and then the others.

The device ledger names the version of its form, and a release that adds to the form names
a later one. A machine of an earlier release that reads a ledger a later release wrote —
the shared database its control plane reads, or the ledger file of an Edge that a later
release wrote — reads it, leaving out what it does not know, and changes nothing in it, so
that nothing the later release recorded is lost by it. While it does:

- device and device-group changes made through such a control plane — registering,
  enabling and disabling, removing, permitting re-enrolment, device groups — are refused
  with 503, and succeed when made through a control plane of the later release;
- deleting an organization through such a control plane reports that its devices'
  retirement could not be saved (`enrolled_identities_error`), as when the database cannot
  be written;
- such an Edge refuses device enrolments before the device's enrolment token is used, so
  the device can enrol with the same token at an Edge of the later release, and follows the
  control plane's configuration without saving it;
- devices are admitted and refused as before.

Each such machine says so once in its log, in a line beginning
`enrolled_inventory: the store holds what a later release wrote`. Administration goes to
the control plane that leads, so upgrade that machine's Region in the same window as the
others. An Edge whose ledger file is its own, written by its own release, reads nothing a
later release wrote: it goes on enrolling devices and saving the control plane's
configuration to its file, and what a later release adds to a device is not applied by it
until it runs that release. A machine returned to an earlier release with the kept files
reads what the later release wrote, and stays in the state above until it runs the later
release again. A ledger file a later release wrote is not carried into a shared database by
a control plane of an earlier release.

Each registration of a device name has a name of its own ([How the enrolled devices are kept](#how-the-enrolled-devices-are-kept)).
The one-time claim an Edge takes on a name before it issues a certificate is held on the
control plane's record of the name, and written with it: it is taken only for the
registration that stands, while the device is enabled, and under the permission to enrol
in force; it goes with the record when the device is removed or its organization deleted.
A name the control plane has not registered is registered by the claim, and the Edge keeps
the registration it is given. A device seeded without a registration is given one when an
administrator permits it to enrol again. The report of an enrolment says the registration
and the permission it was made under, and is recorded on those and no other. So a name
registered again — after it was removed, or after its organization was deleted and created
again — is claimed and enrolled as new, and a claim or report of a registration or
permission that is no longer in force, sent late by an Edge that was away, is refused; a
report that does not say what it was made under is recorded only for a name the control plane
holds without a registration. A report of a name it does not hold at all registers nothing.

The claim, its release, the claims an Edge offers as it starts, and the spend of an
enrolment token are the fleet's, and so are the whole deployment's configuration and its
releases. They are answered for the fleet's credential and for nothing an administrator holds,
the operator's own sessions and tokens included; a person acts on an organization through the
routes that ask which organization and whether they are delegated to it. The configuration is
also answered to the operator. The fleet's credential is the deployment's secret `FLEET_SECRET`
in `deployment.env`: the installer writes it with the other secrets, and the start scripts give
it to the control plane as `-fleet-token` and to every Edge as its credential for the control
plane. Nothing on the admin surface mints, renews or revokes it, and no role names it. The
control plane answers it only on the routes Edges call — pulling the configuration, the
revocations, the steering exclusions and the releases, reporting what an Edge applied and
observed, and the one-time decisions of enrolment — and refuses it everywhere else with 403.

To replace it, or to give one to a deployment made before it:

1. `dsse-install -new-fleet-secret -dir <deployment directory>` on the machine the deployment
   is carried from. It writes a new random value and prints the remaining steps. The values the
   Edges presented before — the `FLEET_SECRET` being replaced, and `EDGE_CP_TOKEN`, an API token an
   earlier release's `-bootstrap-admin` minted — are kept in `authority/retired-fleet-credential`,
   which is never carried, and `EDGE_CP_TOKEN` leaves `deployment.env`. Where they cannot be kept
   and read back, nothing is replaced.
2. Carry the directory to every machine (`dsse-install -carry`). The carry writes this release's
   start scripts, which hand the new value to the control planes and the Edges, whatever scripts
   the directory holds.
3. Restart the control planes, then the Edges. Between the two, the Edges' configuration pulls
   are refused and they keep enforcing what they last applied. A machine running a release before
   this one is upgraded rather than restarted — its control plane does not know `-fleet-token`, and
   the carry keeps the images a machine runs: `dsse-install -upgrade` with this release's manifest,
   on every control-plane machine first, then on every Edge machine.
4. `dsse-install -verify` on the same machine, naming every control plane (`-control-plane`
   and `-control-plane-peers`; one name given two ways to reach it — two addresses, or an address
   and the name alone — is refused). The check asks each
   control plane with each kept value and passes only when every one refuses every one — as the
   fleet, and as any credential at all — and names them; a kept file it cannot read is a failure,
   not a pass. Revoke a token in the Console (API Tokens & Roles) if the check says it is still one,
   then remove `authority/retired-fleet-credential`.

`dsse-install -upgrade` refuses a deployment without `FLEET_SECRET` and changes nothing; run
step 1 and the carry first. A start script given a control plane binary that does not list
`-fleet-token` starts it without one.

An Edge reports an enrolment at its machine door, with its own certificate
(`-audit-ingest-client-cert`, `-audit-ingest-client-key`), at `-audit-ingest-url` or, when the
control planes are given as a list and every region of it has a data address
(`-config-source-data-endpoints`), at the leading region's. Both are https: an Edge given an http
`-audit-ingest-url` does not start, since its records, reports and grants go through it too; a data
address that is not an https address with a host is ignored; and a redirect is not followed, by the
reports or by the audit records, whose redirected sends are kept and sent again. The grants, the
delegated revocations and the connector reports go to the same door as the enrolment report, the
leading region's where the Edge follows leadership. The door's
certificate is verified against `-audit-ingest-ca`, or the system's roots when it is empty. An
Edge with neither address, or without its certificate, does not enrol: it refuses before the
one-time token is spent, and keeps what it queued until it has both.

Where `-audit-ingest-authority` names which Edge serves which organization, the control plane
takes a certificate as an Edge's only when the operator's Edge CA (`-audit-ingest-client-ca`)
issued it, at every machine door — enrolment, grant and connector reports, delegated
revocations, authentication results and audit records — and records each only for an
organization that Edge serves, every grant of a grant report included. A control plane given the
map without that CA says so as it starts, and refuses them all. Without the map, a certificate an
organization's CA issued speaks for that organization only, and no certificate is an Edge's: the
authentication grants and results Edges report are refused, and a control plane with no map says
so as it starts. An Edge reports the grants the control plane does not already hold — what its
latest whole configuration carried, or confirmed as it minted them — each organization apart. An
Edge asks the authentication authority at the admin listener, verified with the admin CA and
presenting its own certificate.

An Edge stores the history of what an administrator changes on it at the control plane with that
administrator's own credential and the organization they act in, over https only; each resource's
history takes the permission of that resource's own routes (`admin.swg.*` for tenant
restrictions, `admin.eastwest.*` for east-west rules, `admin.steering.*` for steering exclusions).
A served certificate's history is not there: the node serving the certificate keeps its earlier
versions beside it, readable by that process alone, lists them without key or PEM
(`GET /admin/certs/{name}/versions`) and rolls back to them itself; no private key leaves the node.

`POST /admin/enrolled-devices` registers a device and takes no report. A report is of a
registration: a name the control plane does not hold — removed, or its organization erased — is
not registered by a late report. A report is at most 8 KiB, and an enrolment whose report would
be longer is refused before the token is spent. A report is settled when the control plane
answers it 409 (not of the registration or permission in force, of a name not registered, or of
a disabled or another organization's device) or 400 (a report it cannot read); any other answer
— 404 from a door not up yet, 503 while its organization's retirement is not yet saved — is
tried again.

A claim names the organization it was taken for: only that organization's release gives it back
and only its report settles it. Erasing the organization takes the claims it took on devices no
organization owns, and an administrator giving such a device to another organization takes the
claim on it; either follows the permission it was taken under with another, so a late report of
that enrolment is not recorded. A claim from a release before claims named their organization is
its owner's; on a device nobody owns, permitting the device to enrol again gets past it. The
control plane takes claims only when its enrolled inventory is kept in the deployment's database
(`-enrolled-inventory-store=postgres`), which every control plane reads under one lock; one that
keeps it on its own machine answers every claim with why it cannot, and says so as it starts,
because control planes that take turns leading would each take their own. An issuing Edge that
follows a control plane takes every claim there, whatever else it is given. Only a deployment with
no control plane takes claims in its database's table, by organization, name and permission
alone. An erasure of an organization there is of one deletion of it, read before its order is
written: the first time an erasure of that deletion runs, the claims' database fixes, by its own
clock, the moment it takes the claims through, and keeps it with the deletion. So an erasure run
again — after a step failed, or re-sent — takes the claims as they stood then, whichever node took
them, and leaves one taken since; a deletion of the organization made again is another, with a
moment of its own. A re-sent deletion keeps its first record. Once the deletion's record has gone
with a completed erasure, a re-sent one takes and counts no claim, and says so. A claim taken after
the moment stays, and refuses use; permitting the device to enrol again gets past it. Erasing an
organization's rows across the database counts the claims in the claim store itself, through the
same moment, and leaves them to that erasure; the record of the moment is kept, and named rather
than counted.

Before an upgrade, preserve recoverable state and read the release's notes for changes to
configuration and storage: a preview release may change stored data without a path back.
Validate the target release on a separate test deployment first. After a change,
repeat fleet and endpoint checks plus allowed/denied traffic tests.
Use [Agent updates](agent-updates.md) for endpoint packages and signed manifests.

### How much a deployment may register

An Edge of this release receives the rules, the registered endpoints and the device ledger
beside its configuration bundle, in signed pages. After the first time it is sent only the
records that changed or were removed; it fetches a whole section again when it starts, and
when the control plane that leads has restarted or changed. How many servers, devices and
rules a deployment registers does not bound it.

An Edge of an earlier release takes all of them inside the one bundle and reads 16 MiB of
it. A registered server takes about 200 bytes of that, an enrolled device about 370 and a
rule about 340, and they add up: about 45,000 devices alone, or 84,000 servers alone, reach
it. Past it such an Edge applies none of the bundle. It keeps the configuration it has and
receives no change, and if it restarts it has none and keeps its door shut.

The control plane writes `config_bundle_nearly_too_large_for_this_edge` to its log when
what it sends such an Edge passes four fifths of that, and
`config_bundle_too_large_for_this_edge` when it passes all of it, with the Edge's address.
Move every Edge to this release before a deployment grows to that size.

### How the endpoint catalog is kept

Where a deployment has a shared database, the catalog of endpoints, groups and services of
every organization is stored in it in one of two forms.

| Form | A change stores | Read by |
|---|---|---|
| `rows` | the records that changed | this release |
| `snapshot` | the whole catalog | this release and earlier ones |

A deployment installed with this release keeps the catalog as rows from the first record
written to it. One that already holds a catalog as a snapshot keeps it so until whoever
operates it moves it. As a
snapshot, a change by any organization reads through and writes every record of every
organization, so its time and what the database logs for it grow with the whole catalog.
As rows, a change writes the records it changed, and the control plane that makes it copies
only the lists of the organization it is for. A control plane that did not make the change
reads the changed records and then rebuilds what it holds.

An administrator of the organization that operates the deployment, holding
`admin.state.read` and `admin.platform.write`, reads and changes the form through the
administration name of the Region that leads:

```sh
curl -sS --cacert "$DSSE_DIR/deployment-anchor.pem" -H "Authorization: Bearer $TOKEN" \
  https://admin.<region>.<deployment>/admin/assets/storage
curl -sS --cacert "$DSSE_DIR/deployment-anchor.pem" -H "Authorization: Bearer $TOKEN" \
  -X PUT -d '{"keep_as":"rows"}' https://admin.<region>.<deployment>/admin/assets/storage
```

The move is one database transaction: it completes, or the catalog is kept as it was.
While it runs, other administrative changes wait for it for up to five seconds and are
then refused with nothing stored; repeat them when the move has ended. It takes longer the
larger the catalog is. Control planes that do not lead follow within
their next read.

A control plane of a release that reads only the snapshot refuses the catalog while it is
kept as rows: it does not start, and one already running answers `503` for the catalog and
stops handing configuration to its Edges. So:

- move to `rows` after every machine of the deployment runs this release;
- before starting an earlier release on any machine, move back with
  `{"keep_as":"snapshot"}`. The snapshot is written from the rows and holds everything
  stored while the catalog was kept as rows.

A deployment without a shared database keeps the catalog in a file on its one machine; the
request to move answers `409` and nothing changes.

Kept as a snapshot, a catalog of a hundred thousand records is rewritten whole by every
change, and on a busy machine that passes the five seconds a write is given: changes are
then refused. Keep a catalog of that size as rows.

If the snapshot is lost or emptied while records are still held as rows beside it — a
database restored from parts taken at different times — no control plane opens the catalog
as empty and no write goes over either: a control plane that starts refuses the catalog and
says so in its log, and the requests above answer `409`. Restore the database to one moment.

### How the rules are kept

Where a deployment has a shared database, the rules of every organization are stored in it
as one row for each rule, from the first rule written: a change stores the rules it
changed, and a control plane that did not make it reads those. A deployment without a
shared database keeps the rules in a file on its one machine.

Rules that a deployment already holds as one snapshot stay a snapshot, and every change
rewrites it whole. There is no request that moves them.

If the rules' snapshot is lost or emptied while rules are still held as rows beside it, no
control plane opens the rules as empty: one that starts refuses and says so in its log.
Restore the database to one moment.

### How the enrolled devices are kept

Where a deployment has a shared database, the ledger of enrolled devices and device groups
of every organization is stored in it as one row for each device and each group, from the
first write: an enrolment, a removal or a change of group stores the rows it changed. To
find what changed, the control plane that makes the write compares the ledger it holds
before and after, in memory; that part still grows with the number of devices. A
deployment without a shared database keeps the ledger in a file on its one machine.

A ledger that a deployment already holds as one snapshot stays a snapshot, and every
change rewrites it whole. There is no request that moves it.

Erasing an organization removes its device groups with its devices.

Each Edge also keeps its own copy of the ledger, in the file `enrolled_inventory.json` of
its state directory. The file holds a snapshot of the ledger and, after it, one record for
each enrolment or change recorded since; the whole is written again — a new file put in
the old one's place — only after a few thousand such records. It is one file: copy or
restore it as one. Since it is no longer a single JSON document, read it with the product
and not with a JSON tool: the first line names the form, the snapshot follows it, and each
later line is one change. A file written by an earlier release, which is the snapshot
alone, is read as it is and takes this form at its first save. Every change made where the
file stands holds the file itself locked, and every reading — by the ledger, by the list
the Edge seeds from at start, by the move of the ledger into a shared database — waits for
it, so that nothing reads the file in the middle of a write. The lock is the file's own:
a reader given a symbolic link to the file, or any other name of it, waits on the same one,
and needs nothing but permission to read the file. Anyone who may read the file can hold
that lock and make the Edge wait to write, so keep the file readable only by the account
the Edge runs as and by readers you trust. `enrolled_inventory.json.lock` beside it is an
empty file the Edge's writers lock between themselves; readers do not open it. When the
Edge reads the file — at start, and whenever it reads it again — it flushes the file and
its directory to disk before it acts on what it read, so that nothing it answers rests on
a write another process made and a power cut could still take away. An Edge that cannot
flush them does not read the file, as if it could not read it.

The Edge writes the file the path it is given leads to: a symbolic link stays a link, and
the file it names is the one replaced. A second name made as a hard link is a copy from the
next whole write on, and goes on holding an earlier ledger; give a reader the same path, or
a symbolic link to it. The path is followed as the system follows it, `..` after a link
included, and the Edge confirms the directory it writes in is the one the system opens by
that path; one it cannot confirm is refused at the first write, and named in the log.

Where `enrolled_inventory.json` is mounted alone as a single file, it cannot be replaced
by another file, and the whole is written through it in place. Mount the state directory,
not the file: a write through in place that is interrupted leaves a file the Edge refuses
to read, where a replaced file is always the earlier one or the new one. Mount the
directory into every container that reads the file as well, read-only ones included: a
container that mounts the file alone goes on reading the file that was there when it
started, after the Edge has put another in its place.

The Edge refuses a file that does not check — its first line, its snapshot against the
digest in that line, or any record whose bytes are all there, the last one included — and
leaves it as it is. Each record carries its length, a check of that length, and a digest
that also covers the records before it and the first line, so a record from an earlier
snapshot does not check after a later one. Its log line beginning
`enrolled_inventory: the store could not be read` names the file and the reason. An Edge
that issues device certificates then refuses to start, and so does one that still has user
risk marks of an earlier form to convert
([User risk state upgrades](user-risk-state-upgrade.md)), which needs the ledger to tell a
person from a device. Any other Edge starts on the devices in its own configuration, and
applies the control plane's configuration as it arrives — held and enforced, and not saved:
it writes nothing to a ledger it could not read. Restore the file from a backup and restart.
What a write that did not finish leaves at the end of the file — the beginning of a record,
and zero bytes after it — is a change that was never confirmed; it is not read, and is
written over by the next change. Reading the file never changes it.

Two processes must not write one ledger file. An Edge that finds the file is not as it
left it — its first line, the last bytes it wrote, or where it ends — refuses to write and
names the file in its log: another process wrote it, or it was damaged. It goes on from what
it holds, and writes again only after it has read the file again, which a restart does.
Give each Edge its own state directory. Two containers that each mount the same file alone
do not share the lock file its writers take between them, and cannot tell each other's
writes apart in time.

Deleting an organization writes the ledger file whole: the devices of an erased
organization are not left in the changes recorded before the erasure. The erasures the
configuration bundle goes on carrying, for Edges that were offline when they were made,
do not write the file again where nothing stands after its snapshot and nothing of the
organization is in it.

When the retirement of an organization — the first step of deleting it — cannot be written,
the control plane that was asked goes on refusing the devices the retirement read, as the
database held them, until the retirement is retried and written. It answers the
organization's own changes made through it — enabling, registering, permitting
re-enrolment, a device enrolling — with 409 until then. A device decided about since
through another control plane — retired, removed, disabled, moved to another organization,
or admitted again: registered again, enabled again, permitted to enrol again — and a device
registered through another control plane since are followed as the database holds them:
a later decision made elsewhere is not undone by a retirement that failed here. What only
describes a device — its device group, its kind, the machine it reported, its own
enrolment report, a note — is not a decision, and the device goes on being refused. Each
device the database holds stores a mark that every act admitting it makes new, so that an
act that leaves every other field as it was is still told apart; the mark is not sent to
Edges. A retry that fails again retires the devices the database holds then, each from the
time a retirement first included it. When none of the devices it read is left undecided,
the retirement is no longer pending there. Another organization's administrator is answered
as always. It keeps this in memory: another control plane, or the same one after a restart,
reads the store, where those devices are as they were until the retry.

Each registration of a device is named by the control plane when the device is registered,
or brought back after it was removed, and the name is sent to Edges with the device; nothing
else done to the device changes it. An Edge keeps what it alone knows of a device it
enrolled — that the device has enrolled, and which machine it is — for as long as the
control plane sends the same registration, through edits, a disable and an enable. When
the name is registered again — after the device was removed and brought back, or its
organization was deleted and created again — an Edge that enrolled the earlier device lets
that go, even if it was offline while it happened, and the new device can enrol there. A
device an Edge enrolled before the control plane sent it keeps its enrolment, and takes the
control plane's name for the registration when it arrives.

If the ledger's snapshot is lost or emptied while devices are still held as rows beside
it, no control plane opens the ledger as empty — which would be every device unenrolled:
one that starts refuses and says so in its log. Restore the database to one moment.

### Each lifetime of an organization

Each organization has an incarnation: a random value made when the organization is made,
kept by every change to it, and kept with the record of its deletion. A deletion names the
incarnation it deletes (the Console sends the one it listed; `DELETE /admin/tenants/{id}`
takes it as `?incarnation=` or `If-Match`), so a deletion sent again after the organization
was made again under the same id changes nothing and is answered 412; an Edge applies a
deletion only to the incarnation it names. Authentication grants carry the incarnation they
were minted in, and the control plane mints and records a grant only in the incarnation that
is live: a grant of an erased organization, or of an earlier incarnation, is refused. Deleting an
organization and creating it again under the same id makes a new incarnation. A deployment
without a control plane, whose Edges take device-name claims in their own database, records
on each claim the incarnation it was taken in, and erasing an organization takes the claims
of the incarnation its deletion deleted — never those of the organization created again,
however often the deletion or the erasure is sent again. A deletion of an organization the
registry no longer holds names no incarnation, and its erasure takes no claim.

An erasure is of one incarnation: the one the organization's recorded deletion deleted, named
by the request (`POST /admin/tenants/{id}/purge` answers 412 when the deletion recorded is of
another). The
record of a deletion and the order to erase are kept after the control plane's own erasure
completes — they hold the organization's id, the incarnation and when, none of its data — and
carried to every Edge in the signed configuration, so an Edge that was stopped while an
organization was deleted and erased erases it when it returns. An Edge erases only the
incarnation an order names: what it holds of another incarnation — live, or deleted with its
records kept — is not touched, and an order that names no incarnation erases nothing where the
Edge holds one. An Edge that holds an organization in another incarnation than the one the
control plane sends takes up the new one only after erasing what it holds of the earlier one,
and it erases that only on an order to erase that incarnation. Without such an order it stops
the earlier incarnation, keeps its records, and does not take up the new one; the organization
waits there until the earlier incarnation's erasure is ordered, and the devices the
configuration carries of the new one are applied once it is taken up. An organization is not
made again under an id while the organization deleted under it keeps its records: the control
plane refuses it, and does not make the deployment's own organization again at start-up, until
that erasure is ordered. The request to erase names the incarnation deleted (the Console sends
the one it listed; the deleted organization's data-footprint shows it as `deleted_incarnation`),
and is refused without it (428). No device
enrols into a deleted organization. Organizations created before this release are given an
incarnation when their store is next opened; a claim taken before that names none, no
erasure takes it, and a device of that name enrols again with an administrator's permission
to. The erasure's report names such claims.

### What the control plane holds of the grants

The control plane decides which authentication grants hold. An Edge reports only the grants it
minted itself, until a configuration from the control plane holds them, and the changes it
makes to grants that configuration holds (a single-use grant consumed there); a grant the
control plane minted, or once held and holds no more, is never sent back by an Edge — whether
it was deleted there or lost with an earlier state of the control plane. A control plane
restored from an earlier backup is therefore not refilled from the Edges. Instead, the restore
makes every organization's users sign in again, on the control plane and on every Edge,
including on grants an Edge held that the restored control plane never knew (see
[Backup and restore](backup-and-restore.md)). A revocation made on an Edge is sent
until the control plane's configuration shows it.

## Served certificates

A certificate replaced or rolled back from the Console is written to the node's own state
directory (`<state-dir>/served-certificates/<name>-<id>/`, one for each certificate the node
serves), with the versions kept to roll back to beside it; the deployment's directory,
mounted read-only, is not written. The node takes the deployment's issued certificate into
that directory when it first starts, and again whenever the installer issues another one —
keeping the one in force as a version first. An issued certificate and key that do not match,
or are not valid now, are not taken: the node goes on serving its copy and says so in its log.
A rollback names the node that listed the versions, the version's fingerprint, and the
certificate served when the list was read; when the Console was answered by another node, or
the certificate was replaced since, it lists the versions again.

## Backups and recovery preparation

Inventory the founding authority material, generated configuration, shared stores, object
storage, and Edge audit spools. Protect private keys and backups with access controls and
encryption. A carry archive excludes `authority/` and is not a complete backup.

Coordinate a consistent backup using the storage components' supported mechanisms.
Copying live database files is not, by itself, evidence of a restorable backup. Record
the matching software revision and trust material. Validate restoration in an isolated
environment, preventing restored identities and services from reaching the active fleet.
Confirm administrator access, configuration, device identity, audit history, and actual
traffic after restoration. Record the measured recovery time and any data loss.

For the optional local-only audit-store acceptance, run
`scripts/verify_local_audit_restore.sh REPORT_DIR` from a checkout with Docker.
It starts isolated containers using the installer's pinned ClickHouse image and
schema, makes a **cold** copy after stopping the source, and checks the restored
events, rollups and new writes. It creates no S3 dependency and does not touch
running deployment volumes. Keep its private report and checksum; the included
archive contains synthetic data only. This is a component smoke test, not a
complete fleet restore or permission to copy a live ClickHouse volume.

For lost administrator credentials, see the owner-level
[break-glass procedure](deployment.md#break-glass-and-closing-it). Do not re-mint the
deployment as account recovery. A new authority is a different trust relationship.

## Retiring a device or deployment

Block or remove the enrolled device in the Console and uninstall it using the platform
guide. Verify restored connectivity and review residual identity and CA material by
fingerprint. Package removal does not revoke server-side identity, and deleting one
current CA file does not remove previously trusted certificates.

Before retiring the whole deployment, account for every endpoint and connector, required audit
retention, backups, and trust material. Remove storage only after those dependencies have
been handled. See [Verification](verification.md) for a record of what was actually checked.

See [Audit logs and data handling](audit-and-data.md) for store-specific retention and
[Administration](administration.md) for roles, delegation, and recovery authority.

### Incomplete usage records

`GET /admin/usage/summary` returns 503 when the durable usage data cannot be
read completely. A database outage, an unreadable spool, or known record loss
must not be interpreted as zero usage. `GET /admin/usage/health` reports storage
unavailability, pending records, spool errors, and tenant-scoped `dropped_records`.
The dropped count covers this process lifetime; restarting does not recover lost
records. Preserve logs and reconcile the affected period before relying on its
usage totals.

If the usage spool is malformed, the process preserves it and refuses further
appends to that file. New unsaved records enter the existing bounded memory
fallback, and health remains degraded. Restore database access promptly and
repair the preserved spool separately. The memory fallback is not durable and
can lose records on process exit or overflow.

### Durable DNS and DLP policy

An existing unreadable or invalid `-dns-policy-store` prevents startup. The
process preserves the operator's file instead of replacing it with boot
configuration. Restore a valid policy before restarting.

`-dlp-rule-store` uses the same persistence model as the other DLP libraries:
`-state-dir` supplies a local path, the control-plane database supplies the shared
`dlp_rules` record, and receiving Edges keep a local cache of the signed bundle.
Without a configured state directory or durable store, standalone DLP rules are
volatile. An acknowledged rule change is saved before it is published. In the
signed DLP bundle, a missing `rules` field preserves rules from an older sender;
an explicit empty object removes them.

DLP device-risk detections are isolated by tenant and device. Each detection is
retained for the longest risk window in the policy that produced it; configured
windows longer than one day are honored. A later policy with a shorter window
does not erase that retained history. Increasing a window cannot recover records
that have already expired, and this in-memory history resets on restart.

### Temporary storage for streaming DLP

Streaming email detection and exact-value allowlisting do not impose a maximum
body length. If a blocking scan cannot yet decide a long match, it holds those
bytes in an encrypted temporary file instead of retaining the whole match in
memory. The process needs a writable OS temporary directory (`TMPDIR` on Unix).
Each spill uses a private directory and file; its encryption key is not saved to
disk. Consumed encrypted frames are reclaimed as the stream advances.

Creation, write, or authentication failures stop forwarding the pending bytes.
Normal completion, rejection, and request-body closure remove the spill. A
forced process termination can leave encrypted temporary files behind; normal
cleanup is not a guarantee against that case. Operators should account for
temporary disk availability and inspect orphaned files after an abnormal exit.
No plaintext body or matched value is added to DLP findings or logs.
