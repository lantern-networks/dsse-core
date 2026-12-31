# Backup and restore

`dsse-install -backup` writes a deployment as it stands to one sealed file.
`dsse-install -restore` makes the deployment again from that file, on the same
machines or on new ones. Use them when every machine of a deployment is lost,
or to return a deployment to an earlier moment after a mistake. Losing one
machine of a three-place deployment is not a restore: the remaining places keep
running, and the lost one joins again.

For the steps in order, follow the [backup and restore guide](help/backup-and-restore.md).
This page is the reference: what a backup holds, when the commands refuse, and what a
restore closes.

These commands are in 0.5.1 and later. A deployment made by an earlier release
is upgraded first (`-upgrade`), then backed up.

## What a backup holds

- The database, dumped at one moment from this machine's database member.
- Every file of the deployment's directory (`-dir`): `authority/`, the keys and
  certificates, `deployment.env` and the plan. The packages of the other
  machines are made again from these.

The audit log store (ClickHouse) is not in the backup. Audit records written
before a restore stay where they are kept: in an S3-compatible archive when one
is configured, otherwise on the machines that are lost.

The database holds every organization's certificate authority keys, so a
backup is always sealed: AES-256-GCM, in chunks. A file that was cut, altered,
rearranged or sealed under another key is refused. The key is a separate file
that you keep outside the deployment. A backup and its key together are the
deployment's keys: keep them apart from the deployment and from each other.

## Taking a backup

Make a key once, on a machine other than the deployment's, or move it there:

```sh
dsse-install -new-backup-key /secure/place/dsse-backup.key
```

On the machine where the deployment was made (the one holding `authority/`),
with its services running:

```sh
dsse-install -backup -dir /opt/dsse -backup-key /secure/place/dsse-backup.key \
  -backup-out /backups/dsse-$(date -u +%Y%m%dT%H%M%SZ).backup
```

A failed backup leaves no file. Run it on a schedule with the host's own
scheduler; how often decides how much can be lost.

Once the file is whole, its time is recorded in the deployment's database, and
the operator's Overview in the Console shows it (`GET /admin/deployment-backup`).
If it cannot be recorded, the command says so and still succeeds: the backup is
good. After a restore, the backup restored from counts as the last one until
another is taken.

The command refuses, and writes nothing, when:

- the key or the output file is inside `-dir`, also through a link, or the
  output file already exists;
- the control plane does not close what a restore brings back (releases before
  0.5.1). It asks the control plane Compose starts in `-dir`: the image
  `DSSE_IMAGE` names, or the one a `docker-compose.override.yml` names instead.
  It refuses a service that opens the database without the deployment's own
  start script, or whose binary is not the image's: one a mount covers (the
  file, or a directory above it), one named without its full path, or an image
  Compose builds or pulls as it starts. A service whose `pull_policy` is `never`
  is asked without fetching its image: if the image is not on the machine, load
  it (`docker load`) and run the command again;
- the directory lacks `deployment.env`, the revocation ledger
  (`authority/deployment-crl-ledger.json`), the root's key, or the key of any
  other authority whose certificate or public key it holds: the database's and
  the consensus store's under `authority/`, the interception authority's, and
  the agent-policy signing key (`agent-policy-signing.key`). Without them the
  restored deployment could not add a machine, renew a certificate or publish
  its revocations, and its devices would refuse what it signs;
- the update-signing key (`authority/agent-update-signing.key`) is missing,
  unless the control plane signs releases with a signing token that holds it.

## Restoring

`-restore` works where a deployment is first made: an empty `-dir`, and no
Docker volumes of the deployment on the machine. Volumes left by an earlier
deployment would be used instead of the backup, so the command refuses while
they exist and names them. Remove them only once nothing of the earlier
deployment is needed: `docker compose -p dsse --env-file deployment.env down -v`
in its directory.

Before you start:

- **The names.** The deployment's names must lead to the machines you restore
  onto. On new machines, point the names at them (DNS, or the hosts files the
  deployment's machines and clients use) before you restore.
- **The addresses.** The backup also holds each machine's address. When a
  machine's address changes, give the old and the new one with
  `-restore-address`, as below. Without it, `-restore` starts nothing on a
  machine that does not have the first machine's address. An address the
  deployment's certificates name cannot be changed this way: a machine to which
  the plan gives no name (`reachable`), or a revocation-list address
  (`deployment_crl_origins`) written with an IP address. The restore says so
  and starts nothing; restore such a deployment onto the same addresses.
- **The release.** Use the `dsse-install` of the release the backup was taken
  on. The backup names its images; the machine must be able to start them. On a
  machine that cannot fetch them, load them first (`docker load`). If Docker
  cannot start an image, the restore says so and starts nothing.

On the first machine:

```sh
dsse-install -restore /backups/dsse-20261201T030000Z.backup \
  -backup-key /secure/place/dsse-backup.key -dir /opt/dsse
```

When addresses changed, add one `-restore-address OLD=NEW` for each machine that
has another one now, the machines that join later included. For a deployment of
one machine, the new address alone is enough:

```sh
dsse-install -restore /backups/dsse-20261201T030000Z.backup \
  -backup-key /secure/place/dsse-backup.key -dir /opt/dsse \
  -restore-address 10.20.1.10=10.30.1.10
```

It reads the whole backup before it writes anything and puts the files back,
with the permissions they had. Before it starts anything, it asks the control
plane Compose will start whether it closes what a restore brings back. It asks
with the same files, including a `docker-compose.override.yml` the backup holds.
If the answer is no, it stops and leaves the directory empty again. It then
starts the database alone, puts the database back, records the restore, and
starts the deployment. It also publishes the deployment's revocation lists on
this machine, at the addresses its certificates name: they are served from
outside the deployment's directory, so the backup does not carry them, and
until they are published a device that checks revocation (Windows) refuses
every inspected site. If that step fails, the command prints the command to run
and what to do next.

### A deployment of one machine

The command then waits for the control plane to finish the restore and makes
the installer's own credentials again (`authority/operator-api-token` and
`authority/installation-state-read-token`). It signs in as the first
administrator with what `-bootstrap-admin` recorded in `admin-credentials.txt`
in the deployment's directory, which the backup holds as of the same moment as
the database. If that file is not there, or the password or second factor was
changed before the backup was taken, the command says how to make the two
tokens in the Console instead.

### A deployment of several machines

The command ends by printing the next steps. Join the other machines the way
they first joined: run the steps of `dsse-install -order` for them (carry, copy,
start, database member, quorum), with the plan in the restored directory. Skip
the steps that make the authorities, the first administrator and the revocation
lists: they came back with the backup or were published by `-restore`. Then, on
the first machine:

```sh
dsse-install -restore-finish -dir /opt/dsse
```

It waits for the control plane to finish the restore and makes the installer's
credentials again, as above.

### Then

Check the deployment with `dsse-install -verify`, as after an installation.

If `-restore-finish` stops part way, run it again. For example, it can fail to
sign in while the control plane's leader changes just after the database's
quorum settings. A token it already made that the control plane still accepts
is kept; it makes only the other.

## What happens after a restore

The restored database is the deployment at the moment the backup was taken.
Anything after that moment is not in it, and some of what is missing was
protection: a session or token revoked since, a one-time value spent since, a
grant revoked since. Before the control plane serves again, it closes all of
it:

- every administrator session and API token is revoked;
- every unspent enrolment token is revoked;
- administrators' one-time code steps are moved to the present, and recovery
  codes and invitations are cleared (make them again once signed in);
- connector Site secrets are cleared (issue a new one to register a connector);
- every organization's users sign in again, on the control plane and on every
  Edge, including on grants an Edge held that the restored control plane never
  knew;
- every delegation is revoked and open break-glass requests are closed;
- every trust bundle, the deployment's and each organization's, is signed again
  under a serial above the ones devices hold.

Until this is done, the administration API and what Edges are handed answer
`503`. `GET /admin/deployment-restore` reports when the backup was taken; to the
operator's organization it also reports what was closed. The Console says when
the backup was taken at the top of every page, for thirty days after the
restore or until an administrator closes the notice.

The deployment comes back as it stood when the backup was taken. Administrative
changes made after the backup are not in it: make them again. That includes an
administrator removed or a password changed after the backup, and a device
removed after it: a lost or stolen machine removed since is enrolled again.
Remove them again as soon as the deployment is back.

Devices enrolled before the backup go on as before. A device enrolled after the
backup holds a certificate the restored deployment does not know. Every Edge
refuses, at the door, a device certificate issued between the backup and the
restore unless its key is the one the device's enrolment recorded:

- a device that only renewed its certificate in that time keeps its key and is
  admitted;
- a device enrolled in that time is refused, also after its name is permitted
  to enrol again: install it again;
- a device enrolled by a release before 0.5.3 has no recorded key, so one that
  renewed in that time is refused the same way.

The Console lists the refused devices under its notice of the restore, for the
administrators of their organization. A connector registered after the backup
registers again.
