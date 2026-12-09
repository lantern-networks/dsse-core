# Changes since 0.5.0

The baseline is the published `v0.5.0-preview` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked, and
[Moving from 0.5.0](upgrade.md) for the order of an upgrade.

## Installing and upgrading

| Area | 0.5.1 |
|---|---|
| From 0.5.0 | A deployment made by 0.5.0 is moved to 0.5.1 with `dsse-install -upgrade`, one machine at a time. Devices keep their enrolment. A 0.5.0 agent does not update itself to 0.5.1: install the 0.5.1 package over it (see [Known limits](#known-limits)) |
| HAProxy image | The public and database entries run `dsse-haproxy`, which the release builds from the pinned upstream HAProxy image with its Alpine packages up to date. The release manifest names it for `-up` and `-upgrade`. A plan that names its own images names it in `data_layer.haproxy_image`; a `data_layer` without it is refused. See [Building](../../building.md#build-the-data-layer-images) |
| The update-signing key | Only the machine that holds the deployment's authorities makes an update-signing key, and only while the deployment is made. An upgrade or a repair never makes one: the founding machine takes a missing public half from the private half it holds, and is refused, with the file to put back, when it holds neither. `-upgrade`, `-start-node` and a Region joining refuse a machine that holds an update-signing private key that is not the deployment's, name the file and change nothing |
| `-verify` | Asks every control plane and Edge it is given which update-signing key it pins, and fails when they differ or when this machine holds a private update-signing key that is not the deployment's |
| Device certificate lifetime | `DSSE_ENROLL_CERT_TTL` in `deployment.env` sets the lifetime of enrolled device certificates on every control plane and Edge; unset, it is 60 days. See [PKI](../../pki.md#what-renews-automatically) |

## Backup and restore

| Area | 0.5.1 |
|---|---|
| Commands | `-new-backup-key` makes a key. `-backup` writes the deployment as it stands to one sealed file: the database at one moment and every file of the deployment's directory. `-restore` makes the deployment again from that file, on the same machines or on new ones; on a deployment of several machines, `-restore-finish` completes it once the others have joined. See [Backup and restore](../../backup-and-restore.md) |
| Sealing | A backup is always sealed (AES-256-GCM, in chunks) under a key kept in a separate file. A file that was cut, altered, rearranged or sealed under another key is refused. The audit log store is not in the backup |
| Earlier releases | `-backup` refuses a control plane that does not close what a restore brings back (releases before 0.5.1). Upgrade first, then back up |
| After a restore | Before the control plane serves again, every administrator session and API token and every unspent enrolment token is revoked, every organization's users sign in again on the control plane and on every Edge, every delegation is revoked, and every trust bundle is signed again under a higher serial. The Console says when the backup was taken at the top of every page for thirty days, or until an administrator closes the notice |
| Devices | Devices enrolled before the backup go on as before. Every Edge refuses a device certificate issued between the backup and the restore unless its key is the one the device's enrolment recorded; the Console lists the refused devices for their organization's administrators. Install such a device again |
| Revocation lists | `-restore` publishes the deployment's revocation lists on the machine it runs on, at the addresses its certificates name |

## Inspection authorities

| Area | 0.5.1 |
|---|---|
| The root key | When the deployment makes an organization's inspection authority, the control plane keeps the root's private key in its own store, protected like the deployment's other keys: database access and the backup's key. Replace the root if that store or a backup with its key is exposed. See [PKI](../../pki.md#where-private-keys-are-held) |
| Renewal | One year before an issuing CA ends, the leading control plane signs the next issuing CA under the same root, so devices keep the root they hold. Each renewal is recorded in the admin audit log (`interception_issuing_renewed`); a renewal that fails is tried again every ten minutes. `DSSE_INTERCEPTION_ISSUING_RENEW_BEFORE` brings it forward. See [PKI](../../pki.md#what-renews-automatically) |
| Lifetimes | A root the deployment makes lasts ten years (five in 0.5.0); its issuing CA lasts two years |
| Authorities made by 0.5.0 | They hold no root key and are not renewed in place. Replace each once with **Let this deployment make the next one**, before its issuing CA ends; the next root is renewed in place from then on. An organization that brings its own CA rotates it as before |
| The switch | 0.5.0 refused the switch for every organization. **Switch to the new one** is now offered once every enrolled device holds the new root, judged from the reports that reached every Region, or at once when the organization has no enrolled device. It also works for an organization on the deployment's shared transport certificate and for one with connectors. It waits until every control plane and every Edge runs 0.5.1 or later and has reported so in the last two minutes. A switched root reaches every Edge at once |
| After the switch | The previous root stays in what the organization's devices are told, beside the new one |
| Names | The name of a next root carries the day and the time it was made, in UTC |
| Macs | A Mac counts the new root as held only when macOS trusts it for TLS for the whole Mac, in the System keychain; a root trusted for one user only does not count. **As a profile for Macs** now installs for the whole Mac. On the acceptance Mac a root installed by hand from that profile was not trusted for TLS, and the command in [PKI](../../pki.md#importing-and-replacing-a-tenant-interception-ca) was used instead |
| Command-line tools | On macOS (`trusted_ca_bundle.pem`) and Windows (`ca-bundle-with-interception.pem`) the agent rewrites the tools' CA file about once a minute from the announced roots this machine trusts for all users. A Windows upgrade that keeps the registration points `NODE_EXTRA_CA_CERTS` at that file. The Windows post-install check compares against the roots the deployment announces now |

## Certificates and sessions

| Area | 0.5.1 |
|---|---|
| Expired device certificates | A device whose certificate expired within the renewal grace (30 days by default) renews it through the recovery address on every organization layout. When the door refuses a device's expired certificate, the Windows and macOS agents check their certificate at once instead of at the next scheduled check, at most once a minute |
| Long connections | A device's or connector's connection to the door ends when the certificate it was opened with expires; the agent connects again with its renewed certificate |
| An administrator's block | Ends the device's open flows at once on every Edge the block reaches, including a request the Edge has already decrypted. The tunnel is kept and new flows on it are refused, so the device sees a refusal and not an outage |
| New interception material | An Edge loads new interception material only after its revocation list is published; until then the issuer in force goes on signing |

## Fail-closed devices

| Area | 0.5.1 |
|---|---|
| macOS: the extension stops | On a device set to fail closed, the steering guard (`dsse-steering-guard`, a root daemon) refuses new TCP connections and UDP 443 from applications until an extension carries the Mac's traffic again; about 6 seconds when the process was killed. Connections already open and name lookups continue. In 0.5.0 those connections went out unsteered. See [macOS agent](../../macos-agent.md#known-limitations-and-troubleshooting) |
| macOS: an upgrade | The package refuses new connections from when it has checked what it was given until the new version's extension carries the Mac's traffic, whichever version is installed, including 0.5.0 and an upgrade the updater installs. If it cannot, it stops with `REFUSING TO UPGRADE` and changes nothing; this includes a packet filter whose main ruleset does not begin with `anchor "com.apple/*" all`, or that skips an interface other than the loopback |
| Windows: the agent stops unexpectedly | A fail-closed device stays closed and the agent is started again, by the service's recovery action or by the watchdog. If it cannot be started, the device stays closed and the watchdog says so in the event log |
| Windows: an upgrade or a rollback | Before the running version stops, the installer places a Windows Filtering Platform block that admits only loopback, the DSSE agent and the DHCP client; the new version lifts it once it steers. Expect one to two minutes with no network. A failed or cancelled change keeps the block until the previous version is confirmed steering. While the block is in place, the Start menu has an item, for administrators, that lifts it; every decision about the block after a failed change is written to the event log. See [During an upgrade](../../windows-agent.md#during-an-upgrade) |
| An administrator's stop | Not held. On Windows, stopping or restarting the `DsseSteer` service lets traffic out uninspected until the agent steers again, as `dsse-steering off` does on a Mac. See [When an administrator stops the agent](../../windows-agent.md#when-an-administrator-stops-the-agent) |

## Agent updates

| Area | 0.5.1 |
|---|---|
| Try again | The Console's **Devices** list offers **Try again** for a device whose update to the offered version failed, or that refuses it because it failed three times there. The device tries it once more at its next check. It is offered for agents 0.5.1 and later, never for a version the device was rolled back from, and a request is kept for 30 days |
| What counts as a failure | A version that fails three times on a device is not tried again there. An installer that ran and left the device on its previous version now counts. On Windows, a failure that changed nothing on the device is not counted and is tried again at the next check. A device's refusal of a version stopped this way reaches the Console |
| Publishing | A package's bytes are moved outside the leader's write lock, so publishing a package no longer holds other administrative writes, such as a revocation, while they arrive |
| Who sees every organization | Every organization's rollout plans and retry requests are answered only to the Edges and to the operator's administrators who may act across organizations. A read-only member of the operating organization no longer sees them |
| macOS 27 | The updater reads the screen lock where macOS 27 keeps it. A locked Mac that has been idle for 10 minutes and is on AC power updates within its update window; the Console sets the window under **When updates may install** |
| macOS | After a Mac updates itself, the new updater looks again within a minute, so the Console shows the outcome soon after. Before the agent has brought a newly published package, the updater says so instead of reporting the Edge's refusal |
| Windows | The agent's download of a package is no longer stopped after 10 seconds, and an upgrade restarts the updater once it has put the updater's saved update key back |

## macOS

| Area | 0.5.1 |
|---|---|
| First enrolment | A first enrolment that does not reach the deployment is tried again after 5 seconds, doubling up to every 5 minutes. Until it enrols, the Mac's connections and name lookups go out as they would without DSSE. A refused enrolment is not tried again. See [Install and approve](../../macos-agent.md#install-and-approve) |
| Extension stops | A device's row in the Console says how often its extension stopped unexpectedly (`extension stopped ×N`), as a warning while the last stop is under a week old |
| The agent app | The steering guard puts the agent app back in a signed-in session a person took it out of |
| Upgrading | An upgrade checks the profile the Mac keeps against its `profile_signing_key.txt` before it changes anything; a lost key is taken from beside the installer only if it verifies that profile. Files beside the installer must be plain files |

## Windows

| Area | 0.5.1 |
|---|---|
| First enrolment | A first enrolment that cannot reach the deployment, times out or gets a 5xx answer is asked again after 5 seconds, doubling up to every 5 minutes; names resolve meanwhile. A refused enrolment is not retried. See [Install it](../../windows-agent.md#install-it) |
| Refused by the deployment | After the door refuses the device's certificate, the agent waits 1 second before it asks again, doubling up to 1 minute. See [When the deployment refuses this device](../../windows-agent.md#when-the-deployment-refuses-this-device) |
| Never enrolled | An upgrade places no block on a device that has never enrolled and whose agent is not running |
| Rollback | `dsse-updater.exe --rollback --rollback-to <version>` goes back to a stored version, and `--status` lists them. An older package run by hand is refused unless `DSSEROLLBACK=1 REINSTALLMODE=amus` is given, and then nothing blocks traffic while the versions are swapped |
| Error 1603 | [Install it](../../windows-agent.md#install-it) says how to recognise the state in which every installer ends at once with 1603, and that a restart clears it |

## Redundancy

| Area | 0.5.1 |
|---|---|
| Log store | A machine that joins again, after a failed first attempt or after its place was lost, can create its copy of the log store. A replica left under its name by the earlier attempt is removed first; an active replica of that name is refused |

## Dependencies

Dependencies are updated; see
[Dependency versions](../../dependency-versions.md). HAProxy is 3.4.9 and ClickHouse is
26.8.54.12; the PostgreSQL tools and Spilo builds use the rebuilt `postgres:18.7-alpine3.24`
and `ubuntu:22.04` bases. PostgreSQL 18.7, Patroni 4.1.5 and WAL-G 3.0.10 are unchanged.
The binaries are built with Go 1.27.4. The server images are published for linux/amd64.

## Known limits

- A 0.5.0 agent does not update itself to 0.5.1. Upgrade agents with the 0.5.1 MSI and PKG.
  - Windows: a 0.5.0 device does not take a release published through the Console. Its
    updater may not hold the deployment's update key after an upgrade, and its download
    of a package stops after 10 seconds.
  - macOS 27: the 0.5.0 updater never sees the screen locked, so it never finds the Mac
    unattended.
- Windows: while an administrator stops or restarts the `DsseSteer` service, a fail-closed
  device is not inspected.
- macOS: a release can be installed up to about an hour after it is published. The agent
  checks every 15 minutes and brings the package one check after the manifest, and the
  updater checks every 30 minutes.
- macOS: an update refused by the package's own checks (three system extensions waiting
  to uninstall, a packet filter whose main ruleset the guard cannot vouch for) counts
  towards the three failures. After the cause is fixed, use **Try again**.
