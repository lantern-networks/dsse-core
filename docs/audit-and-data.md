# Audit logs and data handling

Use this guide to locate evidence and define a deployment's data lifecycle. It describes
the current implementation, which may change; it is not a compliance certification.
See [Operations](operations.md) for state and backup preparation.

## ClickHouse retention limitation and upgrade

The standard deployment stores logs in ClickHouse. The control-plane retention worker
now applies the saved per-stream periods and tenant legal holds to the raw event
store. Expired ClickHouse rows are copied to the configured archive, read back and
compared, then deleted by immutable insertion receipts. PostgreSQL hot rows are
deleted after a successful S3 Put; independently retrieve and verify an archived
object during installation acceptance. The existing audit-chain verification
API checks the archived audit segments. A saved zero-day override keeps a stream in
hot storage indefinitely; a legal hold preserves the tenant's hot rows until released.

S3 cold archival is optional. If selected, DSSE does not create the bucket. Provision
an external S3-compatible bucket with versioning and Object Lock enabled before
installation; setup checks those properties
read-only. Existing non-locking buckets cannot be converted in place by the DSSE
installer. For a fresh installation, start with an empty dedicated bucket. Do not
disable audit object retention to hide a write failure.

The current archive configuration names one bucket for the deployment. Objects are
grouped under `hot_events/<tenant_id>/<stream>/`, and the retention worker selects
hot rows by tenant before writing a segment. This is logical organization, not
storage-level tenant isolation: the control plane uses one S3 credential set for the
bucket, and DSSE does not provision a separate bucket, IAM principal, or encryption
key per tenant. An operator with that credential set can access every tenant's
archived objects. Do not describe the current archive as independently isolated per
tenant at the S3 infrastructure layer. Customer administrators are not given the
archive credentials; the Console's audit-chain route uses their authenticated tenant
and rejects an attempted cross-tenant override. The designated deployment operator
may inspect a selected tenant. Setup checks bucket existence, versioning, Object
Lock, and listing, but does not certify the external bucket's public-access settings
or IAM/bucket policy. Provision a private bucket and never give its credentials or
object access to customer tenants.
Archive writes and chain listings reject malformed tenant or stream identifiers
before constructing an object key. A rejected retention batch leaves its hot rows
in place for investigation; it never falls back to a broader S3 prefix.

A PostgreSQL journal records an admitted batch and its protection fence. Restarted
workers resume that batch. A hold or retention change during a pending batch returns
an error instead of falsely reporting protection; retry after completion. An archive
failure preserves hot data and the pending journal. If no archive is configured, the
worker leaves aged hot rows in the local persistent database instead of deleting them.
This is a supported local-only storage mode: budget disk capacity and backups for
retained history. It does not provide S3 Object Lock or archived-chain verification.
When an archive is configured but unavailable, local retention is a temporary buffer.
The operator-only `GET /admin/archive-health` and the Console retention view show the
latest failure class, the number of rows due for archival, the alert-delivery backlog,
and the last successful alert webhook delivery; see [Operations](operations.md). The
Console also shows when the oldest of those rows was received (`oldest_at`); the API
additionally returns when it became due for archival (`oldest_due_at`), which is later
by the stream's retention period.
That last success is the webhook's, not the last successful S3 write. Monitor database
capacity as well. A real S3 outage and recovery has not passed acceptance for this
release. Repair archive availability and let the
worker retry; do not delete the journal/fence or regenerate receipt IDs.

### Legacy installation reference

The following schema and state-import steps document compatibility with older
deployments. They are not required for a fresh 0.4.0 installation. Upgrades and
any existing data require separate migration and recovery acceptance.

The generated CP startup script stores audit-chain state in PostgreSQL and imports
its former `audit_chain.json` once, together with `legal_holds.json` and
`retention_overrides.json`. Existing startup scripts need these flags during migration:

```sh
-audit-chain-store="postgres+import:$DSSE_CP_STATE_DIR/audit_chain.json"
-legal-hold-store="postgres+import:$DSSE_CP_STATE_DIR/legal_holds.json"
-retention-override-store="postgres+import:$DSSE_CP_STATE_DIR/retention_overrides.json"
```

After verifying the shared state, use `postgres` for all three flags. Reconcile any
conflicting per-node chain histories before starting multiple CPs; the importer
never overwrites an existing shared history with a local file.

Existing volumes retain their schema when the image is updated. Upgrade all CP
readers/writers together with retention stopped; do not run mixed versions of this
worker. Inspect `SHOW CREATE TABLE dsse.events` and `dsse.events_rollup_5m`. For each
old table with a TTL, apply its statement from
[`clickhouse-preserve-logs.sql`](../deploy/clickhouse-preserve-logs.sql).
Do not run `REMOVE TTL` against tables without TTL. External cleanup jobs must also
be stopped; they are outside the legal-hold controls.

For an events table without `retention_id`, apply
[`clickhouse-retention-receipts.sql`](../deploy/clickhouse-retention-receipts.sql)
once and wait for materialization to finish before restarting retention. If the
column already exists after an interrupted upgrade, inspect `system.mutations` and
finish the outstanding materialization while workers remain stopped. **Never
rematerialize existing receipts during normal operation**: pending batches refer to
those identities. Adapt database/table names for customized installations. The API
refuses retention operations until the required schema, archive and shared policy
stores are configured. New installations include this schema.

### Fresh-install behavior

This worker archives and expires **raw events**. Aggregate rollups remain preserved
without an independent TTL; cold objects, backups and exported files have their own
lifecycle. Monitor their capacity separately. Schema corrections cannot recover data
already deleted. An empty archive or a successful settings save alone does not prove
that archival has run; inspect a completed batch and verify its archived contents.

## What the records contain

| Record | Typical use and potentially identifying context |
|---|---|
| Audit | Administrative action, actor, organization, resource, time, and outcome |
| Access | Traffic decision, policy, user/device, application, source and destination context |
| Inspection / DLP | Detection type/count, action, rule, destination, and source identity context |
| Device state / configuration generations | Endpoint state and configuration distribution evidence |
| Approval / delegated grant | Who requested, approved, or exercised an access grant and its scope |
| Service / endpoint logs | Startup, TLS, delivery errors, process diagnostics, and operational identifiers |

Fields depend on the stream and execution path. The DLP finding writer does not store
the matched body value, but this does **not** make all records anonymous or safe to post
publicly. User names, email/account identifiers, IPs, hostnames, device IDs, policy text,
and error details can reveal customer information. Inspect actual samples before sharing.
Packet captures and operator-enabled debug output require their own review.

Configuration is also data: IdP client secrets, CA private keys, enrolment material, API
tokens, custom DLP keywords, and allowlist values need restricted access and backup
handling. EDM datasets retain hashes after submission; see [DLP](dlp.md) and [PKI](pki.md).

## Find and correlate an event

1. Enter the correct organization and open **Logs & Audit**. Confirm the time range and
   timezone; Console log timestamps follow the organization's timezone.
2. Choose the stream and filter by time, device/user, policy, decision, or other available
   fields. Preserve correlation identifiers and the relevant configuration revision.
3. Compare the endpoint's outcome, the Edge decision, and control-plane delivery. An
   empty view alone does not prove that no request occurred.
4. When exporting, verify the job's final state and the downloaded artifact before
   treating it as evidence. Keep its tenant, filters, time interval, and access restrictions.

Actor fields vary by event family. Tenant lifecycle and tenant-settings records keep
`actor_user_id` empty under the tenant audit contract and identify the authenticated
administrator in `metadata.actor_admin_principal_id` and `metadata.actor_tenant_id`.
Other administrative events can use `actor_user_id`. When correlating records, inspect
both representations; an empty top-level actor field alone does not mean the actor
was unrecorded.

The Console routes `audit`, `access`, `device_state`, `inspection_events`, and
`config_generations` queries to the control plane; other streams can be read from the
Edge. Store contents, recent-window limits, and delivery delay can therefore differ.
Access decisions carry decision-trace fields; there is no separate current decision-trace
stream. DLP Findings is not a record of every scanned or skipped request.

Every machine that holds the deployment's state keeps a full copy of the records: the
hot store is one replicated ClickHouse table, coordinated by a Keeper on each of those
machines. A query is answered from all records whichever machine leads, and a retention
deletion or a manual deletion reaches every copy. A machine that was stopped catches up
when it returns, including the deletions made while it was away; until then it holds the
records it had. Writing to the store needs a majority of those machines, the same majority
the database needs. While a majority is not running, the control plane keeps the records
in a table on its own machine and moves them into the replicated table once it is.

An Edge sends the records that are only stored (access, inspection events, Connector and
configuration generations) to a control plane in its own Region, whichever control plane
leads, through that machine's door on 443; that control plane writes them into its copy of
the log store. Records that also change the control plane's own state (audit, device
state, device certificates, observed exclusions and observation reports) still go to the
leader. When no control plane in the Region answers, the stored records take the leader's
path as well. A control plane writes what is queued for the log store in one write, so
the size of a write follows the backlog.

A deployment upgraded from a release that kept each machine's records apart moves each
machine's records into the replicated table when a majority of machines run the new
release. A record that had reached two machines is kept once. Until a machine's records
have moved, the history the Console shows can lack that machine's records; `-verify`
reports "every machine that holds the deployment's state holds every record" once every
machine has moved. The five-minute trend buckets are rebuilt from the records that are
moved, so buckets for records that retention had already removed are not carried over.

A default denial with `no_policy_match` has no matching policy: the decision API's
`policy_id` and the explanation's `final_policy_id` are empty, and the access log's
`policy_id` is null. A nearest-candidate rule mentioned in the reason is diagnostic,
not a matched rule. Actual matches retain their policy ID even if a later check
requires authentication or attestation. Dedicated east-west and server-initiated
authorization paths retain their own policy identifiers. Ordinary access decisions
are access records; delegated-access decisions also produce a correlated audit record.
Older records are not rewritten by an upgrade. For historical `no_policy_match`
records, do not treat a populated policy ID alone as proof that the rule matched.

The default `-access-log-all=true` records routine egress decisions as well as policy
actions. Selective logging changes this coverage. A DLP finding write is best effort:
logging failure does not turn an otherwise permitted request into a denial.

## AI service usage

Open **AI service usage** to summarize the selected organization's access records for
24 hours, 7 days, or 30 days. The report reads the control plane's configured hot store.
Known AI services are identified from the recorded service classification or destination;
this is a report of recorded traffic, not a measurement of every AI interaction.

Sessions are distinct 30-minute wall-clock buckets per service. Two users reaching the
same service in the same bucket contribute one service session. Activity rows count
buckets for their own user/device/app/service combination, so summing their session
counts can exceed the service total. Sent and received values sum the available byte
counters in the records.

The coverage line shows the range represented. A limit warning means older activity
was excluded; "records begin" states the oldest retained record without claiming why
earlier records are absent. Neither message proves continuous collection or complete
delivery from every region.

A valid empty report shows zero usage. A failed, incomplete, inconsistent, or wrong-
organization report shows an error with **Retry**. Optional People directory enrichment
uses only entries from the report's organization; an unavailable or unverified directory
leaves the recorded identifier visible. Names and departments may therefore be absent
even when usage is available. Use **Logs & Audit → Logs → access** to inspect the source
records. Opening or reloading this report does not change policy or create a management
mutation audit event.

## Retention is specific to each store

The following are **binary flag defaults**, not a readback of a running deployment.
Generated configuration, runtime overrides, and storage settings can change them.

| PostgreSQL pruner setting | Default |
|---|---|
| `-retention-poll` | Every hour; zero disables the pruner |
| `-hot-events-retention` | 720 hours (30 days) |
| `-hot-events-retention-overrides` | `audit`, `human_approval_events`, `delegated_access_grants`: 8,760 hours (365 days) |
| `-outbox-published-retention` | 720 hours (30 days) |
| `-outbox-dead-retention` | 336 hours (14 days) |
| `-audit-cold-retention` | 8,760 hours of requested object retention after archival, when configured |

The pruner starts where PostgreSQL is configured and performs work on the control-plane
leader. Normal restarts reuse confirmed protection settings. Only installations
that explicitly enabled version 3 reconciliation mode require process/term
authorization after restart; see [deletion safety recovery](deletion-safety-recovery.md).
Before restarting after a failed protective save, reconcile that unconfirmed request;
process-local pending intent is not a durable saved hold. Setup failure is logged and startup
can continue without pruning. Hot-event
retention precedence is **Console override, then per-stream startup override, then global
default**. Zero keeps that stream indefinitely. Clearing a Console override restores the
startup setting; it does not erase records immediately. Enter whole days (0–106751);
an omitted or null day count is rejected unless clearing an override.

If persisted retention overrides cannot be read or validated, this process pauses the
retention sweep, including its outbox cleanup. It does not substitute default TTLs or
accept changes over the unreadable snapshot. The Console reports an unavailable state
and offers retry instead of showing empty overrides. Repair the backing data and reload
the store (normally by restarting the affected process); retrying the page alone does not
clear a startup load failure. A missing initial retention snapshot or an empty object
uses startup defaults, but does not supply the separate deletion permit. This retention
read-failure protection applies to this pruner, not external lifecycle jobs
or explicit tenant erasure. Preserve storage capacity while pruning is paused.

Console per-stream retention changes affect the **whole node**, not just the selected
customer, and require the deployment-wide administration boundary. Do not promise a
customer-specific TTL from this control. Tenant legal holds skip that tenant's hot-event
pruning while active. This is not a universal hold on every copy: the outbox cleanup loop
is separate, and other stores and backups need their own lifecycle controls.

With a usable cold archive, aged hot events are written as compressed NDJSON segments
before deletion from PostgreSQL. A failed archive write leaves those rows for retry.
Without a cold archive, the hot-event path retains aged rows in the local persistent
database. A deliberately omitted archive lets the CP start; an incomplete or invalid
archive configuration is rejected. Check hot database capacity in local-only mode,
and verify a sample archived object before relying on configured cold storage.
Requested audit object retention requires a compatible, correctly configured
object-lock bucket. Its presence in a flag is not proof that every log is immutable
or that a retention obligation is met.

| Other copy | What must be managed separately |
|---|---|
| Edge JSONL files and rotated backups | Local rotation flags, disk use, permissions, and collection |
| Local inspection/event state and shipping spool | Persistence configuration, restart behavior, pending deliveries |
| ClickHouse projections | Their schema, TTL, and deletion process |
| Cold archive and export artifacts | Bucket lifecycle, locks, access, and downloaded copies |
| Database/volume backups | Backup retention, encryption keys, restore access, and expiry |
| OS logs and endpoint diagnostic bundles | Host policy and support-sharing lifecycle |

Changing hot retention or deleting a Console record does not certify deletion from this
entire set. Record the effective configuration and test a sample record through its
actual lifecycle before making a deletion or preservation claim.

## Delivery problems and access

Monitor pending, publishing, published, and dead outbox states where used. Published and
dead rows have separate cleanup periods; pending/publishing rows are not pruned by that
cleanup. A dead row represents failed delivery, not successful retention. Investigate the
destination and error before an authorized replay, then verify the received event.

Log reads and exports require their respective permissions and tenant scope. Analyst
and auditor roles can create exports; "read-oriented" does not mean data cannot leave
through an export. Operator access to customer records also needs customer delegation.
See [Administration](administration.md) for these boundaries.

For a support report, share the smallest relevant time window, configuration revision,
and sanitized identifiers. Remove cookies, bearer tokens, enrolment links, secrets, raw
payloads, and customer-specific names not needed to reproduce the problem. Keep an
unredacted original only in the authorized private evidence store. Use the private
reporting channel in [SECURITY.md](../SECURITY.md) for vulnerabilities.

Implementation: [pruner](../cmd/dsse-edge/retention_pruner.go),
[retention routes](../cmd/dsse-edge/admin_logs_retention_routes.go),
[Console routing](../console/logsaudit.js), and [flags](../cmd/dsse-edge/main.go).

### PostgreSQL regional log schema

The PostgreSQL hot store requires migration
`050_hot_events_region.sql` for regional log ingestion and filtering. Component
startup applies it when migrations are enabled. If you manage migrations separately,
apply it before starting the updated service. Existing log rows are preserved and
receive an empty region value; the migration does not infer their original region.
New records carry the region supplied by the event. Verify ingestion and a regional
search after upgrading, and check service logs for ingestion errors.

### When legal-hold state cannot be loaded

A storage read error or invalid legal-hold snapshot pauses retention pruning and
refuses tenant deletion, purge, and hold changes. The Console shows a load error
with Retry instead of treating the hold as off. Repair the storage or restore a
verified snapshot, then restart the affected service so it can load the complete
state. Refreshing the page alone does not clear the protection. Do not replace an
unreadable snapshot with an empty list to regain access: that would discard holds.

The same protection applies when this node receives a signed tenant-erasure order.
An active hold or unavailable hold state stops the shared purge operation before
any store is erased. The order remains outstanding; the service reports an
incomplete erasure in its logs and retries when the bundle is applied again.
Release the hold explicitly, or repair the state and restart, before retrying.
A signature authorizes the order but does not override local preservation.

After a failed hold change, the Console fetches the current status again. If that
read also fails, it shows an error rather than leaving the old status and controls.

A failed hold change records an error through the normal HTTP audit path, provided
the audit writer is available. Audit outbox health describes delivery processing;
it is not proof that every primary audit-file write succeeded. Inspect service
logs for `admin_audit_write_failed` when investigating missing audit records.

### Observing audit-file write failures

Deployment-wide administrators can read `GET /admin/audit-writer/health` with
`admin.logs.read`; customer-scoped requests, including an operator acting within a
customer, cannot read this node-wide diagnostic. Logs & Audit displays the same
observation and offers Retry if it cannot be fetched. The endpoint is independent
of the optional embedded outbox-admin endpoints.

The common writer observes appends to the logical `audit.log.jsonl` stream, including
direct worker audit writes. `primary_failures` covers encoding, opening, writing and
rotation failures. `hook_failures` separately counts post-write append-hook failures:
the primary file write has completed before the hook runs. These are not outbox
backlog counts, and outbox-insert failures after `Append` returns are not measured
by this monitor.

`unknown` means no completed append has been observed; `unavailable` means no writer
is configured. Any observed primary failure keeps status `degraded`, even after
later successful writes. Counters and fixed failure-phase/timestamp fields carry no
tenant identifiers, event contents, filesystem paths or raw error messages.

These are in-memory observations for this Writer instance, normally its process
lifetime. Restart or recreation resets them to unknown; it does not prove that a
missing audit record was recovered. An append still in progress is not yet counted.
This is not a storage probe, a stalled-write watchdog, a fleet aggregate, an fsync
guarantee or a completeness claim. Rotation failure may occur after bytes were
written, so a failure count is not an exact count of missing records. Preserve and
investigate service logs before restarting a failed writer. Reading health performs
no audit write of its own and cannot repair or clear an earlier failure.

### Records without a region

A regional search excludes records whose stored region is unknown, including older
PostgreSQL rows upgraded without a region. A zero-result regional search therefore
does not prove that no relevant older records exist.

For regional log queries, `region_coverage` reports an `unknown_region_count` when
the backend can count it. PostgreSQL counts unknown-region records in the same tenant,
stream, time range, text query and remaining filters, independent of pagination.
The count is a separate live query, not a transactionally frozen export snapshot.
Unsupported backends or count failures return `status: "unavailable"` and a null
count. The Console displays that uncertainty instead of zero.

The synchronous preview export includes `X-DSSE-Region-Coverage`,
`X-DSSE-Region-Notice`, and, when available, `X-DSSE-Unknown-Region-Count` headers.
These headers are not embedded in exported log rows.

New asynchronous regional exports persist `metadata.region_coverage` on the completed
job and embed the same JSON in the gzip file's Comment header. The manifest identifies
`dsse.export-region-coverage.v1`, states that unknown-region records are excluded,
and records the available count or unavailable/null, the check time, and
`snapshot_consistent: false`. The job's existing filters and time range retain the
full request scope. The count is a separate live query, not proof of a frozen snapshot
or of complete retention across all stores.

The gzip checksum covers the header and the original NDJSON together. No annotation
rows are inserted, and an empty export still carries its header. Download tokens
carry the same compressed bytes. Both built-in generated-file stores support this;
a regional export fails if its object store cannot preserve the header. Non-regional
exports keep their existing format. Existing artifacts are not retroactively changed;
missing coverage in older jobs is unknown, never zero.

Keep the original `.gz` file when sharing evidence: decompression or recompression
can discard the Comment header. Many gzip tools do not display it automatically.
For example, save this as `read-export-note.go` and run
`go run read-export-note.go export.ndjson.gz` to inspect the note without altering logs:

```go
package main
import ("compress/gzip"; "fmt"; "os")
func main() {
    if len(os.Args) != 2 { panic("provide one .gz export") }
    f, err := os.Open(os.Args[1]); if err != nil { panic(err) }; defer f.Close()
    r, err := gzip.NewReader(f); if err != nil { panic(err) }; defer r.Close()
    if r.Comment == "" { fmt.Println("No embedded coverage information"); return }
    fmt.Println(r.Comment)
}
```

The Console export list also displays regional coverage or explicitly marks it
unavailable, including for older jobs. A completed status means the requested export
finished; it does not imply that unknown-region records were included.

## Archive chain verification scope

The Console chain verifier checks the audit segments returned by the archive listing.
It requires a valid chain header, contiguous sequence numbers starting at zero, matching
previous-object hashes, and readable gzip data through the trailer. Missing or malformed
headers and gzip checksum/truncation failures are verification failures. An empty listing
is reported as **no segments to verify**, not an intact archive.

A successful result (`links_verified`, `scope: listed_segments_only`) confirms these checks
on the listed objects. It does not compare against an independently trusted final hash or
expected segment count. Removing the last segment(s), rewriting a complete internally
consistent chain, or an incomplete archive listing can escape detection. Retain independent
checkpoints and verify storage retention controls before relying on completeness claims.
With the remaining headers unchanged, removing a first or intermediate segment breaks
sequence continuity. Rewriting an intermediate segment without updating its successor
breaks the successor's hash reference. However, rewriting the final segment as valid gzip
while retaining its header is also undetectable here: there is no successor to check its
new object hash against. A trusted terminal hash is needed to cover that case.

A reported failure is not by itself proof of malicious tampering; incomplete writes or a
legacy unchained segment also fail verification.

Audit writer health displays the browser retrieval time and does not refresh automatically.
Its failure counters describe append operations, not a count of missing audit records;
rotation can fail after record bytes have already been written.

## Archive write failures and hot-row deletion

Tiering locks the selected hot rows in a database transaction while uploading the
segment. A scan or row-read failure aborts the attempt without publishing or deleting
rows. After upload, only the selected event IDs may be deleted; older rows arriving
during upload remain for a later sweep. The upload holds row locks, so slow archive
storage can delay updates to those rows.

For chained audit segments, chain state must save successfully before hot-row deletion.
A state-save error leaves hot rows in place and pauses further chained writes in this
process. Each attempt checks the listed archive count against the saved chain position;
a mismatch also pauses writes, including after a restart. This is a reconciliation guard,
not a transactional or completeness guarantee across the database and archive backend.
Diagnostics distinguish `archive listing failed` (the listing could not be obtained;
the next sweep retries) from `archive count mismatch` (a successful listing disagreed
with the saved position). A mismatch includes the tenant and expected/actual counts.
Neither message alone establishes malicious tampering.
Repair requires inspecting the saved head and archived objects together. Do not reset the
chain to zero or delete retained hot rows to clear the error.
Use the [archive recovery procedure](archive-recovery.md) to classify the persistent
outcome and adopt a verified orphan without deleting retained data.

Segment names include creation time, sequence and content hash so a retry after a failed
delete does not overwrite a preceding chained segment. Upload followed by delete failure
can leave duplicate audit records in multiple valid segments. An ambiguous upload or
state-save outcome may require operator reconciliation. File-backed writes are serialized within one process. With shared PostgreSQL,
archive attempts lock the shared chain row and commit head advancement with hot-row
deletion in the same transaction; external object uploads remain outside it.
Independent deployments and leader changes still require operational verification.

When a runtime override store is configured, the pruner can apply Console overrides even
if startup hot-event TTLs are all zero. A zero polling interval still disables the pruner.

## Export form dates and format

The asynchronous export API supports NDJSON; the Console offers that format only.
Both a start and an end date are required. Console date selections use the operator's
local calendar: start is local midnight, and the selected end date includes its entire
day, including on daylight-saving transitions. The API receives explicit timestamps
and rejects an end before the start before submitting work. Equal timestamps remain
valid for API clients requesting one instant.

Invalid or missing dates remain in the form with an error so they can be corrected.
Failed export requests receive error audit outcomes. Job-state colors use explicit
outcomes; an unknown or incomplete status is not evidence of a completed export.

### Enrolment token state persistence

For the file/blob-backed enrolment token store, issuance, consumption, revocation and tenant removal publish their new in-memory state only after saving succeeds. A save failure stops further issuance and token verification/spending in that process; the AdminConsole token routes report the store as unavailable. A revocation whose save fails returns 503 and is audited as an error. Tenant erasure reports a failure instead of counting unsaved token removals as erased.

Treat an unavailable store as requiring investigation. A storage error may mean nothing was saved, or that saving completed but its acknowledgement was lost. Reconcile the saved state and the failed operation before restarting; a restart alone does not establish that a failed revocation was persisted. Existing successfully issued device certificates are not revoked by this token-store safeguard. The in-memory store without a persister remains non-durable. A completed, synced in-place save (`ErrSavedWithoutAtomicity` alone) retains its saved-but-not-atomic behavior and warning. Replacement with an unconfirmed flush (`ErrDurabilityUnconfirmed`) is a failure even when the compatibility error also matches `ErrSavedWithoutAtomicity`: no newly issued secret is returned for that save, the change is not published in memory, and further token operations stop. A device whose token spend could not be confirmed receives the same generic refusal as other invalid-token requests, with no certificate or admission. Restoring storage access alone does not clear the process's failure state.

If a batch enrolment-token issuance stops after creating some tokens, the Console shows the returned tokens once with the requested and returned counts. Save them before closing the dialog and investigate the failure before issuing more. A partially returned batch is not a full success or proof that the token store is currently available.
