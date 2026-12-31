# Data loss prevention (DLP)

This guide describes the current upload inspection path. Detectors, policy fields, and
enforcement behavior may change between releases. Read it with [Egress policy](egress-policy.md).

## Enable a policy

1. Enter the customer organization in the Console and confirm its name in the header.
2. Under **DLP Policies**, create a reusable policy. Select the identifiers to detect, the
   account it applies to, and the action on a match. The editor initially selects **Observe**.
3. On the relevant **Internet Access** rule, enable **Inspect (decrypt)** and select the
   DLP policy. Creating a DLP policy alone does not attach it to traffic.
4. Check rule priority, destination, and inspection bypasses. Confirm the Edge has the
   intended configuration before testing from an enrolled endpoint.
5. Upload synthetic matching and nonmatching data to a destination you control. Check
   the receiver as well as **DLP Findings** and the access log.

HTTPS content must reach the decrypted HTTP egress path. Bypassed TLS, opaque tunnels,
and traffic that does not traverse that path do not gain DLP coverage from this setting.
This path scans upload bodies on `POST`, `PUT`, and `PATCH`, and the messages a client sends
over a WebSocket; it is not a general scan of downloads, endpoint files, or every network
protocol.

## What can be detected

| Detector | Scope |
|---|---|
| `my_number` / `corporate_number` | Japanese individual / corporate number formats with checksum validation |
| `credit_card` | Card numbers with the leading digits and length of a card issuer, and a valid check digit |
| `api_key` | Recognized key/token patterns and private-key headers; not every kind of secret |
| `email` / `phone` | Email patterns / supported Japanese mobile-number patterns |
| Custom classifier | Server-side Go regular expressions (RE2 syntax) or keyword lists |
| Exact data matching (EDM) | Values matched against a named fingerprint dataset |

Card, individual, and corporate numbers are found with or without single spaces or hyphens
between their digits, in the groupings used for that number (a card as 4-4-4-4, for example).
Other long numbers in ordinary traffic can still have the format and check digit of one of
these by chance, so begin a policy with **Observe** and look at what it finds before
choosing an action that stops uploads.

The browser's regex preview uses JavaScript and is only a convenience. Test the saved
classifier through the Edge. Pattern or checksum matches do not establish that a number
was issued, that a credential is live, or that all sensitive information was found.

Custom regex classifiers must have a finite maximum match of at most 512 UTF-8 bytes.
The server rejects unbounded repetition (`*`, `+`, `{n,}`), longer bounded matches,
and text, line, or word-boundary assertions such as `^`, `$`, `\A`, `\z`, `\b`, and
`\B`. A streaming scan advances its window through the upload; accepting those
patterns would silently miss an overlong secret or reinterpret an internal window
boundary as the start or end of the upload. This is a detection correctness limit,
not a traffic throughput quota. Use bounded expressions or keyword classifiers,
and verify a matching upload through the Edge before enabling Block or Authenticate.

EDM values reach the administration service in plaintext during submission; the dataset
store retains tenant-salted hashes rather than the source values. Protect the upload,
hashing configuration, stored hashes, and backups. Hashing is not a promise of anonymity.
The known-safe **allowlist retains its authored values in readable form** for administration.
Use it only for deliberate non-sensitive exceptions, and test that nearby real matches
remain detectable. Custom keywords are also authored configuration, not secret storage.

## Loading and confirming library changes

The three **Sensitive Data** tabs require a valid list and matching organization before
editing. A failed or malformed response displays a reload action instead of an editable
empty list. If a save response is missing, malformed or does not match the submitted
change, the Console keeps the draft and reports an unconfirmed result. The server may
already have saved it. Close the editor, reload the list and inspect the saved state before
making another change. Administrative audit records describe the server's outcome, so a
committed change can have a successful audit even when its browser response was lost.

List and mutation responses include `tenant_id`. The Console sends `expected_tenant_id`
on writes (a query parameter for dataset deletion); a nonempty value that differs from
the authenticated request context is rejected without changing the library. Older API
clients may omit this precondition and remain scoped to their authenticated request context. Serve the Console and API from
compatible versions: the updated editors refuse responses without organization identity.
This guards context changes, not simultaneous edits by administrators in one tenant.

## Managing known-safe exceptions

Use **Sensitive Data → Allowlist** only for confirmed non-sensitive values. Numeric
identifiers accept digits with spaces, hyphens, parentheses or periods as grouping;
email addresses ignore case. All other detector types, including custom identifiers,
EDM and secrets, compare the trimmed literal value exactly. An alphanumeric value such
as `ORDER-4111111111111111` does not authorize the card number embedded inside it.

With `-dlp-allowlist-store` configured, an edit is published only after the save succeeds.
An error retains the previous live exceptions, but cannot prove disk rollback if storage
wrote before reporting failure. Check saved configuration before retrying. With no store,
changes are in memory only. The API replaces the whole list: `{"values":[]}` clears it;
a missing/null field, blank entry or more than 1,000 entries is rejected. Exact duplicates
are removed. Reload before editing when other administrators may be changing the list;
there is no revision-based conflict detection.

The signed configuration bundle carries authored known-safe values, and receivers compile
them with their local allowlist salt. Protect configuration access and backups. Update
both the publisher and receiving nodes to use this distribution support: older receivers
ignore the section. A section missing from an older publisher preserves the receiver's
existing exceptions; an explicit empty map clears them. A receiving save failure leaves
the DLP library unapplied so the same generation can be retried. This is not a transaction
across every configuration store. Verify the applied generation and both an exempted
sample and an unlisted control through each Edge.

The administration audit records actor, tenant, endpoint and outcome without values.
It is not a per-value change diff. A suppressed finding produces no DLP finding event;
confirm the upload result and access logs as well as an unsuppressed control.

## Saving custom identifiers

Use **Sensitive Data → Identifiers** to add, edit, or delete patterns and keyword lists.
A custom identifier's name, like an exact-match dataset's, is 2–40 characters in any
language: a letter first, then letters, digits, `_` or `-` (no spaces or other symbols).
It is how DLP policies refer to it and how findings show it, so it cannot be a built-in
identifier's name. A library that uses a name outside ASCII cannot be read by an Edge
before 0.5.2.
When `-dlp-classifier-store` is configured, these edits must be accepted by that store
before the authored definitions and compiled scanner are updated. A failed or unconfirmed
save returns an error and leaves the current live definitions in place. A storage error
can occur after bytes were written: the error does not prove that the on-disk snapshot
is unchanged. Check storage health and the saved configuration before retrying. Without
a configured store, changes are in memory only and do not survive a restart.

The API replaces the entire tenant list; send `{"classifiers":[]}` to clear it explicitly.
A missing or null `classifiers` field is rejected. Concurrent administrators should reload
before editing: this endpoint does not provide revision-based conflict detection.
Successful local saving does not establish delivery to another Edge or inspection of traffic.

Configured identifier and allowlist stores now validate the entire saved collection
before adopting it. An invalid regex, classifier definition or allowlist value prevents
restoration of the whole candidate; it is not silently omitted from the scanner while
remaining visible in the Console. Loading failure retains the previous runtime state
and writer, and configured startup fails instead of continuing with an empty library.
Startup refusals appear in the process log; no administrator mutation has occurred.

A missing file permits first startup. An existing empty file, missing or null top-level
collection, unknown fields or invalid tenant keys are rejected. The existing `specs`
and `values` snapshot formats are retained. An explicit empty collection replaces the
previous library; an empty or null tenant list clears that tenant. Allowlist values use
the same whitespace trimming and exact deduplication as administrator writes, and are
compiled with the local salt. Loading does not rewrite the snapshot.

Keep a failed snapshot for diagnosis and restore a known-good copy or correct the source
configuration; removing the file would discard its definitions. Pending unsaved changes
must be saved before replacing or detaching the writer. This does not provide conflict
detection between independent writers or prevent selection of an older valid snapshot.

The administration write audit records the actor, tenant, endpoint and outcome, without
classifier patterns, keyword values or preview text. It is not a per-identifier change diff
or a detection event. Follow the traffic checks below to confirm actual DLP coverage.

## Restoring named DLP policies

With `-dlp-policy-object-store` configured, startup validates the complete saved
`by_tenant` collection before loading any named policy. Each policy's tenant and ID
must match its map keys. Invalid actions, detector names, scopes, statuses, negative
thresholds or invalid device-risk conditions reject the whole snapshot. Empty status
remains compatible with older active policies. A missing file permits first startup;
an existing empty or malformed file, missing/null collection, unknown fields or null
tenant map prevents startup. An explicit empty map clears the corresponding collection.

Preserve a rejected file for diagnosis and restore a known-good copy or repair its
source. Startup refusal is reported in the process log, not an administrator write
audit. Failed loading keeps the previous live state and storage writer; pending changes
must be saved before changing that writer. Edits and returned policy values no longer
share mutable detector, risk-condition or metadata collections with the runtime store.
The snapshot format is unchanged, but older invalid data that was previously accepted
now needs correction before startup.

This restoration check validates each policy's own fields. It does not verify that
all referenced custom identifiers or datasets still exist after all libraries load,
or that every Internet Access rule references a present policy. Check these references
and actual detection after restart. It also does not provide an atomic transaction
across all DLP stores or revision-based protection against concurrent administrators.

### Repair a rule that references a deleted policy

Before upgrading an older deployment, check each customer organization separately.
For each Internet Access rule with a DLP policy, open **Edit** and check that the
selected policy is available. For a bulk check, compare the nonempty
`action.dlp.policy_id` values returned by `GET /admin/rules?plane=egress`
with the policy IDs in `GET /admin/dlp-policies` in the same tenant. Record the
rule name, rule ID, and missing policy ID for each unmatched reference.
If your deployment also supplies rules in a policy bundle, check their
`dlp.policy_id` values against that tenant's policy IDs and edit those rules
at their configuration source.

With an updated Edge, an upload governed by a missing DLP policy receives HTTP
403 before the Edge forwards the body. The Internet Access list marks affected
rules authored there **DLP policy missing**. The inspection event `dlp_policy_unavailable` records
the tenant, matched rule and selected policy ID.

Choose or create a policy in that tenant with the intended detectors and action.
Edit the affected rule, select the replacement and save. After the rule reaches
the Edge, check a synthetic upload and its expected outcome. Selecting **None**
explicitly removes the named policy assignment.

## Saving exact-match datasets

Use **Sensitive Data → Exact-Data-Match** to create or replace a named dataset.
Values must be single ASCII tokens containing letters, digits, or `- _ . @ +`, up to
128 bytes after surrounding whitespace is trimmed. Matching lowercases letters and
removes `-` and `_`. Normalized duplicates count once; values shorter than five
normalized characters are ignored. Multiword phrases, other character sets and longer
tokens are unsupported and rejected. A replacement with no usable values is rejected
without deleting the previous dataset. Use **Delete** to remove it explicitly.
Previously stored hashes cannot reveal whether the original values met these rules.
Reimport an older dataset from its source values to apply the current validation.

With `-dlp-fingerprint-store` configured, creation, replacement and deletion confirm
storage before updating the local scanner. A rejected or unconfirmed save leaves the
previous live dataset in place and reports an error. As with custom identifiers, an
error may follow a disk write; inspect storage before retrying. Without configured
storage, changes are in memory only. These local outcomes do not confirm delivery to
other Edges or inspection of traffic. The write audit records endpoint, actor, tenant
and outcome without submitted values; it is not a dataset-level change history.

EDM snapshots now save a format version, the hashing salt and the dataset hashes
together. A restarted node restores that salt even when it differs from its startup
default. Hashes cannot be moved to a different salt without the original values.
Protect snapshots and backups: salts and hashes still permit guessing attacks.

Existing snapshots without a version use the node's original startup salt. They are
not rewritten during loading; a subsequent save writes the versioned format. If an
older receiver previously saved hashes from a different salt, that lost salt cannot
be recovered from the snapshot. Restore the correct source configuration or reimport
the original values. Do not downgrade a node that adopted a different salt: older
binaries ignore the stored salt and may silently stop matching those datasets.

A missing configured snapshot permits first startup, but an existing empty, malformed,
unsupported-version or invalid dataset snapshot now prevents startup. Preserve the
file, investigate the storage failure and restore a known-good backup or the authoritative
configuration; deleting it would discard the detectors. A valid explicit empty dataset
map represents a cleared library. Runtime store replacement validates the whole candidate
before replacing its state and writer; failed loads retain both. Pending unsaved changes
must reach the existing writer before it can be replaced or detached.

This restoration guarantee applies to the EDM store; identifier and allowlist restoration
is described above. Named DLP policy restoration and the atomic persistence of a received
configuration bundle require separate validation.

## Actions and account scope

| Action | Current behavior on a qualifying match |
|---|---|
| Observe | Record a finding and permit the upload |
| Record a warning (`warn`) | Permit the upload and record a warning in DLP Findings. |
| Block | Interrupt the upload; the HTTP handler returns 403 |
| Stop upload (HTTP 401) (`authenticate`) | Stop the upload and return HTTP 401 to API clients, with decision `dlp_blocked` and `dlp_action` `stop_upload`. The policy and DLP Findings record the action as `authenticate`. |

For a rule with several selected identifiers, any identifier reaching the policy's minimum
count (**Values needed to act (min)**, `min_count`) can trigger it. The count is of different
values in one upload: a card number written ten times, in any spelling, is one. An upload with
fewer is permitted and recorded as `observe`. Past 16,384 different values in one upload, a
repeated value may be counted again. Across triggered rules, the strongest action wins:
`block` > `authenticate` > `warn` > `observe`.
Both the 403 and 401 actions end the request, even for a user who has already signed in.
The 401 response does not start a sign-in flow or replay the upload. If the user signs
in and sends it again, the Edge evaluates the new request under the current DLP policy.
It stops the upload again if the same refusal rule applies. [East-West step-up](east-west-policy.md)
governs access to a destination and does not grant an exception to DLP.

The default instance scope is **any**. **Corporate** and **personal** scopes can exclude an
account only when its destination-bound identity has been independently verified. An
unknown account matches **both** scopes, including when tokens or organization domains
are missing. This retains the configured inspection and action; unknown identity alone
does not block an upload whose content does not trigger the rule.

The current SWG extracts account hints from request Bearer tokens and cookies for
visibility, without verifying the SaaS signature, issuer, audience or destination binding.
It therefore treats the destination account as unknown for DLP: corporate and personal
rules both apply to their matched destinations. A configured company domain, authenticated
DSSE tenant/user/device, or a destination hostname does not prove the receiving SaaS
account. One exception is set on the rule: with `company_account_record_only`, an upload that the Edge itself
restricted to the organization's account, or that goes to the organization's own SharePoint host, is recorded
and not stopped (see [SaaS tenant restriction](saas-tenant-restriction.md)). Account
hints in decision metadata carry `ai_identity_trust=unverified_request_hint`; DLP events
carry `dlp_account_trust` and the findings API returns `account_trust` with the same value.
Historical account hints are also unverified. None is verified account evidence.

Optional composite DLP conditions can raise device risk after a pattern of detections.
Their personal/outside destination filter also includes unverified accounts; the configured
count, diversity, destination and time-window requirements still apply.
Subsequent risk-based access policy determines the consequence; recording risk does not
by itself mean every future connection is blocked.

The Edge that made the detections applies the risk at once and reports it to the control
plane, which shows it in **Devices**, sends it to every Edge and records
`device_risk_changed` with the actor `system:dlp`. While the control plane cannot be
reached, the Edge keeps applying the risk, across a restart too, and reports it when the
connection returns. The risk stays until an administrator chooses **Risk: Normal** for the
device; detections that meet the condition again raise it again.

## Content and enforcement limits

A body of up to 4 MiB whose length the client declares is read whole and inspected before any
of it is sent on. It is inspected as it was sent and as the text it carries, once these are
undone: JSON string escapes, form encoding, base64, protobuf, Office and PDF files, and the message framing of gRPC,
gRPC-Web, and Connect, including gzip-compressed messages. A value that shows both ways is
counted once. A body in which no text is found this way, such as an image, is forwarded without
inspection.

A longer body, or one whose length is not declared, is inspected as it passes and only as it was
sent: a value inside one of the forms above can be missed there, and so can text in a body whose
type and first 512 bytes do not show it to be text. Such
text-like bodies use a streaming scanner or a guarded reader for interrupting rules.
The guard withholds the detection window, but earlier cleared bytes may already have
reached the destination. A blocked streaming request is not an atomic rollback of the
whole upload; confirm receiver-side behavior for the application you intend to protect.
With a minimum count above 1, the values before the one that reaches it may be among those bytes.

Unwrapping goes six levels deep and stops after 32 MiB of text. A body that carries more, or a
compressed part that is broken, is inspected as far as it could be read, and its findings are marked
`at_least`. It is then forwarded, and the Edge's log says that it was not fully inspected. With
`-dlp-block-uninspectable-files` and a policy that stops uploads it is refused instead.

Bodies that wait for a decision have enabled-by-default resource protection:

| Edge startup setting | Default | Scope |
|---|---:|---|
| `-dlp-retention-per-stream-bytes` | 67108864 (64 MiB) | One upload |
| `-dlp-retention-process-bytes` | 536870912 (512 MiB) | All waiting uploads in one Edge process, across tenants and ingress paths |

`0` selects the corresponding protected default; it does not disable protection.
Negative values, a per-upload value below 512 KiB, or a process value smaller than
the per-upload value are rejected at startup. These are resource protections, not
limits on total transferred bytes, connection count, bandwidth, or session lifetime.
A long upload whose undecided portion stays small can exceed 64 MiB in total.
The defaults allow a substantial unresolved value while bounding one upload's
resource consumption and the combined impact of concurrent uploads. Administrators
can adjust both to the capacity and concurrency of each Edge node.

A body or a WebSocket message that is read whole reserves its buffer as it grows, then what
decompression and unwrapping take, and for a WebSocket message the frames that wait, until it has
been sent on or refused. Without room it is refused under a policy that stops uploads; under
**Observe** and **Record a warning** it is sent on and inspected as it passes, a compressed one
by decoding it beside. A per-upload value
smaller than the bodies you expect therefore refuses them. A message longer than 4 MiB is charged
for its first part and for its guard separately. A file upload that is not compressed is held up to
32 MiB and is not charged.

Each active guard reserves 512 KiB for bounded body working buffers, in addition to
the actual encrypted spill bytes. Every spill frame includes its header and
authentication tag: 40 bytes beyond its plaintext payload. Consumed frames remain
charged until in-place compaction and truncation succeed. Allocation is reserved
before writing; an upload that cannot obtain its reservation is refused before its
undecided bytes are forwarded. Other uploads can continue within their reservations.
These amounts do not bound classifier metadata, the process's total memory usage,
the Observe scanner, or Office/PDF/multipart extraction described below.

Normal EOF, detection refusal, resource refusal, source errors, and explicit Close
release the guard's buffers and confirmed reclaimed spill bytes. Callers that stop
reading early must close the body; the Edge handler owns that cleanup. Spill files
are unlinked before storing data on Linux/macOS, and use OS delete-on-close on
Windows, so abrupt process exit does not leave body files. Windows may leave an
empty private temporary directory after abrupt exit. No named-file fallback is
used when these protections are unavailable. If file reclamation cannot be confirmed,
the reservation stays charged and appears as unreleased bytes; it is not made
available to other uploads.

The effective settings are logged at startup. Deployment operators with fleet
configuration read access can inspect `GET /admin/dlp-retention-status` for the
effective limits, reserved bytes, active guards, and unreleased bytes on that Edge
process. These settings are not tenant DLP rules.

Resource refusal records `dlp_inspection_resource_exhausted`, without claiming a
secret was detected or requesting another identity check. If response headers have
not yet been sent, the Edge returns 403 with an inspection-resource explanation.
An upstream service can send an early response while an upload is still in progress;
if the resource limit is reached later, the guard still stops undecided bytes and
records the refusal, but cannot replace response headers already sent to the client.

### WebSocket messages

Where a DLP policy applies to a WebSocket, each message the client sends is inspected as one
upload: a finding is recorded per message, and a value split over two messages is not put back
together. The Edge opens such a connection without WebSocket extensions, so messages are not
compressed. A message of up to 4 MiB is read whole and inspected as a body of that size is; a
longer one is inspected as it passes, and if declared binary only when its first 512 bytes are
text. Messages in which no text is found, such as audio, are forwarded without inspection.

**Block** and **Stop upload (HTTP 401)** end the connection. The end of the stopped message is
never sent, so the destination does not receive it as a message, and the client is told with
close code 1008. What the user sees is up to the application, which may reconnect.

A change to the policy applies from the next message on a connection that is already open.
Selecting a policy on a rule for the first time applies to connections opened afterwards.

### Compressed uploads

An upload with a `Content-Encoding` of `gzip`, `deflate`, `br`, or `zstd` is held, decoded for
inspection, and forwarded as it came. The limits and the `-dlp-block-uninspectable-files`
behavior for files, described below, also apply to an upload that does not decode or that
exceeds the limit when decoded; when it is forwarded, the part that did decode is still
inspected. An upload in any other coding is inspected as it was sent.

### Files

An Office Open XML file or a PDF is recognized by its declared type, its name in a form, or its
first bytes, and also inside base64, protobuf, a gRPC message, or a WebSocket message of up to
4 MiB. Under a text type and without a declared length it is not recognized.

A PDF holds pieces of text at positions, not words or table cells. DSSE reads where each piece stands, so a number
in one cell is not joined to the next cell, a new line starts a new line, and digits written one to a box are read as
one number. Text in forms and filled-in fields is read too. A page that is only a picture has no text to read.

Recognized Office Open XML, PDF, and multipart uploads use bounded buffering and text
extraction. This is not OCR or complete inspection of arbitrary archives, binary formats,
embedded objects, or every part of an encrypted document. Extraction and size limits
can leave content unexamined; a file that was let through unread is recorded in DLP Findings. Malformed multipart data, failed extraction of a recognized
part, and extraction-budget exhaustion are reported as inspection failures. What could be
read before the failure, and the other parts of the form, are still inspected. Unsupported
binary parts can still be skipped, so inspecting other parts is not proof of full coverage.

The default `-dlp-block-uninspectable-files=false` forwards oversized buffered files and
files whose extraction fails, with service-log warnings. Setting it to `true` blocks
those paths when an interrupting DLP policy applies. It does not convert every unsupported
format or skipped multipart part into a denial. Confirm the effective process flag;
the presence of a Block policy alone does not change this default.

**DLP Findings contains detections, not a complete scan ledger.** Ordinary unscannable
bodies do not produce a per-request skipped-scan finding. No finding can mean no match,
no applicable policy, or no inspection. Findings carry types, the number of different values
(`at_least` marks an upload that was not inspected to its end; `count_basis` is
`different_values`, and empty for findings of 0.5.3 and before, which counted every occurrence
and are shown without a number) and context rather
than the matched value; context can still identify a user or destination. See
[Audit logs and data handling](audit-and-data.md).

## Reading DLP findings

The summary counts detection **events**. It shows HTTP 401 refusals separately from the Block action. One upload event with both an email and a
card counts once in the total and once in each identifier filter; adding the filter
counts does not give the event total or the number of matched values. **Showing** is
the number of rows returned. The configured aggregate query covers the last 30 days
and examines at most the latest 20,000 inspection records before applying the DLP
filters. The response defaults to 200 rows. These bounded counts do not describe the
entire retained history. Use the log search/export tools for further investigation.

A configured findings-store failure now returns HTTP 503. The Console displays Retry
instead of showing an empty or smaller local cache as a successful result. It also
refuses malformed results or results for another organization, and ignores obsolete
responses after navigation or another request. A valid empty result still shows the
normal no-detections message.

A file that was let through although it could not be read has a row of its own: the action is
`not_inspected`, no identifier is listed, and `reason` is `too_large` or `not_opened` (it has a
password, is broken, is one piece of a larger file, or is an archive or another kind of file that is not read). `summary.total` includes these
rows and `summary.by_action.not_inspected` counts them. Their inspection event is
`dlp_not_inspected`. Pictures, video and other content that is not scanned leave no event, and the
later pieces of a file sent in several requests leave none either. If a policy was deleted or its name cannot be read, the
recorded policy ID is displayed. That current name is not a historical name snapshot.

Inspect original `inspection_events` records in **Logs & Audit** to correlate the
identifier types, decision ID, user/device and destination. These detection records
are distinct from administrator configuration audits; merely reading the findings
page does not constitute a configuration mutation. Event append remains best effort:
an upload in Observe mode is not interrupted by a logging failure. Check service
logs and storage health, and verify forwarding and retention across your deployment.
A surviving local JSONL record does not prove independent control-plane delivery.

## Acceptance checks

Use a unique synthetic keyword such as `DSSE_DLP_DEMO_ONLY_7F29` in a custom classifier;
do not use a real credential or personal record. Preserve the rule and revision with results.

| Check | Evidence to collect |
|---|---|
| Matching vs nonmatching text | Response, receiver bytes, matching rule, action, finding |
| Observe / Record a warning / Block | Permitted warning behavior versus actual interruption |
| Any / corporate / personal / unknown | Account evidence and whether the scoped rule applies |
| Known-safe exception | Suppressed exception and an unsuppressed nearby test value |
| PDF / OOXML / multipart | Actual extracted test content; include an unsupported part |
| Oversized or unextractable file | Effective flag, service warning, and receiver outcome |
| TLS bypass or unattached policy | Deliberately uncovered control case, recorded as such |

These are test instructions, not a report that these cases passed on your deployment.

Implementation: [policy actions](../dlp/policy.go), [detectors](../dlp/identifiers.go),
[upload hook](../cmd/dsse-edge/swg_http_egress_dlp.go),
[account classification](../cmd/dsse-edge/dlp_instance.go), and
[file extraction](../fileextract/extract.go).
