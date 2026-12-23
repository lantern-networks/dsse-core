# Logs & Audit

**Logs & Audit** is where you read what happened in this tenant: the decision on each connection, what
administrators changed, what inspection found, and what connectors and devices reported. It also exports
records and holds the settings for how long they are kept. It has three tabs: **Logs**, **Storage & retention**
and **Exports**.

## Logs

Choose what to read under **Stream**:

| Stream | What it records |
|---|---|
| **Access decisions** | Each connection: who, to where, the decision and why. |
| **Admin audit** | What administrators changed, sign-ins, and the operator's work in this tenant. |
| **Inspection / DLP** | What inspection found, such as DLP matches. |
| **AI tool calls** | Tools AI agents called, and the decision on each. |
| **Human approvals** | Approvals requested and given. |
| **Delegated grants** | Access delegated to service accounts. |
| **Connector** | Connectors connecting, reporting and disconnecting. |
| **Device state** | What devices report: disk encryption, firewall, OS and the signed-in user. |

The newest records come first, 100 at a time; **Load older** reads the next 100. The line under the list says
how many of the matches are shown. On **Access decisions**, a box above the list counts the decisions among the
records shown, with the share allowed. The **Decision** column reads **Allow**, **Deny**, **Challenge** (sign-in
was asked for) or **Bypass** (not intercepted), and **Why** gives the reason and the rule that decided.
**Identity** names the user the record is about. When the record also names the user's source, the user is shown by
their name in **People & Service Accounts** with the source in parentheses, and the recorded ID on hover; without
an entry there, or for an Analyst, who cannot read that list, the recorded ID is shown. The account the traffic
came from (on a device, its OS account) is shown beneath when it is another name.

Narrow the list with the fields above it, then select **Apply**; **Clear** removes them. **Search** finds text
anywhere in a record, ignoring upper and lower case. **User**, **Device** and **Destination** match part of the
value, ignoring case, and **User** takes the name the list shows as well as the recorded ID or OS account. When
more than 50 people have what you typed in their name, you are asked for more of the name.
**Region** needs the region's whole name. **Decision** and **Destination** are offered on
**Access decisions** and **AI tool calls**, and **User** on every stream but **Admin audit**. With **Region** set,
records that carry no region are left out, and a line says how many. **From** and **To** take whole days in the
tenant's time zone, and both days are included.

**Details** opens one record with its fields grouped. On an access decision it also lists the related
records, such as an approval or an inspection finding. **View raw** shows the record as stored.

On **Admin audit**, **Admin** names who acted. A change the operator made inside this tenant is marked **on
your behalf**; a record with no administrator reads **System**. A device risk raised by a DLP policy is recorded
as **Device risk changed** by **DLP policy (automatic)**. This stream has no **User** field: to find what
one administrator did, type their name or email in **Search**. An operator
outside any tenant also has **Audit scope**: **Current organization** (their own) or **Agent distribution
catalog records**, the record of versions published for every tenant.

## Storage & retention

- An estimate of storage, from the number of access decisions in the last 24 hours.
- **Legal hold**: **Place legal hold**, after you confirm, keeps every log of this tenant until **Release
  hold**. While it is on, none of this tenant's logs is deleted or moved to the external archive, by retention
  or by hand.
- **Audit integrity**: **Verify chain** checks this tenant's audit records in the external archive: that each
  segment links to the one before and that none is damaged. Without an external archive, it reads **No external
  archive**, as there is nothing to verify.
- **Retention (per stream)**: how many days each kind of log is kept on the deployment's own storage before it
  is moved to the external archive. Unless changed, audit, approval and delegation records are kept for 365
  days and the others for 30. It is one setting for every tenant of the deployment, so only an operator outside
  any tenant can change it; everyone else sees the periods in force. Choose the **Stream**, enter **Days (0 =
  forever)** and select **Save**, or **Reset to default**.
- **Legal hold** and **Retention (per stream)** are available on a deployment installed with an external
  archive. Without an external archive, both read **Available on a deployment installed with an external
  archive. This deployment has none.** Logs are not deleted as they age; they stay on the deployment's own
  storage.
- **Manual hot-log deletion** deletes one kind of this tenant's logs from the deployment's own storage: every
  record before the start of the day chosen in **Delete before this date (UTC)**. **Preview rows** counts what
  would be deleted, and **Confirm permanent deletion** deletes it after you confirm. Copies already in the
  external archive stay; records not yet moved there are lost. It cannot run during a legal hold, or for a day
  after today (UTC).
- An operator outside any tenant also sees **External archive health**: whether the external archive can be
  written and read, and what is waiting to be moved to it.

## Exports

The tab lists this tenant's exports. A tenant with none reads **No exports yet.**; start the first one with
**+ New export**.

1. Select **+ New export**.
2. **Log**: the kind of log. **Format** is NDJSON.
3. **From** and **To**: the first and last day, both whole days in the tenant's time zone.
4. Select **Create export**. The export runs on the server; **Refresh** updates its status.

**Status** reads **Waiting**, **Running**, **Completed**, **Failed** or **Cancelled**. When it has finished, **Download** saves it as a compressed file (`.ndjson.gz`). **Cancel** stops an export
still waiting or running, after you confirm. **Details** shows its period, progress and the number of records
written.

## Notes

- Times in the logs are shown in the tenant's time zone, to the second, and the **From** and **To** days, on
  **Logs** and in an export, are days in that time zone too. The deletion date is in UTC.
- The list and exports read the records still kept on the deployment's own storage. Records already moved to
  the external archive no longer appear in either.
- On **Storage & retention**, everything but the estimate needs an administrator's role. An Analyst can cancel
  only the exports they created, and an Auditor none.
- Inside a customer's tenant, the operator sees that tenant's records, and the tenant sees in **Admin audit**
  what the operator did there.

## More

- [Audit logs and data handling](../audit-and-data.md): what each record contains, finding and correlating an
  event, retention, archive verification and exports.
