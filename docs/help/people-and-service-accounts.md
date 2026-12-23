# People & Service Accounts

**People & Service Accounts** lists the people your organization knows and the automated accounts that act in
it: service accounts, AI agents and workloads. It has three tabs: **People**, **Service accounts** and
**Activity**. A deployment that runs in lab mode also shows a **Delegations** tab and the **Allowed tools** of each
service account; other deployments do not show them. Nothing here lets anyone in by itself: access is decided by
sign-in and by the rules in **Internet Access** and **Connector Access**. Rules that name people do read the
**People** list, though (see [Rules that name people](#rules-that-name-people)).

## People

People normally come from an import of your IdP or HR directory, and the tab shows those imports. A directory
saved as a file can be imported on this tab, and a person can also be added by hand.

At the top, a banner counts the sources people came from. It says **healthy** when every source has imported
within the last day. Otherwise it shows another state: a source has not imported for more than a day, its last
import failed, or it has no import at all. People added by hand are not judged by imports: when they are the only
people on the list, the banner says **Only people added by hand**.

**Sources** lists each source with its **Total**, **Active** and **Expired** people and its **Last import**;
**Recent import** shows the last three imports, with how many people each added or updated (+) and took off (-).

**Identities** lists the people, except those removed, with a search box over name, subject, email, department
and source:

| Column | Meaning |
|---|---|
| Person | The display name, or the subject when there is none. |
| Email | As the source gave it. |
| Dept | As the source gave it. Rules use it as the person's IdP group (see below). |
| Source | Where the person came from. People added by hand read **Added by hand**. |
| Last seen | As the source reported it. |
| Status | **Active**, or another state such as suspended. |
| Risk | **Normal**, **Medium**, **High** or **Critical**. The selector at the end of the row changes it. |

A person's risk is used for these connections:

- from a device whose operating-system account is assigned to that person on **IdP integration**;
- from a browser signed in as that person through your IdP.

A rule with **Apply only when risk is at least** compares it. When the device also has a risk of its own (set on
**Devices**), the higher of the two counts. A connection from a device nobody is assigned to is judged by the
device's risk alone.

When your role cannot read risk, the tab says so, **Risk** reads **Unknown** and the selector is not shown.

### Import people from a file

1. Select **Import from a file**.
2. **Source**: the name of the source the people come from, such as the name of your HR system. The field offers
   the sources already on the list. **manual** cannot be used: it is the source of the people added by hand.
3. **File (CSV or JSON)**: a CSV file whose first row names its columns. The columns `id` and `subject` are
   required; `email`, `display_name`, `department`, `status` and `expires_at` are read when present, and other
   columns are left out. A JSON file holds a list of people with the same fields, or an object with that list under
   `identities`.
4. Optional: tick **Take people who are not in the file off the list**. People of the same source who are not in
   the file are then taken off the list.
5. Select **Import**. Nothing is changed yet: the Console asks you to confirm, with the number of people the file
   adds or updates and the number it takes off the list. Select **Import** again to import.

A person already on the list under the same ID is updated. The import appears under **Recent import**.

### Add a person by hand

1. Select **Add manually**.
2. **ID**: an ID no one else on the list has, removed people included.
3. **Username / subject**: the subject the identity provider gives the person. A connection from a device counts
   as this person's only when this is exactly the subject assigned to the device's OS account in
   **IdP integration**.
4. Optional: **Email**. Choose **Status**: **Active** or **Suspended**.
5. Select **Add person**.

A person added by hand has no department, so no rule that names an IdP group matches them. To assign them to a
device's OS account on **IdP integration**, use **Advanced: enter verified IDs**.

**Remove** takes a person off the list after you confirm. The record is kept, so its ID cannot be used again.
A removed person counts as unknown to rules that name people (see below). A person who is still in an imported
directory comes back at its next import.

### Rules that name people

A rule whose source is a person or an IdP group sees, on a connection from a device, the person assigned to the
device's OS account in **IdP integration**. That person must be on this list as **Active**, under the same
subject; their IdP group is their **Dept**.

A rule names a person together with their **Source**. On connections from devices, a person with the same subject
from another source is someone else, and a rule naming one never matches the other. The person at a device is the
one imported by the provider the assignment was made in. When that provider did not import them, they are the
person from a source other than an IdP, such as a person added by hand; a person imported by another provider
never is.

On connections through the browser door to a published application (see **Applications**), the person is found
the same way, except that the provider is the one on **IdP integration** whose **Issuer URL** is that of the
provider the browser signed in with, in place of the one the assignment was made in. When no such provider is
registered, an **Allow** rule that names a person does not let the connection through. A **Deny** or
**Authenticate** rule that names a person applies to connections through the browser door from anyone signed in
with the same subject, whatever their source, and whether or not such a provider is registered.

When two or more sources other than an IdP list the subject, the person counts as unknown, and so does a person who
is removed, suspended or not on the list. An **Allow** rule that names people does not let an unknown person's
connections through, but a **Deny** or **Authenticate** rule that names people still applies to them.

## Service accounts

The list shows each **Account**, its **Type**, **Owner**, when it **Expires**, its **Risk** and **Status**.

1. Select **+ Add account**.
2. **ID** and **Name**. **Type**: **Service account**, **AI agent** or **Workload**.
3. **Owner**: the person accountable for the account; the field offers the active people on **People**. A name
   that is not an active person there (by ID, subject or email) is refused. While **People** is empty, the name is
   not checked, and the screen says so when the account is added.
4. Optional: **Expires**. Left empty, the account does not expire.
5. Optional: **Applications it may use**. The tenant's applications are listed to choose from; when none is
   chosen, the account may use any application.
6. **Status**: **Active** or **Suspended**. Select **Add account**.

Adding an account under an ID that already exists asks you to confirm, then replaces that account with what you
entered. The ID of a deleted account cannot be used again.

**Edit** on an account's row changes its name, type, owner, expiry, applications and status; its ID stays. Select
**Save**. **Delete** asks you to confirm, then the account stops working on every DSSE Edge and leaves the list.
It cannot be undone.

**Risk** is worked out from the account's record: whether it has an owner, whether it expires within 90 days,
whether it is limited to particular applications, and whether it has been used in the last 30 days.

## Activity

**Recent tool calls** (**When**, **Account**, **Tool**, **Result**) and **Recent approvals** (**When**, **Who**,
**Decision**) list what has been recorded; nothing on this screen adds a record. **Recent approvals** are approvals of
an agent's actions, not the sign-in approvals on **Access Approvals**. When more exist than are
shown, the tab says how many it shows.

## More

- [Service accounts in the Console](../service-accounts.md): save outcomes and the tool boundary.
- [Delegations and activity](../delegations.md): saving and revoking delegations, and the Activity tab.
- [Rules that name people](../device-user-authentication.md#rules-that-name-people): who a rule naming people sees.
- [IdP integration](idp-integration.md): assigning people to the OS accounts on devices.
