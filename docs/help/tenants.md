# Tenants

**Tenants** lists the customer tenants on this deployment: their state, where they are served, their devices and
seats, how far each one's setup has got, and whether they have delegated their management to you. Tenants are created, edited,
deleted and, after a contract ends, erased here. Only operators see this screen, and only outside a tenant.

## What the list shows

| Column | Meaning |
|---|---|
| Tenant | Its display name. Your own organization is not listed. |
| Status | **Active**, **Suspended** or **Archived** (see [Edit a tenant](#edit-a-tenant)). |
| Plan | The plan written on the tenant, if any. |
| Home region, Allowed regions | Where it is served by default, and the regions its traffic may pass through. A dash under **Allowed regions** means any region. |
| Devices | Its enrolled devices, not counting disabled ones. Connectors hold a seat too and are not counted here. |
| Seats (in use / given) | The seats it uses (devices and connectors), and the seats given to it on **Licensing & Seats**; **none** when it has been given none. **over** marks a tenant that uses more seats than it was given. |
| Setup | How far its setup has got, and **not delegated** when it has not delegated its management to you. |

The **Setup** badge shows a count such as 9/12 (the items that are set, out of those checked) and one of these
words:

| Badge | Meaning |
|---|---|
| **working** | Everything the tenant needs in order to work is set. |
| **not working yet** | Something it needs is missing; the checklist names it. |
| **stops in N days** | Its inspection CA expires in N days. When it does, the tenant's devices can no longer connect. |

Select the badge to open the tenant's setup checklist: one row per item, with what it does, its state (**Set** or
**Not set**) and a button. Most buttons enter the tenant and open the screen where the item is set, such as
**Open Certificates**; they are offered only for a tenant that has delegated its management to you.
**Access rules** counts the active rules on **Internet Access** and **Connector Access**. **Joining token**
counts the enrolment tokens that can still be used.

## Create a tenant

1. Select **+ Add tenant**.
2. **Display name**: the name everyone sees. The identifier behind it is issued automatically.
3. **Time zone**: the zone the tenant's reports and log times are read in.
4. **Home region**: the region it is served from by default, or **— not pinned —**. **Allowed
   regions**: the tenant's traffic passes only through the regions ticked; with none ticked, any region may be
   used. All are ticked at first.
5. **Who runs it**: **We run it for them** (the default) lets you work inside the tenant. With **They run it
   themselves**, you cannot read or change its settings. **We run it for them** can be chosen only here: once the tenant exists,
   only its administrators can let you run it.
6. Optional. **Their first administrator (email)**: an invitation is made for this address. Nothing is emailed.
7. Select **Create tenant**.

With an address, **Invitation created** shows the message to hand over (**Copy message**, **Copy link only**).
The link works once, for 24 hours. For a tenant you run, **Issue a new link** replaces it; a tenant that runs
itself has no **Issue a new link**. **Done** then opens the setup checklist
(without an address, the checklist opens straight away). If the address cannot be invited, for example because
it already administers another tenant, the dialog stays open with the reason: enter another address and select
**Invite**, or **Finish without inviting**. The tenant exists either way.

A new tenant starts with one **Internet Access** rule that allows and inspects everything. Its device identity
and inspection CAs are set inside it, on **Certificates**.

## Enter a tenant, and who runs it

**Enter tenant** enters the tenant: the Console reloads inside it, a banner says every change is audited, and
**Exit tenant** brings you back to **Overview**. It is offered only for a tenant that has delegated its
management to you; for any other, the **Setup** column shows **not delegated** and there is no **Enter tenant**.
One act is allowed without the delegation: inviting the first administrator of a tenant that has none. In its
setup checklist, select **Invite their administrator** on the **Their administrator** row, enter **Their first
administrator (email)** and select **Invite**; **Invitation created** shows the message to hand over.

The **Who runs it** row of the checklist shows the delegation. **Hand back** stops you running the tenant, and it
runs itself; give it an administrator of its own first (the **Their administrator** row). Once the tenant
exists, only its administrators can let you run it, on its **Operator access** screen; for a tenant that has not let you, the
row says so and has no button. Every change is recorded.

## Edit a tenant

**Edit** changes **Display name**, **Time zone**, **Status**, **Plan (optional)**, **Home region** and **Allowed
regions**; then **Save changes**. **Home region** is chosen from the list, or **— not pinned —**. Under **Allowed
regions**, tick each region the tenant's traffic may pass through; with none ticked, any region may be used. The
time zone can also be changed inside the tenant, on **Tenant settings**.

**Suspended** and **Archived** have the same effect: the tenant's administrators cannot sign in, no
administrator can be invited, and no new device can enrol. An administrator who is signed in is stopped at their
next action, and the tenant's API tokens stop working. Devices already enrolled stay protected, and nothing
is deleted. **Active** lifts it.

## Delete, then erase

Deleting and erasing are two acts with two buttons.

- **Delete** deletes the tenant after you confirm, and cannot be undone. Its administrators' accounts, sessions
  and API tokens go with it, its devices are no longer accepted, and its certificate authorities stop issuing.
  Its records (logs, audit, device ledger and the like) remain, and it moves to **Deleted tenants**.
- **Erase records…** on a deleted tenant erases its logs, audit trail, device ledger and every other record it
  left, on every server. Type the tenant's name as asked, then select **Erase records**. It cannot be undone.
  Its name is erased as soon as the erasure is ordered, and the tenant is listed as **(name erased)**; the date
  it was deleted, and who erased it and when (in your own records), remain.

**Records** reads **Still held**, **Erasing** (with how many servers have confirmed), or **Erased** once every
server that held its records confirms. Logs already moved to the external archive are not part of the erasure;
handle them under that archive's own retention policy.

A tenant under a legal hold can be neither deleted nor erased: release the hold first, on its **Logs & Audit**
screen.

## More

- [Organizations](../organizations.md): creating a tenant and giving it its authorities, step by step.
- [Administrator access and customer delegation](../administration.md#delegated-operation-inside-a-customer):
  delegation, and the time-limited permission for irreversible acts.
- [Interrupted tenant erasure](../tenant-erasure-recovery.md): when an erasure does not complete everywhere.
