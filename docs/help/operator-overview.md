# Overview (operator)

**Overview** is where an operator lands after signing in, outside any tenant. It shows the tenants you run, the
seats you can still give them, the agent releases they are offered, and the DSSE Edges your devices connect
through.

## Tenants

Above the list, a note says that devices are enrolled into a tenant, never into your own organization: for your
own company's devices, create a tenant in **Tenants**, as for a customer's.

One row per customer tenant; your own organization is not listed. Each row shows the tenant's **Status**
(**Active**, **Suspended** or **Archived**) and its **Setup**. Select the **Setup** badge to open the tenant's
setup checklist; [Tenants](tenants.md) explains the badge and the checklist. **Enter tenant** takes you into the
tenant (below). A tenant that has not delegated its management to you shows **not delegated** instead.

## Capacity

- **Given out**: the seats given to tenants, in total.
- **Left**: the seats licensed and not yet given out. It reads **No licence** when no licence is in force, and
  a sentence below then says which case this is: licensing is not enforced on this deployment, so nothing
  limits how many devices a tenant enrols; or no licence is in effect, so no tenant can enrol a new device.
- The table lists the tenants that have seats or enrolled devices:
  **Allowance** (the seats given, or **none**) and **In use** (enrolled devices; connectors hold a seat too and
  are counted separately, for example "3 (2 devices, 1 connector)").

**Open Licensing & Seats** opens the screen where licences are applied and seats are given out.

## What you are distributing

For each tenant:

- **Devices can update to**: each kind of device that has an agent release published for the tenant, with the
  release's version (for example **Windows (64-bit) 0.5.2**), or **nothing**. A release published for every
  tenant appears on every row.
- **Waiting for its file**: releases published for this tenant whose installer file has not been uploaded yet,
  shown the same way. Devices are not offered such a release until the file is there.
- **not delegated**: the tenant has not delegated its management to you, so its releases cannot be read.

The line above the table counts **Published** (added up over the tenants), and, when there are any,
**Not delegated**. **Open Agent Releases** opens **Agent Releases**.

## Your machines

The deployment's DSSE Edges, as they report in, grouped under the name of their region. Each row shows the
server's name and address, **Settings**, **Rules in effect** (the rules that server enforces, for all tenants
together) and **Last heard from**. **Settings** is one of:

| State | Meaning |
|---|---|
| **In effect** | The server holds the current settings. |
| **Catching up** | It holds older settings and has not picked up the latest yet. |
| **Nothing applied yet** | It has reported but not applied any settings yet. |
| **Reported a problem** | Its last attempt to apply the settings failed. |

Before any server has reported, the panel says **No machine has reported yet.**

## Backup

When the whole deployment was last backed up. A backup is taken on the server with `dsse-install -backup`; see
[Backup and restore](backup-and-restore.md). Until one has been taken, the panel says **No backup is recorded.**

Only the time is shown. Check where you keep the file that it is still there.

## Enter a tenant

**Enter tenant** reloads the Console inside that tenant. The header shows its name, a banner says you are
operating within it and that every change is audited, and the navigation shows the tenant's screens. **Exit
tenant** on the banner brings you back to this screen.

## Notes

- Only operators see this screen, and only outside a tenant. Inside a tenant, **Overview** is that tenant's own.

## More

- [Organizations](../organizations.md): creating a tenant and giving it what its devices need, step by step.
- [Updating a fleet](../agent-updates.md): signing and publishing agent releases.
- [Backup and restore](backup-and-restore.md): saving the deployment to one file, and putting it back.
- [Tenants](tenants.md): the setup checklist, delegation, deleting and erasing.
- [Licensing & Seats](licensing-and-seats.md): licences, seats, and who can enrol.
