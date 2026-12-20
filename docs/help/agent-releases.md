# Agent Releases

**Agent Releases** shows which version of the agent each kind of device is offered, and when and in what order
devices install it. The operator publishes new versions here. A tenant's administrators decide whether their
devices follow each new version or stay on a version they name, and when and in what order devices install.

## What the list shows

Three settings sit above the table, each with **Change**: **When updates may install**, **The version this
tenant runs** and **Rollout order**. The table has one row for each kind of device: Mac (Apple silicon),
Mac (Intel), Windows (64-bit) and Windows (Arm).

| Column | Meaning |
|---|---|
| **Version** | The version published for that kind of device. Inside a tenant, **This tenant's own version** under it means the version was published for this tenant only. |
| **State** | **Being distributed**: devices are offered this version. **Waiting for the package**: the version is published but its package has not arrived, so devices still get the previous version, as the line under the version says. **Nothing published**: no version yet. |
| **Stops being offered** | After this date devices no longer install this release. A version this server signs is offered for 180 days from publishing. |
| **Lowest version this server will publish** | This server will not sign or publish an older version for that kind of device. This includes a release file signed elsewhere. |
| **The installer** | **Download** saves the package of the version being distributed, to install the agent on a new device. The browser checks its size and checksum first and refuses to save one that does not match. |

## When updates may install

Until this is set, the line begins **device defaults:** and lists them. By default a device installs
between 02:00 and 04:00 on its own clock, on mains power and with nobody using it; a Mac also waits for 10
minutes without input. After 14 days a device installs whatever the hours and conditions. **Change** sets this
tenant's own rule:

- **From** and **Until** are the device's local time, and they replace the device's own hours. A window may
  cross midnight, such as 22:00 to 05:00. With nothing set, the form starts at the device defaults, 02:00 to
  04:00, so saving it unchanged changes nothing. To allow installs at any time of day, set 00:00 to 23:59.
- Every device waits until it is on mains power and nobody is using it, whatever is set here. A locked
  screen, a disconnected session or nobody signed in counts as nobody using it.
- **Minutes with no activity first** can only add to what a device already requires.
- **Install anyway after (days)**: once this many days have passed, a device installs whatever the hours and
  conditions. It replaces the device's 14 days; 0 keeps the 14 days. The days count from when the device's
  group may start (see [Rollout order](#rollout-order)), not from when that device first saw the version, so
  a device that was switched off for longer installs as soon as it next checks.

## The version this tenant runs

- **Follow what this deployment offers**: devices move to each new version published for them, within the
  rollout order and the installation hours.
- **Run a version we name**: devices take only that version. Where it is the version offered for their kind,
  they update to it; where it is not, they stay on the version they have. Naming an older version does not
  move devices back to it. Type the version as the **Version** column shows it.

The line says **held here** when the named version is offered for no kind of device. When it begins with
**Updates paused**, no device of this tenant installs an update, and the **Updates** line reads **Paused**.
**Resume updates** asks why updates resume, keeps the reason in the audit log, and lets devices update again as
**When updates may install** and **Rollout order** say.

## Rollout order

Device groups, assigned in **Devices**, can start at different times. In each row, type a group's name as
**Devices** shows it (the groups devices are in are listed under the rows) and the number of days after a
version is released before that group's devices may start; 0 starts at once. **+ Add a group** adds a row and
**−** removes one. A device in no listed group waits as long as the slowest group, unless the line names a
delay for other groups.

With no order saved, every device may start as soon as a version is released. To remove a saved order, empty
every group name and save. After a group's start, the installation hours and conditions still apply.

Renaming a group in **Devices** carries its place in the order to the new name. A group the order names cannot
be deleted until it is taken out of the order.

## Publish a version (operator)

1. Select **+ Publish a version**. The first line of the dialog says whose devices it publishes for.
2. **Package file**: the `.pkg` or `.msi`. The kind of device and the version are guessed from its name; check
   both.
3. **Signed release file**: the release file signed with the deployment's update-signing key. It is required
   (marked \*) when this server holds no signing key, and outside any tenant a warning above the table says so;
   otherwise it is optional. With a signed file, the kind of device, version and download address written in it
   are what is published: the fields below show them and cannot be edited, and the screen checks that the file
   describes the package you chose.
4. Check **Which devices**, **Version** (what the agent reports once updated) and **Where devices download it**
   (the address devices fetch the package from; filled in from the last publication for that kind of device).
5. Select **Publish**. The version is published and then the package is sent; until it arrives, the row reads
   **Waiting for the package**.

Outside any tenant, the version is published for every tenant. Inside a tenant, it is published for that tenant
only, and from then on that tenant's devices of that kind are offered the tenant's own version, even after a
newer version is published for every tenant. To change what it is offered, publish again inside that tenant.

To return a tenant to the version published for every tenant, select **Withdraw** on the row marked **This
tenant's own version**, then **Withdraw** again to confirm. That tenant's devices of that kind are then offered
the version published for every tenant. A device does not move back to an older version.

## Connector programs (operator)

This card lists the connector programs that **Sites → Add connector** offers in the tenant named at the top of
the card; outside any tenant, that is the operator's own. Choose the program file (up to 64 MiB), its platform
(linux/amd64 or linux/arm64) and, optionally, its build, then select **Add it**. It replaces the program for that
platform in that tenant only; other tenants keep the shared program. To publish for a customer, select **Exit
tenant** if needed, open **Tenants** and choose **Enter tenant** on that tenant.

## Notes

- Only an operator sees **+ Publish a version**, **Withdraw** and **Connector programs**, and only an operator
  whose role is **Owner** or **Operator (cross-tenant)** can use them. A tenant's administrators change the three settings and
  download installers. Outside any tenant, the three settings are those of the operator's own tenant.
- A saved setting reaches devices at their next check.

## More

- [Updating a fleet](../agent-updates.md): signing a release, and when a device installs and when it stops
  trying.
- [Connector](../connector.md#the-programs-a-deployment-holds): building connector programs.
