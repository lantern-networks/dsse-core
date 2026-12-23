# Steering Exclusions

**Steering Exclusions** names apps whose connections do not go through the DSSE Edge, for the whole tenant, for a
device group, or for one device. Those connections go out over the device's own network: no **Internet Access**
or **Connector Access** rule decides them, and they are not inspected. Exclusions are set here and sent to the
devices; the people using a device cannot change them there. An exclusion added on the device itself shows up
as **unmanaged** under **Observed on devices**.

Exclude an app only when it does not work through the DSSE Edge. For a site or app that works through it but not
when its traffic is inspected, use [Sites to Bypass](sites-to-bypass.md) instead: rules still decide those
connections, and they are still logged.

## Authored exclusions

The **Authored exclusions** tab lists the exclusions set here.

| Column | Meaning |
|---|---|
| Scope | **Tenant**, **Device group** with the group's name, or **Device** with its Device ID. |
| Excluded apps | The app identifiers. |
| Applied | How many of the devices it covers apply it, from what the devices report (for example 3/4). Under it, each device that does not: **not applied**, **ignored by the device**, or **form macOS cannot use** (or Windows). **—**: no reporting device is covered. |
| Note | Why it was added. |
| Status | **Active**. |

Each device also has built-in exclusions that keep the agent's own traffic from looping back through the DSSE Edge.
They are not listed here; **Observed on devices** shows them.

## Add an exclusion

1. Select **+ Add exclusion**.
2. **Scope**: **Tenant (whole tenant)**, **Device group** or **Device**.
3. For a group, choose it under **Device group**; groups are created on **Devices**, in the **Device groups** tab.
   For a device, enter the **Device identity** of one of the tenant's devices; the IDs are offered as you type.
4. **Excluded AppIDs**: one app identifier per line.

   | Form | macOS | Windows |
   |---|---|---|
   | `subject:<organization>` | apps signed by that organization | the same |
   | `thumbprint:<SHA-256>` | apps signed with that certificate | the same |
   | `team-id:<team ID>` | apps signed by that Apple developer team | ignored |
   | `signing-id:<bundle ID>` | the app with that code-signing identifier | ignored |
   | `publisher:<name>` | ignored | signed programs whose signer's name contains the text |
   | `signed:<file name>` | ignored | signed programs with that file name, whoever signed them |
   | no prefix | code-signing identifier, such as `com.example.app` | programs whose path contains the text |

   A device applies only the forms its OS uses, and **Applied** says when one is ignored. `subject:`,
   `thumbprint:`, `team-id:` and `publisher:` exclude everything that signer signs, not one app; `signed:` and a
   Windows path match a program by its name alone.
5. **Note**: why the app is excluded (optional).
6. Select **Add exclusion**.

**Applied** shows when the devices have picked up a change.

On Windows, the forms that exclude signed programs (`subject:`, `thumbprint:`, `publisher:` and `signed:`) apply
only to a program that only the device's Administrators group, SYSTEM and TrustedInstaller can change:

- the file, its folder and every folder above it up to the root of the drive are each owned by one of the three;
- only the three can change them. A person's own account is not one of the three, even an administrator's. These
  rights count as changing:
  - the file: writing, appending, deleting, changing its permissions or its owner;
  - its folder: creating files or folders, deleting what is in it, deleting it, changing its permissions or its
    owner;
  - each folder above: deleting what is in it, deleting it, changing its permissions or its owner (creating does not
    count);
  - an entry that only things created inside inherit (shown with `(IO)` by `icacls`) does not count;
- the file is on a fixed local NTFS disk;
- its path goes through no junction or symbolic link.

A matching program anywhere else, such as under a user's own folders, is not excluded and goes through the DSSE
Edge as usual. **Applied** does not change when a matching program is left out for this reason. When such a
program runs, the device's `C:\Program Files\DSSE\dsse-steer.log` names the file (as
`\Device\HarddiskVolume3\…`; search for the file name) and the reason.

Where a program usually lands, for orientation only (what decides is the condition above, read on the device):

- under `C:\Program Files` or `C:\Program Files (x86)`, put there by an installer running as SYSTEM (an MSI, for
  example): usually meets it, unless the installer gives other accounts rights of their own;
- in a folder directly under `C:\` (such as `C:\Tools`): does not, as every signed-in user can change it;
- created or copied under `C:\Program Files` by an administrator from an elevated PowerShell (run as administrator):
  meets it, as the Administrators group becomes the owner;
- placed from Git Bash or another MSYS shell, or by a process that was not elevated: does not, as the person's own
  account becomes its owner. Copy it again from an elevated PowerShell, or install it for all users with an
  installer that runs as SYSTEM.

## Edit or delete an exclusion

- **Edit** opens the same form; **Save changes** saves it.
- **Delete** removes the exclusion after you confirm. Its apps go through the DSSE Edge again on those devices,
  unless another exclusion that covers the device names them too.

## Observed on devices

What each device reports it actually excludes, built-in exclusions included. Nothing can be changed here.

- Above the table: how many devices report, and, when there are any, **⚠ N devices with unmanaged exclusions**,
  which shows only those devices.
- **Devices** lists the reporting devices. Filter by **Device** (a whole name, or the start of one ending in
  `*`), **Group**, **AppID** or **Anomalous only**; **Load more** reads the next page. Select a row to see each
  exclusion marked **admin** (set here), **floor** (built in) or **unmanaged**.
- **By AppID** lists the excluded identifiers with the number of **Devices** and the **Class** of each,
  unmanaged ones first, and the **Oldest report** and **Newest report** among those devices' latest reports.
  Select one to list the devices that apply it.

An **unmanaged** exclusion is one that a device applies but that was neither set here nor built in. Find out on
that device where it came from.

## Resolved for a device

Type a **Device identity** and select **Resolve** to list the exclusions set here that are sent to that device:
those for the whole tenant, for the device group it is in, and for the device itself. The device's group is shown
above the list.

## Notes

- An operator who has entered a customer tenant sees and changes that tenant's exclusions only when the tenant
  has delegated its management.
- When a device group is renamed on **Devices**, the exclusions set for it move to the new name. A group cannot
  be deleted while an exclusion is set for it.
- An exclusion takes the app's traffic out of every rule and out of inspection. Keep each one as narrow as the
  app allows.

## More

- [Steering exclusions and save failures](../administration.md#steering-exclusions-and-save-failures): the
  identifier forms in detail, and how a change reaches devices.
- [Devices](devices.md): device groups, and the excluded apps of each device.
