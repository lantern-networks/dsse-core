# Device configuration

**Device configuration** makes the settings file a device needs to work with this deployment: where it connects,
what it does when no DSSE Edge can be reached, and which traffic it keeps out of the deployment. The deployment
signs the file, and the device checks that signature before it accepts the file. The file carries no identity
of its own, so each device also needs an enrolment token, which this screen can make too.

## Make a configuration

1. **Which devices**: **Every device in this organization**, or one device group (groups are made on
   **Devices**, **Device groups** tab). Tokens made from the next dialog carry the same group, so the devices
   enrolled with them join it.
2. **Where devices connect**: this deployment's addresses, each with its region's name. Tick the ones to include
   and order them with ↑ and ↓. A device tries them from the top until one answers; after that, the region list
   the DSSE Edge sends governs, and your order stays the devices' preference among those regions. With a single
   address, a device that cannot reach it has nowhere else to go and cannot enrol for the first time.
3. **Organization** shows the name of the tenant the file is for: the tenant you are in. It cannot be changed
   here.
4. **When no Edge can be reached**: **Do not carry traffic until one can be** (the default), or **Carry traffic
   unfiltered in the meantime**. The second needs **I understand, and choose this**: while it lasts, the
   device's traffic is not recorded and no rule applies to it, and even a blocked device reaches the internet.
5. **Virtual machines on the device**: **Do not let them reach the internet** (the default), or **Let them out
   without being inspected**, which also needs **I understand, and choose this**. A virtual machine's traffic does
   not pass through the deployment: it is not recorded and no rule applies to it. Anyone using the device can
   start one, without administrator rights.
6. **Excluded from steering**: traffic the device sends directly rather than through the deployment, such as Apple
   push notifications or Windows Update. No rule applies to what you tick here. Each entry says how risky it is
   not to look at it. Nothing is ticked at first.
7. Select **Make the configuration**.

## Hand it to a device

The dialog **The configuration is ready** offers the files separately or together. With two or more addresses,
it also says which region devices taking this configuration prefer and which they fall back to. Whichever way
you take the files, they go in the same folder as the installer on the device; the installer reads them from
there.

- **Download** saves the configuration as `install_profile.json`.
- **Download the key** saves `profile_signing_key.txt`, which proves the configuration came from this
  deployment. A device that has the configuration and not the key installs and stays inert.
- **How many devices?** and **Make the tokens**: one token per device, valid for a week. They are shown once,
  exactly as on **Enrolment Tokens**.
- **Which kind of machine?** and **Download everything for one device**: one zip file holding the installer,
  the configuration, the key, one token and a README in English and in Japanese. The kind of machine you are browsing from is chosen at
  first. On a Mac, Chrome and Edge tell an Apple silicon Mac from an Intel one; other browsers choose
  **Mac (Apple silicon)**. Unzip the file on the device and open the installer. If this deployment has not
  published an installer for that kind of machine (**Agent Releases**), the zip comes without one and the
  screen says so: put the installer in the folder before handing it over. After the download, **Show the approval** shows the
  token, and **Take it back** revokes it.

After the installation, restart the programs that were already open on the device, or sign out and in again:
a program started earlier may not trust the certificates of inspected connections yet.

A token in a zip is for one machine, once. Delete the folder once the machine is up.

Tokens made here are listed on **Enrolment Tokens**, described by the group's name, or as
"Device configuration" when there is no group.

## Notes

- Making a configuration needs an administrator role. The **Analyst** role sees the form but cannot select
  **Make the configuration**.
- The screen keeps none of your choices: each **Make the configuration** produces a new file from what is on
  the screen. **Logs & Audit** records each one as **Device configuration issued**.
- A configuration carries the tenant's certificates as they are when it is made. Devices installed before the
  tenant had its own interception root keep the previous one; give them a configuration made after the change.
  While a new interception root is waiting in **Certificates**, a configuration made then still carries the root
  in use.
- An operator makes a configuration for a tenant by entering that tenant first. The screen is not offered outside
  a tenant, because the operator's own organization does not enrol devices; for the operator's own company's
  devices, create a tenant for them.
- Tokens work only once this deployment issues the tenant's device identities (**Certificates**, **This tenant's
  device identity**, **Let this deployment issue them**).

## More

- [Organizations](../organizations.md): handing a device its setup, and checking the configuration before
  installing it.
- [macOS agent](../macos-agent.md) and [Windows agent](../windows-agent.md): installing on the device.
- [Enrolment Tokens](enrolment-tokens.md): approving devices one by one or in batches.
