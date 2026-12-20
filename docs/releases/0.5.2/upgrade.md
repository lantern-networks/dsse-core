# Moving from 0.5.1

A deployment made by 0.5.1 is moved to 0.5.2 in place. Check the settings listed under
[Before you upgrade](#before-you-upgrade) first: several changes alter what rules and
settings that exist today do. Then upgrade the servers, one machine at a time, and then
the agents. Devices keep their enrolment throughout. A deployment on 0.5.0 was not moved
straight to 0.5.2 in the acceptance; move it to 0.5.1 first, as
[Moving from 0.5.0](../0.5.1/upgrade.md) describes.

## Before you upgrade

In each organization, check:

- **Rules whose source names people or IdP groups**, in **Connector Access** and
  **Internet Access**. From the upgrade they apply to connections from devices, by the
  person assigned to the device's OS account on **IdP integration**. On a device whose OS
  account is assigned to nobody, and for connections the system opens rather than a user,
  their **Deny** and **Authenticate** rules refuse the connection or ask the user to sign
  in; to let such connections through, use a rule whose source is devices. Their **Allow**
  rules let the assigned person's connections through, so a **Deny** or **Authenticate**
  rule below them no longer decides those. Check these rules and their order, and assign
  people to the devices' OS accounts.
- **Rules saved on 0.5.1 or earlier that name people.** They have no source recorded for
  those people: their **Allow** rules do not let the people's connections from devices
  through until you open the rule, choose the same person again and save. If the operator
  has enabled the browser door to published applications, first ask for the door's
  **Issuer URL** and check that a provider with it is on **IdP integration**; otherwise
  the connections that such a rule let through the door are refused once it is saved again.
- **People of an IdP deleted on 0.5.1 or earlier.** Remove from **People & Service
  Accounts** the people whose **Source** is the ID of an IdP that is not on
  **IdP integration**.
- **The browser door to published applications.** If you use it, add **Connector Access**
  rules that allow the people who use it, with people or IdP groups as the source;
  otherwise their requests are refused after the upgrade. With **Any** as the source,
  requests from anyone who has not signed in are let through too.
- **Incoming Connections.** Where **Apply exceptions** is on, each Windows device enforces
  the exceptions, block exceptions included, once it runs 0.5.2. Review the list.
- **Microsoft Copilot.** **Internet Access** rules whose destination is this group, and
  **Inspection Settings** that choose it, also reach `copilot.com` after the upgrade.
- **Signature exclusions on Windows.** Check the programs they cover. Reinstall for all
  users, with their installers, those that can be; for a program that installs itself for
  one user only, add an **Internet Access** rule that does not inspect its destinations. A
  program copied under `C:\Program Files` from an elevated PowerShell is excluded; one
  placed from Git Bash or by a process that was not elevated is not, as the person who
  placed it owns it.
- **Rules that use a service account's risk.** An account with applications chosen no
  longer counts toward **Not limited to particular apps**, so such a rule may decide
  differently.
- **Windows devices and the deployment root.** Every Windows device must trust the
  deployment's root in `LocalMachine\Root`; see
  [Trust the deployment root](../../windows-agent.md#trust-the-deployment-root).

## Servers

On every machine of the deployment, with the 0.5.2 installer and the
`release-manifest.json` published with it:

```sh
dsse-install -upgrade -dir "$DSSE_DIR" -release-manifest release-manifest.json
```

- Run it on one machine at a time, and let that machine's services come back before
  starting the next. The acceptance moved the Region a device was not attached to first,
  then the other, then the device's own Region.
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release)
  describes the four steps, what is interrupted while a machine's services are
  replaced, and what happens while the machines run different releases.
- Upgrade every machine that holds a control plane before any machine that holds only
  DSSE Edges. A DSSE Edge on 0.5.2 sends the Connector Access flows it observed together
  with their person, which a control plane on 0.5.1 does not accept. Among the Edges,
  upgrade first those of the Regions whose Edges connectors attach to. Administration
  goes to the control plane that leads, so upgrade its Region in the same window as the
  others.
- 0.5.2 writes the ledger of enrolled devices in version 4 of its form. A machine still
  on 0.5.1 that reads a ledger 0.5.2 wrote changes nothing in it until it is upgraded:
  through such a control plane, changes to devices and device groups are refused with
  503, and such an Edge refuses an enrolment whose token has not been used yet; the
  device enrols with the same token at an Edge on 0.5.2. See
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release).
- An Edge still on 0.5.1 sends its devices' states without their registration, and the
  control plane takes no OS from them: the devices it serves are given no OS, and are in
  no group that includes devices by platform, until it is upgraded.
- After the last machine, run the `-verify` command the founding machine prints.
- The upgrade writes the release's six images into `deployment.env` and the stored plan,
  and moves ClickHouse to the 26.8.70.13 image the installer pins. Nothing in the plan
  needs editing. Authorities,
  certificates, secrets and stored data are not changed. The files it replaced are kept
  in `$DSSE_DIR/upgrade-kept/`.
- If the command stops part way, correct the cause and run the same command again; it
  finishes the remaining steps.

Returning a machine to 0.5.1 with the kept files does not undo what 0.5.2 wrote to stored
data; see [Operations](../../operations.md#moving-a-machine-to-another-release).

## Endpoints

Once the servers run 0.5.2, publish the 0.5.2 PKG and MSI on **Agent Releases** with
**+ Publish a version**; see [Agent updates](../../agent-updates.md). A 0.5.1 agent updates
itself within its organization's **When updates may install**: a Mac while its screen is
locked, after 10 minutes without input and on AC power, and a Windows device while nobody
is at it and on AC power. In the acceptance, a Windows device on the published 0.5.1 agent
installed the release MSI this way; on a fail-closed device the installer blocks traffic
until the new version steers, 68 seconds there. No new enrolment token and no setup files
are needed: the agent keeps its identity and its configuration.

A device can also be moved by hand, by installing the 0.5.2 package over the 0.5.1 agent;
[Moving from 0.5.0](../0.5.1/upgrade.md#endpoints) describes what happens meanwhile.

- **macOS.** Run `sudo installer -pkg LanternDsseAgent-0.5.2-20261220083539.pkg -target /`,
  or open the package in Finder.
- **Windows.** From a Command Prompt opened with Run as administrator, run
  `msiexec /i "<folder>\DsseAgent-0.5.2-windows-x64.msi" /qn`, with the full path of the
  MSI, then run `verify-windows-install.ps1` as after an installation.

From 0.5.2, a device whose configuration names no usable update publisher installs no
update and no rollback, and the Console shows its refusal. Every published MSI from 0.4.1
on names the publisher, and installing one over a 0.4.0 device adds it; Macs installed from
a published package name it. Reinstall a device that refuses for this reason; see
[What a device already carries](../../agent-updates.md#what-a-device-already-carries).

A **Try again** asked for before the upgrade is not delivered; ask again. **Try again** is
refused for a device that has not yet reported its processor type.

## Behaviour that changes

- **People and IdP groups** in rules apply to connections from devices, and each person
  is named with their source.
- **Published applications** are reached only through the **Connector Access** rules that
  match the request, in every stage.
- **Incoming Connections** exceptions are applied on Windows devices.
- **Signature exclusions** on Windows apply only to programs that administrators alone can
  change.
- **Microsoft Copilot** covers `copilot.com`.
- **People of a deleted IdP** leave **People & Service Accounts** when the IdP is deleted.
- **Enter tenant** is offered only for a tenant that has delegated its management to the
  operator, and the operator chooses the delegation only when creating a tenant.
- **DLP identifiers and Exact-Data-Match datasets** that a policy uses can be neither
  renamed nor deleted.
- **Updates and rollbacks** need a usable publisher in the device's configuration.

See [Changes since 0.5.1](changes.md) for each.
