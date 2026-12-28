# Moving from 0.5.4

A deployment made by 0.5.4 is moved to 0.5.5 in place, one machine at a time, and then its
devices. Devices keep their enrolment. During the move, 0.5.2 agents work with 0.5.5 servers.
A deployment on 0.5.3 is moved to 0.5.4 first, as [Moving from 0.5.3](../0.5.4/upgrade.md)
describes.

## Before you upgrade

- **Sign-ins to websites.** A person who signed in to a website under 0.5.4 is asked once more.
  Approvals revoked before the upgrade stay revoked.
- **Rules for sites that share an address.** Each site is now decided by its own rules. If a site
  was reached, or refused, only because of a rule for another site at the same address, that
  changes with the upgrade.
- **Plain http.** On ports 80 and 8080, a program that sends requests that are not well-formed
  HTTP, or that starts unencrypted HTTP/2 to the internet, is disconnected.

## Servers

On every machine of the deployment, with the 0.5.5 installer and the
`release-manifest.json` published with it:

```sh
dsse-install -upgrade -dir "$DSSE_DIR" -release-manifest release-manifest.json
```

- Run it on one machine at a time, and let that machine's services come back before
  starting the next.
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release)
  describes the steps and what is interrupted meanwhile.
- Upgrade every machine that holds a control plane before any machine that holds only
  DSSE Edges.
- Where several Regions are upgraded in turn, upgrade the Regions that connectors attach to first.
  Until then, a device on a 0.5.5 DSSE Edge cannot open a new connection to a private application
  whose connector is attached only to a 0.5.4 one. That a flow is carried by the Site it was
  decided for holds between Regions once every DSSE Edge runs 0.5.5.
- The upgrade replaces the data layer's images too. Traffic through that
  machine stops meanwhile; with three Regions, the entrance of the Region being upgraded
  did not answer for 18 to 22 seconds, and the other two answered throughout.
  Nothing in the plan needs editing; authorities, certificates, secrets and stored data are
  not changed. The files it replaced are kept in `$DSSE_DIR/upgrade-kept/`.
- On a deployment of one machine, the check at the end can take about 5 minutes and says what
  it is waiting for. The machine is already serving while it runs.
- After the last machine, run the `-verify` command the founding machine prints. Run within
  a minute or two of the upgrade, it can fail **the authority keeps what the fleet reports**
  because a log batch was refused while the services were being replaced; run it again.
- If the command stops part way, correct the cause and run the same command again.

To return a machine to 0.5.4, see
[Operations](../../operations.md#moving-a-machine-to-another-release). Returning does not
undo what 0.5.5 wrote to stored data.

## Endpoints

The corrections for slow and paused transfers need the 0.5.5 agent. Once every server runs 0.5.5,
publish the 0.5.5 PKG and MSI on **Agent Releases** with **+ Publish a version**; see
[Agent updates](../../agent-updates.md). A 0.5.2 agent updates itself within its organization's
**When updates may install**. No new enrolment token and no setup files are needed: the agent
keeps its identity and its configuration.

A device can also be moved by hand, by installing the 0.5.5 package over the 0.5.2 agent:

- **macOS.** Run `sudo installer -pkg LanternDsseAgent-0.5.5-20261227232941.pkg -target /`,
  or open the package in Finder.
- **Windows.** From a Command Prompt opened with Run as administrator, run
  `msiexec /i "<folder>\DsseAgent-0.5.5-windows-x64.msi" /qn`, with the full path of the
  MSI, then run `verify-windows-install.ps1` as after an installation.
