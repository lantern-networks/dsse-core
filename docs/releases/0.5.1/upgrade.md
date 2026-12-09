# Moving from 0.5.0

A deployment made by 0.5.0 is moved to 0.5.1 in place. Upgrade the servers first, one
machine at a time, then the agents. Devices keep their enrolment throughout. A
deployment made by a release before 0.5.0 is not moved to 0.5.1; see
[Moving from 0.4.3](../0.5.0/upgrade.md).

## Servers

On every machine of the deployment, with the 0.5.1 installer and the
`release-manifest.json` published with it:

```sh
dsse-install -upgrade -dir "$DSSE_DIR" -release-manifest release-manifest.json
```

- Run it on one machine at a time, and let that machine's services come back before
  starting the next. Upgrade first the Regions whose Edges connectors attach to.
  Administration goes to the control plane that leads, so upgrade its Region in the same
  window as the others.
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release)
  describes the four steps, what is interrupted while a machine's services are
  replaced, and what happens while the machines run different releases.
- After the last machine, run the `-verify` command the founding machine prints. In
  0.5.1 it also asks every control plane and Edge which update-signing key it pins, and
  fails when they differ.
- The upgrade writes the release's six images, including the new `dsse-haproxy` image,
  into `deployment.env` and the stored plan. Nothing in the plan needs editing.
  Authorities, certificates, secrets and stored data are not changed. The files it
  replaced are kept in `$DSSE_DIR/upgrade-kept/`.
- An upgrade never makes an update-signing key. It refuses a machine that holds an
  update-signing private key that is not the deployment's, names the file and changes
  nothing. Move that file off the machine, make sure no device was installed from a
  setup that names its public half, and run the command again.
- If the command stops part way, correct the cause and run the same command again; it
  finishes the remaining steps.

Returning a machine to 0.5.0 with the kept files does not undo what 0.5.1 wrote to stored
data; see [Operations](../../operations.md#moving-a-machine-to-another-release).

## Endpoints

A 0.5.0 agent does not update itself to 0.5.1. Install the 0.5.1 package over it. No new
enrolment token and no setup files are needed: the agent keeps its identity and its
configuration.

- **macOS.** Run `sudo installer -pkg LanternDsseAgent-0.5.1-20261209210544.pkg -target /`,
  or open the package in Finder. On a Mac whose extension is running, the package refuses
  new connections from applications for a few seconds while the new extension starts; if
  the new extension waits for approval, the Mac stays closed until it is approved.
  It stops with `REFUSING TO UPGRADE` and changes nothing if the packet filter's main
  ruleset is not one the guard can vouch for; restore `/etc/pf.conf`, load it with
  `sudo pfctl -f /etc/pf.conf`, and install again. If it stops with
  `REFUSING TO INSTALL` because three system extensions are waiting to uninstall, restart
  the Mac and install again. See [macOS agent](../../macos-agent.md#known-limitations-and-troubleshooting).
- **Windows.** From a Command Prompt opened with Run as administrator, run
  `msiexec /i "<folder>\DsseAgent-0.5.1-windows-x64.msi" /qn`, with the full path of the
  MSI. Started by double click, the installer says that replacing needs administrator rights
  and changes nothing. On a fail-closed device the installer blocks traffic from before
  the 0.5.0 agent stops until the 0.5.1 agent steers: expect one to two minutes with no
  network. If the change fails, the block stays until the previous version is confirmed
  steering; while it is in place, an administrator can lift it from the Start menu. See
  [During an upgrade](../../windows-agent.md#during-an-upgrade). Then run
  `verify-windows-install.ps1` as after an installation.

From 0.5.1 on, publish later releases through the Console; see
[Agent updates](../../agent-updates.md). Set **When updates may install** for each
organization; until it is set, devices use 02:00 to 04:00 local time. Within the window a
Mac updates while its screen is locked, after 10 minutes without input and on AC power,
and a Windows device while nobody is at it and on AC power. A device that has waited 14
days, the default deadline, updates regardless.

## Inspection authorities

An inspection authority that 0.5.0 made holds no root key, so 0.5.1 does not renew its
issuing CA in place. Its issuing CA ends two years after it was made; the Console marks
the organization from thirty days before. Replace it once, before then: on the
organization's **Certificates** page choose **Let this deployment make the next one**, put
the new root in the trust store of the organization's devices (on a Mac, trusted for TLS
in the System keychain, as the command in PKI does), and choose **Switch to the new one**
when it appears. The switch waits until every control plane and every Edge runs 0.5.1,
so finish the server upgrade first. From then on the deployment renews the issuing CA
under the same root, and devices keep the root they hold. See
[PKI](../../pki.md#importing-and-replacing-a-tenant-interception-ca).

An organization that brings its own CA rotates it as before.

## Backups

`-backup` refuses a deployment until its control plane runs 0.5.1. Once every machine runs
0.5.1, make a backup key and take a first backup, then take them on a schedule; see
[Backup and restore](../../backup-and-restore.md).

A device enrolled while the deployment ran 0.5.0 has no recorded key. After a restore,
one that renewed its certificate between the backup and the restore is refused at the
door and has to be installed again.

## Behaviour that changes

- **Try again.** The Console's **Devices** list offers **Try again** for a device whose
  update failed, on agents 0.5.1 and later.
- **Update failures.** An installer that ran and left the device on its previous version
  counts towards the three failures that stop a version on that device.
- **An administrator's block** ends the device's open flows on every Edge at once.
- **Long connections** to the door end when the certificate they were opened with expires,
  and the agent connects again.
- **Rollout plans** of every organization are answered only to the Edges and to the
  operator's administrators who may act across organizations.
- **Plans** that name their own images name `data_layer.haproxy_image`.
