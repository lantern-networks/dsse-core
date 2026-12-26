# Moving from 0.5.3

A deployment made by 0.5.3 is moved to 0.5.4 in place, one machine at a time. Only the
servers change: the agents stay on their 0.5.2 packages, and devices keep their enrolment.
A deployment on 0.5.2 is moved to 0.5.3 first, as [Moving from 0.5.2](../0.5.3/upgrade.md)
describes.

## Before you upgrade

- **DLP policies that block.** From the upgrade they also apply to WebSocket messages,
  compressed uploads and files sent without their type.
  An AI service's chat can be blocked where it was not. Set a policy to **Observe** first if
  you want to see what it finds.
- **SaaS Tenant Restriction.** A restriction that is on was not applied under rules made in the
  Console; from the upgrade it is. Check the values on **SaaS Tenant Restriction** first:
  accounts outside them are refused.
  With the **Microsoft 365** restriction on, sign-in with a personal Microsoft account is
  refused too, for every Microsoft service, such as Outlook.com and OneDrive.

## Servers

On every machine of the deployment, with the 0.5.4 installer and the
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

To return a machine to 0.5.3, see
[Operations](../../operations.md#moving-a-machine-to-another-release). Returning does not
undo what 0.5.4 wrote to stored data.

## Endpoints

Nothing to install. The macOS and Windows packages published with 0.5.2 are the current
agents.
