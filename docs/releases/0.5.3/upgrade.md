# Moving from 0.5.2

A deployment made by 0.5.2 is moved to 0.5.3 in place, one machine at a time. Only the
servers change: the agents stay on their 0.5.2 packages, and devices keep their enrolment.
A deployment on 0.5.1 is moved to 0.5.2 first, as [Moving from 0.5.1](../0.5.2/upgrade.md)
describes.

## Before you upgrade

In each organization, check the devices whose own name has capital letters. A Mac enrols
with its host name as it is, so it can be one; the Console shows every name in lower case.
From the upgrade, these apply to such a device:

- **Rules that name the device**, in **Connector Access** and **Internet Access**. A
  **Deny** rule that did not stop the device now does.
- **A risk set on Devices.** A rule that refuses a risk, or asks for sign-in at it, now
  applies to the device. Set **Risk: Normal** on a device whose risk is out of date.
- **Inspection chosen by device**, and **the person assigned to the device's OS account**.
  If the same account of a device was entered twice, in capitals and in lower case, with two
  different people, neither is used; keep one of them.

## Servers

On every machine of the deployment, with the 0.5.3 installer and the
`release-manifest.json` published with it:

```sh
dsse-install -upgrade -dir "$DSSE_DIR" -release-manifest release-manifest.json
```

- Run it on one machine at a time, and let that machine's services come back before
  starting the next.
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release)
  describes the steps and what is interrupted meanwhile.
- Upgrade every machine that holds a control plane before any machine that holds only
  DSSE Edges. A DSSE Edge on 0.5.3 reports a risk raised by a DLP policy to the control
  plane; until a control plane on 0.5.3 takes the report, that Edge alone applies the risk,
  as on 0.5.2.
- The upgrade replaces the data layer's images too: etcd, PostgreSQL with Patroni, HAProxy
  and ClickHouse. A deployment of one machine stops until its services are back, about 36
  seconds when a candidate was checked. With three Regions of one machine each, the entrance
  of the Region being upgraded was unreachable for 17 to 25 seconds while the other two
  served. Nothing in the plan needs editing; authorities,
  certificates, secrets and stored data are not changed. The files it replaced are kept in
  `$DSSE_DIR/upgrade-kept/`.
- On a deployment of one machine, the check at the end can take about 5 minutes. The
  machine is already serving while it runs.
- After the last machine, run the `-verify` command the founding machine prints. Run within
  a minute or two of the upgrade, it can fail **the authority keeps what the fleet reports**
  because a log batch was refused while the services were being replaced; run it again.
- If the command stops part way, correct the cause and run the same command again.

To return a machine to 0.5.2, see
[Operations](../../operations.md#moving-a-machine-to-another-release). Returning does not
undo what 0.5.3 wrote to stored data.

## Endpoints

Nothing to install. The macOS and Windows packages published with 0.5.2 are the current
agents.

## Behaviour that changes

- **Rules, risk and inspection by device** apply to devices whose name has capital letters.
- **A risk raised by a DLP policy** is shown on **Devices**, applied by every DSSE Edge, and
  cleared there with **Risk: Normal**.
- **Uploads that wait for `100 Continue`** are inspected and no longer delayed.

See [Changes since 0.5.2](changes.md) for each.
