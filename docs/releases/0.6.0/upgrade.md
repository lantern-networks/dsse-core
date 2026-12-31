# Moving from 0.5.5

A deployment made by 0.5.5 is moved to 0.6.0 in place, one machine at a time. The devices keep
their 0.5.5 agents and their enrolment. A deployment on 0.5.4 is moved to 0.5.5 first, as
[Moving from 0.5.4](../0.5.5/upgrade.md) describes.

## Before you upgrade

- **Take a backup.** The upgrade moves the database from PostgreSQL 18 to 19; see
  [Backup and restore](../../backup-and-restore.md).
- **Disk space.** Each machine that holds the database needs room for a second copy of it.
- **The Compose file.** It must be the one the installer generated. If it was edited by hand, the
  command stops before it changes anything; move the edits to `docker-compose.override.yml` first.
- **Changes in the Console.** The Console accepts no changes while the first machine moves the data.
- **Time for all machines.** Until the second machine is upgraded, the database has one copy.
  Upgrade the machines one after another without a long pause.

## Servers

On every machine of the deployment, with the 0.6.0 installer and the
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
- The first machine moves the data. If that fails, the command starts PostgreSQL 18 again and puts
  the previous files back; correct the cause and run the same command again. After a power cut,
  run the same command again.
- After the last machine, run the `-verify` command the founding machine prints.
- Choose **Company accounts only** in a rule after the last machine is upgraded. A DSSE Edge of
  0.5.5 does not know the setting, and lets the rule's traffic through without the restriction.
- 0.6.0 adds to the device ledger. Until a machine runs 0.6.0, device and device-group changes
  made through its control plane are refused with 503 and its DSSE Edge enrols no device; see
  [Moving a machine to another release](../../operations.md#moving-a-machine-to-another-release).
  Devices that are enrolled are admitted and refused as before.
- `-upgrade` gives each database member a credential for Patroni's API and writes it into the
  machine's `deployment.env` as `PATRONI_API_PASSWORD`. Every machine works the same value out from
  the database's own password, so nothing is carried between machines. From then on Patroni takes a
  restart, a switchover or a change of configuration only with it; `patronictl` inside the
  database's container and the certificate renewal use it without being told.
- An upgraded database member serves Patroni's API over TLS, with the certificate it already has
  for PostgreSQL, and an upgraded machine asks the other members over TLS. A machine that still
  runs 0.5.5 asks in the clear and is not answered by an upgraded member: from the time the first
  machine has moved the data until a machine is upgraded itself, the control plane on that machine
  does not reach the database. Only a control plane that reaches the database can lead, so an
  upgraded machine's leads meanwhile, and DSSE Edges go on applying the rules they hold. This is
  one more reason to upgrade the machines one after another without a long pause. No port changes.
- `-upgrade` writes the addresses of the plan's machines into each machine's settings. A DSSE Edge
  does not carry a device's connection to those addresses except on ports 443 and 80, and says at
  start how many addresses it was told (`deployment_node_addresses` in its log).

## Going back to 0.5.5

The command prints the steps when it finishes. They open the PostgreSQL 18 data again, so
**changes made after the upgrade are lost**. On a deployment of several machines, all upgraded
machines go back together; see
[The move from PostgreSQL 18 to 19](../../operations.md#the-move-from-postgresql-18-to-19). That
section also says how to remove the PostgreSQL 18 data when it is no longer needed.

A DSSE Edge that ran 0.6.0 keeps its device ledger file in 0.6.0's form. Returned to 0.5.5, it
admits and refuses devices as before and enrols no device until it runs 0.6.0 again.

## Endpoints

Nothing needs to be done. The 0.5.5 agents work with the 0.6.0 servers.
