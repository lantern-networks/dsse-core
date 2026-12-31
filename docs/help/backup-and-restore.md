# Backup and restore

A guide for operators: how to save a whole deployment to one file, and how to put it back. Both are done on a server with `dsse-install`, not in the Console.

Use it when every server is lost, or to return to the state before a serious mistake. When one server of three is lost, the other two keep running and no restore is needed.

This guide uses `/opt/dsse/region-a` for the deployment's directory, `/backups` for the backups and `/etc/dsse-backup` for the key. Replace them with your own.

## What a backup holds

| Content | Included |
|---|---|
| What is set in the Console: tenants, administrators, devices, rules | Yes |
| Certificates, keys and server settings | Yes |
| Logs and audit records | No. They stay in the external archive, when one is configured |

A backup holds every key of the deployment, so it is always encrypted. The key that opens it is a separate file. **Whoever has both has all the deployment's keys.** Keep the backup and the key in different places.

## 1. Prepare (once)

Work on the server where the deployment was first made: the one with a directory named `authority/`.

Make the backup key:

```sh
sudo install -d -m 0700 -o "$(id -un)" /etc/dsse-backup
sudo install -d -m 0700 -o "$(id -un)" /backups
dsse-install -new-backup-key /etc/dsse-backup/backup.key
```

Copy the key to a safe place outside the server as well. **Without the key, a backup cannot be opened.** It is needed when the server is gone, so do not keep it only there.

## 2. Take a backup

With the deployment running:

```sh
dsse-install -backup -dir /opt/dsse/region-a \
  -backup-key /etc/dsse-backup/backup.key \
  -backup-out /backups/dsse-$(date -u +%Y%m%dT%H%M%SZ).backup
```

It is done when `wrote /backups/…` appears. Copy the file to another server or storage. The operator's **Overview** shows when the last backup was taken.

In a deployment of three servers, only the first one is backed up. What the other two need is made again during a restore.

### On a schedule

Save this as `/usr/local/bin/dsse-backup`, and make it executable with `sudo chmod 755 /usr/local/bin/dsse-backup`:

```sh
#!/bin/sh
set -eu
/usr/local/bin/dsse-install -backup -dir /opt/dsse/region-a \
  -backup-key /etc/dsse-backup/backup.key \
  -backup-out "/backups/dsse-$(date -u +%Y%m%dT%H%M%SZ).backup"
```

As the user who made the key, set the time with `crontab -e`. This runs it every day at 3:00, server time:

```
0 3 * * * /usr/local/bin/dsse-backup
```

- Choose the interval by how many changes you can afford to lose. A restore does not bring back changes made after the last backup.
- When it fails, the command exits with a code other than 0 and leaves no file. Have your monitoring check that new files appear in `/backups`.
- Old files are not deleted for you. Decide how long to keep them, and delete the rest.
- Take a backup right after an upgrade. A restore uses the `dsse-install` of the release the backup was taken on. Keep the release number and its `dsse-install` with the backup.

## 3. Restore

### Before you start

1. **What you need:** the backup, the key, and `dsse-install` of the release the backup was taken on.
2. **Servers:** with Docker and Compose v2. Three of them for a deployment of three.
3. **Names:** on new servers, change DNS or the hosts files so that the deployment's names (the Console, the address devices connect to and the others) lead to the new servers.
4. **Restoring onto the same server:** a server that still holds a deployment cannot be restored onto as it is. If you may need the present state, back it up first. Then remove the present deployment. **Its database and logs are deleted and cannot be brought back.**

   ```sh
   cd /opt/dsse/region-a
   docker compose -p dsse --env-file deployment.env down -v
   cd / && sudo mv /opt/dsse/region-a /opt/dsse/region-a.old
   ```

   In a deployment of three, do the same on the other two, each in its own directory. There the name after `-p` is `dsse-` followed by the region's name, such as `dsse-region-b`.

   The renamed directories (`region-a.old` and those on the other servers) hold the deployment's keys. Delete them all when the restore is finished.

### Restore the first server

Copy the backup and the key to the first server. The example has the backup in `/backups` and the key in `/secure`. Use your own file names.

```sh
dsse-install -restore /backups/dsse-20261223T030000Z.backup \
  -backup-key /secure/backup.key -dir /opt/dsse/region-a
```

When a server's address changed, add `-restore-address OLD=NEW` for each such server. In a deployment of three, include the two that join later:

```sh
dsse-install -restore /backups/dsse-20261223T030000Z.backup \
  -backup-key /secure/backup.key -dir /opt/dsse/region-a \
  -restore-address 10.20.1.10=10.30.1.10
```

A deployment of one server is done when `The deployment is back at the moment the backup was taken.` appears. Go on to [Check it](#check-it).

In a deployment of three, the first server is done when the `[6/6]` line and the next steps appear. Go on to [Join the other servers](#join-the-other-servers-a-deployment-of-three).

### Join the other servers (a deployment of three)

On the first server, print the steps:

```sh
dsse-install -order -plan /opt/dsse/region-a/install-plan.json -dir /opt/dsse/region-a
```

Each step names the server to run it on and the command.

1. Run the steps in order, each on the server it names, from the first one with `member add` (it adds the second server) up to the one before `synchronous_mode=quorum`. Skip the steps before them: the restore has done them. The `.tar.gz` files made on the way hold keys: delete them after use, the copies on the other servers included.

   If a `member promote` on the way is refused, the added server is not ready yet. Wait a little, run the same command again, and go on once it succeeds.

   If a `member add` is still refused with `unhealthy cluster` after a minute, run `docker compose -p dsse --env-file deployment.env restart dsse-store-a` in the first server's deployment directory, and then the same command again.

2. Wait until the database has its copies: run this on the first server until both other servers show `streaming` under `State`. This can take a few minutes.

   ```sh
   docker exec dsse-dsse-postgres-a-1 patronictl list
   ```

3. Run the step with `synchronous_mode=quorum`, and any steps after it that add a server. Skip the one with `-activate-auth`: its setting came back with the backup.
4. Finish the restore:

   ```sh
   dsse-install -restore-finish -dir /opt/dsse/region-a
   ```

### Check it

On the first server, run `dsse-install -order -plan /opt/dsse/region-a/install-plan.json -dir /opt/dsse/region-a`, then run the `dsse-install -verify` command at the end of the list it prints. The deployment is working when it reports `checks passed` and no line says `FAIL`.

## 4. After a restore

The deployment is back at the moment the backup was taken. The top of the Console says which moment that is, for 30 days.

**First, remove again the administrators and devices that were removed after the backup.** A restore brings back the account of a person who has left and the enrolment of a lost device. Then make the other changes made after the backup again, such as rules and passwords, and work through the table.

| What | After the restore | What to do |
|---|---|---|
| Administrators | Everyone is signed out. Recovery codes and unused invitations no longer work | Sign in again, and make new recovery codes and invitations |
| Users | Asked to sign in again where a rule requires it | Nothing |
| API tokens | All are revoked | Issue the ones in use again |
| Enrolment tokens | Unused ones are revoked | Issue the ones you need |
| Delegations | All are revoked | Make the ones you need again |
| Connectors | Registered ones keep working. Site secrets no longer work | Issue a secret when you register a new one |
| Devices enrolled before the backup | Keep working | Nothing |
| Devices enrolled after the backup | Refused. The notice at the top of the Console names them | Install the agent and enrol again |

## More

- [Backup and restore](../backup-and-restore.md): the format of a backup, when the commands refuse to run, and everything a restore closes.
- [Deployment](../deployment.md): preparing servers, names, and checking a deployment.
- [Logs & Audit](logs-and-audit.md): the external archive and retention.
