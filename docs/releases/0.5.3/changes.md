# Changes since 0.5.2

The baseline is the published `v0.5.2-preview` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked, and
[Moving from 0.5.2](upgrade.md) for the order of an upgrade and what to check before it.

0.5.3 changes the servers, the Console and the help. The agents are those of 0.5.2: the
source of the macOS and Windows agents did not change, and the 0.5.2 packages remain the
current ones.

## Rules, risk and DLP

| Area | 0.5.3 |
|---|---|
| Devices whose name has capital letters | The Console holds a device's name in lower case; a connection carries the name in the device's certificate, as the device wrote it. On 0.5.2 and earlier the two were compared exactly, so for a device whose name has capital letters a rule that names the device did not match it, a **Deny** rule included, and a risk set in the Console was not applied to it. A Mac enrols with its host name as it is and can be such a device; a Windows device enrols in lower case. **Block** worked for every device. Rules by device on **Internet Access** and **Connector Access**, inspection by device, device risk, delegations limited to a device, and the person assigned to a device's OS account now compare names without regard to capitals |
| Uploads that wait for `100 Continue` | An intercepted HTTP/1.1 upload sent with `Expect: 100-continue` (Windows PowerShell 5.1, .NET programs and `curl` with a large file send it) was not told to continue, so each such upload waited until the program gave up waiting. A destination that answered before it had read the upload could receive the body without a DLP finding. The DSSE Edge now answers the program itself and inspects the body |
| Uploads answered early | When a destination answers before an upload ends, the DSSE Edge stops forwarding the rest of the body, so nothing leaves after the findings were taken. A block that comes after an early answer is recorded |
| A risk raised by a DLP policy | The risk was held only by the DSSE Edge that met the policy's condition: **Devices** showed **Normal**, other Edges did not apply it, and choosing **Risk: Normal** did not clear it. The control plane now holds it, records it in **Logs & Audit** with the DLP policy as its cause, and distributes it to every Edge; **Devices** shows it, and **Risk: Normal** clears it. Findings still inside the policy's time window keep counting, so one more finding right after it was cleared can raise it again |
| Removing a device | The device's risk ends with it. On 0.5.2 and earlier the risk stayed with the name, and a device registered later under that name started with it. Blocking a device, renewing its certificate and allowing it to enrol again keep the risk. A removed device can be allowed to enrol again only once its risk has been cleared from the store |

## Console

| Area | 0.5.3 |
|---|---|
| Applications | **Check the connection** right after publishing waits until the DSSE Edge has the application, instead of testing a placeholder |
| Devices | The menu of a device is no longer cut by the table's frame, and the table fits a window 1280 pixels wide |
| Logs & Audit | The access log shows a person's name, and the **User** box finds a person by that name. When more than 50 people have what was typed in their name, the screen asks for more of it |
| People in lists | The **Source** picker of a rule, the DLP findings, AI service usage and the delegations read the whole People directory. They read its first 200 people, so anyone after them could not be picked in a rule and was shown by ID |
| Setup list | Counts the rules as they are listed, and the enrolment tokens that can still be used; shows the days left on a device CA |
| Sites | Dialogs name a site by its name. A read-only administrator is not offered buttons the server refuses |
| Rules | A rule whose service no longer exists says what it does: an **Allow** rule matches nothing, a restriction applies on every port |
| Inspection Settings | An operator in a tenant that delegated its administration can use the service switches |
| Incoming Connections | An exception expires on the day given, in every time zone |
| Admin API | A device's risk can be set to `normal`, the Console's name for no risk |

## Backup, restore and installation

| Area | 0.5.3 |
|---|---|
| Restore onto a machine with another address | `-restore-address OLD=NEW` changes a machine's address in the plan and in the settings made from it. Without it, a restore onto a machine that does not have the address of the deployment's first machine starts nothing and says what to give. On 0.5.2 it stopped while starting the database |
| The end of a restore | The restore waits for the front door before it makes the installer's credentials again. On 0.5.2 it could report a failure with everything in place |
| Devices that renewed after the backup | The control plane records the key a device enrolled with, so a device that only renewed its certificate between the backup and the restore is admitted, as [Backup and restore](../../backup-and-restore.md) says. On 0.5.1 and 0.5.2 the key did not reach the control plane and such a device was refused. A device enrolled before 0.5.3 has no recorded key |
| An address the certificates name | A machine the plan gives no name, or a revocation-list address written with an IP address, is in the certificates and cannot be changed by a restore. The restore says so and starts nothing |
| Revocation lists after a restore | A restore onto the same server starts the publisher of the revocation lists again, so it publishes the restored deployment's lists |
| Making a deployment again | When the deployment's directory was removed, `-up` starts from the first step and moves the packages of the earlier deployment aside. It answered that every step was already done |
| Adding the third machine | When the store goes on refusing the next member with `unhealthy cluster`, `-up` starts this machine's own store member again after a minute and continues. It gave up after five minutes, and again when it was repeated |

## Help

Every page was read against its screen and corrected, in both languages. A new guide,
[Backing up and restoring a deployment](../../help/backup-and-restore.md), leads through both. The agent guides
now say to restart the programs that were already open after an agent is installed, and
[Deployment](../../deployment.md) lists TCP 80, which serves the revocation lists, and how to
run the final check again.

## Dependencies

Dependencies are updated; see [Dependency versions](../../dependency-versions.md).
etcd is 3.7.5, which fixes an authorization bypass in etcd's access control (a range request
with an empty end); Patroni is 5.0.0, HAProxy 3.4.10, ClickHouse 26.8.73.10 and Alpine 3.25.1.
`klauspost/compress` is 1.21.0 and `x/crypto` 0.62.0. The modules linked into WAL-G 3.0.10 are
at their newest releases. PostgreSQL 18.7 and Go 1.27.5 are unchanged.

## Known limits

The limits listed for [0.5.2](../0.5.2/changes.md#known-limits) still apply.
