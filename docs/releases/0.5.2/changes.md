# Changes since 0.5.1

The baseline is the published `v0.5.1-preview` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked, and
[Moving from 0.5.1](upgrade.md) for the order of an upgrade and what to check before it.
Several changes alter what rules and settings that exist today do; each says so.

## Installing and upgrading

| Area | 0.5.2 |
|---|---|
| From 0.5.1 | A deployment made by 0.5.1 is moved to 0.5.2 with `dsse-install -upgrade`, one machine at a time. Devices keep their enrolment. 0.5.1 agents update themselves once 0.5.2 is published through the Console |
| Order | Upgrade the machines that hold a control plane before those that hold only DSSE Edges. A DSSE Edge on 0.5.2 sends the Connector Access flows it observed together with the person they belong to, which a control plane on 0.5.1 does not accept; a control plane on 0.5.2 stores a **Try again** request with the kind of device it is for, which an Edge on 0.5.1 does not accept until it is upgraded |
| Device ledger | The ledger of enrolled devices moves to version 4 of its form: it records, for each registration of a device, the OS decided for it. A machine still on 0.5.1 reads it but changes nothing in it until it is upgraded; see [Moving from 0.5.1](upgrade.md#servers) |
| `dsse-install -version` | Prints the installer's version and the content identity of the source it was built from |

## Rules and people

| Area | 0.5.2 |
|---|---|
| People and IdP groups on connections from devices | On 0.5.1 and earlier, a **Connector Access** or **Internet Access** rule whose source names people or IdP groups was not applied to connections from devices. Such a rule now sees the person assigned to the device's OS account on **IdP integration**, with their **Dept** on **People & Service Accounts** as their IdP group. When the person is unknown (the OS account is assigned to nobody, the person is not listed as **Active**, or the system rather than a user opened the connection), an **Allow** rule that names people or IdP groups does not let the connection through, and a **Deny** or **Authenticate** rule that names them applies to it. So, from the update, such **Deny** and **Authenticate** rules apply to connections from devices, and such **Allow** rules let through the connections of the person assigned, so a **Deny** or **Authenticate** rule below them no longer decides those. No such **Allow** rule stops a connection that used to pass |
| A person's source | A rule names a person together with their **Source** (a column on **People & Service Accounts**). On connections from devices, a person with the same subject from another source is neither let through by an **Allow** rule nor caught by a **Deny** or **Authenticate** rule. A rule saved on 0.5.1 or earlier shows each person as their subject followed by "(source not recorded)": its **Allow** rules do not let that person's connections from devices through, and its **Deny** and **Authenticate** rules apply to every OS account assigned to a person with that subject, and to connections whose person is unknown. Choose the person again and save to record the source |
| Through the browser door | Where the operator has enabled the browser door to published applications, the person of a connection through it is found through the provider on **IdP integration** whose **Issuer URL** is that of the provider the browser signed in with. An **Allow** rule saved with the person's source lets the connection through only when such a provider is registered and finds the person the rule names, listed as **Active**. **Deny** and **Authenticate** rules apply to anyone signed in with the subject they name, whatever their source. A rule with no source recorded decides by subject alone |
| People of a deleted IdP | Deleting an IdP on **IdP integration** takes the people imported from it off **People & Service Accounts**. People of an IdP deleted on 0.5.1 or earlier stay listed, with that IdP's ID as their **Source**; remove them, as they can become the person at a device whose OS account is assigned through another IdP |
| Published applications | On 0.5.1 and earlier, while **Connector Access** was at **OBSERVE**, a request for a published application that did not come through the agent — through the browser door, or sent straight to the DSSE Edge's URL for the application (`/apps/<application ID>`), which exists even where the browser door is not enabled — was decided by the ordinary rules, which let it reach every application whose sensitivity is not **High**; at **PARTIAL ENFORCE** a request no **Connector Access** rule matched was let through the same way. Such a request is now decided by the **Connector Access** rules that match it, in every stage; **Internet Access** rules, built-in rules and the stage never let it in |
| Observations | **Observations** on **Connector Access** judges each flow with the person assigned to the device's OS account. A flow that a rule naming people or an IdP group already matches is no longer shown as not matching, and no longer offers **Make a rule →**, whose rule (source **Any**) would let every source through |
| Records | Rule lists, logs, AI service usage and DLP findings name a person with their source. A person's risk is read only from the records of their own source |
| Microsoft Copilot | The built-in group **Microsoft Copilot** also covers `copilot.com` and its subdomains, where Microsoft moved the Copilot app. AI service usage counts that traffic as Microsoft Copilot, and **Internet Access** rules and **Inspection Settings** that name the group reach `copilot.com` too: interception, allows and denies alike |
| Service accounts | Service accounts can be edited and deleted, with an expiry and the applications they may use. An account with applications chosen no longer counts toward the risk reason **Not limited to particular apps**, so a rule that uses a service account's risk may decide differently. A service account's owner and a delegation's person must be an **Active** entry of **People & Service Accounts** when it lists anyone |
| Lab-mode settings | **Allowed tools** and **Delegations** are shown only on a deployment running in lab mode, the only place where they take effect |

## Groups

| Area | 0.5.2 |
|---|---|
| Enrolled devices | Every enrolment, disable, removal or re-registration of a device updates its organization's groups and the rules in force before the change is answered. A service and a device the ledger holds as disabled or removed leave the automatic groups |
| OS groups | A group that includes devices by platform takes each device's OS from what the device reports over its own connection: the control plane decides it once, for the Console and every Edge, and keeps it in the device's ledger entry, bound to the registration it was decided for. A device registered again starts with no OS until it reports one |
| More conditions | A group can include members by steering state (**Steered devices** adds every enrolled device, **Not steered** every server) and servers by tag. Conditions that can match nothing together (an OS with a range or a tag, **Steered devices** with a range or a tag, **Not steered** with an OS) are refused |
| Edit in place | **Edit** on a group, a server or a network keeps its ID, so the rules and sites that name it keep matching (deleting and adding again gave a new ID) |
| Group risk | A device's risk is never lower than its group's: the device list shows, for example, **High (group floor)** |

## Windows

| Area | 0.5.2 |
|---|---|
| Incoming Connections | The agent applies the **Incoming Connections** exceptions as Windows Defender Firewall inbound rules in the group `DSSE Server-Initiated`. Agents before 0.5.2 never applied them. Where an organization already has **Apply exceptions** on, each Windows device enforces its exceptions, block exceptions included, as soon as it runs 0.5.2. **Stop applying** removes the rules of that group from every updated device; the device's own firewall rules are not changed. See [Incoming Connections](../../help/incoming-connections.md) |
| Signature exclusions | `subject:`, `thumbprint:`, `publisher:` and `signed:` apply only to a program that only the device's Administrators group, SYSTEM and TrustedInstaller can change: its file and every folder above it are owned by, and can be changed only by, those three (a person's own account does not count, even an administrator's); it is on a fixed local NTFS disk; and its path goes through no junction or symbolic link. A program installed for one user under that user's own folders, or in a folder directly under `C:\`, is no longer excluded and goes through the DSSE Edge. `C:\Program Files\DSSE\dsse-steer.log` names each program left out, once it runs, and why. See [Steering Exclusions](../../help/steering-exclusions.md) |
| The steering service and signatures | The steering service could stop with an access violation while it checked a program's signature, for example when a program named by a signature exclusion started: the memory holding the file's path could be freed during the check. Until the service started again (about 30 seconds in testing), a device set to fail open sent its traffic without the DSSE Edge and a device set to fail closed stopped its traffic, and repeated stops could use up the service's automatic restarts. 0.5.1 and earlier have the same defect; it is fixed |
| Trust the deployment root | [Windows agent](../../windows-agent.md#trust-the-deployment-root) now says, as the macOS guide does, that every Windows device must trust the deployment's root certificate (`deployment-anchor.pem`) in `LocalMachine\Root`. On a deployment whose step-up portal runs on the operator's certificate, nothing put it there, and for an organization inspected under the deployment's interception CA every intercepted HTTPS site failed on Windows |

## Agent updates

| Area | 0.5.2 |
|---|---|
| The publisher | On both OSes the updater installs no update and no rollback unless the device's configuration names a usable publisher: the Apple Team ID on a Mac, the signer the MSI was built with on Windows. The Console shows the refusal, once for each release. The published 0.4.0 MSI named none; every later MSI does, and installing one over 0.4.0 adds it. See [What a device already carries](../../agent-updates.md#what-a-device-already-carries) |
| Rollbacks | A rollback checks the stored package against the current requirements (its rollback mark, the file, and on Windows the store's permissions, and its signature) before it records anything, and again just before the installer starts. On Windows, `dsse-updater.exe --status`, `--once` and `--rollback` run by an administrator use the publisher of the installed service, and `--status` reports the service's keys |
| Publishing | A release file signed elsewhere and published with **+ Publish a version** is held to **Lowest version this server will publish**, as one this server signs. A version published inside a tenant for that tenant alone can be withdrawn with **Withdraw** on **Agent Releases**; the tenant's devices are then offered the version published for every tenant, and do not go back to an older one |
| Try again | Refused for a device that has not yet reported its processor type; ask again once it has reported an update result. A retry asked for before the upgrade to 0.5.2 is not delivered; ask again |
| When a device installs | The update window states that every device waits for AC power and for nobody using it; these are no longer offered as checkboxes, which changed nothing |
| macOS | A Mac brings a newly published package in the same check that brings its manifest. An update the package refused before changing anything (system extensions waiting to uninstall, a packet filter the steering guard cannot vouch for) is no longer counted towards the three failures |
| A reinstalled device | Starts over: it does not remember a version it was rolled back from. [Agent updates](../../agent-updates.md#when-a-device-installs-and-when-it-stops-trying) says what to do before reinstalling such a device |

## Console

| Area | 0.5.2 |
|---|---|
| Help | Every screen has a **?** beside its title that opens its help page for this release on the Lantern Networks website, in the screen's language. The pages are published from [docs/help](../../help/) in English and [docs/help/ja](../../help/ja/) in Japanese |
| Operators and tenants | **Enter tenant** is offered only for a tenant that has delegated its management to the operator. The operator chooses the delegation only when creating a tenant; afterwards only the tenant's administrators give it, on **Operator access**. **Tenants** shows each tenant's devices and seats |
| Overview and Devices | Devices that report and are not steering are counted in their own states. A device with no recent report whose last report said it fails open shows as **Not reporting (set to pass traffic)**, in a warning colour. Each state on **Overview** opens **Devices** filtered to it |
| DLP | A custom identifier or an Exact-Data-Match dataset that a DLP policy uses can be neither renamed nor deleted; the screen names the policies. The policy form no longer offers an account scope or company domains: the server never told the accounts apart, and saved policies work as before. A finding opens its policy |
| Logs & Audit | The **Volume** tab, which also holds legal holds, retention, deletion and the archive, is **Storage & retention** |
| DNS filtering | The screen no longer shows the operator's connectors as if they carried the tenants' lookups; each tenant's own connectors carry them |
| Applications | **Check the connection** tests an application after publishing it. Its details list the rules that name it, and say when they could not be checked. The connection test says whether the internal site's certificate is trusted, by a public CA or one under **Internal site certificates**, and why not |
| Other screens | **Policy decision check** says where each rule came from and opens it. **Built-in bypass list** shows each entry's risk and what each version changed. **Steering Exclusions** shows the oldest and the newest report of each excluded program. Rule sources name the IdP of their people and IdP groups |
| People & Service Accounts | People can be imported from a CSV or JSON file. A tenant whose people were all added by hand says **Only people added by hand**. An administrator or operator suspended before ever signing in can be given a new link with **New link** (no email is sent); an invitation link no longer activates a suspended account |
| Certificates | A CA registered under the tenant's device identity can be removed with **Remove**, and **Change the name** moves the name the tenant's devices connect to onto one made from the tenant's ID |
| Devices and tokens | The bundle for one device includes a Japanese README (`README_ja.txt`). An enrolment token keeps the device group it was issued for even if the group is renamed; an unused token issued before 0.5.2 still keeps its group from being renamed until it is used or revoked |

## Dependencies

Dependencies are updated; see [Dependency versions](../../dependency-versions.md).
ClickHouse is 26.8.70.13 (26.8.54.12 carried BusyBox findings). The service, Console,
HAProxy 3.4.9 and PostgreSQL tools images are built on Alpine 3.25; `x/crypto` is 0.61.0,
`x/net` 0.65.0 and `x/sys` 0.51.0. PostgreSQL 18.7, Patroni 4.1.5 and WAL-G 3.0.10 are
unchanged. The binaries are built with Go 1.27.5. The server images are published for
linux/amd64.

## Source of the GPL and LGPL components

The corresponding source of every GNU GPL or LGPL component in each server image is
attached to the release, one archive for each image digest, as are the archives for the
images published with 0.4.0 to 0.5.1. The offer to provide the source on request for three
years still stands. See
[Third-party software in the images](README.md#third-party-software-in-the-images).

## Known limits

- Windows: when a signature exclusion is withdrawn, a connection that another product had
  already held for its own decision may complete after the block that covers the
  withdrawal is in place, without going through the DSSE Edge. Connections that are
  already open are not cut. Fixing this needs a change to the DSSE driver, which 0.5.2
  does not include.
- A group that includes devices by platform goes by the OS each device reports. A device
  that has not reported one is in no such group.
- Windows: while an administrator stops or restarts the `DsseSteer` service, a fail-closed
  device is not inspected.
- A device that is uninstalled and reinstalled installs again a version it was rolled
  back from, if that version is still offered.
