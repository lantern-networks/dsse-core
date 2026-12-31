# Changes since 0.5.5

The baseline is the published `v0.5.5-preview` source and its artifacts. See
[Moving from 0.5.5](upgrade.md) for the order of an upgrade and what to check before it.

0.6.0 changes the servers and the Console. The macOS and Windows agents of 0.5.5 are used as they are.

## Company accounts, rule by rule

| Area | 0.6.0 |
|---|---|
| **Company accounts only** in a rule | An **Internet Access** rule can restrict Anthropic Claude, ChatGPT, Google Workspace and Microsoft 365 to the organization's own accounts, for the devices and people of that rule. Before, a restriction covered the whole organization |
| Together with DLP | The rule's DLP policy applies as well. Lists of customers can be blocked while the service is used normally, on company accounts only or on personal accounts too |
| **On the company account, record what DLP finds and do not block** | A choice in the same rule, with **Company accounts only** or without. Without it, personal accounts stay usable, and DLP blocks a list of customers there and only records it on the company account. It applies where the DSSE Edge itself can tell that an upload goes to the company's account; any other upload is blocked as the policy says |
| ChatGPT without signing in | A rule set to **Company accounts only** blocks it |
| Destinations | **Google Workspace (all Google services)** and **Microsoft 365 (Outlook, OneDrive, Teams)** can be chosen as the destination of a rule |
| Several ChatGPT workspaces | **SaaS Tenant Restriction** takes more than one workspace ID |

See [Internet Access](../../help/internet-access.md#company-accounts-only).

## Security

| Area | 0.6.0 |
|---|---|
| Where a device's connections enter | Fixed: three older entrances of the DSSE Edge, under `/network-extension/runtime-copy/`, opened a connection for an enrolled device without asking the rules and without an access-log record. They are removed. The agents of 0.5.0 to 0.5.5 do not use them |
| A device's certificate and a connector's | Fixed: the entrances a connector uses accepted the certificate of an enrolled device. A device could register a connector, name a host of its own choosing as that connector's route, read the tenant's devices, and write to its logs. A device's certificate is refused there now, a name a connector declares for itself is not a route, and a device reports only its own state |
| A removed device | Fixed: when the name of a removed device was allowed to enrol again, the certificate the removed device still held was accepted again, and was renewed on request. A certificate issued before **Allow re-enrolment** is no longer accepted |
| A device CA two tenants claim | Fixed: a tenant could register the CA directly above or below another tenant's device CA. That tenant's devices then belonged to neither, skipped the block and revocation checks at the door, and were handled under the operator's tenant. Such a registration is refused, and a certificate two tenants claim is refused at the door |
| An operator's API token inside a tenant | Fixed: a token the operator created while a tenant had delegated to it went on working after the tenant withdrew the delegation, could turn the delegation back on, and could approve the operator's own time-limited permission. It is held to the delegation as the operator is, and its changes are recorded as the operator's |
| What one tenant is told of another | Fixed: `GET /admin/recovery-readiness` listed every tenant's device and connector names to an administrator of any tenant. The signing check on **Certificates**, the list of inspection roots that share a name, a staged certificate replacement, the revocation feed, and the answers to renaming or removing a connector also told a caller about other tenants |
| The deployment's own machines | A DSSE Edge does not carry a device's connection to a machine of its own deployment on any port but 443 and 80, nor to Azure's host address 168.63.129.16 |
| The database's Patroni API | Fixed: the API each database machine publishes for the other members took a restart, a switchover and a change of configuration from whatever could reach its port, and answered in the clear. Those requests now need a credential that every database machine of the deployment holds, and the API is served over TLS with the database's certificate. Reading who the primary is needs no credential, as the database's door asks it |
| A suspended tenant | Fixed: suspending or archiving a tenant stopped its administrators from signing in, while an administrator who was already signed in and the tenant's API tokens went on working. They are refused from the next request |

## DLP

| Area | 0.6.0 |
|---|---|
| Files sent inside a form | Fixed: an Excel file or a PDF sent in base64, as Google Drive sends a small file, was not read and went through. So did a CSV file sent under the type of an Excel file or of a binary file |
| Files that cannot be read | A file with a password, an archive, a broken file, the first piece of a file sent in several, or a file that is too large is still let through, and **DLP Findings** now records it as **Not inspected**. Such rows are counted apart from detections and do not raise the device's risk |

## Database

PostgreSQL is 19.0, from 18.7. `dsse-install -upgrade` moves the deployment's data on the first
machine and keeps the PostgreSQL 18 data, so that a deployment can go back; see
[The move from PostgreSQL 18 to 19](../../operations.md#the-move-from-postgresql-18-to-19).

## Console

| Area | 0.6.0 |
|---|---|
| Last backup | The operator's **Overview** shows when the deployment was last backed up |
| **Overview** with a large access log | It opens faster |
| **SaaS Tenant Restriction** | Each service shows whether it is restricted for the whole tenant or in rules |
| Rules | The list shows a built-in service by its name, such as ChatGPT, and no longer by its catalog key |
| A suspended tenant's administrators | Fixed: the sign-in page gave the reason in English whatever its language, and an administrator who was signed in was only told that each list could not be seen. The sign-in page gives the reason in its own language, and the Console says across the top that the tenant is suspended |

## Installation and upgrade

| Area | 0.6.0 |
|---|---|
| The check at the end | Fixed: `-upgrade` waited 90 seconds before each check for something that had already happened. The check also says what it is waiting for, and names every item that failed |
| `-up` | Its check is asked again, up to three times, while the services settle, as `-upgrade` does |
| `-verify` | On a machine that holds the database, it sends Patroni a change over TLS without a credential, and fails unless Patroni shows a certificate of the database CA and refuses the change |

## Devices and connectors

| Area | 0.6.0 |
|---|---|
| **Allow re-enrolment** | From the moment it is chosen, the certificate issued under that name before is no longer accepted. A device still running with it cannot connect until it enrols again with a new token |
| A connector's routes | Where routes are configured in the Console, which is how the installer sets a deployment up, a name a connector reports for itself is shown and is not used as a route. Give the name to the site |
| A connector with a certificate of your own CA | It presents its site's bootstrap secret the first time it registers with the deployment. A connector the deployment enrolled needs nothing new |

## Known limits

- It is the service, not DSSE, that refuses a personal account. What was sent before that has reached the service.
- Uploads to Google Workspace are never treated as going to the company account, nor is anything at Microsoft 365
  outside the company's own SharePoint and OneDrive. DLP blocks them as the policy says.
- ChatGPT takes files at an address of its own. The DSSE Edge that relayed the request for that address knows whose
  file it is; if the file then arrives at another DSSE Edge, it is blocked as the policy says.
- A file sent in several requests is read one request at a time. An Excel file or a PDF sent that way is not
  read; its first piece is recorded, and the later ones are not.
- While the data is moved to PostgreSQL 19, the Console accepts no changes.

The limits listed for [0.5.5](../0.5.5/changes.md#known-limits) still apply.
