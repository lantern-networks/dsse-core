# Internet Access

**Internet Access** decides what your organization's devices and signed-in users may reach on the internet, and
whether that traffic is inspected (its TLS opened and its content checked). Each rule says who, to where, on
which service, and what happens.

Whether traffic is actually inspected also depends on **Inspection Settings**, the device configuration and the
other exclusions (**Sites to Bypass**, **Built-in Bypass List**).

## What the list shows

| Column | Meaning |
|---|---|
| Rule | The rule's name and, under it, its priority. Built-in rows are also marked **Built-in (default)**. |
| Flow | Source → destination : service. **Any** means no restriction on that side. A person is shown by name with their source in parentheses: for a person from an IdP, that IdP's name on **IdP integration**. An IdP group is followed, in parentheses, by the sources of its people on **People & Service Accounts**. A person a rule names without a source reads **(source not recorded)**. |
| Access | **Allow**, **Verify** (the person must sign in first) or **Deny**. A rule limited by risk also shows at what risk it applies, such as **Only at High risk or higher**. |
| Contents | **Inspected** or **Not inspected**. Under it, **Company accounts only** on a rule that restricts a service to your company's accounts. |
| Status | **Active** or **Disabled**. |

Rules are consulted from the smallest priority number up, and the first rule that matches a connection decides
it. The list is in that order. Besides your own rules, it can show:

- **Built-in (default)** rows. Each decides a connection that none of the rules above it matched. They have no
  Edit or Delete; **Disable** and **Enable** switch them. Disabling the only remaining active built-in Allow row
  asks you to confirm first, because every connection that no rule allows is then denied.
- **Operating-system and certificate traffic** (**Not inspected (system)**): traffic from the operating system
  that accepts only a known certificate (certificate pinning), so inspecting it stops the operating system
  working. It is switched on or off as one set.
- **Cert-pin bypass**: the sites registered from **Sites to Bypass**, in one row; **Details** lists them.

A new organization starts with one rule, **Everything, allowed and inspected — the rule to narrow first**. Narrow
it, or put narrower rules above it, as part of setting up.

## Add a rule

1. Select **+ Add rule**.
2. **Priority (lower wins)** starts ahead of every rule in the list, built-in rows included. If you change it,
   keep it smaller than any broader rule this one must come before.
3. **Name (optional)**: a name you will recognise in the list and the logs.
4. **Source (who — people, devices, or agents)**: **Any (wildcard)**, or choose devices and groups from the list, people and
   IdP groups (**＋ Add person / group**) and agents (**＋ Add agent**). When you choose sources of different
   kinds, a connection from any one of them matches.
5. **Destination (where)**: **Any (wildcard)**, or choose servers and groups from the list, or add a server
   (**＋ Add server**) with a name and its IP, network range or domain.
6. **Service (what)**: **Any** for every port, or a service such as HTTPS (tcp/443). Services are defined in
   **Groups & Services**.
7. **Access**: **Allow**, **Authenticate (verify identity)** or **Deny**. With **Authenticate**, you can set the
   **Sign-in requirements (for Authenticate)** below it.
8. **Contents**: **Inspect (decrypt)** or **Do not inspect it**. A new rule starts with inspection on. With
   **Deny**, **Do not inspect it** cannot be chosen. Only the **Any** and device parts of a rule's source can
   decide inspection; for people, IdP groups or agents the list warns and only the access part applies.
9. Optional: **Apply only when risk is at least** sets the risk at which the rule applies (see
   [Narrowing by device and user risk](#narrowing-by-device-and-user-risk)). **DLP policy** applies a policy made in **DLP Policies** to the inspected traffic; it is shown when
   your organization has DLP. For services where only company accounts should be used, see
   [Company accounts only](#company-accounts-only).
10. Select **Save rule**.

## Edit, disable or delete a rule

- **Edit** opens the same form as adding; saving it changes that rule.
- **Disable** keeps the rule in the list and stops it from deciding any connection; **Enable** brings it back.
- **Delete** deletes the rule after you confirm.

When you disable or delete a rule, a broader rule below it can decide instead. To see which rule decides a given
connection, use **Policy decision check**.

## Company accounts only

Anthropic Claude, ChatGPT, Google Workspace and Microsoft 365 can be restricted to your company's own accounts. First register
your company's domains or organization IDs in **SaaS Tenant Restriction**. You do not have to turn enforcement on
there; doing so restricts the whole organization, whatever the rules say.

1. In **Destination (where)**, choose only services to restrict: **Claude**, **ChatGPT**, **Google Workspace (all
   Google services)** or **Microsoft 365 (Outlook, OneDrive, Teams)**. With any other destination in the rule, the next
   field is not shown.
2. Set **Contents** to **Inspect (decrypt)**.
3. In **SaaS tenant restriction**, choose **Company accounts only**. Only the devices and people in the rule's source
   are restricted. For people, IdP groups or agents, the restriction works only where the traffic is already inspected,
   by **Inspection Settings** or another rule. Using ChatGPT without signing in is blocked as well.

With a DLP policy, the two combine:

| What you want | SaaS tenant restriction | DLP policy |
|---|---|---|
| Company accounts only; customer lists and the like are blocked | **Company accounts only** | A policy that blocks |
| Personal accounts allowed; customer lists and the like are blocked | **Do not restrict** | A policy that blocks |
| Company accounts only; customer lists allowed there | **Company accounts only** | A policy that blocks, with **On the company account, record what DLP finds and do not block** ticked |
| Personal accounts allowed; customer lists allowed on the company account only | **Do not restrict** | The same, ticked |

To use the tick box, register the company's accounts in **SaaS Tenant Restriction** first. Recording only applies where the DSSE Edge can tell that an upload goes to the company account. Any other upload is
blocked as the DLP policy says.

| Service | Uploads known to go to the company account |
|---|---|
| Anthropic Claude | Messages and files sent with the company account. |
| ChatGPT | Messages and files sent with the company workspace. |
| Microsoft 365 | Traffic to your company's SharePoint and OneDrive. Register your onmicrosoft.com domain in **Allowed tenant IDs** in **SaaS Tenant Restriction**. |
| Google Workspace | None. In a rule for Google Workspace alone, **On the company account, record what DLP finds and do not block** is not shown. |

It is the service, not DSSE, that blocks a personal account. What was sent before that has reached the service.

## Narrowing by device and user risk

A rule can be limited by the source's current risk. Choose **Medium or higher**, **High or higher** or **Critical**
under **Apply only when risk is at least**, and the rule matches a connection only while the source's risk is at
that level or above. **Any (no risk gate)** matches whatever the risk.

The source's risk is the higher of these:

- The device's risk: set for each device on **Devices**, and for a device group, which applies to every device in
  it. A DLP policy with **Raise device
  risk on an abnormal burst** also raises it when detections come in.
- The person's risk: set on **People & Service Accounts**, and used for connections from the devices the person
  is assigned to on **IdP integration**.

For example, a **Deny** or **Authenticate (verify identity)** rule set to **High or higher** and placed above a broad
**Allow** rule stops, or asks to verify, only the devices and people whose risk has become high.

## Rules that name people

A connection from a device belongs to the person assigned to the device's OS account in **IdP integration**.
When the DSSE Edge cannot identify the person who opened a connection (no assignment, for example), a rule that
**allows** people or IdP groups does not let it through, even if the person named is the one using the device.
Rules that **deny** or **authenticate** people still apply to such a connection.

A rule names a person together with their source (the **Source** column on **People & Service Accounts**). On
connections from devices, a person with the same subject from another source is someone else, and a rule naming one
never matches the other. Where the same subject comes from more than one source, the rule's Source
picker shows the source in parentheses after the name. See
[Rules that name people](../device-user-authentication.md#rules-that-name-people).

## More

- [Egress policy](../egress-policy.md): how rules are compiled, inspection and bypass, and how to diagnose a rule
  that seems to have no effect.
- [DLP](../dlp.md): what a DLP policy detects and does.
