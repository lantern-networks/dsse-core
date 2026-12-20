# Connector Access

**Connector Access** decides which of your devices may reach which internal systems through a site's
connectors — a file server over SMB, a server over SSH or RDP, an internal web application.

What you decide here covers only destinations within what a site's connectors can reach: the networks chosen
under **Networks** on the site's card in **Sites**, and the host names entered there. A connection outside that,
even to an internal system, does not go through a connector and is decided by the **Internet Access** rules. To
bring an internal system within reach, define a network containing its address in **Networks** (in the
navigation) and choose it on the site's card, or enter the system's host name on the card. Connections that internal servers start towards your devices are
set in **Incoming Connections (server-initiated)**.

## The stage of Connector Access

A banner at the top says how far Connector Access is enforced, and its buttons move it a step:

| Stage | What happens |
|---|---|
| **OBSERVE** | Connections to internal systems are allowed and recorded, not blocked. Rules are not applied. A new organization starts here. |
| **PARTIAL ENFORCE** | Rules apply. A connection no rule matches is still allowed. |
| **FULL ENFORCE** | Rules apply, and a connection no rule matches is denied. |

Connections through the browser door to a published application (see [Applications](applications.md)) are decided
by the rules that match them in every stage, **OBSERVE** included. A **Deny** or **Authenticate** rule set to
**Warn** is never a reason to let them through. When no rule matches, **PARTIAL ENFORCE** and **FULL ENFORCE**
deny the connection; **OBSERVE** lets it through only when a policy written for the application through the admin
API allows it, and denies it otherwise. An Internet Access rule never lets such a connection through. A rule whose
source is a device does not match these connections, even from the browser of a device with the agent: choose
people or IdP groups. A rule whose source is **Any (wildcard)** lets through a connection from anyone, signed in or
not.

**Start partial enforcement**, **Turn on full enforcement**, **Back to observe** and **Back to partial** each ask
you to confirm. Before full enforcement, the confirmation counts the observed flows that no rule matches yet; they
are blocked once it is on.

## Observations: build rules from what was seen

The **Observations** tab lists the connections seen so far, with **Source**, **User**, **Destination**,
**Service**, **Count**, **Last seen**, and **Coverage**: **covered** when a rule matches the flow, **uncovered**
when none does.

**User** names the person assigned to the device's OS account in **IdP integration**, with their source in
parentheses, and the OS account beneath. Without an assignment, it shows the OS account, or **system** for a
connection no user opened. **Coverage** is judged for that person, as the rules judge the connection: a flow that
a rule naming the person, or one of their IdP groups, matches is **covered**.

On an **uncovered** row, **Adopt →** opens a new rule filled in from the flow: its destination, a service from
the port, source **Any (wildcard)**, access **Allow** and **Enforce (rule bites)**. Narrow it before you save it —
an observed connection is not an approved one. If the destination is not yet in **Groups & Services**, you are
asked to name it first.

What has been observed is not everything that will happen: a device that was off, a monthly job or a
recovery procedure may not have run yet.

## What the list shows

The **Rules** tab lists your rules from the smallest priority number up; the first rule that matches a
connection decides it. Each row shows the rule's name and priority, the **Flow** (source → destination :
service), the **Access** (**Allow**, **Verify** or **Deny**, with **Only at High risk or higher** or the like when the rule is limited by risk, and marked **Warn (dry-run)** while the rule is at that
stage) and the **Status**. A person in the **Flow** is shown by name with their source in parentheses: for a person
from an IdP, that IdP's name on **IdP integration**. An IdP group is followed, in parentheses, by the sources of its
people on **People & Service Accounts**. A person a rule names without a source reads **(source not recorded)**.

## Add a rule

1. Select **+ Add rule**.
2. **Priority (lower wins)** starts ahead of every rule you already have. If you change it, keep it smaller than
   any broader rule this one must come before.
3. **Name (optional)**: a name you will recognise in the list and the logs.
4. **Source (who — people or devices)**: **Any (wildcard)**, or choose devices and groups from the list, and people
   and IdP groups (**＋ Add person / group**). When you choose sources of different kinds, a connection from any
   one of them matches. A connector is not offered as a source.
5. **Destination (where)**: **Any (wildcard)**, or choose servers, groups and applications from the list, or add a server
   (**＋ Add server**) with a name and its IP, network range or domain.
6. **Service (what)**: **Any** for every port, or a service such as SSH or RDP.
7. **Access**: **Allow**, **Authenticate (verify identity)** or **Deny**. With **Authenticate**, you can set the
   **Sign-in requirements (for Authenticate)** below it.
8. Optional: **Apply only when risk is at least** limits the rule to sources whose current risk is at that level
   or higher. The source's risk is the higher of the device's and the person's (see
   [Narrowing by device and user risk](internet-access.md#narrowing-by-device-and-user-risk)).
9. **Enforcement stage**: **Enforce (rule bites)**, or **Warn (monitor + notify, don't block yet)**. With Warn, a
   rule that would deny or require sign-in still allows the connection, and tells the user it is monitored and
   will soon require sign-in. It has no effect on an Allow rule. Switch to Enforce once you trust the rule; full
   enforcement does not do it for you.
10. Select **Save rule**.

## Edit, disable or delete a rule

- **Edit** opens the same form as adding; saving it changes that rule.
- **Disable** keeps the rule in the list and stops it from deciding any connection; **Enable** brings it back.
- **Delete** deletes the rule after you confirm.

When you disable or delete a rule, a broader rule below it can decide instead. Rules are checked in the order of
the list, so read it from the top to see which one decides a given connection.

## Rules that name people

A connection from a device belongs to the person assigned to the device's OS account in **IdP integration**.
When the DSSE Edge cannot identify the person who opened a connection (no assignment, or a connection the system
opens rather than a user), a rule that **allows** people or IdP groups does not let it through, even if the person
named is the one using the device. Rules that **deny** or **authenticate** people still apply to such a connection. To let such
connections through, use a rule whose source is devices.

A rule names a person together with their source (the **Source** column on **People & Service Accounts**). An
**Allow** rule does not let through a person with the same subject from another source, on connections from
devices or through the browser door. Through the browser door, a **Deny** or **Authenticate** rule that names a
person applies to anyone signed in with the same subject, whatever their source. How the person is found is
described under
[Rules that name people](people-and-service-accounts.md#rules-that-name-people). Where the same subject comes from more than one source, the rule's Source
picker shows the source in parentheses after the name. See
[Rules that name people](../device-user-authentication.md#rules-that-name-people).

## More

- [East-West policy](../east-west-policy.md): which traffic is East-West, the stages and rule stages in detail,
  and out-of-band sign-in.
- [Sites](sites.md): the connectors that carry these connections.
