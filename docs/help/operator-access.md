# Operator access

The operator is the company that runs this service. **Operator access** is where this tenant decides whether the
operator may work inside it, and whether the operator must ask first before an action that cannot be undone. Below
the two settings, the time-limited permissions the operator has taken here are listed.

## Let them run this tenant

The badge reads **Allowed** or **Not allowed**. The button beside it (**Let them run it** or **Stop letting them**)
changes it at once, without asking you to confirm.

- **Allowed**: the operator can work inside this tenant with the reach of one of its administrators: read its
  rules, devices and logs, and change its settings. An action that cannot be undone, or that changes the whole
  tenant at once (for example, replacing this tenant's certificate authorities, or taking a device off the network
  at once), also needs a time-limited permission (below).
- **Not allowed**: the operator cannot read or change this tenant's rules, devices, logs or other settings. It
  can still open this screen, and still change what it sets for every tenant from its own tenant list: this
  tenant's name, status, plan and regions.

The operator chooses this only when creating the tenant. After that, only an administrator of this tenant can
turn it on; the operator can only turn it off. Under the setting, **Last changed** says
when it last changed and who changed it, and **See the record** opens **Logs & Audit** with a search for those
changes.

## Ask you before anything irreversible

The badge reads **Asked first** or **Not asked**; the button is **Ask me first** or **Do not ask**.

- **Asked first**: each time-limited permission the operator asks for waits until an administrator of this tenant
  selects **Approve** on it in the list below.
- **Not asked**: the operator takes the permission without waiting. It still appears in the list at once.

While it is on, the operator cannot turn it off; only an administrator of this tenant can. A change applies to the
permissions asked for after it; one already asked for keeps the rule it was asked under.

## When they used it

One row per time-limited permission, newest first:

| Column | Meaning |
|---|---|
| Started | When the operator asked for it. |
| Until | When it ends, or when it was ended early. |
| State | **Waiting for you** (needs approval), **In progress**, **Ended** (stopped early) or **Time ran out**. |
| Approved | When it was approved, **not yet**, or **not needed**. |

- **Approve**, on a row that is **Waiting for you**, lets the operator go ahead until the time in **Until**. That
  time is counted from the request: the operator's Console asks for 20 minutes, and time spent waiting for
  approval comes out of it.
- **Stop it now** ends a permission at once, whether it is in progress or still waiting.
- **What they did** opens **Logs & Audit** for the days the permission covered, where the operator's changes are
  recorded.

**Approve** and **Stop it now** take effect without a confirmation. The list shows the 50 most recent
permissions; older ones are in **Logs & Audit**. Ordinary work the operator does under **Let them run this
tenant** needs no such permission and is not listed here; it is recorded in **Logs & Audit**.

## Who can see and change it

- Opening and changing this screen needs an administrator role.
- An operator who has entered this tenant sees the same screen, whether or not it may run the tenant. The operator
  can stop a permission, but cannot approve one, and cannot turn **Ask you before anything irreversible** off.

## More

- [Administrator access and customer delegation](../administration.md#delegated-operation-inside-a-customer):
  letting the operator run a tenant, and the time-limited permissions, in detail.
- [Organizations](../organizations.md): how the operator decides **Who runs it** when it creates a tenant.
