# Built-in Bypass List

Some well-known services check their own certificates and stop working when their TLS is opened for inspection:
Apple push notifications and iCloud, operating-system updates, certificate checks (OCSP/CRL) and a few others.
**Built-in Bypass List** shows these services, which are not inspected from the start, and lets you change that
for your tenant one entry at a time. Because they are bypassed from the start, they work without any setup and
do not turn up as recommendations in **Sites to Bypass**.

## What the list shows

| Column | Meaning |
|---|---|
| **Entry** | The service, with a short note on what its traffic is and what breaks when it is inspected. |
| **Vendor / Category** | Who provides the service, and what kind of traffic it is. |
| **Risk** | The risk of not inspecting this traffic: **High**, **Medium** or **Low**. |
| **Patterns** | The host names the entry covers. A name starting with `*.` stands for the subdomains under it. |
| **State** | **bypassed (default)**, or **disabled** when your tenant has disabled the entry. While the whole list is turned off, an entry you have not changed reads **list turned off**. |
| **Actions** | **Disable**; on a disabled entry, **Restore default**. |

The version of the list in use is shown beside **Reload**.

## Change an entry

- **Disable** asks you to confirm, because the service may stop working when it is inspected.
- **Restore default** puts the entry back on the list.

**Disable** stops the entry being bypassed for your tenant; it does not force inspection by itself. Whether the
traffic is then inspected follows **Inspection Settings** and your
rules: with **Inspect everything** it is inspected unless something else excludes it, such as a rule in
**Internet Access** or a site in **Sites to Bypass**; with **Inspect only what I list** it is inspected only if
**Inspection Settings** lists it or an **Internet Access** rule inspects it.

Check the result with a new connection from a device.

## The list as a whole

The whole list is switched on or off by the **Operating-system and certificate traffic** row in **Internet
Access** (the same switch as the operating-system button on **Inspection Settings**). It is one switch for the
whole deployment, and only an operator who has not entered a tenant can change it. When it is off, nothing on
this list is bypassed, and the screen says so above the list.

## Signed catalog feed

At the bottom, **List in use:** says whether the built-in list (**built in**) or a **signed update** is in use, and
**version:** gives its version. A signed update replaces the built-in list. When updates have been applied, a
history lists each **Version**, its **Signer**, when it was **Applied**, and under **Changes from the version
before** how many entries it added, removed and changed. **Show changes** lists them: the entries added, with their
host names; the entries removed; and, for an entry in both, the host names added or removed and a change of risk.
The first update is compared with the built-in list. Applying an update or rolling back to
an earlier one changes the list for the whole deployment, so an operator does both outside a tenant, from **Your own
organization** in the operator's menu.

## Notes

- A tenant's administrators work on their own tenant. An operator works on a customer tenant after entering it,
  while that tenant lets the operator run it. Outside a tenant, the operator sees the list without the per-tenant
  actions, and applies or rolls back signed updates.
- An **Analyst** sees the list but cannot change it.

## More

- [Egress policy](../egress-policy.md#built-in-bypass-overrides): what the overrides change, and how signed
  catalog updates are checked.
- [Sites to Bypass](sites-to-bypass.md): sites outside this list that refuse inspection.
- [Internet Access](internet-access.md): the **Operating-system and certificate traffic** row.
- [Inspection Settings](inspection-settings.md): **Inspect everything** and **Inspect only what I list**.
