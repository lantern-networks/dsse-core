# Sites to Bypass

Some sites work only with their own certificate (certificate pinning): when their TLS is opened for inspection,
the application using them refuses the connection. **Sites to Bypass** is where you register such sites so that
they are not inspected. Their traffic still goes through the DSSE Edge; only its content is not inspected. The
DSSE Edge notices sites that keep rejecting the inspection certificate and lists them here as recommendations, but
it never stops inspecting a site on its own: a site is bypassed only after you register it.

## What the screen shows

The upper list holds the recommendations, most failures first. The lower one, **Currently bypassed (not
decrypted)**, lists what is not being inspected right now. **Filter by host…** narrows both lists.

| Column | Meaning |
|---|---|
| **Site (host / SNI)** | The site that rejected the inspection certificate, with its port. When the name that would be registered is different, it is shown underneath as **Register:**. |
| **Attribution ⓘ** | How surely the site is identified: **high** (the name was matched from the device's own DNS lookup, marked **DNS-correlated**), **medium** (the name came from the TLS connection), **low** (an IP address only, marked **investigate only**). |
| **Failures** | How many times the site rejected the inspection certificate. |
| **Last seen** | When it last happened. |
| **Status** | **Pending**, **Approved**, **Registered**, **Rejected** or **Suppressed**. A row reads **Registered** while the site's rule exists in **Internet Access**; once that rule is removed, it reads **Approved** and can be registered again. |
| **Adopt** | The actions for the row. |

Pending recommendations whose site is not identified are folded under **Show low-confidence / unclassified /
raw-IP candidates**. Many are advertising, tracking or CDN addresses that should stay inspected.

## Register a recommended site

1. Check that the site is one your users need, then select **Approve**.
2. Select **Materialize (apply bypass)** and confirm with **Register bypass**. A recommendation marked
   **investigate only** asks you to confirm a second time.
3. A new row for the registration appears, marked **Registered**. The recommendation you approved stays
   **Approved**.
4. Select **Reload** after a moment and check that the site is in **Currently bypassed (not decrypted)**.

A recommendation that has only an IP address can be approved but not registered; its row says **Identify an
exact hostname before registration.** Find the site's name and register it by name.

## Register a site by name

1. In **Add a pinned site by host, e.g. gateway.example.com**, type one exact host name, such as
   `app.example.com`.
2. Select **Register bypass**, or press Enter.

An IP address, a wildcard, a URL, a port or a range is refused. A name does not cover its subdomains, so register
each name the site uses.

## Decline a recommendation

**Reject** and **Suppress** each ask you to confirm. The row stays in the list, marked **Rejected** or
**Suppressed**. Either way the site stays inspected, and later failures are still counted on the same row.
**Re-approve** brings it back to **Approved**.

## Stop bypassing a site

A registration is removed in **Internet Access**, not here. Open the **Cert-pin bypass** row's **Details**, then
select **Re-intercept** to remove the site, or **Disable** to keep it in the list without effect. Rejecting a
recommendation does not remove a registration.

## Notes

- A registration applies to every device of the tenant, on every DSSE Edge.
- A registration is saved as an Internet Access rule that allows the site, on any port, and is checked after all
  your own rules. A rule of yours that decides the site still decides it; when none does, the registration lets
  the site through, even if nothing else would.
- **Currently bypassed (not decrypted)** also includes the **Built-in Bypass List** entries in force and the
  destinations of Internet Access rules whose source is **Any (wildcard)** and whose inspection is **Do not
  inspect it**.
- A tenant's administrators work on their own tenant. An operator works on a customer tenant after entering it,
  while that tenant lets the operator run it; outside a tenant, this screen is not in the operator's menu. An
  **Analyst** can see the lists but not change them.

## More

- [Egress policy](../egress-policy.md#exact-destinations-for-pinned-site-registration): which names can be
  registered, and how a registration relates to the rules.
- [Internet Access](internet-access.md): the **Cert-pin bypass** row, where registrations are removed.
- [Built-in Bypass List](built-in-bypass-list.md): the services that are not inspected from the start.
