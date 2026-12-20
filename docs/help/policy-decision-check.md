# Policy decision check

**Policy decision check** shows, for one destination, which rule decides an HTTPS connection to it (TCP port
443), and whether that connection is inspected. Use it when a site is allowed or blocked when you did not expect
it, or before you change a rule, to see what decides the connection now.

## Check a destination

1. Type a host name in the box, for example `accounts.google.com`.
2. Select **Explain**, or press Enter.

The answer has three parts:

- **Decision**: **Allow**, **Deny**, or **Verify**, which asks the person to sign in. Beside it is the name of
  the rule that decided; hover over the name to see the rule's identifier. When no rule matches, it says
  **no rule matched — default deny**.
- **Connection**: **Inspected**, **Not inspected**, **Depends on the device** or **Not determined**, and what
  made it so, for example **decrypt-everything default**, **the list of traffic we do not inspect**
  (operating-system and certificate traffic, followed by the name of the group in brackets) or **a rule you
  wrote**. **Depends on the device** means a rule for particular devices changes the answer; check from a
  device the rule covers and from one it does not.
- A table of every rule, in the order they are consulted, with the ones that match marked:

| Column | Meaning |
|---|---|
| Source | Where the rule came from: **Your rule** (made in **Internet Access**), **Made by Inspection Settings** (a service set not to be inspected there), **Added from Sites to Bypass** (a site approved there), **Built-in**, or **Added through the API**. |
| Priority | Smaller numbers are consulted first. At the same number, a deny comes first, then a rule that asks for sign-in, then an allow. |
| Decision | What the rule decides when it matches. |
| Rule | The rule's name: for one of your rules, the name given in **Internet Access**. Hover over it to see the rule's identifier. Beneath it, **Open Internet Access** opens that screen; for a rule you or **Inspection Settings** made, it opens the rule's editor if you may change rules. A rule added through the API has no such link. |
| Status | **Active** or **Disabled**. A disabled built-in rule never matches. Your rules that are disabled in **Internet Access** are not listed at all. |
| Match | **Winner**, highlighted, for the rule that decides; **Overridden** for a rule that also matches but comes later; **—** for a rule that does not match. |

## What the check assumes

- Only TCP port 443. A connection on another port can be decided by other rules.
- No particular source: a rule whose source is chosen devices, people, IdP groups or agents, or that applies
  only from a risk level, does not match here. A rule with source **Any** does.
- Only **Internet Access** rules and built-in rules are checked. **Connector Access** rules are not listed and
  play no part in the answer.

## All policies

**All policies (reference — precedence order, first match wins)**, folded above the box, lists every rule the
DSSE Edge holds for this tenant, in the order they are consulted, with the same **Source** and **Open Internet
Access** as the table above.

Built-in rows have **Disable** and **Enable**. If you disable the last built-in row that allows traffic, every
connection no other rule allows is denied, so the screen asks you to confirm first, as **Internet Access** does.
**Disable** and **Enable** are shown only to those who may change policy. Your own rules are switched in
**Internet Access**.

## Notes

- Apart from switching built-in rows, nothing is changed here. Rules are made and edited in **Internet Access**.
- With no tenant selected, an operator sees their own organization's rules and shared rules. To check
  a customer's rules, switch to a tenant that has delegated management to the operator.

## More

- [Egress policy](../egress-policy.md#diagnose-a-rule-that-appears-ineffective): what to check when a rule seems
  to have no effect, and how inspection is decided apart from access.
- [Internet Access](internet-access.md): where the rules checked here are made.
