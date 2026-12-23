# Inspection Settings

**Inspection Settings** decides whether the contents of your devices' traffic are read. To inspect a connection,
the DSSE Edge decrypts its TLS so that its content can be checked. Traffic that is not inspected still
goes through the DSSE Edge and is still allowed or denied by the rules; only its content is left unread. The
screen also holds how the DSSE Edge connects to the sites themselves (**Origin TLS compatibility**).

## Who can change what

| Part | Scope and who changes it |
|---|---|
| **Origin TLS compatibility** | This tenant only. Its administrators who may change policy, and an operator who has entered the tenant when the tenant allows it in **Operator access**. |
| The inspection mode, its list, and the operating-system traffic | The whole deployment. Only an operator who may change policy, while not inside a customer tenant. For everyone else the controls are greyed out; the note at the top of this part says who may change them. |
| **Services you can leave uninspected** | This tenant only. Its administrators who may change policy, and an operator who has entered the tenant when the tenant allows it in **Operator access**. Each choice is a rule in **Internet Access**. |

## Origin TLS compatibility

**Connection mode** is **Same as browsers (default)** or **Strict**. With the default, the DSSE Edge also offers an
older key exchange, as browsers do, so older sites open; the screen warns that if such a site's server key leaks
later, recorded traffic could be decrypted. With **Strict**, some older sites that open in a browser do not open
through DSSE. Certificate checks and inspection stay on in both.

Choose a mode and select **Save**. An operator outside any tenant is asked to choose one first (**Open
Tenants**).

## Configured inspection default

**Configured inspection default** shows the mode, **Inspect everything (default)** or **Inspect only what I list**.
The DSSE Edges inspect with these defaults.
With the second, **Decrypted hosts** lists the hosts that are inspected. **Explicit bypass patterns** counts the
host patterns that are left uninspected for this tenant. When rules for particular devices exist, a line says
that these lists are the ones shared by every device. To see whether a particular destination is inspected, use
**Policy Decision Check**.

## The operator's settings

- **Inspect everything** inspects all traffic except what is excluded. **Inspect only what I list** inspects the
  hosts and services in the list below it and, for each tenant, the destinations of its **Internet Access** rules
  whose contents are set to **Inspect (decrypt)**; everything else passes uninspected. In both modes, what is
  excluded is not inspected.
- Fill the list before switching to it. Under **What to inspect when 'inspect only what I list' is on**, tick the
  services (**Sign-in**, **AI**, **Collaboration**), add other destinations one per line (`*.example.com` covers
  everything under it), and select **Save this list**. Keep the sign-in services ticked, or **SaaS Tenant
  Restriction** stops working; DLP and **AI service usage** need the AI services. The list is kept while
  everything is inspected, and is used from the moment you switch. Switching with an empty list asks you to
  confirm first; with the list empty, only the destinations that tenants' rules select are inspected.
- Some operating-system and certificate-check traffic accepts only a known certificate and fails when it is
  inspected. It is left uninspected by default (**OS bypass enabled**). **Inspect the operating-system traffic
  too** and **Stop inspecting the operating-system traffic** switch it for the whole deployment, without asking
  first.

## Services you can leave uninspected

Each service (**Microsoft 365 files and meetings**, **Google Drive, Docs and video**, **Slack files**, **Zoom calls**) has a
button and a badge, **No service bypass** or **Bypass rule saved**.

- **Do not inspect it** immediately adds an **Internet Access** rule for this tenant, listed as **Not inspected:**
  followed by the service name. It allows any source to reach the service without inspection.
  The rule is saved at priority 900000. Give any access rule that should take
  precedence a smaller number. Changing the priority changes which access rule wins. It does not turn inspection on.
- **Inspect it** asks you to confirm, then removes the active rules that leave the service uninspected, including
  any made in **Internet Access**. If one of them also covers other destinations, nothing is removed and the
  screen asks you to edit it in **Internet Access** instead. Removing the rule does not by itself make the
  service inspected: the mode, the list and the other exclusions still apply.

## Notes

- Single sites that break when inspected are handled in **Sites to Bypass** and **Built-in Bypass List**.

## More

- [Egress policy](../egress-policy.md#save-and-verify-inspection-defaults): inspection defaults and service
  bypass rules, and how to verify them.
- [Upstream TLS compatibility](../upstream-tls.md): the two connection modes in detail.
- [SaaS tenant restriction](../saas-tenant-restriction.md): why sign-in services must stay inspected.
