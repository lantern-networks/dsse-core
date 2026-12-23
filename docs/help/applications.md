# Applications

**Applications** lists your internal applications and SaaS applications. Here you add an application, publish an
internal one so that it has a destination and a site, and test whether the site's connectors reach it.

A device with the agent does not need an application published. A **Connector Access** rule whose destination is
the application's server is enough, as long as the server is inside the networks of a site.

## What the list shows

| Column | Meaning |
|---|---|
| Application | Its name, with its ID below. Select the name to open its details (see [Details](#details)). |
| Type | **Internal app** or **SaaS app**. |
| Sensitivity | **Low**, **Normal** or **High**. A **High** application is reached only from devices with the agent, not through the browser door. |
| Published | **Published** or **Not published** for an internal application; — for a SaaS application. |
| Status | **Active** or **Disabled**. |

Search by name or ID, narrow the list with **Type**, and **Reload** to read it again.

## Add an application

1. Select **+ Add application**.
2. **Application ID**: a short key without spaces. It cannot be changed later. If you enter the ID of an
   application already in the list, that application is updated instead.
3. **Display name**, **Type**, **Sensitivity** and **Status**.
4. Select **Add application**.

An application added this way has no destination, and rules cannot choose it. Only publishing makes an internal
application a destination that rules can choose by name; a SaaS application cannot be published.

## Publish an internal application

Publishing gives the application a destination and the site whose connectors reach it. Once published, it is
one of the destinations a rule can choose (it appears in **Groups & Services** as **Application**), and
**Test reachability** tests it.

1. Select **+ Publish private app**, or **Publish** on an internal application's row (its ID is kept).
2. **Application ID** and **App name**.
3. **App type**: **Web app**, **TCP app** or **Network route** (a range such as 10.20.0.0/16).
4. **Private destination**: the host name the connector reaches, or the range for a **Network route**. An IP
   address works; a host name is recommended.
5. **Port**: the port the application answers on. Left empty, 443 is used; for an HTTP application, enter its
   port (for example 80).
6. **Site**: the site whose connectors reach the application. Publishing requires one.
7. **Routing namespace (CIDR routes)**: for a **Network route** only, a name that tells it apart from an
   overlapping range at another site.
8. Select **Publish**. The application is published at once, and the dialog then shows **Published
   route**, **Policy assigned** and **Users allowed now**.
9. Under **Check the connection**, select **Test reachability** to test the application just published, as
   [Test reachability](#test-reachability) describes; the result is shown in the dialog, and **Re-test** runs it
   again. A **Network route** has no single host to test, and has no such step.
10. Select **Done**.

Publishing by itself allows nobody: add a **Connector Access** rule whose destination is the application. When a
**Network route** overlaps another published route or a range a connector reaches, the dialog lists the overlap
and ways to resolve it; **Publish anyway (high-risk)** works only with its box ticked, for an administrator who
may change connectors.

## Test reachability

**Test reachability** asks a connector of the application's site to reach the destination the application was
published with: DNS, then TCP. For a **Web app** it goes on to TLS and a request for its front page; a **TCP app**
is tested by the TCP connection alone. The result is **Reachable**, **Failure layer:** with the layer that failed
and a suggested action, **No reachable connector**, **Connector tunnel not connected**, or **Probe failed**. Below are the connector used, the destination, the
addresses the name resolved to, the server certificate's subject, issuer and expiry, and the HTTP status. An
application that answers in plain HTTP shows — for TLS, with a line saying that it answered without TLS.

**Certificate check** says whether the DSSE Edge trusts the server certificate, checked as it checks the server
when it inspects a connection to it: the certificate must be issued for the name tested, be within its validity,
and be issued by a public CA or by a CA added in **Internal site certificates**. A trusted certificate says which
of the two issued it. An untrusted one says why: issued by neither, expired, not valid yet, or issued for another
name. To trust an internal site's certificate, add the CA that issued it in **Internal site certificates**.

- Test an application after publishing it. Right after publishing, the test first waits, for up to a minute, until
  the DSSE Edge has received what was published. If it has not by then, the result says so: wait a moment, then
  test again.
- A failure at the route layer means the destination is not inside the site's networks: add a network that
  holds it under **Networks** on the site's card in **Sites**.

**Policy simulation (dry-run)** shows, without sending any traffic, what the rules decide for a connection to the
application (**Decision**), whether a rule lets anyone reach it (**Policy assigned**), and how many users and IdP
groups the allow and sign-in rules for it name as sources (**Users allowed now**). A group counts as one, whatever
its size; **Everyone** means a rule's source is **Any (wildcard)**. The number leaves deny rules out: a deny rule
above those rules in the list still refuses the connections it matches. **Re-test** runs the test again.

## Details

Selecting an application's name opens its details:

- **Type**, **Published** (how it is published: **Published as a web app**, **as a TCP app** or **as a network
  route**, or **Not published**), and for an internal application its **Destination**, **Site** and, when set,
  **Routing namespace**; then **Sensitivity** and **Status**.
- **Rules that name it**: the **Connector Access** and **Internet Access** rules whose destination is the
  application, or a group it is in (**through the group** names the group). Each shows what it does and opens
  its screen, with the rule's editor for an administrator who may change rules. When the groups those rules name
  cannot be read, for example by an administrator who may not read groups, it says that some rules could not be
  checked.
- **Connection test**: **Last test** shows the result and time of the last test run in this Console since it was
  opened, or **Not tested yet**. **Test reachability** runs a test there.

## Edit, unpublish, delete

- **Edit** changes the name, type, sensitivity and status; the ID stays. Publication is kept, and a published
  application's new name is also shown where rules name it. The destination, port and site are not changed
  here: to change them, **Unpublish** the application and **Publish** it again.
- **Disabled** status takes the application's published route out of use. Its publication is kept and applies
  again when it is **Active**.
- **Unpublish** withdraws the application's route and removes it from the destinations rules can choose. An
  allow rule that named it then matches nothing. Devices with the agent still reach the server when another rule
  allows it and it is inside a site's networks.
- **Delete** removes the application after you confirm, with its route and its rule destination.
- While a deny or sign-in rule names the application, neither **Unpublish** nor **Delete** is done: the screen
  names those rules, and you change them first.

## Notes

- An administrator who can only read cannot change applications; **Test reachability** works for them.
- An operator who has not entered a tenant works here on their own organization's applications; after entering
  a tenant, on that tenant's.

## More

- [Connector Access](connector-access.md): the rules that let devices reach an application.
- [Sites](sites.md): the connectors and networks that carry it.
- [East-West policy](../east-west-policy.md): Connector Access rules and publishing in detail.
- [Browser access to a published private application](../idp.md#browser-access-to-a-published-private-application):
  what the browser door requires and relays.
