# DNS Filtering

**DNS Filtering** decides how the DSSE Edge answers the name lookups that devices make through the service: names
to block, names to send to an address you choose, and internal zones to resolve with your own DNS server. It is
one set for the whole deployment, so the operator maintains it. Inside a tenant, the screen shows the set as
text, without controls.

## What the screen shows

- **Blocked domains**: lookups for these names fail. A domain also covers its subdomains: blocking `example.com`
  blocks `www.example.com` too.
- **Redirects**: a domain and an IPv4 address (domain → address), for example a safe landing page. IPv4 lookups for
  the domain and its subdomains get that address; IPv6 lookups get no address, so devices use the one given. When
  a name falls under both a blocked domain and a redirect, it is blocked.
- **Conditional forwarding (internal zones)**: an internal zone, such as an Active Directory domain, and the
  internal DNS server that answers for it (zone → server). The zone covers its subdomains, including `_msdcs`
  used to find domain controllers; when zones overlap, the longest one applies. The DSSE Edge cannot reach internal
  DNS servers directly, so each tenant's connectors carry that tenant's lookups: a lookup goes through a
  connector of the device's own tenant whose **Networks** include the server's address. When none of that
  tenant's connectors can carry it, the lookup fails; it is not sent to public DNS instead.
- **Unmask encrypted site names (ECH)**: when on, the DSSE Edge removes the encrypted site-name information (ECH)
  from the DNS answers it gives, so blocking, rules and inspection can still see which site a device connects to.
  It affects only lookups answered by the DSSE Edge.
- **Fixed addresses kept as-is**, when shown, counts the deployment's fixed name-to-address entries. This screen
  does not change them.

## Change the set

The controls are there only for an operator who has not entered a tenant (**DNS Filtering** under **Your own
organization**).

1. Blocked domains: select **+ Add domain** and type a domain. **Remove** takes one away.
2. Redirects: select **+ Add redirect** and enter the domain and the IPv4 address.
3. Internal zones: select **+ Add zone** and enter the zone and the server, such as `10.10.0.10:53`. Each tenant
   that uses the zone needs a connector whose **Networks** include the server's address.
4. Tick or clear **Unmask encrypted site names (ECH)**.
5. Select **Review & apply**. The confirmation counts each part; select **Apply**. The screen says **DNS filtering
   applied.** and shows the saved set.

A redirect or zone row with a part left empty is refused until you complete it or remove the row; an empty
blocked-domain row is dropped. A redirect address that is not an IPv4 address, or a domain that is both blocked
and redirected, is refused when you select **Review & apply**.

## Notes

- The change takes effect without a restart.
- The set applies to every tenant on the deployment, but each tenant's lookups in an internal zone go through
  that tenant's own connectors. A tenant with no connector that reaches the server gets failures for names in
  that zone.
- A tenant's administrators and Analysts see the set as text. An operator who has entered a customer tenant sees
  it the same way, while that tenant lets the operator run it.

## More

- [Sites](sites.md): the **Networks** that decide which connector reaches an internal DNS server.
