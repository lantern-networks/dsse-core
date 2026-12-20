# Networks

A **network** is a named set of address ranges, such as "Tokyo servers" for 10.20.0.0/16 and 10.30.0.0/16.
Define it once here. A site then chooses it under **Networks** on its card in **Sites**, and the site's
connectors reach the addresses inside it.

## What the list shows

| Column | Meaning |
|---|---|
| Network | Its name. |
| Ranges | The address ranges it holds. |
| Used by sites | The sites that have chosen it, or **— not used**. |

## Add a network

1. Select **+ Add network**.
2. **Name**: a name you will recognise when you choose it for a site.
3. **Subnets**: one or more ranges, separated by commas, such as `10.20.0.0/16, 10.30.0.0/16`. Write each as an
   IPv4 or IPv6 address with its prefix length.
4. Select **Add network**.

## Change or delete a network

**Edit** opens the network's **Name** and **Subnets**. Change them and select **Save**. The sites that use the
network keep it and reach the new ranges.

**Delete** deletes a network after you confirm. The confirmation names the sites that use it. Once the network is
deleted, those sites reach none of its addresses, so remove it from them first.

## Who sees what

- Inside a tenant, the list holds the tenant's own networks and any network of the whole deployment, which
  every tenant can choose. A network of the whole deployment has no **Edit** or **Delete** there; only an
  operator who has not entered a tenant can change or delete it.
- An operator who has not entered a tenant sees every tenant's networks, with an **Organization** column naming
  the tenant each belongs to, or **Whole deployment**. **Used by sites** then includes every tenant's sites. A
  network added there belongs to the operator's own organization. **Edit** and **Delete** are offered for the
  operator's own networks and those of the whole deployment; another tenant's network is changed or deleted
  after entering that tenant.
- An administrator who may not change networks sees the list without **+ Add network**, **Edit** or **Delete**.

## More

- [What a connector reaches, and who decides](../connector.md#what-a-connector-reaches-and-who-decides): why a
  range is named here before a site can use it.
- [Sites](sites.md): choosing networks for a site.
