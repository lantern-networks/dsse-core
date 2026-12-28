# Changes since 0.5.4

The baseline is the published `v0.5.4-preview` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked, and
[Moving from 0.5.4](upgrade.md) for the order of an upgrade and what to check before it.

0.5.5 changes the servers, the Console and the macOS and Windows agents.

## Slow and paused transfers

| Area | 0.5.5 |
|---|---|
| Downloads an application takes slowly | Fixed: a connection was ended when the application fell behind by about 1 MB, so a download on a busy device or one read slowly could stop part way. The agent and the DSSE Edge now tell each other how much of each connection they take, and the sender waits. Other connections of the device continue meanwhile |
| Uploads | The same holds in the other direction, where the destination takes the data slowly |
| Paused downloads | Fixed: a download paused in a browser was ended after about 3 minutes. It is kept while the DSSE Edge has room for it, and continues when it is resumed; see [Runtime resource quotas](../../runtime-resource-quotas.md) |

Both ends must run 0.5.5. A device with an earlier agent, or a DSSE Edge of an earlier release,
works as before.

## Internet access rules

| Area | 0.5.5 |
|---|---|
| Sites that share an address | Fixed: where an application opens a connection by address, as the Windows agent does, a rule for one site could be applied to another site at the same address, such as on a CDN. A denied site could be reached over plain http or where contents are not inspected, and an allowed one could be refused. A connection is decided by the site it asks for |
| The same on a Mac | Fixed: macOS names a connection by its address, so a connection could carry the name of another site there. That site's rules and DLP were applied, and the request was sent to it. The site the application asks for is used |
| Private applications | Fixed: a connection opened to an internet address or site could reach a private application that a connector declares by name, under the Internet Access rules alone. It is decided by Connector Access |
| Private applications of several Sites | Fixed: a flow allowed for one Site could be carried by another Site's connector, by its server name or when another Region's DSSE Edge carried it. It is carried by a connector of the Site it was decided for, or refused |
| Routes that change | Fixed: after a network was taken from a Site, or given to another, new requests on a connection already open could still go to the first Site. Each request follows the routes in force |
| Encrypted site names (ECH) | A connection that is not inspected and offers ECH is refused when a site it may be hiding is denied, asks for a sign-in, or is inspected by a rule that can stop what is sent |
| When the site cannot be confirmed | The rules of every site known at the address apply, and the strictest stands |
| Plain http | Every request on a connection is decided by the site it names. A request that the rules in force do not allow is not forwarded, and the connection ends. So does a connection whose requests can be read in two ways |
| Rules changed while a connection waits | A connection opened ahead of use is decided by the rules in force when it is first used |
| While the Console is used | Fixed: opening **Overview**, or saving a setting, held up new connections for several seconds, longer the more had been logged |

## Sign-in

| Area | 0.5.5 |
|---|---|
| Number of sign-ins | Fixed: a site whose rule asks for a sign-in asked twice in a browser, once for the connection and once for the page. It asks once |
| What a sign-in covers | One site, on one port, over https or over http |
| Requests a page makes | Fixed: after a sign-in the page opened, but the requests it made for data, what it posted and its WebSocket were refused with 401, and so were command-line tools. The sign-in covers every request to the site |
| An approval revoked in the Console | Fixed: a new approval could be made from an earlier session at the identity provider when the site was opened in another way. A revocation applies to the site's host and port in every region, whether the approval names the site or its address |

## Console

| Area | 0.5.5 |
|---|---|
| Rules | Roles that cannot change rules are no longer shown the buttons that do |
| **Certificates** | For a tenant made a moment ago, the page waits until its certificates are ready instead of showing an error |

## Dependencies

ClickHouse is 26.8.77.10. See [Dependency versions](../../dependency-versions.md).

## Known limits

- After the upgrade, a person who signed in to a website under 0.5.4 is asked once more.
- When an approval for a website is revoked by its address, other websites the person uses on the
  same port ask for a sign-in once more.
- On ports 80 and 8080, a connection whose request is not well-formed HTTP is closed.
- A connection to the internet that starts with unencrypted HTTP/2 is closed. To a private
  application it is let through, and its requests are not decided one by one.
- When the site cannot be confirmed and several sites at the address ask for a sign-in, one may
  be asked for the address and another for the site.
- Where contents are not inspected, a site that shares an address with a denied one can be refused
  when the connection offers ECH and the DSSE Edge cannot find out whether the denied site hides
  behind it, such as just after the DSSE Edge restarted.
- Where contents are not inspected, a download paused inside an HTTP/2 connection cannot be told
  from an idle connection, and is ended after 3 minutes without traffic.

The limits listed for [0.5.4](../0.5.4/changes.md#known-limits) still apply.
