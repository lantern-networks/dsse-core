# Sites

A **site** is an entrance to one of your internal networks — a data centre, an office, a cloud network. You put
one or more **connectors** in it: small programs on a server inside that network, which carry connections from
your devices to the internal systems there. **Sites** lists your sites and the connectors in each.

## What the list shows

Each site has a card with its name and its state:

| State | Meaning |
|---|---|
| **Healthy** | All its connectors are online; with **Expected connectors (HA target)** set, at least that many are. |
| **Degraded** | Some of its connectors are not online; with a target set, fewer than the target are. |
| **Down** | None of its connectors is online. |
| **No connectors** | No connector has enrolled into the site yet. |

Inside the card, each connector has a row with its **Availability** (**Online** or **Offline**) and its
**Last heartbeat**.

## Create a site

1. Select **+ Create Site**.
2. **Site ID**: a short ID that cannot be changed later. Connectors enrolled with it join this site.
3. **Display name**: the name shown in lists, such as "Tokyo DC".
4. Optional. **Region**: the name of the region whose entrance is nearest the site, as shown beside each address
   in **Add connector** (for example region-a). A connector tries this region's entrance first, unless the site
   sets an order (on a deployment with more than one entrance, **Entrances its connectors use, in order**).
5. Optional: **Expected connectors (HA target)** — the site reads **Degraded** when fewer are online — and
   **Deployment type**.
6. Select **Create**.

## Add a connector

1. On the site's card, select **Add connector**. The dialog lists the entrances the connector will use, in the
   order it tries them. With two or more, when the entrance in use stops answering, the connector reconnects
   through the next one; connections open through the lost entrance are not carried over, and applications open
   them again. With only one, the dialog warns that everything behind the connector is unreachable while it is
   down.
2. Select **Download the program** and **Download the settings**. Download the settings file straight away: the
   one-time key inside it is not shown again, and the file is a credential until the connector has run once.
   Each time this dialog opens it makes a new key, and settings files from earlier openings can no longer
   enrol a connector; connectors that are already running are not affected.
3. On the server that will run the connector, in the folder holding both files, run the commands under
   **2. Run this on that machine**. When the program is an archive, the first line extracts it and the next one
   installs it with the settings file. The connector starts on its own and starts again after a restart.
4. On the same server, run the check the dialog shows (`sudo dsse-connector-install --verify ...`). It reports
   whether the connector enrolled, whether its certificate was issued by this deployment, and whether every
   entrance answers.
5. Select **Done**. The list is read again and the connector shows **Online** on the site's card.

## Networks

**Networks** on the card sets what the site's connectors reach: choose networks from the list, or type a host
name. Define networks first on the **Networks** screen. Every connector in the site serves them, and no restart
is needed. A destination outside them cannot be reached through the site; **Test reachability** on a private
application says so.

## Details, edit, rename, remove

- **Edit** changes the display name, the region, the entrance order (with more than one entrance), the target and
  the deployment type. The site ID cannot change.
- **Details** on a connector's row shows its state, including the region it is connected through
  (**Connected through**), its version and its uptime.
- **Rename** gives a connector a name shown in the Console. **Remove** takes a connector off the site. One that
  is still running appears again the next time it connects, so first stop it and keep it from starting again on
  its server: `sudo systemctl disable --now dsse-connector`.
- **Delete** is offered for a site made in the Console and removes it after you confirm. Its connectors are not deleted, but the site's
  name, region and redundancy settings are lost.

An administrator who can only read sees the sites, their connectors and their networks without these buttons;
**Details** stays.

## More

- [Connector](../connector.md): installing, checking and recovering a connector.
