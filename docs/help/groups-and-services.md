# Groups & Services

**Groups & Services** holds the named things your rules point at: devices and servers, groups of them, and
services (sets of ports). Devices that have enrolled appear here on their own. You add servers and other
destinations, put them in groups, and name the ports your rules allow. The rules in **Connector Access** and
**Internet Access** choose their sources, destinations and services from here.

Your organization's devices, servers, groups and services share one set of names. If you save one under a name
already in use, it is saved with -2, -3… added, and the Console tells you the name it was given.

## Devices & Servers

| Column | Meaning |
|---|---|
| Name | The name rules show, with a server's tags beneath it. |
| Type | **Device** (enrolled with the agent), **Server** (added here, or by publishing an application) or **Connector** (added when the connector was registered; only its name is changed here). |
| Platform | For a device, the OS it reports: macOS or Windows. Until the device has reported one, the column shows **—**. |
| Source | **Automatic** (an enrolled device), **Added by you**, or **Application** (a published application). |
| Address | A server's IP address, range or host name; for a device, the ID it enrolled with. |
| Interception | For a server, whether connections to it are inspected under the current rules and settings: **Inspected**, **Bypassed** or **Depends on device** (a rule for particular devices decides). |

Search by name, address or tag, or narrow the list with **Type**.

To add a server:

1. Select **+ Add server**.
2. **Name**: a name you will recognise in rules, such as "prod database".
3. **Address**: an IP address (10.0.0.10), a network range (10.0.0.0/24), a host name (db.example.com), or
   `*.example.com` for every name beneath a domain. Anything else is refused.
4. Optional: **Tags**, separated by commas, such as `prod, db`. A group can include every server with a tag
   (see [Groups](#groups)).
5. Select **Add server**.

- **Edit** on a server changes its name, address and tags. It stays the same entry, so rules that name it follow
  the change.
- **Rename** on a device changes only its name. A device cannot be removed here.
- **Remove** deletes a server after you confirm. Allow rules that named it no longer match it. While a deny or
  sign-in rule names it, or names a group it is a member of, it is not removed: the screen names those rules, and
  you change them first.
- A row marked **Managed in Applications** was made by publishing an application; change it on **Applications**.
  A row marked **Managed in Internet Access** is a site registered from **Sites to Bypass**; change it in
  **Internet Access**.

## Groups

Each group shows its members as badges: **N chosen** for members you picked, **Auto:** followed by the
conditions that add members on their own, and **Sensitive** when it is marked so.

1. Select **+ Create group** and enter the **Group name**.
2. Optional: **Mark as sensitive**. This only marks the group, as **Sensitive** here and in the rule forms; it
   does not change how traffic is handled.
3. Under **Choose members**, tick the devices and servers to include.
4. Optional: add members on their own. When more than one is set, a member must match all of them.
   - **Auto-include by steering state**: **Steered devices** adds every enrolled device, whether or not it is
     connected now; a device blocked or removed on **Devices** leaves the group, and one allowed again comes
     back. **Not steered (servers and other destinations)** adds every server.
   - **Auto-include by platform** adds every device that reports that OS, from the moment it does.
   - **Auto-include by network range** takes a range in the form 10.0.0.0/24 and adds every server whose IP
     address, or the start of whose range, lies inside it; a server named by host name never matches.
   - **Auto-include by tag** adds every server that carries the tag, written in either case.

   A device has an OS and no address or tag, and a server the reverse, so an OS is not combined with a range or a
   tag, **Steered devices** with a range or a tag, or **Not steered** with an OS: the form refuses these, as they
   match nothing. Tags are a server condition.
5. Select **Create group**.

**Members** lists who is in the group now, chosen and automatic together. **Edit** opens the same form and saves
the same group, so rules that name it keep matching. **Delete** deletes the group after you confirm; allow rules
that named it no longer match its members. While a deny or sign-in rule names the group, it is not deleted: the
screen names those rules, and you change them first.

Below your groups, **Built-in groups (read-only)** lists well-known services (sign-in, AI, collaboration, and
heavy media and sync traffic) that a rule can choose as its destination; **Includes** shows their host names.
**Interception** there is the treatment recommended for the group (**Inspecting recommended** or **Not inspecting
recommended**), not a setting: whether a connection is actually inspected is decided by **Internet Access** rules
and **Inspection Settings**.

## Services

The built-in services (HTTPS tcp/443, SSH tcp/22, RDP, SMB, DNS and others) are listed without **Edit** or
**Delete**. To add your own:

1. Select **+ Add service** and enter the **Service name**.
2. Under **Ports**, choose TCP or UDP and enter a port from 1 to 65535. **+ Add port** adds a row; **Remove**
   takes one away.
3. Select **Add service**.

**Edit** saves the same service, so rules that use it follow the change. **Delete** deletes it after you
confirm. Change the rules that use a service before you delete it: in **Connector Access** and **Internet
Access** alike, an allow rule whose service is gone matches nothing, and a rule that denies or asks for sign-in
applies on every port.

## Notes

- An operator who has not entered a tenant works here on their own organization's entries; after entering a
  tenant, on that tenant's.

## More

- [Connector Access](connector-access.md) and [Internet Access](internet-access.md): the rules that use these.
- [East-West policy](../east-west-policy.md): which destinations a Connector Access rule can name.
- [Egress policy](../egress-policy.md#what-a-rule-contains): what an Internet Access rule takes from this
  screen.
