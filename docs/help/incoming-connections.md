# Incoming Connections (server-initiated)

**Incoming Connections (server-initiated)** holds exceptions for connections that an internal server starts
towards a device, the reverse of the usual direction: a management server connecting to a PC over SMB or Remote
Desktop, for example. Each exception says whether one server's connections to Windows devices are to be allowed
or blocked. DSSE does not change the device firewall's own default for incoming connections, nor the rules
already on the device. macOS devices are not covered. Connections that a device makes to internal systems are
set in **Connector Access**.

## Applying the exceptions

The line **Exceptions on Windows devices:** shows the setting, **On** or **Off**. A new tenant starts with
**Off**.

- **Apply exceptions**, after you confirm, turns the setting **On**. Each Windows device of this tenant then keeps
  the registered exceptions as Windows Defender Firewall inbound rules in the group `DSSE Server-Initiated`: an
  **Allow** exception lets its server's connections through, and a **Block** exception stops them. An exception for
  a device group goes only to the devices in that group. When you add, change or delete an exception, the devices'
  rules follow. To see the rules on a device, open Windows Defender Firewall (`wf.msc`) on it.
- **Stop applying**, after you confirm, turns the setting **Off**. Each Windows device removes the rules of the
  group `DSSE Server-Initiated`; the device's own firewall rules stay as they are. The exceptions stay in the list.

## What the list shows

| Column | Meaning |
|---|---|
| Server | The address of the server the exception is about. |
| To device group | The device group it is for; **—** for every device. |
| Service | The TCP port, such as `tcp / 445`, or **Any service**. |
| Owner | The person or team responsible for the exception. |
| Expires | The date the exception stops being sent to devices, at 00:00 UTC. Each device takes it off its firewall rules the next time it fetches the exceptions. |
| Action | **Allow** or **Block**. |
| Manage | **Edit** and **Delete**. |

After its expiry date, an exception stays in the list until you delete it or move the date.

## Add an exception

1. Select **+ Add exception**.
2. **Exception ID**: a short ID, such as `ex-1`. It cannot be changed later. An ID that is already in the list
   replaces that exception.
3. **Source (server)**: a server you added in **Groups & Services** with an IP address or a network range. Define it
   there first if it is not offered.
4. **Destination (device group)**: **Any device group**, or one of the tenant's device groups (the **Device groups** tab
   of **Devices**).
5. **Service**: **Any service**, or one TCP port of a service from **Groups & Services**. Each choice is one port;
   for a service with several ports, add one exception per port. UDP services are not offered.
6. **Business owner**: the person or team responsible. Required; without it the exception is refused.
7. **Expires**: the date the exception stops being sent to devices, at 00:00 UTC on that date. Each device takes
   it off its firewall rules the next time it fetches the exceptions. Required.
8. **Action**: **Allow** or **Block**.
9. Select **Add exception**.

## Edit or delete an exception

- **Edit** opens the same form; the exception ID cannot change. When the exception names a service, **Service**
  starts at **Keep current condition:**, so the current service is kept unless you choose another.
- **Delete** deletes the exception after you confirm.

## Notes

- Without permission to change incoming connections, the screen is read-only: there is no **+ Add exception**, no
  switch, and no **Manage** column.

## More

- [East-West policy](../east-west-policy.md#editing-incoming-exceptions): how exceptions are edited, and which
  conditions are accepted.
