# Licensing & Seats

**Licensing & Seats** shows how many devices the licence covers, how those seats are divided among your
tenants, and which tenants cannot enrol a new device right now. Operators apply licences and give out seats
here. A tenant's own administrators see the same screen for their tenant only, without the buttons.

## The licence

A box at the top lists any tenant that cannot enrol a new device, with the reason. Devices those tenants already
run are not affected. Below it, a card describes the licence:

| Shown | Meaning |
|---|---|
| **Licensing is not enforced on this deployment** | Devices enrol without a seat limit. This is what a deployment set up with the installer shows. Here a licence cannot be applied and no seats can be given, so **Apply a licence**, **Give seats to a tenant** and **Change seats** cannot be selected. |
| **No licence installed** | This deployment requires a licence and none has been applied. No device can enrol until one is. |
| **N seats licensed** | A licence is in force: its seats, and how many are not yet given to a tenant. |

With a licence in force, the card also shows the next change (the seats changing, renewal due or new
enrolments stopping, whichever comes first) and the optional capabilities the licence includes. An operator
also sees how many agents are enrolled against it and how much of the licence is left, **Evaluation** for an
evaluation licence, the end of the service as a possible next change, and, when the licence is made up of more
than one block of seats, each block and when it ends.

## Apply a licence

1. Select **Apply a licence**.
2. Paste the licence file your vendor sent, or choose the file.
3. Select **Check this licence**. Nothing changes yet: the dialog shows the seats before and after, the renewal
   date, whether it is an evaluation licence, and whether you would then have given out more seats than it
   grants.
4. Select **Apply it**. If you change the text after the check, the button checks it again first, and you then
   select **Apply it** once more.

## What the list shows

The table lists the tenants that have seats or enrolled devices.

| Column | Meaning |
|---|---|
| Tenant | Its name. Your own organization is listed too when it has seats or devices. |
| Seats given | The seats given to it, or **none**. |
| In use | Its enrolled devices. Connectors hold a seat too, and are counted separately: "3 (2 devices, 1 connector)". |
| Can enrol? | **OK**, or **Cannot enrol** with the reason. |

## Give, change or take back seats

1. Select **Give seats to a tenant**, or **Change seats** on a row.
2. **Tenant** (only when giving seats; **Change seats** already names it): choose it; your own organization is
   **Your organization**.
3. **Seats**, and optionally **Note (optional)**.
4. Select **Save**.

The seats given to all tenants together cannot exceed the seats licensed; a larger number is refused. Without a
licence in force there are no seats to give, so **Give seats to a tenant** and **Change seats** cannot be
selected. **Take back** (on a row with
seats) removes the tenant's seats after you confirm and returns them to the seats not yet given out.

Seats are a number to plan with, and they do not by themselves stop a tenant enrolling. A tenant past its
seats, with its seats taken back, or with none can still enrol new devices for as long as **Can enrol?** reads
**OK** for it. **Can enrol?** gives the answer a new device of that tenant would get: **Cannot enrol** appears
when there is no licence in force where one is required, when the licence's date for new enrolments has
passed, or, on a deployment that holds tenants to their seats, when the tenant has as many devices as seats.

## Notes

- Inside a tenant, and for a tenant's own administrators, there are no buttons: licences and seats are changed
  by an operator outside any tenant.
- A tenant's administrators see the licence's seat totals and their own row, not other tenants'.
