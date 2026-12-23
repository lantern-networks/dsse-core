# Administrators

**Administrators** lists the people who can sign in to the Console for this tenant, and what each of them may do.
Everyone listed works on this tenant only: nobody here can see or change another tenant.

## What the list shows

| Column | Meaning |
|---|---|
| Administrator | The person's email address. |
| Roles | What the person may do. See [Roles](#roles). |
| Status | **Active**, **Suspended** (cannot sign in), or **Invited** (has not signed in yet). |
| Last sign-in | When the person last signed in to the Console. **No record** if they have not signed in yet. |

## Invite an administrator

1. Select **+ Invite admin**.
2. **Email**: the person's email address.
3. **What they may do**: choose a role. The line under it says what that role allows. For full rights in this
   tenant, keep **Administrator**, which is selected at first.
4. Select **Create invitation**. No email is sent: **Invitation created** shows a message with a one-time link.
   Select **Copy message** (or **Copy link only**) and give it to the person through your usual channel. Treat the
   link like a password.
5. The person opens the link, sets a password and registers an authenticator app. The link works once, for 24
   hours. Eight recovery codes are then shown, once: the person keeps them, and can enter one in place of the
   authenticator app's code when signing in without the app. Each code works once.

While a row reads **Invited**, **New link** on that row issues a fresh link with the same
role; **Issue a new link** in the invitation dialog does the same. The earlier link stops working.
An administrator suspended before signing in shows **New link** in place of **Reactivate**: it issues a fresh link
the same way, and the row reads **Invited** again.

Inviting an address whose account in this tenant has not been signed in to yet makes a new link for it, with the
role you chose. Inviting the address of an administrator who has already signed in is refused: the dialog says
to remove the account and invite the address again. An address that has an account in another tenant cannot be
invited.

## Roles

| Role | What it allows |
|---|---|
| **Administrator** | Everything in this tenant: rules, devices, people, certificates, administrators and API tokens. |
| **Administrator (legacy name)** | The same as **Administrator**. It is shown only on accounts that already hold it, and is not offered when inviting. |
| **Analyst** | Reads rules, devices, sites and logs, and exports logs. Changes nothing. **Administrators**, **API Tokens & Roles**, **Operator access**, **People & Service Accounts**, **IdP integration** and **Access Approvals** are not open to it. |
| **Auditor** | Reads the logs, the audit trail, rules, devices and sites, and the lists on **Administrators** and **API Tokens & Roles**. Exports logs. Changes nothing. **Operator access**, **IdP integration** and **Access Approvals** are not open to it. |
| **Approver** | Records approval decisions through the API (for example, an approval system passing on a person's decision), and nothing else. No Console screen is built for this role: **Access Approvals** and **Operator access** are not open to it either. |

API tokens carry the same roles; see [API Tokens & Roles](api-tokens-and-roles.md).

## Change roles, suspend, remove

- **Roles** opens **Change roles**. Tick the roles the person should hold and select **Save roles**.
  **Administrator** can be given and taken away here. **Administrator (legacy name)** is listed only for an
  account that holds it, and can be taken away. A role you cannot change here is greyed out and kept as it is.
  The change applies to the person's open Console at once.
- **Suspend** asks you to confirm, then stops the person signing in until you select **Reactivate**. The Console
  they are signed in to, and the API tokens they created, stop working too, and work again after **Reactivate**.
- **Remove** deletes the account after you confirm; the Console they are signed in to and the API tokens they
  created stop working. It cannot be undone; to give the person access again, invite them again.

You cannot remove your own account: on your own row, **Remove** is greyed out. The last active account holding an
administrator role cannot be suspended or removed, and cannot lose that role, so the tenant always keeps someone
who can manage administrators.

## Notes

- Changing anything here needs an administrator role. With **Auditor** you can read the list; it shows no
  buttons. With other roles, **Administrators** is not in the navigation.
- An operator who has entered this tenant can open this list only while the tenant lets the operator run it (see
  [Operator access](operator-access.md)). Without that, the operator can only invite the tenant's first
  administrator, while the tenant has none.
- On the operator's own console, the operator's people are on **Operators**, not here.

## More

- [Administrator access and customer delegation](../administration.md#create-and-maintain-named-accounts):
  inviting and maintaining administrator accounts, and the roles in detail.
