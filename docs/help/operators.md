# Operators

**Operators** lists the people who run this deployment. An operator can create tenants and add other
operators, and administers your own organization. Changing a customer tenant's settings needs that tenant's
delegation. The tenant can give it and withdraw it at any time. An operator can choose it only when creating a
tenant; after that, the operator can only hand it back. Every change to it is recorded.

## What the list shows

| Column | Meaning |
|---|---|
| Operator | The operator's email address. |
| Status | **Active**, **Invited** (the link has not been used yet) or **Suspended**. |
| Last signed in | When the operator last signed in to the Console. **No record** if they have not signed in yet. |

## Add an operator

1. Select **+ Add operator**.
2. **Work email**: the address they will sign in with.
3. Select **Create invitation**. Nothing is emailed: **Invitation created** shows the message to hand over, with
   **Copy message** and **Copy link only**. The link works once, for 24 hours; **Issue a new link** replaces it
   while the dialog is open.
4. The new operator opens the link, sets a password and registers an authenticator app. Their row then reads
   **Active**. Eight recovery codes are shown to them, once: they keep them, and can enter one in place of the
   authenticator app's code when signing in without the app. Each code works once.

An address that already administers a tenant cannot be added as an operator; the dialog says so.

If the link is lost after the dialog is closed, select **New link** on the operator's row, shown while it reads
**Invited** and on an operator suspended before ever signing in (shown as **Suspended**): it makes a new link for the same account. An
operator who has already signed in has no **New link**; to give them a new link, remove the operator and add the
address again.

## Suspend, reactivate, remove

- **Suspend** stops the operator signing in and ends any session they have open. **Reactivate** lets them
  sign in again. Suspending your own account signs you out.
- **Remove** deletes the account after you confirm; they can no longer sign in, and any open session ends.
  You cannot remove your own account, so **Remove** is unavailable on your own row: another operator has to
  remove you.
- The last **Active** operator can be neither suspended nor removed, because nobody would be left to run the
  deployment. Their row says so, and both buttons are unavailable.

## Notes

- Only operators see this screen, and only outside a tenant. A tenant's own administrators are on
  **Administrators** inside that tenant.
- Adding, suspending, reactivating and removing an operator are each recorded in the audit log of your own
  organization, on **Logs & Audit**.

## More

- [Administrator access and customer delegation](../administration.md): roles, named accounts, and working
  inside a customer.
- [Tenants](tenants.md): creating a tenant and setting who runs it.
