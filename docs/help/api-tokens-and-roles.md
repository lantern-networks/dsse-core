# API Tokens & Roles

An API token lets a script or another system call this tenant's API without signing in. Each token carries one
role, which limits what it can do. **API Tokens & Roles** lists the tokens, and creates, rotates and revokes them.

## What the list shows

| Column | Meaning |
|---|---|
| Token | The token's name. |
| Role | What the token may do. |
| Status | **Active**, **Expired** (its expiry date has passed) or **Revoked**. |
| Expires | When the token stops working. |
| Created | When it was created, or, for a rotated token, when it was rotated. |

**Search tokens…** narrows the list by name or role.

## Create a token

1. Select **+ Create token**.
2. **Token name**: a name that says which script or system uses it.
3. **Role**: it starts at **Auditor**. Choose a role that grants only the permissions the script needs; what each
   role allows is listed on [Administrators](administrators.md#roles).
4. Select **Create token**. Copy the secret shown in **Token created** straight away: it is not shown again. Then
   select **Done**.

**Role** offers only the roles whose permissions you hold yourself.

## Rotate or revoke

- **Rotate**, after you confirm, issues a new secret, shown once in **Token rotated**. The old secret stops working
  at once, so put the new one in place wherever the old one was used. In the list the old token then reads
  **Revoked**, and a new one with the same name and role appears.
- **Revoke**, after you confirm, stops the token at once. It cannot be undone. A revoked token stays in the list.

## Notes

- A token works for 90 days from when it was created or last rotated. Rotate a token before then and put the new
  secret in place.
- A token works only while the administrator who created it, or last rotated it, is active. Suspending or removing
  that administrator stops the token; reactivating them makes it work again.
- A token keeps the role it was created with, and works only while that role is within the current roles of the
  administrator who created it. If they are given a narrower role (for example, from Administrator to Auditor),
  their tokens with a wider role stop working, and work again if the role is given back. To take a token's rights
  away for good, revoke it.
- Reading the list needs an administrator role or **Auditor**; creating, rotating and revoking need an administrator
  role.
- An operator who has entered this tenant can see this tenant's tokens while the tenant lets the operator run it.

## More

- [Administrators](administrators.md): the people who create tokens, and what each role allows.
- [Administrator access and customer delegation](../administration.md#identity-role-and-organization-are-separate-checks):
  roles and their permissions in detail.
