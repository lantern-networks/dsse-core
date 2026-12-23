# Access Approvals

When a rule set to **Authenticate (verify identity)** asks a person to verify who they are and they sign in
through your identity provider (IdP), they are given an **access approval** for the destination they were
connecting to. Each new connection is still decided by the rules as they are at that moment: a rule that asks for
verification accepts the approval until it expires or is revoked, and an approval for one connection only is used
up by that connection. **Access Approvals** lists these approvals and lets you revoke one. Approvals come only
from sign-ins: this screen has no way to add or edit one.

## What the list shows

Two buttons choose the rows: **Active** shows the approvals still in force, and
**All (incl. used/revoked/expired)** adds the rest. Each shows its count. When none is active, every approval is
shown. The search box matches the user, email, device, destination, provider and status.

| Column | Meaning |
|---|---|
| User | The person who signed in, by name and email. **Unknown user** when neither the approval nor **People** knows them. |
| Device | The device the approval was given for; it counts only from that device. **Not device-bound** when it names none. |
| Approved for | The destination the sign-in was for. |
| Identity provider | The provider the person signed in with. |
| Assurance | What the provider said about the sign-in, such as **Phishing-resistant passkey**; another value is shown as the provider sent it, and **Not reported by the IdP** when it said nothing. |
| Sign-in method | The methods the provider reported, such as **Password** or **One-time code**. **Not reported by the IdP** when it reported none. |
| Expires | When the approval ends, the time left, and when it was granted. |
| Status | See below. |

| Status | Meaning |
|---|---|
| **Active** | In force until it expires. |
| **Expired** | Its time has passed. |
| **Revoked** | An administrator revoked it. |
| **Used** | It allowed one connection only, and that connection has been made. |

## Revoke an approval

1. On the row, select **Revoke**.
2. Confirm with **Revoke**. This cannot be undone.

Every DSSE Edge applies the revocation, usually within half a minute. The person must verify who
they are again before they get a new approval.

## More

- [Review and revoke access approvals](../idp.md#review-and-revoke-access-approvals): what revocation does, in
  detail.
- [Grant lifetime and IdP authentication freshness](../device-user-authentication.md#grant-lifetime-and-idp-authentication-freshness):
  how long an approval lasts.
- [IdP integration](idp-integration.md): the providers people sign in with.
