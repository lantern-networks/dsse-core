# IdP integration

When a rule asks for verification, users sign in at the identity provider (IdP) the tenant already uses, such as
Microsoft Entra ID, Google Workspace or Okta. DSSE does not check who a person is by itself: the IdP does. Without
an IdP, none of the features that verify a person can be used. Set it up first when you start running a tenant.

**IdP integration** registers the IdPs your users sign in with, and assigns people to the OS accounts on your
devices.

## What does not work without IdP integration

- **Rules that ask for verification** (in **Internet Access** and **Connector Access**): a matching connection
  asks the user to sign in at the IdP. The sign-in records an approval in **Access Approvals** for the destination
  the user was connecting to, and each new connection is still decided by the rules as they are at that moment
  (see [Access Approvals](access-approvals.md)). Without an IdP, a connection matching such a rule is not allowed.
- **Rules that name people or IdP groups**: whose a connection from a device is, is decided here, by assigning
  people to the device's OS accounts. Without an assignment, an Allow rule naming people or IdP groups does not
  let a device's connection through.
- **A person's risk**: the risk set on a person in **People & Service Accounts** applies to connections from the
  devices they are assigned to.

## Setting it up, in order

1. In the IdP, register an application (OpenID Connect) for DSSE (see [Preparing the IdP](#preparing-the-idp)).
2. Here, add the IdP and run **Test**.
3. In **People & Service Accounts**, **People** tab, check that the people you will assign are listed as active.
4. Here, assign people to the OS accounts on your devices.
5. In **Internet Access** or **Connector Access**, write rules that ask for verification or name people.
6. From a device, open a connection that matches a rule asking for verification, and check that signing in at
   the IdP works.

## Preparing the IdP

Register an OpenID Connect application for DSSE in the IdP.

- As redirect URIs, register every address listed under **Redirect URIs to register in the IdP**, above the list
  on this screen. There is one for each of the deployment's entrances: a device whose connection moves to an
  entrance whose address is not registered cannot sign in there. When the screen says no redirect URI is set for
  sign-in, ask the operator running the deployment.
- Have the ID token signed with RS256 and carrying the claims that are checked. Matching by email domain needs
  the email address and the claim saying it is verified; matching by Google Workspace domain needs the domain
  claim.
- Keep the client ID and client secret it issues; you enter them on this screen.

## What the list shows

| Column | Meaning |
|---|---|
| Provider | The display name and the provider ID. The default is marked **Default**; a line counts the device users assigned. |
| Type | **OpenID Connect**, **Microsoft Entra ID**, **Google Workspace** or **Okta**. All are OpenID Connect sign-ins. |
| Issuer | The provider's issuer URL. |
| Verified domains | The domains its users must belong to. With none set, it reads **None: nobody can sign in**. |

The search box matches the display name, the provider ID and the issuer. **Reload** reads the list again.

## Add a provider

Finish [Preparing the IdP](#preparing-the-idp) first.

1. Select **+ Add provider**.
2. **Provider ID**: a short key of letters, numbers, `_` or `-`. It cannot be changed later.
3. **Display name** and **Type**.
4. **Issuer URL** and **Authorization endpoint**, exactly as the provider publishes them. **Token endpoint
   (optional)** and **JWKS URI (optional)** are found from the provider's discovery document when left blank.
   Every URL must start with `https://`.
5. **Client ID** and **Client secret** from the provider's application. The secret is not shown again.
6. **Verified domains**: the domains whose users may sign in with this provider. Enter at least one; separate
   several with commas.
7. **Domain match**: with **Email domain**, the user's email must be verified by the provider and be in one of
   the domains; with **Google hosted domain**, the user's Google Workspace domain must be.
8. Optional, under **Advanced claim mapping**: claim names for a provider that uses non-standard ones. Left
   blank, `acr` (`acrs` when the type is **Microsoft Entra ID**), `amr`, `groups` and `hd` are used.
9. Optional: **Certificate authority (optional)**, only for a provider inside your own network. Paste the
   certificate of the CA that issued its TLS certificate.
10. Select **Add provider**. The first provider becomes the default.

Then select **Test**. It checks **Signing keys (JWKS)**, which must be reachable and include an RSA key, and the
**Discovery document**, which must name the same issuer. The test does not sign anyone in and does not check the verified domains: finish by signing in from a
device through a rule that asks for it.

## Assign device users

A connection from a device belongs to the person assigned to the device's OS account, for every rule that names
people or IdP groups. Assign in the provider's form (**Edit** for one you have):

1. Select **+ Choose observed account and IdP user**. Enter the **Provider ID** first.
2. Choose an **Observed device account** (an OS account your devices have reported) and an **IdP directory user**
   (an active person on **People** whose source is this provider ID; people added by hand are not offered).
3. Select **Add selected assignment**. A matching name does not prove it is the same person: check both.
4. Select **Save changes** (or **Add provider**).

When either list is empty, use **Advanced: enter verified IDs** instead: **Device ID**, **OS account ID**
(`windows:` with the account's SID, or `macos:` with its UUID) and **OIDC subject (sub)**. Each device and OS
account can be assigned once per provider. **Remove assignment** takes one away when you save; the approvals
given under it stop counting.

A person stays unknown to rules when the OS account has no assignment, when more than one provider assigns it
(even to the same person), or when the person is not on **People** as active.

## Set default, edit, delete

- **Set default**: **Authenticate** rules that do not name a provider use the default.
- **Edit** opens the same form. The provider ID cannot change; leave **Client secret** blank to keep it.
- **Delete** removes the provider and its device-user assignments after you confirm. It cannot be undone. The
  people imported from the provider are taken off **People & Service Accounts** with it; adding the provider again
  under the same ID and importing brings them back. An **Authenticate** rule that names the provider can then sign no one in,
  and an OS account it assigned becomes unknown to rules that name people unless another provider assigns it. The
  default cannot be deleted while other providers remain: make another one the default first.

## More

- [Identity provider integration](../idp.md): the callback address, claims, TLS, and troubleshooting a sign-in.
- [Device user and login-session authentication](../device-user-authentication.md#assignment-and-activation):
  assignments, and making an approval belong to one OS user.
- [People & Service Accounts](people-and-service-accounts.md): the people offered for assignment.
- [Access Approvals](access-approvals.md): the approvals given after a sign-in.
