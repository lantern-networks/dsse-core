# Enrolment Tokens

An **enrolment token** approves one device before it is set up. The device's installer spends it to obtain the
device's own certificate: one token enrols one device, once, and nobody has to sign in on the device to use it.
**Enrolment Tokens** issues tokens and lists every token issued in this tenant.

## What the list shows

While any token is unused, a line above the list counts the approved devices not set up yet, the limit on such
tokens, and how many expire within 48 hours. An unused token is a live credential, so keep this number down:
once it reaches the limit, no more tokens can be issued until some are used, revoked or expired.

| Column | Meaning |
|---|---|
| Device | The description given when the device was approved and, under it, its group if one was set. |
| Status | **Waiting for device**, **Used**, **Expired** or **Revoked**. |
| Enrolled as / time left | For a used token, the name the device enrolled as and when. For a waiting one, the time left. |
| Approved by | The administrator who issued the token. |
| Actions | **Revoke**, on a token that is still waiting. |

The search box matches the description and the name a device enrolled as.

## Approve a device

1. Select **+ Approve a device**.
2. **What is this device?**: a description only administrators see, such as "Sales laptop for the Osaka office".
   It is how you tell the token apart until the device has a name.
3. **How many devices?**: from 1 to 500, one token per device. With more than one, the descriptions are numbered
   (1/50, 2/50, ...). A batch that would take the unused tokens past the limit is refused as a whole, and no
   token is issued.
4. **How long until it is set up?**: **Today — being set up now** (8 hours), **A few days — handing it over
   soon** (3 days, the default), **A week — kitting a batch** or **Two weeks — shipping it out**. After that the
   token no longer works. Shorter is safer.
5. Optional. **Device group (optional)**: the device group the device joins, which the device cannot choose
   for itself. Choose one of the groups on **Devices**, **Device groups** tab, or leave it at **No group**.
6. Select **Approve device**.

The token is shown once, now, and cannot be looked up again:

- For one device, select **Download enrolment_token.txt**. Put that file in the same folder as the installer,
  with `install_profile.json` and `profile_signing_key.txt` from **Device configuration**, and open the
  installer. It reads all three from that folder.
- For several devices, select **Download the tokens**. The file is a CSV with one row per device (description,
  token ID, token and expiry). If you close the dialog without downloading, the tokens cannot be shown again:
  revoke them and approve the devices again.

Delete the file once the device is set up. **Device configuration** can also make tokens, or one archive with
everything one device needs.

## Revoke a token

**Revoke** on a waiting token asks you to confirm, and from then on the token cannot be used. To set that device
up, approve it again. A used token has no **Revoke**: to take access away from a device that has already
enrolled, use **Block** on **Devices**.

## When a token cannot be issued or used

- The operator's own organization does not enrol devices, so an operator opens this screen only after entering a
  tenant. For the operator's own company's devices, create a tenant for them.
- A suspended tenant cannot approve new devices.
- Tokens work only once this deployment issues the tenant's device identities: in **Certificates**, **This
  tenant's device identity**, select **Let this deployment issue them**. Until then the screen says so, above
  the list and with each token it issues, and a device presenting a token is refused.
- A device is also refused when this deployment's licence no longer admits new devices (see **Licensing &
  Seats**).
- A token is used up only when a device enrols with it. A refused device leaves its token unused, so the token
  still works, until it expires, once the device can enrol.

## Notes

- Tokens are issued for the tenant you are in.
- A lost token cannot be recovered. Revoke it and approve the device again.
- Expired and revoked tokens stay in the list.

## More

- [Organizations](../organizations.md): handing a device its setup, step by step.
- [macOS agent](../macos-agent.md) and [Windows agent](../windows-agent.md): installing on the device with the
  token and the configuration.
- [Device configuration](device-configuration.md): the configuration file and the one-device archive.
