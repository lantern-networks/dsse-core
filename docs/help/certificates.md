# Certificates

**Certificates** lists the certificates and signing keys this deployment uses, one card each: who uses it, what
is in it, and how it is replaced. It is also where a tenant sets up its own certificate authorities: the one
that gives its devices their identity, and the root its traffic is intercepted under. The operator, looking at
the whole deployment, and a tenant see different parts of it (see [Who sees what](#who-sees-what)).

## What the screen shows

| Section | What is in it |
|---|---|
| **Device ⇄ Edge trust** | **Edge Server cert**, which the DSSE Edge presents to every device; **Device Trust CA**, which devices check it against; and the CAs that issue and check device certificates (**Device Issuing CA**, **Device Auth CA**). |
| **Interception (decrypt-all)** | **Intercept Root CA**, which steered devices trust. On a deployment that signs intercepted sites through an issuing CA, **Intercept Signing CA**, which signs a certificate for each intercepted site, is listed too. While a new deployment root is being distributed, it is listed as **Intercept Root CA (incoming)**. |
| **Component certificates** | **Node Server cert**, which the Console, connectors and the management server check when they connect. |
| **Signing keys** | **Config Signing key**. Agents accept only configuration and certificates signed with it. |
| **Managed outside this product** | Shown when there are any: connections this deployment makes to sign-in, other regions and log storage, whose certificates are managed elsewhere. If one expires, that function stops, and nothing here can replace it. |

Each card shows the days left (or **EXPIRED**), a line saying who uses the certificate, a badge saying how it is
replaced (for example **Replaced in place**, **Added first, old one withdrawn after**, **Not from this screen**)
with what happens when it is, and its contents: **Name**, **Issued by**, **Valid for**, **Valid** and
**Fingerprint**. Other badges you may see: **self-signed**, **unused**, **N device(s) issued**, **N% trusted**,
**N of M confirmed** (with the devices that hold it and those that have not reported), and **not on every
device yet** (with the devices still on the previous certificate). A red line **Refusing this certificate now**
names devices that refused it in the last 15 minutes.

Certificates nothing uses any more are hidden; when there are any, **Show unused (N)** shows them.

## What stops without a certificate

| Certificate | What it is for | Without it, or once it has expired |
|---|---|---|
| A device's own certificate (issued by the **Device Issuing CA**) | The device proves who it is to the DSSE Edge | The device can no longer connect to the DSSE Edge, and all the traffic it steers stops. |
| **Edge Server cert** and **Device Trust CA** | The device checks that it has reached the real DSSE Edge | When the device cannot check the DSSE Edge's certificate against the CA it trusts, it does not connect. |
| **Device Auth CA** | The DSSE Edge checks the certificate of a device that connects | The DSSE Edge does not accept devices whose certificates this CA issued. |
| **Intercept Root CA** | The device accepts the certificates of intercepted sites | When the device does not trust this CA, an intercepted site opens with a certificate error. |
| **Intercept Signing CA** | The DSSE Edge issues a certificate for each intercepted site | The DSSE Edge cannot issue certificates for intercepted sites, so those sites do not open. |
| **Node Server cert** | The Console, connectors and the management server check that they reached the real server | The Console, connectors and the management server do not connect to that server. |
| **Config Signing key** | Signs the configuration and certificates sent to devices; agents accept only what carries its signature | New configuration and certificates cannot reach devices. |

## A tenant's own certificate authorities

These cards appear when you are in a tenant, in this order. The operator's deployment view does not show them
(see [Who sees what](#who-sees-what)).

- **This tenant's device identity**: how devices are admitted as this tenant's. **Let this deployment issue
  them** issues each device its certificate when it enrols with an enrolment token, so enrolment tokens need
  it; once chosen, the card says **this deployment issues them**. **Register this tenant's device CA** takes a
  CA certificate the tenant already has (pasted or chosen as a file, never a private key): devices holding
  certificates from it are admitted too, but it does not make enrolment tokens work. With neither, the tenant's
  devices are refused. The CAs registered for the tenant are listed on the card with their names and expiry
  dates. **Remove**, beside a CA, asks first and then takes that CA off: devices holding a certificate from it are
  no longer admitted as the tenant's. It is refused while a device of the tenant still connects with a certificate
  from that CA or has not yet been seen connecting by a DSSE Edge (the devices are named), while it is the only CA
  the tenant's devices are admitted under, or while this deployment still issues the tenant's device certificates
  under it.
- **The name this tenant's devices dial**: devices dial the deployment's shared name until **Give this tenant
  its own** gives the tenant its own name and certificate; devices installed after that dial the tenant's name,
  shown on this card as **Now:**. When that name is not the one made from the tenant's ID, **Change the name**
  moves the tenant's devices to the name made from its ID, which does not show the tenant's name. Devices move
  over as they take their next configuration, and both names work meanwhile. **Finish the change** appears once
  every device sends the new name, and drops the old one; **Take it back** returns to the old name. From then on, **The certificate this tenant's devices trust** shows the
  certificate **In use:** and offers **Replace it**: the new certificate is handed out alongside, and each
  DSSE Edge moves to it once every device of the tenant holds it. **Finish the replacement** then removes the old
  one for good; **Take it back** cancels.
- **What issues this tenant's device certificates** appears once this deployment issues them, with the CA
  **Issuing now:**. **Replace it** starts a new CA, which issues every new and renewed certificate at once while
  both stay accepted; devices move as they renew. **Finish the replacement** appears once the conditions are
  met, and from then on certificates from the old CA are refused (CAs registered for the tenant stay). **Take it
  back** returns to the CA in force; certificates from both stay accepted.
- **Whose root this tenant's traffic is inspected under** appears once the tenant has its own interception
  authority, with the root **In use:**. When nothing is waiting, it says either the date on which this
  deployment renews the issuing CA under the same root (devices keep the root), or that this deployment cannot
  renew it and the root has to be replaced before the issuing CA ends. While a new root is waiting, it names the
  devices that do not trust it yet and offers **Download the new root** and **As a profile for Macs**: put the
  new root on the devices with device management or by hand. **Switch to the new one** appears only when every
  device trusts it; **Take it back** discards the new root.
- **This tenant's interception authority**: **Let this deployment make one**, or **Load this tenant's
  interception CA** with the root certificate, the issuing certificate and the issuing private key. Until it
  has one, its traffic is intercepted under the deployment's own root. Once it has one, **Let this deployment
  make the next one** or **Stage a replacement CA** prepares the next; nothing switches yet, and neither button
  can be used while a new one is waiting.

Devices get the interception root from their device configuration. Devices installed before the tenant had its
own root keep the previous one: make a new configuration in **Device configuration** and install it. While a new
root is waiting, a configuration made then still carries the root in use.

## Actions on the certificate cards

- **Download PEM** saves the certificate. On the Intercept Root CA, **MDM profile (.mobileconfig)** saves a Mac
  profile that puts the root in the System keychain; installing it needs an administrator.
- **History / roll back** lists earlier versions of a certificate replaced here, and rolls one back. Only the
  operator's deployment view offers rolling back; elsewhere the button is **History** and lists the versions.

The rest are the operator's, in the deployment view:

- **Replace**: paste the new certificate and its private key. It is checked before it is used and applied
  without a restart. New connections get it; devices keep the old one until they reconnect. The old one is kept
  in **History / roll back**.
- **Rotate signer**, on the Intercept Signing CA card, issues a new Intercept Signing CA under the same root; it signs from then on, and devices
  need nothing new.
- **Renew all devices now**: each device renews its certificate the next time it fetches its policy; one that
  is switched off renews when it returns. Connections are not cut.
- **Distribute another one alongside** adds a certificate devices trust without removing any. **Withdraw this
  certificate** appears only when the remaining ones still verify the DSSE Edge on every device; otherwise the
  card says why not. For a device that has never reported, **Confirm (device) trusts this** asks how you know
  and records your answer as your statement.
- **Retire from device trust** is offered on an unused device CA. From then on, the DSSE Edge refuses devices whose
  certificates it issued.

## Who sees what

- **A tenant's administrator** sees the tenant's own certificates and the deployment's own certificates — the
  DSSE Edge's, the management servers', and those its devices rely on — never another tenant's. On the certificate cards they can download certificates and read their
  history; replacing and rolling back are the operator's.
- **The operator, not inside a tenant**, sees every certificate and the actions above. The tenant cards are not
  shown; enter a customer tenant to set up its authorities.
- **The operator inside a tenant** sees what that tenant sees. Most changes to the tenant's authorities first ask
  for time inside the tenant (**Ask for 20 minutes**) unless some is still running, and the tenant can see that
  it was taken. If the tenant requires its approval for that, press the button again once it has approved.
  Registering a device CA does not ask for time.

## More

- [Organizations](../organizations.md): setting up a tenant's authorities and handing a device its setup.
- [PKI structure and lifecycle](../pki.md): what each authority proves, renewal, rotation and recovery.
