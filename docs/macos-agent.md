# macOS agent

The macOS agent uses a Network Extension to steer device traffic to DSSE. This guide
covers a fresh installation, local verification, trust troubleshooting, and removal.
This preview release is for a pilot: a small group of devices whose users can go back to direct
access by uninstalling the agent.

For internal-access authentication, see
[Windows and macOS authentication](east-west-policy.md#windows-and-macos-authentication).
The macOS resident agent presents notifications and a menu-bar entry that open
the signed Portal link in the current user's default browser; the Network Extension
alone does not show interactive UI.

## Prerequisites

- A Mac meeting the package's minimum OS requirement, an administrator account, and a
  running [deployment](deployment.md) with a configured [customer organization](organizations.md).
- A signed, notarized package appropriate for that Mac and the deployment's expected publisher.
  The 0.5.2 release package is for Apple silicon only.
- Working DNS for the regional transport and recovery URLs in the profile.
- A working `/usr/bin/python3` from Apple's developer tools. The current installer uses it
  to read and derive configuration from the signed profile. Check it before installation;
  a missing runtime or unfinished developer-tool setup can prevent it from starting.
- Approval for the system extension: interactive approval by an authorized user or the
  appropriate MDM policy. Root access over SSH alone does not supply that approval.
- The deployment's root certificate trusted for SSL in the Mac's System keychain, after its
  SHA-256 fingerprint has been compared with the operator's record. See
  [Trust the deployment root](#trust-the-deployment-root). The package does not install it.

Apple describes the deployment controls under
[System extensions in macOS](https://support.apple.com/guide/deployment/depa5fb8376f/web).
Plan approval before a remote installation. Do not disable OS security protections to
replace a missing provisioning profile or approval.

### IPv4-only deployment

Read the operator's [address-family choice](deployment.md#choose-ipv4-only-or-dual-stack-before-enrolling-devices)
before installing. For a dual-stack deployment, leave IPv6 on the active network
service set to Automatic and verify real IPv6 traffic through DSSE. If every Edge is
IPv4-only, use an IPv4-only network service for this device **before** enabling
the Network Extension. At the local console, identify the active service and turn
off IPv6 on that service:

```sh
networksetup -listallnetworkservices
sudo networksetup -setv6off 'Wi-Fi' # replace Wi-Fi with the active service name
```

Alternatively, in System Settings → Network → the active service → Details → TCP/IP,
select **Link-local only** for IPv6 if that is the available restricted mode.
[Apple's TCP/IP settings guide](https://support.apple.com/guide/mac-help/mh14129/mac)
describes that setting; it does not provide Internet IPv6. Verify the result
rather than assuming every macOS version offers the same options.

Before enabling DSSE, check that `curl -4 --fail https://example.com/` works
and `curl -6 --connect-timeout 5 https://ipv6.google.com/` cannot reach the
IPv6-only site. Check for another active service or tunnel with an IPv6 Internet
route if it can. Then install and verify DSSE below. Test an actual dual-stack
browser page with embedded content, allowed
HTTPS, denied traffic, and audit; an IPv4-only Edge cannot reach IPv6-only sites.
Changing an active service can disconnect remote access. Restore normal IPv6 when
the deployment has dual-stack egress with
`sudo networksetup -setv6automatic 'Wi-Fi'` (substitute the same service name).
Do not bypass the extension's steering or disable TLS verification to work around
an address-family mismatch.

## Obtain and verify the setup files

The PKG is a generic product package shared by independently operated deployments and
all their customer organizations. For a given release and supported platform/architecture,
its contents, signature, and SHA256 do not change with the deployment or tenant.
A deployment operator distributes the original signed file without rebuilding, modifying,
or signing it again. The administrator supplies the other
three files separately for the organization this device will join:

| File | Purpose |
|---|---|
| `LanternDsseAgent-<version>.pkg` | Signed and notarized installer |
| `install_profile.json` | Signed configuration and trust material |
| `enrolment_token.txt` | One-time approval for this device |
| `profile_signing_key.txt` | Public key that verifies the profile |

Keep DSSE deployment and organization CAs, profile/policy/update verification keys,
endpoint and recovery addresses, region configuration, device identities, and enrolment
tokens outside the PKG. The installer verifies the external profile and applies it to the device's
protected configuration directory. Apple provisioning profiles embedded in the signed app
authorize the product's code and Network Extension; they are not DSSE deployment or tenant profiles.

A new deployment has no endpoint package to download until the operator publishes one
through [Agent Releases](agent-updates.md). Supply the package separately if it is absent
from the configuration archive.

Extract the files into an empty directory; numbered or stale downloads are not substitutes
for the exact filenames. Verify the package and confirm the expected publisher:

```sh
pkgutil --check-signature LanternDsseAgent-<version>.pkg
spctl --assess --type install --verbose=2 LanternDsseAgent-<version>.pkg
```

Build `dsse-profileverify` as described in [Building](building.md#build-operator-tools-and-native-binaries),
then use the public key obtained through your trusted administrator handoff:

```sh
dsse-profileverify -profile install_profile.json -pin profile_signing_key.txt
```

Confirm the customer organization, transport names, posture, device CA pin, and expected
interception root. The operator organization `tenant_default` is not an enrolment target.
Resolve a wrong organization or failed signature before installing. Decoding the envelope
without verification is not a substitute for this check.

## Trust the deployment root

Every Mac that runs the agent must trust the deployment's root certificate
(`deployment-anchor.pem`, the same file described in
[Certificates](deployment.md#certificates)) for SSL in its System keychain. The agent checks
each connection to the deployment against that root itself, and macOS additionally checks the
agent's control requests against the system trust store. Without the root there, the tunnel can
carry traffic while the agent's reports, policy, region list, certificate renewal and updates
fail with `NSURLErrorDomain -1200`, and the Console shows a device that never reports.

How the certificate reaches the Mac is the administrator's choice: an MDM certificate payload
that installs it as a trusted root, a script, or by hand. Whichever is used, compare the
SHA-256 fingerprint with the operator's record first. By hand:

```sh
openssl x509 -in deployment-anchor.pem -noout -fingerprint -sha256
sudo security add-trusted-cert -d -r trustRoot -p ssl \
  -k /Library/Keychains/System.keychain deployment-anchor.pem
```

Check it before installing the package. The SHA-256 hash must equal the fingerprint you
compared, and the trust settings must show the `SSL` policy for that root:

```sh
cn=$(openssl x509 -in deployment-anchor.pem -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p')
security find-certificate -a -Z -c "$cn" /Library/Keychains/System.keychain | grep SHA-256
security dump-trust-settings -d | grep -A3 "$cn"
```

Trust only this root. The package installs the organization's interception authority itself.

## Install and approve

Keep the three verified setup files in the same directory as the generic PKG, then open
the PKG in Finder. The installer adopts the files from beside the package. Do not first
overwrite an existing Mac's protected profile or enrolment files: the installer needs the
original profile to determine whether to preserve its identity and token.

Alternatively, from that directory, replace `<version>` with the downloaded filename's
version and run:

```sh
sudo installer -pkg "$PWD/LanternDsseAgent-<version>.pkg" -target /
```

MDM administrators can supply configuration to `/Library/Application Support/Dsse`
through their managed provisioning workflow. Coordinate replacement of an existing
profile with that workflow rather than copying over an enrolled device's files manually.

If profile adoption reports **REFUSING TO INSTALL**, resolve the reported input or runtime
problem before retrying. An unreadable or conflicting organization is not treated as a new
organization. Adoption leaves the existing files and trust unchanged in these refusal cases.
Restore the original verified profile if it is missing from an already configured device.
An upgrade derives the configuration again from the profile the device keeps, and checks that
profile against the device's `profile_signing_key.txt` before it changes anything. If the device
has lost that key, put the `profile_signing_key.txt` the Console shows in the folder of the
installer; the installer takes it only if it verifies the profile the device keeps. A key the
device already holds is not replaced this way: if it does not verify the profile, an administrator
replaces `/Library/Application Support/Dsse/profile_signing_key.txt` with the Console's key.
Files beside the installer must be plain files: links, pipes and devices are refused.
For a runtime error, check `/usr/bin/python3 --version` and complete the Mac's developer-tool
setup as its administrator. Installing another Python on `PATH` does not replace the
installer's explicit `/usr/bin/python3` dependency.

The package derives the configuration, enrols the device, installs the agent and updater,
and requests system-extension activation. Complete any system-extension and network
configuration approvals macOS presents: the extension adds a transparent proxy for the
device's connections and a DNS proxy for its name lookups. On recent macOS versions, Network Extensions
are under **System Settings → General → Login Items & Extensions**; the location can vary.

```sh
systemextensionsctl list
```

An extension listed as `activated waiting for user` is not ready. Ordinary browsing may
still work because the extension is not steering; that is not installation success.
If activation or deactivation is waiting for approval, resolve the OS request before
attempting repeated installations or removing the app manually.

A Mac that cannot reach the deployment when the package is installed is not steered yet:
its connections and name lookups go out as they would without DSSE. The extension tries
the enrolment again on its own, after 5 seconds and then at doubling intervals up to every
5 minutes, and starts steering as soon as the enrolment succeeds. An enrolment the
deployment refuses (for example a spent or revoked token) is not tried again; the Mac stays
unsteered until it is given a new approval. Once a Mac has enrolled, its name lookups go
only to the Edge, and a lookup the Edge cannot answer fails.

### Restart the programs that are already open

A program that read its trusted certificates when it started, before the package installed
the organization's interception CA, refuses the certificates of inspected connections until
it is started again. Command-line tools and programs that run on Node.js are typical. After
the installation, log out of the Mac and in again, or quit and reopen the programs that were open.

## Then check it, on the machine

```sh
sudo "/Library/Application Support/Dsse/bin/dsse-verify-install"
```

Review every failure and unanswered check. Confirm actual steering and inspection,
certificate acceptance, the intended organization in the Console, and recent device
reports. `/Library/Application Support/Dsse/agent_reports.log` records each report; a line
with `LANDED` shows the Edge received it. Test an allowed application and a deliberately denied destination. Browser
success alone cannot establish that traffic passed through DSSE.
For dual-stack deployments, include a real IPv6-only destination and a dual-stack
page with embedded content. For IPv4-only deployments, apply the procedure above
and check the actual browser's IPv4 fallback.

The installation-time `install_state.json` can contain a pending approval recorded before
activation completed. Use current `systemextensionsctl` output and the runtime verifier
to establish the present state.

## Name lookups

While the agent is steering, every DNS query the Mac makes is answered by its Edge over the
device's authenticated transport, whichever resolver the Mac's network settings name. The
queried names do not leave the Mac in plain text, and names that only a Site resolves — the
names an organization registers on its Sites — resolve on the Mac. Address answers live at
most five minutes. A query the Edge does not answer fails; it is not sent to the local
resolver instead. This needs macOS 15 or later; on macOS 13 and 14 the Mac's own resolvers
still answer its name lookups.

Names that only another network service on the Mac resolves, such as a separate VPN's
internal domain, are not resolved by the Edge.

## The part that decides whether it works: trust

There are two independent trust paths:

| Trust source | Examples |
|---|---|
| System keychain | Safari and applications using the system certificate verifier |
| Application CA bundle | Some curl, Node, Python, AWS CLI, and Git configurations |

Which path a command uses depends on its build and settings. Check both the browser and
the actual tools on the device. A running tunnel with a certificate error is not a
completed installation.

The package installs the interception authority from the verified profile and writes a
combined CA file at `/Library/Application Support/Dsse/trusted_ca_bundle.pem`. It supplies
settings for `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, and `AWS_CA_BUNDLE`.

The agent keeps this file in step with the interception roots the organization announces
(the root in force, a root staged for the next switch, and a root being retired) that this
Mac trusts for all users (System keychain). It checks about once a minute and rewrites the
file only when that set changes; the log line is `tool_trust_bundle written`. A root
trusted only for one user is not added, because every user's tools read the file. Install
the next root with the Console's Mac profile, or with the command in
[PKI](pki.md), before the switch, so tools keep working through it.

New zsh processes read the package's `/etc/zshenv` settings. A terminal or GUI application
already running may not inherit them. Check in a **new terminal**:

```sh
printenv NODE_EXTRA_CA_CERTS
```

For a GUI program launched by the user session, configure its supported trust settings;
if it uses Node's extra-CA setting, an example for that logged-in user is:

```sh
launchctl setenv NODE_EXTRA_CA_CERTS "/Library/Application Support/Dsse/trusted_ca_bundle.pem"
```

Restart the target application from the updated launch environment. A process reads the
file when it starts, so a tool that was already running before a switch keeps the roots it
read then; start it again after the switch. Keep TLS verification enabled.

### Root versus intermediate

The profile can describe either an independent customer interception root or a shared
interception authority chaining to the deployment anchor. Prefer the configured customer's
own authority and inspect `interception_root_is_own` in verified profile output.

A matching certificate subject and issuer indicates a self-issued certificate; it is not
by itself proof of a valid self-signature or a trusted root. The package handles root and
intermediate trust differently: macOS uses `trustRoot` for a root and `trustAsRoot` when
an intermediate is explicitly trusted as an anchor. Programs using CA files may require
the full chain to the intended root unless configured to accept a partial chain.

Displaying an issuer with `openssl s_client | openssl x509` does not test browser trust.
The local verifier checks the OS trust path and actual traffic. For manual diagnosis with
a captured leaf, macOS provides:

```sh
security verify-cert -c leaf.pem -p ssl -s <destination-hostname>
```

For an independent customer root, also check [organization separation](windows-agent.md#proving-the-organizations-are-separate).
An issuer's display name alone does not prove which key signed a certificate.

## Enrolment and organization changes

The agent creates the device's key on the Mac when it enrols. The key and the certificate
the deployment issues for it are kept in `/Library/Application Support/Dsse/device-identity`,
which only root can open, and are not added to any keychain. Browsers on the Mac therefore
never offer the device certificate, and no other process on the Mac can use the key. Renewal
replaces both before the certificate expires and keeps the previous one as a fallback.
An agent upgraded from a version that kept the identity in the System keychain moves it
into that directory when it starts, or replaces it at its next renewal when the keychain
does not release the key, and removes the keychain copy.

A device identity is bound to its organization. If the agent reports that the deployment's
organization and the profile's organization differ, correct the setup rather than copying
an existing identity into another organization's configuration. The deployment refuses
an identity claim belonging to another tenant.

For reassignment, coordinate removal of the old enrolment and a fresh install with the
new organization's material. The installer moves the previous organization's
`device-identity` directory aside, renamed `device-identity.replaced-<time>`, together with
its pointer. Verify that a new identity has been provisioned; reusing residual identity
files can cause the same refusal again.

## Turning steering off and on

Turning steering off takes this Mac out from under its organization's policy, so it needs an
administrator. This works without the deployment:

```sh
sudo "/Library/Application Support/Dsse/bin/dsse-steering" off
```

It stops the tunnel, saves the proxy configuration as disabled so the resident app does not
restart it, and turns off the DNS proxy, so connections and name lookups return to the Mac's own
network. The app, the enrolment and the trust material stay installed; it is not an uninstall or
a device revocation. Do this before retiring a deployment. To turn steering back on:

```sh
sudo "/Library/Application Support/Dsse/bin/dsse-steering" on
```

It reports whether the tunnel connected. The app's own `--disable` asks for an administrator's
name and password in the system dialog and is refused without one; `--enable` needs neither.
Both belong to the logged-in user's session and are refused when run as root directly.

A person with administrator rights on the Mac can still remove a proxy configuration in System
Settings. Preventing that takes device management (MDM), not this package.

## Removing it

```sh
sudo "/Library/Application Support/Dsse/bin/dsse-uninstall"
```

The uninstaller first asks the app to remove the transparent proxy configuration and
deactivate the extension. If that fails, it stops before deleting the app needed for
recovery. Resolve approval or a pending OS restart and retry; do not manually delete the
app while its proxy configuration remains active.

The uninstaller stops the app if it is running, then removes the app, its extension and both proxy configurations, but leaves
the deployment configuration in `/Library/Application Support/Dsse`, including the signed
`install_profile.json`, `agent_config.json` and `profile_signing_key.txt`, and the package
receipt stays registered with `pkgutil`. The device's identity stays too, in
`/Library/Application Support/Dsse/device-identity`, and the uninstaller says so.

If the app cannot be confirmed stopped — it is still running after being asked to stop and
then killed, or the list of processes cannot be read — the uninstaller still removes
everything else, says why at the end, and exits with status 3. When this run removed the
proxy configuration, which it says, the app carries no traffic. When the app had already
been deleted before the uninstaller ran, the uninstaller could not ask it to remove the
configuration and says that instead; check `systemextensionsctl list` as it prints.
Restart the Mac and check with
`ps -axo pid=,comm= | grep -F '/Applications/LanternDsseAgent.app/Contents/MacOS/'` that nothing is
left.

To install on the same Mac again, run the package again: the Mac uses the identity it kept
and needs no new enrolment token. The token it first enrolled with may still be in the
folder beside the package; it is passed over. If the device was removed in the Console, or the
`device-identity` directory is gone, allow the device to enrol again in the Console (or
remove it), make a new enrolment token, and put `enrolment_token.txt` in the same folder as
the package. On a Mac that still holds its identity this works whether or not the agent
was uninstalled first: a token that differs from the one the Mac enrolled with is taken as
a new approval, and the agent enrols with it. On a Mac whose `device-identity` directory
is gone, run the uninstaller first and then install with the new token beside the package;
without the uninstall the token the Mac first enrolled with stays in use and the new one
is passed over. The organization's profile issued again by the Console can be placed
beside the package too: a Mac that holds its identity takes it and needs no token. Without an identity or a token the installer refuses, and says so in the
terminal it was run from: a Mac installed with nothing to enrol with would steer its
traffic to a deployment that refuses it.

The kept configuration and `device-identity` name the deployment the Mac belonged to, and
`device-identity` holds the device's private key. Before installing for another deployment
or organization, or when the Mac leaves DSSE, remove them after confirming they are the old
deployment's, and remove the device in the Console.

After removal, check extension state and restored connectivity. Review trust-store and
identity remnants, particularly on a Mac that has used several deployments. The current
`interception-root.pem` identifies the current certificate, not every previously installed
root. List candidates, compare fingerprints with retained setup records, and remove only
confirmed obsolete certificates:

```sh
security find-certificate -a -c "<certificate-name>" -Z /Library/Keychains/System.keychain
# Only after matching the intended certificate's fingerprint:
sudo security delete-certificate -Z <fingerprint> /Library/Keychains/System.keychain
```

Do not delete certificates by subject name alone. Preserve independently installed
administrator trust that is still needed. If programs still refer to a combined CA file,
remove only the obsolete DSSE certificates and update their launch settings; deleting
the entire bundle can break unrelated HTTPS connections.

Remove or block the old device in the Console too. Package removal is not server-side
revocation.

## Known limitations and troubleshooting

- Reinstallation can leave an extension pending uninstall on reboot. Inspect
  `systemextensionsctl list`, complete the requested restart, and verify before retrying.
- Activating an already-running app with `open -a` does not prove the newly installed
  executable has started. Check the installed version and current extension state.
- A tunnel that does not start is tried again a few times by the resident app. If steering has
  still not started, the app's log says so; this Mac is then not steered. Retain the logs for
  diagnosis instead of repeatedly reinstalling.
- Repeated provider crashes can exhaust the watchdog's retry window. Inspect agent and
  extension logs and current state; a successful package receipt does not prove provider health.
- If the network extension process stops unexpectedly on a device set to fail closed, the
  steering guard (`dsse-steering-guard`, a root daemon) refuses new TCP connections and UDP 443
  from applications until an extension carries the Mac's traffic again; about 6 seconds when the
  process was killed. Connections that were already open and name lookups continue. Check it
  with `sudo "/Library/Application Support/Dsse/bin/dsse-steering-guard" --status`. While the Mac
  is closed, the guard checks every second that its rules are still in the packet filter and loads
  them again if the packet filter was reloaded without them.
- Installing another version on a device set to fail closed refuses the same connections from
  when the package has checked what it was given until the new version's extension carries the Mac's traffic, so
  applications cannot open connections while an upgrade replaces the extension, including an
  upgrade the updater installs. The package does this itself, after it has checked the configuration and any files placed beside it and before it changes anything, whichever version
  is installed, including one without the steering guard: it applies whenever the extension is running, on a
  device set to fail open as well. If the connections cannot be refused, the package stops with
  `REFUSING TO UPGRADE`, changes nothing, and the installed version keeps steering; the reason is in
  `/var/log/install.log`. This includes a packet filter whose main ruleset is not the form the guard can vouch
  for: its first rule must be `anchor "com.apple/*" all`, as in the `/etc/pf.conf` macOS ships (a ruleset that
  calls that anchor only for some packets, or after other rules, may let connections past the guard). Restore
  it, load it with `sudo pfctl -f /etc/pf.conf`, and install again. It also includes a packet filter told to
  skip an interface other than the loopback (`set skip on`), on which no rule is evaluated. An administrator who accepts the Mac being unsteered meanwhile can turn steering off,
  install, and turn it on again. A configuration or a profile the package refuses is refused
  before the Mac is closed. If a change fails after the Mac was closed, the package opens it again. If the new extension waits for approval, the Mac stays closed until it is approved;
  turning steering off (`sudo "/Library/Application Support/Dsse/bin/dsse-steering" off`) opens it.
- Turning the extension off in System Settings makes macOS remove the agent's proxy
  configurations. Turning it on again does not restore them; the agent app makes them again
  within about 30 seconds, and macOS asks once to allow adding the proxy configuration.
- The resident app, which opens step-up pages and restarts the tunnel if its provider stops,
  has no quit item and declines quit requests. It ends with the user's session; launchd
  starts it again if it is stopped. Turning steering off is an administrator's action
  (`dsse-steering off`, `dsse-uninstall`). To restart the app, for example after a
  same-version extension replacement, run as the signed-in user, with your app bundle ID:

  ```sh
  launchctl kickstart -k "gui/$(id -u)/<app-bundle-ID>"
  ```
- VM traffic on the endpoint may escape host steering. Review the device configuration's
  VM policy and the verifier's result; do not assume a host agent covers guest traffic.

## Building the package

Use macOS with Swift 6, Go, the Apple signing tools, and your own signing material.
For distribution, supply distinct app and extension provisioning profiles authorizing
Network Extension/system-extension use for your bundle IDs, matching private signing keys,
a Developer ID Installer identity, and a configured `notarytool` keychain profile.
See Apple's [Network Extension deployment guidance](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).

From the public repository root (replace every example path and identity):

```sh
export DSSE_APP_BUNDLE_ID=com.example.dsse.agent
export DSSE_APP_GROUP=group.com.example.dsse
export DSSE_TEAM_ID='<your-Apple-Team-ID>'
export DSSE_PROFILE=/absolute/path/app.provisionprofile
export DSSE_SYSEXT_PROFILE=/absolute/path/systemextension.provisionprofile
export CODESIGN_IDENTITY='<matching-application-signing-identity>'
export DSSE_INSTALLER_SIGN='<matching-Developer-ID-Installer-identity>'
export DSSE_NOTARY_PROFILE='<your-notarytool-keychain-profile>'

sh clients/macos-network-extension/packaging/build_macos_ne_app.sh var/ne-app
DSSE_APP_SRC="$PWD/var/ne-app/LanternDsseAgent.app" \
  sh clients/macos-network-extension/packaging/build_macos_ne_pkg.sh var/ne-pkg
```

The extension bundle ID is the app ID plus `.networkextension`. Ensure the provisioning
profiles match these identities. Both scripts take an **output directory** as the first
argument; pass an existing app through `DSSE_APP_SRC`, not as the package script's argument.
Do not rely on a previously installed developer's app to supply profiles on a clean machine.

The build reports signature, notarization, and Gatekeeper checks. A development or
unnotarized build is not a distributable release package. Verify the resulting package
on a separate test Mac before distributing it.

### Tenant-scoped published snapshots

When `-network-extension-config-publish-dir` is configured, the Edge writes each
tenant's configuration and rules beneath
`<directory>/tenants/<hex-encoded UTF-8 tenant ID>/`. Tenant IDs are case-sensitive
after trimming surrounding whitespace. Shared root-level snapshot files are not
published. Deployment tooling must select the authenticated tenant's directory;
it must not fall back to another tenant's files when rules are unavailable.
A failed policy read or incomplete policy listing stops publication.
