# Devices

**Devices** lists the tenant's devices and what each one reports: whether its traffic goes through the DSSE Edge,
its certificate, its agent version and its risk. From a device's row you can block it, give it a group or a
risk, or remove it. The **Device groups** tab holds the groups that devices are put in.

A device shows up here by itself when it enrols with a token from **Enrolment Tokens**. Connectors are not
listed here; they are on **Sites**.

## What the list shows

Above the table are counts: **devices**, **steering**, **fail-open engaged**, **excluded apps**, **not
reporting** and **blocked**, and, when a device is in one, **not reporting (set to pass traffic)**, **blocked
(dark)**, **captive onboarding**, **stopped**, **agent error** or **unknown**. Select one to show only those
devices, and select it again to show them all. A state selected on **Overview** opens this list with that count
selected. While an agent version is offered, a band
shows that version, **being offered** or **halted**, and how many devices have reported an update result; counts
such as **update pending** and **update failed or refused** appear when a device has one. When a count,
**Status** or the search box hides devices, the screen says how many are hidden. **Show all** clears the count,
**Status** and the search box.

| Column | Meaning |
|---|---|
| Device | The Device ID. Under it: the signed-in user, the OS, the agent version (**→ … pending** while an update is due; **(last reported)** when the device has stopped reporting), the device group, the address it connects from, and the note written when the device was added or, once the device has enrolled, the record of its enrolment (for example **Enrolled with a token issued by …**). |
| Steering | The device's state (below). Under it, usually, whether it is set to fail open or closed when it cannot reach the DSSE Edge. |
| Certificate | Days left on the certificate the device last presented, or **EXPIRED**; and when the device renews it. **not observed**: no DSSE Edge has seen it yet. Hover for the issuer and the expiry date. |
| Reported by device | **Disk encryption** and **Firewall**: **on**, **off** or **not reported**. |
| Signals | What needs a look: excluded apps, firewall or disk encryption off, an update that failed, is refused or is pending, a Mac's network extension stopping unexpectedly (**extension stopped ×N**). A steering device with nothing to report shows **✓ managed**. |
| Risk | The device's risk as rules see it: **Normal**, **Medium**, **High** or **Critical**; never lower than its group's risk. When the group's risk is the higher, it reads, for example, **High (group floor)**. An administrator sets the device's own risk from **⋯**; a DLP policy set to raise it on an abnormal burst of detections sets it by itself (see [DLP Policies](dlp-policies.md)). |

Devices report about once a minute.

| State | Meaning |
|---|---|
| **Steering** | Its traffic goes through the DSSE Edge. |
| **Fail-open engaged** | It cannot reach the DSSE Edge and is set to fail open, so its traffic goes out directly, uninspected. |
| **Blocked (dark)** | It cannot get through to the DSSE Edge, and its traffic is stopped rather than sent out directly. |
| **Captive onboarding** | Briefly on the local network, with its traffic going out directly, so that someone can sign in to a hotel or airport Wi-Fi page. |
| **Stopped** | The agent reports that it is not steering. |
| **Agent error** | The agent reports an error. |
| **Unknown** | The device reports a state not listed here. |
| **Not reporting (set to pass traffic)** | No report for more than 5 minutes, and the last report said it is set to fail open when it cannot reach the DSSE Edge, so its traffic may be going out directly, uninspected. Under it, how long ago the last report came. |
| **Not reporting** | No report for more than 5 minutes; under it, how long ago the last one came. |
| **No report** | The device has not reported yet (**not steering yet**). |
| **Blocked** | An administrator has blocked it. Shown in place of whatever the device reports. |

## Add a device

**+ Add device** registers a Device ID by hand: **Device ID** (the name on the device's certificate, no spaces),
**Device group (optional)** and **Note (optional)**, then **Add device**. Choose the group from the groups on
**Device groups**, or leave it **No group**. The note is shown on the device's row, and the search box finds
it. Adding a Device ID does not give the device a certificate: the device still enrols with a token from
**Enrolment Tokens**.

## Block, allow and the other actions

- **Block** asks you to confirm, then blocks the device and closes the connections it has open.
- **Allow** lifts the block.
- **Try again** appears when the device's update to the offered version failed, or when it refuses that version
  after failing it three times. It asks this device alone to try once more at its next update check.
- **⋯** holds the rest:
  - **Assign group…**: choose a group or **No group**, then **Assign**. **+ New** creates a group on the spot.
  - **Risk: Normal** to **Risk: Critical** sets the device's own risk. A rule with **Apply only when risk is at
    least** applies when the device's risk is at that level or higher. Levels below its group's risk are greyed
    out (**below floor**).
  - **Risk: Normal** also clears a risk that a DLP policy raised. Such a risk stays until you do this; it is not
    lowered by itself. If the device's detections meet the policy's condition again, the risk is raised again.
    In a group that has a risk, **Risk: Normal** is greyed out; choose the lowest level offered.
  - **Allow re-enrolment** is for a device whose disk was wiped or whose agent was reinstalled: a name enrols
    only once, and this lets it enrol again with a new token. Any machine with a new token can then enrol under
    that name, so use it only for the machine you mean. From that moment the certificate issued under the name
    before is no longer accepted: a device still running with it cannot connect until it enrols again.
  - **Remove device** asks you to confirm (**Remove**) and takes the device off the list. Every
    DSSE Edge goes on refusing that name, even from a machine that still holds its certificate. To bring it back,
    add the same Device ID with **+ Add device**: the Console asks whether to allow re-enrolment, then adds it,
    and the device enrols again with a new token. The risk it had ends when it is removed.

## Device groups

The **Device groups** tab lists each group with its **Description**, **Risk** and number of **Devices**. Steering
exclusions can be set for a group, and **Agent Releases** can update groups in turn.

- **+ Create group**: **Group name** (no spaces), **Description (optional)**, **Risk (optional)**, then **Create
  group**. Every device in the group is treated as being at least at the group's risk.
- **Edit** changes the name, description and risk. Renaming moves the group's devices to the new name, together
  with the steering exclusions, the **Rollout order** of **Agent Releases** and the **Incoming Connections**
  exceptions that name the group. Unused enrolment tokens for the group stay valid: a device that enrols with one
  joins the group under its new name.
- **Delete** removes a group after you confirm. It is refused while devices are still in the group, or while
  steering exclusions, the **Rollout order**, **Incoming Connections** exceptions or unused enrolment tokens name
  it. Move the devices first with **Assign group…**, change those settings in **Steering Exclusions**, **Agent
  Releases** and **Incoming Connections**, and revoke the tokens on **Enrolment Tokens**.
- No group can be named `*`: where a group is chosen, `*` means every device.

## Notes

- Without permission to read risk, the risk items are not offered and the screen says why.
- An operator who has entered a customer tenant sees and changes its devices only when the tenant has delegated
  its management. **Block** also needs a time-limited grant there, which the Console offers to request.

## More

- [Updating a fleet](../agent-updates.md#when-a-device-installs-and-when-it-stops-trying): when a device installs
  an update, when it stops trying, and **Try again**.
- [macOS agent](../macos-agent.md) and [Windows agent](../windows-agent.md): installing, enrolling and checking
  the agent on a device.
- [Steering Exclusions](steering-exclusions.md): the apps excluded on each device.
