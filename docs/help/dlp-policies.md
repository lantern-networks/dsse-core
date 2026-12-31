# DLP Policies

A **DLP policy** says what to look for in uploads and what to do when it is found. **DLP Policies** lists your
policies. A policy does nothing until an **Internet Access** rule selects it in its **DLP policy** field; one
policy can be selected by many rules.

## What the list shows

| Column | Meaning |
|---|---|
| Name | The policy's name, as the **DLP policy** field of a rule offers it. |
| Detects | The identifiers and datasets it looks for, from **Sensitive Data**. |
| Action | What happens when one of them is found (below), and from how many values when that is more than one. |
| Device risk | How many device-risk conditions it has, or — when it has none. |

A policy acts when any one of the identifiers it detects is found in an upload, whichever account the upload is
sent to: a company account and a personal one are treated alike, unless the rule that selects the policy says to
[only record on the company account](internet-access.md#company-accounts-only). A policy can also wait for a number of values, so
that a list of customers is stopped and a single number is only recorded.

| Action | What happens |
|---|---|
| **Observe** | The upload goes through, and the detection is listed in **DLP Findings** as **Observed**. |
| **Record a warning** | Allow the upload and show **Warning recorded** in DLP Findings. Use this to see which uploads **Block** would stop. The user receives no notification. |
| **Block** | The upload is stopped once the number of values set in step 4 has been found, and listed as **Blocked**. A form sent from a browser page gets a page saying the upload was blocked; most web applications, AI chats among them, and other programs send in the background and show their own error instead. |
| **Stop upload (HTTP 401)** | The Edge stops the upload and returns HTTP 401 to the sending application; a browser shows the same page as for **Block**. DLP Findings shows **Upload stopped (401)**. The request ends here. DSSE does not open a sign-in page or resume the upload. |

## Add a policy

1. Select **+ Add policy**.
2. **Policy name**: the name you will choose in rules.
3. **Action on match**: it starts at **Observe**. Start there, check **DLP Findings**, and then move to **Record a warning** or
   **Block**.
4. **Values needed to act (min)**: how many different values of one identifier an upload must contain for the action
   to apply. It starts at 1. With 10, an upload with 10 or more card numbers gets the action; one with 1 to 9 goes
   through and is listed as **Observed**. The same value written twice counts once.
5. **Detect**: tick at least one identifier. **Built-in identifiers** are always offered; **Custom identifiers**
   and **Exact-Data-Match datasets** appear once you have made some in **Sensitive Data** (the number after a
   dataset is how many values it holds).
6. Optional: **Raise device risk on an abnormal burst**. When a device's detections reach both **Detections
   (min)** and **Distinct confidential types (min)** within the time chosen in **Within** (5 minutes, 15 minutes
   or 1 hour), all to one destination if **All to the same destination** is ticked, the device's risk becomes
   **High**. The form starts at 10 detections, 2 types, one destination and 5 minutes. A number set to 0 is not
   checked, but at least one must be above 0.

   Rules whose **Apply only when risk is at least** is **Medium or higher** or **High or higher** then apply to
   that device. The new risk is shown in the **Risk** column of [Devices](devices.md), and **Logs & Audit** records
   it under **Admin audit** as **Device risk changed** by **DLP policy (automatic)**. The risk is not
   lowered on its own: in **Devices**, choose **Risk: Normal** from the device's row menu (**⋯**). If the device's detections meet the
   condition again, the risk is raised again.
7. Select **Save**.

To put the policy to work, open an **Internet Access** rule whose **Contents** is **Inspect (decrypt)** and choose
the policy in **DLP policy**. Only the rule that decides a connection applies its policy. DLP checks what devices
send (the body of a POST, PUT or PATCH request, and WebSocket messages); questions typed into an AI chat are
included. It reads text, and the text inside Office (docx, xlsx, pptx) and PDF files and multipart
forms. Traffic that is not inspected, including sites excluded from inspection, is not
checked.

An AI service may send text and files to other addresses than the one its page is on. To inspect them wherever they
go, choose the DLP policy in a rule whose destination is **All**.

## Edit or delete a policy

- **Edit** opens the same form; saving changes the policy for every rule that selects it. An identifier or
  dataset the policy uses cannot be deleted in **Sensitive Data** until you remove it here.
- **Delete** deletes the policy after you confirm. A policy that an **Internet Access** rule selects is not
  deleted: the screen names those rules, and you choose another policy or **None** in their **DLP policy** field
  first.

## Notes

- Administrators can add, edit and delete policies. The **Analyst** and **Auditor** roles can read the list.
- An operator sees this screen after entering a customer tenant, while that tenant lets the operator run it (see
  [Operator access](operator-access.md)), and changes that tenant's policies.
- For an administrator, the screen appears only when the organization can use DLP. If the **DLP** section is
  missing from the navigation, ask the operator of the deployment.

## More

- [DLP](../dlp.md#actions-and-account-scope): the actions in detail, and what DLP can and cannot read.
- [Internet Access](internet-access.md): the rules that select a policy.
- [Egress policy](../egress-policy.md#inspection-and-bypass-are-not-the-access-decision): why traffic must be
  inspected for DLP to see it.
