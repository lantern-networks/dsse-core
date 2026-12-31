# DLP Findings

**DLP Findings** lists what data loss prevention (DLP) has detected in uploads from your organization's devices:
which kinds of sensitive data, what was done about it, who sent it and where it was going. The detected value
itself is never shown or stored. Files that DLP let through because it could not inspect them are listed too.

An upload is checked only when the **Internet Access** rule that decides its connection inspects the traffic and
selects a policy from **DLP Policies**. An upload that was read and in which nothing was found leaves no row.

## What the list shows

Above the list, a summary gives the number of detections, how many of them were **Blocked**, and how many rows are
shown. When a policy stopped uploads with HTTP 401, the summary gives their count separately. Files that could not be inspected are counted apart from the detections, when there are any. Next to it are **All** and a button for each identifier, with its count. Select an identifier to list only
the detections that include it; the summary and the buttons then count only those detections. Select it again,
or **All**, to list every detection.

The counts above the list are of detections, one per upload, not of values. An upload that contained both an email address and a
card number counts once in the total and once under each of the two identifiers, so the identifier counts do not
add up to the total. The counts cover the last 30 days, and the list shows the newest 200 detections at most.

| Column | Meaning |
|---|---|
| Time | When it was detected, to the second, in your organization's time zone. |
| Identifiers | What was detected: built-in identifiers such as **My Number** or **Credit card**, and custom identifiers and exact-data-match datasets by the names given in **Sensitive Data**, each with how many different values the upload contained. **10 or more** is what was found in the part of the upload that was read: there may be more. **Not inspected** means that the file was too large, or that its content could not be read, for example because it has a password or is an archive. A **Blocked** row with no identifier is a file that could not be inspected, on a deployment set to block such files. |
| Action | What was done (below), and under it, after **policy:**, the DLP policy that caught the upload. Select its name to open the policy on **DLP Policies**: its editor, if you may change policies. |
| Application | The program on the device that sent the upload, when the device reported it. |
| User | Who sent it. An upload from a device belongs to the user assigned to the device's OS account in **IdP integration**: with a matching entry in **People & Service Accounts** the name and department are shown, otherwise the recorded ID, and the OS account beneath. Without an assignment, the OS account is shown. When DSSE does not know the user, the account the upload appeared to use at its destination is shown with **(unverified hint)**: it was read from the request and has not been checked. |
| Device | The device's ID, or the address the upload came from when no device is known. |
| Destination | The host the upload was going to. **Company account** marks a detection that was only recorded because the rule has **On the company account, record what DLP finds and do not block** ticked and the DSSE Edge knew that the upload went to your company's own account. |

| Action | Meaning |
|---|---|
| **Observed** | The upload went through. The detection was recorded and nothing else. |
| **Warning recorded** | The upload matched the policy and went through without a notification to the user. **Block** would have stopped it. |
| **Let through** | The upload went through. The row records that the file could not be inspected. |
| **Blocked** | The upload was stopped once the number of values set in the policy had been found. |
| **Upload stopped (401)** | The Edge stopped the upload and returned HTTP 401; the policy's action is **Stop upload (HTTP 401)**. The summary counts it separately from **Blocked**. |

## What is not listed

A missing row does not prove that nothing sensitive was sent. Uploads are not checked when the rule that decides
them selects no DLP policy, when their traffic is not inspected (the rule uses **Do not inspect it**, or the site
is excluded from inspection), or when their content is not text, such as images and video. A value on the **Allowlist** in **Sensitive Data** is not reported either.

## Notes

- The screen is read-only. Administrators and the **Analyst** and **Auditor** roles can read it.
- An operator sees it after entering a customer tenant, while that tenant lets the operator run it (see
  [Operator access](operator-access.md)), and then sees that tenant's detections.
- For an administrator, the **DLP** section of the navigation (**DLP Findings**, **Sensitive Data** and **DLP
  Policies**) appears only when the organization can use DLP, and so does the **DLP policy** field in Internet
  Access rules. If they are missing, DLP has not been made available to your organization; ask the operator of
  the deployment. The **Analyst** and **Auditor** roles see the section either way. The navigation an operator
  sees for their own organization has no **DLP** section.

## More

- [DLP](../dlp.md#reading-dlp-findings): how the counts are made, and how to follow a detection into the logs.
