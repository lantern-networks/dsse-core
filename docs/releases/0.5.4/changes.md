# Changes since 0.5.3

The baseline is the published `v0.5.3-preview` source and its artifacts. See
[Acceptance](verification.md) for what was installed and checked, and
[Moving from 0.5.3](upgrade.md) for the order of an upgrade and what to check before it.

0.5.4 changes the servers, the Console and the help. The agents are those of 0.5.2: the
source of the macOS and Windows agents did not change, and the 0.5.2 packages remain the
current ones.

## DLP

| Area | 0.5.4 |
|---|---|
| Messages over a WebSocket | What a device sends over an intercepted WebSocket is inspected, one message at a time; before, it was not, and a **Block** policy did not stop it. A blocked message is not sent to its end and the connection is closed. A change of the policy applies to an open connection from its next message |
| Compressed uploads | A body sent with `Content-Encoding` gzip, deflate, br or zstd is opened for inspection and forwarded as it was sent; before, it was not inspected |
| Text inside other encodings | Text carried in JSON, forms, protobuf, gRPC and base64 is read, including text wrapped more than once |
| Office and PDF files | Recognized by their content whatever type they are sent under, inside a form, a message or an encoding too. The table cells and lines of a PDF are read apart, and forms, filled-in fields and older Japanese encodings are read |
| Files that can be read only in part | What could be read is inspected, and the file is treated as not fully inspected. `-dlp-block-uninspectable-files` decides whether a policy that blocks refuses the rest |
| **Values needed to act (min)** | A DLP policy can act from a number of different values. An upload with fewer is sent and recorded as **Observe**. The same value written several times counts once |
| **DLP Findings** and **Logs & Audit** | Show how many different values were found, what was done, by which policy, and where the upload was going |
| Fewer wrong matches | A card number needs a known issuer; identifiers that programs send, such as Windows SIDs and 64-bit numbers, and phone numbers inside longer digits are no longer taken for numbers of a person or a card. 16-digit Diners Club numbers are recognized |
| A rule whose DLP policy is gone | Refuses documents under any type, as it refuses text |

## AI services and tenant restriction

| Area | 0.5.4 |
|---|---|
| Hosts of the AI services | The built-in lists hold the hosts that questions and files are sent to, such as `substrate.office.com` for Copilot and `push.clients6.google.com` for Gemini. Where a host's name carries a number, every number matches |
| **AI Service Usage** | Counts what is sent and received over a WebSocket |
| **SaaS Tenant Restriction** | Fixed: the header that tells Google Workspace, Microsoft 365, ChatGPT or Claude which accounts to allow was not sent under a rule made in the Console, so a restriction shown as on did not apply. It is sent, and the access log marks each request that carried it |
| Personal Microsoft accounts | With the **Microsoft 365** restriction on, sign-in with a personal Microsoft account is refused, for every Microsoft service |

## Installation and records

| Area | 0.5.4 |
|---|---|
| The check at the end of an upgrade | Says what it is waiting for |
| A risk raised by a DLP policy | The audit log records it when the risk changes, not at every further finding |

## Dependencies

HAProxy is 3.4.11, built from its release source; ClickHouse is 26.8.76.5, and the PostgreSQL
image is built on the current Ubuntu 22.04. The modules linked into WAL-G are at their newest
releases. See [Dependency versions](../../dependency-versions.md).

## Known limits

- A value split over two WebSocket messages is not joined, and binary messages such as sound
  are not inspected.
- Text inside a picture is not read.
- A tenant restriction refuses accounts. A service that also answers people who are not signed
  in, such as Gemini, can still be used that way.
- When a DLP policy is chosen in a rule for the first time, it applies to WebSocket connections
  opened after that.

The limits listed for [0.5.2](../0.5.2/changes.md#known-limits) still apply.
