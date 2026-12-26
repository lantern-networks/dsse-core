# AI service usage

**AI service usage** shows which AI services your users reached through DSSE, how much they sent and
received, and who used them. It is worked out from your tenant's access records, for the AI services listed
below. It reports recorded traffic, not every use of AI:
traffic that does not pass through DSSE is not in it.

## Supported AI services

Traffic to the addresses below is counted under the service's name, which is what the **AI service** column
shows. `*.` stands for every name under that domain, and a `*` inside a name, as in `clients*`, for a number.

| AI service | Addresses |
|---|---|
| OpenAI ChatGPT | `chatgpt.com`, `chat.openai.com`, `api.openai.com`, `platform.openai.com`, `*.chatgpt.com`, `*.oaiusercontent.com`, `*.files.openai.com` |
| Anthropic Claude | `claude.ai`, `*.claude.ai`, `claude.com`, `*.claude.com`, `anthropic.com`, `*.anthropic.com`, `*.claudeusercontent.com` |
| Google Gemini | `gemini.google.com`, `aistudio.google.com`, `generativelanguage.googleapis.com`, `geminiweb-pa.clients*.google.com`, `push.clients*.google.com`, `content-push.googleapis.com`, `contribution-gemini.usercontent.google.com`, `contribution.usercontent.google.com`, `alkalimakersuite-pa.clients*.google.com`, `webchannel-alkalimakersuite-pa.clients*.google.com`, `alkalimakersuiteapplets.pa.clients*.google.com`, `notebook.google.com`, `notebooklm.google.com`, `enterprise.gemini.google.com` |
| Microsoft Copilot | `copilot.microsoft.com`, `*.copilot.microsoft.com`, `copilot.com`, `*.copilot.com`, `substrate.office.com`, `*.substrate.cosmic.office.net`, `copilot.cloud.microsoft`, `m365.cloud.microsoft`, `*.m365.cloud.microsoft`, `m365copilot.svc.cloud.microsoft`, `m365copilotapp.svc.cloud.microsoft`, `*.m365copilotapp.svc.cloud.microsoft`, `m365copilotchat.svc.cloud.microsoft` |
| GitHub Copilot | `api.githubcopilot.com`, `*.githubcopilot.com`, `copilot-proxy.githubusercontent.com` |
| Perplexity | `www.perplexity.ai`, `*.perplexity.ai` |
| Mistral | `chat.mistral.ai`, `*.mistral.ai`, `mistralaichatupprodswe.blob.core.windows.net`, `mistralaifilesapiprodswe.blob.core.windows.net` |
| DeepSeek | `deepseek.com`, `chat.deepseek.com`, `*.deepseek.com` |
| Grok | `grok.com`, `*.grok.com`, `x.ai`, `api.x.ai`, `*.grokusercontent.com` |
| Poe | `poe.com`, `*.poe.com` |
| Meta AI | `meta.ai`, `*.meta.ai` |
| Qwen | `chat.qwen.ai`, `qwen.ai`, `tongyi.aliyun.com`, `*.tongyi.aliyun.com` |
| Kimi | `kimi.com`, `www.kimi.com`, `kimi.moonshot.cn`, `*.moonshot.cn` |
| Doubao | `doubao.com`, `www.doubao.com`, `*.doubao.com` |
| Felo | `felo.ai`, `*.felo.ai` |

Other Microsoft 365 apps, such as Outlook, use `substrate.office.com` too. Their traffic is counted under Microsoft
Copilot.

## Period

Choose **24h**, **7d** or **30d** at the top; the screen starts on **7d**. **Reload** reads the report again.

Under the totals, a line gives the range the numbers cover, in the tenant's time zone. It adds **limit reached:
older activity is not included** when the report reached its record limit before the start of the period, and
**records begin** with the date of the oldest record when that is later than the start of the period.

## Totals and AI services

The totals are **AI sessions · 30 min**, **Sent to AI** and **Received**. **AI services** lists each service
with the same three figures (**Sessions · 30 min**, **Sent**, **Received**).

A session is a half hour of the clock (starting on the hour or the half hour) in which a service was used. Any
number of requests to one service within the same half hour count as one session, whoever made them.

## Who is using which AI

| Column | Meaning |
|---|---|
| **Logged-in user** | The user of your tenant the traffic belongs to. Traffic from a device belongs to the user assigned to the device's OS account in **IdP integration**, and the OS account is shown beneath; without an assignment, the OS account is shown. With a matching entry in **People & Service Accounts**, the name and department are shown, and the recorded ID on hover; an Analyst, who cannot read that list, sees the recorded ID. **—** when it is not known. When the record names the user's source, it follows the name in parentheses, and users with the same ID from two sources are on separate rows. A user's name is shown once, on the first of their rows. |
| **Device** | The device the traffic came from. |
| **App** | The application on the device that made the connection. |
| **AI name hint** | The account name in the AI service, read from the traffic. |
| **AI email hint** | The account email address in the AI service, read from the traffic. |
| **AI service** | The service. |
| **Sessions · 30 min**, **Sent**, **Received** | The same figures for this row. |

The name and email hints are blank when the service does not show them. They are not verified: they do not prove
which account was signed in to the service, and an address that looks like a company one does not take the
traffic out of DLP.

A row is marked **Possible shadow AI** when its AI service account is an address at a personal email provider,
such as Gmail, Outlook.com or iCloud, whether or not the user of your tenant is known. The mark is a lead to
follow up: it rests on the same unverified hints.

Each row counts its own sessions, so the rows of one service can add up to more than that service's total.

## Notes

- A tenant's administrators, Analysts and Auditors see their own tenant. An operator sees a customer tenant after
  entering it, while that tenant lets the operator run it; outside a tenant, this screen is not in the operator's
  menu.
- When the period has no AI traffic, the screen says **No AI service accesses recorded yet.**
- To see the individual records behind the report, use **Logs & Audit**.

## More

- [Audit logs and data handling](../audit-and-data.md#ai-service-usage): how the report is built from the access
  records, and what its range line means.
