# SaaS Tenant Restriction

**SaaS Tenant Restriction** limits sign-in to Google Workspace, Microsoft 365, OpenAI ChatGPT and Anthropic Claude
to your company's own accounts. When it is on for a service, the DSSE Edge adds the restriction header that the service
defines to its sign-in traffic, and the service then refuses personal accounts and other companies' accounts.

The sign-in traffic has to be inspected: the header cannot be added to traffic that is not, so the restriction
has no effect on it. Sign-in traffic can go uninspected because of **Inspection Settings**, an **Internet Access**
rule set to **Do not inspect it**, a site in **Sites to Bypass**, or an entry in **Built-in Bypass List**, such as
**Chrome account sign-in**.

Turned on here, a restriction covers every device and person of the organization. To restrict only some of them,
register the accounts here and choose **Company accounts only** in a rule in [Internet Access](internet-access.md).

## What the list shows

| Column | Meaning |
|---|---|
| **Provider** | Google Workspace, Microsoft 365, Anthropic Claude or OpenAI ChatGPT. |
| **Enforcement** | **On for the whole tenant**; **On in rules** (an active **Internet Access** rule restricts the service); **Off** (the accounts are registered, and nothing restricts the service); or **Not configured** (no allowed value saved yet). |
| **Restriction header** | The name of the header the service defines, for example `X-GoogApps-Allowed-Domains`. |
| **Actions** | **Configure**. |

A new tenant starts with every service **Not configured**.

## Configure a service

1. Select **Configure** on the service's row.
2. Enter the accounts to allow:

   | Service | Field | What to enter |
   |---|---|---|
   | Google Workspace | **Allowed domains** | The company's domains, separated by commas. |
   | Microsoft 365 | **Allowed tenant IDs** | Entra directory IDs (GUIDs) or verified domains, separated by commas. Include your onmicrosoft.com domain, so that your company's SharePoint and OneDrive are recognized. |
   | OpenAI ChatGPT | **Allowed workspace IDs** | ChatGPT workspace IDs, separated by commas. |
   | Anthropic Claude | **Allowed org IDs** | Anthropic Claude organization IDs (UUIDs), separated by commas. To find the ID, sign in to Anthropic Claude with the company account and open **Settings** > **Account** > **Profile**. It is not your email domain. |

3. Microsoft 365 only: in **Your Entra directory ID**, enter the ID (a GUID) of the directory that owns the
   restriction.
4. Tick **Restrict the whole tenant** to turn the restriction on for every device and person. To restrict only
   some of them, leave it cleared. Turning it on needs the allowed value, and for
   Microsoft 365 the directory ID as well; without them, saving is refused. You can save with it cleared first
   and turn it on later.
5. Select **Save**. The screen says **Tenant restriction saved.** and shows the list again.

Saved values are not shown again, so the fields start empty. Leave a field empty to keep what is saved; enter a
new value to replace it whole. A value the field does not accept is refused with what the field takes.

## Turn a restriction off

Select **Configure**, clear **Restrict the whole tenant** and select **Save**. The saved values are kept, so
ticking it again turns the restriction back on. A restriction set in an **Internet Access** rule stays in force.

## Notes

- The setting belongs to the tenant you are in and does not change any other tenant.
- A tenant's administrators set their own tenant. An operator sets a customer tenant after entering it, while
  that tenant lets the operator run it; outside a tenant, this screen is not in the operator's menu. An
  **Analyst** can see the list but not change it.
- For Microsoft 365, sign-in with a personal Microsoft account is refused for every Microsoft service, such as
  Outlook.com and OneDrive.
- Which accounts are refused, and on which plans, is decided by each service from the header.

## More

- [SaaS tenant restriction](../saas-tenant-restriction.md): the values each service takes, and how the setting
  is saved and distributed.
- [Egress policy](../egress-policy.md#inspection-and-bypass-are-not-the-access-decision): how inspection and
  bypass are decided.
- [Built-in Bypass List](built-in-bypass-list.md): the services that are not inspected from the start.
