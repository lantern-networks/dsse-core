# SaaS tenant restriction

Google Workspace, Microsoft 365, ChatGPT and Anthropic Claude are built-in providers. Every new tenant can configure them in **AdminConsole → SaaS Tenant Restriction**, with no installer options, startup files or package customization. All providers start **off**.

1. Enter the tenant in AdminConsole and open **SaaS Tenant Restriction**.
2. Choose **Configure** for a provider and enter its allowed account scope:

   | Provider | Allowed value |
   | --- | --- |
   | Google Workspace | Company domains, separated by commas |
   | Microsoft 365 | Entra directory GUIDs or verified domains, separated by commas; also enter the directory GUID of the tenant managing the restriction |
   | ChatGPT | Workspace IDs, separated by commas |
   | Anthropic Claude | Organization UUIDs, separated by commas |

3. Save with enforcement off to prepare the setting. Saved values are hidden; a blank form field keeps the previous value.
4. Enable enforcement when you are ready to restrict sign-ins. Disable it to stop injecting the restriction headers.

The control plane saves the tenant's settings durably and distributes them to the Edges. A successful save confirms persistence; Edges apply the update on their configuration synchronization cycle. Region failover uses the same tenant settings. Other tenants are unaffected.

The SaaS request must pass through TLS inspection. A bypassed request cannot receive restriction headers. For Microsoft 365, the Edge adds `Restrict-Access-To-Tenants` and `Restrict-Access-Context` to the company sign-in hosts, and `sec-Restrict-Tenant-Access-Policy: restrict-msa` to `login.live.com`, where personal Microsoft accounts sign in. Every Microsoft service used with a personal account is affected, such as Outlook.com and OneDrive. Do not combine this setting with Microsoft tenant restrictions v2 on the same devices.

A restriction can also be set on one Internet Access rule, for the sources of that rule only. Its action carries `saas_tenant_restriction: true`; its destinations must all be among the built-in groups for Anthropic Claude, ChatGPT, Google Workspace and Microsoft 365, and it must let traffic through and inspect it. The rule uses the values saved here whether or not enforcement is on here. It cannot be saved before the provider's values are, and the values cannot be cleared while an active rule uses them. A request that a rule restricts is refused, and not sent without the header, if the Edge holds no value for it. ChatGPT does not apply the restriction to people who have not signed in, so such a rule also denies its `/backend-anon/` paths, with the reason `service_used_without_sign_in`. Enforcement turned on here for the whole organization does not deny them.

With a DLP policy on the same rule, `dlp.company_account_record_only: true` records what the policy finds and does not stop it on an upload that the Edge itself knows goes to the organization's account: a request to Anthropic Claude or ChatGPT that the Edge put the restriction on, and a request to `NAME.sharepoint.com` or `NAME-my.sharepoint.com` when `NAME.onmicrosoft.com` is among the allowed Microsoft 365 values. Nothing the device sends counts. Every other upload, and every upload to Google, keeps the policy's action.

The provider interprets the header and applies its account restrictions; applicable plans and allowed account identifiers are provider-specific. DLP detection and SaaS account restrictions are separate controls.

For API automation, POST `/admin/swg/tenant-restriction` on the control plane with the authenticated tenant scope, `provider`, `allowed_value` and `enabled`; Microsoft 365 also uses `context_tenant_id`. Omitted value fields retain their saved values. An explicit empty string clears a value while enforcement is off. GET lists status without disclosing configured values.

Existing startup-file configurations retain their legacy update format. The built-in configuration does not require those files. This screen does not provide configuration-history rollback.
