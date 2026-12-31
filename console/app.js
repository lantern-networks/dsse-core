"use strict";

// ---------------------------------------------------------------------------
// Feature registry — every admin API endpoint the Edge exposes, grouped. Each
// endpoint: { m: method, p: path (with {param}), l: bilingual label, body: optional JSON template }.
// This is the "all features" surface: status (GET) + configuration change (POST/PUT/DELETE) for everything.
// ---------------------------------------------------------------------------
const GROUPS = [
  {
    id: "overview", custom: "overview", t: { en: "Overview", ja: "概要" },
    d: { en: "System health, your tenant, usage, and roles — at a glance.", ja: "システムの稼働状況、テナント、利用状況、ロールをまとめて表示します。" },
    eps: [
      { m: "GET", p: "/admin/state", l: { en: "Edge state", ja: "サーバーの状態" } },
      { m: "GET", p: "/admin/tenant", l: { en: "Tenant", ja: "テナント" } },
      { m: "GET", p: "/admin/usage/summary", l: { en: "Usage summary", ja: "利用状況" } },
      { m: "GET", p: "/admin/rbac/catalog", l: { en: "RBAC role catalog", ja: "ロールの一覧" } },
    ],
  },
  {
    // Named for what the screen shows, not for who is looking at it: it sits under "Customers" beside the
    // registry, and "Operator > Operator" was a menu nobody designed.
    id: "operator-home", custom: "operatorhome", t: { en: "Overview", ja: "概要" },
    endpoints: [],
  },
  {
    id: "operators", custom: "operators", t: { en: "Operators", ja: "オペレーター" },
    endpoints: [],
  },
  {
    id: "tenants", custom: "organizations",
    t: { en: "Tenants", ja: "テナント" },
    d: { en: "Tenant profiles: update the authenticated tenant, and (super-admin, admin.tenant.admin) list / create / lifecycle / delete tenants across the fleet. Status active|suspended|archived is the tenant lifecycle.", ja: "テナントの情報です。自分のテナントの情報は、変更の権限を持つ管理者が変更できます。すべてのテナントの一覧、作成、状態の変更、削除は、オペレーターだけができます。状態は、有効、停止中、アーカイブ済みの3つです。" },
    eps: [
      { m: "GET", p: "/admin/tenant", l: { en: "Get this tenant", ja: "このテナントの情報の取得" } },
      { m: "POST", p: "/admin/tenant", l: { en: "Update this tenant", ja: "このテナントの情報の変更" }, body: { display_name: "Lab Tenant (console)", home_region: "region-a", allowed_regions: ["region-a", "region-b"], status: "active" } },
      { m: "GET", p: "/admin/tenants", l: { en: "List all tenants (super-admin)", ja: "すべてのテナントの一覧（オペレーターのみ）" } },
      { m: "POST", p: "/admin/tenants", l: { en: "Create / upsert tenant (super-admin)", ja: "テナントの作成・更新（オペレーターのみ）" }, body: { tenant_id: "tenant_acme_001", display_name: "Acme Corp", status: "suspended", plan: "enterprise", home_region: "region-a", allowed_regions: ["region-a", "region-b"] } },
      { m: "DELETE", p: "/admin/tenants/{tenant_id}", l: { en: "Delete tenant (super-admin)", ja: "テナントの削除（オペレーターのみ）" } },
    ],
  },
  {
    id: "administrators", custom: "administrators",
    t: { en: "Administrators", ja: "管理者" },
    d: { en: "The administrators of this tenant — invite, suspend, change roles, or remove them (scoped to your tenant).", ja: "このテナントの管理者を招待、停止、削除し、ロールを変更します。ここにいる管理者が扱えるのは、このテナントだけです。" },
    eps: [
      { m: "GET", p: "/admin/admins", l: { en: "List administrators", ja: "管理者の一覧" } },
      { m: "POST", p: "/admin/admins/invite", l: { en: "Invite an admin", ja: "管理者を招待" }, body: { email: "admin@example.com", roles: ["tenant_admin"] } },
    ],
  },
  {
    id: "eastwest-rules", custom: "eastwest",
    t: { en: "Connector Access", ja: "コネクター経由のアクセス" },
    d: { en: "Rules for a device reaching internal resources through a connector — who can reach what, internally (client → server / outbound). Server→client inbound is on the Incoming Connections page.", ja: "端末がコネクターを通って社内のシステムに接続するときのルールです。社内から端末への接続は「サーバーから端末への接続」で設定します。" },
    eps: [],
  },
  {
    id: "egress-rules", custom: "egress",
    t: { en: "Internet Access", ja: "インターネットアクセス" },
    d: { en: "Rules for what your users and devices can reach on the internet.", ja: "ユーザーと端末が、インターネットのどこに接続できるかを決めるルールです。" },
    eps: [],
  },
  {
    id: "effective-policy", custom: "effective",
    t: { en: "Policy decision check", ja: "ポリシー判定の確認" },
    d: { en: "See exactly how a destination is decided, and which rule wins.", ja: "ある宛先がどう判定され、どのルールが適用されるかを確かめます。" },
    eps: [],
  },
  {
    id: "inspection-posture", custom: "posture",
    t: { en: "Inspection Settings", ja: "傍受の設定" },
    d: { en: "Choose what traffic is inspected (decrypted) and what is bypassed.", ja: "どの通信を傍受し、どの通信を傍受しないかを設定します。" },
    eps: [],
  },
  {
    id: "dlp-findings", custom: "dlpfindings",
    t: { en: "DLP Findings", ja: "DLP の検出結果" },
    d: { en: "What data-loss prevention has detected in inspected uploads — identifier type, count, and action, never the raw value.", ja: "検査したアップロードで DLP が検出したものです。識別子の種類、件数、行った対処を表示し、値そのものは表示しません。" },
    eps: [],
  },
  {
    id: "sensitive-data", custom: "sensitivedata",
    t: { en: "Sensitive Data", ja: "機密データ" },
    d: { en: "The DLP library — built-in and custom identifiers, exact-data-match datasets, and the allowlist. Referenced by DLP policies.", ja: "DLP ポリシーが使う、組み込みとカスタムの識別子、完全一致データ、許可リストです。" },
    eps: [],
  },
  {
    id: "dlp-policies", custom: "dlppolicies",
    t: { en: "DLP Policies", ja: "DLP ポリシー" },
    d: { en: "Reusable DLP policies (what to detect + action + account) that Internet Access rules select.", ja: "検出するもの、検出したときの対処、対象のアカウントをまとめた DLP ポリシーです。「インターネットアクセス」のルールで選びます。" },
    eps: [],
  },
  {
    id: "assets", custom: "assets",
    t: { en: "Groups & Services", ja: "グループとサービス" },
    d: { en: "Name the devices, groups, and services your rules refer to.", ja: "ルールが参照する端末、グループ、サービスに名前を付けます。" },
    eps: [],
  },
  {
    id: "internal-cas", custom: "internalcas",
    t: { en: "Internal site certificates", ja: "社内サイトの証明書" },
    d: { en: "Register the authority that issued your internal sites' certificates, so devices can open them.", ja: "社内サイトの証明書を発行した CA を登録すると、端末からそのサイトを開けるようになります。" },
    eps: [],
  },
  {
    id: "pinned-sites", custom: "pinned",
    t: { en: "Sites to Bypass", ja: "傍受しないサイト" },
    d: { en: "Some sites break when inspected (certificate pinning). Review and approve which to bypass.", ja: "傍受すると開けなくなるサイトの候補です。傍受しないサイトを選んで登録します。" },
    eps: [],
  },
  {
    id: "predefined-catalog", custom: "catalog",
    t: { en: "Built-in Bypass List", ja: "傍受しないサイト（組み込み）" },
    d: { en: "The built-in list of well-known sites bypassed by default; override per tenant.", ja: "既定で傍受しない、よく知られたサイトの一覧です。テナントごとに変えられます。" },
    eps: [],
  },
  {
    id: "idp", custom: "idp",
    t: { en: "IdP integration", ja: "IdP 連携" },
    d: { en: "Trusted sign-in providers for your users.", ja: "ユーザーのサインインに使う IdP です。" },
    eps: [],
  },
  {
    id: "grants", custom: "grants",
    t: { en: "Access Approvals", ja: "アクセス承認" },
    d: { en: "Temporary access approvals — review and revoke.", ja: "一時的なアクセスの承認の一覧です。ここから失効させられます。" },
    eps: [],
  },
  {
    id: "swg", custom: "swg", t: { en: "SaaS Tenant Restriction", ja: "SaaS テナント制限" },
    d: { en: "Restrict SaaS sign-in (Google Workspace / Microsoft 365) to your company's own tenant — block personal and other-company accounts.", ja: "Google Workspace と Microsoft 365 へのサインインを、会社のアカウントだけに制限します。個人や他社のアカウントはブロックします。" },
    eps: [
      { m: "GET", p: "/admin/swg/tenant-restriction", l: { en: "Get tenant-restriction", ja: "SaaS テナント制限の取得" } },
      { m: "POST", p: "/admin/swg/tenant-restriction", l: { en: "Update tenant-restriction (enable + header values)", ja: "SaaS テナント制限の変更（有効・無効とヘッダーの値）" }, body: { saas_enablement: { "saas_google_workspace": true }, header_value_updates: { "operator_config_ref:google_workspace_allowed_domains": "example.com" } } },
      { m: "GET", p: "/admin/swg/tenant-restriction/versions", l: { en: "History (versions)", ja: "版の履歴" } },
      { m: "POST", p: "/admin/swg/tenant-restriction/rollback", l: { en: "Roll back to a version", ja: "前の版に戻す" }, body: { version_no: 1 } },
    ],
  },
  {
    id: "dns", custom: "dnsfilter", t: { en: "DNS Filtering", ja: "DNS フィルター" },
    d: { en: "Block or redirect name lookups; applied immediately.", ja: "名前解決をブロックしたり、別の宛先に向けたりします。すぐに反映されます。" },
    eps: [
      { m: "GET", p: "/admin/dns-policy", l: { en: "Get DNS policy", ja: "DNS ポリシーの取得" } },
      { m: "PUT", p: "/admin/dns-policy", l: { en: "Apply DNS policy", ja: "DNS ポリシーの適用" }, body: { deny: ["evil.example"], sinkhole: { "ads.example": "100.64.0.250" }, stub_ipv4: {}, ech_strip: true } },
    ],
  },
  {
    id: "serverinit", custom: "incoming", t: { en: "Incoming Connections (server-initiated)", ja: "サーバーから端末への接続" },
    d: { en: "Block SERVER-INITIATED connections into a device — the reverse of normal client-initiated traffic — with reviewed exceptions. Enforced at the device firewall.", ja: "社内のシステムから端末に向けて始まる接続をブロックします。例外は個別に設定でき、端末のファイアウォールに反映されます。" },
    eps: [
      { m: "POST", p: "/admin/server-initiated", l: { en: "Toggle enforcement", ja: "強制の切り替え" }, body: { enabled: true } },
      { m: "GET", p: "/admin/legacy-exceptions", l: { en: "List exceptions", ja: "例外の一覧" } },
      { m: "POST", p: "/admin/legacy-exceptions", l: { en: "Add exception", ja: "例外の追加" }, body: { id: "ex-1", source_server: "10.0.0.10", device_group: "workstations", service_family: "smb", business_owner: "secops", expires_at: "2026-12-31T00:00:00Z", mode: "allow" } },
      { m: "GET", p: "/admin/legacy-exceptions/export", l: { en: "Export firewall rules", ja: "ファイアウォールのルールの書き出し" } },
    ],
  },
  {
    id: "vlan", custom: "networkzones", t: { en: "Networks", ja: "ネットワーク" },
    d: { en: "Define a network once; sites and everything else select it.", ja: "ネットワークをここで一度定義しておくと、「サイト」などの設定で選べます。" },
    eps: [
      { m: "GET", p: "/admin/vlan-objects", l: { en: "List objects", ja: "ネットワークの一覧" } },
      { m: "POST", p: "/admin/vlan-objects", l: { en: "Add object", ja: "ネットワークの追加" }, body: { id: "vlan-10", name: "workstations", class: "managed_endpoint", cidrs: ["10.10.0.0/24"] } },
      { m: "GET", p: "/admin/vlan-boundary-policies", l: { en: "List policies", ja: "ポリシーの一覧" } },
      { m: "POST", p: "/admin/vlan-boundary-policies", l: { en: "Add policy", ja: "ポリシーの追加" }, body: { id: "bp-1", source_class: "managed_endpoint", dest_class: "server", action: "deny" } },
      { m: "GET", p: "/admin/vlan-boundary-policies/export", l: { en: "Export firewall rules", ja: "ファイアウォールのルールの書き出し" } },
    ],
  },
  {
    id: "apps", custom: "applications", t: { en: "Applications", ja: "アプリ" },
    d: { en: "Your internal apps and SaaS apps.", ja: "社内アプリと SaaS アプリです。" },
    eps: [
      { m: "GET", p: "/admin/applications", l: { en: "List applications", ja: "アプリの一覧" } },
      { m: "GET", p: "/admin/applications/{application_id}", l: { en: "Get application", ja: "アプリの取得" } },
      { m: "POST", p: "/admin/applications", l: { en: "Upsert application", ja: "アプリの登録・変更" }, body: { application_id: "wiki", name: "Wiki", application_type: "private_app", status: "active", application_sensitivity: "normal" } },
    ],
  },
  {
    id: "enrolled", custom: "devices",
    t: { en: "Devices", ja: "端末" },
    d: { en: "Devices allowed to connect through DSSE Edge.", ja: "DSSE Edge を通して接続できる端末です。" },
    eps: [],
  },
  {
    // ★ THE ORGANIZATION'S OWN VIEW OF THE OPERATOR. The envelope shipped with no customer-facing screen at
    // all: the API let a customer read it and turn it off, and the only places it could be set were the
    // operator's checklist and the creation wizard. A control the controlled party cannot reach is not one.
    plane: "control",
    id: "operator-access", custom: "operatorAccess",
    t: { en: "Operator access", ja: "オペレーターのアクセス" },
    d: { en: "What the company running this service may do inside your tenant, and the 50 most recent times they used it.", ja: "このサービスを運用するオペレーターが、このテナントの中でできることと、作業の許可の記録です。" },
    eps: [],
  },
  {
    plane: "control",
    id: "tenant-settings", custom: "tenantSettings",
    t: { en: "Tenant settings", ja: "テナント設定" },
    d: { en: "This tenant's name, and the timezone its operators read times in.", ja: "このテナントの名前と、時刻を表示するタイムゾーンを設定します。" },
    eps: [
      { m: "GET", p: "/admin/tenant", l: { en: "Read this tenant", ja: "このテナントの情報の取得" } },
      { m: "POST", p: "/admin/tenant", l: { en: "Update this tenant", ja: "このテナントの情報の変更" }, body: { timezone: "Asia/Tokyo" } },
    ],
  },
  {
    id: "licensing", custom: "licensing",
    t: { en: "Licensing & Seats", ja: "ライセンスとシート" },
    d: { en: "Seats you hold, how they are divided among tenants, and who cannot enrol.", ja: "持っているシートの数、テナントごとの割り当て、端末を新しく登録できないテナントです。" },
    eps: [],
  },
  {
    // ★ RESTORED (2026-08-13). This entry was deleted as collateral by 6a24785b, whose subject was removing the
    // operations assistant — and "sites" was left in NAV_SECTIONS, so the nav has pointed at a page that does
    // not exist since 2026-08-05. Worse, the Connectors page had been folded INTO Sites a month earlier
    // (d0ad48ca), so deleting this took the only route to a connector with it: an operator looking for their
    // connector found neither page, and nothing anywhere said why.
    id: "sites", custom: "sites", t: { en: "Sites", ja: "サイト" },
    d: { en: "Sites (connector groups) that front your private networks, each listed with its connectors.", ja: "社内のネットワークへの入口になるサイトと、各サイトのコネクターです。" },
    eps: [
      { m: "GET", p: "/admin/sites", l: { en: "List sites", ja: "サイトの一覧" } },
      { m: "GET", p: "/admin/sites/{site_id}", l: { en: "Get site", ja: "サイトの取得" } },
    ],
  },
  {
    id: "agents", custom: "agentReleases",
    t: { en: "Agent Releases", ja: "エージェントの配布" },
    d: { en: "Which version each kind of device is offered, and how to change it.", ja: "端末の種類ごとに、配布しているバージョンを表示し、変更します。" },
    eps: [],
  },
  {
    id: "enrolment-tokens", custom: "enrolmentTokens",
    t: { en: "Enrolment Tokens", ja: "登録トークン" },
    d: { en: "Approve a device before it is set up. One token, one machine, once.", ja: "端末をセットアップする前に、登録トークンを発行します。1つのトークンで登録できるのは1台、1回だけです。" },
    eps: [],
  },
  {
    id: "agent-profile", custom: "agentProfile",
    t: { en: "Device configuration", ja: "端末の設定" },
    d: { en: "The settings a device needs to reach this deployment. Made here and signed by it.", ja: "端末がこの配備に接続するための設定です。ここで作ると、この配備が署名します。" },
    eps: [],
  },
  {
    id: "certs", custom: "certs", t: { en: "Certificates", ja: "証明書" },
    d: { en: "Rotate a service server certificate with no restart (hot-reload). Validated before it is applied; a bad cert/key is rejected and the previous one keeps serving.", ja: "サーバー証明書を、サービスを止めずに差し替えます。適用する前に確かめ、壊れた証明書や鍵は受け付けません（その場合は前の証明書のまま使います）。" },
    eps: [
      { m: "GET", p: "/admin/certs", l: { en: "List certificates", ja: "証明書の一覧" } },
      { m: "PUT", p: "/admin/certs/{name}", l: { en: "Rotate certificate", ja: "証明書の差し替え" }, ex: { name: "edge" }, body: { cert_pem: "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n", key_pem: "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----\n" } },
      { m: "GET", p: "/admin/certs/{name}/versions", l: { en: "History (versions, key redacted)", ja: "版の履歴（鍵は表示しません）" }, ex: { name: "edge" } },
      { m: "POST", p: "/admin/certs/{name}/rollback", l: { en: "Roll back to a version", ja: "前の版に戻す" }, ex: { name: "edge" }, body: { version_no: 1 } },
    ],
  },
  { plane: "control",
    id: "steerexcl", custom: "steerexcl", t: { en: "Steering Exclusions", ja: "ステアリングの除外" },
    d: { en: "Apps excluded from steering to DSSE Edge, set per tenant, group, or device. Centrally enforced — users cannot change it.", ja: "DSSE Edge を通さないアプリを、テナント、グループ、端末の単位で設定します。ユーザーは変更できません。" },
  },
  { plane: "control",
    id: "identities", custom: "people", t: { en: "People & Service Accounts", ja: "ユーザーとサービスアカウント" },
    d: { en: "People, service accounts and their access, and tool activity.", ja: "ユーザーとサービスアカウント、それぞれのアクセス、ツールの利用状況です。" },
    eps: [
      { m: "GET", p: "/admin/human-identities", l: { en: "List human identities", ja: "ユーザーの一覧" } },
      { m: "POST", p: "/admin/human-identities", l: { en: "Upsert human identity", ja: "ユーザーの登録・変更" }, body: { id: "u1", subject: "u1", email: "u1@example.com", source: "manual", status: "active" } },
      { m: "GET", p: "/admin/human-identities/sources", l: { en: "Identity sources", ja: "ユーザー情報の取り込み元" } },
      { m: "GET", p: "/admin/non-human-identities", l: { en: "List NHIs", ja: "サービスアカウントの一覧" } },
      { m: "POST", p: "/admin/non-human-identities", l: { en: "Upsert NHI", ja: "サービスアカウントの登録・変更" }, body: { id: "nhi-1", name: "ci-bot", nhi_type: "service_account", owner_user_id: "u1", status: "active" } },
      { m: "GET", p: "/admin/non-human-identities/risk", l: { en: "NHI risk", ja: "サービスアカウントのリスク" } },
      { m: "GET", p: "/admin/delegated-grants", l: { en: "List delegated grants", ja: "アクセスの委任の一覧" } },
      { m: "POST", p: "/admin/delegated-grants", l: { en: "Create delegated grant", ja: "アクセスの委任の作成" }, body: { id: "grant-1", actor_nhi_id: "nhi-1", subject_user_id: "u1", allowed_tool_ids: [], status: "active" } },
      { m: "POST", p: "/admin/delegated-grants/{grant_id}/revoke", l: { en: "Revoke grant", ja: "アクセスの委任の失効" } },
      { m: "GET", p: "/admin/agent-tools", l: { en: "List agent tools", ja: "AI エージェントのツールの一覧" } },
      { m: "GET", p: "/admin/tool-call-events", l: { en: "Tool-call events", ja: "ツール呼び出しの記録" } },
      { m: "GET", p: "/admin/human-approval-events", l: { en: "Approval events", ja: "承認の記録" } },
    ],
  },
  { plane: "control",
    id: "aiusage", custom: "aiserviceusage", t: { en: "AI service usage", ja: "AI サービスの利用" },
    d: { en: "Which AI services your users reached through the SSE, and how they were governed.", ja: "ユーザーが接続した AI サービスと、その利用の管理状況です。" },
    eps: [
      { m: "GET", p: "/admin/ai-usage-report", l: { en: "AI usage report", ja: "AI 利用レポート" } },
    ],
  },
  { plane: "control",
    id: "audit", custom: "logsaudit", t: { en: "Logs & Audit", ja: "ログと監査" },
    d: { en: "Activity logs, access decisions, delivery health, and exports.", ja: "操作の記録、アクセスの判定、記録の送信状況、エクスポートです。" },
    eps: [
      { m: "GET", p: "/admin/logs/{stream}", l: { en: "Read log stream (audit, access, decision_trace, …)", ja: "ログの読み取り（管理操作・アクセス・判定の記録など）" }, ex: { stream: "audit" } },
      { m: "GET", p: "/admin/access-decisions/{decision_id}", l: { en: "Get access decision", ja: "アクセスの判定の取得" } },
      { m: "GET", p: "/admin/audit-outbox/health", l: { en: "Audit outbox health", ja: "監査の送信待ちの状態" } },
      { m: "GET", p: "/admin/audit-outbox/dead", l: { en: "Audit outbox dead-letters", ja: "監査の送信待ち（送れなかった記録）" } },
      { m: "GET", p: "/admin/domain-event-outbox/health", l: { en: "Domain-event outbox health", ja: "イベントの送信待ちの状態" } },
      { m: "GET", p: "/admin/export-jobs", l: { en: "Export jobs", ja: "エクスポート" } },
      { m: "POST", p: "/admin/export-jobs", l: { en: "Create export job", ja: "エクスポートの作成" }, body: { stream: "audit", format: "ndjson", from: "2026-01-01T00:00:00Z", to: "2027-01-01T00:00:00Z" } },
    ],
  },
  { plane: "control",
    id: "tokens", custom: "apitokens", t: { en: "API Tokens & Roles", ja: "API トークンとロール" },
    d: { en: "Create and revoke API tokens, scoped to roles.", ja: "ロールごとの API トークンを作成し、失効させます。" },
    eps: [
      { m: "GET", p: "/admin/api-tokens", l: { en: "List API tokens", ja: "API トークンの一覧" } },
      { m: "POST", p: "/admin/api-tokens", l: { en: "Create API token", ja: "API トークンの作成" }, body: { name: "console", role: "admin" } },
      { m: "POST", p: "/admin/api-tokens/{token_id}/rotate", l: { en: "Rotate token", ja: "トークンの再発行" } },
      { m: "POST", p: "/admin/api-tokens/{token_id}/revoke", l: { en: "Revoke token", ja: "トークンの失効" } },
    ],
  },
];

// ---------------------------------------------------------------------------
// State + i18n
// ---------------------------------------------------------------------------
let lang = (typeof window !== "undefined" && window.dsseInitialLang) ? window.dsseInitialLang() : (localStorage.getItem("lang") || "en");
function t(key) { return (window.I18N[lang] && window.I18N[lang][key]) || (window.I18N.en[key]) || key; }
function bl(obj) { return (obj && (obj[lang] || obj.en)) || ""; }

// applyStaticI18n translates the page's fixed text (the header, the buttons) and nothing else. It needs no
// network, so it runs before the layout is shown; the header used to appear in English ("Admin Console",
// "Operating as", "Sign out") for as long as the entitlement and clock reads took (acceptance C, third walk).
function applyStaticI18n() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.getAttribute("data-i18n")); });
}

function applyI18n() {
  applyStaticI18n();
  document.getElementById("lang-en").classList.toggle("active", lang === "en");
  document.getElementById("lang-ja").classList.toggle("active", lang === "ja");
  const activeGroup = document.querySelector(".nav button.active")?.dataset.group;
  buildNav();
  warnIfViewsMissing();
  const active = Array.from(document.querySelectorAll(".nav button")).find(button => button.dataset.group === activeGroup);
  // ★ AN OPERATOR LANDS ON THEIR OWN SCREEN. The customer Overview shows them a deployment full of things
  // they cannot touch — super_admin holds none of the customer-side write permissions — and hides the three
  // they actually work on. Only for the operator's own organization; a customer administrator is unaffected.
  // ★ AND ONLY WHILE THEY ARE OUTSIDE ONE (2026-08-17). "Am I an operator" is not "am I inside an
  // organization", and this line asked the first while meaning the second — so pressing Manage on a customer
  // entered that customer, switched the nav to their screens, and then rendered the OPERATOR'S landing page
  // inside them. The banner said "operating in tenant_acme"; the page showed the list of all organizations,
  // with its licence panel printing a bare "HTTP 403" where a number belongs, because that read is refused
  // inside a customer. The screen also has no nav entry there, so nothing was highlighted to click away from.
  const requested = consumeGroupAfterEnter();
  const landing = requested || ((signedInAsOperator() && !operateTenant) ? "operator-home" : GROUPS[0].id);
  renderGroup(active && !requested ? active.dataset.group : landing);
}

// ★ THE OPERATING BANNER IS REDRAWN TOO (2026-11-04, found while photographing the Console in Japanese). It is
// built with bl() when the organization is entered, so switching language afterwards left "Operating within …"
// and "Exit tenant" in English on every screen until a reload.
function setLang(l) { lang = l; localStorage.setItem("lang", l); applyI18n(); refreshModeBanner(); if (typeof refreshHelpLinks === "function") refreshHelpLinks(); if (operateTenant) renderOperatingBanner(operatingOrganizationName || organizationNameForScreen(null)); }

// ---------------------------------------------------------------------------
// API helper
// ---------------------------------------------------------------------------
// baseForPlane routes a call to the Edge (live config/enforcement) or the control plane (audit/reporting).
// Same-origin by default: with no explicit override, edge calls are RELATIVE ("") and control-plane calls go
// to the "/control" prefix — both reverse-proxied by the console front door. Absolute overrides (lab /
// cross-origin) are still honored when set.
// CP_AUTHORED_WRITES — the resources this deployment's Edge REFUSES to author because it pulls its config
// from a control plane (cmd/edge configWriteRejectedWhenSourced). A write to the Edge for any of these returns
// 409 with a message written for a developer, which is what an operator saw when deleting a device and again
// when changing a device's risk.
//
// This list exists so no CALL SITE has to remember. The first fix routed the device writes one by one, and the
// very next thing the operator touched — risk — was still broken, because the audit that produced that list was
// itself incomplete. A rule that every caller must remember is a rule that will be forgotten; routing decided in
// ONE place cannot be.
//
// Generated from the Edge source. REGENERATE WITH THE GATE ITSELF:
//   sh ops/checks/cp_authored_routes_in_sync.sh    (it prints exactly which routes differ, both ways)
//
// ★ The command that used to sit here was not the one the gate runs: it ignored the
// "cp-authored-conditional:" marker, so following it added a route the gate then rejected. A regeneration
// recipe that disagrees with the check it is meant to satisfy is worse than none — 2026-08-22, found while
// three transport-rename routes were missing from this table and one entry named a path that does not exist
// ("retire-previous", where the route is "retire-previous-name"). Writes for all three went to the Edge and
// came back 409, in the GUI, silently.
const CP_AUTHORED_WRITES = [
	"POST /admin/applications",
	"POST /admin/applications/{application_id}/publish",
	"POST /admin/applications/{application_id}/unpublish",
	"DELETE /admin/applications/{application_id}",
	"POST /admin/risk-signals/legacy-unattributed/resolve",
  "POST /admin/swg/tenant-restriction",
  "DELETE /admin/assets/endpoints/{id}",
  "DELETE /admin/assets/groups/{id}",
  "DELETE /admin/assets/services/{id}",
  "DELETE /admin/connectors/{connector_id}",
  "DELETE /admin/internal-cas/{id}",
  "DELETE /admin/device-groups/{id}",
  "DELETE /admin/dlp-fingerprints",
  "DELETE /admin/dlp-policies",
  "DELETE /admin/enrolled-devices/{identity}",
  "DELETE /admin/idp-connections/{id}",
  "DELETE /admin/legacy-exceptions/{id}",
  "DELETE /admin/non-human-identities/{nhi_id}",
  "DELETE /admin/operator-elevations/{id}",
  "DELETE /admin/policies/{policy_id}",
  "DELETE /admin/rules/{id}",
  "DELETE /admin/sites/{site_id}",
  "DELETE /admin/steer-exclusions/{id}",
  "DELETE /admin/tenant-cas/{tenant_id}",
  "DELETE /admin/tenant-cas/{tenant_id}/{sha256}",
  "DELETE /admin/tenants/{tenant_id}",
  "DELETE /admin/transport-trust-anchors/{sha256}",
  "DELETE /admin/transport-trust-anchors/{sha256}/acknowledge/{identity}",
  "DELETE /admin/vlan-objects/{object_id}",
  "PATCH /admin/device-groups/{id}",
  "PATCH /admin/non-human-identities/{nhi_id}",
  "POST /admin/internal-cas",
  "POST /admin/transport-trust-anchors",
  "POST /admin/transport-trust-anchors/{sha256}/acknowledge",
  "POST /admin/api-tokens",
  "POST /admin/api-tokens/{token_id}/revoke",
  "POST /admin/api-tokens/{token_id}/rotate",
  "POST /admin/assets/endpoints",
  "POST /admin/assets/groups",
  "POST /admin/assets/services",
  "POST /admin/cert-pin-bypass",
  "POST /admin/connectors/{connector_id}/name",
  "POST /admin/connectors/{connector_id}/routes",
  "POST /admin/delegated-grants",
  "POST /admin/delegated-grants/{grant_id}/revoke",
  // ★★ AN ACCESS APPROVAL IS REVOKED WHERE IT IS HELD (2026-11-08, acceptance C). This went to an Edge, and an
  // Edge that pulls its configuration refuses it: it cannot say the revocation is authoritative. The refusal
  // was a 503 that did not name the control plane in the words the retry below looks for, so every press of
  // "Revoke" failed, on every node, before and after leadership moved.
  "POST /admin/grants/{id}/revoke",
  "POST /admin/device-groups",
  "POST /admin/dlp-allowlist",
  "POST /admin/dlp-classifiers",
  "POST /admin/dlp-fingerprints",
  "POST /admin/dlp-policies",
  "POST /admin/dlp-rules",
  "POST /admin/east-west",
  "POST /admin/east-west/rollback",
  "POST /admin/east-west/observations/adopt",
  "POST /admin/connector-discovery/refresh",
  "POST /admin/policy-candidates",
  "POST /admin/policy-candidates/{candidate_id}/review",
  "POST /admin/policy-candidates/{candidate_id}/materialize",
  "POST /admin/policy-candidates/{candidate_id}/approve-private-app",
  "POST /admin/cert-pin-bypass",
  "POST /admin/enrolled-devices",
  "POST /admin/enrolled-devices/{identity}/allow-reenrolment",
  "POST /admin/enrolled-devices/{identity}/disable",
  "POST /admin/enrolled-devices/{identity}/enable",
  "POST /admin/enrolled-devices/{identity}/group",
  "POST /admin/enrolled-devices/{identity}/kind",
  "POST /admin/agent/device-updates/retry",
  "POST /admin/human-identities",
  "POST /admin/human-identities/import",
  "POST /admin/human-identities/sources/policies",
  "POST /admin/idp-connections",
  "POST /admin/idp-connections/{id}/default",
  "POST /admin/inspection-posture",
  "POST /admin/upstream-tls",
  "POST /admin/legacy-exceptions",
  "POST /admin/non-human-identities",
  "POST /admin/operator-elevations",
  "POST /admin/operator-elevations/{id}/approve",
  "POST /admin/policies",
  "POST /admin/policies/{policy_id}/status",
  "POST /admin/risk-signals",
  "POST /admin/rules",
  "POST /admin/server-initiated",
  "POST /admin/sites",
  "POST /admin/sites/{site_id}/enrollment-command",
  "POST /admin/sites/{site_id}/networks",
  "POST /admin/steer-exclusions",
  "POST /admin/steer-exclusions/{id}/rollback",
  "POST /admin/tenant",
  "POST /admin/tenant-cas",
  "POST /admin/tenant-device-authority",
  "POST /admin/tenant-device-authority/abandon-rotation",
  "POST /admin/tenant-device-authority/retire-previous",
  "POST /admin/tenant-device-authority/rotate",
  // ★★ AN ORGANIZATION'S INTERCEPTION AUTHORITY IS SET WHERE IT IS HELD (2026-12-06, a three-region lab). These
  // went to the Edge, which holds no interception authority and answers 501 "ask the control plane" — but only
  // after its own check that the operator has time granted inside the organization. The grant is recorded by the
  // control plane and reaches an Edge with its configuration, ten seconds later on that lab; the screen asks
  // again for about six. So "make the next CA", pressed after granting the time, ended in a refusal shown for a
  // few seconds, and the same press a minute later worked. Sent where the authority is, the grant is already
  // known.
  "POST /admin/tenant-interception-authority",
  "POST /admin/tenant-interception-authority/promote",
  "POST /admin/tenant-interception-authority/root-crl",
  "POST /admin/tenant-interception-authority/revoke-delegation",
  "POST /admin/tenant-interception-authority/withdraw-incoming",
  "POST /admin/tenant-transport-authority/abandon-rename",
  "POST /admin/tenant-transport-authority/abandon-rotation",
  "POST /admin/tenant-transport-authority/rename",
  "POST /admin/tenant-transport-authority/retire-previous",
  "POST /admin/tenant-transport-authority/retire-previous-name",
  "POST /admin/tenant-transport-authority/rotate",
  "POST /admin/tenants",
  "POST /admin/transport-admission/restore",
  "POST /admin/transport-admission/revoke",
  "POST /admin/vlan-boundary-policies",
  "POST /admin/vlan-objects",
  "PUT /admin/assets/storage",
  "PUT /admin/deployment-certificates",
  "PUT /admin/dns-policy",
  "PUT /admin/operator-delegation",
  "PUT /admin/vlan-objects/{object_id}",
];

// cpAuthoritative reports whether this request belongs to the control plane. Path params are matched
// as one segment; a query string is ignored (DELETE /admin/dlp-policies?id=... is the same resource).
// CP_AUTHORED_READS — resources whose AUTHORITY is the control plane, so the READ must go there too.
//
// ★ WHY A SECOND LIST (2026-08-15). CP_AUTHORED_WRITES exists because the Edge REFUSES those writes; that is
// a property of the guard, and reads were correctly left alone. The tenant registry is a different thing: the
// Edge accepts the read and answers from its own copy, which arrives by config bundle and is therefore
// whatever this Edge last pulled. So creating an organization wrote to the control plane while the list read
// an Edge, and deleting one removed it from the control plane while the list kept showing it — the screen
// said "deleted", a reload said otherwise, and both were telling the truth about different planes.
//
// Measured on the lab: the two planes answered with different tenant counts, and one of them had been carrying
// a tenant created in June that the control plane has never heard of.
//
// Only entries whose authority genuinely IS the control plane belong here. A read that merely happens to
// work on both planes must stay on the Edge, which is the node that enforces and therefore the node whose
// answer is about what is actually happening.
//
// ★★★ THE LIST WAS TWO ENTRIES LONG BECAUSE NOTHING COULD TELL (2026-09-05). Both of this Console's upstreams
// pointed at the control plane, so every read on the "Edge" plane was already answered by the authority and a
// missing entry here cost nothing and showed nothing. With the planes actually separated (see
// consoleEdgeUpstreamFor in cmd/dsse-install) each of these was measured against BOTH doors of one running
// deployment, and each is a resource the Edge answers with its own emptiness:
//
//	/admin/enrolment-tokens   the Edge refuses outright — "this Edge does not hold this deployment's
//	                          enrolment tokens … Ask the control plane: it is what the Admin Console talks to"
//	/admin/usage/summary      control plane: human_seat quantity 2. Edge: no meters at all. The licence is
//	                          counted for the deployment, not for whichever node the browser reached.
//	/admin/usage/health       control plane: mode postgres. Edge: mode memory. Both say "ok" about different
//	                          stores, which is the worse kind of agreement.
//	/admin/export-jobs        written by the control plane's export worker.
//	/admin/api-tokens         control plane: the tokens. Edge: none.
//	/admin/audit-chain/verify the Edge answers 503; the chain is the authority's.
//	/admin/fleet/config-status the Edge answers 404; only the authority knows the fleet.
//	/admin/sites              measured 2026-09-06 by creating a site and reading both planes in the same
//	                          second: control ["osaka-branch","plane-probe"], edge ["osaka-branch"]. Sites are
//	                          AUTHORED on the control plane (the write is in the table below) and an Edge holds
//	                          a copy it refreshes on its next fetch, so the screen said "Site created." and
//	                          went on saying "No sites yet. Create a site, then install a connector into it."
//	                          — which reads as a failure, and the next thing an operator does is create it again.
//	/admin/connectors         measured 2026-09-07 on a three-region lab with twenty connectors, every one of
//	                          them holding a live tunnel: the control plane's registry had 21 rows heartbeated
//	                          within the last 60 seconds; EVERY Edge had none. A connector heartbeats to the
//	                          door it is attached to, that Edge updates its own copy and carries the liveness
//	                          up (connector_reported_to_control_plane, ~35/min in the measurement), and no
//	                          Edge ever learns about a beat it did not personally receive. So the authority is
//	                          the only node that knows the whole fleet is alive, and every other one answers
//	                          "last seen when it registered here".
//
//	                          What that cost is on one screen, in one function, in the same second:
//
//	                              const [rs, rc] = await Promise.all([
//	                                apiFetch("GET", "/admin/sites"),      // control plane — fresh
//	                                apiFetch("GET", "/admin/connectors"), // an Edge — its own beats only
//	                              ]);
//
//	                          sites.js then counts "N / M connectors online" from the SECOND list, so a site
//	                          whose row came back healthy from the authority was drawn "0 / 2 connectors
//	                          online" with an Offline badge beside each connector — for the whole fleet, in
//	                          every organization whose connectors happen to attach elsewhere. An operator
//	                          reading that concludes their site is unreachable while traffic is flowing
//	                          through it, and the deployment cannot tell them apart from one that has gone.
//	/admin/enrolled-devices   measured 2026-09-07 across ALL TWENTY organizations of one deployment: the Edge
//	                          answered one FEWER enrolled device than the control plane in every single one,
//	                          and 0 against the authority's 3 in one of them. Admission is decided at the
//	                          control plane — it holds the claim, and the installer gives it
//	                          -enrolled-inventory-store=postgres — so what an Edge holds is the copy it has
//	                          pulled so far. The Devices screen and the Overview device tile were reporting a
//	                          deployment's newest enrolments as absent, in every organization at once, to an
//	                          operator whose reason for opening the screen is usually to see whether a machine
//	                          they just installed has arrived.
//	/admin/device-runtime     and its PRESENCE, from the same place, because the two are read together and a
//	                          ledger without presence is worse than neither. Measured in the same minute, for
//	                          an organization whose device is in another region:
//
//	                              control  lab-win10-renge  steer_active=true  edge=tokyo-west/…
//	                              edge     (nothing)
//
//	                          The control plane answers fleet-wide and names the region, because a steering
//	                          device re-ships its state once a minute and device_runtime_projection.go folds
//	                          those into a fleet view. An Edge answers about the devices that report to IT.
//	                          deviceStateOf has had the branch for this since 2026-08-14 — "Steering · via
//	                          <edge>", written so that a failed-over device reads as a fact and not an
//	                          incident — and it has never had the data to reach it from a Console attached to
//	                          another node.
//
//	★ These two were briefly added and taken out again on the same evening, on the reasoning that presence is
//	  per-Edge and does not travel, so an authoritative ledger would put a device that is steering elsewhere on
//	  the screen and assert it was offline. That reasoning was wrong, and it was wrong because it was never
//	  measured: /admin/device-runtime returns a MAP, the sweep that "showed" it empty was reading .length on an
//	  object, and the mechanism that carries presence to the authority had been working the whole time.
//
// The last three already passed plane:"control" at their call sites and keep working either way. They are
// listed anyway, because a rule that lives at the call site is the rule this table exists to replace.
const CP_AUTHORED_READS = [
  "GET /admin/swg/tenant-restriction",
  // Reports use retained logs from the whole deployment, including other regions.
  "GET /admin/ai-usage-report",
  // DLP objects are authored on the control plane. Edges enforce the compiled rules;
  // their local object stores cannot populate the policy editor or its detector library.
  "GET /admin/dlp-policies",
  "GET /admin/dlp-classifiers",
  "GET /admin/dlp-allowlist",
  "GET /admin/dlp-fingerprints",
  "GET /admin/tenants",
  "GET /admin/tenant",
  "GET /admin/upstream-tls",
  "GET /admin/enrolment-tokens",
  "GET /admin/usage/summary",
  "GET /admin/usage/health",
  "GET /admin/export-jobs",
  "GET /admin/api-tokens",
  "GET /admin/audit-chain/verify",
  "GET /admin/fleet/config-status",
  "GET /admin/sites",
  "GET /admin/connectors",
  "GET /admin/enrolled-devices",
  "GET /admin/device-runtime",
  // An Edge is started and stopped at any time, so what the fleet observed is held by the control plane.
  "GET /admin/policy-candidates",
  // ★ THE SAME DEVICE READ "NOT OBSERVED" ON ONE REGION'S CONSOLE AND "59 DAYS LEFT" ON ANOTHER'S (2026-11-07,
  // three-region acceptance rerun). Each Console asked its own region's Edge, which knows only the handshakes it
  // terminated since it started; the device was on another region. Every Edge ships what it sees to the control
  // plane and re-sends it each minute, so the control plane is where the deployment's answer is.
  "GET /admin/device-certificates",
  // The approvals a revocation acts on are read from the same place, so the list shows what the revoke changed.
  "GET /admin/grants",
  // And what each device reports it is steering around, which travels the same way and is kept by the control
  // plane in its database: a device on another region was simply absent from this Console's view of it.
  "GET /admin/steer-exclusions/observed",
  "GET /admin/steer-exclusions/observed/by-app",
  // And each device's update outcome: a device reports to its Edge, and the control plane builds the fleet's
  // picture as those reports arrive (audit_ingest_receiver.go). An Edge knows only its own devices.
  "GET /admin/agent/device-updates",
  "GET /admin/agent-rollout",
  "GET /admin/east-west/observations",
  // ★★ WHAT THIS SCREEN JUST WROTE IS READ BACK FROM WHERE IT WAS WRITTEN (2026-11-04, found by configuring a new
  // organization from a browser). These are written to the control plane and were read back from an Edge, which
  // has them only once it has pulled them: Networks, a site's networks, a connector's routes, internal CAs and
  // the rule catalogs each said "could not be confirmed" or showed the old list right after a save that had
  // succeeded, and a reload showed everything saved. The editor's list is the authored one.
  "GET /admin/vlan-objects",
  "GET /admin/internal-cas",
  "GET /admin/rules",
  // ★★ AND THE REST OF THEM (2026-11-07, three-region acceptance rerun). The list above was written pair by pair,
  // so the pairs nobody wrote down kept the defect: the connector-access banner read its mode from an Edge right
  // after the mode was written to the control plane, and showed the old one in every tab until a reload. These
  // are every read of a path these screens also write to the control plane; a test now derives them from the
  // screens, so the next one cannot be left out.
  "GET /admin/applications",
  "GET /admin/device-groups",
  "GET /admin/dns-policy",
  "GET /admin/east-west",
  "GET /admin/human-identities",
  "GET /admin/idp-connections",
  "GET /admin/inspection-posture",
  "GET /admin/legacy-exceptions",
  // What the devices are handed is the authority's answer too: read from an Edge it showed "allow, no rules"
  // for an organization whose exceptions had never reached that Edge (2026-12-15), the defect it should show.
  "GET /admin/legacy-exceptions/export",
  "GET /admin/non-human-identities",
  "GET /admin/risk-signals",
  "GET /admin/server-initiated",
  "GET /admin/assets/endpoints",
  "GET /admin/assets/groups",
  "GET /admin/assets/services",
  // ★★ WHETHER THIS DEPLOYMENT WAS RESTORED, AND WHO IS REFUSED AT THE DOOR SINCE (2026-12-05, walked on a lab).
  // The restore is recorded in the control plane's database and the refusals are collected there. Read from an
  // Edge, the answer was {"restores": []}, and the notice that changes made after the backup are gone never
  // appeared on a restored deployment.
  "GET /admin/deployment-restore",
  // The time of the last backup is in the control plane's database too.
  "GET /admin/deployment-backup",
  "GET /admin/refused-devices",
  // ★★ WHETHER AN ORGANIZATION'S DEVICES ARE READY FOR ITS NEXT INSPECTION ROOT (2026-12-05, lab). Read from an
  // Edge, the answer counted only the devices that report to that Edge: with a Mac on one region and a Windows
  // machine on another, no Edge said every device was ready and the switch was never offered. The control plane
  // holds every Edge's reports and is where the switch is judged.
  "GET /admin/interception-authority-rotation",
];

function cpAuthoredRead(method, path) {
  if (method !== "GET") return false;
  const clean = String(path).split("?")[0];
  if (/^\/admin\/policy-candidates\/[^/]+$/.test(clean)) return true;
  if (/^\/admin\/sites\/[^/]+\/networks$/.test(clean) || /^\/admin\/connectors\/[^/]+(\/routes)?$/.test(clean)) return true;
  // ★ THE DETAIL A SAVE IS BUILT ON IS READ WHERE THE SAVE GOES (review of 2026-11-07, R3). The applications
  // list was moved to the control plane and its per-id detail was not; an edit read the detail from an Edge
  // that had not pulled the last save, merged the form into it and wrote the whole record back — the previous
  // destination and routes, restored by a rename. The same shape for a site's detail.
  if (/^\/admin\/applications\/[^/]+$/.test(clean) || /^\/admin\/sites\/[^/]+$/.test(clean)) return true;
  // A group's members, as the control plane resolves them with the catalog it was last written (review R6-4 of
  // 0.5.2): read from an Edge, an application's details mixed the authority's rules and groups with members the
  // Edge had not yet pulled.
  if (/^\/admin\/assets\/groups\/[^/]+\/members$/.test(clean)) return true;
  return CP_AUTHORED_READS.some((entry) => entry.slice(entry.indexOf(" ") + 1) === clean);
}

// cpAuthoritative answers the one question every call site used to have to remember: does this belong to the
// control plane? Named for what it decides, not for the half of it that came first.
function cpAuthoritative(method, path) {
  if (method === "GET") return cpAuthoredRead(method, path);
  const clean = String(path).split("?")[0];
  return CP_AUTHORED_WRITES.some((entry) => {
    const sp = entry.indexOf(" ");
    if (entry.slice(0, sp) !== method) return false;
    const want = entry.slice(sp + 1).split("/");
    const got = clean.split("/");
    if (want.length !== got.length) return false;
    return want.every((seg, i) => (seg.startsWith("{") && seg.endsWith("}")) ? got[i] !== "" : seg === got[i]);
  });
}

function baseForPlane(plane) {
  // Same-origin only: edge calls are relative (""), control-plane calls use the "/control" prefix — both
  // reverse-proxied by the console front door. Stale absolute overrides are ignored (purged on boot).
  return plane === "control" ? "/control" : "";
}

// idpSession holds the signed-in operator (from GET /admin/session) when authenticated via the per-tenant
// IdP. When present, calls rely on the session cookie (credentials) + CSRF — not the break-glass bearer.
let idpSession = null;

// operateTenant: a cross-tenant operator (super_admin/owner) can "operate within" a chosen tenant; its id is
// sent as X-Operate-Tenant on every admin call. The backend honors it ONLY for admin.tenant.admin holders
// (others are scoped to self, fail-closed). Persisted so a reload keeps the context; cleared by "Exit tenant".
//
// ★ PER TAB, NOT PER BROWSER (2026-08-16, found by opening two tabs). It lived in localStorage, which every
// tab shares. Measured: entering an organization in one tab did NOT change what another tab SENT — each tab
// keeps its own copy in memory, so no write leaked — but the other tab's next reload silently adopted the
// choice, landing an operator inside a customer they had not opened. Two tabs on two organizations is an
// ordinary way to work, so the context belongs to the tab. sessionStorage survives reloads within a tab, which
// is the only thing entering an organization needs, and does not cross to another.
const tenantStore = (function () {
  try { return window.sessionStorage; } catch (e) { return null; }
})();
// operatingOrganizationName is the display name of the organization being operated in, as the reader knows it.
// The id is what the machinery uses; the name is what a sentence uses.
let operatingOrganizationName = "";
let operateTenant = (function () {
  try {
    // A value left by the previous (browser-wide) behaviour is dropped rather than inherited: a stale
    // organization silently restored on the next load is the defect this change exists to remove.
    if (localStorage.getItem("operateTenant")) localStorage.removeItem("operateTenant");
    return (tenantStore && tenantStore.getItem("operateTenant")) || null;
  } catch (e) { return null; }
})();

// ★★ AND WHAT ANOTHER TAB WROTE REACHES THIS ONE (2026-11-07, three-region acceptance rerun). Only the banner was
// told: a rule saved in one tab left another tab's list reading "no rules yet" until it was reloaded. Every
// successful write is announced with the organization it was made in. A tab working in that organization reads
// its banner again, and its screen is drawn again when it is next looked at — unless something has been typed
// into the screen since it was drawn, which a redraw would throw away. Then the redraw is offered instead. See
// catchUpWithOtherTabs.
const WRITE_ANNOUNCED_KEY = "dsse.consoleWriteAnnounced";
function announceWriteToOtherTabs(tenant) {
  try { localStorage.setItem(WRITE_ANNOUNCED_KEY, JSON.stringify({ tenant: tenant || "", at: Date.now() })); } catch (e) { /* storage unavailable */ }
}

// readPeopleDirectory reads the whole People directory: the server gives it a page at a time, and a screen that
// read only the first took everyone after it for people who are not there. The answer is that of one request, its
// identities those of every page; one with a page missing is not ok.
async function readPeopleDirectory(plane) {
  const identities = [], seen = new Set();
  let first = null, cursor = "";
  for (;;) {
    const r = await apiFetch("GET", "/admin/human-identities?limit=1000" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""), undefined, plane || "control");
    if (!r || !r.ok || !r.body || !Array.isArray(r.body.identities)) return { ...(r || {}), ok: false };
    if (first && r.body.tenant_id !== first.body.tenant_id) return { ...r, ok: false };
    first = first || r;
    identities.push(...r.body.identities);
    cursor = typeof r.body.next_cursor === "string" ? r.body.next_cursor : "";
    if (!cursor) return { ...first, body: { ...first.body, identities, next_cursor: "" } };
    if (seen.has(cursor)) return { ...r, ok: false };
    seen.add(cursor);
  }
}

// ★ AN ADMINISTRATOR WHOSE ORGANIZATION WAS SUSPENDED IS TOLD SO (2026-12-31, walked on a lab). From the next
// request every list answered "you do not have permission to see this list": true of each list, and it sent the
// administrator looking for a role that had not changed. The server names the reason by code, and it is said in
// one sentence across the top, until a request is answered again. The banner's own turns go on asking, so that happens on a
// page nobody is touching. No reload is offered: it leads to the sign-in page, which refuses for the same reason.
let suspendedTenantNotified = false;
function announceSuspendedTenant() {
  if (sessionRevalidationNotified) return;
  // Written again at every such answer, in the language the page is in now: the banner's turn after a change of
  // language is one of them, so the sentence follows the language. It replaces itself, so it is still one sentence.
  suspendedTenantNotified = true;
  sayAcrossTheTop(bl({ en: "This organization is suspended, so nothing can be shown or changed. Its devices are still protected. Contact your operator.",
                       ja: "このテナントは停止されているため、表示も変更もできません。端末の保護は続いています。オペレーターに連絡してください。" }), false);
}
// A request that is answered again means the organization is active again: the sentence goes, and the enforcement
// banner comes back.
function withdrawSuspendedTenantNotice() {
  suspendedTenantNotified = false;
  refreshModeBanner();
}

// tenantOverride names the organization for ONE call, without touching the console's current selection.
//
// ★ A GLOBAL MUTATED BY AN ASYNC LOOP IS HOW THE CONSOLE ENDED UP IN AN ORGANIZATION NOBODY CHOSE
// (2026-08-16). The organizations list fills its Setup column one row at a time, and did it by assigning the
// selection and restoring it in a finally. Anything that captured the selection WHILE that loop was running
// captured a row's organization as "the previous value" and later restored it — leaving the console
// operating within an organization the operator never picked, banner and all. Measured: after a wizard run
// the console was operating within a tenant that had just been deleted.
//
// Reads that are ABOUT an organization now say so per call. The selection is reserved for the one case that
// really is a mode: an operator entering an organization to work in it.
async function apiFetch(method, path, body, plane, signal, tenantOverride, retriedAfterElevation, retriedOnControl) {
  // A caller that did not say which plane gets the right one: anything the CONTROL PLANE is authoritative for
  // — the writes it refuses on the Edge, and the reads whose answer must come from the authority — goes to the
  // control plane; everything else keeps the Edge, which is the node that enforces. An explicit plane always
  // wins, so a deliberate choice is never overridden.
  if (plane === undefined && cpAuthoritative(method, path)) plane = "control";
  const base = baseForPlane(plane); // "" => same-origin relative (front-door proxied) — a valid base
  const token = localStorage.getItem("adminToken") || "";
  const headers = { accept: "application/json" };
  const signedIn = idpSession && idpSession.auth_method === "admin_session";
  // Prefer the IdP session: send the cookie (credentials) + CSRF; only fall back to the bearer when not signed in.
  if (!signedIn && token) headers["authorization"] = "Bearer " + token;
  if (signedIn && method !== "GET" && idpSession.csrf_token) headers["x-csrf-token"] = idpSession.csrf_token;
  const actingTenant = tenantOverride || operateTenant;
  if (actingTenant) headers["x-operate-tenant"] = actingTenant;
  const opts = { method, headers, credentials: "include" };
  if (signal) opts.signal = signal;
  if (body !== undefined && body !== null && method !== "GET") {
    headers["content-type"] = "application/json";
    opts.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  const res = await fetch(base + path, opts);
  const text = await res.text();
  let parsed;
  try { parsed = JSON.parse(text); } catch (e) { parsed = text; }
  const answer = { status: res.status, ok: res.ok, body: parsed };
  if (method !== "GET" && res.ok) announceWriteToOtherTabs(actingTenant);
  // A refusal for want of a permission is an answer too: the server asks whether the organization is suspended
  // before it asks what the role may do. An auditor's banner turn is refused that way, and still has to learn here
  // that the organization is active again.
  if (res.status === 403 && parsed && parsed.code === "tenant_suspended") announceSuspendedTenant();
  else if (suspendedTenantNotified && (res.ok || res.status === 403)) withdrawSuspendedTenantNotice();
	// The operator may switch organizations while a response is in flight. An automatic retry must
	// never read that new selection and replay the earlier request in another organization.
  if (tenantOverride === undefined && operateTenant !== actingTenant) return answer;

  // ★★ THE SCREEN USED TO PRINT A curl COMMAND (2026-08-21, read while finishing a certificate rotation).
  // Some acts inside a customer's organization need time the operator has been granted, and when none was
  // running the toast said: "Grant one with POST /admin/operator-elevations (X-Operate-Tenant: …)". An API
  // call, shown on a page, as the way to proceed — the same defect the rotation control itself was built to
  // fix one layer up. So the refusal is offered here, once, for every act that can hit it: a caller that
  // forgets is a rule that will be forgotten.
  //
  // ★ ASKED, NEVER AUTOMATIC. Nothing is granted without the operator saying so and saying why: the
  // organization sees every one of these, and one taken silently on their behalf would be exactly what the
  // envelope exists to prevent.
  // The retry happens exactly once: a second refusal after time was granted is a real refusal, and asking
  // again would be a loop that keeps opening elevations the organization then has to read.
  if (res.status === 403 && parsed && parsed.elevation_required && !retriedAfterElevation) {
    const granted = await offerOperatorElevation(parsed.elevation_required, plane, actingTenant, tenantOverride === undefined);
    if (granted && (tenantOverride !== undefined || operateTenant === actingTenant)) {
      // The grant is made at one node and the act is carried out at another, which hears of the grant a moment
      // later. Asked in that moment, it refused again — for want of the time just granted — and the operator
      // was shown a refusal for an act that worked on the next press. A refusal of that one kind is asked
      // again for a few seconds; it has done nothing, so asking again is safe, and no further time is taken.
      for (let attempt = 0; ; attempt++) {
        const again = await apiFetch(method, path, body, plane, signal, actingTenant, true, retriedOnControl);
        const stillWaitingForTheGrant = again && again.status === 403 && again.body && again.body.elevation_required;
        if (!stillWaitingForTheGrant || attempt >= 5) return again;
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
  }

  // ★★★ AND A NODE THAT SAYS "ASK THE AUTHORITY" IS ASKED (2026-09-06, found by pressing "Download everything
  // for one device" on a three-region deployment: the button minted nothing and said "Preparing…" forever).
  //
  // The tables below decide the plane BEFORE the call, and they are lists. A list is complete on the day it is
  // written. This one was not even then: the routes it is generated from are the ones the Edge refuses because
  // it PULLS ITS CONFIG from an authority, and there is a second reason a node refuses — it does not hold the
  // store at all. Enrolment tokens are refused that way, and so are an organization's three PKI authorities:
  //
  //	POST /admin/enrolment-tokens              409 "this Edge does not hold this deployment's enrolment tokens"
  //	POST /admin/tenant-interception-authority 501 "…-tenant-interception-authority-store is not set"
  //
  // Both were reachable from a screen, both went to the Edge, and both failed in front of an operator who had
  // done nothing wrong. Generating a second list would have the same shape as the first: a route added on the
  // Edge one day, and a screen that breaks until somebody notices. So the refusal itself is used. A 409 or 501
  // that NAMES the control plane is a node saying the answer is not its to give, and it is given before the act
  // — nothing has happened yet, which is why asking again is safe. Once, and never from the control plane
  // itself: a second refusal there is a real one.
  if ((res.status === 409 || res.status === 501) && plane !== "control" && !retriedOnControl &&
      /control plane/i.test(String((parsed && (parsed.error || parsed.message)) || ""))) {
    return apiFetch(method, path, body, "control", signal, actingTenant, retriedAfterElevation, true);
  }
  return answer;
}

// ELEVATED_ACT_LABELS says which act needs the time, keyed by the entry of the Edge's elevated list the refusal
// names (elevation_required.act, as operator_elevated_acts.go writes it). The list's own "why" is its
// maintainers' argument, in English; it was shown as written inside the Japanese confirmation (2026-11-04,
// acceptance A, third run). A test fails if the list gains an entry this table does not name.
const ELEVATED_ACT_LABELS = {
  "POST /admin/tenant-device-authority": { en: "creating the authority this organization's devices are enrolled under", ja: "このテナントの端末を登録する CA を作る" },
  "POST /admin/tenant-transport-authority": { en: "creating the authority for the certificate devices check when they connect", ja: "端末が接続時に確かめる証明書の CA を作る" },
  "POST /admin/tenant-transport-authority/rotate": { en: "starting to move every device to a new connection authority", ja: "接続用の CA の切り替えを始める（全端末）" },
  "POST /admin/tenant-transport-authority/retire-previous": { en: "retiring the previous connection authority", ja: "前の接続用の CA を廃止する" },
  "POST /admin/tenant-transport-authority/rename": { en: "changing the name every device connects to", ja: "全端末が接続する名前を変える" },
  "POST /admin/tenant-transport-authority/retire-previous-name": { en: "ending connections to the previous name", ja: "前の名前での接続を終わらせる" },
  "POST /admin/tenant-transport-authority/abandon-rotation": { en: "calling off the switch to a new connection authority", ja: "接続用の CA の切り替えを取りやめる" },
  "POST /admin/tenant-device-authority/abandon-rotation": { en: "calling off the switch to a new enrolment authority", ja: "端末登録の CA の切り替えを取りやめる" },
  "POST /admin/tenant-transport-authority/abandon-rename": { en: "going back to the previous name", ja: "前の名前に戻す" },
  "POST /admin/tenant-device-authority/rotate": { en: "starting to move device certificates to a new enrolment authority", ja: "端末登録の CA の切り替えを始める" },
  "POST /admin/tenant-device-authority/retire-previous": { en: "refusing devices that still hold a certificate from the previous authority", ja: "前の CA の証明書を持つ端末を受け付けなくする" },
  "POST /admin/tenant-interception-authority/root-crl": { en: "publishing which interception certificates are revoked", ja: "傍受用の証明書の失効情報を公開する" },
  "POST /admin/tenant-interception-authority/revoke-delegation": { en: "permanently revoking an Edge's interception CA", ja: "DSSE Edge の傍受用の CA を失効させる（元に戻せません）" },
  "POST /admin/tenant-interception-authority/promote": { en: "making the prepared interception authority the one in use", ja: "準備した傍受用の CA を使い始める" },
  "POST /admin/tenant-interception-authority/withdraw-incoming": { en: "withdrawing the new interception root devices were asked to trust", ja: "端末に配った新しい傍受ルート証明書を取り下げる" },
  "POST /admin/tenant-interception-authority": { en: "setting the interception authority this organization uses", ja: "このテナントの傍受用の CA を設定する" },
  "POST /admin/interception-intermediate/*/revoke": { en: "revoking the certificate that signs this organization's intercepted traffic", ja: "傍受の署名に使う証明書を失効させる" },
  "POST /admin/interception-intermediate/*": { en: "replacing the certificate that signs this organization's intercepted traffic", ja: "傍受の署名に使う証明書を入れ替える" },
  "DELETE /admin/tenant-cas/*/*": { en: "no longer admitting devices under this CA", ja: "この CA の端末を受け付けなくする" },
  "DELETE /admin/tenant-cas/*": { en: "removing every CA this organization's devices are admitted under", ja: "このテナントの端末の CA をすべて外す" },
  "POST /admin/interception-roots/*": { en: "creating or replacing the interception root devices trust", ja: "端末が信頼する傍受ルート証明書を作る・入れ替える" },
  "DELETE /admin/interception-roots/*": { en: "removing this organization's own interception root", ja: "このテナントの傍受用のルート証明書を外す" },
  "POST /admin/transport-admission/revoke": { en: "taking a device off the network now", ja: "端末を今すぐネットワークから外す" },
};

// elevatedActText names the act. An entry this Console does not know (an Edge newer than the screen) is
// described in general terms rather than in the list's English argument.
function elevatedActText(need) {
  const label = need && ELEVATED_ACT_LABELS[String(need.act || "")];
  if (label) return bl(label);
  return bl({ en: "an act that changes the whole organization or cannot be undone", ja: "テナント全体に及ぶ操作、または元に戻せない操作" });
}

// elevationUntil is the time an elevation ends, as a clock time in the organization's zone.
function elevationUntil(at) {
  return (typeof window !== "undefined" && typeof window.dsseFormatTime === "function")
    ? window.dsseFormatTime(at, { year: undefined, month: undefined, day: undefined }) : new Date(at).toLocaleTimeString();
}

// offerOperatorElevation asks the operator whether to take the time this act needs, and takes it if they say
// so. Returns true when the act may now be retried.
// The organization the dialog names, as the reader knows it. The Edge's refusal carries the tenant ID; when that is
// the organization being operated in, the dialog says its name (2026-11-06: the heading showed the
// tenant ID in place of the organization's name on a three-region acceptance).
function elevationOrganizationName(need) {
  const id = (need && need.tenant_id) || "";
  if (operatingOrganizationName && (!id || id === operateTenant)) return operatingOrganizationName;
  return id || operatingOrganizationName || "";
}

async function offerOperatorElevation(need, plane, targetTenant, selectionIsImplicit) {
  const org = elevationOrganizationName(need);
  // ★★★ IT USED TO ASK FOR A REASON AND SAY "THIS ORGANIZATION SEES IT" (2026-08-22, measured — the Edge was
  // logging the field being dropped on every grant).
  //
  //	WARNING: POST /admin/operator-elevations — the request body carried a field this route does not read,
  //	and it was DROPPED: json: unknown field "reason". The call will answer as if it had been applied.
  //
  // The route is right and the screen was wrong. The design decided against a reason field deliberately, and there
  // is a test that fails if one appears: a free-text reason nobody verifies is bookkeeping that LOOKS like
  // accountability. So the operator typed a sentence, the screen promised the customer would read it, and
  // nothing kept it.
  //
  // What the organization actually sees is better and is all true: who took the time, when, over which
  // organization, and that it ended. This asks for the same deliberate act — nothing here is ever automatic —
  // and states only that.
  const ok = await uiConfirm({
    title: bl({ en: "This needs time granted inside " + org, ja: org + "の中での作業の許可が必要です" }),
    body: bl({
      en: "What it is for: " + elevatedActText(need) + ". " + org + " sees that you took it, when, and that it ended. It ends by the clock; nothing renews it.",
      ja: "対象：" + elevatedActText(need) + "。" + org + "からは、誰がいつ作業の許可を取り、いつ終わったかが見えます。時間が来ると自動で終わり、延長はされません。" }),
    confirmLabel: bl({ en: "Ask for 20 minutes", ja: "20分の許可を求める" }),
  });
  if (!ok) return false;
  if (selectionIsImplicit && operateTenant !== targetTenant) return false;
  const r = await apiFetch("POST", "/admin/operator-elevations", { minutes: 20 }, plane, undefined, targetTenant);
  if (!r.ok) {
    uiToast(bl({ en: "Not granted: ", ja: "許可されませんでした：" }) + ((r.body && r.body.error) || ("HTTP " + r.status)), "err");
    return false;
  }
  const elevation = r.body && r.body.elevation;
  if (elevation && (r.body.state === "pending_approval" || (elevation.approval_required && !elevation.approved_at))) {
    uiToast(bl({ en: "Request submitted. Wait for the organization's approval, then repeat the original operation.",
      ja: "申請を受け付けました。テナントが承認したら、元の操作をもう一度行ってください。" }), "info");
    return false;
  }
  if (!elevation || r.body.state !== "active") {
    uiToast(bl({ en: "Active access could not be confirmed. Check Operator access before trying again.",
      ja: "作業の許可が有効かどうかを確認できません。「オペレーターのアクセス」の画面で状態を確かめてください。" }), "err");
    return false;
  }
  const until = elevation.expires_at;
  uiToast(bl({
    // In the organization's clock, like every other time on screen, not the browser's.
    en: "You have time inside " + org + (until ? " until " + elevationUntil(until) : "") + ".",
    ja: org + "の中で作業できます" + (until ? "（" + elevationUntil(until) + "まで）" : "") + "。" }), "ok");
  return true;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
// NAV_SECTIONS groups the features into a small, human information architecture (plain section names; the
// per-feature order within a section is intentional). Every group id appears exactly once; any id not listed
// falls into "More" so nothing is ever hidden by accident.
const NAV_SECTIONS = [
  { t: { en: "Overview", ja: "概要" }, ids: ["overview"] },
  { t: { en: "Policies", ja: "ポリシー" }, ids: ["eastwest-rules", "egress-rules", "effective-policy", "serverinit"] },
  { t: { en: "Web & Traffic", ja: "Web・通信" }, ids: ["inspection-posture", "swg", "aiusage", "pinned-sites", "predefined-catalog", "dns"] },
  { t: { en: "Devices & Identities", ja: "端末・ユーザー" }, ids: ["enrolled", "identities", "idp", "grants", "steerexcl"] },
  { t: { en: "Network & Apps", ja: "ネットワーク・アプリ" }, ids: ["assets", "apps", "vlan", "sites", "internal-cas"] },
  { t: { en: "DLP", ja: "DLP" }, ids: ["dlp-findings", "sensitive-data", "dlp-policies"] },
  { t: { en: "Operations", ja: "運用" }, ids: ["agents", "audit"] },
  // Certificates get a section of their own, in the order an operator moves through them: is the deployment
  // set up, what is each component serving, what do endpoints trust, what do devices verify, what does the
  // fleet hold, and how does a new device get a certificate at all. Scattered across Administration and the
  // catch-all "More", these read as six unrelated pages; together they are one subject, and the questions they
  // answer only make sense in relation to each other — which one is trusted and which one signs is exactly the
  // distinction people get wrong.
  { t: { en: "Certificates & PKI", ja: "証明書・PKI" },
    ids: ["certs", "enrolment-tokens", "agent-profile"] },
  // ★ THE OPERATOR'S OWN SECTION. An operator's screens are not a subset of a customer's — super_admin holds
  // none of the customer-side write permissions — so they get their own place rather than being scattered
  // through screens built for somebody else's job.
  { t: { en: "Operator", ja: "オペレーター" }, ids: ["operator-home", "operators"] },
  { t: { en: "Administration", ja: "管理" }, ids: ["tenants", "administrators", "operator-access", "tokens", "tenant-settings", "licensing"] },
];

// The operator's information architecture. Same groups, their order, their sections — see buildNav for why a
// filtered copy of the customer's nav was the wrong shape. "operator-home" leads because it is where an
// operator lands, and it is not repeated under a section of its own name.
const OPERATOR_NAV_SECTIONS = [
  { t: { en: "Tenants", ja: "テナント" }, ids: ["operator-home", "tenants"] },
  { t: { en: "Your people", ja: "自社の担当者" }, ids: ["operators"] },
  { t: { en: "What you distribute", ja: "配布するもの" }, ids: ["agents", "certs"] },
  // ★★★ THE OPERATOR'S OWN DEVICES (2026-08-25, found by walking a freshly installed deployment). A
  // deployment that has just been installed has exactly ONE organization — the operator's — and every device
  // it enrols belongs to it. The bootstrap administrator holds admin.enrollment.write and
  // admin.steering.write, and the server would have accepted both acts; the nav simply had no way to them, so
  // the Console of a new deployment could neither approve a device nor produce the settings file it needs.
  // The devices were being enrolled with curl, which is not a product.
  //
  // Not a subset of the customer nav — this is the operator acting INSIDE THEIR OWN organization, which is the
  // ordinary case for a self-run deployment and stays correct for an MSSP whose own machines are also managed.
  // ★★★ AND THE OPERATOR'S OWN ORGANIZATION IS A REAL ORGANIZATION (2026-08-25, found while trying to author
  // one egress rule on a freshly installed deployment). The operator's navigation deliberately excludes the
  // customer screens — an MSSP operator enters an organization to change its rules, and the banner says so
  // while they are in it. That reasoning is sound and it left one case with no way through at all: a
  // deployment that has JUST been installed has exactly one organization, the operator's, and there is nothing
  // to enter. Devices enrol into it, policy is enforced for it, and the Console offered no route to any of
  // that — while the same account holds admin.policy.write and admin.applications.write and the server
  // accepts both. A default-deny deployment whose first rule cannot be written is not a deployment.
  //
  // Named for whose they are, so it never reads as somebody else's screens. An MSSP operator whose own
  // organization holds nothing sees empty screens, which is honest; the alternative was an act that could not
  // be performed and no way to find that out.
  { t: { en: "Your own organization", ja: "自社のテナント" },
    // Not "overview": the operator already lands on their own home, and two screens both called Overview is
    // the kind of duplication that makes a person doubt which one they are reading.
    // Its name and its clock first: every time on the operator's screens is read in this organization's zone, and
    // with no way to set it a new deployment read every one of them in UTC.
    //
    // ★★★ BUT THE OPERATOR'S OWN ORGANIZATION HAS NO DEVICES (2026-09-04 on the server; this list followed on
    // decided again 2026-12-11). The server refuses to enrol a device into it — a device there is signed
    // under the deployment's own interception root and per-tenant PKI never engages — so Devices, Enrolment Tokens
    // and Device configuration here ended in an English refusal, and the rule, app, site and people screens set up
    // an organization nothing could ever join. A company running DSSE for itself creates a tenant for its own
    // devices, as for a customer; the operator's home says so. What stays answers for this organization or for the
    // whole deployment: its name and clock, the deployment's networks, interception settings and DNS filtering.
    // The built-in bypass list beside the interception settings: its signed updates are applied and rolled back
    // for the whole deployment, which the server accepts only from here (2026-12-12; the screen was reachable only
    // inside a tenant, where both are refused).
    ids: ["tenant-settings", "vlan", "inspection-posture", "predefined-catalog", "dns"] },
  { t: { en: "Commercial", ja: "契約・課金" }, ids: ["licensing"] },
  { t: { en: "Record", ja: "記録" }, ids: ["audit"] },
];

// navGroupVisible hides cross-tenant surfaces (the Organizations registry) from non-super-admins; the real
// authorization remains server-side. Keeps the nav honest for a tenant-admin.
// Feature entitlements (the license gate). Default all-on until GET /admin/entitlements resolves; paid-feature
// surfaces (DLP) are hidden when the tenant is not licensed. Shared across scripts via window.
window.dsseEntitlements = window.dsseEntitlements || { dlp: true };

// The TENANT's clock, from GET /admin/session. Times are rendered and day boundaries computed in this zone —
// not the browser's.
//
// The browser's zone is the OPERATOR's location, which for an MSSP is routinely not the tenant's region. An
// engineer in Tokyo reviewing a German tenant's logs would otherwise see every timestamp shifted, and "today"
// would cover the wrong day for the customer whose incident it is. The API keeps returning UTC; this converts
// at the point of display only, so exports and comparisons stay in one zone.
window.dsseTenantTimezone = window.dsseTenantTimezone || "UTC";

// dsseFormatTime renders an instant in the tenant's zone, with the zone shown so nobody has to guess which
// clock they are reading — the whole failure mode here is a plausible-looking time that means something else.
//
// In the Console's language, not the browser's: a Japanese screen read "Thursday, 10 December 2026" from an English
// browser. Japanese reads year, month and day with their Japanese units, then 8:47 JST; English reads
// 10 Dec 2026, 08:47 GMT+9. To the minute: the screens where seconds matter — logs, audit, findings — ask for them
// with { second: "2-digit" }.
window.dsseFormatTime = function (value, options) {
  if (!value) return "—";
  const at = new Date(value);
  if (isNaN(at.getTime())) return String(value);
  const ja = (typeof lang !== "undefined" ? lang : "en") === "ja";
  const opts = Object.assign(ja ? {
    year: "numeric", month: "long", day: "numeric",
    hour: "numeric", minute: "2-digit",
    timeZone: window.dsseTenantTimezone, timeZoneName: "short",
  } : {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit",
    timeZone: window.dsseTenantTimezone, timeZoneName: "short",
  }, options || {});
  try {
    return at.toLocaleString(ja ? "ja-JP" : "en-GB", opts);
  } catch (e) {
    // An unknown zone must not blank the column: showing UTC is worse than nothing only if it pretends to be
    // local, so it is labelled.
    return at.toISOString().replace("T", " ").replace(".000Z", "") + " UTC";
  }
};

// dsseTenantDayRange returns [start, end) of a day in the TENANT's zone, as UTC instants for the API.
// Offset arithmetic would be wrong across a daylight-saving transition; letting the zone do it is why the
// tenant setting stores an IANA name rather than an offset.
window.dsseTenantDayRange = function (daysAgo) {
  const zone = window.dsseTenantTimezone || "UTC";
  const fmt = new Intl.DateTimeFormat("en-CA", {
    timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit",
  });
  const localDay = (instant) => {
    const parts = fmt.formatToParts(new Date(instant));
    const get = (type) => Number((parts.find((p) => p.type === type) || {}).value);
    return get("year") * 10000 + get("month") * 100 + get("day");
  };
  // Move calendar dates in UTC, then resolve each local midnight separately. Subtracting 24 hours from an
  // instant can skip a local date; adding 24 hours to a midnight is wrong on 23- and 25-hour DST days.
  const todayParts = fmt.formatToParts(new Date());
  const getToday = (type) => Number((todayParts.find((p) => p.type === type) || {}).value);
  const calendarDay = new Date(Date.UTC(getToday("year"), getToday("month") - 1, getToday("day") - (daysAgo || 0)));
  const midnight = (calendarDate) => {
    const y = calendarDate.getUTCFullYear(), m = calendarDate.getUTCMonth(), d = calendarDate.getUTCDate();
    const target = y * 10000 + (m + 1) * 100 + d;
    let low = Date.UTC(y, m, d) - 48 * 3600000;
    let high = Date.UTC(y, m, d) + 48 * 3600000;
    // The first instant bearing this calendar date is its local midnight, including days whose offset
    // changes at midnight. The 96-hour bracket covers every IANA offset from UTC-12 to UTC+14.
    while (low < high) {
      const mid = low + Math.floor((high - low) / 2);
      if (localDay(mid) < target) low = mid + 1;
      else high = mid;
    }
    return new Date(low);
  };
  return {
    from: midnight(calendarDay).toISOString(),
    to: midnight(new Date(Date.UTC(calendarDay.getUTCFullYear(), calendarDay.getUTCMonth(), calendarDay.getUTCDate() + 1))).toISOString(),
  };
};
const DLP_NAV_IDS = ["dlp-findings", "sensitive-data", "dlp-policies"];

// signedInAsOperator: the principal belongs to the OPERATOR's own organization. Distinct from holding
// admin.tenant.admin — a customer's administrator can be given cross-tenant powers on a single-tenant
// deployment, and an operator is defined by which organization they are in, not by what they can reach.
function signedInAsOperator() {
  return !!(idpSession && idpSession.is_operator_tenant);
}

// OPERATOR_GROUPS are the only screens an operator has any use for. Everything else in this Console is built
// for administering ONE organization, and an operator holds none of the customer-side write permissions —
// so those screens would show them a deployment full of controls that answer 403.
//
// ★★ DERIVED FROM THE SECTIONS, NOT LISTED AGAIN (2026-08-25). These were two hand-kept lists that had to
// agree, and when they disagreed the failure was silent: a section naming an id this list omitted rendered
// NOTHING — no heading, no entry, no error — so a screen added to the operator's navigation was simply absent,
// and the deployment read as though the screen had never been built. Derivation makes disagreement impossible.
const OPERATOR_GROUPS = OPERATOR_NAV_SECTIONS.reduce((all, s) => all.concat(s.ids), []);

// The permissions the server accepts for the READ each of these screens opens with (the route's adminEndpoint
// gate). A role without any of them was offered the screen and met a refusal on opening it: Analyst, Auditor and
// Approver on Operator access, Approver on Tenant settings, Analyst and Approver on Administrators.
const NAV_READ_PERMISSIONS = {
  "operator-access": ["admin.config.read", "admin.tenant.admin"], // GET /admin/operator-access
  "tenant-settings": ["admin.tenant.read"],                       // GET /admin/tenant
  "administrators": ["admin.accounts.read"],                      // GET /admin/admins
};

// navSessionMayRead: may this session read the screen? Kept when the answer is not known here: no session
// permissions (an API-token sign-in), or an operator inside a tenant, whose reach there the tenant's delegation
// decides on the server rather than the operator's own roles.
function navSessionMayRead(id) {
  const need = NAV_READ_PERMISSIONS[id];
  if (!need) return true;
  if (signedInAsOperator() && operateTenant) return true;
  const held = idpSession && Array.isArray(idpSession.permissions) ? idpSession.permissions : null;
  if (!held) return true;
  return held.includes("*") || need.some((p) => held.includes(p));
}

function navGroupVisible(id) {
  // ★ AN OPERATOR'S NAV IS NOT A CUSTOMER'S WITH TWO ITEMS ADDED. Signed in as an operator, the first build
  // of this showed the whole customer navigation — policies, DLP, devices — none of which they can change.
  // They enter an organization to do that, and the banner says so while they are in it.
  //
  // ★★ AND WHILE THEY ARE IN ONE, THEY MUST SEE IT (2026-08-16, found by pressing a button that said it would
  // open a customer's rules). This returned the operator's seven screens whether or not an organization had
  // been entered, so "entering" was a data context with no navigation behind it: five of the twelve destination
  // buttons on the setup checklist pointed at screens the nav would not show — rules, administrators, joining
  // tokens, sign-in, settings. Measured: pressing "Open rules" entered Northwind and landed on the operator
  // home, and there was NO route in the console to that organization's rules at all. The permissions were
  // never the problem — with delegation standing, the same session reads /admin/rules for that organization
  // with a 200. Only the nav was missing, so an operator whose whole job is running delegated organizations
  // could not reach most of what they run.
  if (signedInAsOperator() && !operateTenant) return OPERATOR_GROUPS.indexOf(id) >= 0 && navSessionMayRead(id);
  if (id === "operator-home" || id === "operators") return false;
  if (!navSessionMayRead(id)) return false;
  // The organization registry is a deployment-level screen. Inside a customer it is not what this console is
  // about, and the way back out is the banner's "Exit tenant" — not a menu entry that quietly changes subject.
  if (id === "tenants") return answeringForTheDeployment();
  // Paid-feature gate: hide the DLP surfaces when the tenant is not licensed for DLP.
  if (!window.dsseEntitlements.dlp && DLP_NAV_IDS.indexOf(id) >= 0) return false;
  return true;
}

// A console missing most of its views is not a console with a broken page — it is a session that lapsed
// while the shell stayed up. Say it once, at the top, instead of letting the operator discover it screen by
// screen (and conclude the product regressed).
function warnIfViewsMissing() {
  const missing = Object.values(CUSTOM_VIEWS).filter((fn) => typeof window[fn] !== "function");
  const existing = document.getElementById("views-missing-banner");
  if (existing) existing.remove();
  // ★★ IT USED TO STAY SILENT FOR ONE OR TWO (2026-08-13). The threshold was three, on the reasoning that a
  // couple of missing views means a stale cache rather than a broken session — but the failure an operator
  // actually hit was ONE screen disappearing, and it disappeared for eight days precisely because nothing said
  // anything. One is the number. A banner that waits for a third is the same silence with a counter.
  if (missing.length === 0) return;
  const banner = el("div", { id: "views-missing-banner", class: "ui-state ui-state-error",
    style: "margin:12px 16px" }, [
    el("span", { text: bl({
      // Two causes, and the count tells them apart: a handful means the session or the cache, ONE means that
      // screen's script did not load or was removed. Saying only the first sent an operator to sign in again
      // about a page that no longer existed.
      en: missing.length + " of " + Object.keys(CUSTOM_VIEWS).length + " screens did not load" +
          (missing.length === 1 ? " (" + missing[0] + "). Reload; if it persists, that screen is missing from this build."
                                : " — your session has probably expired. Reload and sign in again."),
      ja: Object.keys(CUSTOM_VIEWS).length + "画面のうち" + missing.length + "画面を読み込めませんでした" +
          (missing.length === 1 ? "（" + missing[0] + "）。再読み込みしても直らない場合、その画面はこのビルドに含まれていません。"
                                : "。セッションが切れたのかもしれません。再読み込みして、サインインし直してください。"),
    }) }),
    el("div", { class: "ui-state-actions" },
      el("button", { class: "ui-btn", text: bl({ en: "Reload", ja: "再読み込み" }),
        onClick: () => location.reload() })),
  ]);
  // The layout is a horizontal flex row (navigation + content). Inserting the
  // warning between those two children squeezes the real page into a narrow
  // third column exactly when an asset failed to load. Keep it above the row.
  const layout = document.getElementById("console-layout");
  if (layout && layout.parentNode) layout.parentNode.insertBefore(banner, layout);
}

// A deployment restored from a backup is the deployment as it stood when the backup was taken: what was changed
// after that is gone and has to be made again. The control plane says when (GET /admin/deployment-restore); the
// Console says it at the top of every page, for thirty days after the restore or until it is closed here.
const RESTORE_NOTICE_DAYS = 30;
function deploymentRestoreNotice(restores, now, dismissed) {
  let latest = null;
  for (const r of (restores || [])) {
    if (!r || !r.completed_at || !r.backup_taken_at) continue;
    if (!latest || Date.parse(r.completed_at) > Date.parse(latest.completed_at)) latest = r;
  }
  if (!latest) return null;
  if (now - Date.parse(latest.completed_at) > RESTORE_NOTICE_DAYS * 86400000) return null;
  if (dismissed && dismissed.includes(latest.restore_id)) return null;
  return { id: latest.restore_id, takenAt: latest.backup_taken_at };
}
// The devices enrolled after the backup: refused at the door with a certificate issued after it was taken. A
// certificate is dated a few minutes before it is issued, so the comparison allows for that.
function devicesEnrolledAfterTheBackup(devices, takenAt) {
  const from = Date.parse(takenAt) - 10 * 60000;
  return (devices || []).filter((d) => d && d.identity && Date.parse(d.issued_at) >= from).map((d) => d.identity).sort();
}
const RESTORE_NOTICE_KEY = "dsseRestoreNoticesClosed";
async function showDeploymentRestoreNotice() {
  const existing = document.getElementById("restore-notice");
  if (existing) existing.remove();
  let restores = [];
  try {
    const res = await apiFetch("GET", "/admin/deployment-restore");
    if (res && res.ok && res.body && Array.isArray(res.body.restores)) restores = res.body.restores;
  } catch (e) { return; }
  let dismissed = [];
  try { dismissed = JSON.parse(localStorage.getItem(RESTORE_NOTICE_KEY) || "[]"); } catch (e) { dismissed = []; }
  const notice = deploymentRestoreNotice(restores, Date.now(), dismissed);
  if (!notice) return;
  let when = notice.takenAt;
  try { when = window.dsseFormatTime(notice.takenAt); } catch (e) { /* the raw time is still the answer */ }
  const banner = el("div", { id: "restore-notice", class: "ui-state ui-state-warn", style: "margin:12px 16px" }, [
    el("span", { text: bl({
      en: "This deployment was restored to how it stood at " + when + ". Make again any change made after that.",
      ja: "この配備は、" + when + "の時点に戻されました。それより後に行った変更は、もう一度行ってください。",
    }) }),
    el("div", { class: "ui-state-actions" },
      el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => {
        try { localStorage.setItem(RESTORE_NOTICE_KEY, JSON.stringify(dismissed.concat([notice.id]))); } catch (e) { /* storage unavailable */ }
        banner.remove();
      } })),
  ]);
  const layout = document.getElementById("console-layout");
  if (layout && layout.parentNode) layout.parentNode.insertBefore(banner, layout);
  try {
    const res = await apiFetch("GET", "/admin/refused-devices");
    const names = devicesEnrolledAfterTheBackup(res && res.ok && res.body ? res.body.devices : [], notice.takenAt);
    if (names.length) banner.insertBefore(el("div", { text: bl({
      en: names.length + " device(s) enrolled after that are refused: " + names.join(", ") + ". Install them again.",
      ja: "それより後に登録した端末" + names.length + "台が、接続を断られています：" + names.join("、") + "。これらの端末には、エージェントを入れ直してください。",
    }) }), banner.lastChild);
  } catch (e) { /* the notice itself stands */ }
}

function buildNav() {
  const nav = document.getElementById("nav");
  nav.innerHTML = "";
  const placed = new Set();
  const addButton = (g) => {
    const btn = document.createElement("button");
    btn.textContent = bl(g.t);
    btn.dataset.group = g.id;
    btn.onclick = () => renderGroup(g.id);
    nav.appendChild(btn);
    placed.add(g.id);
  };
  // ★ AN OPERATOR'S NAV IS NOT THE CUSTOMER'S NAV WITH ROWS REMOVED (2026-08-17). Seven of the customer's
  // groups survive the operator filter, and they were left sitting in the customer's order, scattered across
  // four of the customer's sections — so the operator's LANDING screen ("Operator") appeared third, inside a
  // section also called "Operator", and the organization registry — the thing an operator actually works on —
  // was last, under "Administration". A menu whose section and only item share a name is a menu nobody
  // designed; this is the operator's own order, in the order they work: who they run, then who runs it, then
  // what they hand out, then what everyone is trusting, then the money, then the record.
  const sections = (signedInAsOperator() && !operateTenant) ? OPERATOR_NAV_SECTIONS : NAV_SECTIONS;
  sections.forEach((sec) => {
    const groups = sec.ids.map((id) => GROUPS.find((g) => g.id === id)).filter(Boolean).filter((g) => navGroupVisible(g.id));
    if (!groups.length) return;
    const h = document.createElement("div");
    h.className = "nav-section";
    h.textContent = bl(sec.t);
    nav.appendChild(h);
    groups.forEach(addButton);
  });
  const leftover = GROUPS.filter((g) => !placed.has(g.id) && navGroupVisible(g.id));
  if (leftover.length) {
    const h = document.createElement("div");
    h.className = "nav-section";
    h.textContent = bl({ en: "More", ja: "その他" });
    nav.appendChild(h);
    leftover.forEach(addButton);
  }
}

function pathParams(p) { return (p.match(/\{([^}]+)\}/g) || []).map((x) => x.slice(1, -1)); }

// Every curated view and the function that draws it. Kept as DATA so a missing one can be detected
// rather than silently skipped: each of these used to be guarded by `typeof X === "function"`, which turns
// a script that failed to load into the generic endpoint cards — the console quietly becomes the API
// explorer it replaced, and looks like a product that regressed by a month. Session expiry does exactly
// that, because every view script 302s to the login page.
const CUSTOM_VIEWS = {
  overview: "renderOverviewView",
  agentReleases: "renderAgentReleasesView",
  swg: "renderTenantRestrictionView",
  assets: "renderAssetsView",
  eastwest: "renderEastWestView",
  egress: "renderEgressView",
  effective: "renderEffectivePolicyView",
  dlpfindings: "renderDLPFindingsView",
  sensitivedata: "renderSensitiveDataView",
  dlppolicies: "renderDLPPoliciesView",
  posture: "renderInspectionPostureView",
  idp: "renderIdPConnectionsView",
  grants: "renderGrantsView",
  catalog: "renderPredefinedCatalogView",
  devices: "renderDevicesView",
  applications: "renderApplicationsView",
  sites: "renderSitesView",
  steerexcl: "renderSteerExclusionsView",
  dnsfilter: "renderDnsView",
  organizations: "renderOrganizationsView",
  operators: "renderOperatorsView",
  operatorhome: "renderOperatorHomeView",
  operatorAccess: "renderOperatorAccessView",
  administrators: "renderAdministratorsView",
  apitokens: "renderApiTokensView",
  licensing: "renderLicensingView",
  certs: "renderCertsView",
  internalcas: "renderInternalCAsView",
  networkzones: "renderNetworkZonesView",
  incoming: "renderIncomingView",
  people: "renderPeopleView",
  aiserviceusage: "renderAiServiceUsageView",
  logsaudit: "renderLogsAuditView",
  pinned: "renderPinnedSitesView",
  tenantSettings: "renderTenantSettingsView",
  enrolmentTokens: "renderEnrolmentTokensView",
  agentProfile: "renderAgentProfileView",
};

// Whether another tab wrote something this screen may be showing, and whether anything has been typed into this
// screen since it was drawn. See catchUpWithOtherTabs.
let otherTabWrotePending = false;
let editedSinceDrawn = false;

// renderGroup draws a screen, then gives its title the "?" that opens its help page (help_links.js).
function renderGroup(groupId) {
  renderGroupView(groupId);
  const group = GROUPS.find((g) => g.id === groupId) || GROUPS[0];
  if (typeof attachHelpLink === "function") attachHelpLink(document.getElementById("content"), group.id);
}

function renderGroupView(groupId) {
  editedSinceDrawn = false;
  document.getElementById("other-tab-change")?.remove();
  const group = GROUPS.find((g) => g.id === groupId) || GROUPS[0];
  document.querySelectorAll(".nav button").forEach((b) => b.classList.toggle("active", b.dataset.group === group.id));
  const content = document.getElementById("content");
  content.innerHTML = "";

  // A curated view whose script did not load must SAY SO. Falling through to the generic endpoint cards
  // renders a plausible, wrong product — the API explorer this console replaced — and an operator reads
  // that as a regression, not as a failure. The common cause is an expired session: every view script
  // 302s to the login page, so all 33 of them vanish at once and the whole console appears to roll back.
  if (group.custom && CUSTOM_VIEWS[group.custom] && typeof window[CUSTOM_VIEWS[group.custom]] !== "function") {
    uiState(content, "error", bl({
      en: "This screen could not be loaded. Your session may have expired — reload, and sign in again if asked.",
      ja: "この画面を読み込めませんでした。セッションが切れたのかもしれません。再読み込みして、求められたらサインインし直してください。",
    }), { label: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => location.reload() });
    return;
  }

  // Custom (curated) views render their own surface instead of the generic endpoint cards.
  if (group.custom === "overview" && typeof renderOverviewView === "function") {
    renderOverviewView(content);
    return;
  }
  if (group.custom === "swg" && typeof renderTenantRestrictionView === "function") {
    renderTenantRestrictionView(content);
    return;
  }
  if (group.custom === "assets" && typeof renderAssetsView === "function") {
    renderAssetsView(content);
    return;
  }
  if (group.custom === "eastwest" && typeof renderEastWestView === "function") {
    renderEastWestView(content);
    return;
  }
  if (group.custom === "egress" && typeof renderEgressView === "function") {
    renderEgressView(content);
    return;
  }
  if (group.custom === "effective" && typeof renderEffectivePolicyView === "function") {
    renderEffectivePolicyView(content);
    return;
  }
  if (group.custom === "dlpfindings" && typeof renderDLPFindingsView === "function") {
    renderDLPFindingsView(content); return;
  }
  if (group.custom === "sensitivedata" && typeof renderSensitiveDataView === "function") {
    renderSensitiveDataView(content); return;
  }
  if (group.custom === "dlppolicies" && typeof renderDLPPoliciesView === "function") {
    renderDLPPoliciesView(content); return;
  }
  if (group.custom === "posture" && typeof renderInspectionPostureView === "function") {
    renderInspectionPostureView(content);
    return;
  }
  if (group.custom === "idp" && typeof renderIdPConnectionsView === "function") {
    renderIdPConnectionsView(content);
    return;
  }
  if (group.custom === "grants" && typeof renderGrantsView === "function") {
    renderGrantsView(content);
    return;
  }
  if (group.custom === "catalog" && typeof renderPredefinedCatalogView === "function") {
    renderPredefinedCatalogView(content);
    return;
  }
  if (group.custom === "devices" && typeof renderDevicesView === "function") {
    renderDevicesView(content);
    return;
  }
  if (group.custom === "applications" && typeof renderApplicationsView === "function") {
    renderApplicationsView(content);
    return;
  }
  if (group.custom === "sites" && typeof renderSitesView === "function") {
    renderSitesView(content);
    return;
  }
  if (group.custom === "steerexcl" && typeof renderSteerExclusionsView === "function") {
    renderSteerExclusionsView(content);
    return;
  }
  if (group.custom === "dnsfilter" && typeof renderDnsView === "function") {
    renderDnsView(content);
    return;
  }
  if (group.custom === "organizations" && typeof renderOrganizationsView === "function") {
    renderOrganizationsView(content);
    return;
  }
  if (group.custom === "operatorhome" && typeof renderOperatorHomeView === "function") {
    renderOperatorHomeView(content);
    return;
  }
  if (group.custom === "operatorAccess" && typeof renderOperatorAccessView === "function") {
    renderOperatorAccessView(content);
    return;
  }
  if (group.custom === "operators" && typeof renderOperatorsView === "function") {
    renderOperatorsView(content);
    return;
  }
  if (group.custom === "administrators" && typeof renderAdministratorsView === "function") {
    renderAdministratorsView(content);
    return;
  }
  if (group.custom === "apitokens" && typeof renderApiTokensView === "function") {
    renderApiTokensView(content);
    return;
  }
  if (group.custom === "tenantSettings" && typeof renderTenantSettingsView === "function") { renderTenantSettingsView(content); return; }
  if (group.custom === "licensing" && typeof renderLicensingView === "function") { renderLicensingView(content); return; }
  if (group.custom === "agentReleases" && typeof renderAgentReleasesView === "function") { renderAgentReleasesView(content); return; }
  if (group.custom === "enrolmentTokens" && typeof renderEnrolmentTokensView === "function") { renderEnrolmentTokensView(content); return; }
  if (group.custom === "agentProfile" && typeof renderAgentProfileView === "function") { renderAgentProfileView(content); return; }
  if (group.custom === "certs" && typeof renderCertsView === "function") { renderCertsView(content); return; }
  if (group.custom === "internalcas" && typeof renderInternalCAsView === "function") { renderInternalCAsView(content); return; }
  if (group.custom === "networkzones" && typeof renderNetworkZonesView === "function") { renderNetworkZonesView(content); return; }
  if (group.custom === "incoming" && typeof renderIncomingView === "function") { renderIncomingView(content); return; }
  if (group.custom === "people" && typeof renderPeopleView === "function") { renderPeopleView(content); return; }
  if (group.custom === "aiserviceusage" && typeof renderAiServiceUsageView === "function") { renderAiServiceUsageView(content); return; }
  if (group.custom === "logsaudit" && typeof renderLogsAuditView === "function") { renderLogsAuditView(content); return; }
  if (group.custom === "pinned" && typeof renderPinnedSitesView === "function") {
    renderPinnedSitesView(content);
    return;
  }
  const h = document.createElement("h2"); h.className = "group-title"; h.textContent = bl(group.t); content.appendChild(h);
  const d = document.createElement("p"); d.className = "group-desc"; d.textContent = bl(group.d); content.appendChild(d);
  const plane = group.plane || "edge";
  group.eps.forEach((ep) => content.appendChild(renderCard(ep, plane)));
}

function renderCard(ep, plane) {
  const card = document.createElement("div"); card.className = "card";
  const head = document.createElement("div"); head.className = "card-head";
  const m = document.createElement("span"); m.className = "method " + ep.m; m.textContent = ep.m;
  const label = document.createElement("span"); label.className = "card-label"; label.textContent = bl(ep.l);
  const path = document.createElement("span"); path.className = "path"; path.textContent = ep.p;
  const planeTag = document.createElement("span"); planeTag.className = "plane-tag"; planeTag.textContent = plane === "control" ? "control plane" : "edge";
  head.appendChild(m); head.appendChild(label); head.appendChild(path); head.appendChild(planeTag);
  card.appendChild(head);

  const params = pathParams(ep.p);
  const inputs = {};
  if (params.length) {
    const pdiv = document.createElement("div"); pdiv.className = "params";
    params.forEach((pn) => {
      const inp = document.createElement("input"); inp.placeholder = pn; inp.dataset.param = pn; inputs[pn] = inp;
      if (ep.ex && ep.ex[pn] != null) inp.value = ep.ex[pn]; // pre-fill a valid example so the card works on click
      pdiv.appendChild(inp);
    });
    card.appendChild(pdiv);
  }

  let bodyEl = null;
  const isWrite = ep.m !== "GET";
  if (isWrite && ep.body !== undefined) {
    bodyEl = document.createElement("textarea"); bodyEl.className = "body";
    bodyEl.value = JSON.stringify(ep.body, null, 2);
    card.appendChild(bodyEl);
  }

  const resp = document.createElement("pre"); resp.className = "resp"; resp.style.display = "none";
  const btn = document.createElement("button");
  btn.className = "run" + (ep.m === "DELETE" ? " delete" : isWrite ? " write" : "");
  btn.textContent = isWrite ? t("submit") : t("run");
  btn.onclick = async () => {
    let p = ep.p;
    for (const pn of params) {
      const v = (inputs[pn].value || "").trim();
      p = p.replace("{" + pn + "}", encodeURIComponent(v));
    }
    let body;
    if (bodyEl) {
      try { body = JSON.parse(bodyEl.value); } catch (e) { showResp(resp, { status: 0, ok: false, body: "Invalid JSON: " + e.message }); return; }
    }
    resp.style.display = "block"; resp.textContent = "…";
    try {
      const r = await apiFetch(ep.m, p, body, plane);
      showResp(resp, r);
    } catch (e) {
      showResp(resp, { status: 0, ok: false, body: t("requestFailed") + ": " + e.message });
    }
  };
  card.appendChild(btn);
  card.appendChild(resp);
  return card;
}

function showResp(el, r) {
  el.style.display = "block";
  const cls = r.ok ? "s-ok" : "s-err";
  const bodyText = typeof r.body === "string" ? r.body : JSON.stringify(r.body, null, 2);
  el.innerHTML = '<span class="' + cls + '">HTTP ' + r.status + "</span>\n" + escapeHtml(bodyText);
}
// escapeHtml is ATTRIBUTE-SAFE: it escapes quotes (" and ') as well as & < >, so a value interpolated into a
// double- or single-quoted HTML attribute (e.g. title="${escapeHtml(untrusted)}") cannot break out of the
// attribute and inject markup (review #30). Safe for text content too — a quote renders as &quot;/&#39;.
// Coerces to string so a null/undefined value is escaped as text instead of throwing.
function escapeHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------------------------------------------------------------------------
// Boot — auth gate
//
// The admin console is built ONLY after GET /admin/session confirms an authenticated admin session.
// With no session (or no Edge configured) we redirect to the login page (index.html) before any admin
// surface — nav, the endpoint catalog, anything — is rendered. login.js owns sign-in/SSO/activation.
// ---------------------------------------------------------------------------
async function init() {
  // Same-origin front door: drop any stale absolute Edge URL / token so all calls stay same-origin.
  ["edgeUrl", "controlUrl", "adminToken"].forEach((k) => localStorage.removeItem(k));
  document.getElementById("lang-en").onclick = () => setLang("en");
  document.getElementById("lang-ja").onclick = () => setLang("ja");
  document.getElementById("signout-btn").onclick = async () => {
    try { await apiFetch("POST", "/admin/logout", {}, "edge"); } catch (e) { /* ignore */ }
    idpSession = null;
    window.location.replace("index.html");
  };

  // "Checking your session…" too, in the reader's language from the first frame.
  applyStaticI18n();
  const signedIn = await ensureSignedIn();
  if (!signedIn) { window.location.replace("index.html"); return; }

  const gate = document.getElementById("gate-status");
  if (gate) gate.style.display = "none";
  applyStaticI18n();
  document.getElementById("console-layout").style.display = "";
  renderWhoami();
  // Resolve feature entitlements (the license gate) before the nav is built, so unlicensed paid-feature surfaces
  // (DLP) are hidden from the start.
  try { const r = await apiFetch("GET", "/admin/entitlements"); if (r && r.ok && r.body && r.body.features) window.dsseEntitlements = r.body.features; } catch (e) { /* default all-on */ }
  await adoptOperatedOrganizationClock();
  applyI18n();
  refreshModeBanner();
  showDeploymentRestoreNotice();
  // Keep the posture banner current even if the mode is changed elsewhere (another operator / the API).
  if (!modeBannerTimer) modeBannerTimer = setInterval(refreshModeBanner, 15000);
}

// ★ THE CLOCK OF THE ORGANIZATION BEING OPERATED IN (2026-11-07, three-region acceptance rerun). The session
// carries the signed-in administrator's own organization's zone, so an operator working inside a customer read
// that customer's logs in the operator's zone — UTC, for an organization set to Asia/Tokyo. Entering an
// organization reloads the page, so reading its zone here, before anything is drawn, covers every screen. An
// organization with no zone set reads UTC, as the administrator's own does: never somebody else's clock.
async function adoptOperatedOrganizationClock() {
  if (!operateTenant) return;
  try {
    const r = await apiFetch("GET", "/admin/tenant");
    if (!r || !r.ok || !r.body) return;
    const zone = typeof r.body.timezone === "string" ? r.body.timezone.trim() : "";
    window.dsseTenantTimezone = zone || "UTC";
  } catch (e) { /* keep the session's zone; every time shown still names the zone it is in */ }
}

// ensureSignedIn reads GET /admin/session and captures the operator identity when an admin-session cookie
// is present (so calls use cookie + CSRF). Returns true only for a definitive authenticated session.
async function ensureSignedIn() {
  try {
    const res = await fetch("/admin/session", { headers: { accept: "application/json" }, credentials: "include" });
    if (!res.ok) { idpSession = null; return false; }
    const s = await res.json();
    idpSession = (s && s.auth_method === "admin_session") ? s : null;
    // Adopt the tenant's clock for every surface. Absent means UTC, never the browser's zone — silently using
    // the operator's own location is how a report ends up covering the wrong day for the customer.
    if (s && typeof s.timezone === "string" && s.timezone.trim()) window.dsseTenantTimezone = s.timezone.trim();
  } catch (e) { idpSession = null; }
  return !!idpSession;
}

function renderWhoami() {
  const row = document.getElementById("whoami-row");
  const who = document.getElementById("whoami");
  const out = document.getElementById("signout-btn");
  if (idpSession) {
    // ★★★ THE HEADER NAMED THE PERSON BY THEIR ROW ID (2026-09-05, read off a live deployment):
    //
    //   Operating as adm_d6204f27a07f048c7942adbbb6b9bef2 (admin, super_admin)
    //
    // The name was in the same response the whole time — GET /admin/session resolves principal_label
    // precisely so a record of who did something can hold more than an id — and this line used the id and
    // printed the role slugs beside it. Both are plumbing: the reader signs in as an address, and
    // "super_admin" is a permission name, not a word anyone says.
    //
    // Which organization this is and that it is being operated across the boundary are already on screen, in
    // the tenant chip and the banner under it, in sentences. So the header carries the name, and the id and
    // roles stay reachable on hover for the moment somebody needs to quote them.
    const id = idpSession.principal_id || "";
    const roles = (idpSession.roles || []).map((r) => (typeof roleLabelBL === "function" ? roleLabelBL(r) : r));
    who.textContent = (idpSession.principal_label || "").trim() || id;
    who.title = [id, roles.join(", ")].filter(Boolean).join(" · ");
    row.style.display = ""; out.style.display = "";
    renderTenantIndicator();
  } else {
    row.style.display = "none"; out.style.display = "none";
    const ti = document.getElementById("tenant-indicator"); if (ti) ti.style.display = "none";
  }
}

// hasCrossTenantAdmin: does the signed-in operator manage the tenant registry / operate across tenants?
// Heuristic from session roles; the authoritative gate is server-side (admin.tenant.admin). super_admin is the
// operator role and owner is "*" (both include cross-tenant); a customer tenant_admin has neither.
function hasCrossTenantAdmin() {
  const roles = (idpSession && idpSession.roles) || [];
  return roles.includes("super_admin") || roles.includes("owner");
}

// answeringForTheDeployment: is THIS screen about the whole deployment, or about one organization?
//
// ★★ THE PREDICATE THAT WAS WRONG IN SIX PLACES IN ONE NIGHT (2026-08-17). Holding cross-tenant permission and
// currently looking at the deployment are different questions, and screen after screen asked the first while
// meaning the second. The results, each measured: the nav kept the operator's menu inside a customer; the
// enforcement banner offered to change the OPERATOR tenant's mode from a customer's screen; entering a
// customer landed on the operator's own page inside them; the Overview listed every organization on the
// deployment, with their plans and configuration versions, while rendered inside one of them; and two more
// panels labelled a customer's screen with deployment-wide counts.
//
// Entering an organization is a MODE. It decides what is written AND what is shown. This is that rule, once,
// with a name — the server-side counterpart is adminAnswerScope (docs/who_is_this_answer_about.ja.md).
//
// ★★ AND THE FIRST HALF WAS STILL A ROLE (2026-08-21, found on a customer's own Certificates screen). It asked
// hasCrossTenantAdmin() — super_admin or owner — which a CUSTOMER organization grants inside itself. So a
// customer whose administrator holds super_admin was treated as answering for the whole deployment, and every
// screen that asks this hid the organization-level half from the organization it belongs to. Measured: the
// certificate-replacement card, whose own title is "The certificate this tenant's devices trust", was invisible
// to that tenant.
//
// Belonging to the operator organization is the question, and the session already answers it: is_operator_tenant
// is stamped by the server from -operator-tenant-id. Same correction as the server-side gates in
// operator_is_an_organization_not_a_role.go — a super_admin of a customer is a super_admin OF THAT CUSTOMER.
function answeringForTheDeployment() {
  return signedInAsOperator() && !operateTenant;
}

// renderTenantIndicator shows the current organization (tenant) in the header so the tenant in context is
// always visible (Phase 0 of the multi-tenant console; the super-admin tenant switcher comes later).
async function renderTenantIndicator() {
  const elx = document.getElementById("tenant-indicator");
  if (!idpSession) { if (elx) elx.style.display = "none"; renderOperatingBanner(null); return; }
  try {
    const r = await apiFetch("GET", "/admin/tenant");
    const name = organizationNameForScreen(r.ok ? r.body : null);
    if (elx) {
      if (name) {
        elx.textContent = name;
        elx.title = bl({ en: "Current tenant: ", ja: "現在のテナント：" }) + ((r.body && r.body.tenant_id) || operateTenant || "");
        elx.classList.toggle("operating", !!operateTenant);
        elx.style.display = "";
      } else { elx.style.display = "none"; }
    }
    // ★ THE NAME THE READER KNOWS, KEPT FOR EVERY OTHER SCREEN (2026-08-21). The elevation offer below used
    // to say "tenant_northwind" — an internal id, in a sentence asking a person to make a decision.
    if (name) operatingOrganizationName = name;
    renderOperatingBanner(name);
  } catch (e) { if (elx) elx.style.display = "none"; renderOperatingBanner(organizationNameForScreen(null)); }
}

// organizationNameForScreen is the name a person reads for the organization a screen is about — never its internal
// id. The server answers display_name = the id for an organization that was never given a name, which is how the
// header of a new deployment read "tenant_default". The operator's own organization is then "Your organization";
// any other unnamed one is "Unnamed tenant", and the id stays reachable on hover.
function organizationNameForScreen(body) {
  const id = String((body && body.tenant_id) || operateTenant || "").trim();
  const named = String((body && body.display_name) || "").trim();
  if (named && named !== id) return named;
  if (!operateTenant && typeof signedInAsOperator === "function" && signedInAsOperator()) return bl({ en: "Your organization", ja: "自社" });
  return bl({ en: "Unnamed tenant", ja: "名前のないテナント" });
}

// enterTenant / exitTenant: a cross-tenant operator switches the operating tenant. We hard-reload so every
// view's in-memory state and caches are cleared (no cross-tenant data bleed); the persisted operateTenant is
// re-applied on boot.
// enterTenantAndOpen enters an organization AND lands on the screen the caller meant, across the reload that
// entering requires. The destination is stashed rather than passed, because entering reloads the page — and a
// caller that navigated first and entered second would leave the console showing one organization's data
// while operating in another, which is exactly the defect this exists to fix.
function enterTenantAndOpen(tenantId, groupId) {
  try { if (tenantStore) tenantStore.setItem("openGroupAfterEnter", String(groupId || "")); } catch (e) {}
  enterTenant(tenantId);
}

// consumeGroupAfterEnter returns (once) the screen stashed by enterTenantAndOpen.
function consumeGroupAfterEnter() {
  try {
    if (!tenantStore) return "";
    const g = tenantStore.getItem("openGroupAfterEnter");
    tenantStore.removeItem("openGroupAfterEnter");
    return g && GROUPS.some((x) => x.id === g) && navGroupVisible(g) ? g : "";
  } catch (e) { return ""; }
}

function enterTenant(tenantId) {
  if (!tenantId) return;
  try { if (tenantStore) tenantStore.setItem("operateTenant", tenantId); } catch (e) {}
  location.reload();
}
function exitTenant() {
  try { if (tenantStore) tenantStore.removeItem("operateTenant"); } catch (e) {}
  location.reload();
}

// freshRender guards a host element against a stale answer overwriting a fresher one. Call it BEFORE the
// fetch; call the function it returns AFTER, and return early if it says false.
//
//   const current = freshRender(host);
//   const r = await apiFetch(...);
//   if (!current()) return;          // a newer render of this host has started — this answer is out of date
//   host.innerHTML = ""; ...
//
// ★ WHY (2026-08-16, measured, not theorised). Every screen in this console renders by starting an async read
// and then replacing its host's contents when the read RESOLVES. Two overlapping renders therefore land in
// completion order, not request order, and the SLOWER one wins whichever was asked for last. Measured on the
// organization checklist: with the first request answering slowly and stale and the second answering at once
// with the truth, the screen settled on the stale one — an organization with 11 of 13 items done displayed as
// "0/13 — not working". An operator pressing Reload, or a screen re-reading itself after a change, is exactly
// how two renders overlap.
//
// The counter lives on the element so it is per host: two screens rendering at once do not cancel each other.
function freshRender(host) {
  if (!host) return () => true;
  const seq = (host.__renderSeq = (host.__renderSeq || 0) + 1);
  return () => host.__renderSeq === seq;
}

// renderOperatingBanner shows a prominent, persistent banner while operating within another tenant, with an
// explicit "Exit tenant" affordance. name is the operate-target display name (falls back to the id).
function renderOperatingBanner(name) {
  const b = document.getElementById("operating-banner");
  if (!b) return;
  if (!operateTenant) { b.style.display = "none"; b.innerHTML = ""; return; }
  b.innerHTML = "";
  b.appendChild(el("span", { class: "operating-dot" }));
  b.appendChild(el("span", { html: bl({ en: "Operating within <b>" + escapeHtml(String(name || organizationNameForScreen(null))) + "</b> as operator — every change is audited.", ja: "<b>" + escapeHtml(String(name || organizationNameForScreen(null))) + "</b> をオペレーターとして操作しています。変更はすべて記録されます。" }) }));
  b.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Exit tenant", ja: "テナントを出る" }), onClick: exitTenant }));
  b.style.display = "";
  renderDelegationState(b);
}

// ★★ ENTERING AN ORGANIZATION THAT HAS NOT DELEGATED LOOKS EXACTLY LIKE ENTERING ONE THAT HAS (2026-08-17,
// measured). The standing delegation is the customer's to give, and without it every admin read inside that
// organization is refused. Measured as the operator inside a customer that had not delegated: /admin/state,
// /admin/enrolled-devices, /admin/rules, /admin/east-west, /admin/license, /admin/agent-updates and
// /admin/connectors ALL answered 403 — and the Overview drew "0 devices, 0 connectors, 0 policies, 0%
// posture" from those refusals. An operator would have read that as a customer with nothing deployed. It is
// the oldest defect in this codebase wearing new clothes: a value that means "nothing" and a value that means
// "you may not know" rendered as the same character.
//
// One authoritative question rather than sniffing the refusals: GET /admin/operator-access answers 200 with
// `managed` for any organization, including one that has refused everything else.
async function renderDelegationState(bar) {
  if (!signedInAsOperator() || !operateTenant) return;
  const asked = operateTenant;
  let managed = null;
  try {
    const r = await apiFetch("GET", "/admin/operator-access", undefined, "control");
    if (r.ok && r.body && typeof r.body.managed === "boolean") managed = r.body.managed;
  } catch (e) { return; } // unreadable: say nothing rather than claim a state
  if (managed !== false || asked !== operateTenant || !bar.isConnected) return;
  bar.classList.add("operating-undelegated");
  bar.appendChild(el("span", { class: "ui-badge ui-badge-warn", style: "margin-left:10px",
    text: bl({ en: "not delegated — figures on these screens are missing, not zero",
               ja: "運用を任されていないため、数字を読み込めません。0と表示されていても、実際の数ではありません。" }) }));
}

// ---------------------------------------------------------------------------
// East-West posture banner (always visible on every page)
// ---------------------------------------------------------------------------
// Observe is an EAST-WEST concept. By default East-West is in OBSERVE (all internal/lateral traffic is
// allowed and recorded, NOT enforced); the banner is loud (amber) with a single button to disable observe
// and begin per-hop enforcement (default-deny). While enforcing it is calm (green). Egress has no observe —
// it is allowed + inspected by policy — so this banner is scoped to East-West. It reflects the same state
// the East-West rules view governs (GET/POST /admin/east-west, east_west_enabled).
let modeBannerTimer = null;

// The Connector-access posture is the East-West learning-lifecycle ramp: OBSERVE (watch + record, allow all) →
// PARTIAL (rules enforce, but a flow no rule matches is still allowed — safe adoption) → FULL (rules enforce and
// unmatched is denied — the terminal default-deny). The banner shows the current stage and offers the adjacent
// steps; the FULL step is gated on convergence (uncovered observed flows → 0).
// ★★ THE TAB CAN BE SHOWING ONE ADMINISTRATOR WHILE ACTING AS ANOTHER (2026-08-17, observed by accident).
//
// The header is rendered once, at boot, from the session read then. The session lives in a COOKIE, which every
// tab and window of the browser shares — so signing in anywhere replaces it everywhere, and a tab left open
// keeps displaying the name, the roles and the ORGANIZATION BADGE of whoever it booted as. What it displayed
// during that night: "Northwind Traders", a Northwind administrator's id, `admin`. What it was actually
// acting as: a reference-lab account holding super_admin. Every write that tab made would have landed in the
// other organization, under the other principal, with the header quietly disagreeing.
//
// This is checked on the banner's existing 15s timer rather than on a new one, and it does NOT sign anyone out
// or reload underneath them: a page that navigates away while an administrator is mid-form is its own kind of
// harm. It says what happened and hands them the reload.
async function revalidateSession() {
  const was = idpSession;
  if (!was) return;
  let now = null, suspended = false;
  try {
    const res = await fetch("/admin/session", { headers: { accept: "application/json" }, credentials: "include" });
    if (res.ok) now = await res.json();
    else if (res.status === 403) {
      try { suspended = ((await res.json()) || {}).code === "tenant_suspended"; } catch (e) { /* no reason given */ }
    }
  } catch (e) { return; } // unreachable: a network blip is not an identity change
  // ★ A SUSPENDED ORGANIZATION'S SESSION IS REFUSED HERE TOO, AND THAT IS NOT A SIGN-OUT (found in review). This
  // question is asked of the same gate as every other, so it was answered "suspended", read as "no session", and
  // the page said "signed out in another tab" over the sentence that gave the real reason, and stopped asking.
  if (suspended) { announceSuspendedTenant(); return; }
  const gone = !now || now.auth_method !== "admin_session";
  const changed = !gone && ((now.principal_id || "") !== (was.principal_id || "") ||
                            (now.tenant_id || "") !== (was.tenant_id || ""));
  if (!gone && !changed) return;
  if (sessionRevalidationNotified) return;
  sessionRevalidationNotified = true;
  const bar = document.getElementById("mode-banner");
  const say = gone
    ? bl({ en: "You have been signed out in another tab. This page is showing what it last loaded — reload to sign in again.",
           ja: "別のタブでサインアウトされました。この画面は、最後に読み込んだ内容のままです。再読み込みして、サインインし直してください。" })
    : bl({ en: "A different administrator signed in in another tab, so this page is no longer showing who it is acting as. Reload before you change anything.",
           ja: "別のタブで、別の管理者がサインインしました。この画面は前の管理者のまま表示されていますが、いまサインインしているのは別の人です。変更する前に、再読み込みしてください。" });
  sayAcrossTheTop(say, true);
}
let sessionRevalidationNotified = false;

// sayAcrossTheTop puts one sentence where the enforcement banner is. It is for what makes the rest of the page
// beside the point: who the page is acting as, or whether it can act at all. With a reload offered, the banner's
// timer is stopped and the sentence stays until the page is loaded again; without one, the timer goes on, and its
// turns leave the sentence alone for as long as its reason holds.
function sayAcrossTheTop(say, offerReload) {
  const bar = document.getElementById("mode-banner");
  if (bar) {
    bar.style.display = "";
    bar.classList.remove("enforcing", "observing");
    bar.textContent = "";
    const label = document.createElement("span");
    label.className = "mode-banner-label";
    label.textContent = "● " + say;
    bar.appendChild(label);
    if (offerReload) {
      const b = document.createElement("button");
      b.className = "mode-banner-btn";
      b.textContent = bl({ en: "Reload", ja: "再読み込み" });
      b.onclick = () => window.location.reload();
      bar.appendChild(b);
    }
  }
  if (offerReload && modeBannerTimer) { clearInterval(modeBannerTimer); modeBannerTimer = null; }
}

async function refreshModeBanner() {
  // Who this tab is acting as is checked first: a banner about enforcement mode is worth less than a banner
  // saying the page is no longer about the administrator whose name is at the top of it.
  await revalidateSession();
  // A suspended organization is still asked, below, at every turn: the answer that comes back once it is active
  // again is what takes the sentence away, without the administrator having to press anything.
  if (sessionRevalidationNotified) return;
  const el = document.getElementById("mode-banner");
  if (!el) return;
  // ★ AN OPERATOR OUTSIDE AN ORGANIZATION HAS NO CONNECTOR-ACCESS POSTURE (2026-08-17). This banner reports
  // ONE organization's enforcement mode and offers to change it. Read with no organization named it answers
  // for the operator's OWN tenant — so the operator's home carried a full-width banner about "your connector
  // access", with a button that would have moved the operator tenant's enforcement, on a screen that is
  // otherwise entirely about the deployment. Inside an organization it is correct and stays.
  if (signedInAsOperator() && !operateTenant) { el.style.display = "none"; return; }
  let mode = null;
  try {
    const res = await apiFetch("GET", "/admin/east-west");
    if (res && res.ok && res.body && typeof res.body === "object") {
      mode = res.body.mode || (res.body.east_west_enabled ? "full" : "observe");
    }
  } catch (e) { /* leave the banner as-is on a transient error */ }
  // The request above may itself be the one that learned the organization is suspended, or the session may have
  // changed while it was out. What was said across the top then is not written over, nor hidden, by this turn.
  if (sessionRevalidationNotified || suspendedTenantNotified) return;
  if (mode === null) { el.style.display = "none"; return; }

  el.style.display = "";
  el.classList.toggle("enforcing", mode === "full");
  el.classList.toggle("observing", mode !== "full");
  el.textContent = "";

  const label = document.createElement("span");
  label.className = "mode-banner-label";
  label.textContent = {
    observe: bl({ en: "● Connector access: OBSERVE — connections to internal resources are allowed and recorded, not blocked. Review them, adopt rules, then ramp up.",
                  ja: "● コネクター経由のアクセス：観測。社内のシステムへの接続は、許可して記録するだけで、ブロックしていません。観測した通信をルールにしてから、段階を追って強制に進めてください。" }),
    partial: bl({ en: "● Connector access: PARTIAL ENFORCE — your rules apply, but a connection no rule matches is still allowed (safe adoption). Drive uncovered flows to 0, then go Full.",
                  ja: "● コネクター経由のアクセス：部分強制。ルールは適用されますが、どのルールにも一致しない接続は、まだ許可されます。一致しない通信を0件にしてから、完全強制にしてください。" }),
    full:    bl({ en: "● Connector access: FULL ENFORCE — only approved connections to internal resources are allowed; everything else is denied.",
                  ja: "● コネクター経由のアクセス：完全強制。ルールで許可した社内のシステムへの接続だけを通し、それ以外は拒否します。" }),
  }[mode];
  el.appendChild(label);

  const mkBtn = (text, onclick) => { const b = document.createElement("button"); b.className = "mode-banner-btn"; b.textContent = text; b.onclick = onclick; el.appendChild(b); };

  if (mode === "observe") {
    mkBtn(bl({ en: "Start partial enforcement", ja: "部分強制を開始" }), () => setEastWestMode("partial", bl({
      en: "Start partial enforcement? Your connector-access rules begin to apply (authenticate/deny/allow), so a connection a deny rule matches is blocked. Connections no rule matches stay ALLOWED for now.",
      ja: "部分強制にしますか？コネクター経由のアクセスのルール（本人確認・拒否・許可）が適用され、拒否のルールに一致する接続はブロックされます。どのルールにも一致しない接続は、当面は許可されたままです。" })));
  } else if (mode === "partial") {
    mkBtn(bl({ en: "Turn on full enforcement", ja: "完全強制にする" }), () => confirmFullEnforce());
    mkBtn(bl({ en: "Back to observe", ja: "観測に戻す" }), () => setEastWestMode("observe", bl({
      en: "Return to observe? Rule enforcement stops — all connections to internal resources are allowed again (still recorded).",
      ja: "観測に戻しますか？ルールの適用をやめ、社内のシステムへの接続をすべて許可します。記録は続けます。" })));
  } else if (mode === "full") {
    mkBtn(bl({ en: "Back to partial", ja: "部分強制に戻す" }), () => setEastWestMode("partial", bl({
      en: "Return to partial enforcement? Rules still apply, but connections no rule matches will be allowed again instead of denied.",
      ja: "部分強制に戻しますか？ルールは適用されたままですが、どのルールにも一致しない接続は、拒否されずに許可されます。" })));
  }
}

// confirmFullEnforce gates the terminal deny flip on convergence: it checks the Observe inventory and, if any
// uncovered flow remains, warns that Full Enforce will BLOCK it (adopt first). The operator can still proceed.
async function confirmFullEnforce() {
  let uncovered = null;
  try {
    const r = await apiFetch("GET", "/admin/east-west/observations");
    if (r && r.ok && r.body && r.body.convergence) uncovered = r.body.convergence.uncovered_flows;
  } catch (e) { /* fall through with uncovered unknown */ }
  let msg;
  if (uncovered && uncovered > 0) {
    msg = bl({
      en: "⚠ " + uncovered + " observed flow(s) are still UNCOVERED by any rule. Full enforcement will BLOCK them. Adopt them from the Observations tab first, or proceed and break those connections?",
      ja: "⚠ 観測した通信のうち" + uncovered + "件が、まだどのルールにも一致しません。完全強制にすると、これらはブロックされます。先に「観測」タブでルールにすることをお勧めします。このまま完全強制にして、これらの接続をブロックしますか？" });
  } else {
    msg = bl({
      en: "Turn on full enforcement? Connections to internal resources that no rule allows will be denied. Uncovered observed flows: " + (uncovered === null ? "unknown" : "0") + ".",
      ja: "完全強制にしますか？どのルールでも許可されない、社内のシステムへの接続は拒否されます。ルールに一致しない観測済みの通信は" + (uncovered === null ? "、あるかどうかを確かめられませんでした" : "0件です") + "。" });
  }
  setEastWestMode("full", msg);
}

// The question is asked in the Console's own dialog, like every other act that changes what is enforced. It
// used to be the browser's native confirm: a window of another style, in the browser's language, that nothing
// driving the page could answer.
const EAST_WEST_MODE_TITLE = {
  observe: { en: "Return connector access to observe?", ja: "コネクター経由のアクセスを観測に戻しますか？" },
  partial: { en: "Set connector access to partial enforcement?", ja: "コネクター経由のアクセスを部分強制にしますか？" },
  full: { en: "Turn on full enforcement for connector access?", ja: "コネクター経由のアクセスを完全強制にしますか？" },
};
async function setEastWestMode(mode, confirmMsg) {
  const ok = await uiConfirm({
    title: bl(EAST_WEST_MODE_TITLE[mode] || { en: "Change connector-access posture?", ja: "コネクター経由のアクセスの強制の段階を変えますか？" }),
    body: confirmMsg,
    confirmLabel: bl({ en: "Change", ja: "変更" }),
    danger: mode === "full",
  });
  if (!ok) return;
  try {
    const res = await apiFetch("POST", "/admin/east-west", { mode });
    if (!res || !res.ok) {
      uiToast(bl({ en: "Failed to change connector-access posture", ja: "コネクター経由のアクセスを変更できませんでした" }) + bl({ en: ": ", ja: "：" }) + ((res && res.body && res.body.error) || ("HTTP " + (res ? res.status : "?"))), "err");
    } else {
      announceModeChangeToOtherTabs();
    }
  } catch (e) { uiToast(String(e), "err"); }
  refreshModeBanner();
}

// ★ ANOTHER TAB OF THE SAME CONSOLE KEPT SAYING "OBSERVE" (2026-11-06, three-region acceptance). The banner is
// re-read every 15 seconds, but a browser stretches a background tab's timers to a minute or more, so the tab
// the administrator came back to still showed the old mode until reloaded. A change made here is announced to
// the other tabs of this browser, and a tab that comes back into view reads the mode again at once.
const MODE_CHANGED_KEY = "dsse.connectorAccessModeChangedAt";
function announceModeChangeToOtherTabs() {
  try { localStorage.setItem(MODE_CHANGED_KEY, String(Date.now())); } catch (e) { /* storage unavailable: the timer still runs */ }
}
window.addEventListener("storage", (e) => { if (e && e.key === MODE_CHANGED_KEY) refreshModeBanner(); });
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refreshModeBanner(); });

// What another tab wrote reaches this one: see announceWriteToOtherTabs, beside apiFetch.
//
// ★ "NOTHING TYPED" WAS JUDGED FROM INPUT EVENTS INSIDE #content ALONE (review of 2026-11-07, R4). A form in a
// modal lives under <body>, not #content, so a name being typed into "Edit site" counted as nothing; the list
// behind it was redrawn, and the modal's save then saw a stale screen and closed without saving. And a form
// changed by buttons — the ↑↓ that order a device configuration's entrances — fires no input event at all. So:
// any input or change anywhere, and any button pressed inside the screen or a modal, means the screen may hold
// work; and an open modal is work in progress whatever fired. The cost of judging too much is one offered
// redraw instead of an automatic one.
function noteWorkInProgress(e) {
  const t = e && e.target;
  if (!t || typeof t.closest !== "function") return;
  const content = document.getElementById("content");
  if ((content && content.contains(t)) || t.closest(".ui-modal-backdrop")) editedSinceDrawn = true;
}
document.addEventListener("input", noteWorkInProgress, true);
document.addEventListener("change", noteWorkInProgress, true);
document.addEventListener("click", (e) => {
  const t = e && e.target;
  if (t && typeof t.closest === "function" && t.closest("button")) noteWorkInProgress(e);
}, true);
function screenMayHoldWork() {
  return editedSinceDrawn || !!document.querySelector(".ui-modal-backdrop");
}
window.addEventListener("storage", (e) => {
  if (!e || e.key !== WRITE_ANNOUNCED_KEY || !e.newValue) return;
  let change = null;
  try { change = JSON.parse(e.newValue); } catch (err) { return; }
  if (!change || (change.tenant || "") !== (operateTenant || "")) return;
  refreshModeBanner();
  otherTabWrotePending = true;
  if (document.visibilityState === "visible") catchUpWithOtherTabs();
});
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") catchUpWithOtherTabs(); });
function catchUpWithOtherTabs() {
  if (!otherTabWrotePending) return;
  otherTabWrotePending = false;
  const group = document.querySelector(".nav button.active")?.dataset.group;
  if (!group) return;
  if (!screenMayHoldWork()) { renderGroup(group); return; }
  const content = document.getElementById("content");
  if (!content || !content.parentNode || document.getElementById("other-tab-change")) return;
  const bar = el("div", { id: "other-tab-change", class: "mode-banner observing", role: "status" }, [
    el("span", { class: "mode-banner-label", text: bl({ en: "● Changed in another tab.", ja: "● 別のタブで変更されました。" }) }),
    el("button", { class: "mode-banner-btn", text: bl({ en: "Show the latest", ja: "最新を表示" }), onClick: () => renderGroup(group) }),
  ]);
  content.parentNode.insertBefore(bar, content);
}

// A number field steps its value when the wheel turns over it while it has focus, silently, as the reader scrolls
// the page. Found on 0.4.1 acceptance B: a site's expected connector count went from 1 to 0 under the wheel, and
// saving it would have authored a site that expects no connector. Every number field in the Console has the same
// shape, so this is answered once, here: the wheel scrolls the page, and a number changes only when it is typed.
document.addEventListener("wheel", (e) => {
  const field = e && e.target;
  if (field && field.tagName === "INPUT" && field.type === "number" && document.activeElement === field) field.blur();
}, { passive: true });

document.addEventListener("DOMContentLoaded", init);
