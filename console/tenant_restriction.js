"use strict";

// tenant_restriction.js — "Company Account Control" view on the shared ui.js primitives (product-quality
// pattern, see docs/console_ux_design_direction.md). Restrict each SaaS sign-in (Google Workspace, Microsoft
// 365, ChatGPT, Claude) to your company's tenant: the Edge injects the provider's restriction header on the
// decrypted sign-in flow, so a user cannot sign in to a personal or another company's account. Each provider is
// a row; "Configure" opens a typed form (allowed value + enforcement toggle). Saved values are write-only (never
// returned by GET), so the input starts blank and a saved value stays hidden. This view replaces the
// per-provider raw-JSON cards and has no history or rollback section: change history lives with configuration
// versioning as a whole, not bolted onto each settings screen — this page shows the CURRENT setting and how to
// change it.
//
// Built-in providers are configured durably on the control plane and distributed to Edges.
// Legacy startup-file rows retain their original update contract.
// Backend:
//   GET  /admin/swg/tenant-restriction            -> {rules:[{provider,saas_application_id,header_name,
//                                                     header_value_ref,active,…}], tenant_restriction_resolver_configured}
//   POST /admin/swg/tenant-restriction            {saas_enablement:{<saas_application_id>:bool},
//                                                  header_value_updates:{<header_value_ref>:value}}
//
// Loaded after app.js; app.js dispatches here for the custom:"swg" group. bl / apiFetch / el / ui* are in scope.

// Per-provider presentation: human-readable name + what the operator types for the allowed value.
const TR_PROVIDER_META = {
  google_workspace: {
    name: "Google Workspace",
    valueLabel: { en: "Allowed domains", ja: "許可するドメイン" },
    placeholder: "example.com, acme.com",
    help: { en: "Comma-separated company domains. Users can only sign in to Google with these domains.", ja: "会社のドメインをカンマで区切って入力します。ユーザーは、これらのドメインのアカウントでのみ Google にサインインできます。" },
    fix: { en: "Enter company domains, separated by commas.", ja: "会社のドメインを、カンマで区切って入力してください。" },
  },
  microsoft_365: {
    name: "Microsoft 365",
    valueLabel: { en: "Allowed tenant IDs", ja: "許可する Microsoft 365 のテナント" },
    placeholder: "00000000-0000-0000-0000-000000000000",
    help: { en: "Comma-separated Entra directory GUIDs or verified domains. Users can only sign in to these Microsoft 365 tenants. Include your onmicrosoft.com domain so that your company's SharePoint and OneDrive are recognized.", ja: "Entra のディレクトリ ID（GUID）か確認済みドメインを、カンマで区切って入力します。ユーザーは、これらの Microsoft 365 のテナントにのみサインインできます。会社の SharePoint と OneDrive を見分けるため、onmicrosoft.com のドメインも入れてください。" },
    fix: { en: "Enter Entra directory GUIDs or verified domains, separated by commas.", ja: "Entra のディレクトリ ID（GUID）か確認済みドメインを、カンマで区切って入力してください。" },
  },
  openai_chatgpt: {
    name: "OpenAI ChatGPT",
    valueLabel: { en: "Allowed workspace IDs", ja: "許可するワークスペース ID" },
    placeholder: "00000000-0000-0000-0000-000000000000",
    help: { en: "Comma-separated ChatGPT workspace IDs. ChatGPT can only be used in these workspaces.", ja: "ChatGPT のワークスペース ID をカンマで区切って入力します。ChatGPT は、これらのワークスペースでのみ使えます。" },
    fix: { en: "Enter ChatGPT workspace IDs, separated by commas.", ja: "ChatGPT のワークスペース ID を、カンマで区切って入力してください。" },
  },
  anthropic_claude: {
    name: "Anthropic Claude",
    valueLabel: { en: "Allowed org IDs", ja: "許可する Claude の組織 ID" },
    placeholder: "00000000-0000-0000-0000-000000000000",
    help: { en: "Comma-separated Claude organization IDs. Sign in to Claude with the company account and open Settings > Account > Profile to find the ID. It is not your email domain.", ja: "Claude の組織 ID（UUID）をカンマで区切って入力します。組織 ID は、会社のアカウントで Claude にサインインし、「設定」→「アカウント」→「プロフィール」で確かめられます。メールアドレスのドメインとは別のものです。" },
    fix: { en: "Enter Claude organization IDs (UUIDs), separated by commas.", ja: "Claude の組織 ID（UUID）を、カンマで区切って入力してください。" },
  },
};

// trSaveError: the server refuses a value it cannot use with an English sentence ("invalid allowed value for
// microsoft_365"), and that was the whole message on a Japanese screen (0.5.2 walk, 2026-12-11). The refusals it
// writes are said in the reader's words, with what the field takes. Any other refusal keeps its text for an English
// reader, and is said by its status for a Japanese one (status: the HTTP status, when known).
function trSaveError(rule, msg, status) {
  const m = String(msg || "");
  const fix = trProviderMeta(rule && rule.provider).fix || { en: "", ja: "" };
  const m365 = rule && rule.provider === "microsoft_365";
  if (/^invalid allowed value for /.test(m) || /^invalid allowed value$/.test(m)) return bl({ en: "This value cannot be used. " + fix.en, ja: "この値は使えません。" + fix.ja });
  if (/^empty item in allowed list/.test(m)) return bl({ en: "One of the comma-separated items is empty. Remove the extra comma.", ja: "カンマで区切った中に、空の値があります。余分なカンマを消してください。" });
  if (/^context tenant must be a Microsoft Entra directory ID/.test(m)) return bl(TR_CONTEXT_FIX);
  if (/^configure allowed values and the required context tenant before enabling/.test(m)) {
    return bl(m365 ? { en: "To turn it on, set both the allowed tenants and your Entra directory ID.", ja: "有効にするには、許可する Microsoft 365 のテナントと、管理元の Entra ディレクトリ ID の両方を設定してください。" }
      : { en: "To turn it on, set the allowed value first.", ja: "有効にするには、先に許可する値を設定してください。" });
  }
  if (/^an active Internet Access rule restricts this service/.test(m)) return bl({ en: "An active Internet Access rule restricts this service to these accounts. Change the rule first.", ja: "「インターネットアクセス」の有効なルールが、このアカウントの登録を使っています。先にルールを変更してください。" });
  if (/select (a tenant|an organization) before configuring SaaS restriction/.test(m)) return bl({ en: "Enter a tenant before configuring SaaS restriction.", ja: "SaaS テナント制限は、テナントに入ってから設定してください。" });
  const ja = status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
    : status === 403 ? "この操作をする権限がありません。"
    : status === 404 ? "この設定は見つかりませんでした。一覧を再読み込みしてください。"
    : status >= 500 || status === 0 ? "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。"
    : "入力した内容を受け付けませんでした。内容を確かめてください。";
  return bl({ en: m || "The setting was not saved.", ja });
}
const TR_CONTEXT_FIX = { en: "Enter your Entra directory ID as a GUID, such as 00000000-0000-0000-0000-000000000000.", ja: "管理元の Entra ディレクトリ ID は、00000000-0000-0000-0000-000000000000 のような形で入力してください。" };
const TR_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Changing the restriction takes admin.swg.write; a read-only role was offered Configure and its Save was refused.
function trCanWrite() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) && (permissions.includes("admin.swg.write") || permissions.includes("*"));
}
function trReadFailure(status) {
  return bl(status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to view SaaS tenant restriction.", ja: "SaaS テナント制限を見る権限がありません。" }
    : { en: "SaaS tenant restriction could not be loaded.", ja: "SaaS テナント制限を読み込めませんでした。" });
}

function trProviderMeta(provider) {
  return TR_PROVIDER_META[provider] || {
    name: provider,
    valueLabel: { en: "Allowed value", ja: "許可する値" },
    placeholder: "",
    help: { en: "", ja: "" },
  };
}

function renderTenantRestrictionView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "SaaS Tenant Restriction", ja: "SaaS テナント制限" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Register your company's accounts for each SaaS. Turn the restriction on for the whole tenant here, or for some devices and people in an Internet Access rule. The service then refuses personal accounts and other companies' accounts.",
        ja: "SaaS ごとに、会社のアカウントを登録します。制限は、この画面でテナント全体に掛けるか、「インターネットアクセス」のルールで一部の端末やユーザーに掛けます。制限した通信では、個人や他社のアカウントを使えなくなります。",
      }) }),
    ]),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderTenantRestrictionView(content) }),
  ]));

  // Tenant restriction only bites when the sign-in host is decrypted (inspected).
  content.appendChild(el("p", { class: "ui-view-desc", text: bl({
    en: "Requires the SaaS sign-in host to be intercepted. If Inspection Settings do not intercept it, the header cannot be added.",
    ja: "SaaS のサインイン先を傍受している必要があります。「傍受の設定」でサインイン先を傍受しないようにしていると、ヘッダーを加えられません。",
  }) }));

  const host = el("div", {});
  content.appendChild(host);
  loadTenantRestriction(host, content);

}

async function loadTenantRestriction(host, content) {
  uiState(host, "loading");
  const current = freshRender(host);
  let data;
  try {
    const r = await apiFetch("GET", "/admin/swg/tenant-restriction");
    if (!r.ok) { if (!current()) return; uiState(host, "error", trReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadTenantRestriction(host, content) }); return; }
    data = r.body || {};
  } catch (e) { if (!current()) return; uiState(host, "error", trReadFailure(0), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadTenantRestriction(host, content) }); return; }

  if (!current()) return;
  host.innerHTML = "";

  // The restriction header only takes effect when the resolver is configured; warn loudly otherwise.
  if (data.tenant_restriction_resolver_configured === false) {
    host.appendChild(el("div", { class: "ui-state ui-state-error", style: "text-align:left;padding:12px 16px;margin-bottom:16px" },
      el("span", { text: bl({
        en: "DSSE Edge has no setting to resolve the tenant restriction values, so turning it on has no effect.",
        ja: "DSSE Edge に SaaS テナント制限の値を解決する設定がないため、有効にしても制限は働きません。",
      }) })));
  }

  const rules = Array.isArray(data.rules) ? data.rules : [];
  const inRules = await trProvidersRestrictedByRules();
  if (!current()) return;
  if (!rules.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No SaaS providers are available for tenant restriction.", ja: "SaaS テナント制限を設定できるサービスはありません。" })); return; }

  const canWrite = trCanWrite();
  const rows = rules.map((rule) => {
    const meta = trProviderMeta(rule.provider);
    const active = !!rule.active;
    return el("tr", {}, [
      el("td", {}, [
        // The service's id stays on hover; it is not its name (0.5.2 walk, 2026-12-11: "saas_microsoft_365").
        el("strong", { text: meta.name, title: rule.saas_application_id || rule.provider || "" }),
      ]),
      el("td", {}, trStateBadge(rule, inRules)),
      el("td", { class: "ui-view-desc" }, rule.header_name ? el("code", { text: rule.header_name }) : document.createTextNode("—")),
      el("td", { class: "ui-row-actions" }, canWrite ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Configure", ja: "設定" }), onClick: () => openTrForm(content, rule) }) : null),
    ]);
  });
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Provider", ja: "サービス" }) }),
      el("th", { text: bl({ en: "Enforcement", ja: "制限" }) }),
      el("th", { text: bl({ en: "Restriction header", ja: "制限用のヘッダー" }) }),
      el("th", { class: "ui-row-actions", text: bl({ en: "Actions", ja: "操作" }) }),
    ])),
    el("tbody", {}, rows),
  ]));
}

// trProvidersRestrictedByRules: the providers that an active Internet Access rule restricts to the company's accounts,
// or null when the rules could not be read.
async function trProvidersRestrictedByRules() {
  try {
    const r = await apiFetch("GET", "/admin/rules?plane=egress");
    if (!r || !r.ok || !Array.isArray(r.body)) return null;
    const found = new Set();
    for (const x of r.body) {
      if (!x || x.status !== "active" || !x.action?.saas_tenant_restriction) continue;
      for (const id of x.destination || []) if (Object.hasOwn(RULE_RESTRICTABLE, id)) found.add(RULE_RESTRICTABLE[id].provider);
    }
    return found;
  } catch (_) { return null; }
}

// trStateBadge says where a service is restricted. "Off" was shown for a service that a rule was restricting (0.6.0).
function trStateBadge(rule, inRules) {
  if (rule.active) return uiBadge(bl({ en: "On for the whole tenant", ja: "テナント全体で有効" }), "ok");
  if (inRules && inRules.has(rule.provider)) return uiBadge(bl({ en: "On in rules", ja: "ルールで有効" }), "ok");
  if (rule.managed && !rule.value_configured) return uiBadge(bl({ en: "Not configured", ja: "未設定" }), "off");
  if (!inRules) return uiBadge(bl({ en: "Off for the whole tenant", ja: "テナント全体では無効" }), "off");
  return uiBadge(bl({ en: "Off", ja: "無効" }), "off");
}

function openTrForm(content, rule) {
  const meta = trProviderMeta(rule.provider);
  const active = !!rule.active;

  const valueF = uiField({
    name: "value",
    label: bl(meta.valueLabel),
    value: "",
    placeholder: meta.placeholder,
    hint: bl(meta.help) + bl({ en: " Saved values are hidden — leave blank to keep the current one.", ja: "保存した値は表示されません。空欄のままにすると、いまの値を使い続けます。" }),
  });
  const contextF = rule.managed && rule.provider === "microsoft_365" ? uiField({
    name: "context_tenant_id",
    label: bl({ en: "Your Entra directory ID", ja: "管理元の Entra ディレクトリ ID" }),
    value: "", placeholder: "00000000-0000-0000-0000-000000000000",
    hint: bl({ en: "The directory that owns this restriction policy. Leave blank to keep the saved ID.", ja: "この制限を管理する Microsoft 365 のテナントのディレクトリ ID です。空欄のままにすると、保存した ID を使い続けます。" }),
  }) : null;
  const enforceF = uiField({
    name: "enforce",
    type: "checkbox",
    value: active,
    label: bl({ en: "Restrict the whole tenant", ja: "テナント全体で有効にする" }),
    // Microsoft 365 also needs the directory that owns the policy; the hint named only the allowed value.
    hint: bl({ en: "To restrict only some devices or people, leave this cleared, save, and choose Company accounts only in an Internet Access rule. ", ja: "一部の端末やユーザーだけを制限するときは、チェックを付けずに保存し、「インターネットアクセス」のルールで「会社のアカウントだけに制限する」を選びます。" }) + (rule.provider === "microsoft_365" && rule.managed
      ? bl({ en: "Enabling requires the allowed tenants and your Entra directory ID to be configured.", ja: "有効にするには、許可する Microsoft 365 のテナントと、管理元の Entra ディレクトリ ID を設定しておく必要があります。" })
      : bl({ en: "Enabling requires an allowed value to be configured.", ja: "有効にするには、許可する値を設定しておく必要があります。" })),
  });

  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }) });
  const m = uiModal({
    title: bl({ en: "Configure " + meta.name, ja: meta.name + " の設定" }),
    body: [valueF.el, ...(contextF ? [contextF.el] : []), enforceF.el],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });

  submit.addEventListener("click", async () => {
    const value = valueF.get().trim();
    if (contextF && contextF.get().trim() && !TR_GUID.test(contextF.get().trim())) { contextF.setError(bl(TR_CONTEXT_FIX)); uiToast(bl(TR_CONTEXT_FIX), "err"); return; }
    const body = rule.managed ? { provider: rule.provider, enabled: enforceF.get() } : { saas_enablement: {}, header_value_updates: {} };
    if (rule.managed) {
      if (value) body.allowed_value = value;
      if (contextF && contextF.get().trim()) body.context_tenant_id = contextF.get().trim();
    } else {
      if (rule.saas_application_id) body.saas_enablement[rule.saas_application_id] = enforceF.get();
      if (value && rule.header_value_ref) body.header_value_updates[rule.header_value_ref] = value;
    }
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/swg/tenant-restriction", body);
      if (!r.ok) {
        submit.disabled = false;
        const said = (r.body && (r.body.error || r.body.message)) || (typeof r.body === "string" ? r.body : "");
        const msg = trSaveError(rule, said, r.status);
        (contextF && /context tenant/.test(String(said)) ? contextF : valueF).setError(msg);
        uiToast(msg, "err");
        return;
      }
      m.close();
      uiToast(bl({ en: "Tenant restriction saved.", ja: "SaaS テナント制限を保存しました。" }), "ok");
      renderTenantRestrictionView(content);
    } catch (e) { submit.disabled = false; uiToast(trSaveError(rule, "", 0), "err"); }
  });
  valueF.focus();
}


function trWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : window.dsseFormatTime(d);
}

async function rollbackTr(v, content) {
  const ok = await uiConfirm({
    title: bl({ en: "Roll back to this version?", ja: "このバージョンに戻しますか？" }),
    body: bl({ en: "Re-applies the configuration from version ", ja: "バージョン" }) + (v.version_no != null ? v.version_no : "?") + bl({ en: ". This takes effect immediately.", ja: "の設定をもう一度適用します。すぐに反映されます。" }),
    confirmLabel: bl({ en: "Roll back", ja: "戻す" }),
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await apiFetch("POST", "/admin/swg/tenant-restriction/rollback", { version_no: v.version_no });
    if (!r.ok) { uiToast(trSaveError(null, (r.body && (r.body.error || r.body.message)) || "", r.status), "err"); return; }
    uiToast(bl({ en: "Rolled back.", ja: "戻しました。" }), "ok");
    renderTenantRestrictionView(content);
  } catch (e) { uiToast(trSaveError(null, "", 0), "err"); }
}
