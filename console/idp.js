"use strict";

// idp.js — "IdP integration" on the shared ui.js pattern: a list of the trusted end-user sign-in providers
// (OIDC / SAML-style connections) this organization authenticates against, with one marked as the default,
// plus an add/edit modal, a connectivity test, set-default, and delete-with-confirmation. Replaces the raw
// input/JSON card. Backend (control plane):
//   GET    /admin/idp-connections -> {connections:[…], default_idp_id}
//   POST   /admin/idp-connections {idp_id,display_name,type,issuer,authorization_endpoint,token_endpoint,
//          jwks_uri,client_id,client_secret(write-only),domain_mode,verified_domains[],use_pkce,acr_claim,
//          amr_claim,groups_claim,hosted_domain_claim}
//          use_pkce is not on the form: every sign-in uses PKCE whatever it says, so it is sent back as stored.
//   POST   /admin/idp-connections/{id}/default
//   GET    /admin/idp-connections/{id}/test -> {ok, checks:[{name,ok,detail}]}
//   DELETE /admin/idp-connections/{id}

let _idpSearch = "";

// idpRequireHTTPS: these URLs decide where the client secret is sent and which keys verify a sign-in, so the server
// takes only https; an empty optional field passes.
function idpRequireHTTPS(field) {
  const v = String(field.get() || "").trim();
  if (!v) return true;
  const ok = /^https:\/\/[^\/\s?#]+/i.test(v);
  if (!ok) field.setError(bl({ en: "Enter a URL that starts with https://.", ja: "https:// で始まる URL を入力してください。" }));
  return ok;
}

// idpDomains reads the comma-separated verified domains the way the server stores them: trimmed, lower-case, once.
function idpDomains(v) { return [...new Set(String(v || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean))]; }

function idpObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function idpText(v) { return typeof v === "string" && v.trim() !== ""; }
function idpBindingRows(c) { return (c?.device_user_bindings || []).map(b => ({device_id:b.device_id,os_principal:b.os_principal,subject:b.subject})); }
function idpObservedTime(value) { try { return value ? window.dsseFormatTime(value) : ""; } catch (_) { return ""; } }
function idpBindingKey(b) { return [b.device_id,b.os_principal,b.subject].join("\u0000"); }
function idpBindingsEqual(a,b) { return JSON.stringify(a.map(idpBindingKey).sort()) === JSON.stringify(b.map(idpBindingKey).sort()); }
function idpConnection(c) {
  return idpObject(c) && ["idp_id", "tenant_id", "issuer", "authorization_endpoint", "client_id"].every(k => idpText(c[k])) &&
    /^[A-Za-z0-9_-]+$/.test(c.idp_id) && ["oidc","entra","google","okta"].includes(c.type) &&
    ["email_domain","google_hd"].includes(c.domain_mode) && !c.client_secret &&
    ["display_name","jwks_uri","token_endpoint","groups_claim","acr_claim","amr_claim","hosted_domain_claim","ca_pem"].every(k => c[k] == null || typeof c[k] === "string") &&
    (c.use_pkce == null || typeof c.use_pkce === "boolean") && (c.verified_domains == null || (Array.isArray(c.verified_domains) && c.verified_domains.every(idpText))) &&
    (c.device_user_bindings == null || (Array.isArray(c.device_user_bindings) && c.device_user_bindings.every(b => idpObject(b) &&
      ["device_id","os_principal","subject"].every(k => idpText(b[k])) && /^[0-9a-f]{64}$/.test(b.revision))));
}
// idpFail is an error in the reader's words; the server's own sentence, when there is one, rides along as
// .detail and is shown only as a tooltip.
function idpFail(message, detail) { const e = new Error(message); e.reader = true; e.detail = detail || ""; return e; }
function idpServerText(r) { const b = r?.body; return typeof b === "string" ? b : (typeof b?.error === "string" ? b.error : typeof b?.message === "string" ? b.message : ""); }
// The server refuses deleting the default provider while others exist; the screen says so before it is asked.
const IDP_DEFAULT_LOCKED = { en: "The default provider cannot be deleted while there are others. Make another provider the default first.", ja: "ほかの IdP があるあいだは、既定の IdP を削除できません。先に別の IdP を既定にしてください。" };
// idpError says what a refused or failed write means, in the reader's words. An answer that does not say whether
// the change happened is reported as unconfirmed.
function idpError(r) {
  const raw = idpServerText(r), status = r?.status;
  if (status === 403) return /has not delegated/.test(raw)
    ? bl({ en: "This tenant has not delegated its management to the operator, so this cannot be changed here.", ja: "このテナントから運用を任されていないため、変更できません。" })
    : bl({ en: "Your role does not allow changing the IdP settings.", ja: "IdP の設定を変更する権限がありません。" });
  if (/cannot delete the default IdP/.test(raw)) return bl(IDP_DEFAULT_LOCKED);
  if (/must be an https URL/.test(raw)) return bl({ en: "Every URL must start with https://.", ja: "https:// で始まる URL を入力してください。" });
  if (status === 404) return bl({ en: "This provider no longer exists. Reload the list.", ja: "この IdP は見つかりませんでした。一覧を再読み込みしてください。" });
  if (status === 400) return bl({ en: "The provider settings were refused. Check the values and try again.", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" });
  if (status === 500 && /could not be saved/.test(raw)) return bl({ en: "The provider settings could not be saved. Try again later.", ja: "IdP の設定を保存できませんでした。しばらくしてから、もう一度試してください。" });
  return idpUncertain();
}
// idpReadError says why the list could not be shown.
function idpReadError(r) {
  const raw = idpServerText(r);
  if (r?.status === 403) return idpFail(/has not delegated/.test(raw)
    ? bl({ en: "This tenant has not delegated its management to the operator, so its IdP settings cannot be shown.", ja: "このテナントから運用を任されていないため、IdP の設定を表示できません。" })
    : bl({ en: "Your role does not allow viewing the IdP settings.", ja: "IdP の設定を見る権限がありません。" }), raw);
  return idpFail(idpUnreadable(), raw || (r?.status ? "HTTP " + r.status : ""));
}
function idpUnreadable() { return bl({ en: "The IdP settings could not be read. Try again.", ja: "IdP の設定を読み込めませんでした。もう一度試してください。" }); }
function idpUncertain() { return bl({en:"The provider change could not be confirmed and may already be applied. Reload before retrying.",ja:"IdP の変更が反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みしてから、もう一度試してください。"}); }
function idpRefresh(content) {
  if (content.__idpAnchor?.isConnected && content.contains(content.__idpAnchor)) renderIdPConnectionsView(content);
}
function idpNotice(content, message, detail) { content.__idpNotice = message; content.__idpNoticeDetail = message && detail || ""; }
function idpShowNotice(content, host) {
  if (content.__idpNotice) host.appendChild(el("div", {class:"ui-callout ui-callout-warn",role:"alert",text:content.__idpNotice,title:content.__idpNoticeDetail || null}));
}
async function idpGet(path) {
  const r = await apiFetch("GET", path, undefined, "control");
  if (!r.ok) throw idpReadError(r);
  return r.body;
}
// idpShowReadError puts a failed read on the screen in the reader's words, the cause kept as a tooltip.
function idpShowReadError(host, e, retry) {
  uiState(host, "error", e?.reader ? e.message : idpUnreadable(), retry);
  const box = host.querySelector && host.querySelector(".ui-state");
  const detail = e?.reader ? e.detail : String(e?.message || "");
  if (box && detail) box.setAttribute("title", detail);
}
// Candidate lists are hints for an explicit administrator decision. The
// directory source must match this provider; an email match or first login is
// never enough to assert that its subject is the provider's OIDC sub.
async function idpAssignmentCandidates(tenant, provider) {
  const observed = await idpGet("/admin/auth-observed-accounts");
  if (!idpObject(observed) || observed.tenant_id !== tenant || !Array.isArray(observed.accounts)) throw new Error("Invalid observed accounts");
  const accounts = observed.accounts.filter(a => idpObject(a) && idpText(a.device_id) && idpText(a.display_name) &&
    typeof a.os_principal === "string" && /^(windows:S-1-[0-9-]+|macos:[0-9a-f-]{36})$/.test(a.os_principal));
  const people = [], seen = new Set();
  let cursor = "";
  for (let page = 0; page < 100; page++) {
    const path = "/admin/human-identities?source=" + encodeURIComponent(provider) + "&status=active" +
      (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
    const body = await idpGet(path);
    if (!idpObject(body) || body.tenant_id !== tenant || !Array.isArray(body.identities)) throw new Error("Invalid identity directory");
    for (const person of body.identities) {
      if (!idpObject(person) || person.tenant_id !== tenant || person.source !== provider || person.status !== "active" || !idpText(person.subject)) throw new Error("Invalid identity directory");
      people.push(person);
    }
    if (body.next_cursor == null || body.next_cursor === "") return {accounts, people, fleetWide:observed.fleet_wide === true};
    if (typeof body.next_cursor !== "string" || seen.has(body.next_cursor)) throw new Error("Invalid identity directory cursor");
    cursor = body.next_cursor;
    seen.add(cursor);
  }
  throw new Error("Identity directory has too many pages");
}
function idpConfirmConnection(r, expected, expectedBindings = []) {
  if (!r?.ok) throw idpFail(idpError(r), idpServerText(r));
  const c = r.body;
  const keys = ["idp_id","tenant_id","type","display_name","issuer","authorization_endpoint","token_endpoint","jwks_uri","client_id","domain_mode","acr_claim","amr_claim","groups_claim","hosted_domain_claim","ca_pem"];
  if (!idpConnection(c) || keys.some(k => (c[k] || "") !== (expected[k] || "")) || !!c.use_pkce !== !!expected.use_pkce ||
      JSON.stringify(c.verified_domains || []) !== JSON.stringify(expected.verified_domains || []) ||
      !idpBindingsEqual(idpBindingRows(c), expectedBindings)) throw new Error(idpUncertain());
}

function idpTypeLabel(t) {
  switch (t) {
    case "oidc": return bl({ en: "OpenID Connect", ja: "OpenID Connect" });
    case "entra": return bl({ en: "Microsoft Entra ID", ja: "Microsoft Entra ID" });
    case "google": return bl({ en: "Google Workspace", ja: "Google Workspace" });
    case "okta": return bl({ en: "Okta", ja: "Okta" });
    default: return t || "—";
  }
}

function idpDomainModeLabel(m) {
  return m === "google_hd"
    ? bl({ en: "Google hosted domain", ja: "Google Workspace のドメイン" })
    : bl({ en: "Email domain", ja: "メールアドレスのドメイン" });
}

// idpRenderCallbacks shows the redirect addresses to register in the IdP's application: one for every entrance a
// sign-in can return through, so a tenant administrator can finish the IdP side without asking the operator.
// An older server that does not send the list shows nothing.
function idpRenderCallbacks(box, urls) {
  if (!box) return;
  box.textContent = "";
  if (!Array.isArray(urls) || urls.some(u => typeof u !== "string")) return;
  if (!urls.length) {
    box.appendChild(el("div", { class: "ui-callout ui-callout-warn", text: bl({
      en: "This deployment has no redirect URI set for sign-in, so users cannot sign in at an IdP. Ask the operator running the deployment.",
      ja: "この配備には、サインインに使うリダイレクト URI が設定されていません。このままでは、ユーザーは IdP でサインインできません。配備を運用しているオペレーターに問い合わせてください。" }) }));
    return;
  }
  box.appendChild(el("div", { class: "ui-callout" }, [
    el("strong", { text: bl({ en: "Redirect URIs to register in the IdP", ja: "IdP に登録するリダイレクト URI" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "In the IdP's OpenID Connect application, register every one of these as a redirect URI. Signing in fails through an address that is not registered.",
      ja: "IdP 側の OpenID Connect のアプリケーションに、次のアドレスをすべてリダイレクト URI として登録してください。登録していないアドレスでは、サインインできません。" }) }),
    ...urls.map(u => el("div", {}, el("code", { text: u }))),
  ]));
}

function renderIdPConnectionsView(content) {
  content.innerHTML = "";
  const add = el("button", {class:"ui-btn ui-btn-primary",text:bl({en:"+ Add provider",ja:"+ IdP を追加"}),onClick:()=>openIdpForm(content)});
  add.disabled = true; content.__idpAnchor = add;
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "IdP integration", ja: "IdP 連携" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The trusted sign-in providers this tenant authenticates users against. One is the default; an access rule's Authenticate action can require a specific provider. The client secret is write-only and never shown again.",
        ja: "このテナントのユーザーがサインインに使う IdP です。1つを既定にします。アクセスルールの「本人確認を求める」では、使う IdP を指定できます。クライアントシークレットは、保存したあとは表示されません。",
      }) }),
    ]),
    add,
  ]));
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search providers…", ja: "IdP を検索…" }) });
  search.value = _idpSearch;
  const host = el("div", {});
  // The redirect addresses the IdP's application must list; filled from the list route (one per entrance).
  const callbacks = el("div", { "data-idp-callbacks": "1" });
  content.appendChild(callbacks);
  host.__idpContent = content; host.__idpAdd = add; host.__idpCallbacks = callbacks;
  search.addEventListener("input", () => { _idpSearch = search.value; renderIdPList(host); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderIdPList(host) })]));
  content.appendChild(host);
  renderIdPList(host);
}

async function renderIdPList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let connections, defaultID;
  const content = host.__idpContent;
  host.__idpAdd.disabled = true;
  try {
    // two-planes-deliberate: /admin/tenant supplies only WHICH organization this is, and every row is checked to belong to it; an organization's identity does not change between the two answers (2026-11-06).
    const [body, tenant] = await Promise.all([idpGet("/admin/idp-connections"), idpGet("/admin/tenant")]);
    if (!idpObject(tenant) || !idpText(tenant.tenant_id) || !idpObject(body) || !Array.isArray(body.connections) || typeof body.default_idp_id !== "string" ||
        !body.connections.every(c => idpConnection(c) && c.tenant_id === tenant.tenant_id) || new Set(body.connections.map(c => c.idp_id)).size !== body.connections.length ||
        (body.connections.length ? !body.connections.some(c => c.idp_id === body.default_idp_id) : body.default_idp_id !== "")) throw new Error("Invalid provider response");
    if (!current()) return;
    connections = body.connections; defaultID = body.default_idp_id; content.__idpTenant = tenant.tenant_id;
    idpRenderCallbacks(host.__idpCallbacks, body.callback_urls);
    host.__idpAdd.disabled = !!content.__idpPending;
  } catch (e) {
    if (!current()) return;
    idpShowReadError(host, e, {label:bl({en:"Retry",ja:"再試行"}),onClick:()=>renderIdPList(host)});
    idpShowNotice(content, host); return;
  }

  const q = _idpSearch.trim().toLowerCase();
  const filtered = connections.filter((c) => !q ||
    (c.display_name || "").toLowerCase().includes(q) ||
    (c.idp_id || "").toLowerCase().includes(q) ||
    (c.issuer || "").toLowerCase().includes(q));
  if (!connections.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No sign-in providers yet. Add one so your access rules can require it.", ja: "IdP はまだありません。アクセスルールでサインインを求めるには、IdP を追加してください。" })); idpShowNotice(content, host); return; }
  if (!filtered.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No providers match your search.", ja: "一致する IdP はありません。" })); idpShowNotice(content, host); return; }

  const rows = filtered.map((c) => {
    const isDefault = c.idp_id === defaultID;
    // The server keeps the default while others exist; the button says so instead of being refused.
    const lockedDefault = isDefault && connections.length > 1;
    const nameCell = [el("strong", { text: c.display_name || c.idp_id }), el("div", { class: "ui-view-desc" }, el("code", { text: c.idp_id }))];
    if (isDefault) nameCell.splice(1, 0, document.createTextNode(" "), uiBadge(bl({ en: "Default", ja: "既定" }), "ok"));
    if (c.device_user_bindings?.length) nameCell.push(el("div",{class:"ui-view-desc",text:bl({en:c.device_user_bindings.length+" device users assigned",ja:"端末のアカウントを"+c.device_user_bindings.length+"件割り当て済み"})}));
    const actions = [];
    if (!isDefault) actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Set default", ja: "既定にする" }), disabled:content.__idpPending ? true : null, onClick: () => setIdpDefault(c, host) }), document.createTextNode(" "));
    actions.push(
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Test", ja: "接続テスト" }), onClick: () => testIdp(c) }), document.createTextNode(" "),
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), disabled:content.__idpPending ? true : null, onClick: () => openIdpForm(content, c) }), document.createTextNode(" "),
      el("span", { title: lockedDefault ? bl(IDP_DEFAULT_LOCKED) : null }, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }),
        title: lockedDefault ? bl(IDP_DEFAULT_LOCKED) : null, "data-idp-delete": c.idp_id,
        disabled: (content.__idpPending || lockedDefault) ? true : null, onClick: () => removeIdp(c, host) })),
    );
    // A provider with no verified domain refuses every sign-in (the domain check fails closed), so the list says so.
    const domainsCell = (c.verified_domains && c.verified_domains.length)
      ? el("td", { class: "ui-view-desc", text: c.verified_domains.join(", ") })
      : el("td", {}, uiBadge(bl({ en: "None: nobody can sign in", ja: "未設定（誰もサインインできません）" }), "warn"));
    return el("tr", {}, [
      el("td", {}, nameCell),
      el("td", { text: idpTypeLabel(c.type) }),
      el("td", { class: "ui-view-desc", text: c.issuer || "—" }),
      domainsCell,
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });
  if (!current()) return;
  host.innerHTML = "";
  idpShowNotice(content, host);
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Provider", ja: "IdP" }),
      bl({ en: "Type", ja: "種類" }),
      bl({ en: "Issuer", ja: "発行者" }),
      bl({ en: "Verified domains", ja: "検証済みドメイン" }),
      bl({ en: "Actions", ja: "操作" }),
    ].map((x, i) => el("th", i === 4 ? { class: "ui-row-actions", text: x } : { text: x })))),
    el("tbody", {}, rows),
  ]));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing " + filtered.length + " / " + connections.length, ja: connections.length + "件中" + filtered.length + "件を表示" }) }));
}

async function idpRowChange(c, host, remove) {
  const content = host.__idpContent;
  if (content.__idpPending) return;
  content.__idpPending = true;
  const controls = content.querySelectorAll("button"); controls.forEach(b => { b.disabled = true; });
  try {
    // Deleting also deletes the device user assignments made under this provider (the help says so too).
    const assigned = c.device_user_bindings?.length ? bl({en:"The device user assignments made with this provider are deleted with it. ",ja:"この IdP で行った端末のアカウントの割り当ても削除します。"}) : "";
    if (remove && !await uiConfirm({title:bl({en:"Delete this provider?",ja:"この IdP を削除しますか？"}),
      body:bl({en:"Sign-in rules that name this provider will no longer let anyone sign in. ",ja:"この IdP を指定している「本人確認を求める」のルールでは、誰もサインインできなくなります。"}) + assigned +
        bl({en:"The people imported from this provider are taken off People & Service Accounts (adding the provider again under the same ID and importing brings them back). ",ja:"この IdP から取り込んだユーザーも、「ユーザーとサービスアカウント」の一覧から外します（同じ ID で IdP を追加し直して取り込むと戻ります）。"}) + bl({en:"This cannot be undone.",ja:"元に戻せません。"}),
      confirmLabel:bl({en:"Delete permanently",ja:"削除"}),danger:true})) return;
    let r;
    try { r = await apiFetch(remove ? "DELETE" : "POST", "/admin/idp-connections/" + encodeURIComponent(c.idp_id) + (remove ? "" : "/default"), undefined, "control"); }
    catch (_) { throw new Error(idpUncertain()); }
    if (!r?.ok) throw idpFail(idpError(r), idpServerText(r));
    if (!idpObject(r.body) || r.body.id !== c.idp_id || r.body.status !== (remove ? "deleted" : "default_set")) throw new Error(idpUncertain());
    idpNotice(content, "");
    const leftList = remove && Number.isSafeInteger(r.body.removed_people) ? r.body.removed_people : 0;
    uiToast(!remove ? bl({en:"Default provider updated.",ja:"既定の IdP を変更しました。"})
      : leftList ? bl({en:"Provider deleted; " + leftList + " imported people taken off People & Service Accounts.",ja:"IdP を削除し、取り込んだユーザー" + leftList + "人を「ユーザーとサービスアカウント」から外しました。"})
      : bl({en:"Provider deleted.",ja:"IdP を削除しました。"}), "ok");
  } catch (e) { idpNotice(content, e.message || String(e), e.detail); }
  finally { content.__idpPending = false; controls.forEach(b => { b.disabled = false; }); await renderIdPList(host); }
}
async function setIdpDefault(c, host) { return idpRowChange(c, host, false); }
async function removeIdp(c, host) { return idpRowChange(c, host, true); }

// What each check and its outcome are called on the screen. The Edge sends a code beside its English sentence; the
// sentence stays as the tooltip, because its specifics (an error, a URL) are what an operator fixing it needs.
// A code this table does not know shows the sentence (2026-11-07, three-region acceptance rerun: the results
// read "reachable, 2 RSA key(s)" and "issuer matches, endpoints agree" on a Japanese screen).
const IDP_CHECK_NAMES = {
  jwks: { en: "Signing keys (JWKS)", ja: "署名鍵（JWKS）" },
  discovery: { en: "Discovery document", ja: "OpenID の設定情報" },
  "certificate authority": { en: "Certificate authority", ja: "CA" },
};
function idpCheckName(k) { return IDP_CHECK_NAMES[k.name] ? bl(IDP_CHECK_NAMES[k.name]) : k.name; }
// The endpoints a test finds set differently from the provider's discovery document, by their labels on the form.
const IDP_ENDPOINT_NAMES = {
  authorization_endpoint: { en: "Authorization endpoint", ja: "認可エンドポイント" },
  token_endpoint: { en: "Token endpoint", ja: "トークンエンドポイント" },
  jwks_uri: { en: "JWKS URI", ja: "JWKS の URL" },
};
function idpCheckDetail(k) {
  const differ = Array.isArray(k.differ) ? k.differ.map(d => IDP_ENDPOINT_NAMES[d] ? bl(IDP_ENDPOINT_NAMES[d]) : String(d)).join(bl({ en: ", ", ja: "、" })) : "";
  switch (k.code) {
    case "jwks_ok": return bl({ en: "Reachable, " + k.rsa_keys + " RSA key(s)", ja: "取得できました。RSA の鍵は" + k.rsa_keys + "個です" });
    case "jwks_no_rsa_keys": return bl({ en: "No RSA signing key is published", ja: "RSA の署名鍵が公開されていません" });
    case "jwks_not_configured": return bl({ en: "No JWKS URL is set, and the provider's discovery document gives none", ja: "JWKS の URL が設定されておらず、IdP の OpenID の設定情報にも載っていません" });
    case "jwks_unreachable": return bl({ en: "Not reachable", ja: "接続できません" });
    case "discovery_unreachable": return bl({ en: "Not reachable (not required)", ja: "接続できません（必須ではありません）" });
    case "issuer_mismatch": return bl({ en: "The issuer does not match", ja: "発行者が一致しません" });
    case "issuer_matches": return differ
      ? bl({ en: "The issuer matches; these differ from the provider's: " + differ, ja: "発行者は一致しましたが、次の設定が IdP の設定情報と異なります：" + differ })
      : bl({ en: "The issuer and the endpoints match", ja: "発行者もエンドポイントも一致しました" });
    case "ca_unusable": return bl({ en: "The certificate authority set for this provider cannot be used", ja: "この IdP に設定した CA を使えません" });
    default: return k.detail;
  }
}

// Non-interactive connectivity probe (discovery + JWKS reachable/parseable, issuer match) — no end-user login.
async function testIdp(c) {
  uiToast(bl({ en: "Testing…", ja: "接続をテストしています…" }), "info");
  let res;
  try {
    const r = await apiFetch("GET", "/admin/idp-connections/" + encodeURIComponent(c.idp_id) + "/test", undefined, "control");
    if (!r.ok) {
      const refused = r.status === 403 ? idpReadError(r).message
        : r.status === 404 ? bl({ en: "This provider no longer exists. Reload the list.", ja: "この IdP は見つかりませんでした。一覧を再読み込みしてください。" })
        : bl({ en: "The connection test could not be run. Try again.", ja: "接続テストを実行できませんでした。もう一度試してください。" });
      uiToast(refused, "err"); return;
    }
    res = r.body;
    if (!idpObject(res) || typeof res.ok !== "boolean" || !Array.isArray(res.checks) || !res.checks.length ||
        !res.checks.every(k => idpObject(k) && idpText(k.name) && typeof k.ok === "boolean" && typeof k.detail === "string")) throw new Error("Invalid provider test response");
  } catch (_) { uiToast(bl({ en: "The connection test result could not be read. Try again.", ja: "接続テストの結果を読み込めませんでした。もう一度試してください。" }), "err"); return; }
  const checks = res.checks || [];
  const body = checks.length
    ? [el("table", { class: "ui-table" }, [
        el("thead", {}, el("tr", {}, [bl({ en: "Check", ja: "項目" }), bl({ en: "Result", ja: "結果" })].map((x) => el("th", { text: x })))),
        el("tbody", {}, checks.map((k) => el("tr", {}, [
          el("td", {}, [el("div", { text: idpCheckName(k), title: k.name }),
            k.detail ? el("div", { class: "ui-view-desc", text: idpCheckDetail(k), title: k.detail }) : null]),
          el("td", {}, uiBadge(k.ok ? bl({ en: "OK", ja: "成功" }) : bl({ en: "Failed", ja: "失敗" }), k.ok ? "ok" : "danger")),
        ]))),
      ])]
    : [el("p", { class: "ui-view-desc", text: res.ok ? bl({ en: "All checks passed.", ja: "すべての項目が成功しました。" }) : bl({ en: "The provider did not pass its checks.", ja: "失敗した項目があります。" }) })];
  const m = uiModal({
    title: bl({ en: "Test: ", ja: "接続テスト：" }) + (c.display_name || c.idp_id),
    body: [el("p", { class: "ui-view-desc" }, uiBadge(res.ok ? bl({ en: "Reachable", ja: "接続できました" }) : bl({ en: "Not reachable", ja: "接続できません" }), res.ok ? "ok" : "danger"))].concat(body),
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })],
  });
  uiToast(res.ok ? bl({ en: "Provider reachable.", ja: "IdP に接続できました。" }) : bl({ en: "Provider not reachable.", ja: "IdP に接続できません。" }), res.ok ? "ok" : "err");
}

function openIdpForm(content, existing) {
  if (content.__idpPending || !content.__idpTenant) return;
  existing = existing || null;
  const idF = uiField({ name: "id", label: bl({ en: "Provider ID", ja: "IdP の ID" }), required: true, value: existing ? existing.idp_id : "",
    placeholder: "idp_corp", hint: bl({ en: "A short unique key. Editing an existing provider keeps this fixed.", ja: "ほかと重ならない短い名前です。あとから変えられません。" }),
    validate: (v) => (!/^[A-Za-z0-9_-]+$/.test(v) ? bl({ en: "Use letters, numbers, underscore or hyphen.", ja: "英数字、アンダースコア（_）、ハイフン（-）だけを使えます。" }) : "") });
  if (existing) idF.el.querySelector("input").setAttribute("readonly", "true");
  const nameF = uiField({ name: "name", label: bl({ en: "Display name", ja: "表示名" }), value: existing ? existing.display_name : "", placeholder: bl({ en: "Corporate sign-in", ja: "社内サインイン" }) });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種類" }), type: "select", value: existing ? existing.type : "oidc", options: [
    { value: "oidc", label: idpTypeLabel("oidc") },
    { value: "entra", label: idpTypeLabel("entra") },
    { value: "google", label: idpTypeLabel("google") },
    { value: "okta", label: idpTypeLabel("okta") },
  ] });
  const issuerF = uiField({ name: "issuer", label: bl({ en: "Issuer URL", ja: "発行者の URL" }), required: true, value: existing ? existing.issuer : "", placeholder: "https://login.example.com" });
  // ★ REQUIRED BY THE SERVER, OPTIONAL ON THIS FORM (2026-08-17, walked as a customer administrator). The form
  // marked three fields with an asterisk; filling exactly those and pressing Add produced a toast reading
  // "authorization_endpoint is required" — the server's wire field name, in English, detached from any field,
  // on the last step of a customer finishing their own setup. The neighbouring token endpoint says it is
  // discovered automatically, which makes the omission read as deliberate.
  //
  // Marking it required is the honest half: the form now refuses before the request, in this console's words,
  // against the field. (Discovering it from the issuer is the better answer and belongs on the server, which
  // already fetches /.well-known/openid-configuration to VERIFY a connection — see idp_connection_check.go.)
  const authzF = uiField({ name: "authz", label: bl({ en: "Authorization endpoint", ja: "認可エンドポイント" }), required: true, value: existing ? existing.authorization_endpoint : "", placeholder: "https://login.example.com/authorize", hint: bl({ en: "Your provider's sign-in URL. Usually the issuer with /authorize or /protocol/openid-connect/auth on the end.", ja: "サインインの画面の URL です。多くの場合、発行者の URL の末尾に /authorize や /protocol/openid-connect/auth を付けたものです。" }) });
  const tokenF = uiField({ name: "token", label: bl({ en: "Token endpoint (optional)", ja: "トークンエンドポイント（任意）" }), value: existing ? existing.token_endpoint : "", placeholder: "https://login.example.com/token", hint: bl({ en: "Left blank, it is discovered automatically.", ja: "空欄のときは、自動で調べます。" }) });
  const jwksF = uiField({ name: "jwks", label: bl({ en: "JWKS URI (optional)", ja: "JWKS の URL（任意）" }), value: existing ? existing.jwks_uri : "", placeholder: "https://login.example.com/keys", hint: bl({ en: "Left blank, it is discovered automatically.", ja: "空欄のときは、自動で調べます。" }) });
  const clientF = uiField({ name: "client", label: bl({ en: "Client ID", ja: "クライアント ID" }), required: true, value: existing ? existing.client_id : "" });
  const secretF = uiField({ name: "secret", label: bl({ en: "Client secret", ja: "クライアントシークレット" }), type: "password", value: "",
    placeholder: existing ? bl({ en: "Leave blank to keep current secret", ja: "空欄なら、いまのシークレットのままです" }) : "",
    hint: bl({ en: "Write-only — it is never shown again.", ja: "保存したあとは表示されません。" }) });
  // ★ REQUIRED, THOUGH THE FORM SAID OPTIONAL (0.5.2, found writing the help). A sign-in is accepted only from a
  // domain listed here, and with none listed every sign-in is refused (the domain check fails closed), while the
  // connection test still passes. So the form asks for at least one domain, and only domains.
  const domainsF = uiField({ name: "domains", label: bl({ en: "Verified domains", ja: "検証済みドメイン" }), required: true, value: existing ? (existing.verified_domains || []).join(", ") : "", placeholder: "example.com, corp.example.com",
    hint: bl({ en: "Comma-separated. Only users in one of these domains can sign in with this provider.", ja: "カンマで区切って入力します。この IdP でサインインできるのは、これらのドメインのユーザーだけです。" }),
    validate: (v) => {
      const domains = idpDomains(v);
      if (!domains.length) return bl({ en: "Enter at least one domain.", ja: "ドメインを1つ以上入力してください。" });
      if (domains.some(d => /[\s@\/:]/.test(d) || d.startsWith(".") || d.endsWith("."))) return bl({ en: "Enter domains only, such as example.com, separated by commas.", ja: "example.com のように、ドメインだけをカンマで区切って入力してください。" });
      return "";
    } });
  const domainModeF = uiField({ name: "domainmode", label: bl({ en: "Domain match", ja: "照合するドメイン" }), type: "select", value: existing ? existing.domain_mode : "email_domain", options: [
    { value: "email_domain", label: idpDomainModeLabel("email_domain") },
    { value: "google_hd", label: idpDomainModeLabel("google_hd") },
  ] });
  // Advanced: custom assurance/identity claim names — for a provider that carries them under non-standard names
  // (e.g. Microsoft Entra Conditional Access uses "acrs"). Blank = the standard acr / amr / groups / hd.
  const acrF = uiField({ name: "acr", label: bl({ en: "Assurance claim (optional)", ja: "保証レベルのクレーム（任意）" }), value: existing ? existing.acr_claim : "", placeholder: "acr", hint: bl({ en: "e.g. acrs for Microsoft Entra. Blank = standard acr.", ja: "例：Microsoft Entra では acrs。空欄のときは、標準の acr を使います。" }) });
  const amrF = uiField({ name: "amr", label: bl({ en: "Methods claim (optional)", ja: "認証方式のクレーム（任意）" }), value: existing ? existing.amr_claim : "", placeholder: "amr" });
  const groupsF = uiField({ name: "groups", label: bl({ en: "Groups claim (optional)", ja: "グループのクレーム（任意）" }), value: existing ? existing.groups_claim : "", placeholder: "groups" });
  const hdF = uiField({ name: "hd", label: bl({ en: "Hosted-domain claim (optional)", ja: "ホストドメインのクレーム（任意）" }), value: existing ? existing.hosted_domain_claim : "", placeholder: "hd" });
  // ★★★ A PROVIDER THE PUBLIC WEB DOES NOT VOUCH FOR (2026-09-03). This deployment does not only send a
  // browser to the provider: it calls it itself, for the token exchange and for the signing keys. Those calls
  // verify the provider's certificate, and until this field existed they could only verify it against the
  // public web's authorities — so a provider inside the organization's own network could be described here in
  // full and never complete a sign-in.
  const caF = uiField({ name: "ca", label: bl({ en: "Certificate authority (optional)", ja: "CA の証明書（任意）" }),
    type: "textarea", value: existing ? (existing.ca_pem || "") : "",
    placeholder: "-----BEGIN CERTIFICATE-----",
    hint: bl({ en: "Only for a provider inside your own network. Paste the certificate of whoever issues its TLS certificate. Blank means it is one the public internet already trusts, which is the case for Entra, Okta and Google.",
               ja: "社内のネットワークにある IdP のときだけ使います。その IdP の TLS 証明書を発行した CA の証明書を貼り付けてください。空欄のときは、一般に信頼されている CA が発行した証明書かどうかを確かめます（Entra、Okta、Google はこちらです）。" }) });

  // These are explicit operator assignments. The browser's first sign-in,
  // email address and endpoint display name must never become an assignment.
  const bindingsHost = el("div", {});
  const guidedHost = el("div", {});
  const bindingRows = [];
  const addBindingRow = (binding = {}) => {
    const device = uiField({name:"binding-device",label:bl({en:"Device ID",ja:"端末 ID"}),required:true,value:binding.device_id || ""});
    const principal = uiField({name:"binding-principal",label:bl({en:"OS account ID",ja:"OS アカウントの ID"}),required:true,value:binding.os_principal || "",placeholder:"windows:S-1-5-21-… / macos:xxxxxxxx-…"});
    const subject = uiField({name:"binding-subject",label:bl({en:"OIDC subject (sub)",ja:"OIDC のユーザー識別子（sub）"}),required:true,value:binding.subject || ""});
    const row = {device,principal,subject,provider:binding.provider_id || ""};
    const remove = el("button",{class:"ui-btn ui-btn-sm ui-btn-danger",text:bl({en:"Remove assignment",ja:"割り当てを外す"}),onClick:()=>{
      const index = bindingRows.indexOf(row);
      if (index >= 0) bindingRows.splice(index,1);
      bindingsHost.removeChild(item);
    }});
    const item = el("div",{class:"ui-card"},[device.el,principal.el,subject.el,remove]);
    bindingRows.push(row);
    bindingsHost.appendChild(item);
  };
  (existing?.device_user_bindings || []).forEach(addBindingRow);
  const addBinding = el("button",{class:"ui-btn ui-btn-sm",text:bl({en:"Advanced: enter verified IDs",ja:"ID を直接入力"}),onClick:()=>addBindingRow()});
  let guidedPending = false;
  const guidedButton = el("button",{class:"ui-btn ui-btn-sm",text:bl({en:"+ Choose observed account and IdP user",ja:"+ 端末のアカウントと IdP のユーザーを選ぶ"}),onClick:async()=>{
    if (guidedPending || pending || closed) return;
    const provider = idF.get();
    if (!provider) { guidedHost.textContent = bl({en:"Enter the provider ID first.",ja:"先に IdP の ID を入力してください。"}); return; }
    guidedPending = true;
    guidedButton.disabled = true;
    guidedHost.textContent = bl({en:"Loading candidates…",ja:"候補を読み込み中…"});
    try {
      const {accounts,people,fleetWide} = await idpAssignmentCandidates(tenant, provider);
      if (closed) return;
      if (idF.get() !== provider) { guidedHost.textContent = bl({en:"Provider ID changed. Load the candidates again.",ja:"IdP の ID が変わりました。候補を読み込み直してください。"}); return; }
      guidedHost.textContent = "";
      if (!accounts.length || !people.length) {
        guidedHost.textContent = bl({en:"Assigning needs both an observed device account and an active user imported from this provider, and at least one of them is missing. Import its directory under the provider ID, or use the advanced verified-ID form.",ja:"割り当てには、端末で見つかったアカウントと、この IdP から取り込んだ有効なユーザーの両方が必要ですが、少なくとも一方がありません。この IdP の ID を取り込み元に指定して名簿を取り込むか、「ID を直接入力」を使ってください。"});
        return;
      }
      const deviceChoice = uiField({name:"observed-account",label:bl({en:"Observed device account",ja:"端末で見つかったアカウント"}),type:"select",options:accounts.map((a,i)=>({value:String(i),label:a.display_name+" · "+a.device_id+(idpObservedTime(a.observed_at) ? " · "+idpObservedTime(a.observed_at) : "")}))});
      const personChoice = uiField({name:"directory-person",label:bl({en:"IdP directory user",ja:"IdP のユーザー"}),type:"select",options:people.map((p,i)=>({value:String(i),label:(p.display_name || p.email || p.subject)+" · "+p.source}))});
      const choose = el("button",{class:"ui-btn ui-btn-sm ui-btn-primary",text:bl({en:"Add selected assignment",ja:"選んだ割り当てを追加"}),onClick:()=>{
        if (pending || closed || idF.get() !== provider) return;
        const account = accounts[Number(deviceChoice.get())], person = people[Number(personChoice.get())];
        if (!account || !person) return;
        addBindingRow({device_id:account.device_id,os_principal:account.os_principal,subject:person.subject,provider_id:provider});
        guidedHost.textContent = "";
      }});
      guidedHost.appendChild(el("div",{class:"ui-card"},[
        el("p",{class:"ui-view-desc",text:bl({en:"Review both identities before assigning. Observed names do not prove that they are the same person.",ja:"割り当てる前に、両方が同じ人かを確かめてください。名前が同じでも、同じ人とは限りません。"})}),
        !fleetWide ? el("p",{class:"ui-view-desc",text:bl({en:"Only local device observations are currently available.",ja:"いまは、このサーバーが見た端末のアカウントだけを表示しています。"})}) : null,
        deviceChoice.el,personChoice.el,choose,
      ]));
    } catch (_) {
      if (!closed) guidedHost.textContent = bl({en:"Candidate lists are unavailable. No assignment was made.",ja:"候補を読み込めませんでした。割り当ては変わっていません。"});
    } finally { guidedPending = false; guidedButton.disabled = false; }
  }});

  const submit = el("button", { class: "ui-btn ui-btn-primary", text: existing ? bl({ en: "Save changes", ja: "保存" }) : bl({ en: "Add provider", ja: "IdP を追加" }) });
  const error = el("div", {class:"ui-field-error-msg",role:"alert",style:"display:block;white-space:pre-wrap"});
  let pending = false, closed = false, completed = false;
  const tenant = content.__idpTenant;
  const m = uiModal({
    onClose:()=>{ closed = true; if (pending && !completed) { idpNotice(content, idpUncertain()); idpRefresh(content); } },
    title: existing ? bl({ en: "Edit sign-in provider", ja: "IdP を編集" }) : bl({ en: "Add a sign-in provider", ja: "IdP を追加" }),
    body: [
      idF.el, nameF.el, typeF.el, issuerF.el, authzF.el, tokenF.el, jwksF.el, clientF.el, secretF.el, domainsF.el, domainModeF.el,
      el("p", { class: "ui-view-desc", text: bl({ en: "Advanced claim mapping", ja: "詳細設定：クレームの名前" }) }),
      acrF.el, amrF.el, groupsF.el, hdF.el, caF.el,
      el("p", { class: "ui-view-desc", text: bl({en:"Device users are assigned to an exact OIDC sub. Use the endpoint's OS UUID or SID, never an email or display name. Removing an assignment invalidates its previous approvals.",ja:"端末のアカウントを、IdP のユーザーの sub に割り当てます。端末のアカウントは OS アカウントの ID で指定し、メールアドレスや表示名は使わないでください。割り当てを外すと、それまでの承認は無効になります。"}) }),
      bindingsHost, guidedButton, guidedHost, addBinding, error,
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    if (pending || closed || content.__idpPending) return;
    if (![idF,issuerF,authzF,clientF,domainsF].map(f => f.validate()).every(Boolean)) return;
    // ★ Said here, in the reader's words (0.5.2 walk, 2026-12-11): the server refuses a URL that is not https with
    // an English sentence, and that sentence was the whole message on a Japanese screen.
    if (![issuerF, authzF, tokenF, jwksF].map(idpRequireHTTPS).every(Boolean)) return;
    error.textContent = ""; error.title = "";
    if (!bindingRows.every(row => [row.device,row.principal,row.subject].map(f => f.validate()).every(Boolean))) return;
    if (bindingRows.some(row => row.provider && row.provider !== idF.get())) {
      error.textContent = bl({en:"Provider ID changed after an assignment was selected. Remove that assignment and choose again.",ja:"割り当てを選んだあとで IdP の ID が変わりました。その割り当てを外して、選び直してください。"});
      return;
    }
    const bindings = bindingRows.map(row => ({device_id:row.device.get(),os_principal:row.principal.get(),subject:row.subject.get()}));
    const keys = bindings.map(b => b.device_id + "\u0000" + b.os_principal);
    if (new Set(keys).size !== keys.length || bindings.some(b => !/^(windows:S-1-[0-9-]+|macos:[0-9a-f-]{36})$/.test(b.os_principal))) {
      error.textContent = bl({en:"Each device and OS account must be unique. Use the exact Windows SID or macOS account UUID.",ja:"同じ端末と OS アカウントの組み合わせは、1つだけにしてください。OS アカウントの ID は、windows:S-1-… または macos:… の形で、正確に入力してください。"});
      return;
    }
    const body = {
      tenant_id: tenant,
      idp_id: idF.get(),
      display_name: nameF.get(),
      type: typeF.get(),
      issuer: issuerF.get(),
      authorization_endpoint: authzF.get(),
      token_endpoint: tokenF.get(),
      jwks_uri: jwksF.get(),
      client_id: clientF.get(),
      domain_mode: domainModeF.get(),
      verified_domains: idpDomains(domainsF.get()),
      // Not on the form: every sign-in uses PKCE. Sent back as stored so a save changes nothing it does not show.
      use_pkce: !!(existing && existing.use_pkce),
      acr_claim: acrF.get(),
      amr_claim: amrF.get(),
      groups_claim: groupsF.get(),
      hosted_domain_claim: hdF.get(),
      ca_pem: caF.get(),
    };
    if (secretF.get()) body.client_secret = secretF.get();
    const originalBindings = idpBindingRows(existing);
    if (!idpBindingsEqual(bindings, originalBindings)) body.device_user_bindings = bindings;
    const controls = m.el.querySelectorAll("input,select,textarea,button");
    pending = true; content.__idpPending = true; controls.forEach(c => { c.disabled = true; });
    try {
      let r;
      try { r = await apiFetch("POST", "/admin/idp-connections", body, "control"); }
      catch (_) { throw new Error(idpUncertain()); }
      idpConfirmConnection(r, body, bindings);
      completed = true; idpNotice(content, "");
      if (!closed) { m.close(); uiToast(existing ? bl({en:"Provider saved.",ja:"IdP を保存しました。"}) : bl({en:"Provider added.",ja:"IdP を追加しました。"}), "ok"); }
    } catch (e) { const message = e.message || String(e); idpNotice(content, message, e.detail); if (!closed) { error.textContent = message; error.title = e.detail || ""; } }
    finally {
      pending = false; content.__idpPending = false; controls.forEach(c => { c.disabled = false; });
      if (closed) idpRefresh(content);
    }
  });
  (existing ? nameF : idF).focus();
}
