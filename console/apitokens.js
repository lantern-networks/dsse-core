"use strict";

// apitokens.js — "API Tokens & Roles" on the shared ui.js pattern (control plane). List + create (name + role)
// + rotate + revoke, with the secret shown ONCE in a copy-now modal. Replaces the raw-JSON tokens card.
// Backend (control plane): GET /admin/api-tokens -> {tokens:[…]}, POST /admin/api-tokens {name,roles},
// POST /admin/api-tokens/{id}/rotate, POST /admin/api-tokens/{id}/revoke.

const _TOK_PLANE = "control";
let _tokSearch = "";
// Shared across list reloads: allow only one confirmation/request for the same token at a time.
const _tokPendingActions = new Set();

async function withTokenAction(id, action) {
  if (_tokPendingActions.has(id)) return;
  _tokPendingActions.add(id);
  try { return await action(); }
  finally { _tokPendingActions.delete(id); }
}

// apiFetch reads the current tenant and connection at send time. A dialog must retain its opening context.
function tokenActionContext(host, watchContents = false, requireConnected = true) {
  const context = () => [typeof idpSession === "undefined" ? null : idpSession,
    typeof operateTenant === "undefined" ? "" : operateTenant,
    typeof baseForPlane === "function" ? baseForPlane(_TOK_PLANE) : "",
    typeof localStorage === "undefined" ? "" : localStorage.getItem("adminToken") || "",
    watchContents ? host.__tokenView : null, watchContents ? host.firstChild : null];
  const opened = context();
  return () => (!requireConnected || host.isConnected !== false) && context().every((value, i) => value === opened[i]);
}

function tokenResultContextChanged() {
  uiToast(bl({ en: "The login, tenant, or connection changed. Token creation or rotation may have completed. Return to the original context, check the token list, and revoke or rotate the token if needed; its secret cannot be retrieved again.",
    ja: "サインインしている人、テナント、または接続先が変わりました。トークンはすでに作成または再発行されている可能性があります。元のテナントに戻って一覧を確かめ、必要なら失効または再発行してください。シークレットは、もう一度表示できません。" }), "err");
}

function tokenContextChanged() {
  uiToast(bl({ en: "The page, tenant, or connection changed. Reopen the token list to check the result before continuing.",
    ja: "画面、テナント、または接続先が変わりました。トークンの一覧を開き直して、状態を確かめてから操作してください。" }), "err");
}

function renderApiTokensView(content) {
  content.__tokenView = (content.__tokenView || 0) + 1;
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "API Tokens & Roles", ja: "API トークンとロール" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "Tokens for programmatic access, each limited to a role. A token's secret is shown only once when created or rotated.", ja: "スクリプトやほかのシステムから API を使うためのトークンです。トークンごとに、できる操作をロールで決めます。シークレットは、作成と再発行のときに一度だけ表示されます。" }) }),
    ]),
    // Creating, rotating and revoking need admin.api_tokens.write; a role that can only read the list (Auditor) is
    // not offered buttons the server refuses.
    tokMayWrite() ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Create token", ja: "+ トークンを作成" }), onClick: () => openTokenForm(content) }) : null,
  ]));
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search tokens…", ja: "トークンを検索…" }) });
  search.value = _tokSearch;
  const host = el("div", {});
  search.addEventListener("input", () => { _tokSearch = search.value; renderTokList(host); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderTokList(host) })]));
  content.appendChild(host);
  renderTokList(host);
}

async function renderTokList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let tokens;
  try {
    const r = await apiFetch("GET", "/admin/api-tokens", undefined, _TOK_PLANE);
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 403
        ? bl({ en: "You don't have permission to view API tokens.", ja: "API トークンの一覧を見る権限がありません。" })
        : bl({ en: "The API tokens could not be read.", ja: "API トークンの一覧を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderTokList(host) });
      return;
    }
    tokens = (r.body && r.body.tokens) || [];
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderTokList(host) }); return; }
  const q = _tokSearch.trim().toLowerCase();
  // A role is found by the name on screen (監査者) as well as by its identifier.
  const filtered = tokens.filter((t2) => !q || (t2.name || "").toLowerCase().includes(q) || (Array.isArray(t2.roles) ? t2.roles.map((x) => x + " " + tokRoleLabel(x)).join(" ") : "").toLowerCase().includes(q));
  if (!tokens.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No API tokens yet. Create one for a script or integration.", ja: "API トークンはまだありません。スクリプトやほかのシステムとの連携に使うときは、作成してください。" })); return; }
  if (!filtered.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No matches.", ja: "一致するトークンはありません。" })); return; }
  const mayWrite = tokMayWrite();
  const rows = filtered.map((t2) => {
    const id = t2.id || t2.token_id || "";
    const revoked = t2.status === "revoked" || t2.revoked === true;
    // ★ A TOKEN PAST ITS EXPIRY IS NOT 有効. Tokens end after 90 days unless given another end, and the server
    // marks one expired only when it is next presented; an unused expired token kept reading "Active", with no
    // date anywhere on the screen.
    const expired = !revoked && (t2.status === "expired" || (!!t2.expires_at && Date.parse(t2.expires_at) <= Date.now()));
    const actions = el("div", { class: "ui-row-actions" });
    if (!revoked && mayWrite) {
      actions.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Rotate", ja: "再発行" }), onClick: () => rotateToken(id, host) }));
      actions.appendChild(document.createTextNode(" "));
      actions.appendChild(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Revoke", ja: "失効" }), onClick: () => revokeToken(id, t2.name, host) }));
    }
    return el("tr", {}, [
      // The id stays on hover, where it matches the log's record of this token; it is not the token's name (0.5.2 walk).
      el("td", {}, el("strong", { text: t2.name || id, title: id })),
      el("td", {}, uiBadge(Array.isArray(t2.roles) ? t2.roles.map(tokRoleLabel).join(bl({ en: ", ", ja: "、" })) : "—", "off")),
      el("td", {}, uiBadge(revoked ? bl({ en: "Revoked", ja: "失効済み" }) : expired ? bl({ en: "Expired", ja: "期限切れ" }) : bl({ en: "Active", ja: "有効" }),
        revoked ? "danger" : expired ? "warn" : "ok")),
      el("td", { class: "ui-view-desc", text: t2.expires_at && !revoked ? window.dsseFormatTime(t2.expires_at) : "—" }),
      el("td", { class: "ui-view-desc", text: t2.created_at ? window.dsseFormatTime(t2.created_at) : "—" }),
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Token", ja: "トークン" }), bl({ en: "Role", ja: "ロール" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Expires", ja: "有効期限" }), bl({ en: "Created", ja: "作成日時" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

async function loadRoleOptions() {
  const r = await apiFetch("GET", "/admin/rbac/catalog", undefined, _TOK_PLANE);
  const roles = r.body && r.body.api_token_roles;
  if (!r.ok || !Array.isArray(roles) || !roles.length || roles.some(x=>!x || typeof x.role !== "string" || !x.role)) throw new Error("Role catalog is unavailable");
  const preferred = r.body.api_token_default_role;
  // ★ Inside a tenant, a token is that tenant's: the deployment-wide operator roles are not offered there
  // (0.5.2 walk, 2026-12-11). The server refuses a role the minting administrator does not hold either way.
  const insideTenant = typeof operateTenant !== "undefined" && !!operateTenant;
  // ★ AND ONLY ROLES THE CALLER HOLDS. The server refuses a token any role whose permissions its maker does not
  // hold (adminRolesBeyondPrincipal), so a tenant's administrator was offered the operator role and refused in
  // English. Compared by permission, as the server compares, from the permissions the catalog lists per role.
  const held = (typeof idpSession === "undefined" || !idpSession) ? null : idpSession.permissions;
  const holds = x => !Array.isArray(held) || held.includes("*") || !Array.isArray(x.permissions) || x.permissions.every(p => held.includes(p));
  const ordered = [...roles.filter(x=>x.role === preferred), ...roles.filter(x=>x.role !== preferred)]
    .filter(x => !(insideTenant && (x.role === "super_admin" || x.role === "owner")))
    .filter(holds);
  if (!ordered.length) throw new Error("Role catalog is unavailable");
  return ordered.map(x=>({value:x.role,label:tokRoleLabel(x.role)}));
}

// A role by the name the Administrators screen gives it (0.5.2 walk: the picker and the list read "auditor").
// A token's only administrator role is "admin" (there is no tenant_admin for tokens), so here it is 「管理者」, not
// the Administrators screen's 「管理者（以前のロール）」, which would read as one not to choose (reader of 12-11).
function tokRoleLabel(role) {
  if (role === "admin") return bl({ en: "Administrator", ja: "管理者" });
  return typeof roleLabelBL === "function" ? roleLabelBL(role) : role;
}

async function openTokenForm(content) {
  const current = tokenActionContext(content, true);
  // A submitted secret belongs to the login/tenant/connection, not to the lifetime of its form.
  const sameRecipient = tokenActionContext(content, false, false);
  let closed = false;
  let options;
  try { options = await loadRoleOptions(); }
  catch (e) { uiToast(bl({en:"Could not load token roles. Try again.",ja:"トークンに付けるロールの一覧を読み込めませんでした。もう一度試してください。"}),"err"); return; }
  if (!current()) { tokenContextChanged(); return; }
  const nameF = uiField({ name: "name", label: bl({ en: "Token name", ja: "トークン名" }), required: true, placeholder: bl({ en: "e.g. ci-pipeline", ja: "例：ci-pipeline" }) });
  const roleF = uiField({ name: "role", label: bl({ en: "Role", ja: "ロール" }), type: "select", value: options[0].value, options, hint: bl({ en: "What this token is allowed to do.", ja: "このトークンでできる操作です。" }) });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create token", ja: "トークンを作成" }) });
  const m = uiModal({ title: bl({ en: "Create an API token", ja: "API トークンを作成" }), body: [nameF.el, roleF.el], footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit], onClose: () => { closed = true; } });
  submit.addEventListener("click", async () => {
    if (closed || submit.disabled) return;
    if (!current()) { tokenContextChanged(); return; }
    if (!nameF.validate()) return;
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/api-tokens", { name: nameF.get(), roles: [roleF.get()] }, _TOK_PLANE);
      if (!sameRecipient()) { tokenResultContextChanged(); return; }
      if (!r.ok) { submit.disabled = false; const msg = tokRefusal(r); nameF.setError(msg); uiToast(msg, "err"); return; }
      m.close();
      showSecretOnce(r.body, bl({ en: "Token created", ja: "トークンを作成しました" }));
      if (current()) renderApiTokensView(content);
    } catch (e) { submit.disabled = false; uiToast(tokRefusal({ ok: false, status: 0 }), "err"); }
  });
  nameF.focus();
}

// tokMayWrite: may the signed-in administrator create, rotate and revoke tokens? Unknown answers yes; the server
// decides.
function tokMayWrite() {
  if (typeof adminSessionMay === "function") return adminSessionMay("admin.api_tokens.write");
  const held = (typeof idpSession === "undefined" || !idpSession) ? null : idpSession.permissions;
  return !Array.isArray(held) || held.includes("*") || held.includes("admin.api_tokens.write");
}

// tokRefusal says why the server refused a token request, in the reader's language.
function tokRefusal(r) {
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  if (/a token cannot be given a role you do not hold yourself/.test(said)) {
    return bl({ en: "A token cannot be given a role you do not hold yourself.", ja: "自分が持っていないロールは、トークンに付けられません。" });
  }
  if (/creation is not allowed from admin api token authentication/.test(said)) {
    return bl({ en: "A token cannot be created while signed in with an API token.", ja: "API トークンで操作しているときは、トークンを作成できません。" });
  }
  if (/allowed only for the authenticating token/.test(said)) {
    return bl({ en: "Signed in with an API token, only that token itself can be rotated or revoked.", ja: "API トークンで操作しているときは、そのトークン以外を再発行したり、失効させたりできません。" });
  }
  if (/api token name is required/.test(said)) return bl({ en: "Enter a token name.", ja: "トークン名を入力してください。" });
  if (/no such role/.test(said)) return bl({ en: "This role cannot be given to a token.", ja: "このロールは、トークンに付けられません。" });
  if (/ is revoked$/.test(said)) return bl({ en: "This token is already revoked.", ja: "このトークンは失効済みです。" });
  if (r && r.status === 404 && / is absent$/.test(said)) {
    return bl({ en: "This token is no longer there. Reload the list.", ja: "このトークンは見つかりませんでした。一覧を再読み込みしてください。" });
  }
  // Every caller is a change: a server error or no answer may have been applied, and says only that.
  if (typeof adminOutcomeUnknown === "function" && adminOutcomeUnknown(r)) return adminUnknownOutcome(r);
  if (typeof adminRefusalText === "function") return adminRefusalText(r);
  return bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" });
}

// showSecretOnce surfaces a freshly-issued secret in a copy-now modal (it cannot be retrieved again).
function showSecretOnce(body, title) {
  const secret = body && body.raw_token;
  if (typeof secret !== "string" || !secret) { uiToast(bl({en:"The token secret could not be retrieved. Check the token list before creating or rotating again.",ja:"トークンのシークレットを受け取れませんでした。作成や再発行をもう一度行う前に、一覧でトークンの状態を確かめてください。"}), "err"); return; }
  const m = uiModal({ title: title,
    body: [el("p", { class: "ui-view-desc", text: bl({ en: "Copy this secret now — it will not be shown again.", ja: "このシークレットを、いまコピーしてください。あとからは表示できません。" }) }), el("div", { class: "ui-preview", text: String(secret) })],
    footer: [el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Done", ja: "閉じる" }), onClick: () => m.close() })] });
}

async function rotateToken(id, host) {
  return withTokenAction(id, async () => {
    const current = tokenActionContext(host);
    const sameRecipient = tokenActionContext(host, false, false);
    const ok = await uiConfirm({ title: bl({ en: "Rotate this token?", ja: "このトークンを再発行しますか？" }), body: bl({ en: "Issues a new secret and invalidates the old one. Anything using the old secret stops working until updated.", ja: "新しいシークレットを発行し、いまのシークレットは使えなくなります。いまのシークレットを使っているスクリプトや連携は、新しいシークレットに置き換えるまで動きません。" }), confirmLabel: bl({ en: "Rotate", ja: "再発行" }), danger: true });
    if (!ok) return;
    if (!current()) { tokenContextChanged(); return; }
    let r; try { r = await apiFetch("POST", "/admin/api-tokens/" + encodeURIComponent(id) + "/rotate", {}, _TOK_PLANE); } catch (e) { uiToast(bl({en:"Rotation could not be confirmed. Reload the list before retrying.",ja:"再発行できたかどうか確かめられませんでした。一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。"}),"err"); return; }
    if (!sameRecipient()) { tokenResultContextChanged(); return; }
    if (!r.ok) { uiToast(tokRefusal(r), "err"); return; }
    showSecretOnce(r.body, bl({ en: "Token rotated", ja: "トークンを再発行しました" }));
    if (current()) renderTokList(host);
  });
}

async function revokeToken(id, name, host) {
  return withTokenAction(id, async () => {
    const current = tokenActionContext(host);
    const ok = await uiConfirm({ title: bl({ en: "Revoke this token?", ja: "このトークンを失効させますか？" }), body: bl({ en: "\"" + (name || id) + "\" stops working immediately and cannot be restored.", ja: "「" + (name || id) + "」はすぐに使えなくなります。元に戻せません。" }), confirmLabel: bl({ en: "Revoke", ja: "失効" }), danger: true });
    if (!ok) return;
    if (!current()) { tokenContextChanged(); return; }
    let r; try { r = await apiFetch("POST", "/admin/api-tokens/" + encodeURIComponent(id) + "/revoke", {}, _TOK_PLANE); } catch (e) { uiToast(bl({en:"Revocation could not be confirmed. Reload the list before retrying.",ja:"トークンが失効したかどうか確かめられませんでした。一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。"}),"err"); return; }
    if (!current()) { tokenContextChanged(); return; }
    if (!r.ok) { uiToast(tokRefusal(r), "err"); return; }
    uiToast(bl({ en: "Token revoked.", ja: "トークンを失効させました。" }), "ok");
    renderTokList(host);
  });
}
