"use strict";

// administrators.js — "Administrators" view: the administrators of the CURRENT tenant (the backend scopes every
// call to the caller's tenant). List / invite / suspend / reactivate / change roles / remove, on the shared
// ui.js pattern. Part of the multi-tenant Admin Console (Phase 1).
// Backend: GET /admin/admins -> {admins:[{principal_id,email,roles,status,created_at,last_login_at,activated}]},
// POST /admin/admins/invite {email,roles}, POST /admin/admins/{id}/suspend|reactivate,
// POST /admin/admins/{id}/roles {roles}, DELETE /admin/admins/{id}. Assignable roles from /admin/rbac/catalog.

let _adminRolesCache = null;

// Modal confirmation and role loading can outlive the tenant in which an
// administrator row was opened. Never send the resulting write to a newly
// selected organization.
function administratorActionContext(host) {
  const tenant = typeof operateTenant === "undefined" ? null : operateTenant;
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const token = typeof localStorage === "undefined" ? "" : localStorage.getItem("adminToken") || "";
  return () => (host?.isConnected !== false) &&
    (typeof operateTenant === "undefined" ? null : operateTenant) === tenant &&
    (typeof idpSession === "undefined" ? null : idpSession) === session &&
    (typeof localStorage === "undefined" ? "" : localStorage.getItem("adminToken") || "") === token;
}

function administratorContextChanged() {
  uiToast(bl({en:"The login or tenant changed. Reopen the administrator list before continuing.",
    ja:"サインインしている人か、テナントが変わりました。管理者の一覧を開き直してから操作してください。"}), "err");
}

function roleLabelBL(role) {
  const m = {
    super_admin: { en: "Operator (cross-tenant)", ja: "オペレーター（全テナント）" },
    owner: { en: "Owner", ja: "オーナー" },
    tenant_admin: { en: "Administrator", ja: "管理者" },
    admin: { en: "Administrator (legacy name)", ja: "管理者（以前のロール）" },
    analyst: { en: "Analyst", ja: "アナリスト" },
    approver: { en: "Approver", ja: "承認者" },
    auditor: { en: "Auditor", ja: "監査者" },
  };
  return m[role] ? bl(m[role]) : role;
}

async function loadAssignableRoles() {
  if (_adminRolesCache) return _adminRolesCache;
  const fallback = ["tenant_admin", "admin", "analyst", "approver", "auditor"];
  try {
    const r = await apiFetch("GET", "/admin/rbac/catalog");
    // One key, the one the route sends. The `|| r.body.APITokenRoles` that used to sit here was the Go FIELD
    // name, which never appears on the wire — a guess that reads as defensiveness. See
    // ops/checks/console_body_keys_exist.sh for the one it hid.
    const list = (r.ok && r.body && r.body.api_token_roles) || [];
    const roles = list.map((x) => x.role || x.Role).filter(Boolean);
    _adminRolesCache = roles.length ? roles : fallback;
  } catch (e) { _adminRolesCache = fallback; }
  return _adminRolesCache;
}

// What each role ENABLES, in one line, so the choice is a decision rather than a guess. Analyst and Auditor read
// different things (admin_auth_store.go): the auditor also reads people, administrators and API tokens, which the
// analyst does not; neither changes settings.
function roleHintBL(role) {
  const m = {
    tenant_admin: { en: "Everything in this tenant: rules, devices, people, certificates.", ja: "ルール、端末、ユーザー、証明書など、このテナントのすべてを扱えます。" },
    admin: { en: "The same as Administrator. An older name kept for accounts that already have it.", ja: "「管理者」と同じ権限です。以前からこのロールが付いている人のために残しています。" },
    analyst: { en: "Can read rules, devices, sites and logs, but not people, administrators or API tokens. Changes no settings.", ja: "ルール、端末、サイト、ログを見られます。ユーザー、管理者、API トークンは見られません。設定は変更できません。" },
    approver: { en: "Can approve access requests, and nothing else.", ja: "アクセスの承認だけができます。" },
    auditor: { en: "Can read the logs and the audit trail, and also people, administrators and API tokens. Changes no settings.", ja: "ログと監査記録のほか、ユーザー、管理者、API トークンも見られます。設定は変更できません。" },
    super_admin: { en: "Runs the whole deployment, across every tenant.", ja: "すべてのテナントにまたがって、配備全体を運用します。" },
    owner: { en: "Runs the whole deployment, across every tenant.", ja: "すべてのテナントにまたがって、配備全体を運用します。" },
  };
  return m[role] ? bl(m[role]) : "";
}

function privilegedRole(r) { return r === "super_admin" || r === "owner"; }

// assignableForCaller: tenant-internal roles are always assignable; the cross-tenant operator roles
// (super_admin / owner) are offered ONLY to an operator who already holds cross-tenant admin, and not while
// they are working inside a customer's tenant. A tenant_admin never sees them. The backend independently
// refuses any escalation (403), so this is the UX layer, not the security gate.
//
// ★ THE CATALOG IS THE TOKEN'S LIST. GET /admin/rbac/catalog names the roles an API token may carry, where the
// administrator's authority is called "admin"; an account carries the same authority as "tenant_admin", which
// is what this screen calls 管理者. Taking the catalog as it came made every new invitation default to
// 管理者（以前のロール）and offered no plain 管理者 at all, and a first administrator seated as tenant_admin
// could not have that role changed. "admin" is still shown, and removable, on an account that already holds it.
function assignableForCaller(catalogRoles) {
  const roles = [...new Set(catalogRoles.map((r) => (r === "admin" ? "tenant_admin" : r)))];
  const insideTenant = typeof operateTenant !== "undefined" && !!operateTenant;
  const crossTenant = typeof hasCrossTenantAdmin === "function" && hasCrossTenantAdmin();
  return roles.filter((r) => !privilegedRole(r) || (crossTenant && !insideTenant));
}

// adminSessionMay answers whether the signed-in administrator holds any of these permissions, from the session the
// server sent. With no session details (a token sign-in) it answers yes: the server decides, and a control hidden
// on a guess is a control lost.
function adminSessionMay(...permissions) {
  const held = (typeof idpSession === "undefined" || !idpSession) ? null : idpSession.permissions;
  if (!Array.isArray(held)) return true;
  return held.includes("*") || permissions.some((p) => held.includes(p));
}

// adminIsSelf: is this row the signed-in administrator? The server refuses an administrator removing their own
// account, so the row says so instead of offering it.
function adminIsSelf(a) {
  const session = (typeof idpSession === "undefined" || !idpSession) ? null : idpSession;
  if (!session || !a) return false;
  const id = String(session.principal_id || "").trim();
  if (id && id === String(a.principal_id || "").trim()) return true;
  const label = String(session.principal_label || "").trim().toLowerCase();
  return !!label && label === String(a.email || "").trim().toLowerCase();
}

// adminRefusal words the refusals every screen meets, in the reader's language: no permission, a tenant that has
// not let the operator run it, an act that needed time the operator did not take, a server that could not answer.
// null for anything else, so the caller words its own.
function adminRefusal(r) {
  if (!r || r.ok) return null;
  const b = r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  if (r.status === 403 && b.elevation_required) {
    return bl({ en: "Not done: this needs a time-limited permission from the tenant, and none was taken.",
                ja: "この操作には、このテナントでの作業の許可が必要です。" });
  }
  if (r.status === 403 && /has not delegated its management/.test(said)) {
    return bl({ en: "Not done: this tenant has not let the operator run it.",
                ja: "このテナントから運用を任されていないため、この操作はできません。" });
  }
  if (r.status === 403) return bl({ en: "You do not have permission to do this.", ja: "この操作をする権限がありません。" });
  if (r.status === 502 || r.status === 503 || r.status === 504) {
    return bl({ en: "The server could not handle this just now. Try again shortly.",
                ja: "サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。" });
  }
  return null;
}

// adminRefusalText is the sentence for a refusal the screen did not word itself. The server's own sentence is
// English: it stays on the English screen, and the Japanese one says plainly that the server refused.
function adminRefusalText(r) {
  const known = adminRefusal(r);
  if (known) return known;
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "").trim();
  return bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" });
}

// adminOutcomeUnknown: a change answered with a server error, a timeout or no answer at all may have been applied —
// unless the server's answer says that nothing was done ("invitation was not created"), which is a refusal.
function adminOutcomeUnknown(r) {
  const status = r && r.status;
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  if (status >= 500 && /\b(was|were) not (created|changed|saved)\b|nothing was saved|no changes were saved/.test(String(b.error || b.message || ""))) return false;
  return !status || status >= 500 || status === 408;
}

// adminUnknownOutcome is all such a change says: never that it failed, and never a refusal.
function adminUnknownOutcome(r) {
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "").trim();
  return bl({ en: "Whether this took effect could not be confirmed" + (said ? " (" + said + ")" : "") + ". Reload and check the current state before trying again.",
              ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
}

// adminAccountRefusal words the refusals of the account routes (invite, suspend, reactivate, roles, remove). The
// Operators screen uses it too, and names its own people (who: "operator"). Every caller is a change, so an answer
// that is not a refusal is an unknown outcome.
function adminAccountRefusal(r, who) {
  if (adminOutcomeUnknown(r)) return adminUnknownOutcome(r);
  return adminAccountReason(r, who) || adminRefusalText(r);
}

// adminFailedChange is what a change the server did not make says, after the act that was not done (failed:
// {en, ja}, e.g. "リンクを再発行できませんでした。"). A refusal: the act and its reason, or the act alone when the screen
// has no words for the reason (the English screen then keeps the server's sentence). An unknown outcome says only
// that.
function adminFailedChange(failed, r, who) {
  if (adminOutcomeUnknown(r)) return adminUnknownOutcome(r);
  const reason = adminAccountReason(r, who);
  if (reason) return bl(failed) + reason;
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  return bl({ en: failed.en + String(b.error || b.message || "").trim(), ja: failed.ja });
}

// adminAccountReason is the reason the screen can give for a refused account change, or null.
function adminAccountReason(r, who) {
  const op = who === "operator";
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  if (r && r.status === 409 && b.code === "account_in_use") {
    return op
      ? bl({ en: "This operator has already signed in. To give them a new link, remove the operator and add the address again.",
             ja: "このオペレーターは、すでにサインインを済ませています。新しいリンクを渡すには、このオペレーターを削除してから、同じアドレスでもう一度招待してください。" })
      : bl({ en: "This administrator has already signed in. To give them a new link, remove the account and invite the address again.",
             ja: "この管理者は、すでにサインインを済ませています。新しいリンクを渡すには、この管理者を削除してから、同じアドレスでもう一度招待してください。" });
  }
  if (/cannot delete their own account/.test(said)) {
    return bl({ en: "You cannot remove your own account.", ja: "自分のアカウントは削除できません。" });
  }
  if (/cannot (suspend|delete) the last administrator/.test(said)) {
    const suspend = /cannot suspend/.test(said);
    return op
      ? bl({ en: "The last operator cannot be " + (suspend ? "suspended" : "removed") + ": nobody could run this deployment.",
             ja: "最後のオペレーターは" + (suspend ? "停止" : "削除") + "できません。" + (suspend ? "停止" : "削除") + "すると、誰もこの配備を運用できなくなります。" })
      : bl({ en: "The last administrator who can manage administrators cannot be " + (suspend ? "suspended" : "removed") + ".",
             ja: "この管理者のほかに、管理者を招待したり削除したりできる人がいないため、" + (suspend ? "停止" : "削除") + "できません。" });
  }
  if (/would leave the tenant without an administrator/.test(said)) {
    return bl({ en: "Not changed: nobody would be left who can manage administrators.",
                ja: "ロールを変更できませんでした。変更すると、管理者を招待したり削除したりできる人がいなくなります。" });
  }
  if (/has not completed activation/.test(said)) {
    return bl({ en: "They have not signed in with their invitation yet, so they cannot be reactivated. Issue a new link instead.",
                ja: "招待のリンクから一度もサインインしていないため、再開できません。代わりに「リンクを再発行」で新しいリンクを渡してください。" });
  }
  if (/cross-tenant operator role requires/.test(said)) {
    return bl({ en: "You do not have permission to give this role.", ja: "このロールを付ける権限がありません。" });
  }
  if (/suspended organization takes no new administrators/.test(said)) {
    return bl({ en: "This tenant is suspended, so no administrator can be invited into it.",
                ja: "このテナントは停止中のため、管理者を招待できません。" });
  }
  if (r && r.status === 409 && /another organization/.test(said)) {
    return bl({ en: "This address is already an administrator of another tenant. Enter a different address.",
                ja: "このメールアドレスは、別のテナントの管理者が使っています。別のアドレスを入力してください。" });
  }
  if (r && r.status === 409 && /cannot be invited here/.test(said)) {
    return bl({ en: "This address cannot be invited here. Ask your operator.",
                ja: "このメールアドレスは招待できません。オペレーターに問い合わせてください。" });
  }
  if (/valid email is required/.test(said)) {
    return bl({ en: "Enter a valid email address.", ja: "正しいメールアドレスを入力してください。" });
  }
  if (r && r.status === 404 && /is absent/.test(said)) {
    return op
      ? bl({ en: "This operator is no longer there. Reload the list.", ja: "このオペレーターは見つかりませんでした。一覧を再読み込みしてください。" })
      : bl({ en: "This administrator is no longer there. Reload the list.", ja: "この管理者は見つかりませんでした。一覧を再読み込みしてください。" });
  }
  return adminRefusal(r);
}

function adminStatusKind(s) { return s === "active" ? "ok" : s === "suspended" ? "warn" : "off"; }
function adminStatusLabel(s) {
  return s === "active" ? bl({ en: "Active", ja: "有効" })
    : s === "suspended" ? bl({ en: "Suspended", ja: "停止中" })
    // ★ The API's own word reached the screen untranslated: a row read "pending_activation", in English, in a
    // Japanese console. Both spellings are mapped, and an unknown status still shows rather than blanking.
    : (s === "pending" || s === "pending_activation") ? bl({ en: "Invited", ja: "招待中" })
    : (s || "—");
}

function renderAdministratorsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Administrators", ja: "管理者" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "The people who can administer this tenant. Only this tenant — nobody here can see or change another one.", ja: "このテナントを管理できる人の一覧です。ここにいる人が扱えるのはこのテナントだけで、ほかのテナントを見たり変えたりはできません。" }) }),
    ]),
    // Inviting, suspending, changing roles and removing all need admin.accounts.write; a role that can only read
    // the list (Auditor) is not offered buttons the server refuses.
    adminSessionMay("admin.accounts.write")
      ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Invite admin", ja: "+ 管理者を招待" }), onClick: () => openInviteForm(content) })
      : null,
  ]));
  const host = el("div", {});
  content.appendChild(host);
  renderAdminList(host);
}

async function renderAdminList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let admins;
  try {
    const r = await apiFetch("GET", "/admin/admins");
    if (!r.ok) {
      const msg = r.status === 403 ? bl({ en: "You don't have permission to view administrators.", ja: "管理者の一覧を見る権限がありません。" })
        : bl({ en: "The administrators could not be read.", ja: "管理者の一覧を読み込めませんでした。" });
      if (!current()) return;
      uiState(host, "error", msg, { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAdminList(host) });
      return;
    }
    admins = (r.body && r.body.admins) || [];
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAdminList(host) }); return; }
  if (!admins.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No administrators yet. Invite one to get started.", ja: "管理者はまだいません。招待してください。" })); return; }
  const mayWrite = adminSessionMay("admin.accounts.write");
  const rows = admins.slice().sort((a, b) => (a.email || "").localeCompare(b.email || "")).map((a) => {
    const status = a.status || "active";
    const roleCell = el("td", {});
    const rolesArr = a.roles || [];
    if (!rolesArr.length) roleCell.appendChild(el("span", { class: "ui-view-desc", text: "—" }));
    rolesArr.forEach((rr, i) => { if (i) roleCell.appendChild(document.createTextNode(" ")); roleCell.appendChild(uiBadge(roleLabelBL(rr), rr === "super_admin" || rr === "owner" ? "warn" : "off")); });
    const actCell = el("td", { class: "ui-row-actions" });
    const acts = [];
    if (mayWrite) {
      // ★ A SUSPENDED INVITATION IS INVITED AGAIN (0.5.2). An account suspended before anyone signed in to it cannot
      // be reactivated (it has no password or authenticator), so its row offers a new link, as an invitation's does.
      const suspendedInvitation = status === "suspended" && a.activated === false;
      if (status === "active") acts.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Suspend", ja: "停止" }), onClick: () => adminStatusChange(a, "suspend", host) }));
      if (status === "suspended" && !suspendedInvitation) acts.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reactivate", ja: "再開" }), onClick: () => adminStatusChange(a, "reactivate", host) }));
      // ★ A LOST LINK IS REPLACED FROM THE ROW (0.5.1 walk). The handover said "issue a new one if it is lost", and the
      // only place that could was the dialog that had just been closed. Re-inviting the same address in the same
      // tenant is what the backend allows precisely for this.
      if (status === "pending" || status === "pending_activation" || suspendedInvitation) acts.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "New link", ja: "リンクを再発行" }), onClick: () => adminReissue(a, host) }));
      acts.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Roles", ja: "ロール" }), onClick: () => openRolesForm(a, host) }));
      // The server refuses an administrator removing their own account, so their own row says so instead.
      const self = adminIsSelf(a);
      acts.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", disabled: self || undefined,
        title: self ? bl({ en: "You cannot remove your own account.", ja: "自分のアカウントは削除できません。" }) : undefined,
        text: bl({ en: "Remove", ja: "削除" }), onClick: () => adminDelete(a, host) }));
    }
    acts.forEach((b, i) => { if (i) actCell.appendChild(document.createTextNode(" ")); actCell.appendChild(b); });
    return el("tr", {}, [
      // ★ NOT THE PRINCIPAL ID (2026-08-17, read as a customer). Every row carried adm_8bafc649958320c8… in
      // monospace under the email. The email identifies the person; the identifier is ours, and it stays where
      // somebody debugging can still reach it.
      el("td", { title: a.principal_id || "" }, [el("strong", { text: a.email || bl({ en: "(no email)", ja: "（メールアドレスなし）" }) })]),
      roleCell,
      el("td", {}, uiBadge(adminStatusLabel(status), adminStatusKind(status))),
      el("td", { class: "ui-view-desc", text: a.last_login_at ? window.dsseFormatTime(a.last_login_at) : bl({ en: "No record", ja: "記録なし" }) }),
      actCell,
    ]);
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Administrator", ja: "管理者" }), bl({ en: "Roles", ja: "ロール" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Last sign-in", ja: "最終サインイン" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

// openInvitationHandover shows the invitation the backend assembled, for the operator to deliver.
//
// ★ THIS REPLACED A LIE (2026-08-15). The old flow threw the response away and toasted "Invitation sent."
// Nothing was sent — this product has no SMTP, by decision — so every administrator invited from the screen
// was unreachable, and the failure was invisible: twenty-three dead accounts accumulated in the lab before
// anyone noticed. What was missing was never a way to send. It was a way to HAND OVER.
//
// Shared deliberately: the same panel serves the Administrators view (a tenant admin inviting a colleague,
// which is the common case) and, later, the organization-creation wizard's first administrator. One panel
// means the words a person receives cannot drift between the two places that produce them.
// NOT exported: this Console loads its files as CLASSIC scripts (console.html has no type="module"), so an
// `export` here is a syntax error that stops the WHOLE file being evaluated — the Administrators view
// would simply not exist. Sharing happens through the global scope, the way every other view here shares.
function openInvitationHandover(invitation, opts) {
  const inv = invitation || {};
  const onReissue = opts && opts.onReissue;
  const text = [inv.subject ? bl({ en: "Subject: ", ja: "件名：" }) + inv.subject : "", inv.body || ""]
    .filter(Boolean).join("\n\n");
  const copyAll = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Copy message", ja: "本文をコピー" }), onClick: async () => {
    try { await navigator.clipboard.writeText(text); uiToast(bl({ en: "Copied.", ja: "コピーしました。" }), "ok"); }
    catch (e) { uiToast(bl({ en: "Could not copy. Select and copy the message above.", ja: "コピーできませんでした。上の本文を選んでコピーしてください。" }), "err"); }
  } });
  const copyLink = el("button", { class: "ui-btn", text: bl({ en: "Copy link only", ja: "リンクだけをコピー" }), onClick: async () => {
    try { await navigator.clipboard.writeText(inv.link || ""); uiToast(bl({ en: "Copied.", ja: "コピーしました。" }), "ok"); }
    catch (e) { uiToast(bl({ en: "Could not copy. Select and copy the message above.", ja: "コピーできませんでした。上の本文からリンクを選んでコピーしてください。" }), "err"); }
  } });
  // onClosed lets a caller continue AFTER the operator has taken the link. The creation wizard needs it:
  // opening its checklist alongside put a modal on top of the one thing in the flow that cannot be recovered
  // by looking again.
  const onClosed = opts && opts.onClosed;
  const footer = [el("button", { class: "ui-btn", text: bl({ en: "Done", ja: "閉じる" }), onClick: () => { m.close(); if (onClosed) onClosed(); } })];
  if (onReissue) {
    footer.unshift(el("button", { class: "ui-btn", text: bl({ en: "Issue a new link", ja: "リンクを再発行" }), onClick: async () => {
      const next = await onReissue();
      if (next) { m.close(); openInvitationHandover(next, opts); }
    } }));
  }
  const m = uiModal({
    // NOT "sent". The operator is about to do the sending, and the heading is where that has to be honest.
    title: bl({ en: "Invitation created", ja: "招待を作成しました" }),
    body: [
      el("p", { class: "ui-view-desc", text: bl({
        en: "Nothing has been emailed. Give this to " + (inv.to || "them") + " however you normally reach them.",
        ja: (inv.to || "本人") + " に、ふだんの連絡手段で以下を渡してください。メールは送られていません。" }) }),
      el("div", { class: "ui-preview", style: "margin:8px 0;white-space:pre-wrap" , text: text }),
      el("p", { class: "ui-field-hint", text: bl({
        // ★ ONE CLOCK ON THE PANEL (0.5.1 walk). The message above already says when the link stops working, in the
        // invited organization's zone; this line repeated it in the reader's, so one panel showed JST and UTC. It
        // gives the length instead, and offers the reissue only where the button for it is on this panel.
        en: "The link works once, for " + adminInviteHours(inv) + " hours." + (onReissue ? " If it is lost, issue a new one." : ""),
        ja: "リンクの有効期限は" + adminInviteHours(inv) + "時間で、使えるのは1回だけです。" + (onReissue ? "なくした場合は、リンクを再発行してください。" : "") }) }),
    ],
    footer: [copyAll, copyLink, ...footer],
  });
}

async function openInviteForm(content) {
  const sameContext = administratorActionContext(content);
  const roles = assignableForCaller(await loadAssignableRoles());
  if (!sameContext()) { administratorContextChanged(); return; }
  const emailF = uiField({ name: "email", label: bl({ en: "Email", ja: "メールアドレス" }), required: true, placeholder: "admin@example.com",
    validate: (v) => (/.+@.+\..+/.test(v) ? "" : bl({ en: "Enter a valid email address.", ja: "正しいメールアドレスを入力してください。" })) });
  // ★ SAY WHAT EACH ROLE LETS THEM DO (2026-08-17). The list offered "管理者" and "テナント管理者" side by side
  // with nothing to choose between them — they are the same authority, one of them an older name — plus three
  // more whose difference is the whole decision being made. The hint states it for whichever is selected.
  const roleF = uiField({ name: "role", label: bl({ en: "What they may do", ja: "この人ができること" }), type: "select",
    value: roles.includes("tenant_admin") ? "tenant_admin" : roles[0],
    hint: roleHintBL(roles.includes("tenant_admin") ? "tenant_admin" : roles[0]),
    options: roles.map((r) => ({ value: r, label: roleLabelBL(r) })) });
  {
    const sel = roleF.el.querySelector("select");
    const hint = roleF.el.querySelector(".ui-field-hint") || roleF.el.querySelector("small");
    if (sel && hint) sel.addEventListener("change", () => { hint.textContent = roleHintBL(sel.value); });
  }
  // "Create", not "Send": this product does not send mail, and the button is the first place that has to
  // stop implying otherwise.
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create invitation", ja: "招待を作成" }) });
  const m = uiModal({ title: bl({ en: "Invite an administrator", ja: "管理者を招待" }),
    // ★ IT SAID THE LINK WOULD BE SENT, AND NOTHING SENDS IT (2026-08-17, read as a customer). No mail leaves
    // this product — the very next screen says so and hands you the link to pass on yourself. A sentence
    // before the action that the screen after it contradicts is the kind of thing people act on.
    body: [emailF.el, roleF.el, el("p", { class: "ui-view-desc", text: bl({
      en: "You get a one-time link to pass to them yourself — no email is sent. They use it to set a password and register an authenticator app.",
      ja: "1回だけ使えるリンクが表示されます。メールは送られないので、本人に直接渡してください。本人はそのリンクを開いて、パスワードを決め、認証アプリを登録します。" }) })],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (!sameContext()) { administratorContextChanged(); return; }
    if (!emailF.validate()) return;
    submit.disabled = true;
    try {
      const invite = async () => {
        if (!sameContext()) { administratorContextChanged(); return null; }
        const rr = await apiFetch("POST", "/admin/admins/invite", { email: emailF.get(), roles: [roleF.get()] });
        if (!sameContext()) { administratorContextChanged(); return null; }
        if (!rr.ok) {
          const msg = adminInviteRefusal(rr);
          emailF.setError(msg); uiToast(msg, "err");
          return null;
        }
        return (rr.body && rr.body.invitation) || null;
      };
      const invitation = await invite();
      if (!invitation) { submit.disabled = false; return; }
      m.close();
      renderAdministratorsView(content);
      // The link is shown, not announced. "Issue a new link" re-invites the same address in the same tenant,
      // which the backend allows precisely so a lost link can be replaced.
      openInvitationHandover(invitation, { onReissue: invite });
    } catch (e) { submit.disabled = false; uiToast(String(e), "err"); }
  });
  emailF.focus();
}

async function openRolesForm(a, host) {
  const sameContext = administratorActionContext(host);
  const catalog = await loadAssignableRoles();
  if (!sameContext()) { administratorContextChanged(); return; }
  const offered = assignableForCaller(catalog);
  const assignable = new Set(offered);
  const current = new Set(a.roles || []);
  // The older name for 管理者 is not offered, but an account that holds it can still have it taken away.
  if (current.has("admin")) assignable.add("admin");
  // Tenant-internal roles + any role this admin already holds, so an existing operator/owner role stays visible
  // and is never silently dropped. Roles the caller cannot assign are shown disabled and kept as-is on save.
  const display = [...new Set([...offered, ...(a.roles || [])])];
  const boxes = display.map((r) => { const cb = el("input", { type: "checkbox" }); cb.checked = current.has(r); cb.value = r; cb.disabled = !assignable.has(r); return { r, cb }; });
  const list = el("div", { class: "ui-checklist" }, boxes.map(({ r, cb }) => el("label", { class: "ui-checkrow" }, [cb, el("span", { text: roleLabelBL(r) + (cb.disabled ? bl({ en: " (cannot be changed here)", ja: "（変更できません）" }) : "") })])));
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save roles", ja: "ロールを保存" }) });
  const m = uiModal({ title: bl({ en: "Change roles", ja: "ロールを変更" }),
    body: [el("p", { class: "ui-view-desc", text: a.email || a.principal_id || "" }), list],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (!sameContext()) { administratorContextChanged(); return; }
    const sel = boxes.filter(({ cb }) => cb.checked).map(({ r }) => r);
    if (!sel.length) { uiToast(bl({ en: "Pick at least one role.", ja: "ロールを1つ以上選んでください。" }), "err"); return; }
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/admins/" + encodeURIComponent(a.principal_id) + "/roles", { roles: sel });
      if (!sameContext()) { administratorContextChanged(); return; }
      if (!r.ok) { submit.disabled = false; uiToast(adminAccountRefusal(r), "err"); return; }
      m.close(); uiToast(bl({ en: "Roles updated.", ja: "ロールを変更しました。" }), "ok"); renderAdminList(host);
    } catch (e) { submit.disabled = false; uiToast(String(e), "err"); }
  });
}

async function adminStatusChange(a, action, host) {
  const sameContext = administratorActionContext(host);
  if (action === "suspend") {
    const ok = await uiConfirm({ title: bl({ en: "Suspend this administrator?", ja: "この管理者を停止しますか？" }),
      body: (a.email || a.principal_id) + " " + bl({ en: "will not be able to sign in until reactivated.", ja: "は、再開するまでサインインできなくなります。" }),
      confirmLabel: bl({ en: "Suspend", ja: "停止" }), danger: true });
    if (!ok) return;
  }
  if (!sameContext()) { administratorContextChanged(); return; }
  const r = await apiFetch("POST", "/admin/admins/" + encodeURIComponent(a.principal_id) + "/" + action, {});
  if (!sameContext()) { administratorContextChanged(); return; }
  if (!r.ok) { uiToast(adminAccountRefusal(r), "err"); return; }
  uiToast(action === "suspend" ? bl({ en: "Suspended.", ja: "停止しました。" }) : bl({ en: "Reactivated.", ja: "再開しました。" }), "ok");
  renderAdminList(host);
}

async function adminDelete(a, host) {
  const sameContext = administratorActionContext(host);
  const ok = await uiConfirm({ title: bl({ en: "Remove this administrator?", ja: "この管理者を削除しますか？" }),
    body: bl({ en: "Permanently removes " + (a.email || a.principal_id) + ".", ja: (a.email || a.principal_id) + " を削除します。元には戻せません。" }),
    confirmLabel: bl({ en: "Remove", ja: "削除" }), danger: true });
  if (!ok) return;
  if (!sameContext()) { administratorContextChanged(); return; }
  const r = await apiFetch("DELETE", "/admin/admins/" + encodeURIComponent(a.principal_id));
  if (!sameContext()) { administratorContextChanged(); return; }
  if (!r.ok) { uiToast(adminAccountRefusal(r), "err"); return; }
  uiToast(bl({ en: "Administrator removed.", ja: "管理者を削除しました。" }), "ok");
  renderAdminList(host);
}

// adminReissue issues a new activation link for an administrator who has not signed in yet, with the roles they
// were invited with, and hands it over.
async function adminReissue(a, host) {
  const sameContext = administratorActionContext(host);
  const again = async () => {
    if (!sameContext()) { administratorContextChanged(); return null; }
    const r = await apiFetch("POST", "/admin/admins/invite", { email: a.email, roles: (a.roles && a.roles.length) ? a.roles : ["tenant_admin"] });
    if (!sameContext()) { administratorContextChanged(); return null; }
    if (!r.ok || !r.body || !r.body.invitation) {
      const failed = { en: "A new link could not be issued. ", ja: "リンクを再発行できませんでした。" };
      uiToast((r.status === 409 && r.body && r.body.code === "account_in_use") ? adminInviteRefusal(r)
        : r.ok ? bl(failed) : adminFailedChange(failed, r), "err");
      return null;
    }
    return r.body.invitation;
  };
  const invitation = await again();
  if (invitation) openInvitationHandover(invitation, { onReissue: again });
}

// adminInviteHours is how long an invitation's link works, from the invitation itself.
function adminInviteHours(inv) {
  return (inv && Number.isInteger(inv.ttl_hours) && inv.ttl_hours > 0) ? inv.ttl_hours : 24;
}

// adminInviteExpiry is an invitation's expiry as the rest of the Console shows a time.
function adminInviteExpiry(expiresAt) {
  if (!expiresAt) return "";
  return (typeof window !== "undefined" && window.dsseFormatTime) ? window.dsseFormatTime(expiresAt) : String(expiresAt);
}

// An invitation reissues the link of an account nobody has signed in to yet. The address of an administrator
// who has signed in is refused (it used to reset their account and hand it to whoever clicked), and the way to
// give them a new link is a separate act, so the refusal says which one.
function adminInviteRefusal(r) {
  return adminAccountRefusal(r);
}
