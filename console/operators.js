"use strict";

// operators.js — the people who run this deployment.
//
// ★ THE SCREEN THAT DID NOT EXIST IS WHY THE LAB HAD NO HUMAN OPERATOR AT ALL. Two things are genuinely
// super-admin-only: creating a new organization's first administrator, and adding another super-admin. The
// first now lives in the creation wizard. The second had nowhere to live, so it was never done — and the
// deployment ran on a shared break-glass token that names nobody, for months.
//
// ★ THE LOCKOUT GUARD IS THE SERVER'S. Suspending or deleting the last account able to manage admins is
// refused with a 409 by the API, for the operator tenant like any other. This screen shows why the button is
// refused; it does not invent the rule, because a rule enforced only by a screen is not enforced.
//
// Backend: GET /admin/tenants (to find the operator's own organization), then GET /admin/admins,
// POST /admin/admins/invite, /suspend, /reactivate, DELETE — all with X-Operate-Tenant set to it.

let _operatorTenantId = null;

// operatorTenantIdentity finds the operator's own organization. It is marked in the registry (is_operator)
// rather than named in a setting here, so a Console pointed at a different deployment cannot be wrong about
// which organization is the operator's.
async function operatorTenantIdentity() {
  if (_operatorTenantId) return _operatorTenantId;
  const r = await apiFetch("GET", "/admin/tenants", undefined, "control");
  if (!r.ok || !r.body || !Array.isArray(r.body.tenants)) {
    throw new Error(bl({ en: "The tenant registry could not be read.", ja: "テナントの一覧を読み込めませんでした。" }));
  }
  const tenants = r.body.tenants;
  const operator = tenants.find((t) => t.is_operator);
  _operatorTenantId = operator ? operator.tenant_id : "";
  return _operatorTenantId;
}

// withOperatorTenant runs one call inside the operator's own organization. It names the organization on the
// call itself rather than moving the Console's selection there and back: a selection that moves, even briefly,
// is the selection anything running at the same moment will read and later restore.
// A deployment with no operator organization gets a refusal, not a call: without a name to send, the request
// would be answered by whichever organization the caller is signed in to, which is never what was asked for.
async function withOperatorTenant(fn) {
  let tenant;
  try { tenant = await operatorTenantIdentity(); }
  catch (e) { return { ok: false, status: 0, lookupUnavailable: true, body: { error: String(e) } }; }
  if (!tenant) return { ok: false, status: 0, noOperatorTenant: true, body: {} };
  return fn(tenant);
}

function renderOperatorsView(content) {
  content.innerHTML = "";
  const add = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add operator", ja: "+ オペレーターを招待" }),
    onClick: () => openOperatorInvite(content) });
  add.disabled = true;
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Operators", ja: "オペレーター" }) }),
      // ★★ THE SAME PROMISE THE TENANT-FACING SCREEN MADE (2026-08-18). This is the page that tells an operator
      // what their own role is allowed to do. Since 0.5.2 (decision C4) an operator chooses the delegation only
      // when creating a tenant; after that only the tenant's administrators grant it.
      el("p", { class: "ui-view-desc", text: bl({
        en: "The people who run this deployment. Changing a tenant's settings needs that tenant's delegation. Once a tenant exists, only its administrators can grant it.",
        ja: "この配備を運用する人の一覧です。テナントの設定を変えるには、そのテナントから運用を任される必要があります。テナントを作ったあとで任せられるのは、テナントの管理者だけです。" }) }),
    ]),
    add,
  ]));
  const host = el("div", {});
  content.appendChild(host);
  renderOperatorList(host, content);
  // ★ AN ENABLED BUTTON THAT CANNOT DO WHAT IT SAYS IS WORSE THAN A MISSING ONE. With no operator organization
  // there is no name to send the invitation to, and the invitation lands in whichever organization the caller
  // is signed in to — a customer's, silently. The button says so instead of doing that.
  operatorTenantIdentity().then((t) => {
    add.disabled = !t;
    if (!t) add.title = bl({ en: "This deployment has no operator tenant to add an operator to.",
                            ja: "この配備にはオペレーター用のテナントがないため、招待できません。" });
  }).catch(() => {
    add.title = bl({ en: "The tenant registry could not be read. Retry before adding an operator.",
                     ja: "テナントの一覧を読み込めなかったため、招待できません。画面を再読み込みしてください。" });
  });
}

async function renderOperatorList(host, content) {
  uiState(host, "loading");
  const current = freshRender(host);
  let admins = [];
  let tenantId = "";
  try {
    const r = await withOperatorTenant(async (t) => { tenantId = t; return apiFetch("GET", "/admin/admins", undefined, "control", undefined, t); });
    if (r.lookupUnavailable) {
      if (!current()) return;
      uiState(host, "error", bl({ en: "The tenant registry could not be read.", ja: "テナントの一覧を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderOperatorsView(content) });
      return;
    }
    if (!tenantId) {
      if (!current()) return;
      uiState(host, "empty", bl({
        en: "This deployment has no operator tenant, so there is nobody to list. Start the control plane with -operator-tenant-id.",
        ja: "この配備には、オペレーター用のテナントがありません。配備の設定を確認してください。" }));
      return;
    }
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 403
        ? bl({ en: "You don't have permission to view the operators.", ja: "オペレーターの一覧を見る権限がありません。" })
        : bl({ en: "The operators could not be read.", ja: "オペレーターの一覧を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderOperatorsView(content) });
      return;
    }
    admins = (r.body && r.body.admins) || [];
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderOperatorsView(content) }); return; }

  if (!admins.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No operators yet.", ja: "オペレーターはまだいません。" })); return; }

  // The last one standing is shown as such. The API refuses to remove it; saying so before the click is the
  // difference between a screen that explains and one that lets somebody discover a 409.
  const active = admins.filter((a) => (a.status || "") === "active");
  const rows = admins.map((a) => {
    const id = a.principal_id || a.admin_principal_id || a.id;
    const isActive = (a.status || "") === "active";
    // An operator suspended before signing in is invited again too (0.5.2): reactivating it is refused.
    const invited = (a.status || "") === "pending_activation" || (a.status || "") === "pending" || ((a.status || "") === "suspended" && a.activated === false);
    const lastOne = isActive && active.length === 1;
    // The server refuses an operator removing their own account (409), so their own row says so instead.
    const self = operatorIsSelf(a, id);
    const actions = [];
    if (isActive) {
      actions.push(el("button", { class: "ui-btn ui-btn-sm", disabled: lastOne || undefined,
        title: lastOne ? bl({ en: "The last operator cannot be suspended — the deployment would lock itself out.", ja: "最後のオペレーターは停止できません。停止すると、誰もこの配備を運用できなくなります。" }) : "",
        text: bl({ en: "Suspend", ja: "停止" }), onClick: () => operatorAction(host, content, id, "suspend") }));
    } else if (invited) {
      // ★ AN INVITED OPERATOR IS NOT REACTIVATED. Reactivating an account that never signed in is refused by the
      // server (it has no password or authenticator yet); what such a row needs is a new link, which re-inviting
      // the same address issues, with the roles it was invited with.
      actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "New link", ja: "リンクを再発行" }), onClick: () => reissueOperatorLink(content, a) }));
    } else {
      actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reactivate", ja: "再開" }), onClick: () => operatorAction(host, content, id, "reactivate") }));
    }
    actions.push(document.createTextNode(" "));
    actions.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", disabled: (lastOne || self) || undefined,
      title: lastOne ? bl({ en: "The last operator cannot be removed.", ja: "最後のオペレーターは削除できません。" })
        : self ? bl({ en: "You cannot remove your own account.", ja: "自分のアカウントは削除できません。" }) : "",
      text: bl({ en: "Remove", ja: "削除" }), onClick: () => removeOperator(host, content, a, id) }));
    return el("tr", {}, [
      el("td", {}, [el("strong", { text: a.email || id }),
        lastOne ? el("div", { class: "ui-view-desc", text: bl({ en: "the only active operator — cannot be suspended or removed", ja: "有効なオペレーターがほかにいないため、停止も削除もできません" }) }) : document.createTextNode("")]),
      // Both spellings of an invitation nobody has used read Invited, as on Administrators: a "pending" row was
      // labelled Suspended while it was offered a new link.
      // A suspended operator reads Suspended even when it never signed in (it is offered a new link), as on
      // Administrators.
      el("td", {}, uiBadge(a.status === "active" ? bl({ en: "Active", ja: "有効" })
                          : (invited && a.status !== "suspended") ? bl({ en: "Invited", ja: "招待中" })
                          : bl({ en: "Suspended", ja: "停止中" }),
                          a.status === "active" ? "ok" : (invited && a.status !== "suspended") ? "warn" : "off")),
      el("td", { class: "ui-view-desc", text: a.last_login_at ? (typeof window.dsseFormatTime === "function" ? window.dsseFormatTime(a.last_login_at) : a.last_login_at) : bl({ en: "No record", ja: "記録なし" }) }),
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Operator", ja: "オペレーター" }), bl({ en: "Status", ja: "状態" }),
      bl({ en: "Last signed in", ja: "最終サインイン" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

// operatorIsSelf: is this row the signed-in operator?
function operatorIsSelf(a, id) {
  const session = (typeof idpSession === "undefined" || !idpSession) ? null : idpSession;
  if (!session || !a) return false;
  const me = String(session.principal_id || "").trim();
  if (me && me === String(id || "").trim()) return true;
  const label = String(session.principal_label || "").trim().toLowerCase();
  return !!label && label === String(a.email || "").trim().toLowerCase();
}

// operatorRefusal says why the server refused, in the reader's language (administrators.js words the account
// routes for both screens).
function operatorRefusal(r) {
  if (r && r.noOperatorTenant) {
    return bl({ en: "This deployment has no operator tenant. Start the control plane with -operator-tenant-id; until then an invitation has nowhere to go.",
                ja: "この配備には、オペレーター用のテナントがありません。配備の設定を確認してください。" });
  }
  if (r && r.lookupUnavailable) {
    return bl({ en: "The tenant registry could not be read. Try again.", ja: "テナントの一覧を読み込めませんでした。もう一度試してください。" });
  }
  if (r && r.status === 409 && r.body && r.body.code === "account_in_use") {
    return bl({ en: "This operator has already signed in. To give them a new link, remove the operator and add the address again.",
                ja: "このオペレーターは、すでにサインインを済ませています。新しいリンクを渡すには、このオペレーターを削除してから、同じアドレスでもう一度招待してください。" });
  }
  if (typeof adminAccountRefusal === "function") return adminAccountRefusal(r, "operator");
  return bl({ en: String((r && r.body && r.body.error) || "The server refused this request."), ja: "サーバーが受け付けませんでした。" });
}

// reissueOperatorLink gives an invited operator who has not signed in yet a new link: the same address, invited
// again with the roles it was invited with, which is what the server allows for exactly this.
async function reissueOperatorLink(content, a) {
  const roles = (Array.isArray(a.roles) && a.roles.length) ? a.roles : ["super_admin", "admin"];
  const again = async () => {
    const r = await withOperatorTenant((t) => apiFetch("POST", "/admin/admins/invite", { email: a.email, roles: roles }, "control", undefined, t));
    if (!r.ok || !r.body || !r.body.invitation) {
      const failed = { en: "A new link could not be issued. ", ja: "リンクを再発行できませんでした。" };
      // No invitation was sent when there is no operator tenant or it could not be looked up: the act, and why.
      uiToast(r.ok ? bl(failed)
        : (r.noOperatorTenant || r.lookupUnavailable || typeof adminFailedChange !== "function") ? bl(failed) + operatorRefusal(r)
        : adminFailedChange(failed, r, "operator"), "err");
      return null;
    }
    return r.body.invitation;
  };
  const invitation = await again();
  if (invitation) openInvitationHandover(invitation, { onReissue: again, onClosed: () => renderOperatorsView(content) });
}

async function operatorAction(host, content, id, action) {
  const r = await withOperatorTenant((t) => apiFetch("POST", "/admin/admins/" + encodeURIComponent(id) + "/" + action, {}, "control", undefined, t));
  if (!r.ok) { uiToast(operatorRefusal(r), "err"); return; }
  uiToast(action === "suspend" ? bl({ en: "Suspended.", ja: "停止しました。" }) : bl({ en: "Reactivated.", ja: "再開しました。" }), "ok");
  renderOperatorList(host, content);
}

async function removeOperator(host, content, a, id) {
  const ok = await uiConfirm({
    title: bl({ en: "Remove this operator?", ja: "このオペレーターを削除しますか？" }),
    body: bl({ en: "\"" + (a.email || id) + "\" will no longer be able to sign in.", ja: "「" + (a.email || id) + "」は、サインインできなくなります。" }),
    confirmLabel: bl({ en: "Remove", ja: "削除" }), danger: true });
  if (!ok) return;
  const r = await withOperatorTenant((t) => apiFetch("DELETE", "/admin/admins/" + encodeURIComponent(id), undefined, "control", undefined, t));
  if (!r.ok) { uiToast(operatorRefusal(r), "err"); return; }
  uiToast(bl({ en: "Removed.", ja: "削除しました。" }), "ok");
  renderOperatorList(host, content);
}

// openOperatorInvite adds another operator. The role is not offered as a choice because there is only one
// correct answer: the operator organization uses the scoped super_admin role, and `owner` is refused there by
// the server anyway — a select with one valid option is a question with no answer.
function openOperatorInvite(content) {
  const emailF = uiField({ name: "email", label: bl({ en: "Work email", ja: "メールアドレス" }), required: true, placeholder: "ops@your-company.example" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create invitation", ja: "招待を作成" }) });
  const m = uiModal({
    title: bl({ en: "Add an operator", ja: "オペレーターを招待" }),
    body: [emailF.el, el("p", { class: "ui-view-desc", text: bl({
      en: "They will be able to create tenants and add other operators. Nothing is emailed — you will be given a link to hand over.",
      ja: "この人は、テナントの作成と、ほかのオペレーターの招待ができるようになります。メールは送られません。本人に渡すリンクが表示されます。" }) })],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    if (!emailF.validate()) return;
    submit.disabled = true;
    const invite = async () => {
      // ★ BOTH ROLES, AND THE SECOND ONE IS NOT A CONVENIENCE. super_admin holds five permissions — none of
      // them tenant-side — so an operator created with it ALONE cannot read this very screen: listing the
      // operators needs admin.accounts.read. Measured here, signed in as a freshly created operator: HTTP 403
      // on the page that had just created them.
      //
      // `admin` gives them ordinary administration OF THEIR OWN organization and nothing toward a customer's:
      // what an operator may do inside a customer is decided by that customer's delegation, not by this role.
      const r = await withOperatorTenant((t) => apiFetch("POST", "/admin/admins/invite", { email: emailF.get(), roles: ["super_admin", "admin"] }, "control", undefined, t));
      if (!r.ok) {
        submit.disabled = false;
        const msg = operatorRefusal(r);
        emailF.setError(msg); uiToast(msg, "err"); return null;
      }
      return r.body && r.body.invitation;
    };
    const invitation = await invite();
    if (!invitation) return;
    m.close();
    openInvitationHandover(invitation, { onReissue: invite, onClosed: () => renderOperatorsView(content) });
  });
  emailF.focus();
}
