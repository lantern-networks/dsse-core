"use strict";

// steerexcl.js — "Steering Exclusions" view on the shared ui.js primitives. Replaces the last
// raw-JSON admin card: typed CRUD for the admin policy layer, and visibility of the effective set.
//
// A device's EFFECTIVE exclusion set is the additive merge of three layers:
//   1. loop-prevention floor (self-image)  — hardcoded safety invariant, never admin-removable
//   2. development scaffold             — hardcoded dev-only posture
//   3. admin-managed policy                 — the product feature, authored here
// Higher layers never remove a lower layer's entries. The console historically rendered ONLY layer 3, so the
// device's real (merged) exclusions — including the scaffold's — were invisible (the "invisible effective configuration"
// anti-pattern). This view exposes all three: authored CRUD, observed-on-device reverse telemetry, and a
// resolved-for-device preview.
//
// Backend:
//   GET    /admin/steer-exclusions               -> {steer_exclusions:[{id,tenant_id,scope_type,scope_id,
//                                                     excluded_app_signing_ids[],note,status,created_at,updated_at}]}
//   POST   /admin/steer-exclusions               (upsert by id)
//   DELETE /admin/steer-exclusions/{id}
//   GET    /admin/steer-exclusions/observed       -> {observed:[{device_identity,device_group,platform,
//                                                     effective_app_signing_ids[],server_app_signing_id_count,reported_at}]}
//   GET    /admin/steer-exclusions/resolved?device=<id> -> {device_identity,device_group,resolved_app_signing_ids[]}

let _steerExclTab = "authored";

function renderSteerExclusionsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Steering Exclusions", ja: "ステアリングの除外" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "Apps excluded from steering to DSSE Edge, set per tenant, group, or device. Centrally enforced — users cannot change it.", ja: "DSSE Edge へのステアリングから外すアプリを、テナント、端末グループ、端末の単位で設定します。この設定は管理者が決めて端末に配るもので、端末を使う人は変更できません。" }) }),
    ]),
  ]));
  const tabs = uiTabs([
    { id: "authored", label: bl({ en: "Authored exclusions", ja: "設定した除外" }) },
    { id: "observed", label: bl({ en: "Observed on devices", ja: "端末での適用状況" }) },
    { id: "resolved", label: bl({ en: "Resolved for a device", ja: "端末に配る除外" }) },
  ], _steerExclTab, (id) => { _steerExclTab = id; renderSteerExclusionsView(content); });
  content.appendChild(tabs);
  const host = el("div", {});
  content.appendChild(host);
  if (_steerExclTab === "observed") renderSteerExclObserved(host);
  else if (_steerExclTab === "resolved") renderSteerExclResolved(host);
  else renderSteerExclAuthored(host);
}

// ---------------------------------------------------------------------------
// Section 1 — Authored exclusions (admin policy, layer 3): full CRUD.
// ---------------------------------------------------------------------------

function steerExclScopeLabel(t) {
  return t === "tenant" ? bl({ en: "Tenant", ja: "テナント" })
    : t === "device_group" ? bl({ en: "Device group", ja: "端末グループ" })
    : t === "device" ? bl({ en: "Device", ja: "端末" })
    : (t || "—");
}

function renderSteerExclAuthored(host) {
  host.innerHTML = "";
  host.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-spacer" }),
    steerExclMayWrite() ? el("button", { class: "ui-btn ui-btn-primary ui-btn-sm", text: bl({ en: "+ Add exclusion", ja: "+ 除外を追加" }), onClick: () => openSteerExclForm(host) }) : null,
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderSteerExclList(listHost) }),
  ].filter(Boolean)));
  // The paragraph that used to sit here explained the AppID forms and told the reader to check another tab for
  // what devices actually exclude. The Applied column answers the second half in place, and the form rules
  // belong in the add form's hint, next to the field where they are needed.
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Admin-authored only. Each device also has its loop-prevention floor and any dev scaffold.", ja: "管理者が設定した除外だけを表示します。各端末には、このほかに、通信のループを防ぐ組み込みの除外と、開発用の除外（ある場合）があります。" }) }));
  const listHost = el("div", {});
  host.appendChild(listHost);
  renderSteerExclList(listHost);
}

function steerExclSelection() { return typeof operateTenant === "string" ? operateTenant : ""; }
// steerExclMayWrite says whether the signed-in administrator may change exclusions. The session lists the
// permissions the server checks, so Add, Edit and Delete are not shown to a role it always refuses. An operator
// inside a tenant acts under that tenant's delegation, which the list does not carry, and a caller without a
// session (an API token) is decided by the server: both keep the buttons.
function steerExclMayWrite() {
  const s = typeof idpSession === "undefined" ? null : idpSession;
  if (!s || !Array.isArray(s.permissions)) return true;
  if (s.permissions.includes("*") || s.permissions.includes("admin.steering.write")) return true;
  return Array.isArray(s.roles) && s.roles.includes("super_admin") && steerExclSelection() !== "";
}
// steerExclRefusal is a refusal in the reader's words, or null when the answer was not one. A refusal (any 4xx
// but a timeout) means nothing was changed; the server's sentence is English and stays on the English screen.
function steerExclRefusal(r) {
  if (!r || typeof r.status !== "number" || r.status < 400 || r.status >= 500 || r.status === 408) return null;
  const said = r.body && (r.body.error || r.body.message);
  const reason = bl({
    en: (typeof said === "string" && said.trim()) || ("HTTP " + r.status),
    ja: r.status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
      : r.status === 403 ? "この操作をする権限がありません。"
      : r.status === 404 ? "この除外は見つかりませんでした。すでに削除されている可能性があります。"
      : r.status === 409 ? "いまの状態と合わないため、サーバーが受け付けませんでした。"
      : "サーバーが受け付けませんでした。",
  });
  return reason + bl({ en: " Nothing was changed.", ja: "何も変更していません。" });
}
// steerExclReadFailure is a read that got a status instead of a list, said in words.
function steerExclReadFailure(status) {
  return status === 401
    ? bl({ en: "Your sign-in has expired. Sign in again. (HTTP 401)", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" })
    : status === 403
    ? bl({ en: "You do not have permission to see this. (HTTP 403)", ja: "ステアリングの除外を見る権限がありません。" })
    : bl({ en: "The server could not answer. (HTTP " + status + ")", ja: "サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。" });
}
// steerExclErrorText is an exception as a sentence: a plain Error carries one this file wrote, without "Error: ".
function steerExclErrorText(e) {
  return e && e.name === "Error" && typeof e.message === "string" && e.message ? e.message : String(e);
}
// The operating systems by the names their makers use; the agents report them in lower case.
function steerExclPlatformName(platform) {
  const p = String(platform || "");
  return { macos: "macOS", windows: "Windows", linux: "Linux" }[p.toLowerCase()] || p;
}
function steerExclInvalidList() { return bl({ en: "Could not verify the steering exclusions. Retry to confirm the current settings.", ja: "ステアリングの除外を読み込めませんでした。もう一度試して、いまの設定を確かめてください。" }); }
function steerExclObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function steerExclListBody(response, tenant) {
  const d = response?.body, ids = new Set();
  const invalid = () => { throw new Error(steerExclInvalidList()); };
  if (!response?.ok || response.status !== 200 || !steerExclObject(d) || d.schema_version !== "admin_steer_exclusions.v1" ||
      d.tenant_id !== tenant || !Array.isArray(d.steer_exclusions)) invalid();
  for (const p of d.steer_exclusions) {
    if (!steerExclObject(p) || typeof p.id !== "string" || !p.id || p.id.trim() !== p.id || ids.has(p.id) || p.tenant_id !== tenant ||
        !["tenant", "device_group", "device"].includes(p.scope_type) || typeof p.scope_id !== "string" || p.scope_id.trim() !== p.scope_id ||
        (p.scope_type === "tenant" ? p.scope_id !== "" : !p.scope_id) || p.status !== "active" || typeof p.note !== "string" ||
        !Array.isArray(p.excluded_app_signing_ids) || !p.excluded_app_signing_ids.length ||
        p.excluded_app_signing_ids.some(x => typeof x !== "string" || !x || x.trim() !== x) ||
        new Set(p.excluded_app_signing_ids).size !== p.excluded_app_signing_ids.length) invalid();
    ids.add(p.id);
  }
  return d.steer_exclusions;
}
// One page of what devices report, checked: every row this tenant's, no device twice across pages. The column it
// feeds says "n of m devices apply this", so a page that cannot be trusted makes the whole column unknown.
function steerExclObservedPage(response, tenant, devices) {
  const d = response?.body;
  const invalid = () => { throw new Error("Incomplete device observations"); };
  const ids = v => v === null || (Array.isArray(v) && v.every(x => typeof x === "string" && x.trim()));
  if (!response?.ok || response.status !== 200 || !steerExclObject(d) || d.tenant_id !== tenant || !Array.isArray(d.observed) ||
      !Number.isSafeInteger(d.total_estimate) || typeof d.next_cursor !== "string") invalid();
  for (const e of d.observed) {
    if (!steerExclObject(e) || e.tenant_id !== tenant || typeof e.device_identity !== "string" || !e.device_identity.trim() || devices.has(e.device_identity) ||
        typeof e.device_group !== "string" || typeof e.platform !== "string" || !ids(e.admin_app_signing_ids) || !ids(e.effective_app_signing_ids) ||
        (e.ignored_app_signing_ids !== undefined && !ids(e.ignored_app_signing_ids))) invalid();
    devices.add(e.device_identity);
  }
  return { observed: d.observed, next: d.next_cursor, total: d.total_estimate };
}
// The organization's device groups (GET /admin/device-groups), checked. A group scope matches a device by the name
// of the group its enrolment assigns, so the scope is chosen from these names; a free-text id that matched no group
// was saved and applied to no device. A read that cannot be checked throws: it offers nothing to choose.
function steerExclGroupRegistry(response, tenant) {
  const d = response?.body;
  const name = v => typeof v === "string" && v.trim() !== "";
  if (!response?.ok || response.status !== 200 || !steerExclObject(d) || d.schema_version !== "admin_device_group_registry.v1" ||
      !name(d.tenant_id) || (tenant && d.tenant_id !== tenant) || !Array.isArray(d.groups) ||
      d.groups.some(g => !steerExclObject(g) || !name(g.id) || !name(g.name) || (g.tenant_id != null && g.tenant_id !== d.tenant_id))) {
    throw new Error("Unverified device groups");
  }
  return { tenant: d.tenant_id, names: d.groups.map(g => g.name.trim()) };
}
async function steerExclReadGroups(tenant) {
  const r = await apiFetch("GET", "/admin/device-groups" + (tenant ? "?expected_tenant_id=" + encodeURIComponent(tenant) : ""), undefined, "control");
  return steerExclGroupRegistry(r, tenant);
}
function steerExclObservedBody(response, tenant) {
  const page = steerExclObservedPage(response, tenant, new Set());
  if (page.next !== "" || page.total !== page.observed.length) throw new Error("Incomplete device observations");
  return page.observed;
}
// Every page, not the first 200: a tenant with more reporting devices than one page holds saw the column read
// "not known" on every row, always, because the first page alone could never be complete.
async function steerExclReadAllObserved(tenant) {
  const devices = new Set(), all = [];
  let cursor = "", total = null;
  for (;;) {
    const o = await apiFetch("GET", "/admin/steer-exclusions/observed?limit=500" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "") +
      "&expected_tenant_id=" + encodeURIComponent(tenant));
    const page = steerExclObservedPage(o, tenant, devices);
    if (total === null) total = page.total;
    // The set moved under the reader (a device reported between pages): what was read is not one picture.
    if (page.total !== total) throw new Error("Incomplete device observations");
    all.push(...page.observed);
    if (page.next === "") break;
    if (!page.observed.length || page.next === cursor) throw new Error("Incomplete device observations");
    cursor = page.next;
  }
  if (all.length !== total) throw new Error("Incomplete device observations");
  return all;
}

async function renderSteerExclList(listHost) {
  if (listHost.isConnected === false) return;
  const selection = steerExclSelection(), fresh = freshRender(listHost);
  const current = () => fresh() && listHost.isConnected !== false && selection === steerExclSelection();
  uiState(listHost, "loading");
  let items, tenant;
  let devices = [];
  try {
    // Read from the AUTHORITY, not from an enforcing Edge's copy. Writes land on the control plane (the Edge
    // refuses them and the console routes them there), and the Edge refreshes its cache on a poll — so reading
    // the Edge showed a rule the operator had just created as missing for up to fifteen seconds.
    const path = "/admin/steer-exclusions" + (selection ? "?expected_tenant_id=" + encodeURIComponent(selection) : "");
    const [r, organization] = await Promise.all([apiFetch("GET", path, undefined, "control"), apiFetch("GET", "/admin/tenant", undefined, "control")]);
    if (!current()) return;
    if (!r.ok) throw new Error(steerExclReadFailure(r.status));
    tenant = organization?.body?.tenant_id;
    if (!organization?.ok || organization.status !== 200 || typeof tenant !== "string" || !tenant.trim() || (selection && selection !== tenant)) throw new Error(steerExclInvalidList());
    items = steerExclListBody(r, tenant);
  } catch (e) { if (!current()) return; uiState(listHost, "error", steerExclErrorText(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderSteerExclList(listHost) }); return; }
  // Device reality, best-effort: an authored rule that no device applies is invisible otherwise, and silence is
  // exactly what this screen must not have. A failure here costs the column, not the list.
  // ★ AND A REFUSED READ IS NOT AN EMPTY ONE (2026-08-17). Whichever way this failed, `devices` became [] and
  // the applied column printed an em dash — which on this screen means "no device this rule covers is applying
  // it", the loudest statement the column can make. The comment above says silence is exactly what this screen
  // must not have; an unread observation set said something worse than silence.
  let devicesUnread = false;
  try {
    devices = await steerExclReadAllObserved(tenant);
  } catch (e) { devices = []; devicesUnread = true; }
  // A group scope whose group is gone applies to no device. (A rename carries the exclusion to the new name, and a
  // group is not deleted while an exclusion names it; one saved before those rules can still name a missing group.)
  // Unread is not "found".
  const groupScoped = items.some(x => x.scope_type === "device_group");
  let groupNames = null;
  if (groupScoped) {
    try { groupNames = new Set((await steerExclReadGroups(tenant)).names); } catch (_) { groupNames = null; }
  }
  if (!current()) return;
  if (!items.length) {
    if (!current()) return;
    uiState(listHost, "empty", bl({ en: "No admin-authored steering exclusions yet. Add one to exclude an app from steering to DSSE Edge for a tenant, group, or device.", ja: "管理者が設定したステアリングの除外はまだありません。除外を追加すると、テナント、端末グループ、端末の単位で、アプリを DSSE Edge へのステアリングから外せます。" }));
    return;
  }
  const mayWrite = steerExclMayWrite();
  const rows = items.map((x) => {
    const ids = x.excluded_app_signing_ids || [];
    const idCell = el("td", {});
    if (!ids.length) idCell.appendChild(el("span", { class: "ui-view-desc", text: "—" }));
    else ids.forEach((id) => idCell.appendChild(el("div", {}, el("code", { text: id }))));
    const applied = devicesUnread
      ? el("td", {}, uiBadge(bl({ en: "not known", ja: "不明" }), "off"))
      : steerExclAppliedCell(x, devices);
    const groupMissing = x.scope_type === "device_group" && groupNames !== null && !groupNames.has(x.scope_id);
    return el("tr", {}, [
      el("td", {}, [uiBadge(steerExclScopeLabel(x.scope_type), "off"), x.scope_id ? el("div", { class: "ui-view-desc" }, el("code", { text: x.scope_id })) : null,
        groupMissing ? el("div", {}, uiBadge(bl({ en: "Group not found", ja: "グループが見つかりません" }), "warn")) : null,
        groupMissing ? el("div", { class: "ui-view-desc", text: bl({ en: "Applies to no device.", ja: "どの端末にも適用されません。" }) }) : null]),
      idCell,
      applied,
      el("td", { class: "ui-view-desc", text: x.note || "—" }),
      el("td", {}, uiBadge(x.status === "active" || !x.status ? bl({ en: "Active", ja: "有効" }) : (x.status), x.status === "active" || !x.status ? "ok" : "off")),
      mayWrite ? el("td", { class: "ui-row-actions" }, [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openSteerExclForm(listHost.parentNode, x) }),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => deleteSteerExcl(x, listHost) }),
      ]) : null,
    ].filter(Boolean));
  });
  if (!current()) return;
  listHost.innerHTML = "";
  listHost.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Scope", ja: "適用先" }) }),
      el("th", { text: bl({ en: "Excluded apps", ja: "除外するアプリ" }) }),
      el("th", { text: bl({ en: "Applied", ja: "適用状況" }) }),
      el("th", { text: bl({ en: "Note", ja: "メモ" }) }),
      el("th", { text: bl({ en: "Status", ja: "状態" }) }),
      mayWrite ? el("th", { class: "ui-row-actions", text: bl({ en: "Actions", ja: "操作" }) }) : null,
    ].filter(Boolean))),
    el("tbody", {}, rows),
  ]));
  if (devicesUnread) {
    // One sentence for the whole column, so "not known" in every row is explained once rather than read as a
    // per-rule fact.
    listHost.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "Device observations are unavailable, incomplete, or could not be verified. The Applied column says \"not known\".",
      ja: "端末の適用状況を、すべては読み込めませんでした。そのため「適用状況」の列は「不明」と表示しています。" }) }));
  }
  if (groupScoped && groupNames === null) {
    listHost.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "Device groups could not be loaded, so whether each group still exists was not checked.",
      ja: "端末グループを読み込めませんでした。そのため、適用先の端末グループがまだあるかどうかは確かめていません。" }) }));
  }
}

// One editor owns one policy ID, including retries after an unconfirmed response.
// This prevents duplicate creates; it does not make the upsert or its audit exactly-once.
function steerExclNewID() {
  return "sx_" + Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, "0")).join("");
}
function steerExclUnconfirmed() {
  return bl({ en: "The result could not be confirmed. The change may already be saved. Retry here to use the same exclusion, or close and reload the list before making another change.",
    ja: "反映されたかどうか、確かめられませんでした。変更はすでに保存されている可能性があります。この画面でもう一度試すと、同じ除外として保存します。または、閉じて一覧を再読み込みしてから、次の変更をしてください。" });
}
function steerExclSaveConfirmed(r, expected) {
  const p = r?.body;
  if (!r?.ok || r.status !== 200 || !steerExclObject(p)) return false;
  try { steerExclListBody({ ok: true, status: 200, body: { schema_version: "admin_steer_exclusions.v1", tenant_id: expected.tenant_id, steer_exclusions: [p] } }, expected.tenant_id); }
  catch (_) { return false; }
  return ["id", "tenant_id", "scope_type", "scope_id", "note"].every(k => p[k] === expected[k]) &&
    p.excluded_app_signing_ids.length === expected.excluded_app_signing_ids.length &&
    expected.excluded_app_signing_ids.every(id => p.excluded_app_signing_ids.includes(id));
}
// steerExclFailed throws for a write that was not confirmed: the refusal when the server refused (nothing was
// saved), otherwise an unknown outcome, whose bare status is kept for the English screen only.
function steerExclFailed(r) {
  const refused = steerExclRefusal(r);
  if (refused) { const e = new Error(refused); e.refused = true; throw e; }
  throw new Error(r?.ok ? "" : bl({ en: "HTTP " + r?.status, ja: "" }));
}
function steerExclDeleteConfirmed(r, id, tenant) {
  return r?.ok === true && r.status === 200 && steerExclObject(r.body) && r.body.deleted === true && r.body.id === id && r.body.tenant_id === tenant;
}

// Keep errors beside the unchanged input, and bind every mutation to the verified
// organization. Leaving the view discards its late UI result, not the server write.
function steerExclMutationDialog(opts) {
  const selection = steerExclSelection();
  let closed = false, pending = false, ready = false, tenant, observer;
  const notice = el("div", { role: "status", text: bl({ en: "Checking organization…", ja: "テナントを確かめています…" }) });
  const retry = el("button", { class: "ui-btn", text: bl({ en: "Retry", ja: "再試行" }) });
  retry.hidden = true;
  const submit = el("button", { class: "ui-btn " + (opts.danger ? "ui-btn-danger" : "ui-btn-primary"), text: opts.submitLabel });
  const close = () => { if (closed) return; closed = true; observer?.disconnect(); backdrop.remove(); document.removeEventListener("keydown", onKey); };
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => { if (!pending) close(); } });
  const onKey = e => { if (e.key === "Escape" && !pending) close(); };
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: e => { if (e.target === backdrop && !pending) close(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: opts.title }),
      el("div", { class: "ui-modal-body" }, [...opts.body, notice, retry]),
      el("div", { class: "ui-modal-foot" }, [cancel, submit]),
    ]),
  ]);
  document.body.appendChild(backdrop);
  document.addEventListener("keydown", onKey);
  const active = () => {
    if (closed) return false;
    if (opts.host.isConnected === false || selection !== steerExclSelection()) { close(); return false; }
    return true;
  };
  const lock = () => {
    backdrop.querySelectorAll("input,select,textarea").forEach(n => { n.disabled = pending || !ready; });
    submit.disabled = pending || !ready; cancel.disabled = pending; retry.disabled = pending;
  };
  const error = message => { notice.setAttribute("role", "alert"); notice.textContent = message; };
  const load = async () => {
    if (!active()) return;
    ready = false; retry.hidden = true; lock();
    try {
      const r = await apiFetch("GET", "/admin/tenant", undefined, "control");
      if (!active()) return;
      tenant = r?.body?.tenant_id;
      if (!r?.ok || r.status !== 200 || typeof tenant !== "string" || !tenant || tenant.trim() !== tenant ||
          (selection && tenant !== selection) || (opts.tenantID && tenant !== opts.tenantID)) throw new Error();
      ready = true; notice.textContent = ""; notice.setAttribute("role", "status");
    } catch (_) {
      if (!active()) return;
      error(bl({ en: "Could not verify the organization. Retry before changing this exclusion.", ja: "テナントを確かめられませんでした。この除外を変更する前に、もう一度試してください。" })); retry.hidden = false;
    } finally { if (active()) lock(); }
  };
  retry.addEventListener("click", load);
  submit.addEventListener("click", async () => {
    if (!active() || pending || !ready) return;
    pending = true; lock(); notice.textContent = "";
    try {
      if (await opts.onSubmit(tenant) === false) return;
      if (!active()) return;
      close(); opts.onSuccess();
    } catch (e) {
      // A refusal says why and that nothing was changed; only an answer that is not one may have been saved.
      if (active()) error(e?.refused ? e.message : steerExclUnconfirmed() + (e?.message ? " (" + e.message + ")" : ""));
    } finally { pending = false; if (active()) lock(); }
  });
  observer = new MutationObserver(() => { active(); });
  observer.observe(document.body, { childList: true, subtree: true });
  load();
}

function openSteerExclForm(host, existing) {
  existing = existing || null;
  const id = existing ? existing.id : steerExclNewID();
  const scopeF = uiField({ name: "scope_type", label: bl({ en: "Scope", ja: "適用先" }), type: "select",
    value: existing ? (existing.scope_type || "device") : "device", options: [
      { value: "tenant", label: bl({ en: "Tenant (whole tenant)", ja: "テナント全体" }) },
      { value: "device_group", label: bl({ en: "Device group", ja: "端末グループ" }) },
      { value: "device", label: bl({ en: "Device", ja: "端末" }) },
    ] });
  const scopeIDF = uiField({ name: "scope_id", label: bl({ en: "Device identity", ja: "端末 ID" }), value: existing && existing.scope_type === "device" ? (existing.scope_id || "") : "",
    placeholder: "mac-dev-1", hint: bl({ en: "The id of the device this applies to.", ja: "この除外を適用する端末の ID です。" }) });
  // A group scope is chosen from the organization's device groups by name; there is no free-text fallback, because a
  // name that matches no group was saved and applied to no device. Loaded when the group scope is first shown.
  const groupSelectID = "steerexcl-group-" + id;
  const groupBody = el("div", {});
  const groupError = el("div", { class: "ui-field-error-msg", role: "alert" });
  const groupF = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", for: groupSelectID, text: bl({ en: "Device group", ja: "端末グループ" }) }), groupBody, groupError]);
  const formerGroup = existing && existing.scope_type === "device_group" ? (existing.scope_id || "") : "";
  let groups = null, groupLoad = 0, groupSelect = null;
  const renderGroups = () => {
    groupBody.innerHTML = ""; groupSelect = null;
    const kept = groups.names.includes(formerGroup) ? formerGroup : "";
    if (!groups.names.length) {
      uiState(groupBody, "empty", bl({ en: "There are no device groups yet. Create one in the Device groups tab of the Devices screen.",
        ja: "端末グループはまだありません。「端末」画面の「端末グループ」タブで作成してください。" }));
    }
    if (formerGroup && !kept) {
      groupBody.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "The device group \"" + formerGroup + "\" of this exclusion was not found. Choose a group.",
        ja: "適用先の端末グループ「" + formerGroup + "」は見つかりませんでした。グループを選び直してください。" }) }));
    }
    if (!groups.names.length) return;
    groupSelect = el("select", { class: "ui-select", id: groupSelectID }, [
      el("option", { value: "", text: bl({ en: "Choose a device group", ja: "端末グループを選んでください" }) }),
      ...groups.names.map(n => el("option", { value: n, text: n })),
    ]);
    groupSelect.value = kept;
    groupSelect.disabled = !!(scopeSelect && scopeSelect.disabled);
    groupSelect.addEventListener("change", () => { groupError.textContent = ""; });
    groupBody.appendChild(groupSelect);
  };
  const loadGroups = async () => {
    const seq = ++groupLoad;
    groups = null; groupSelect = null;
    uiState(groupBody, "loading");
    let read;
    try { read = await steerExclReadGroups(steerExclSelection()); } catch (_) {
      if (seq !== groupLoad) return;
      uiState(groupBody, "error", bl({ en: "Could not load device groups.", ja: "端末グループを読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: loadGroups });
      return;
    }
    if (seq !== groupLoad) return;
    groups = read; renderGroups();
  };
  // A device scope names one of this tenant's devices. They are offered as the ID is typed, and an ID that is none
  // of them is not saved: it used to be, and applied to no device. When the devices cannot be read, the save goes
  // to the server unchecked, as before.
  const deviceListID = "steerexcl-devices-" + id;
  let devices = null, deviceLoad = 0;
  const loadDevices = async () => {
    const seq = ++deviceLoad, tenant = steerExclSelection();
    let r;
    try {
      r = await apiFetch("GET", "/admin/enrolled-devices" + (tenant ? "?expected_tenant_id=" + encodeURIComponent(tenant) : ""), undefined, "control");
    } catch (_) { return; }
    const b = r?.body;
    if (seq !== deviceLoad || !r?.ok || !steerExclObject(b) || b.schema_version !== "admin_enrolled_inventory.v1" ||
        typeof b.tenant_id !== "string" || !b.tenant_id || (tenant && b.tenant_id !== tenant) || !Array.isArray(b.devices)) return;
    const names = b.devices.map(d => (steerExclObject(d) && typeof d.identity === "string") ? d.identity.trim() : "").filter(Boolean);
    devices = { tenant: b.tenant_id, keys: new Set(names.map(n => n.toLowerCase())) };
    const input = scopeIDF.el.querySelector("input");
    if (input) {
      input.setAttribute("list", deviceListID);
      scopeIDF.el.appendChild(el("datalist", { id: deviceListID }, names.map(n => el("option", { value: n }))));
    }
  };
  const idsF = uiField({ name: "ids", label: bl({ en: "Excluded AppIDs", ja: "除外するアプリの識別子" }), type: "textarea",
    value: existing ? ((existing.excluded_app_signing_ids || []).join("\n")) : "",
    placeholder: "subject:Example Corp\nthumbprint:1941ce62…\ncom.example.app",
    hint: bl({ en: "One AppID per line. Cross-platform (recommended): subject:<org> (vendor) or thumbprint:<sha256> (exact pin) — one entry matches on both macOS and Windows. OS-specific: macOS signing-id:<bundle id> / team-id:<TEAMID>; Windows publisher:<name> / signed:<exe>. Bare = macOS signing-id / Windows image-path. Each device applies only the forms its OS understands.", ja: "1行に1つ入力します。おすすめは、macOS と Windows の両方に効く subject:<会社名>（ソフトウェアの発行元）か thumbprint:<sha256>（証明書を1つに固定）です。OS ごとの形式は、macOS が signing-id:<bundle id> と team-id:<TEAMID>、Windows が publisher:<名前> と signed:<exe> です。接頭辞のない値は、macOS では signing-id、Windows では実行ファイルのパスとして扱います。各端末は、その OS で使える形式だけを適用します。" }) });
  const noteF = uiField({ name: "note", label: bl({ en: "Note", ja: "メモ" }), value: existing ? (existing.note || "") : "",
    placeholder: bl({ en: "Why this app is excluded (optional).", ja: "このアプリを除外する理由（任意）" }) });

  // One target field per scope: none for the tenant, the group select for a group, the device id for a device.
  const syncScopeID = () => {
    const t = scopeF.get();
    scopeIDF.el.style.display = t === "device" ? "" : "none";
    groupF.style.display = t === "device_group" ? "" : "none";
    if (t === "device_group" && groupLoad === 0) loadGroups();
    if (t === "device" && deviceLoad === 0) loadDevices();
  };
  const scopeSelect = scopeF.el.querySelector("select");
  if (scopeSelect) scopeSelect.addEventListener("change", syncScopeID);
  syncScopeID();

  steerExclMutationDialog({
    host, tenantID: existing?.tenant_id,
    title: existing ? bl({ en: "Edit steering exclusion", ja: "ステアリングの除外を編集" }) : bl({ en: "Add a steering exclusion", ja: "ステアリングの除外を追加" }),
    body: [scopeF.el, scopeIDF.el, groupF, idsF.el, noteF.el],
    submitLabel: existing ? bl({ en: "Save changes", ja: "保存" }) : bl({ en: "Add exclusion", ja: "追加" }),
    onSubmit: async tenant => {
      const scopeType = scopeF.get();
      const ids = [...new Set((idsF.get() || "").split("\n").map(s => s.trim()).filter(Boolean))];
      idsF.setError(""); scopeIDF.setError(""); groupError.textContent = "";
      if (!ids.length) { idsF.setError(bl({ en: "List at least one app identifier.", ja: "アプリの識別子を1つ以上入力してください。" })); return false; }
      let scopeID = "";
      if (scopeType === "device") {
        scopeID = scopeIDF.get().trim();
        if (!scopeID) { scopeIDF.setError(bl({ en: "Enter a device identity.", ja: "端末 ID を入力してください。" })); return false; }
        if (devices && devices.tenant === tenant && !devices.keys.has(scopeID.toLowerCase())) {
          scopeIDF.setError(bl({ en: "No device of this tenant has this ID, so nothing was saved. Enter the ID as the Devices screen shows it.",
            ja: "この ID の端末はこのテナントにないため、保存していません。「端末」に表示されているとおりの ID を入力してください。" }));
          return false;
        }
      } else if (scopeType === "device_group") {
        // Groups read for another organization than the one this save is bound to are not a choice for it.
        if (!groups || groups.tenant !== tenant) {
          if (groups) loadGroups();
          groupError.textContent = bl({ en: "The device groups are not loaded, so nothing was saved.", ja: "端末グループをまだ読み込めていないため、保存していません。" });
          return false;
        }
        scopeID = groupSelect ? groupSelect.value : "";
        if (!scopeID) { groupError.textContent = bl({ en: "Choose a device group.", ja: "端末グループを選んでください。" }); return false; }
      }
      const body = { id, tenant_id: tenant, scope_type: scopeType, scope_id: scopeID, excluded_app_signing_ids: ids, note: noteF.get() };
      const r = await apiFetch("POST", "/admin/steer-exclusions?expected_tenant_id=" + encodeURIComponent(tenant), body, "control");
      // The group went away after the list was read: refused, nothing saved. Read the groups again.
      if (scopeType === "device_group" && r?.status === 400 && r?.body?.reason === "device_group_not_found") {
        loadGroups();
        groupError.textContent = bl({ en: "This device group was not found, so nothing was saved. Choose a group again.", ja: "選んだ端末グループが見つからないため、保存していません。選び直してください。" });
        return false;
      }
      // The server could not read the groups to check the choice, and saved nothing (it says so).
      if (scopeType === "device_group" && r?.status === 503 && /device groups could not be read/.test(String(r?.body?.error || ""))) {
        groupError.textContent = bl({ en: "The server could not read the device groups, so nothing was saved. Try again later.",
          ja: "サーバーで端末グループを読み込めなかったため、保存していません。しばらくしてから、もう一度試してください。" });
        return false;
      }
      if (!steerExclSaveConfirmed(r, body)) steerExclFailed(r);
    },
    onSuccess: () => {
      uiToast(existing ? bl({ en: "Exclusion saved.", ja: "除外を保存しました。" }) : bl({ en: "Exclusion added.", ja: "除外を追加しました。" }), "ok");
      renderSteerExclAuthored(host);
    },
  });
}

function deleteSteerExcl(x, listHost) {
  steerExclMutationDialog({
    host: listHost, tenantID: x.tenant_id,
    title: bl({ en: "Delete this steering exclusion?", ja: "このステアリングの除外を削除しますか？" }),
    body: [el("div", { text: bl({ en: "The excluded apps will be steered through DSSE Edge again on the affected devices (subject to the loop-prevention floor and any dev scaffold).", ja: "除外していたアプリの通信は、対象の端末で再び DSSE Edge を通るようになります。組み込みの除外と開発用の除外は残ります。" }) })],
    submitLabel: bl({ en: "Delete", ja: "削除" }), danger: true,
    onSubmit: async tenant => {
      const r = await apiFetch("DELETE", "/admin/steer-exclusions/" + encodeURIComponent(x.id) + "?expected_tenant_id=" + encodeURIComponent(tenant), undefined, "control");
      if (!steerExclDeleteConfirmed(r, x.id, tenant)) steerExclFailed(r);
    },
    onSuccess: () => {
      uiToast(bl({ en: "Exclusion deleted.", ja: "除外を削除しました。" }), "ok");
      renderSteerExclList(listHost);
    },
  });
}

// ---------------------------------------------------------------------------
// Section 2 — Observed on devices (reverse telemetry; read-only). Shows what a device ACTUALLY excludes —
// floor + scaffold + admin policy as applied — so silent exclusions become accountable.
//
// SCALE REDESIGN: the old design rendered one
// card per device (observed.forEach(dev => card)) and broke at fleet scale. This is now a SEARCH-FIRST,
// SUMMARY-ANCHORED surface — never "fetch everything":
//   • a summary bar (devices reporting + an anomalous shortcut),
//   • a "Devices" view: server-filtered + cursor-paginated dense table, row → detail drawer,
//   • a "By AppID" view: the fleet-wide drift aggregate, click an AppID → drills into the device table.
// All filtering/pagination is server-side via the fixed API contract; classification is authoritative per-entry
// (admin / floor / unmanaged by membership in the device's admin_/unmanaged_app_signing_ids).
// ---------------------------------------------------------------------------

// Observed-pane state, persisted across re-renders so a "By AppID" drill keeps its app= filter.
let _steerExclObservedView = "devices"; // "devices" | "by-app"
let _steerExclObservedFilters = { device: "", group: "", app: "", anomalous: false };

function steerExclRelTime(ts) {
  if (!ts) return bl({ en: "never", ja: "なし" });
  const d = new Date(ts);
  if (isNaN(d.getTime())) return String(ts);
  return window.dsseFormatTime(d);
}

function steerExclDebounce(fn, ms) {
  let t;
  return function () { clearTimeout(t); t = setTimeout(fn, ms); };
}

// steerExclClassifyEntry returns the authoritative class of one effective AppID for a device:
// "admin" (admin-authored), "unmanaged" (neither admin nor known floor — the accountability signal), or
// "floor" (everything else: loop-prevention self-image / known dev scaffold). Per the API contract this is by
// list membership, NOT the old "first N = baseline" position heuristic.
function steerExclClassifyEntry(id, dev) {
  const sid = String(id);
  if ((dev.admin_app_signing_ids || []).indexOf(sid) >= 0) return "admin";
  if ((dev.unmanaged_app_signing_ids || []).indexOf(sid) >= 0) return "unmanaged";
  return "floor";
}

function steerExclClassBadge(cls) {
  if (cls === "unmanaged") return uiBadge(bl({ en: "unmanaged", ja: "設定にない" }), "warn");
  if (cls === "admin") return uiBadge(bl({ en: "admin", ja: "管理者の設定" }), "ok");
  return uiBadge(bl({ en: "floor", ja: "組み込み" }), "off");
}

// renderSteerExclObserved is the observed-pane shell: description, a summary bar, a Devices/By-AppID switch, and
// the active inner view. It never lists the whole fleet — each inner view queries the server with filters+paging.
function renderSteerExclObserved(host) {
  host.innerHTML = "";
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "What devices actually exclude — the loop-prevention floor and any dev scaffold appear here even though they aren't admin-authored. Read-only telemetry reported by the endpoint agent. Search and filter the fleet rather than browsing every device.", ja: "各端末で実際に効いている除外です。管理者が設定していない組み込みの除外と開発用の除外も、ここに表示します。端末のエージェントが報告した内容で、ここからは変更できません。端末が多いときは、検索や絞り込みで探してください。" }) }));

  const summaryHost = el("div", { class: "ui-kv", style: "margin:6px 0 12px; display:flex; gap:18px; flex-wrap:wrap; align-items:center;" });
  host.appendChild(summaryHost);
  renderSteerExclObservedSummary(summaryHost, host);

  host.appendChild(uiTabs([
    { id: "devices", label: bl({ en: "Devices", ja: "端末" }) },
    { id: "by-app", label: bl({ en: "By AppID", ja: "アプリの識別子ごと" }) },
  ], _steerExclObservedView, (id) => { _steerExclObservedView = id; renderSteerExclObserved(host); }));

  const pane = el("div", {});
  host.appendChild(pane);
  if (_steerExclObservedView === "by-app") renderSteerExclByApp(pane, host);
  else renderSteerExclDevices(pane, host);
}

// renderSteerExclObservedSummary fills the always-on fleet-health bar: total reporters + a prominent anomalous
// shortcut. Both are cheap total_estimate reads (limit=1) — no list. The anomalous chip jumps to the filter.
async function renderSteerExclObservedSummary(summaryHost, host) {
  summaryHost.innerHTML = "";
  summaryHost.appendChild(el("span", { class: "ui-view-desc", text: bl({ en: "Loading fleet summary…", ja: "端末の集計を読み込み中…" }) }));
  let total = null, anomalous = null;
  try {
    const [rAll, rAnom] = await Promise.all([
      apiFetch("GET", "/admin/steer-exclusions/observed?limit=1"),
      apiFetch("GET", "/admin/steer-exclusions/observed?anomalous=true&limit=1"),
    ]);
    if (rAll.ok && rAll.body) total = rAll.body.total_estimate || 0;
    if (rAnom.ok && rAnom.body) anomalous = rAnom.body.total_estimate || 0;
  } catch (e) { /* leave summary best-effort */ }
  summaryHost.innerHTML = "";
  if (total == null) {
    summaryHost.appendChild(el("span", { class: "ui-view-desc", text: bl({ en: "Fleet summary unavailable.", ja: "端末の集計を読み込めませんでした。" }) }));
    return;
  }
  summaryHost.appendChild(el("span", {}, [
    el("strong", { text: String(total) }),
    document.createTextNode(bl({ en: " ", ja: "" })),
    el("span", { class: "ui-view-desc", text: bl({ en: "devices reporting", ja: "台の端末から報告があります" }) }),
  ]));
  if (anomalous != null) {
    if (anomalous > 0) {
      summaryHost.appendChild(el("button", {
        class: "ui-btn ui-btn-sm ui-btn-danger",
        title: bl({ en: "Show only devices with unmanaged exclusions", ja: "設定にない除外がある端末だけを表示します" }),
        text: "⚠ " + bl({ en: anomalous + " devices with unmanaged exclusions", ja: "設定にない除外がある端末：" + anomalous + "台" }),
        onClick: () => {
          _steerExclObservedView = "devices";
          _steerExclObservedFilters = { device: "", group: "", app: "", anomalous: true };
          renderSteerExclObserved(host);
        },
      }));
    } else {
      summaryHost.appendChild(uiBadge(bl({ en: "0 anomalous", ja: "設定にない除外はありません" }), "ok"));
    }
  }
}

// renderSteerExclDevices is the server-paginated device table. Text inputs debounce → requery from page 1; a
// "Load more" button appends the next cursor page. A generation token discards stale in-flight responses.
function renderSteerExclDevices(pane, host) {
  pane.innerHTML = "";
  const f = _steerExclObservedFilters;

  const deviceF = uiField({ name: "device", label: bl({ en: "Device", ja: "端末" }), value: f.device, placeholder: "mac-dev-1 " + bl({ en: "or", ja: "または" }) + " mac-*", hint: bl({ en: "Exact, or a prefix ending in *.", ja: "完全に一致する名前か、* で終わる前方一致で指定します。" }) });
  const groupF = uiField({ name: "group", label: bl({ en: "Group", ja: "端末グループ" }), value: f.group, placeholder: "engineering" });
  const appF = uiField({ name: "app", label: bl({ en: "AppID", ja: "アプリの識別子" }), value: f.app, placeholder: "team-id:Q6L2SF6YDW" });
  const anomF = uiField({ name: "anomalous", label: bl({ en: "Anomalous only", ja: "設定にない除外がある端末だけ" }), type: "checkbox", value: f.anomalous });
  [deviceF, groupF, appF].forEach((x) => { x.el.style.marginBottom = "0"; x.el.style.minWidth = "180px"; });
  anomF.el.style.marginBottom = "0";

  pane.appendChild(el("div", { class: "ui-toolbar", style: "gap:12px; flex-wrap:wrap; align-items:flex-end;" }, [deviceF.el, groupF.el, appF.el, anomF.el]));

  const countHost = el("div", { class: "ui-view-desc", style: "margin:6px 0;" });
  pane.appendChild(countHost);
  const tableHost = el("div", {});
  pane.appendChild(tableHost);
  const moreHost = el("div", { style: "margin-top:10px;" });
  pane.appendChild(moreHost);

  let gen = 0;          // request generation; stale responses are ignored
  let cursor = "";      // next_cursor for "Load more"
  let loaded = 0;       // rows shown so far
  let total = 0;        // total_estimate
  let tbody = null;     // table body to append into

  const syncFilters = () => {
    f.device = deviceF.get(); f.group = groupF.get(); f.app = appF.get(); f.anomalous = anomF.get();
  };

  const updateCount = (capped) => {
    countHost.innerHTML = "";
    countHost.appendChild(document.createTextNode(bl({ en: "Showing " + loaded + " of ~" + total, ja: "約" + total + "台中" + loaded + "台を表示" })));
    if (capped) countHost.appendChild(el("span", { class: "ui-view-desc", text: "  · " + bl({ en: "showing most recent reporters (cache bound)", ja: "保存できる件数に上限があるため、最近報告した端末だけを表示しています" }) }));
  };

  const load = async (reset) => {
    syncFilters();
    const myGen = ++gen;
    if (reset) { cursor = ""; loaded = 0; total = 0; tbody = null; }
    if (reset) uiState(tableHost, "loading");
    moreHost.innerHTML = "";
    const params = [];
    if (f.device) params.push("device=" + encodeURIComponent(f.device));
    if (f.group) params.push("group=" + encodeURIComponent(f.group));
    if (f.app) params.push("app=" + encodeURIComponent(f.app));
    if (f.anomalous) params.push("anomalous=true");
    params.push("limit=50");
    if (cursor) params.push("cursor=" + encodeURIComponent(cursor));
    let body;
    try {
      const r = await apiFetch("GET", "/admin/steer-exclusions/observed?" + params.join("&"));
      if (myGen !== gen) return; // superseded
      if (!r.ok) { uiState(tableHost, "error", steerExclReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => load(true) }); return; }
      body = r.body || {};
    } catch (e) {
      if (myGen !== gen) return;
      uiState(tableHost, "error", steerExclErrorText(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => load(true) });
      return;
    }
    const page = body.observed || [];
    total = typeof body.total_estimate === "number" ? body.total_estimate : (loaded + page.length);
    const next = body.next_cursor || "";
    cursor = (next && next !== "|") ? next : "";

    if (reset && !page.length) {
      uiState(tableHost, "empty", bl({ en: "No device matches — or no device has reported yet.", ja: "一致する端末はありません。まだどの端末からも報告がない可能性もあります。" }));
      updateCount(false);
      return;
    }
    if (reset) {
      tbody = el("tbody", {});
      tableHost.innerHTML = "";
      tableHost.appendChild(el("table", { class: "ui-table" }, [
        el("thead", {}, el("tr", {}, [
          el("th", { text: bl({ en: "Device", ja: "端末" }) }),
          el("th", { text: bl({ en: "Group", ja: "端末グループ" }) }),
          el("th", { text: bl({ en: "Platform", ja: "OS" }) }),
          el("th", { text: bl({ en: "#Effective", ja: "効いている除外" }) }),
          el("th", { text: bl({ en: "#Unmanaged", ja: "設定にない除外" }) }),
          el("th", { text: bl({ en: "Reported", ja: "報告日時" }) }),
        ])),
        tbody,
      ]));
    }
    page.forEach((dev) => {
      const eff = dev.effective_app_signing_ids || [];
      const unmanaged = (dev.unmanaged_app_signing_ids || []).length;
      tbody.appendChild(el("tr", { class: "ui-row-clickable", onClick: () => showSteerExclDeviceDetail(dev) }, [
        el("td", {}, el("code", { text: dev.device_identity || "—" })),
        el("td", { text: dev.device_group || "—" }),
        el("td", {}, dev.platform ? uiBadge(steerExclPlatformName(dev.platform), "off") : document.createTextNode("—")),
        el("td", { text: String(eff.length) }),
        el("td", {}, unmanaged > 0 ? uiBadge(String(unmanaged), "warn") : document.createTextNode("0")),
        el("td", { text: steerExclRelTime(dev.reported_at) }),
      ]));
    });
    loaded += page.length;
    // Cache-bound note: when we've drained the cursor but shown fewer than the estimate, the store is bounded.
    updateCount(!cursor && loaded < total);
    moreHost.innerHTML = "";
    if (cursor) {
      moreHost.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Load more", ja: "さらに読み込む" }), onClick: () => load(false) }));
    }
  };

  const debounced = steerExclDebounce(() => load(true), 250);
  [deviceF, groupF, appF].forEach((x) => {
    const inp = x.el.querySelector("input");
    if (inp) inp.addEventListener("input", debounced);
  });
  const anomInp = anomF.el.querySelector("input");
  if (anomInp) anomInp.addEventListener("change", () => load(true));

  load(true);
}

// showSteerExclDeviceDetail is the single-device rich view (the one place a card-density layout is right): the
// full effective set, each entry badged admin / floor / unmanaged by authoritative list membership.
function showSteerExclDeviceDetail(dev) {
  const eff = dev.effective_app_signing_ids || [];
  const idEls = eff.map((id) => el("div", { class: "ui-kv-row" }, [
    el("div", { class: "ui-kv-val" }, el("code", { text: String(id) })),
    el("div", { class: "ui-kv-key" }, steerExclClassBadge(steerExclClassifyEntry(id, dev))),
  ]));
  const overview = el("div", { class: "ui-kv" }, [
    el("div", { class: "ui-kv-row" }, [
      el("div", { class: "ui-kv-key", text: bl({ en: "Device", ja: "端末" }) }),
      el("div", { class: "ui-kv-val" }, [el("code", { text: dev.device_identity || "—" }),
        dev.platform ? document.createTextNode(" ") : null,
        dev.platform ? uiBadge(steerExclPlatformName(dev.platform), "off") : null]),
    ]),
    el("div", { class: "ui-kv-row" }, [
      el("div", { class: "ui-kv-key", text: bl({ en: "Group", ja: "端末グループ" }) }),
      el("div", { class: "ui-kv-val", text: dev.device_group || "—" }),
    ]),
    el("div", { class: "ui-kv-row" }, [
      el("div", { class: "ui-kv-key", text: bl({ en: "Reported", ja: "報告日時" }) }),
      el("div", { class: "ui-kv-val", text: steerExclRelTime(dev.reported_at) }),
    ]),
  ]);
  const m = uiModal({
    title: bl({ en: "Device exclusions", ja: "端末の除外" }),
    body: [
      overview,
      el("h4", { style: "margin:12px 0 4px;", text: bl({ en: "Effective exclusions", ja: "効いている除外" }) + " (" + eff.length + ")" }),
      eff.length ? el("div", { class: "ui-kv" }, idEls) : el("p", { class: "ui-view-desc", text: bl({ en: "None reported.", ja: "報告はありません。" }) }),
    ],
    footer: [el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })],
  });
}

// renderSteerExclByApp is the fleet-wide drift aggregate: which AppIDs are excluded and on how many devices,
// unmanaged-first (already sorted by the API). Clicking an AppID drills into the device table filtered to it.
async function renderSteerExclByApp(pane, host) {
  pane.innerHTML = "";
  pane.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Which AppIDs are excluded across the fleet — unmanaged (neither admin-authored nor known floor) first. Click an AppID to see which devices apply it.", ja: "いずれかの端末で除外されているアプリの識別子です。管理者の設定にも組み込みの除外にもない「設定にない」ものを、先頭に表示します。識別子をクリックすると、それを適用している端末を表示します。" }) }));
  const listHost = el("div", {});
  pane.appendChild(listHost);
  uiState(listHost, "loading");
  let body;
  try {
    const r = await apiFetch("GET", "/admin/steer-exclusions/observed/by-app?limit=100");
    if (!r.ok) { uiState(listHost, "error", steerExclReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderSteerExclByApp(pane, host) }); return; }
    body = r.body || {};
  } catch (e) { uiState(listHost, "error", steerExclErrorText(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderSteerExclByApp(pane, host) }); return; }
  const apps = body.apps || [];
  if (!apps.length) {
    uiState(listHost, "empty", bl({ en: "No exclusions reported across the fleet yet.", ja: "まだどの端末からも除外の報告がありません。" }));
    return;
  }
  const drill = (appID) => {
    _steerExclObservedView = "devices";
    _steerExclObservedFilters = { device: "", group: "", app: appID, anomalous: false };
    renderSteerExclObserved(host);
  };
  // The oldest and the newest of the reports each count rests on: "3 devices" read the same whether those devices
  // reported a minute or a week ago (0.5.2).
  const reportTime = (ts) => (ts ? steerExclRelTime(ts) : "—");
  const rows = apps.map((a) => el("tr", { class: "ui-row-clickable", onClick: () => drill(a.app_id) }, [
    el("td", {}, el("code", { text: a.app_id || "—" })),
    el("td", { text: String(a.device_count || 0) }),
    el("td", {}, steerExclClassBadge(a.class)),
    el("td", { class: "ui-view-desc", text: reportTime(a.oldest_report_at) }),
    el("td", { class: "ui-view-desc", text: reportTime(a.newest_report_at) }),
  ]));
  listHost.innerHTML = "";
  listHost.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "AppID", ja: "アプリの識別子" }) }),
      el("th", { text: bl({ en: "Devices", ja: "端末数" }) }),
      el("th", { text: bl({ en: "Class", ja: "区分" }) }),
      el("th", { text: bl({ en: "Oldest report", ja: "最も古い報告" }) }),
      el("th", { text: bl({ en: "Newest report", ja: "最も新しい報告" }) }),
    ])),
    el("tbody", {}, rows),
  ]));
}

// ---------------------------------------------------------------------------
// Section 3 — Resolved for a device (forward, layer 3 only): the admin set the Edge would serve a given device.
// ---------------------------------------------------------------------------

function renderSteerExclResolved(host) {
  host.innerHTML = "";
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Preview the admin-authored exclusions DSSE Edge serves a specific device: those for the tenant, its device group and the device itself. The device's built-in and development exclusions are not included.", ja: "指定した端末に配られる、管理者が設定した除外を表示します。端末の組み込みの除外と開発用の除外は含みません。" }) }));
  const deviceF = uiField({ name: "device", label: bl({ en: "Device identity", ja: "端末 ID" }), placeholder: "mac-dev-1" });
  deviceF.el.style.marginBottom = "0";
  const goBtn = el("button", { class: "ui-btn ui-btn-primary ui-btn-sm", text: bl({ en: "Resolve", ja: "表示" }) });
  host.appendChild(el("div", { class: "ui-toolbar" }, [deviceF.el, goBtn]));
  const resultHost = el("div", {});
  host.appendChild(resultHost);

  const run = async () => {
    const device = deviceF.get();
    if (!device) { deviceF.setError(bl({ en: "Enter a device identity.", ja: "端末 ID を入力してください。" })); return; }
    uiState(resultHost, "loading");
    let res;
    try {
      const r = await apiFetch("GET", "/admin/steer-exclusions/resolved?device=" + encodeURIComponent(device));
      if (!r.ok) { uiState(resultHost, "error", steerExclReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: run }); return; }
      res = r.body || {};
    } catch (e) { uiState(resultHost, "error", steerExclErrorText(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: run }); return; }
    const ids = (res && res.resolved_app_signing_ids) || [];
    resultHost.innerHTML = "";
    const rows = [
      el("div", { class: "ui-kv-row" }, [
        el("div", { class: "ui-kv-key", text: bl({ en: "Device", ja: "端末" }) }),
        el("div", { class: "ui-kv-val" }, el("code", { text: (res && res.device_identity) || device })),
      ]),
      el("div", { class: "ui-kv-row" }, [
        el("div", { class: "ui-kv-key", text: bl({ en: "Group", ja: "端末グループ" }) }),
        el("div", { class: "ui-kv-val", text: (res && res.device_group) || "—" }),
      ]),
    ];
    resultHost.appendChild(el("div", { class: "ui-kv" }, rows));
    if (!ids.length) {
      resultHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No admin-authored exclusions resolve for this device.", ja: "この端末に配られる、管理者が設定した除外はありません。" }) }));
      return;
    }
    resultHost.appendChild(el("h4", { style: "margin:10px 0 4px;", text: bl({ en: "Resolved admin exclusions", ja: "管理者が設定した除外" }) + " (" + ids.length + ")" }));
    resultHost.appendChild(el("div", { class: "ui-kv" }, ids.map((id) => el("div", { class: "ui-kv-row" }, [
      el("div", { class: "ui-kv-val" }, el("code", { text: String(id) })),
      el("div", { class: "ui-kv-key" }, uiBadge(bl({ en: "admin", ja: "管理者の設定" }), "ok")),
    ]))));
  };
  goBtn.addEventListener("click", run);
  const inp = deviceF.el.querySelector("input");
  if (inp) inp.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
}

// ── Which devices actually apply an authored rule ────────────────────────────────────────────────────────
// An authored rule that no device applies used to be invisible: the authored tab listed it, the observed tab
// listed device reality, and nothing joined the two. Silence is the accepted behaviour for a form a device's OS
// cannot use — but silence the operator cannot see is how an authoring mistake looks exactly like correct
// inapplicability.
//
// steerExclAppIDApplies is a DISPLAY HINT and must track the identifier forms in docs/administration.md
// ("Steering exclusions"). It decides nothing; the agents do. A drift here shows a wrong explanation, never
// wrong behaviour.
function steerExclAppIDApplies(appID, platform) {
  const id = String(appID || "").trim();
  const os = String(platform || "").toLowerCase();
  // Two letters or more: every typed form is a word. "C:" is a drive, and reading it as a type said
  // "form Windows cannot use" about C:\Program Files\Git\usr\bin\ssh.exe (2026-11-08, acceptance C).
  const typed = id.match(/^([a-z][a-z-]+):/i);
  if (typed) {
    const kind = typed[1].toLowerCase();
    if (kind === "subject" || kind === "thumbprint") return true;          // shared forms
    if (kind === "team-id" || kind === "signing-id") return os === "macos";
    if (kind === "publisher" || kind === "signed") return os === "windows";
    return false;                                                          // unknown prefix: ignored everywhere
  }
  // Bare: macOS reads it as a code-signing identifier, Windows as an image-path substring. A macOS signing
  // identifier cannot contain a backslash, a space or brackets, so a Windows install path is inert there.
  if (os === "macos") return /^[A-Za-z0-9._-]+$/.test(id);
  return true;
}

function steerExclDevicesInScope(rule, devices) {
  return (devices || []).filter((d) => {
    if (rule.scope_type === "tenant") return true;
    // Compared through deviceKey: a rule is scoped from one list and matched against another, and the two
    // spell the same machine differently (see ui.js). An exact compare read as "not applied".
    if (rule.scope_type === "device") return deviceKey(d.device_identity) === deviceKey(rule.scope_id);
    if (rule.scope_type === "device_group") return rule.scope_id && d.device_group === rule.scope_id;
    return false;
  });
}

function steerExclAppliedCell(rule, devices) {
  const inScope = steerExclDevicesInScope(rule, devices);
  if (!inScope.length) return el("td", { class: "ui-view-desc", text: "—" });
  const ids = (rule.excluded_app_signing_ids || []).map((i) => String(i).toLowerCase());
  const notes = [];
  let applying = 0;
  inScope.forEach((d) => {
    // What the device applies: its admin set and its whole effective set. A Mac reports a "signing-id:" entry as
    // the bare identifier it applied, and the server files that under "unmanaged", so on a Mac the two spellings
    // are one identifier; read only the admin set and with the prefix, every such rule read "not applied".
    const mac = String(d.platform || "").toLowerCase() === "macos";
    const key = (i) => { const s = String(i).trim().toLowerCase(); return mac && s.startsWith("signing-id:") ? s.slice(11).trim() : s; };
    const have = new Set((d.admin_app_signing_ids || []).concat(d.effective_app_signing_ids || []).map(key));
    const missing = ids.filter((i) => !have.has(key(i)));
    if (!missing.length) { applying++; return; }
    // Split the missing ones: a form this OS cannot use is expected; anything else is not explained.
    const expected = missing.filter((i) => !steerExclAppIDApplies(i, d.platform));
    const unexplained = missing.filter((i) => steerExclAppIDApplies(i, d.platform));
    // The DEVICE's own answer wins over our inference. An agent that reports what it ignored has already
    // decided; inferring from the AppID's shape is only for agents that do not say (older ones, and Windows,
    // which reports its merged set without splitting it).
    const said = (d.ignored_app_signing_ids || []).map((i) => String(i).toLowerCase());
    if (said.length) {
      const unaccounted = missing.filter((i) => said.indexOf(i) < 0);
      if (unaccounted.length) {
        notes.push({ warn: true, text: d.device_identity + bl({ en: ": not applied", ja: "：適用されていません" }) });
      } else {
        notes.push({ warn: false, text: d.device_identity + bl({ en: ": ignored by the device", ja: "：端末が対象外と報告" }) });
      }
      return;
    }
    if (unexplained.length) {
      notes.push({ warn: true, text: d.device_identity + bl({ en: ": not applied", ja: "：適用されていません" }) });
    } else if (expected.length) {
      const osName = steerExclPlatformName(d.platform) || bl({ en: "this OS", ja: "この OS" });
      notes.push({ warn: false, text: d.device_identity + bl({ en: ": form " + osName + " cannot use", ja: "：" + osName + " では使えない形式" }) });
    }
  });
  const cell = el("td", {}, [el("div", { text: applying + "/" + inScope.length })]);
  notes.forEach((n) => cell.appendChild(el("div", {
    class: "ui-view-desc", style: n.warn ? "color:var(--ui-warn,#d98b24)" : "", text: n.text,
  })));
  return cell;
}
