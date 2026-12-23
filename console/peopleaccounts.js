"use strict";

// peopleaccounts.js — "People & Service Accounts". Two jobs:
//   • People    = a read-centric IDENTITY DIRECTORY, normally SYNCED from an IdP/HR source (sources / health /
//                 staleness / import runs surfaced). Manual add is a labeled fallback and grants NO access.
//   • Service accounts / Delegations / Activity = NHI / AGENT governance that actually feeds enforcement
//                 (NHI risk, delegated-grant validity, tool-action boundary).
// Access is NOT granted here — end-user access = sign-in + Internet/Connector Access (idgroup) rules.
// Backend: /admin/human-identities (+ /sources, /sources/health, /import-runs, /import),
//   /admin/non-human-identities (+ /risk, PATCH/DELETE /{id}), /admin/delegated-grants (+ /{id}/revoke),
//   /admin/tool-call-events, /admin/human-approval-events.

// People = the synced identity DIRECTORY, read from the control plane. Service accounts / Delegations / Activity
// pass no plane: apiFetch sends their writes, and the reads the control plane is authoritative for, to the control
// plane, which distributes the config to the Edges; the remaining reads go to the Edge that enforces.
const _PA_DIR = "control";
const _PA_ENF = undefined; // undefined = apiFetch chooses the plane (cpAuthoritative in app.js)
let _paTab = "people";

function renderPeopleView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "People & Service Accounts", ja: "ユーザーとサービスアカウント" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "People imported from your IdP or HR directory, and the accounts that act on their own: service accounts, AI agents and workloads. Being listed here does not by itself let anyone connect; that is decided by sign-in and by the Internet Access and Connector Access rules. Rules that name people read the People list.",
        ja: "IdP や人事システムから取り込んだユーザーと、サービスアカウントや AI エージェントのように自動で動くアカウントを管理します。一覧に載っただけでは接続できません。接続できるかどうかは、サインインと、「インターネットアクセス」「コネクター経由のアクセス」のルールで決まります。ユーザーを指定したルールは、「ユーザー」タブの一覧をもとに判定します。",
      }) }),
    ]),
  ]));
  // Delegations take effect only through the tool-call decision route, which a node registers in lab mode alone, so
  // the tab exists only there.
  const lab = paLabMode();
  if (_paTab === "delegations" && !lab) _paTab = "people";
  content.appendChild(uiTabs([
    { id: "people", label: bl({ en: "People", ja: "ユーザー" }) },
    { id: "accounts", label: bl({ en: "Service accounts", ja: "サービスアカウント" }) },
    lab ? { id: "delegations", label: bl({ en: "Delegations", ja: "委任" }) } : null,
    { id: "activity", label: bl({ en: "Activity", ja: "記録" }) },
  ].filter(Boolean), _paTab, (id) => { _paTab = id; renderPeopleView(content); }));
  const section = el("div", {});
  content.appendChild(section);
  if (_paTab === "accounts") paAccounts(section);
  else if (_paTab === "delegations") paDelegations(section);
  else if (_paTab === "activity") paActivity(section);
  else paPeople(section);
}

async function paGet(path, plane) { const r = await apiFetch("GET", path, undefined, plane); if (!r.ok) throw paReadError(r); return r.body || {}; }

// paFail is an error in the reader's words; the server's own sentence, when there is one, rides along as .detail
// and is shown only as a tooltip. refused marks an answer that says nothing was changed.
function paFail(message, detail, refused = false) { const e = new Error(message); e.reader = true; e.detail = detail || ""; e.refused = refused; return e; }
function paServerText(r) { const b = r && r.body; return typeof b === "string" ? b : (b && typeof b.error === "string" ? b.error : b && typeof b.message === "string" ? b.message : ""); }
function paNotDelegated(raw) {
  return /has not delegated/.test(raw) ? bl({ en: "This tenant has not delegated its management to the operator, so this is not available here.", ja: "このテナントから運用を任されていないため、ここでは扱えません。" }) : "";
}
function paReadError(r) {
  const raw = paServerText(r);
  if (r && r.status === 403) return paFail(paNotDelegated(raw) || bl({ en: "Your role does not allow viewing this list.", ja: "この一覧を見る権限がありません。" }), raw);
  return paFail("", raw || (r && r.status ? "HTTP " + r.status : ""));
}
// paShowReadError puts a failed read on the screen in the reader's words: the tab's own sentence unless the
// error already says why (a refusal); the cause is kept as a tooltip.
function paShowReadError(section, e, unreadable, retry) {
  uiState(section, "error", e && e.reader && e.message ? e.message : unreadable, retry);
  const box = section.querySelector && section.querySelector(".ui-state");
  const detail = e && e.reader ? e.detail : String((e && e.message) || "");
  if (box && detail) box.setAttribute("title", detail);
}

// paCan answers whether the signed-in role may make a change, so a control the server always refuses is not
// offered. When it cannot be known it is offered and the server decides: without a session, and for an operator
// working inside a tenant, whose permission comes from that tenant's delegation rather than their role.
function paCan(permission) {
  if (typeof operateTenant === "string" && operateTenant) return true;
  const permissions = typeof idpSession === "undefined" || !idpSession ? null : idpSession.permissions;
  return !Array.isArray(permissions) || permissions.includes("*") || permissions.includes(permission);
}

// paLabMode answers whether the deployment runs in lab mode, as GET /admin/session says (lab_mode). An agent's
// allowed tools and its delegations take effect only through a route that exists in lab mode alone, so on any
// other deployment they are not shown. Unknown is not lab mode.
function paLabMode() {
  return typeof idpSession !== "undefined" && !!idpSession && idpSession.lab_mode === true;
}

// What the server's states and codes are called on the screen. A value these tables do not know is shown as it
// came, so nothing is hidden.
const PA_HEALTH_STATES = { ok: { en: "healthy", ja: "正常" }, degraded: { en: "needs attention", ja: "要確認" }, unknown: { en: "not known", ja: "不明" }, manual_only: { en: "Only people added by hand", ja: "手動で追加したユーザーだけ" } };
const PA_HEALTH_REASONS = {
  source_observation_stale: { en: "A source has gone too long without an import.", ja: "長いあいだ取り込んでいない取り込み元があります。" },
  source_import_error: { en: "A source's last import failed.", ja: "最後の取り込みに失敗した取り込み元があります。" },
  source_observation_missing: { en: "A source has never imported.", ja: "一度も取り込んでいない取り込み元があります。" },
  source_policy_unobserved: { en: "A source has never imported.", ja: "一度も取り込んでいない取り込み元があります。" },
  source_disabled: { en: "A source is turned off.", ja: "無効にしてある取り込み元があります。" },
  source_observation_invalid: { en: "A source's last import time cannot be read.", ja: "最後に取り込んだ日時が分からない取り込み元があります。" },
};
function paSourceLabel(source) { return source === "manual" ? bl({ en: "Added by hand", ja: "手動で追加" }) : (source || "—"); }
const PA_PERSON_STATUS = { active: { en: "Active", ja: "有効" }, suspended: { en: "Suspended", ja: "停止中" } };
const PA_ACCOUNT_STATUS = { active: { en: "Active", ja: "有効" }, suspended: { en: "Suspended", ja: "停止中" }, expired: { en: "Expired", ja: "期限切れ" }, revoked: { en: "Revoked", ja: "失効済み" } };
const PA_GRANT_STATUS = { active: { en: "Active", ja: "有効" }, expired: { en: "Expired", ja: "期限切れ" }, revoked: { en: "Revoked", ja: "失効済み" } };
const PA_TOOL_DECISIONS = { allow: { en: "Allowed", ja: "許可" }, deny: { en: "Denied", ja: "拒否" }, require_reauthentication: { en: "Verification required", ja: "本人確認" }, observe: { en: "Recorded only", ja: "記録のみ" }, ok: { en: "Succeeded", ja: "成功" }, success: { en: "Succeeded", ja: "成功" } };
const PA_APPROVAL_RESULTS = { approved: { en: "Approved", ja: "承認" }, denied: { en: "Denied", ja: "却下" }, expired: { en: "Expired", ja: "期限切れ" }, revoked: { en: "Revoked", ja: "失効済み" } };
function paStatusLabel(table, value) { return Object.hasOwn(table, value) ? bl(table[value]) : (typeof value === "string" && value ? value : "—"); }
// The signals the server's account risk is made from (nhi/risk.go), so a High risk says why.
const PA_RISK_SIGNALS = {
  owner_unset: { en: "no owner", ja: "所有者がいない" },
  no_expiry_long_lived: { en: "expiry more than 90 days away (or none)", ja: "有効期限が90日より先（期限なしを含む）" },
  scope_overbroad: { en: "not limited to particular apps", ja: "使えるアプリを絞っていない" },
  unused: { en: "not used for 30 days (or never)", ja: "30日以上使われていない（未使用を含む）" },
};
async function paList(path, key, plane) { const b = await paGet(path, plane); return (b && b[key]) || []; }
async function paLoadRiskSnapshot(tenant) {
  if (typeof tenant !== "string" || !tenant) return null;
  try {
    // The unqualified route is a device overlay. It omits user marks when it
    // scopes entries through enrolled devices, so an empty map is not Normal.
    const r = await apiFetch("GET", "/admin/risk-signals?entity_type=user", undefined, _PA_DIR);
    const body = r && r.ok && r.body;
    const marks = body && body.high_risk;
    if (body && body.entity_type === "user" && body.tenant_id === tenant &&
        marks && typeof marks === "object" && !Array.isArray(marks) &&
        Object.values(marks).every((severity) => ["medium", "high", "critical"].includes(severity))) {
      const count = body.legacy_unattributed_count;
      return { marks, legacyCount: Number.isSafeInteger(count) && count >= 0 ? count : null };
    }
  } catch (e) { /* Directory readers may not have risk.read. */ }
  return null;
}
async function paLoadRiskMarks(tenant) {
  const snapshot = await paLoadRiskSnapshot(tenant);
  return snapshot && snapshot.marks;
}

// People dependencies are required: unavailable health/risk is not an empty or
// normal directory. Validate before exposing mutation controls.
function paObject(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
function paArray(body, key) {
  if (!paObject(body) || !Object.hasOwn(body, key) || (body[key] !== null && !Array.isArray(body[key]))) throw new Error("Invalid directory response");
  return body[key] || [];
}
function paText(value) { return typeof value === "string" && value.trim() !== ""; }
function paPerson(value) {
  return paObject(value) && ["id", "tenant_id", "subject", "source"].every(key => paText(value[key])) &&
    ["active", "suspended", "deleted"].includes(value.status) &&
    ["email", "display_name", "department", "last_seen_at", "expires_at"].every(key => value[key] == null || typeof value[key] === "string");
}
async function paLoadPeople() {
  const [health, sourceBody, runBody, peopleBody, risk] = await Promise.all([
    paGet("/admin/human-identities/sources/health", _PA_DIR),
    paGet("/admin/human-identities/sources", _PA_DIR),
    paGet("/admin/human-identities/import-runs", _PA_DIR),
    paLoadDirectoryPages(),
    paReadPeopleRisk(),
  ]);
  const sources = paArray(sourceBody, "sources"), runs = paArray(runBody, "runs"), people = paArray(peopleBody, "identities");
  const healthSources = paArray(health, "sources");
  const count = value => Number.isSafeInteger(value) && value >= 0;
  if (!paText(health.status) || !count(health.source_count) || health.source_count !== healthSources.length ||
      !Number.isFinite(health.stale_after_seconds) || health.stale_after_seconds <= 0 ||
      !healthSources.every(row => paObject(row) && paText(row.source) && paText(row.status)) ||
      !sources.every(row => paObject(row) && paText(row.source) && ["total", "active", "expired"].every(key => count(row[key])) && (row.observed_at == null || typeof row.observed_at === "string")) ||
      !runs.every(row => paObject(row) && paText(row.import_run_id) && (row.source == null || typeof row.source === "string") && count(row.upserted) && count(row.deactivated)) ||
      !people.every(paPerson)) throw new Error("Invalid directory response");
  if (risk === null) {
    // A denied overlay read must not hide an authorized directory or imply Normal.
    // Use the directory and health context when risk cannot supply its tenant.
    const tenant = peopleBody.tenant_id;
    const selection = (typeof operateTenant === "string" && operateTenant) ||
      (typeof idpSession !== "undefined" && idpSession && idpSession.tenant_id);
    if (!paText(tenant) || health.tenant_id !== tenant || (selection && selection !== tenant) ||
        !people.every(person => person.tenant_id === tenant)) throw new Error("Invalid directory response");
  } else if (!paObject(risk) || risk.entity_type !== "user" || !paText(risk.tenant_id) || !paObject(risk.high_risk) ||
      !people.every(person => person.tenant_id === risk.tenant_id) ||
      !Object.values(risk.high_risk).every(value => ["medium", "high", "critical"].includes(value))) throw new Error("Invalid directory response");
  return {health, sources, runs, people, riskMap: risk === null ? null : risk.high_risk, riskSnapshot: risk === null ? null : {legacyCount: Number.isSafeInteger(risk.legacy_unattributed_count) && risk.legacy_unattributed_count >= 0 ? risk.legacy_unattributed_count : null}};
}
async function paReadPeopleRisk() {
  const r = await apiFetch("GET", "/admin/risk-signals?entity_type=user", undefined, _PA_DIR);
  if (!r.ok && r.status === 403) return null;
  if (!r.ok) throw paReadError(r);
  if (r.body == null) throw new Error("Invalid directory response");
  return r.body;
}
// Search and row actions operate on the whole directory, not just the API's
// first (default 200-entry) page. Do not display a partial list if a page fails.
async function paLoadDirectoryPages(query = "") {
  const identities = [], cursors = new Set();
  let cursor = "", tenant;
  do {
    const params = [query, cursor ? "cursor=" + encodeURIComponent(cursor) : ""].filter(Boolean).join("&");
    const body = await paGet("/admin/human-identities" + (params ? "?" + params : ""), _PA_DIR);
    if (!cursor) tenant = body.tenant_id;
    else if (body.tenant_id !== tenant) throw new Error("Invalid directory response");
    identities.push(...paArray(body, "identities"));
    const next = body.next_cursor;
    if (next != null && typeof next !== "string") throw new Error("Invalid directory response");
    cursor = next || "";
    if (cursor && cursors.has(cursor)) throw new Error("Invalid directory response");
    if (cursor) cursors.add(cursor);
  } while (cursor);
  return {identities, tenant_id: tenant};
}
// paMutationFail says what a refused or failed write means, in the reader's words. A refusal (the server said no
// and changed nothing) says why; an answer that does not say whether the change happened is unconfirmed.
function paMutationFail(r) {
  const raw = paServerText(r), status = r && r.status;
  const refused = message => paFail(message, raw, true);
  const person = paPersonRefusal(r);
  if (person) return refused(person);
  if (status === 403) return refused(paNotDelegated(raw) || bl({ en: "Your role does not allow this change.", ja: "この変更をする権限がありません。" }));
  if (status === 409 && /cannot transition from (revoked|expired)/.test(raw)) return refused(paNoReactivation());
  if (status === 409 && r.body && r.body.code === "account_removed") return refused(bl({ en: "This ID belonged to a deleted account and cannot be used again. Choose a different ID.", ja: "この ID は、削除したアカウントが使っていたため、もう使えません。別の ID を指定してください。" }));
  if (status === 409 && /already exists/.test(raw)) return refused(paIDTaken());
  if (status === 404) return refused(bl({ en: "It no longer exists. Reload the list.", ja: "対象が見つかりませんでした。一覧を再読み込みしてください。" }));
  if (status === 400) return refused(bl({ en: "The values were refused. Check them and try again.", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" }));
  if (status === 500 && /could not be saved/.test(raw)) return refused(bl({ en: "It could not be saved. Try again later.", ja: "保存できませんでした。しばらくしてから、もう一度試してください。" }));
  return paFail(paUnconfirmedChange(), raw || (status ? "HTTP " + status : ""));
}
function paMutationError(r) { return paMutationFail(r).message; }
function paNoReactivation() { return bl({ en: "A revoked or expired delegation cannot be made active again. Add it under a new ID.", ja: "失効済みや期限切れの委任は、有効に戻せません。別の ID で追加してください。" }); }
function paIDTaken() { return bl({ en: "This ID already exists in the directory, including removed entries. Choose a different ID.", ja: "この ID はすでに使われています（一覧から外したユーザーも含みます）。別の ID を指定してください。" }); }

// A service account's owner and the person a delegation acts for are checked by the server against the
// directory, and the account a delegation names against the tenant's service accounts. These are their
// refusals, in the reader's language; each saved nothing.
function paPersonRefusal(r) {
  const b = r && r.body;
  if (!r || r.ok || !paObject(b)) return null;
  if (r.status === 400 && b.code === "person_not_in_directory" && typeof b.value === "string") {
    return bl({ en: `"${b.value}" is not in the directory, or is not active. Choose a person from the list.`, ja: `「${b.value}」は、ユーザーの一覧にないか、有効なユーザーではありません。入力欄の候補から選んでください。` });
  }
  if (r.status === 503 && b.code === "people_directory_unavailable") {
    return bl({ en: "The directory could not be read, so nothing was saved. Try again later.", ja: "ユーザーの一覧を読み込めなかったため、保存していません。しばらくしてから、もう一度試してください。" });
  }
  if (r.status === 400 && b.code === "service_account_not_found" && typeof b.value === "string") {
    return bl({ en: `There is no service account with the ID "${b.value}" in this tenant. Choose one from the list.`, ja: `ID「${b.value}」のサービスアカウントはありません。入力欄の候補から選んでください。` });
  }
  if (r.status === 503 && b.code === "service_accounts_unavailable") {
    return bl({ en: "The service accounts could not be read, so nothing was saved. Try again later.", ja: "サービスアカウントの一覧を読み込めなかったため、保存していません。しばらくしてから、もう一度試してください。" });
  }
  return null;
}

// paOfferPeople offers the directory's active people on a field that names a person. The list only helps to
// type the name; the server decides. A directory that cannot be read or has no one leaves plain free text.
let _paPeopleListSeq = 0;
async function paOfferPeople(field) {
  const input = field.el.querySelectorAll("input")[0];
  if (!input) return [];
  let people;
  try { people = (await paLoadDirectoryPages("status=active&limit=1000")).identities; } catch (_) { return []; }
  const now = Date.now();
  people = people.filter((p) => paPerson(p) && p.status === "active" && !(p.expires_at && Date.parse(p.expires_at) <= now));
  if (!people.length) return [];
  const id = "pa-people-" + (++_paPeopleListSeq);
  field.el.appendChild(el("datalist", { id }, people.map((p) => el("option", { value: p.subject, label: [p.display_name, p.email].filter(Boolean).join(" · ") || null }))));
  input.setAttribute("list", id);
  return people;
}
// paOfferAccounts offers this tenant's service accounts on the field that names one, and returns their IDs for the
// check; null when they could not be read, so the field stays free text.
function paOfferAccounts(field, accounts) {
  const input = field.el.querySelectorAll("input")[0];
  if (!input || !Array.isArray(accounts)) return null;
  const id = "pa-accounts-" + (++_paPeopleListSeq);
  field.el.appendChild(el("datalist", { id }, accounts.map((a) => el("option", { value: a.id, label: a.name || null }))));
  input.setAttribute("list", id);
  return new Set(accounts.map((a) => a.id));
}
function paUnconfirmedChange() {
  return bl({ en: "The directory change could not be confirmed. Reload the list before trying again; the change may already have been applied.", ja: "変更が反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。一覧を再読み込みしてから、もう一度試してください。" });
}
function paConfirmPerson(r, expected) {
  if (!r || !r.ok) throw paMutationFail(r);
  if (!paPerson(r.body) || r.body.id !== expected.id || r.body.subject !== expected.subject || r.body.source !== expected.source || r.body.status !== expected.status || (expected.tenant_id && r.body.tenant_id !== expected.tenant_id) || (r.body.email || "") !== (expected.email || "")) throw new Error(paUnconfirmedChange());
}

// paWriteEnforcement writes an enforcement-config resource (delegated grant, service account / NHI, agent policy).
// These routes are control-plane authored (CP_AUTHORED_WRITES in app.js), so apiFetch sends them to the control
// plane, which fans the change out to the Edges via the config bundle. The 409 retry below is an older copy of the
// fallback apiFetch now makes itself when an Edge that pulls its config refuses a write; it is kept as a guard.
async function paWriteEnforcement(method, path, body) {
  let r = await apiFetch(method, path, body, _PA_ENF); // apiFetch picks the plane: the control plane for these routes
  if (r && r.status === 409 && /control plane/i.test((r.body && (r.body.error || r.body.message)) || "")) {
    r = await apiFetch(method, path, body, _PA_DIR); // fleet: the control plane is authoritative + distributes
  }
  return r;
}

// setUserRisk marks / clears a person's risk from their own row (no free-text id) — replaces the Device Risk
// page's user option. "high" makes a risk-gated policy bite (e.g. force re-authentication) for that user on ANY
// device within the same tenant; "none" clears it. The server resolves the directory ID and subject.
function paRiskNotice(section, u, severity, message, detail = "", refused = false) {
  const notices = section.__paRiskNotices || (section.__paRiskNotices = new Map());
  if (message) notices.set(u.id, {u, severity, message, detail, refused}); else notices.delete(u.id);
}
function paDrawRiskNotices(section) {
  for (const notice of (section.__paRiskNotices || new Map()).values()) {
    section.appendChild(el("div", { class: "ui-callout ui-callout-warn", role: "alert" }, [
      el("strong", {text: notice.u.display_name || notice.u.subject || notice.u.id}),
      el("div", {text: notice.message, style: "white-space:pre-wrap", title: notice.detail || null}),
      // A refusal changed nothing and would be refused again; only an unconfirmed change is offered again.
      notice.refused ? null : el("button", {class: "ui-btn ui-btn-sm", text: bl({en: "Retry risk change", ja: "リスクの変更を再試行"}),
        disabled: section.__paRiskPending?.has(notice.u.id) ? "" : null, onClick: () => setUserRisk(notice.u, notice.severity, section)}),
    ]));
  }
}
async function setUserRisk(u, severity, section) {
  const pending = section.__paRiskPending || (section.__paRiskPending = new Set());
  if (pending.has(u.id)) return;
  pending.add(u.id); paRiskNotice(section, u, severity, "");
  for (const control of section.querySelectorAll("[data-person-risk-id]")) if (control.getAttribute("data-person-risk-id") === u.id) control.disabled = true;
  let notice = "", detail = "", refused = false;
  try {
    const r = await apiFetch("POST", "/admin/risk-signals", {entity_type: "user", entity_id: u.id, severity}, _PA_DIR);
    if (!r || !r.ok) throw paMutationFail(r);
    const b = r.body;
    if (!paObject(b) || b.entity_type !== "user" || b.entity_id !== u.id || b.tenant_id !== u.tenant_id || b.severity !== severity || b.applied !== true ||
        b.high_risk !== (severity === "high" || severity === "critical") ||
        (b.not_stored_durably !== undefined && typeof b.not_stored_durably !== "string")) throw new Error("Invalid user risk response");
    if (b.not_stored_durably) notice = bl({en: "Risk applied, but durable saving is not confirmed. Retry after storage recovers.", ja: "リスクは反映されましたが、保存されたかどうか、確かめられません。保存先が復旧したら、もう一度試してください。"});
  } catch (e) {
    // A refusal says why; anything else is unconfirmed. What the server said is kept as the tooltip only.
    refused = !!(e && e.refused);
    detail = e && e.reader ? e.detail : String((e && e.message) || "");
    notice = refused ? e.message : bl({en: "The risk change could not be confirmed. Reload the state before retrying; the change may already be applied.", ja: "リスクの変更が反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みして状態を確かめてから、もう一度試してください。"});
  } finally {
    pending.delete(u.id);
    for (const control of section.querySelectorAll("[data-person-risk-id]")) if (control.getAttribute("data-person-risk-id") === u.id) control.disabled = false;
  }
  paRiskNotice(section, u, severity, notice, detail, refused);
  if (!notice) uiToast(severity === "none" ? bl({en: "Risk cleared.", ja: "リスクを解除しました。"}) : bl({en: "Risk set to " + ({medium: "Medium", high: "High", critical: "Critical"}[severity] || severity) + ".", ja: "リスクを「" + ({medium: "中", high: "高", critical: "重大"}[severity] || severity) + "」に設定しました。"}), "ok");
  await paPeople(section);
}

// ---- People: a synced directory (health + sources + import runs + identities), manual add demoted ----
async function paPeople(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let health, sources, runs, people, riskMap, riskSnapshot;
  try {
    ({health, sources, runs, people, riskMap, riskSnapshot} = await paLoadPeople());
  } catch (e) { if (!current()) return; paShowReadError(section, e, bl({ en: "The people list could not be read. Try again.", ja: "ユーザーの一覧を読み込めませんでした。もう一度試してください。" }), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => paPeople(section) }); paDrawRiskNotices(section); return; }
  const canWrite = paCan("admin.identity.write"), canSetRisk = paCan("admin.risk.write");
  // Removed entries still own their ID. Manual addition must not silently
  // replace a synced identity or reactivate one hidden from the live list.
  const existingIDs = new Set(people.map((u) => u.id));
  people = people.filter((u) => u.status !== "deleted");
  if (!current()) return;
  section.innerHTML = "";
  paDrawRiskNotices(section);
  if (riskMap === null) section.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: "Risk settings are unavailable. People remain visible, but risk is Unknown and cannot be edited.",
    ja: "リスクの設定を読み込めませんでした。ユーザーの一覧は表示していますが、リスクは「不明」と表示し、変更できません。",
  }) }));
  if (riskSnapshot && riskSnapshot.legacyCount > 0) section.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: `${riskSnapshot.legacyCount} legacy risk mark(s) have no confirmed person/device owner. They remain enforced by raw ID. An operator must review and resolve them.`,
    ja: `どのユーザー、またはどの端末に付けたものかを確認できない、旧形式のリスクの設定が${riskSnapshot.legacyCount}件あります。これらは元の ID のまま適用され続けています。内容を確かめて、整理してください。`,
  }) }));

  // Directory-sync health banner: this is a SYNCED directory; the operator should see freshness, not a raw list.
  // People added by hand have no import to judge: when they are all there is, the banner says only that.
  const synced = (health.source_count || 0) > 0;
  const handOnly = health.status === "manual_only";
  const staleDays = health.stale_after_seconds ? Math.round(health.stale_after_seconds / 86400) : null;
  const hb = el("div", { class: "pa-health " + (health.status === "ok" ? "pa-health-ok" : health.status && !handOnly ? "pa-health-warn" : "") });
  // The state and its reasons in the reader's words; the server's codes stay as the tooltip.
  hb.appendChild(el("strong", { title: synced ? health.status : null, text: handOnly ? bl(PA_HEALTH_STATES.manual_only) : synced
    ? bl({ en: (health.source_count) + " identity source(s) · ", ja: "取り込み元" + (health.source_count) + "件 · " }) + bl(Object.hasOwn(PA_HEALTH_STATES, health.status) ? PA_HEALTH_STATES[health.status] : PA_HEALTH_STATES.unknown)
    : bl({ en: "No identity sources recorded", ja: "取り込み元の記録はまだありません" }) }));
  const reasons = synced && health.status !== "ok" && Array.isArray(health.reasons)
    ? [...new Set(health.reasons.filter(code => Object.hasOwn(PA_HEALTH_REASONS, code)).map(code => bl(PA_HEALTH_REASONS[code])))] : [];
  if (!handOnly) hb.appendChild(el("div", { class: "ui-view-desc", title: reasons.length ? health.reasons.join(", ") : null, text: synced
    ? (staleDays ? bl({ en: "A source is stale after " + staleDays + " day(s).", ja: staleDays + "日間更新のない取り込み元は、古いものとして扱います。" }) : "") + reasons.map(t => bl({ en: " ", ja: "" }) + t).join("")
    : bl({ en: "No directory entries or source configuration have been recorded yet.", ja: "ユーザーも取り込み元の設定も、まだ記録されていません。" }) }));
  section.appendChild(hb);
  // A directory is imported from a file on this screen; offered only to a role that may write.
  if (canWrite) section.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Import from a file", ja: "ファイルから取り込む" }), onClick: () => openImportForm(section, health, sources) }),
  ]));

  // Sources (per-source counts + freshness) — the value that was previously hidden.
  if (sources.length) {
    section.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Sources", ja: "取り込み元" }) }));
    section.appendChild(simpleTable(
      [bl({ en: "Source", ja: "取り込み元" }), bl({ en: "Total", ja: "合計" }), bl({ en: "Active", ja: "有効" }), bl({ en: "Expired", ja: "期限切れ" }), bl({ en: "Last import", ja: "最後の取り込み" })],
      sources.map((s) => [el("strong", { text: paSourceLabel(s.source) }), el("span", { text: String(s.total || 0) }), el("span", { text: String(s.active || 0) }), el("span", { text: String(s.expired || 0) }), el("span", { class: "ui-view-desc", text: s.observed_at ? window.dsseFormatTime(s.observed_at) : "—" })])
    ));
    if (runs.length) {
      section.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px", text: bl({ en: "Recent import: ", ja: "最近の取り込み：" }) + runs.slice(0, 3).map((r) => paSourceLabel(r.source) + " +" + (r.upserted || 0) + "/-" + (r.deactivated || 0)).join("  ·  ") }));
    }
  }

  // Identities directory (read) — richer columns from the sync (source / dept / last seen / expires).
  section.appendChild(el("h3", { class: "ui-field-label", style: "margin-top:18px", text: bl({ en: "Identities", ja: "ユーザーの一覧" }) }));
  section.appendChild(paSearchTable(
    bl({ en: "Search people by name, email, dept, source…", ja: "名前、メールアドレス、部署、取り込み元で検索…" }),
    people,
    (u) => [u.display_name, u.subject, u.email, u.department, u.source, paSourceLabel(u.source), u.id].filter(Boolean).join(" "),
    (rows) => simpleTable(
      [bl({ en: "Person", ja: "ユーザー" }), bl({ en: "Email", ja: "メールアドレス" }), bl({ en: "Dept", ja: "部署" }), bl({ en: "Source", ja: "取り込み元" }), bl({ en: "Last seen", ja: "最終確認" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Risk", ja: "リスク" }), bl({ en: "", ja: "" })],
      rows.map((u) => {
        const sev = riskMap === null ? "unknown" : riskMap[u.id];
        const riskSel = el("select", { "data-person-risk-id": u.id, disabled: section.__paRiskPending?.has(u.id) ? "" : null, class: "ui-input", style: "width:auto;padding:2px 4px" }, [
          el("option", { value: "none", text: bl({ en: "Normal", ja: "通常" }) }),
          el("option", { value: "medium", text: bl({ en: "Medium", ja: "中" }) }),
          el("option", { value: "high", text: bl({ en: "High", ja: "高" }) }),
          el("option", { value: "critical", text: bl({ en: "Critical", ja: "重大" }) }),
        ]);
        if (riskSel) {
          riskSel.value = sev || "none";
          riskSel.addEventListener("change", () => setUserRisk(u, riskSel.value, section));
        }
        return [
          el("strong", { text: u.display_name || u.subject || u.id }), el("span", { text: u.email || "—" }), el("span", { text: u.department || "—" }),
          el("span", { text: paSourceLabel(u.source) }), el("span", { class: "ui-view-desc", text: u.last_seen_at ? window.dsseFormatTime(u.last_seen_at) : "—" }),
          uiBadge(paStatusLabel(PA_PERSON_STATUS, u.status), u.status === "active" ? "ok" : "off"),
          uiBadge(sev === "unknown" ? bl({ en: "Unknown", ja: "不明" }) : sev === "critical" ? bl({ en: "Critical", ja: "重大" }) : sev === "high" ? bl({ en: "High", ja: "高" }) : sev === "medium" ? bl({ en: "Medium", ja: "中" }) : bl({ en: "Normal", ja: "通常" }), (sev === "high" || sev === "critical") ? "danger" : (sev === "medium" ? "warn" : "off")),
          el("span", { class: "ui-row-actions" }, [
            riskMap === null || !canSetRisk ? null : riskSel,
            document.createTextNode(" "),
            // Removing a person changes what rules that name people decide for them, so the confirmation says so.
            canWrite ? paRemoveBtn(
              bl({ en: "Remove this identity from the directory?", ja: "このユーザーを一覧から外しますか？" }),
              bl({ en: "The person leaves the list. The record stays, so the ID cannot be used again. Rules that name people then treat this person's connections as an unknown person's, so an Allow rule that names people no longer lets them through. A person still in an imported directory comes back at its next import.",
                ja: "このユーザーを一覧から外します。記録は残るため、この ID はもう使えません。ユーザーを指定したルールでは、このユーザーの接続を誰のものか分からない接続として扱うため、「許可」のルールでは通らなくなります。取り込んだ名簿にまだ載っているユーザーは、次の取り込みで一覧に戻ります。" }),
              () => apiFetch("POST", "/admin/human-identities", { ...u, status: "deleted" }, _PA_DIR),
              () => paPeople(section), r => paConfirmPerson(r, { ...u, status: "deleted" })) : null,
          ]),
        ];
      })
    ),
    // The import is the button at the top; the empty list names only the fallback below it.
    synced || !canWrite ? bl({ en: "No people yet.", ja: "ユーザーはまだいません。" }) : bl({ en: "No people yet. Add one with Add manually below.", ja: "ユーザーはまだいません。下の「手動で追加」で追加できます。" })
  ));

  // Manual add — a fallback for people who are not in an imported directory; offered only to a role that may write.
  if (canWrite) section.appendChild(el("div", { class: "pa-fallback" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "People who are not in an imported directory can be added by hand.", ja: "取り込んだ名簿にいないユーザーは、手動で追加できます。" }) }),
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Add manually", ja: "手動で追加" }), onClick: () => openPersonForm(section, existingIDs) }),
  ]));
}
function openPersonForm(section, existingIDs = new Set()) {
  const idF = uiField({ name: "id", label: bl({ en: "ID", ja: "ユーザー ID" }), required: true, placeholder: "u1" });
  const subjF = uiField({ name: "subj", label: bl({ en: "Username / subject", ja: "ユーザー名（subject）" }), required: true, placeholder: "alice" });
  const emailF = uiField({ name: "email", label: bl({ en: "Email", ja: "メールアドレス" }), placeholder: "alice@example.com" });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: "active", options: [{ value: "active", label: bl({ en: "Active", ja: "有効" }) }, { value: "suspended", label: bl({ en: "Suspended", ja: "停止中" }) }] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add person", ja: "追加" }) });
  let pending = false, closed = false;
  const error = el("div", { class: "ui-field-error-msg", style: "display:block", role: "alert" });
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() });
  const m = uiModal({ title: bl({ en: "Add a person (manual fallback)", ja: "ユーザーを手動で追加" }),
    body: [el("p", { class: "ui-field-hint", text: bl({ en: "Rules that name people read this list. A connection from a device counts as this person's only when the Username / subject below is the one assigned to its OS account in IdP integration.", ja: "ユーザーを指定したルールは、この一覧をもとに判定します。端末からの接続がこのユーザーのものとして扱われるのは、下の「ユーザー名（subject）」が、「IdP 連携」でその端末の OS アカウントに割り当てたユーザー識別子（sub）と同じときだけです。" }) }), idF.el, subjF.el, emailF.el, statusF.el, error],
    footer: [cancel, submit], onClose: () => { closed = true; if (pending) uiToast(paUnconfirmedChange(), "err"); } });
  submit.addEventListener("click", async () => {
    if (pending || closed || !idF.validate() || !subjF.validate()) return;
    const body = { id: idF.get(), subject: subjF.get(), email: emailF.get(), source: "manual", status: statusF.get() };
    if (existingIDs.has(body.id)) {
      error.textContent = paIDTaken();
      idF.focus();
      return;
    }
    pending = true; error.textContent = ""; error.title = "";
    const controls = [...m.el.querySelectorAll("input,select,button")];
    const disabled = controls.map(control => control.disabled);
    controls.forEach(control => { control.disabled = true; });
    try {
      let r;
      try { r = await apiFetch("POST", "/admin/human-identities?mode=create", body, _PA_DIR); }
      catch (_) { throw new Error(paUnconfirmedChange()); }
      paConfirmPerson(r, body);
      if (closed) return;
      pending = false; m.close(); uiToast(bl({ en: "Person added.", ja: "ユーザーを追加しました。" }), "ok"); await paPeople(section);
    } catch (e) { if (!closed) { error.textContent = e.message || String(e); error.title = e.detail || ""; } }
    finally { pending = false; controls.forEach((control, index) => { control.disabled = disabled[index]; }); }
  });
  idF.focus();
}

// ---- Import people from a file: POST /admin/human-identities/import, checked first with dry_run. ----
// paParseCSV reads RFC 4180 CSV: comma-separated fields; a field in double quotes may hold commas, line breaks
// and "" for a quote. Rows with no value are dropped.
function paParseCSV(text) {
  const rows = []; let row = [], field = "", quoted = false, started = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"' && !started) { quoted = true; started = true; }
    else if (c === ",") { row.push(field); field = ""; started = false; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); rows.push(row); row = []; field = ""; started = false;
    } else { field += c; started = true; }
  }
  if (quoted) throw new Error("unterminated quoted field");
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.some(v => v.trim() !== ""));
}
// The columns a CSV import reads, named as the API names the fields. Other columns are left out.
const PA_IMPORT_COLUMNS = ["id", "subject", "email", "display_name", "department", "status", "expires_at"];
// paPeopleFromFile turns a file into the people of an import: a CSV file with a header row that has the id and
// subject columns, or JSON (a list of people, or an object with "identities"). The source is the form's.
function paPeopleFromFile(text, name) {
  const body = String(text || "").replace(/^\uFEFF/, "").trim();
  let people;
  if (/\.json$/i.test(name || "") || /^[\[{]/.test(body)) {
    const parsed = JSON.parse(body);
    people = Array.isArray(parsed) ? parsed : paObject(parsed) && Array.isArray(parsed.identities) ? parsed.identities : null;
    if (!people || !people.every(paObject)) throw new Error("not a list of people");
  } else {
    const rows = paParseCSV(body);
    const header = (rows[0] || []).map(h => h.trim().toLowerCase());
    if (!header.includes("id") || !header.includes("subject")) throw new Error("the id and subject columns are required");
    people = rows.slice(1).map(cells => {
      const person = {};
      header.forEach((column, i) => { const value = (cells[i] || "").trim(); if (value && PA_IMPORT_COLUMNS.includes(column)) person[column] = value; });
      return person;
    });
  }
  return people.map(({ source, ...person }) => person);
}
function paImportCounts(r, source, dryRun) {
  const b = r && r.body, count = v => Number.isSafeInteger(v) && v >= 0;
  if (!r || !r.ok) throw paMutationFail(r);
  if (!paObject(b) || b.source !== source || !!b.dry_run !== dryRun || !count(b.upserted) || !count(b.deactivated)) throw new Error(paUnconfirmedChange());
  return { upserted: b.upserted, deactivated: b.deactivated };
}
function openImportForm(section, health, sources) {
  // The sources people already came from, except the people added by hand, are offered by name.
  const known = [...new Set([...((health && health.sources) || []), ...(sources || [])].map(s => s && s.source).filter(s => paText(s) && s !== "manual"))];
  const sourceF = uiField({ name: "source", label: bl({ en: "Source", ja: "取り込み元" }), required: true, placeholder: "hr-directory" });
  const sourceInput = sourceF.el.querySelectorAll("input")[0];
  if (sourceInput && known.length) {
    const id = "pa-sources-" + (++_paPeopleListSeq);
    sourceF.el.appendChild(el("datalist", { id }, known.map(value => el("option", { value }))));
    sourceInput.setAttribute("list", id);
  }
  const fileInput = el("input", { class: "ui-input", type: "file", accept: ".csv,.json,text/csv,application/json" });
  const fileError = el("div", { class: "ui-field-error-msg", role: "alert" });
  const fileField = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "File (CSV or JSON)", ja: "ファイル（CSV か JSON）" }) }), fileInput,
    el("span", { class: "ui-field-hint", text: bl({ en: "A CSV file needs the columns id and subject.", ja: "CSV ファイルには、id と subject の列が必要です。" }) }),
    fileError,
  ]);
  const reconcileF = uiField({ name: "reconcile", type: "checkbox", label: bl({ en: "Take people who are not in the file off the list", ja: "ファイルにいないユーザーを一覧から外す" }) });
  const error = el("div", { class: "ui-field-error-msg", style: "display:block;white-space:pre-wrap", role: "alert" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Import", ja: "取り込む" }) });
  let pending = false, closed = false;
  const m = uiModal({ title: bl({ en: "Import people from a file", ja: "ファイルからユーザーを取り込む" }), body: [sourceF.el, fileField, reconcileF.el, error],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
    onClose: () => { closed = true; } });
  const controls = m.el.querySelectorAll("input,select,button");
  submit.addEventListener("click", async () => {
    if (pending || closed || !sourceF.validate()) return;
    const source = sourceF.get();
    if (source === "manual") { sourceF.setError(bl({ en: "This name is used for the people added by hand. Enter a different name.", ja: "この名前は、手動で追加したユーザーに使われています。別の名前を入れてください。" })); return; }
    const file = fileInput.files && fileInput.files[0];
    fileError.textContent = ""; error.textContent = ""; error.title = "";
    if (!file) { fileError.textContent = bl({ en: "Choose a file.", ja: "ファイルを選んでください。" }); return; }
    let people;
    try { people = paPeopleFromFile(await file.text(), file.name); }
    catch (e) { fileError.textContent = bl({ en: "The file could not be read. Use a CSV file with the id and subject columns, or a JSON file.", ja: "ファイルを読み込めませんでした。id と subject の列がある CSV ファイルか、JSON ファイルを選んでください。" }); fileError.title = String((e && e.message) || ""); return; }
    if (!people.length) { fileError.textContent = bl({ en: "The file has no people.", ja: "ファイルにユーザーがいません。" }); return; }
    const request = { source, reconcile_missing: reconcileF.get() === true, identities: people };
    pending = true; controls.forEach(c => { c.disabled = true; });
    let sent = false;
    try {
      // The dry run changes nothing; it says what the import will do, and the import is asked for with that.
      let r;
      try { r = await apiFetch("POST", "/admin/human-identities/import", { ...request, dry_run: true }, _PA_DIR); } catch (_) { throw paFail(bl({ en: "The file could not be checked. Try again.", ja: "ファイルを確かめられませんでした。もう一度試してください。" })); }
      const plan = paImportCounts(r, source, true);
      if (closed) return;
      const go = await uiConfirm({ title: bl({ en: "Import this file?", ja: "このファイルを取り込みますか？" }),
        body: bl({ en: plan.upserted + " people will be added or updated in \"" + source + "\"." + (plan.deactivated ? " " + plan.deactivated + " people will be taken off the list." : ""),
          ja: "取り込み元「" + source + "」に、" + plan.upserted + "人を追加または更新します。" + (plan.deactivated ? plan.deactivated + "人を一覧から外します。" : "") }),
        confirmLabel: bl({ en: "Import", ja: "取り込む" }), danger: plan.deactivated > 0 });
      if (!go || closed) return;
      sent = true;
      try { r = await apiFetch("POST", "/admin/human-identities/import", { ...request, dry_run: false }, _PA_DIR); } catch (_) { throw new Error(paUnconfirmedChange()); }
      const done = paImportCounts(r, source, false);
      if (!closed) m.close();
      uiToast(bl({ en: "Imported " + done.upserted + " people." + (done.deactivated ? " Took " + done.deactivated + " off the list." : ""),
        ja: done.upserted + "人を取り込みました。" + (done.deactivated ? done.deactivated + "人を一覧から外しました。" : "") }), "ok");
      await paPeople(section);
    } catch (e) {
      // Before the import itself was sent nothing changed; after it, a failure that is not a refusal is unknown.
      const message = e && e.message ? e.message : sent ? paUnconfirmedChange() : String(e);
      if (!closed) { error.textContent = message; error.title = (e && e.detail) || ""; } else if (sent) uiToast(message, "err");
    } finally { pending = false; controls.forEach(c => { c.disabled = false; }); }
  });
  sourceF.focus();
}

// ---- Service accounts (NHI): actors in agentic decisions; show risk. ----
async function paAccounts(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  // An agent's allowed tools take effect only in lab mode, so they are read and shown only there.
  const lab = paLabMode();
  let accts, risk, policies;
  try {
    const data = await paLoadAccounts(lab);
    ({accts, risk, policies} = data);
    if (!current()) return;
    section.__paAccountTenant = data.tenant;
    section.__paAccountIDs = new Set(accts.map(a => a.id));
  } catch (e) { if (!current()) return; paShowReadError(section, e, paAccountsUnreadable(), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => paAccounts(section) }); paDrawAccountNotices(section); return; }
  const sevById = new Map(risk.map(row => [row.id, row.severity]));
  const signalsById = new Map(risk.map(row => [row.id, Array.isArray(row.signals) ? row.signals.filter(paText) : []]));
  const boundaryById = new Map();
  policies.forEach(p => { const boundary = agentBoundaryTools(p); if (boundary) boundaryById.set(boundary.nhi, boundary.tools); });
  if (!current()) return;
  section.innerHTML = "";
  paDrawAccountNotices(section);
  const canWrite = paCan("admin.nhi.write");
  section.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "Automated accounts and their owners.", ja: "自動で動くアカウントと、その所有者です。" }) }),
    el("span", { class: "ui-spacer" }), canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add account", ja: "+ アカウントを追加" }), onClick: () => openAccountForm(section) }) : null,
  ]));
  section.appendChild(paSearchTable(
    bl({ en: "Search accounts by name, owner, type…", ja: "名前、所有者、種類で検索…" }),
    accts,
    (a) => [a.name, a.id, a.owner_user_id, a.nhi_type].filter(Boolean).join(" "),
    (rows) => simpleTable(
      [bl({ en: "Account", ja: "アカウント" }), bl({ en: "Type", ja: "種類" }), bl({ en: "Owner", ja: "所有者" }), lab ? bl({ en: "Allowed tools", ja: "呼び出してよいツール" }) : null, bl({ en: "Expires", ja: "有効期限" }), bl({ en: "Risk", ja: "リスク" }), bl({ en: "Status", ja: "状態" }), canWrite ? bl({ en: "Actions", ja: "操作" }) : null].filter(h => h !== null),
      rows.map((a) => [
        el("strong", { text: a.name || a.id }), el("span", { text: paAccountType(a.nhi_type) }), el("span", { text: a.owner_user_id || "—" }),
        !lab ? null : boundaryById.has(a.id) ? el("code", { text: boundaryById.get(a.id).join(", ") }) : el("span", { class: "ui-view-desc", text: bl({ en: "No account boundary", ja: "指定なし" }) }),
        el("span", { class: "ui-view-desc", text: a.expires_at ? window.dsseFormatTime(a.expires_at) : "—" }),
        // ★ A NEW ACCOUNT IS LISTED BEFORE ITS RISK IS ASSESSED (0.5.2 walk, 2026-12-11). The risk report is computed
        // apart from the account list and named a new account only some seconds later; the whole list was refused
        // in that time. Its risk is shown as not assessed yet — never as none.
        // The risk says what it is made of, so a High risk is not left unexplained.
        sevById.has(a.id) ? el("span", {}, [severityBadge(sevById.get(a.id)), paRiskSignals(signalsById.get(a.id))]) : uiBadge(bl({ en: "Not assessed yet", ja: "未評価" }), "off"),
        uiBadge(paStatusLabel(PA_ACCOUNT_STATUS, a.status), a.status === "active" ? "ok" : "off"),
        canWrite ? el("span", { class: "ui-row-actions" }, [
          el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openAccountEditForm(section, a) }),
          document.createTextNode(" "),
          paDeleteAccountBtn(section, a),
        ]) : null,
      ].filter(c => c !== null))
    ),
    bl({ en: "No service accounts yet.", ja: "サービスアカウントはまだありません。" })
  ));
}
// The agent tool-boundary is authored as a policy pol-agent-<nhi> keyed on actor_nhi_id, carrying AllowedToolIDs.
const AGENT_POLICY_PREFIX = "pol-agent-";
function agentBoundaryTools(p) {
  if (!p.id.startsWith(AGENT_POLICY_PREFIX) || p.status !== "active") return null;
  return {nhi: p.conditions.actor_nhi_id, tools: p.allowed_tool_ids};
}
function paAccount(value) {
  return paObject(value) && ["id", "tenant_id", "name", "nhi_type", "owner_user_id"].every(key => paText(value[key])) &&
    ["active", "suspended", "expired", "revoked"].includes(value.status) &&
    (value.expires_at == null || (typeof value.expires_at === "string" && (value.expires_at === "" || Number.isFinite(Date.parse(value.expires_at))))) &&
    (value.allowed_application_ids == null || (Array.isArray(value.allowed_application_ids) && value.allowed_application_ids.every(paText)));
}
function paRiskSignals(signals) {
  if (!signals || !signals.length) return null;
  return el("div", { class: "ui-view-desc", title: signals.join(", "), text: signals.map(code => Object.hasOwn(PA_RISK_SIGNALS, code) ? bl(PA_RISK_SIGNALS[code]) : code).join(bl({ en: ", ", ja: "、" })) });
}
function paAccountsUnreadable() {
  return bl({ en: "The account list could not be read. Try again.", ja: "アカウントの一覧を読み込めませんでした。もう一度試してください。" });
}
// The account types the form offers, by the name a reader knows them by.
const PA_ACCOUNT_TYPES = { service_account: { en: "Service account", ja: "サービスアカウント" }, ai_agent: { en: "AI agent", ja: "AI エージェント" }, workload: { en: "Workload", ja: "ワークロード" } };
function paAccountType(t) { return PA_ACCOUNT_TYPES[t] ? bl(PA_ACCOUNT_TYPES[t]) : (t || "—"); }
// The policies are read only in lab mode, for the allowed tools; elsewhere none are read and none are shown.
async function paLoadAccounts(lab = false) {
  const [body, report, policyBody] = await Promise.all([
    paGet("/admin/non-human-identities", _PA_ENF), paGet("/admin/non-human-identities/risk", _PA_ENF), lab ? paGet("/admin/policies?limit=1000", _PA_ENF) : { count: 0, policies: [] },
  ]);
  const accts = paArray(body, "identities"), risk = paArray(report, "identities"), policies = paArray(policyBody, "policies");
  const strings = list => Array.isArray(list) && list.every(paText);
  if (!paText(body.tenant_id) || report.tenant_id !== body.tenant_id || body.count !== accts.length || report.total !== risk.length || policyBody.count !== policies.length ||
      !accts.every(a => paAccount(a) && a.tenant_id === body.tenant_id) || new Set(accts.map(a => a.id)).size !== accts.length ||
      !risk.every(r => paObject(r) && paText(r.id) && ["none", "low", "medium", "high", "critical"].includes(r.severity)) ||
      new Set(risk.map(r => r.id)).size !== risk.length ||
      !policies.every(p => paObject(p) && paText(p.id) && p.tenant_id === body.tenant_id && paText(p.status))) throw new Error(paAccountsUnreadable());
  for (const p of policies.filter(p => p.id.startsWith(AGENT_POLICY_PREFIX) && p.status === "active")) {
    if (!paObject(p.conditions) || !paText(p.conditions.actor_nhi_id) || p.id !== AGENT_POLICY_PREFIX + p.conditions.actor_nhi_id ||
        !strings(p.allowed_tool_ids) || p.allowed_tool_ids.length === 0 || !paObject(p.action) || p.action.decision !== "allow") throw new Error(paAccountsUnreadable());
  }
  return {accts, risk, policies, tenant: body.tenant_id};
}
function paAccountNotice(section, id, message) {
  const notices = section.__paAccountNotices || (section.__paAccountNotices = new Map());
  if (message) notices.set(id, message); else notices.delete(id);
}
function paDrawAccountNotices(section) {
  for (const [id, message] of section.__paAccountNotices || []) section.appendChild(el("div", {class: "ui-callout ui-callout-warn", role: "alert"}, [el("strong", {text: id}), el("div", {text: message})]));
}
function paConfirmAccount(r, expected) {
  if (!r || !r.ok) throw paMutationFail(r);
  if (!paAccount(r.body) || ["id", "name", "nhi_type", "owner_user_id", "status"].some(k => r.body[k] !== expected[k]) ||
      (expected.tenant_id && r.body.tenant_id !== expected.tenant_id)) throw new Error(bl({en: "Account result is unconfirmed; it may already be saved. Reload before retrying.", ja: "アカウントが保存されたかどうか、確かめられませんでした。すでに保存されている可能性があります。再読み込みしてから、もう一度試してください。"}));
  return r.body;
}
function paConfirmBoundary(r, expected) {
  const outcome = r && r.body;
  if (r && !r.ok && r.status === 500 && paObject(outcome) && outcome.status === "partial" && outcome.applied === true &&
      outcome.policy_id === expected.id && outcome.tenant_id === expected.tenant_id && outcome.ne_snapshot_status === "unconfirmed") {
    throw new Error(bl({en: "The tool boundary is applied on the administration server, but its endpoint configuration publication is unconfirmed. Retry the boundary and verify distribution before using the account.", ja: "呼び出してよいツールは管理サーバーに保存しましたが、端末向けの設定として配られたかどうか、確かめられません。ツールの指定をもう一度保存し、配られたことを確かめてから、このアカウントを使ってください。"}));
  }
  if (!r || !r.ok) throw paMutationFail(r);
  const b = r.body;
  if (!paObject(b) || b.id !== expected.id || b.tenant_id !== expected.tenant_id || b.status !== "active" ||
      !paObject(b.conditions) || b.conditions.actor_nhi_id !== expected.conditions.actor_nhi_id || !paObject(b.action) || b.action.decision !== "allow" ||
      !Array.isArray(b.allowed_tool_ids) || JSON.stringify([...b.allowed_tool_ids].sort()) !== JSON.stringify([...expected.allowed_tool_ids].sort())) throw new Error(bl({en: "Boundary result is unconfirmed; it may already be saved. Reload before retrying.", ja: "呼び出してよいツールの指定が保存されたかどうか、確かめられませんでした。すでに保存されている可能性があります。再読み込みしてから、もう一度試してください。"}));
}

function severityBadge(sev) {
  sev = (sev || "none").toLowerCase();
  const kind = (sev === "high" || sev === "critical") ? "danger" : sev === "medium" ? "warn" : "off";
  const label = { none: bl({ en: "None", ja: "なし" }), low: bl({ en: "Low", ja: "低" }), medium: bl({ en: "Medium", ja: "中" }), high: bl({ en: "High", ja: "高" }), critical: bl({ en: "Critical", ja: "重大" }) }[sev] || sev;
  return uiBadge(label, kind);
}
// paExpiryField is a service account's expiry, as a date and time in the reader's clock; empty means none.
function paExpiryField(current) {
  const pad = n => String(n).padStart(2, "0");
  const at = current ? new Date(current) : null;
  const value = at && Number.isFinite(at.getTime()) ? at.getFullYear() + "-" + pad(at.getMonth() + 1) + "-" + pad(at.getDate()) + "T" + pad(at.getHours()) + ":" + pad(at.getMinutes()) : "";
  return uiField({ name: "expires", label: bl({ en: "Expires", ja: "有効期限" }), type: "datetime-local", value, hint: bl({ en: "Left empty, it does not expire.", ja: "空欄なら、期限はありません。" }) });
}
// paExpiryValue reads the expiry field: "" for none, an RFC 3339 time, or null when the entry is not a time.
function paExpiryValue(field) {
  const typed = field.get();
  if (!typed) return "";
  const at = Date.parse(typed);
  return Number.isFinite(at) ? new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z") : null;
}
// paAppsField is the applications an account may use. The tenant's applications are offered to choose from; when
// they cannot be read, or there are none, their IDs are typed, separated by commas. None chosen: any application.
function paAppsField(selected) {
  const chosen = new Set(selected || []);
  const label = bl({ en: "Applications it may use", ja: "使えるアプリ" });
  const text = uiField({ name: "apps", label, value: [...chosen].join(", "), placeholder: "payroll, crm", hint: bl({ en: "Left empty, it may use any application.", ja: "空欄なら、どのアプリでも使えます。" }) });
  const host = el("div", {}, [text.el]);
  let boxes = null;
  const typed = () => [...new Set(text.get().split(",").map(v => v.trim()).filter(Boolean))];
  const field = { el: host, get: () => boxes ? boxes.filter(b => b.input.checked).map(b => b.id) : typed() };
  field.ready = (async () => {
    let apps = null;
    try {
      const r = await apiFetch("GET", "/admin/applications?limit=1000", undefined, _PA_ENF);
      const list = r && r.ok && paObject(r.body) && Array.isArray(r.body.applications) ? r.body.applications : null;
      apps = list && list.filter(a => paObject(a) && paText(a.application_id));
    } catch (_) { apps = null; }
    if (!apps || !apps.length) return;
    const now = new Set(typed());
    const ids = new Set(apps.map(a => a.application_id));
    const rows = [...apps.map(a => ({ id: a.application_id, name: paText(a.name) ? a.name : a.application_id })), ...[...now].filter(id => !ids.has(id)).map(id => ({ id, name: id }))];
    boxes = rows.map(row => { const input = el("input", { type: "checkbox", value: row.id }); input.checked = now.has(row.id); return { id: row.id, name: row.name, input }; });
    host.innerHTML = "";
    host.appendChild(el("div", { class: "ui-field" }, [
      el("span", { class: "ui-field-label", text: label }),
      el("div", { class: "ui-checklist" }, boxes.map(b => el("label", { class: "ui-checkrow", title: b.id }, [b.input, el("span", { text: b.name })]))),
      el("span", { class: "ui-field-hint", text: bl({ en: "None chosen, it may use any application.", ja: "どれも選ばなければ、どのアプリでも使えます。" }) }),
    ]));
  })();
  return field;
}
function paSameList(a, b) { return JSON.stringify([...new Set(a || [])].sort()) === JSON.stringify([...new Set(b || [])].sort()); }

function openAccountForm(section) {
  const lab = paLabMode();
  const idF = uiField({ name: "id", label: bl({ en: "ID", ja: "ID" }), required: true, placeholder: "nhi-1" });
  const nameF = uiField({ name: "name", label: bl({ en: "Name", ja: "名前" }), required: true, placeholder: "ci-bot" });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種類" }), type: "select", value: "service_account", options: Object.keys(PA_ACCOUNT_TYPES).map(value => ({ value, label: bl(PA_ACCOUNT_TYPES[value]) })) });
  const ownerF = uiField({ name: "owner", label: bl({ en: "Owner", ja: "所有者" }), required: true, placeholder: "alice", hint: bl({ en: "Every automated account is owned by a person — accountability for its actions.", ja: "自動で動くアカウントには、その動作に責任を持つ人を、所有者として必ず決めます。" }) });
  // An agent's allowed tools take effect only in lab mode, so the field is there only.
  const toolsF = lab ? uiField({ name: "tools", label: bl({ en: "Allowed tools (boundary)", ja: "呼び出してよいツール" }), placeholder: "read_repo, open_pr", hint: bl({ en: "The tools this agent may call, saved as a rule. Leave empty for none.", ja: "このアカウントが呼び出してよいツールです。ルールとして保存します。空欄なら指定しません。" }) }) : null;
  const expiresF = paExpiryField("");
  const appsF = paAppsField([]);
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: "active", options: [{ value: "active", label: bl({ en: "Active", ja: "有効" }) }, { value: "suspended", label: bl({ en: "Suspended", ja: "停止中" }) }] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add account", ja: "追加" }) });
  const error = el("div", {class: "ui-field-error-msg", style: "display:block;white-space:pre-wrap", role: "alert"});
  let pending = false, closed = false, saved = false, completed = false, draft;
  const partial = () => bl({en: "Account saved; its tool boundary is not confirmed. Review the account before using it.", ja: "アカウントは保存しましたが、呼び出してよいツールの指定が保存されたかどうか、確かめられません。使う前に、アカウントの設定を確かめてください。"});
  const uncertain = () => bl({en: "The account operation is unconfirmed and may already be applied. Reload its state before retrying.", ja: "反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みして状態を確かめてから、もう一度試してください。"});
  const unchecked = () => bl({en: "The directory has no people yet, so the owner was not checked against it.", ja: "ユーザーの一覧が空のため、所有者が一覧にいるかどうかは確かめていません。"});
  let ownerUnchecked = false;
  const cancel = el("button", {class: "ui-btn", text: bl({en: "Cancel", ja: "キャンセル"}), onClick: () => m.close()});
  const m = uiModal({ title: bl({ en: "Add a service account", ja: "サービスアカウントを追加" }), body: [idF.el, nameF.el, typeF.el, ownerF.el, toolsF && toolsF.el, expiresF.el, appsF.el, statusF.el, error].filter(Boolean), footer: [cancel, submit], onClose: () => {
    closed = true;
    if (!completed && (pending || saved)) { paAccountNotice(section, draft.account.id, saved ? partial() : uncertain()); paAccounts(section); }
  }});
  const fields = [idF, nameF, typeF, ownerF, toolsF, expiresF, appsF, statusF].filter(Boolean);
  const controls = m.el.querySelectorAll("input,select,button");
  paOfferPeople(ownerF);
  submit.addEventListener("click", async () => {
    if (pending || closed) return;
    if (!saved) {
      if (!idF.validate() || !nameF.validate() || !ownerF.validate()) return;
      const expires = paExpiryValue(expiresF);
      if (expires === null) { expiresF.setError(bl({en: "Enter a valid date and time.", ja: "正しい日時を入力してください。"})); return; }
      draft = {account: {id: idF.get(), name: nameF.get(), nhi_type: typeF.get(), owner_user_id: ownerF.get(), status: statusF.get()}, tools: toolsF ? [...new Set(toolsF.get().split(",").map(s => s.trim()).filter(Boolean))] : []};
      if (expires) draft.account.expires_at = expires;
      const apps = appsF.get();
      if (apps.length) draft.account.allowed_application_ids = apps;
      if (section.__paAccountTenant) draft.account.tenant_id = section.__paAccountTenant;
      if (draft.tools.length && draft.account.id.includes("/")) { idF.setError(bl({en: "An account with a tool boundary cannot use / in its ID.", ja: "呼び出してよいツールを指定するアカウントの ID には、/ を使えません。"})); return; }
      // Saving under an ID that is taken replaces that account; it is asked, not done silently.
      if (section.__paAccountIDs && section.__paAccountIDs.has(draft.account.id)) {
        pending = true;
        let replace = false;
        try {
          replace = await uiConfirm({ title: bl({ en: "Replace the existing account?", ja: "すでにあるアカウントを置き換えますか？" }),
            body: bl({ en: `An account with the ID "${draft.account.id}" already exists. Adding replaces its name, type, owner and status with what you entered.`, ja: `ID「${draft.account.id}」のアカウントはすでにあります。追加すると、名前、種類、所有者、状態を、入力した内容で置き換えます。` }),
            confirmLabel: bl({ en: "Replace", ja: "置き換える" }), danger: true });
        } finally { pending = false; }
        if (!replace || closed) return;
      }
    }
    pending = true; error.textContent = ""; error.title = ""; controls.forEach(c => { c.disabled = true; });
    try {
      if (!saved) {
        let r; try { r = await paWriteEnforcement("POST", "/admin/non-human-identities", draft.account); } catch (_) { throw new Error(uncertain()); }
        const account = paConfirmAccount(r, draft.account); draft.account.tenant_id = account.tenant_id; saved = true; ownerUnchecked = account.person_unverified === true;
      }
      if (closed) { paAccountNotice(section, draft.account.id, draft.tools.length ? partial() : ownerUnchecked ? unchecked() : ""); await paAccounts(section); return; }
      if (draft.tools.length) {
        const expected = {id: AGENT_POLICY_PREFIX + draft.account.id, tenant_id: draft.account.tenant_id, name: "Agent tool boundary: " + draft.account.name, priority: 50, conditions: {actor_nhi_id: draft.account.id}, action: {decision: "allow"}, allowed_tool_ids: draft.tools, status: "active"};
        let r; try { r = await paWriteEnforcement("POST", "/admin/policies", expected); } catch (_) { throw new Error(uncertain()); }
        paConfirmBoundary(r, expected);
      }
      completed = true; paAccountNotice(section, draft.account.id, ownerUnchecked ? unchecked() : "");
      if (!closed) { m.close(); uiToast(bl({en: "Account added.", ja: "アカウントを追加しました。"}), "ok"); }
      await paAccounts(section);
    } catch (e) {
      const message = (saved ? partial() + "\n" : "") + (e.message || String(e));
      paAccountNotice(section, draft.account.id, message);
      if (!closed) { error.textContent = message; error.title = e.detail || ""; } else await paAccounts(section);
    } finally {
      pending = false; controls.forEach(c => { c.disabled = false; });
      if (saved && !completed) { fields.forEach(f => { f.el.querySelectorAll("input,select").forEach(input => { input.disabled = true; }); }); submit.textContent = bl({en: "Retry boundary", ja: "ツールの指定の保存を再試行"}); }
    }
  });
  idF.focus();
}

// openAccountEditForm changes an account's name, type, owner, status, expiry and the applications it may use
// (PATCH /admin/non-human-identities/{id}); its ID stays.
function openAccountEditForm(section, a) {
  const nameF = uiField({ name: "name", label: bl({ en: "Name", ja: "名前" }), required: true, value: a.name });
  const typeOptions = Object.keys(PA_ACCOUNT_TYPES).map(value => ({ value, label: bl(PA_ACCOUNT_TYPES[value]) }));
  if (!Object.hasOwn(PA_ACCOUNT_TYPES, a.nhi_type)) typeOptions.push({ value: a.nhi_type, label: a.nhi_type });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種類" }), type: "select", value: a.nhi_type, options: typeOptions });
  const ownerF = uiField({ name: "owner", label: bl({ en: "Owner", ja: "所有者" }), required: true, value: a.owner_user_id });
  // Active and suspended are what an administrator sets; an expired or revoked account shows its state and keeps it
  // unless another is chosen.
  const statusOptions = [{ value: "active", label: bl({ en: "Active", ja: "有効" }) }, { value: "suspended", label: bl({ en: "Suspended", ja: "停止中" }) }];
  if (!["active", "suspended"].includes(a.status)) statusOptions.push({ value: a.status, label: paStatusLabel(PA_ACCOUNT_STATUS, a.status) });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: a.status, options: statusOptions });
  const expiresF = paExpiryField(a.expires_at);
  const appsF = paAppsField(a.allowed_application_ids);
  const error = el("div", { class: "ui-field-error-msg", style: "display:block;white-space:pre-wrap", role: "alert" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }) });
  let pending = false, closed = false, sentChange = false;
  const m = uiModal({ title: bl({ en: "Edit a service account", ja: "サービスアカウントを編集" }),
    body: [el("p", { class: "ui-view-desc", text: a.id }), nameF.el, typeF.el, ownerF.el, expiresF.el, appsF.el, statusF.el, error],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
    onClose: () => { closed = true; if (pending && sentChange) { paAccountNotice(section, a.id, paUnconfirmedChange()); paAccounts(section); } } });
  const controls = m.el.querySelectorAll("input,select,button");
  paOfferPeople(ownerF);
  submit.addEventListener("click", async () => {
    if (pending || closed || !nameF.validate() || !ownerF.validate()) return;
    const expires = paExpiryValue(expiresF);
    if (expires === null) { expiresF.setError(bl({ en: "Enter a valid date and time.", ja: "正しい日時を入力してください。" })); return; }
    const change = { name: nameF.get(), nhi_type: typeF.get(), owner_user_id: ownerF.get(), expires_at: expires || null, allowed_application_ids: appsF.get() };
    if (statusF.get() !== a.status) change.status = statusF.get();
    pending = true; error.textContent = ""; error.title = ""; controls.forEach(c => { c.disabled = true; });
    try {
      let r;
      sentChange = true;
      try { r = await paWriteEnforcement("PATCH", "/admin/non-human-identities/" + encodeURIComponent(a.id), change); } catch (_) { throw new Error(paUnconfirmedChange()); }
      const saved = paConfirmAccount(r, { id: a.id, tenant_id: a.tenant_id, name: change.name, nhi_type: change.nhi_type, owner_user_id: change.owner_user_id, status: change.status || a.status });
      if ((saved.expires_at ? Date.parse(saved.expires_at) : null) !== (expires ? Date.parse(expires) : null) || !paSameList(saved.allowed_application_ids, change.allowed_application_ids)) throw new Error(paUnconfirmedChange());
      paAccountNotice(section, a.id, saved.person_unverified === true ? bl({ en: "The directory has no people yet, so the owner was not checked against it.", ja: "ユーザーの一覧が空のため、所有者が一覧にいるかどうかは確かめていません。" }) : "");
      pending = false;
      if (!closed) { m.close(); uiToast(bl({ en: "Account saved.", ja: "アカウントを保存しました。" }), "ok"); }
      await paAccounts(section);
    } catch (e) {
      const message = e.message || String(e);
      if (!closed) { error.textContent = message; error.title = e.detail || ""; } else { paAccountNotice(section, a.id, message); await paAccounts(section); }
    } finally { pending = false; controls.forEach(c => { c.disabled = false; }); }
  });
  nameF.focus();
}

// paDeleteAccountBtn deletes an account after a confirmation (DELETE /admin/non-human-identities/{id}). The server
// keeps the record revoked, so the account stops working on every DSSE Edge, and its ID is not used again.
function paDeleteAccountBtn(section, a) {
  let pending = false;
  const error = el("span", { class: "ui-field-error-msg", style: "display:block", role: "alert" });
  const button = el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: async () => {
    if (pending) return;
    pending = true; button.disabled = true; error.textContent = ""; error.title = "";
    try {
      const ok = await uiConfirm({ title: bl({ en: "Delete this service account?", ja: "このサービスアカウントを削除しますか？" }),
        body: bl({ en: "\"" + (a.name || a.id) + "\" stops working on every DSSE Edge. Its ID cannot be used again. This cannot be undone.",
          ja: "「" + (a.name || a.id) + "」は、どの DSSE Edge でも使えなくなります。この ID はもう使えません。元に戻せません。" }),
        confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
      if (!ok) return;
      let r;
      try { r = await paWriteEnforcement("DELETE", "/admin/non-human-identities/" + encodeURIComponent(a.id)); } catch (_) { throw new Error(paUnconfirmedChange()); }
      if (!r || !r.ok) throw paMutationFail(r);
      const b = r.body;
      if (!paObject(b) || b.id !== a.id || b.status !== "revoked" || !paText(b.removed_at)) throw new Error(paUnconfirmedChange());
      paAccountNotice(section, a.id, "");
      uiToast(bl({ en: "Service account deleted.", ja: "サービスアカウントを削除しました。" }), "ok");
      await paAccounts(section);
    } catch (e) { error.textContent = e.message || String(e); error.title = e.detail || ""; }
    finally { pending = false; button.disabled = false; }
  } });
  return el("span", {}, [button, error]);
}

// ---- Delegations: NHI acts on behalf of a person. ----
function paSafeGrantRef(value) { return paText(value) && /^[A-Za-z0-9_.:@-]+$/.test(value); }
function paGrant(g) {
  return paObject(g) && ["id", "tenant_id", "actor_nhi_id", "subject_user_id"].every(k => paText(g[k])) &&
    ["active", "revoked", "expired"].includes(g.status) && typeof g.expires_at === "string" &&
    (!g.expires_at || Number.isFinite(Date.parse(g.expires_at))) &&
    ["tool_ids", "scopes"].every(k => g[k] == null || (Array.isArray(g[k]) && g[k].every(paText))) &&
    ["application_id", "revoked_at"].every(k => g[k] == null || typeof g[k] === "string");
}
function paGrantStatus(g) { return g.status === "active" && g.expires_at && Date.parse(g.expires_at) <= Date.now() ? "expired" : g.status; }
function paCountedRows(body, key, valid, tenant) {
  const rows = paArray(body, key);
  if (!Number.isSafeInteger(body.count) || body.count < rows.length || body.count < 0 || (body.count > 0 && rows.length === 0) ||
      !rows.every(row => valid(row) && row.tenant_id === tenant) || new Set(rows.map(r => r.id)).size !== rows.length) throw new Error("Invalid " + key + " response");
  return rows;
}
function paGrantNotice(section, id, message) {
  const notices = section.__paGrantNotices || (section.__paGrantNotices = new Map());
  if (message) notices.set(id, message); else notices.delete(id);
}
function paDrawGrantNotices(section) {
  for (const [id, message] of section.__paGrantNotices || []) section.appendChild(el("div", {class: "ui-callout ui-callout-warn", role: "alert"}, [el("strong", {text:id}), el("div", {text:message})]));
}
function paCoverage(section, shown, count) {
  if (shown < count) section.appendChild(el("p", {class:"ui-view-desc", role:"status", text:bl({en:`Showing ${shown} of ${count} records.`, ja:`${count}件中${shown}件を表示しています。`})}));
}
async function paDelegations(section) {
  uiState(section, "loading"); const current = freshRender(section);
  let grants, body;
  try {
    // two-planes-deliberate: /admin/tenant supplies only WHICH organization this is, and every row is checked to belong to it; an organization's identity does not change between the two answers (2026-11-06).
    // The accounts are read only to offer and check the account a new delegation names, so only for a role that
    // may add one (a refused read would be recorded as a denied request); when they cannot be read the form takes
    // the account as typed.
    const [g, tenant, accounts] = await Promise.all([paGet("/admin/delegated-grants?limit=1000", _PA_ENF), paGet("/admin/tenant", _PA_ENF),
      paCan("admin.delegated_grants.write") ? paGet("/admin/non-human-identities", _PA_ENF).catch(() => null) : null]);
    if (!paObject(tenant) || !paText(tenant.tenant_id)) throw new Error("Invalid tenant response");
    grants = paCountedRows(g,"grants",paGrant,tenant.tenant_id); body = g;
    if (!current()) return; section.__paGrantTenant = tenant.tenant_id; section.__paGrantRows = grants;
    const listed = paObject(accounts) && accounts.tenant_id === tenant.tenant_id && Array.isArray(accounts.identities) && accounts.identities;
    section.__paGrantAccounts = listed && listed.every(a => paAccount(a) && a.tenant_id === tenant.tenant_id) ? listed : null;
  } catch (e) { if (!current()) return; paShowReadError(section,e,bl({en:"The delegations could not be read. Try again.",ja:"委任の一覧を読み込めませんでした。もう一度試してください。"}),{label:bl({en:"Retry",ja:"再試行"}),onClick:()=>paDelegations(section)}); paDrawGrantNotices(section); return; }
  if (!current()) return; section.innerHTML = ""; paDrawGrantNotices(section);
  // ★ A DELEGATION TAKES EFFECT ONLY IN LAB MODE. The tool call it would allow is checked against it only by a server
  // started in lab mode (the route that evaluates tool calls exists only there), so the tab is offered only there
  // (renderPeopleView) and says nothing about other servers.
  section.appendChild(el("div", {class:"ui-toolbar"}, [el("span", {class:"ui-view-desc",text:bl({en:"A delegation records that a service account may act for a person.",ja:"サービスアカウントがユーザーの代わりに操作してよいことを記録します。"})}),el("span",{class:"ui-spacer"}),paCan("admin.delegated_grants.write")?el("button",{class:"ui-btn ui-btn-primary",text:bl({en:"+ Add delegation",ja:"+ 委任を追加"}),onClick:()=>openDelegationForm(section)}):null]));
  paCoverage(section,grants.length,body.count);
  const canRevoke = paCan("admin.delegated_grants.revoke");
  const scopeText = g => [g.tool_ids?.length ? bl({en:g.tool_ids.length + " tool(s)",ja:"ツール" + g.tool_ids.length + "個"}) : "",g.scopes?.length ? bl({en:g.scopes.length + " scope(s)",ja:"スコープ" + g.scopes.length + "個"}) : "",g.application_id ? bl({en:"app " + g.application_id,ja:"アプリ「" + g.application_id + "」"}) : ""].filter(Boolean).join(bl({en:", ",ja:"、"})) || bl({en:"No additional scope",ja:"追加の制限なし"});
  section.appendChild(paSearchTable(bl({en:"Search delegations by account or person…",ja:"アカウントまたは委任元のユーザーで検索…"}),grants,g=>[g.id,g.actor_nhi_id,g.subject_user_id,g.application_id].filter(Boolean).join(" "),gs=>simpleTable([bl({en:"Account",ja:"アカウント"}),bl({en:"Acts as",ja:"委任元"}),bl({en:"Scope",ja:"範囲"}),bl({en:"Expires",ja:"有効期限"}),bl({en:"Status",ja:"状態"}),bl({en:"Actions",ja:"操作"})],gs.map(g=>[
    el("span",{text:g.actor_nhi_id}),el("span",{text:g.subject_user_id}),el("span",{text:scopeText(g)}),el("span",{text:g.expires_at?window.dsseFormatTime(g.expires_at):"—"}),uiBadge(paStatusLabel(PA_GRANT_STATUS,paGrantStatus(g)),paGrantStatus(g)==="active"?"ok":"off"),g.status==="active"&&canRevoke?paRevokeGrant(section,g):el("span",{text:"—"}),
  ])),bl({en:"No delegations yet.",ja:"委任はまだありません。"})));
}
function paConfirmGrant(r, expected) {
  if (!r || !r.ok) throw paMutationFail(r);
  const g=r.body;
  if (!paGrant(g) || ["id","tenant_id","actor_nhi_id","subject_user_id","status"].some(k=>expected[k] && g[k]!==expected[k]) ||
      (expected.tool_ids && JSON.stringify([...(g.tool_ids||[])].sort())!==JSON.stringify([...expected.tool_ids].sort())) ||
      (expected.expires_at && Date.parse(g.expires_at)!==Date.parse(expected.expires_at)) ||
      (expected.status==="revoked" && (!paText(g.revoked_at)||!Number.isFinite(Date.parse(g.revoked_at))))) throw new Error(paUnconfirmedChange());
  return g;
}
function paRevokeGrant(section,g) {
  let pending=false;
  const error=el("span",{class:"ui-field-error-msg",style:"display:block",role:"alert"});
  const button=el("button",{class:"ui-btn ui-btn-sm ui-btn-danger",text:bl({en:"Revoke",ja:"失効"}),onClick:async()=>{
    if(pending)return;pending=true;button.disabled=true;error.textContent="";
    try {
      if(!await uiConfirm({title:bl({en:"Revoke this delegation?",ja:"この委任を失効させますか？"}),confirmLabel:bl({en:"Revoke",ja:"失効"}),danger:true}))return;
      let r;try{r=await paWriteEnforcement("POST","/admin/delegated-grants/"+encodeURIComponent(g.id)+"/revoke",{});}catch(_){throw new Error(paUnconfirmedChange());}
      // Revoked here but not confirmed saved: said as such, not as the server's English sentence.
      const b=r&&r.body;
      if(r&&!r.ok&&r.status===500&&paObject(b)&&b.status==="partial"&&b.applied===true&&b.grant_id===g.id)throw paFail(bl({en:"Revoked on this server, but whether it was saved is not confirmed. Revoke it again before the server restarts.",ja:"このサーバーでは失効させましたが、保存されたかどうか、確かめられません。サーバーが再起動する前に、もう一度失効させてください。"}),paServerText(r));
      paConfirmGrant(r,{...g,status:"revoked"});paGrantNotice(section,g.id,"");
      uiToast(bl({en:"Revoked.",ja:"失効させました。"}),"ok");await paDelegations(section);
    }catch(e){const message=e.message||String(e);error.textContent=message;error.title=e.detail||"";paGrantNotice(section,g.id,message);}
    finally{pending=false;button.disabled=false;}
  }});
  return el("span",{},[button,error]);
}
function openDelegationForm(section) {
  const idF=uiField({name:"id",label:"ID",required:true,placeholder:"grant-1"});
  const nhiF=uiField({name:"nhi",label:bl({en:"Service account",ja:"サービスアカウント"}),required:true,placeholder:"nhi-1"});
  const subjF=uiField({name:"subj",label:bl({en:"Acts as",ja:"委任元のユーザー"}),required:true,placeholder:"alice"});
  const toolsF=uiField({name:"tools",label:bl({en:"Tool scope",ja:"使えるツール"}),placeholder:"read_repo, open_pr",hint:bl({en:"Permitted tools within the selected policy's boundary. Empty adds no tool restriction.",ja:"適用されるポリシーで許可された範囲の中から、使ってよいツールを指定します。空欄なら、ツールを制限しません。"})});
  const expF=uiField({name:"exp",label:bl({en:"Expires (optional)",ja:"有効期限（任意）"}),type:"datetime-local",hint:bl({en:"Left empty, the delegation expires 30 minutes after it is saved.",ja:"空欄なら、保存してから30分で期限が切れます。"})});
  const error=el("div",{class:"ui-field-error-msg",style:"display:block;white-space:pre-wrap",role:"alert"});
  const submit=el("button",{class:"ui-btn ui-btn-primary",text:bl({en:"Add delegation",ja:"追加"})});
  let pending=false,closed=false,completed=false,draft;
  const m=uiModal({title:bl({en:"Add a delegation",ja:"委任を追加"}),body:[idF.el,nhiF.el,subjF.el,toolsF.el,expF.el,error],footer:[el("button",{class:"ui-btn",text:bl({en:"Cancel",ja:"キャンセル"}),onClick:()=>m.close()}),submit],onClose:()=>{closed=true;if(pending&&!completed){paGrantNotice(section,draft.id,paUnconfirmedChange());paDelegations(section);}}});
  const controls=m.el.querySelectorAll("input,select,button");
  paOfferPeople(subjF);
  const accounts=paOfferAccounts(nhiF,section.__paGrantAccounts);
  const unchecked=()=>bl({en:"The directory has no people yet, so the person was not checked against it.",ja:"ユーザーの一覧が空のため、委任元のユーザーが一覧にいるかどうかは確かめていません。"});
  submit.addEventListener("click",async()=>{
    if(pending||closed)return;
    if(!idF.validate()||!nhiF.validate()||!subjF.validate())return;
    error.textContent="";error.title="";
    const tools=[...new Set(toolsF.get().split(",").map(s=>s.trim()).filter(Boolean))];
    if(/[\/\x00]/.test(idF.get())||![nhiF.get(),subjF.get(),...tools].every(paSafeGrantRef)){error.textContent=bl({en:"Check the ID, account, person and tool identifiers.",ja:"ID、アカウント、委任元、ツールの識別子を確かめてください。"});return;}
    const expiry=expF.get();if(expiry&&!Number.isFinite(Date.parse(expiry))){expF.setError(bl({en:"Enter a valid date and time.",ja:"正しい日時を入力してください。"}));return;}
    // The server refuses an account the tenant does not have (service_account_not_found); the form checks it
    // first against the accounts it read, when it could read them, so the field says so before anything is sent.
    if(accounts&&!accounts.has(nhiF.get())){nhiF.setError(bl({en:"There is no service account with this ID. Choose one from the list.",ja:"この ID のサービスアカウントはありません。入力欄の候補から選んでください。"}));return;}
    // Saving under an ID that is taken replaces that delegation, which is asked; a revoked or expired one cannot
    // be made active again, which is said before the server refuses it.
    const taken=(section.__paGrantRows||[]).find(row=>row.id===idF.get());
    if(taken&&taken.status!=="active"){idF.setError(paNoReactivation());return;}
    if(taken){
      pending=true;let replace=false;
      try{replace=await uiConfirm({title:bl({en:"Replace the existing delegation?",ja:"すでにある委任を置き換えますか？"}),body:bl({en:`A delegation with the ID "${taken.id}" already exists. Adding replaces it with what you entered.`,ja:`ID「${taken.id}」の委任はすでにあります。追加すると、入力した内容で置き換えます。`}),confirmLabel:bl({en:"Replace",ja:"置き換える"}),danger:true});}
      finally{pending=false;}
      if(!replace||closed)return;
    }
    draft={id:idF.get(),actor_nhi_id:nhiF.get(),subject_user_id:subjF.get(),tool_ids:tools,status:"active",tenant_id:section.__paGrantTenant};
    if(expiry)draft.expires_at=new Date(expiry).toISOString();
    pending=true;controls.forEach(c=>{c.disabled=true;});
    try{
      let r;try{r=await paWriteEnforcement("POST","/admin/delegated-grants",draft);}catch(_){throw new Error(paUnconfirmedChange());}
      const saved=paConfirmGrant(r,draft);completed=true;paGrantNotice(section,draft.id,saved.person_unverified===true?unchecked():"");
      if(!closed){m.close();uiToast(bl({en:"Delegation added.",ja:"委任を追加しました。"}),"ok");}await paDelegations(section);
    }catch(e){const message=e.message||String(e);paGrantNotice(section,draft.id,message);if(!closed){error.textContent=message;error.title=e.detail||"";}else await paDelegations(section);}
    finally{pending=false;controls.forEach(c=>{c.disabled=false;});}
  });idF.focus();
}

// ---- Activity: recorded calls and approvals; unavailable sources remain unknown. ----
// The result is said in the reader's words; a value the tables do not know is shown as it came.
function paActivityBadge(result, approval=false) {
  const value=typeof result==="string"?result:"—", key=value.toLowerCase(), table=approval?PA_APPROVAL_RESULTS:PA_TOOL_DECISIONS;
  return uiBadge(Object.hasOwn(table,key)?bl(table[key]):value,(approval?["approved"]:["allow","ok","success"]).includes(key)?"ok":"off");
}
async function paActivity(section) {
  uiState(section,"loading");const current=freshRender(section);let events,approvals,eventBody,approvalBody;
  try{
    // two-planes-deliberate: /admin/tenant supplies only WHICH organization this is, and every row is checked to belong to it; an organization's identity does not change between the answers (2026-11-06).
    const [e,a,tenant]=await Promise.all([paGet("/admin/tool-call-events",_PA_ENF),paGet("/admin/human-approval-events",_PA_ENF),paGet("/admin/tenant",_PA_ENF)]);
    if(!paObject(tenant)||!paText(tenant.tenant_id))throw new Error("Invalid tenant response");
    const time=v=>typeof v==="string"&&Number.isFinite(Date.parse(v));
    events=paCountedRows(e,"events",r=>paObject(r)&&["id","tenant_id","actor_nhi_id","tool_id"].every(k=>paText(r[k]))&&time(r.timestamp)&&(r.decision==null||typeof r.decision==="string"),tenant.tenant_id);
    approvals=paCountedRows(a,"approvals",r=>paObject(r)&&["id","tenant_id","approval_result"].every(k=>paText(r[k]))&&time(r.created_at)&&(r.subject_user_id==null||typeof r.subject_user_id==="string"),tenant.tenant_id);
    eventBody=e;approvalBody=a;
  }catch(e){if(!current())return;paShowReadError(section,e,bl({en:"The activity could not be read. Try again.",ja:"記録を読み込めませんでした。もう一度試してください。"}),{label:bl({en:"Retry",ja:"再試行"}),onClick:()=>paActivity(section)});return;}
  if(!current())return;section.innerHTML="";
  section.appendChild(el("p",{class:"ui-view-desc",text:bl({en:"Recorded tool calls and approval decisions.",ja:"記録されたツールの呼び出しと、承認の結果です。"})}));
  section.appendChild(el("h3",{class:"ui-field-label",text:bl({en:"Recent tool calls",ja:"最近のツールの呼び出し"})}));paCoverage(section,events.length,eventBody.count);
  section.appendChild(events.length?simpleTable([bl({en:"When",ja:"日時"}),bl({en:"Account",ja:"アカウント"}),bl({en:"Tool",ja:"ツール"}),bl({en:"Result",ja:"結果"})],events.map(e=>[el("span",{text:window.dsseFormatTime(e.timestamp)}),el("span",{text:e.actor_nhi_id}),el("code",{text:e.tool_id}),paActivityBadge(e.decision)])):emptyBox(bl({en:"No tool activity.",ja:"ツールの呼び出しはまだありません。"})));
  section.appendChild(el("h3",{class:"ui-field-label",style:"margin-top:20px",text:bl({en:"Recent approvals",ja:"最近の承認"})}));paCoverage(section,approvals.length,approvalBody.count);
  section.appendChild(approvals.length?simpleTable([bl({en:"When",ja:"日時"}),bl({en:"Who",ja:"ユーザー"}),bl({en:"Decision",ja:"結果"})],approvals.map(a=>[el("span",{text:window.dsseFormatTime(a.created_at)}),el("span",{text:a.subject_user_id||"—"}),paActivityBadge(a.approval_result,true)])):emptyBox(bl({en:"No approvals.",ja:"承認はまだありません。"})));
}

// paRemoveBtn — a "Remove" action that soft-removes a record (the model has no hard delete; removal is a status
// change) after a confirm. doAction returns the apiFetch promise; onDone re-renders.
function paRemoveBtn(confirmTitle, bodyMsg, doAction, onDone, validateResult) {
  let pending = false;
  const error = el("span", { class: "ui-field-error-msg", style: "display:block", role: "alert" });
  const button = el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "外す" }), onClick: async () => {
    if (pending) return;
    pending = true; button.disabled = true; error.textContent = "";
    try {
      const ok = await uiConfirm({ title: confirmTitle, body: bodyMsg, confirmLabel: bl({ en: "Remove", ja: "外す" }), danger: true });
      if (!ok) return;
      let r;
      try { r = await doAction(); } catch (_) { throw new Error(paUnconfirmedChange()); }
      if (!r || !r.ok) throw paMutationFail(r);
      validateResult(r);
      uiToast(bl({ en: "Removed.", ja: "一覧から外しました。" }), "ok"); await onDone();
    } catch (e) { error.textContent = e.message || String(e); error.title = e.detail || ""; }
    finally { pending = false; button.disabled = false; }
  } });
  return el("span", {}, [button, error]);
}

// searchTable — a search box over a list that filters client-side on a per-item haystack, then re-renders via
// render(filteredItems). No search box when the list is empty (just the empty message).
function paSearchTable(placeholder, items, hay, render, emptyMsg) {
  if (!items.length) return emptyBox(emptyMsg);
  const wrap = el("div", {});
  const host = el("div", {});
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder });
  const draw = (q) => {
    q = (q || "").trim().toLowerCase();
    const rows = q ? items.filter((it) => hay(it).toLowerCase().includes(q)) : items;
    host.innerHTML = "";
    host.appendChild(rows.length ? render(rows) : emptyBox(bl({ en: "No matches.", ja: "一致するものはありません。" })));
  };
  search.addEventListener("input", () => draw(search.value));
  wrap.appendChild(search); wrap.appendChild(host); draw("");
  return wrap;
}

// simpleTable(headers, rowsOfCells) — small helper for read tables (cells are nodes).
function simpleTable(headers, rows) {
  return el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, headers.map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.map((cells) => el("tr", {}, cells.map((c) => el("td", {}, c))))),
  ]);
}
