"use strict";

// peopleaccounts.js — "People & Service Accounts" (control plane). Two jobs, per
// docs/people_service_accounts_direction.md:
//   • People    = a read-centric IDENTITY DIRECTORY, normally SYNCED from an IdP/HR source (sources / health /
//                 staleness / import runs surfaced). Manual add is a labeled fallback and grants NO access.
//   • Service accounts / Delegations / Activity = NHI / AGENT governance that actually feeds enforcement
//                 (NHI risk, delegated-grant validity, tool-action boundary).
// Access is NOT granted here — end-user access = sign-in + Internet/Connector Access (idgroup) rules.
// Backend (control): /admin/human-identities (+ /sources, /sources/health, /import-runs),
//   /admin/non-human-identities (+ /risk), /admin/delegated-grants (+ /{id}/revoke),
//   /admin/tool-call-events, /admin/human-approval-events.

// People = the synced identity DIRECTORY (control plane). Service accounts / Delegations / Activity = the
// ENFORCEMENT plane (the Edge, where the decision engine reads NHI / grants / policies) — the SAME plane the
// Internet/Connector Access rules write to. Writing agent config to the Edge (not just the control plane) is what
// makes agent governance actually enforce; see docs/agentic_governance_configuration_design.md (S1).
const _PA_DIR = "control";
const _PA_ENF = undefined; // undefined = the default (Edge) plane
let _paTab = "people";

function renderPeopleView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "People & Service Accounts", ja: "ユーザー・サービスアカウント" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The identities the system knows: people (synced from your IdP/HR directory) and the automated accounts it governs (service accounts, AI agents). This is inventory + agent governance — access is NOT granted here. End-user access is decided by sign-in and Internet/Connector Access rules.",
        ja: "システムが把握する人と自動アカウント ── 人(IdP/HR ディレクトリから同期)と、統治する自動アカウント(サービスアカウント・AI エージェント)。ここは台帳とエージェントの統治であり、アクセスは付与しません。エンドユーザーのアクセスは、サインインと「インターネットアクセス」「コネクタ経由アクセス」のルールで決まります。",
      }) }),
    ]),
  ]));
  content.appendChild(uiTabs([
    { id: "people", label: bl({ en: "People", ja: "ユーザー" }) },
    { id: "accounts", label: bl({ en: "Service accounts", ja: "サービスアカウント" }) },
    { id: "delegations", label: bl({ en: "Delegations", ja: "委譲" }) },
    { id: "activity", label: bl({ en: "Activity", ja: "活動" }) },
  ], _paTab, (id) => { _paTab = id; renderPeopleView(content); }));
  const section = el("div", {});
  content.appendChild(section);
  if (_paTab === "accounts") paAccounts(section);
  else if (_paTab === "delegations") paDelegations(section);
  else if (_paTab === "activity") paActivity(section);
  else paPeople(section);
}

async function paGet(path, plane) { const r = await apiFetch("GET", path, undefined, plane); if (!r.ok) throw new Error("HTTP " + r.status); return r.body || {}; }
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
  if (!r.ok) throw new Error("HTTP " + r.status);
  if (r.body == null) throw new Error("Invalid directory response");
  return r.body;
}
// Search and row actions operate on the whole directory, not just the API's
// first (default 200-entry) page. Do not display a partial list if a page fails.
async function paLoadDirectoryPages() {
  const identities = [], cursors = new Set();
  let cursor = "", tenant;
  do {
    const body = await paGet("/admin/human-identities" + (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""), _PA_DIR);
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
function paMutationError(r) {
  const detail = r && r.body && (r.body.error || r.body.message);
  return typeof detail === "string" ? detail : "HTTP " + (r && r.status || "unknown");
}
function paUnconfirmedChange() {
  return bl({ en: "The directory change could not be confirmed. Reload the list before trying again; the change may already have been applied.", ja: "変更結果を確認できません。一覧を再読込してから再試行してください。変更は反映済みの可能性があります。" });
}
function paConfirmPerson(r, expected) {
  if (!r || !r.ok) throw new Error(paMutationError(r));
  if (!paPerson(r.body) || r.body.id !== expected.id || r.body.subject !== expected.subject || r.body.source !== expected.source || r.body.status !== expected.status || (expected.tenant_id && r.body.tenant_id !== expected.tenant_id) || (r.body.email || "") !== (expected.email || "")) throw new Error(paUnconfirmedChange());
}

// paWriteEnforcement writes an enforcement-config resource (delegated grant, service account / NHI, agent policy).
// It goes to the ENFORCEMENT Edge by default — where this single-edge lab decides, so a grant lands exactly where
// the decision engine reads it. If the Edge is a config-PULLER (a fleet: -config-source-url set) it rejects the
// write with 409 "authored on the control plane"; we then transparently retry on the CONTROL PLANE, the fleet
// authority that fans the change out via the config-bundle. One console, correct in both deployment models — see
// docs/delegated_grant_consistency.md (the Edge/CP grant-store consistency note).
async function paWriteEnforcement(method, path, body) {
  let r = await apiFetch(method, path, body, _PA_ENF); // Edge (single-edge authority; where enforcement reads)
  if (r && r.status === 409 && /control plane/i.test((r.body && (r.body.error || r.body.message)) || "")) {
    r = await apiFetch(method, path, body, _PA_DIR); // fleet: the control plane is authoritative + distributes
  }
  return r;
}

// setUserRisk marks / clears a person's risk from their own row (no free-text id) — replaces the Device Risk
// page's user option. "high" makes a risk-gated policy bite (e.g. force re-authentication) for that user on ANY
// device within the same tenant; "none" clears it. The server resolves the directory ID and subject.
function paRiskNotice(section, u, severity, message) {
  const notices = section.__paRiskNotices || (section.__paRiskNotices = new Map());
  if (message) notices.set(u.id, {u, severity, message}); else notices.delete(u.id);
}
function paDrawRiskNotices(section) {
  for (const notice of (section.__paRiskNotices || new Map()).values()) {
    section.appendChild(el("div", { class: "ui-callout ui-callout-warn", role: "alert" }, [
      el("strong", {text: notice.u.display_name || notice.u.subject || notice.u.id}),
      el("div", {text: notice.message, style: "white-space:pre-wrap"}),
      el("button", {class: "ui-btn ui-btn-sm", text: bl({en: "Retry risk change", ja: "リスク変更を再試行"}),
        disabled: section.__paRiskPending?.has(notice.u.id) ? "" : null, onClick: () => setUserRisk(notice.u, notice.severity, section)}),
    ]));
  }
}
async function setUserRisk(u, severity, section) {
  const pending = section.__paRiskPending || (section.__paRiskPending = new Set());
  if (pending.has(u.id)) return;
  pending.add(u.id); paRiskNotice(section, u, severity, "");
  for (const control of section.querySelectorAll("[data-person-risk-id]")) if (control.getAttribute("data-person-risk-id") === u.id) control.disabled = true;
  let notice = "";
  try {
    const r = await apiFetch("POST", "/admin/risk-signals", {entity_type: "user", entity_id: u.id, severity}, _PA_DIR);
    if (!r || !r.ok) throw new Error(paMutationError(r));
    const b = r.body;
    if (!paObject(b) || b.entity_type !== "user" || b.entity_id !== u.id || b.tenant_id !== u.tenant_id || b.severity !== severity || b.applied !== true ||
        b.high_risk !== (severity === "high" || severity === "critical") ||
        (b.not_stored_durably !== undefined && typeof b.not_stored_durably !== "string")) throw new Error("Invalid user risk response");
    if (b.not_stored_durably) notice = bl({en: "Risk applied, but durable saving is not confirmed. Retry after storage recovers.", ja: "リスクは反映されましたが、永続保存を確認できません。保存先の復旧後に再試行してください。"});
  } catch (e) {
    notice = bl({en: "The risk change could not be confirmed. Reload the state before retrying; the change may already be applied.", ja: "リスク変更を確認できません。反映済みの可能性があるため、状態を再読込してから再試行してください。"}) + "\n" + (e.message || String(e));
  } finally {
    pending.delete(u.id);
    for (const control of section.querySelectorAll("[data-person-risk-id]")) if (control.getAttribute("data-person-risk-id") === u.id) control.disabled = false;
  }
  paRiskNotice(section, u, severity, notice);
  if (!notice) uiToast(severity === "none" ? bl({en: "Risk cleared.", ja: "リスクを解除しました。"}) : bl({en: "Risk set: " + severity + ".", ja: "リスクを設定: " + severity + "。"}), "ok");
  await paPeople(section);
}

// ---- People: a synced directory (health + sources + import runs + identities), manual add demoted ----
async function paPeople(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let health, sources, runs, people, riskMap, riskSnapshot;
  try {
    ({health, sources, runs, people, riskMap, riskSnapshot} = await paLoadPeople());
  } catch (e) { if (!current()) return; uiState(section, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => paPeople(section) }); paDrawRiskNotices(section); return; }
  // Removed entries still own their ID. Manual addition must not silently
  // replace a synced identity or reactivate one hidden from the live list.
  const existingIDs = new Set(people.map((u) => u.id));
  people = people.filter((u) => u.status !== "deleted");
  if (!current()) return;
  section.innerHTML = "";
  paDrawRiskNotices(section);
  if (riskMap === null) section.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: "Risk settings are unavailable. People remain visible, but risk is Unknown and cannot be edited.",
    ja: "リスク設定を取得できません。ユーザー一覧は表示できますが、リスクは不明となり編集できません。",
  }) }));
  if (riskSnapshot && riskSnapshot.legacyCount > 0) section.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: `${riskSnapshot.legacyCount} legacy risk mark(s) have no confirmed person/device owner. They remain enforced by raw ID. An operator must review and resolve them.`,
    ja: `旧形式のリスク印 ${riskSnapshot.legacyCount} 件は人物・端末への帰属を確認できません。元のID一致で適用を継続しています。運用者による確認と解決が必要です。`,
  }) }));

  // Directory-sync health banner: this is a SYNCED directory; the operator should see freshness, not a raw list.
  const synced = (health.source_count || 0) > 0;
  const staleDays = health.stale_after_seconds ? Math.round(health.stale_after_seconds / 86400) : null;
  const hb = el("div", { class: "pa-health " + (health.status === "ok" ? "pa-health-ok" : health.status ? "pa-health-warn" : "") });
  hb.appendChild(el("strong", { text: synced
    ? bl({ en: (health.source_count) + " identity source(s) · ", ja: "identity ソース " + (health.source_count) + " 件 · " }) + (health.status === "ok" ? bl({ en: "healthy", ja: "健全" }) : (health.status || "—"))
    : bl({ en: "No identity sources recorded", ja: "identity ソースの記録がありません" }) }));
  hb.appendChild(el("div", { class: "ui-view-desc", text: synced
    ? bl({ en: "Source health includes manual entries and imported identities" + (staleDays ? "; a source is stale after " + staleDays + " day(s)." : "."), ja: "手動エントリと取り込んだユーザーのソース状態です" + (staleDays ? "; " + staleDays + " 日で stale 扱い。" : "。") })
    : bl({ en: "No directory entries or source configuration have been recorded yet.", ja: "ユーザーやソース設定はまだ記録されていません。" }) }));
  section.appendChild(hb);

  // Sources (per-source counts + freshness) — the value that was previously hidden.
  if (sources.length) {
    section.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Sources", ja: "ソース" }) }));
    section.appendChild(simpleTable(
      [bl({ en: "Source", ja: "ソース" }), bl({ en: "Total", ja: "総数" }), bl({ en: "Active", ja: "有効" }), bl({ en: "Expired", ja: "期限切れ" }), bl({ en: "Last import", ja: "最終取込" })],
      sources.map((s) => [el("strong", { text: s.source || "—" }), el("span", { text: String(s.total || 0) }), el("span", { text: String(s.active || 0) }), el("span", { text: String(s.expired || 0) }), el("span", { class: "ui-view-desc", text: s.observed_at ? window.dsseFormatTime(s.observed_at) : "—" })])
    ));
    if (runs.length) {
      section.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px", text: bl({ en: "Recent import: ", ja: "最近の取込: " }) + runs.slice(0, 3).map((r) => (r.source || "?") + " +" + (r.upserted || 0) + "/-" + (r.deactivated || 0)).join("  ·  ") }));
    }
  }

  // Identities directory (read) — richer columns from the sync (source / dept / last seen / expires).
  section.appendChild(el("h3", { class: "ui-field-label", style: "margin-top:18px", text: bl({ en: "Identities", ja: "identity 一覧" }) }));
  section.appendChild(paSearchTable(
    bl({ en: "Search people by name, email, dept, source…", ja: "名前・メール・部門・出所で検索…" }),
    people,
    (u) => [u.display_name, u.subject, u.email, u.department, u.source, u.id].filter(Boolean).join(" "),
    (rows) => simpleTable(
      [bl({ en: "Person", ja: "ユーザー" }), bl({ en: "Email", ja: "メール" }), bl({ en: "Dept", ja: "部門" }), bl({ en: "Source", ja: "出所" }), bl({ en: "Last seen", ja: "最終確認" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Risk", ja: "リスク" }), bl({ en: "", ja: "" })],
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
          el("span", { text: u.source || "—" }), el("span", { class: "ui-view-desc", text: u.last_seen_at ? window.dsseFormatTime(u.last_seen_at) : "—" }),
          uiBadge(u.status === "active" ? bl({ en: "Active", ja: "有効" }) : (u.status || "—"), u.status === "active" ? "ok" : "off"),
          uiBadge(sev === "unknown" ? bl({ en: "Unknown", ja: "不明" }) : sev === "critical" ? bl({ en: "Critical", ja: "重大" }) : sev === "high" ? bl({ en: "High", ja: "高" }) : sev === "medium" ? bl({ en: "Medium", ja: "中" }) : bl({ en: "Normal", ja: "通常" }), (sev === "high" || sev === "critical") ? "danger" : (sev === "medium" ? "warn" : "off")),
          el("span", { class: "ui-row-actions" }, [
            riskMap === null ? null : riskSel,
            document.createTextNode(" "),
            paRemoveBtn(
              bl({ en: "Remove this identity from the directory?", ja: "この identity をディレクトリから除去?" }),
              bl({ en: "It leaves the live directory (soft-remove). Access is decided by sign-in + rules, so this does not change access.", ja: "ライブディレクトリから外れます(ソフト除去)。アクセスはサインイン+ルールで決まるため変わりません。" }),
              () => apiFetch("POST", "/admin/human-identities", { ...u, status: "deleted" }, _PA_DIR),
              () => paPeople(section), r => paConfirmPerson(r, { ...u, status: "deleted" })),
          ]),
        ];
      })
    ),
    synced ? bl({ en: "No identities in the directory yet.", ja: "ディレクトリに identity がありません。" }) : bl({ en: "No people yet. Connect an IdP/HR source, or add one manually below.", ja: "ユーザーがいません。IdP/HR ソースを接続するか、下で手動追加してください。" })
  ));

  // Manual add — DEMOTED to a labeled fallback with a "no access granted" note.
  section.appendChild(el("div", { class: "pa-fallback" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "Not in a synced source? Add manually — this records an identity but does NOT grant access.", ja: "同期ソースに無い? 手動追加 ── identity を記録するだけで、アクセスは付与しません。" }) }),
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Add manually", ja: "手動追加" }), onClick: () => openPersonForm(section, existingIDs) }),
  ]));
}
function openPersonForm(section, existingIDs = new Set()) {
  const idF = uiField({ name: "id", label: bl({ en: "ID", ja: "ID" }), required: true, placeholder: "u1" });
  const subjF = uiField({ name: "subj", label: bl({ en: "Username / subject", ja: "ユーザー名 / subject" }), required: true, placeholder: "alice" });
  const emailF = uiField({ name: "email", label: bl({ en: "Email", ja: "メール" }), placeholder: "alice@example.com" });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: "active", options: [{ value: "active", label: bl({ en: "Active", ja: "有効" }) }, { value: "suspended", label: bl({ en: "Suspended", ja: "停止" }) }] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add person", ja: "ユーザー追加" }) });
  let pending = false, closed = false;
  const error = el("div", { class: "ui-field-error-msg", style: "display:block", role: "alert" });
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() });
  const m = uiModal({ title: bl({ en: "Add a person (manual fallback)", ja: "ユーザーを追加(手動フォールバック)" }),
    body: [el("p", { class: "ui-field-hint", text: bl({ en: "Recording an identity here does not grant any access — access is decided by sign-in + rules.", ja: "ここで identity を記録してもアクセスは付与されません ── アクセスはサインイン + ルールで決まります。" }) }), idF.el, subjF.el, emailF.el, statusF.el, error],
    footer: [cancel, submit], onClose: () => { closed = true; if (pending) uiToast(paUnconfirmedChange(), "err"); } });
  submit.addEventListener("click", async () => {
    if (pending || closed || !idF.validate() || !subjF.validate()) return;
    const body = { id: idF.get(), subject: subjF.get(), email: emailF.get(), source: "manual", status: statusF.get() };
    if (existingIDs.has(body.id)) {
      error.textContent = bl({ en: "This ID already exists in the directory, including removed entries. Choose a different ID.", ja: "このIDは削除済みを含む登録に存在します。別のIDを指定してください。" });
      idF.focus();
      return;
    }
    pending = true; error.textContent = "";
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
    } catch (e) { if (!closed) error.textContent = e.message || String(e); }
    finally { pending = false; controls.forEach((control, index) => { control.disabled = disabled[index]; }); }
  });
  idF.focus();
}

// ---- Service accounts (NHI): actors in agentic decisions; show risk. ----
async function paAccounts(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let accts, risk, policies;
  try {
    const data = await paLoadAccounts();
    ({accts, risk, policies} = data);
    if (!current()) return;
    section.__paAccountTenant = data.tenant;
  } catch (e) { if (!current()) return; uiState(section, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => paAccounts(section) }); paDrawAccountNotices(section); return; }
  const sevById = new Map(risk.map(row => [row.id, row.severity]));
  const boundaryById = new Map();
  policies.forEach(p => { const boundary = agentBoundaryTools(p); if (boundary) boundaryById.set(boundary.nhi, boundary.tools); });
  if (!current()) return;
  section.innerHTML = "";
  paDrawAccountNotices(section);
  section.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "Automated accounts and their owners. An allowed-tools list can be saved for each; tool calls are checked against it only on a node started in lab mode.", ja: "自動で動くアカウントとその所有者。許可ツールの一覧を保存できます。ツール呼び出しとの照合はラボモードのノードだけです。" }) }),
    el("span", { class: "ui-spacer" }), el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add account", ja: "+ アカウント追加" }), onClick: () => openAccountForm(section) }),
  ]));
  section.appendChild(paSearchTable(
    bl({ en: "Search accounts by name, owner, type…", ja: "名前・所有者・種別で検索…" }),
    accts,
    (a) => [a.name, a.id, a.owner_user_id, a.nhi_type].filter(Boolean).join(" "),
    (rows) => simpleTable(
      [bl({ en: "Account", ja: "アカウント" }), bl({ en: "Type", ja: "種別" }), bl({ en: "Owner", ja: "所有者" }), bl({ en: "Allowed tools", ja: "許可ツール" }), bl({ en: "Risk", ja: "リスク" }), bl({ en: "Status", ja: "状態" })],
      rows.map((a) => [
        el("strong", { text: a.name || a.id }), el("span", { text: a.nhi_type || "—" }), el("span", { text: a.owner_user_id || "—" }),
        boundaryById.has(a.id) ? el("code", { text: boundaryById.get(a.id).join(", ") }) : el("span", { class: "ui-view-desc", text: bl({ en: "No account boundary", ja: "アカウント境界なし" }) }),
        severityBadge(sevById.get(a.id)),
        uiBadge(a.status === "active" ? bl({ en: "Active", ja: "有効" }) : (a.status || "—"), a.status === "active" ? "ok" : "off"),
      ])
    ),
    bl({ en: "No service accounts yet.", ja: "サービスアカウントがありません。" })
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
    ["active", "suspended", "expired", "revoked"].includes(value.status);
}
async function paLoadAccounts() {
  const [body, report, policyBody] = await Promise.all([
    paGet("/admin/non-human-identities", _PA_ENF), paGet("/admin/non-human-identities/risk", _PA_ENF), paGet("/admin/policies?limit=1000", _PA_ENF),
  ]);
  const accts = paArray(body, "identities"), risk = paArray(report, "identities"), policies = paArray(policyBody, "policies");
  const strings = list => Array.isArray(list) && list.every(paText);
  if (!paText(body.tenant_id) || report.tenant_id !== body.tenant_id || body.count !== accts.length || report.total !== risk.length || policyBody.count !== policies.length ||
      !accts.every(a => paAccount(a) && a.tenant_id === body.tenant_id) || new Set(accts.map(a => a.id)).size !== accts.length ||
      !risk.every(r => paObject(r) && paText(r.id) && ["none", "low", "medium", "high", "critical"].includes(r.severity)) ||
      new Set(risk.map(r => r.id)).size !== risk.length || !accts.every(a => risk.some(r => r.id === a.id)) ||
      !policies.every(p => paObject(p) && paText(p.id) && p.tenant_id === body.tenant_id && paText(p.status))) throw new Error("Invalid account state response");
  for (const p of policies.filter(p => p.id.startsWith(AGENT_POLICY_PREFIX) && p.status === "active")) {
    if (!paObject(p.conditions) || !paText(p.conditions.actor_nhi_id) || p.id !== AGENT_POLICY_PREFIX + p.conditions.actor_nhi_id ||
        !strings(p.allowed_tool_ids) || p.allowed_tool_ids.length === 0 || !paObject(p.action) || p.action.decision !== "allow") throw new Error("Invalid account boundary response");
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
  if (!r || !r.ok) throw new Error(paMutationError(r));
  if (!paAccount(r.body) || ["id", "name", "nhi_type", "owner_user_id", "status"].some(k => r.body[k] !== expected[k]) ||
      (expected.tenant_id && r.body.tenant_id !== expected.tenant_id)) throw new Error("Account result is unconfirmed; it may already be saved. Reload before retrying.");
  return r.body;
}
function paConfirmBoundary(r, expected) {
  const outcome = r && r.body;
  if (r && !r.ok && r.status === 500 && paObject(outcome) && outcome.status === "partial" && outcome.applied === true &&
      outcome.policy_id === expected.id && outcome.tenant_id === expected.tenant_id && outcome.ne_snapshot_status === "unconfirmed") {
    throw new Error(bl({en: "The tool boundary is applied on the administration server, but its endpoint configuration publication is unconfirmed. Retry the boundary and verify distribution before using the account.", ja: "ツール境界は管理側に反映済みですが、端末向け設定の発行を確認できません。境界設定を再試行し、配布状態を確認してから利用してください。"}));
  }
  if (!r || !r.ok) throw new Error(paMutationError(r));
  const b = r.body;
  if (!paObject(b) || b.id !== expected.id || b.tenant_id !== expected.tenant_id || b.status !== "active" ||
      !paObject(b.conditions) || b.conditions.actor_nhi_id !== expected.conditions.actor_nhi_id || !paObject(b.action) || b.action.decision !== "allow" ||
      !Array.isArray(b.allowed_tool_ids) || JSON.stringify([...b.allowed_tool_ids].sort()) !== JSON.stringify([...expected.allowed_tool_ids].sort())) throw new Error("Boundary result is unconfirmed; it may already be saved. Reload before retrying.");
}

function severityBadge(sev) {
  sev = (sev || "none").toLowerCase();
  const kind = (sev === "high" || sev === "critical") ? "danger" : sev === "medium" ? "warn" : "off";
  const label = { none: bl({ en: "None", ja: "なし" }), low: bl({ en: "Low", ja: "低" }), medium: bl({ en: "Medium", ja: "中" }), high: bl({ en: "High", ja: "高" }), critical: bl({ en: "Critical", ja: "重大" }) }[sev] || sev;
  return uiBadge(label, kind);
}
function openAccountForm(section) {
  const idF = uiField({ name: "id", label: bl({ en: "ID", ja: "ID" }), required: true, placeholder: "nhi-1" });
  const nameF = uiField({ name: "name", label: bl({ en: "Name", ja: "名前" }), required: true, placeholder: "ci-bot" });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種別" }), type: "select", value: "service_account", options: [{ value: "service_account", label: bl({ en: "Service account", ja: "サービスアカウント" }) }, { value: "ai_agent", label: bl({ en: "AI agent", ja: "AI エージェント" }) }, { value: "workload", label: bl({ en: "Workload", ja: "ワークロード" }) }] });
  const ownerF = uiField({ name: "owner", label: bl({ en: "Owner (person ID)", ja: "所有者(ユーザー ID)" }), required: true, placeholder: "u1", hint: bl({ en: "Every automated account is owned by a person — accountability for its actions.", ja: "自動アカウントは必ず人が所有 ── 行動の説明責任。" }) });
  const toolsF = uiField({ name: "tools", label: bl({ en: "Allowed tools (boundary)", ja: "許可ツール(境界)" }), placeholder: "read_repo, open_pr", hint: bl({ en: "The tools this agent may call, saved as a rule (leave empty for none). Tool calls are checked against it only on a node started in lab mode.", ja: "このエージェントが呼べるツール。ルールとして保存します(空なら指定なし)。ツール呼び出しとの照合はラボモードのノードだけです。" }) });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: "active", options: [{ value: "active", label: bl({ en: "Active", ja: "有効" }) }, { value: "suspended", label: bl({ en: "Suspended", ja: "停止" }) }] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add account", ja: "アカウント追加" }) });
  const error = el("div", {class: "ui-field-error-msg", style: "display:block;white-space:pre-wrap", role: "alert"});
  let pending = false, closed = false, saved = false, completed = false, draft;
  const partial = () => bl({en: "Account saved; its tool boundary is not confirmed. Review the account before using it.", ja: "アカウントは保存されましたが、ツール境界を確認できません。利用前に設定を確認してください。"});
  const uncertain = () => bl({en: "The account operation is unconfirmed and may already be applied. Reload its state before retrying.", ja: "処理結果を確認できません。反映済みの可能性があるため、状態を再読込してから再試行してください。"});
  const cancel = el("button", {class: "ui-btn", text: bl({en: "Cancel", ja: "キャンセル"}), onClick: () => m.close()});
  const m = uiModal({ title: bl({ en: "Add a service account", ja: "サービスアカウントを追加" }), body: [idF.el, nameF.el, typeF.el, ownerF.el, toolsF.el, statusF.el, error], footer: [cancel, submit], onClose: () => {
    closed = true;
    if (!completed && (pending || saved)) { paAccountNotice(section, draft.account.id, saved ? partial() : uncertain()); paAccounts(section); }
  }});
  const fields = [idF, nameF, typeF, ownerF, toolsF, statusF];
  const controls = m.el.querySelectorAll("input,select,button");
  submit.addEventListener("click", async () => {
    if (pending || closed) return;
    if (!saved) {
      if (!idF.validate() || !nameF.validate() || !ownerF.validate()) return;
      draft = {account: {id: idF.get(), name: nameF.get(), nhi_type: typeF.get(), owner_user_id: ownerF.get(), status: statusF.get()}, tools: [...new Set(toolsF.get().split(",").map(s => s.trim()).filter(Boolean))]};
      if (section.__paAccountTenant) draft.account.tenant_id = section.__paAccountTenant;
      if (draft.tools.length && draft.account.id.includes("/")) { idF.setError(bl({en: "An account with a tool boundary cannot use / in its ID.", ja: "ツール境界を設定するアカウントのIDに / は使用できません。"})); return; }
    }
    pending = true; error.textContent = ""; controls.forEach(c => { c.disabled = true; });
    try {
      if (!saved) {
        let r; try { r = await paWriteEnforcement("POST", "/admin/non-human-identities", draft.account); } catch (_) { throw new Error(uncertain()); }
        const account = paConfirmAccount(r, draft.account); draft.account.tenant_id = account.tenant_id; saved = true;
      }
      if (closed) { paAccountNotice(section, draft.account.id, draft.tools.length ? partial() : ""); await paAccounts(section); return; }
      if (draft.tools.length) {
        const expected = {id: AGENT_POLICY_PREFIX + draft.account.id, tenant_id: draft.account.tenant_id, name: "Agent tool boundary: " + draft.account.name, priority: 50, conditions: {actor_nhi_id: draft.account.id}, action: {decision: "allow"}, allowed_tool_ids: draft.tools, status: "active"};
        let r; try { r = await paWriteEnforcement("POST", "/admin/policies", expected); } catch (_) { throw new Error(uncertain()); }
        paConfirmBoundary(r, expected);
      }
      completed = true; paAccountNotice(section, draft.account.id, "");
      if (!closed) { m.close(); uiToast(bl({en: "Account added.", ja: "アカウントを追加しました。"}), "ok"); }
      await paAccounts(section);
    } catch (e) {
      const message = (saved ? partial() + "\n" : "") + (e.message || String(e));
      paAccountNotice(section, draft.account.id, message);
      if (!closed) error.textContent = message; else await paAccounts(section);
    } finally {
      pending = false; controls.forEach(c => { c.disabled = false; });
      if (saved && !completed) { fields.forEach(f => { f.el.querySelectorAll("input,select").forEach(input => { input.disabled = true; }); }); submit.textContent = bl({en: "Retry boundary", ja: "境界設定を再試行"}); }
    }
  });
  idF.focus();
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
    const [g, tenant] = await Promise.all([paGet("/admin/delegated-grants?limit=1000", _PA_ENF), paGet("/admin/tenant", _PA_ENF)]);
    if (!paObject(tenant) || !paText(tenant.tenant_id)) throw new Error("Invalid tenant response");
    grants = paCountedRows(g,"grants",paGrant,tenant.tenant_id); body = g;
    if (!current()) return; section.__paGrantTenant = tenant.tenant_id;
  } catch (e) { if (!current()) return; uiState(section,"error",String(e),{label:bl({en:"Retry",ja:"再試行"}),onClick:()=>paDelegations(section)}); paDrawGrantNotices(section); return; }
  if (!current()) return; section.innerHTML = ""; paDrawGrantNotices(section);
  section.appendChild(el("div", {class:"ui-toolbar"}, [el("span", {class:"ui-view-desc",text:bl({en:"Delegations let an account act for a person, subject to policy, scope and expiry checks.",ja:"委譲はアカウントが人の代理で動作するための設定です。ポリシー・範囲・有効期限の確認が適用されます。"})}),el("span",{class:"ui-spacer"}),el("button",{class:"ui-btn ui-btn-primary",text:bl({en:"+ Add delegation",ja:"+ 委譲を追加"}),onClick:()=>openDelegationForm(section)})]));
  paCoverage(section,grants.length,body.count);
  const scopeText = g => [g.tool_ids?.length ? g.tool_ids.length + bl({en:" tool(s)",ja:" ツール"}) : "",g.scopes?.length ? g.scopes.length + bl({en:" scope(s)",ja:" スコープ"}) : "",g.application_id ? `app:${g.application_id}` : ""].filter(Boolean).join(", ") || bl({en:"No additional scope",ja:"追加の範囲制限なし"});
  section.appendChild(paSearchTable(bl({en:"Search delegations by account or person…",ja:"アカウント・代理対象で検索…"}),grants,g=>[g.id,g.actor_nhi_id,g.subject_user_id,g.application_id].filter(Boolean).join(" "),gs=>simpleTable([bl({en:"Account",ja:"アカウント"}),bl({en:"Acts as",ja:"代理対象"}),bl({en:"Scope",ja:"スコープ"}),bl({en:"Expires",ja:"失効"}),bl({en:"Status",ja:"状態"}),bl({en:"Actions",ja:"操作"})],gs.map(g=>[
    el("span",{text:g.actor_nhi_id}),el("span",{text:g.subject_user_id}),el("span",{text:scopeText(g)}),el("span",{text:g.expires_at?window.dsseFormatTime(g.expires_at):"—"}),uiBadge(paGrantStatus(g),paGrantStatus(g)==="active"?"ok":"off"),g.status==="active"?paRevokeGrant(section,g):el("span",{text:"—"}),
  ])),bl({en:"No delegations yet.",ja:"委譲がありません。"})));
}
function paConfirmGrant(r, expected) {
  if (!r || !r.ok) throw new Error(paMutationError(r));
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
      if(!await uiConfirm({title:bl({en:"Revoke this delegation?",ja:"この委譲を失効?"}),confirmLabel:bl({en:"Revoke",ja:"失効"}),danger:true}))return;
      let r;try{r=await paWriteEnforcement("POST","/admin/delegated-grants/"+encodeURIComponent(g.id)+"/revoke",{});}catch(_){throw new Error(paUnconfirmedChange());}
      paConfirmGrant(r,{...g,status:"revoked"});paGrantNotice(section,g.id,"");
      uiToast(bl({en:"Revoked.",ja:"失効しました。"}),"ok");await paDelegations(section);
    }catch(e){const message=e.message||String(e);error.textContent=message;paGrantNotice(section,g.id,message);}
    finally{pending=false;button.disabled=false;}
  }});
  return el("span",{},[button,error]);
}
function openDelegationForm(section) {
  const idF=uiField({name:"id",label:"ID",required:true,placeholder:"grant-1"});
  const nhiF=uiField({name:"nhi",label:bl({en:"Service account",ja:"サービスアカウント"}),required:true,placeholder:"nhi-1"});
  const subjF=uiField({name:"subj",label:bl({en:"Acts as (person ID)",ja:"代理対象(ユーザー ID)"}),required:true,placeholder:"u1"});
  const toolsF=uiField({name:"tools",label:bl({en:"Tool scope",ja:"ツールスコープ"}),placeholder:"read_repo, open_pr",hint:bl({en:"Permitted tools within the selected policy's boundary. Empty adds no tool restriction.",ja:"選択されるポリシーの境界内で許可するツール。空欄ならツール制限を追加しません。"})});
  const expF=uiField({name:"exp",label:bl({en:"Expires (optional)",ja:"失効(任意)"}),type:"datetime-local",hint:bl({en:"Leave empty to use the server's default lifetime. Check the returned expiry after saving.",ja:"空欄ではサーバーの既定の有効期間を使用します。保存後に有効期限を確認してください。"})});
  const error=el("div",{class:"ui-field-error-msg",style:"display:block;white-space:pre-wrap",role:"alert"});
  const submit=el("button",{class:"ui-btn ui-btn-primary",text:bl({en:"Add delegation",ja:"委譲を追加"})});
  let pending=false,closed=false,completed=false,draft;
  const m=uiModal({title:bl({en:"Add a delegation",ja:"委譲を追加"}),body:[idF.el,nhiF.el,subjF.el,toolsF.el,expF.el,error],footer:[el("button",{class:"ui-btn",text:bl({en:"Cancel",ja:"キャンセル"}),onClick:()=>m.close()}),submit],onClose:()=>{closed=true;if(pending&&!completed){paGrantNotice(section,draft.id,paUnconfirmedChange());paDelegations(section);}}});
  const controls=m.el.querySelectorAll("input,select,button");
  submit.addEventListener("click",async()=>{
    if(pending||closed)return;
    if(!idF.validate()||!nhiF.validate()||!subjF.validate())return;
    error.textContent="";
    const tools=[...new Set(toolsF.get().split(",").map(s=>s.trim()).filter(Boolean))];
    if(/[\/\x00]/.test(idF.get())||![nhiF.get(),subjF.get(),...tools].every(paSafeGrantRef)){error.textContent=bl({en:"Check the ID, account, person and tool identifiers.",ja:"ID・アカウント・代理対象・ツールの識別子を確認してください。"});return;}
    const expiry=expF.get();if(expiry&&!Number.isFinite(Date.parse(expiry))){expF.setError(bl({en:"Enter a valid date and time.",ja:"有効な日時を入力してください。"}));return;}
    draft={id:idF.get(),actor_nhi_id:nhiF.get(),subject_user_id:subjF.get(),tool_ids:tools,status:"active",tenant_id:section.__paGrantTenant};
    if(expiry)draft.expires_at=new Date(expiry).toISOString();
    pending=true;controls.forEach(c=>{c.disabled=true;});
    try{
      let r;try{r=await paWriteEnforcement("POST","/admin/delegated-grants",draft);}catch(_){throw new Error(paUnconfirmedChange());}
      paConfirmGrant(r,draft);completed=true;paGrantNotice(section,draft.id,"");
      if(!closed){m.close();uiToast(bl({en:"Delegation added.",ja:"委譲を追加しました。"}),"ok");}await paDelegations(section);
    }catch(e){const message=e.message||String(e);paGrantNotice(section,draft.id,message);if(!closed)error.textContent=message;else await paDelegations(section);}
    finally{pending=false;controls.forEach(c=>{c.disabled=false;});}
  });idF.focus();
}

// ---- Activity: recorded calls and approvals; unavailable sources remain unknown. ----
function paActivityBadge(result, approval=false) {
  const value=typeof result==="string"?result:"—";
  return uiBadge(value,(approval?["approved"]:["allow","ok","success"]).includes(value.toLowerCase())?"ok":"off");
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
  }catch(e){if(!current())return;uiState(section,"error",String(e),{label:bl({en:"Retry",ja:"再試行"}),onClick:()=>paActivity(section)});return;}
  if(!current())return;section.innerHTML="";
  section.appendChild(el("p",{class:"ui-view-desc",text:bl({en:"Recorded tool calls and approval decisions.",ja:"記録されたツール呼び出しと承認結果。"})}));
  section.appendChild(el("h3",{class:"ui-field-label",text:bl({en:"Recent tool calls",ja:"最近のツール呼び出し"})}));paCoverage(section,events.length,eventBody.count);
  section.appendChild(events.length?simpleTable([bl({en:"When",ja:"日時"}),bl({en:"Account",ja:"アカウント"}),bl({en:"Tool",ja:"ツール"}),bl({en:"Result",ja:"結果"})],events.map(e=>[el("span",{text:window.dsseFormatTime(e.timestamp)}),el("span",{text:e.actor_nhi_id}),el("code",{text:e.tool_id}),paActivityBadge(e.decision)])):emptyBox(bl({en:"No tool activity.",ja:"ツール活動なし。"})));
  section.appendChild(el("h3",{class:"ui-field-label",style:"margin-top:20px",text:bl({en:"Recent approvals",ja:"最近の承認"})}));paCoverage(section,approvals.length,approvalBody.count);
  section.appendChild(approvals.length?simpleTable([bl({en:"When",ja:"日時"}),bl({en:"Who",ja:"対象"}),bl({en:"Decision",ja:"判定"})],approvals.map(a=>[el("span",{text:window.dsseFormatTime(a.created_at)}),el("span",{text:a.subject_user_id||"—"}),paActivityBadge(a.approval_result,true)])):emptyBox(bl({en:"No approvals.",ja:"承認なし。"})));
}

// paRemoveBtn — a "Remove" action that soft-removes a record (the model has no hard delete; removal is a status
// change) after a confirm. doAction returns the apiFetch promise; onDone re-renders.
function paRemoveBtn(confirmTitle, bodyMsg, doAction, onDone, validateResult) {
  let pending = false;
  const error = el("span", { class: "ui-field-error-msg", style: "display:block", role: "alert" });
  const button = el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "除去" }), onClick: async () => {
    if (pending) return;
    pending = true; button.disabled = true; error.textContent = "";
    try {
      const ok = await uiConfirm({ title: confirmTitle, body: bodyMsg, confirmLabel: bl({ en: "Remove", ja: "除去" }), danger: true });
      if (!ok) return;
      let r;
      try { r = await doAction(); } catch (_) { throw new Error(paUnconfirmedChange()); }
      if (!r || !r.ok) throw new Error(paMutationError(r));
      validateResult(r);
      uiToast(bl({ en: "Removed.", ja: "除去しました。" }), "ok"); await onDone();
    } catch (e) { error.textContent = e.message || String(e); }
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
    host.appendChild(rows.length ? render(rows) : emptyBox(bl({ en: "No matches.", ja: "一致なし。" })));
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
