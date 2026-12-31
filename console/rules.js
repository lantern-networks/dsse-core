"use strict";

// ---------------------------------------------------------------------------
// rules.js — "Internal Access" (East-West) and "Internet Access / Egress" views on the shared ui.js component
// layer (toasts, modals, typed fields, data tables, empty/loading/error states — see
// docs/console_ux_design_direction.md). Replaces the legacy_ui.js card paradigm (badge / sectionNote /
// mkInput / mkSelect / fieldLabel / loadAssets are no longer used here).
//
// A rule reads `source → destination : service ⇒ action`. Internal Access (the centerpiece) is edited per
// direction (Outbound / Inbound) because the threat model and enforcement differ — inbound enforces on
// Windows WFP only, so the Inbound tab carries a standing notice and the edge rejects macOS-only receivers.
// The action is two orthogonal axes: access (allow/authenticate/deny) × inspection (inspect/bypass).
//
// app.js dispatches here for the GROUPS entries custom:'eastwest' (renderEastWestView) and custom:'egress'
// (renderEgressView). Those two names + dispatch keys are the stable public contract and must not change.
// All API calls use the default (edge) plane.
// ---------------------------------------------------------------------------

let ewDirection = "outbound"; // Internal Access rule sub-tab: "outbound" | "inbound"
let _ewTop = "rules"; // Internal Access top tab: "rules" | "approvals" | "verifications" (runtime state folded in)
const SUBJECT_ANY = "*"; // explicit wildcard token (matches the backend's policyrule.SubjectAny)

// ---- views -----------------------------------------------------------------

function renderEastWestView(content) {
  content.innerHTML = "";
  const section = el("div", {});
  const head = [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Connector Access", ja: "コネクター経由のアクセス" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Which devices may reach which internal systems, connection by connection. Observations lists the traffic already seen inside your network, ready to turn into rules. (Traffic that starts OUTSIDE and comes in is on the Incoming Connections page.)",
        ja: "どの端末が社内のどのシステムに接続できるかを、ルールで決めます。「観測」タブには実際に観測した通信が並び、そこからルールを作れます。サーバーから端末に向けて始まる接続は、「サーバーから端末への接続」で設定します。",
      }) }),
    ]),
  ];
  // "+ Add rule" belongs to the Rules tab only. Connector Access is OUTBOUND (client → server) only — inbound
  // (server → client) is authored + enforced on the separate Incoming Connections page (Windows WFP).
  if (_ewTop === "rules" && rulesMayChange()) {
    head.push(el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add rule", ja: "+ ルールを追加" }),
      onClick: () => openRuleEditor("east_west", "outbound", () => renderRuleList(section, "east_west", "outbound")) }));
  }
  content.appendChild(el("div", { class: "ui-view-head" }, head));

  // Top tabs: RULES (authoring) + OBSERVATIONS (the learning inventory). The OBSERVE / ENFORCING posture is the
  // always-visible banner (app.js). The old Approvals / Verifications runtime tabs were removed — standing grants
  // and in-progress step-ups are transient runtime state, not something the operator authors here.
  content.appendChild(uiTabs([
    { id: "rules", label: bl({ en: "Rules", ja: "ルール" }) },
    { id: "observations", label: bl({ en: "Observations", ja: "観測" }) },
  ], _ewTop, (id) => { _ewTop = id; renderEastWestView(content); }));

  content.appendChild(section);
  if (_ewTop === "observations") ewObservations(section);
  else renderRuleList(section, "east_west", "outbound");
}

function renderEgressView(content) {
  content.innerHTML = "";
  const section = el("div", {});
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Internet Access", ja: "インターネットアクセス" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        // ★ WRITTEN FOR THE PERSON WHO HAS TO USE IT (2026-08-17, read as a customer administrator). It said
        // "north-south access", "there is no observe mode here" and "source → destination : service" — three
        // pieces of our own vocabulary in two sentences, on the screen a customer reaches for first.
        en: "Manage access and inspection rules for internet destinations. Actual inspection also depends on Inspection Settings, device configuration and other exclusions.",
        ja: "インターネット上の宛先へのアクセスと傍受のルールを管理します。実際に傍受するかどうかは、「傍受の設定」「端末の設定」やほかの除外にも左右されます。",
      }) }),
    ]),
    rulesMayChange() ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add rule", ja: "+ ルールを追加" }),
      onClick: () => openRuleEditor("egress", "", (expect) => renderRuleList(section, "egress", "", expect)) }) : null,
  ]));
  content.appendChild(section);
  renderRuleList(section, "egress", "");
}

// ---- shared list rendering -------------------------------------------------

// loadList fetches an admin endpoint that returns a bare JSON array (the asset/rule catalogs).
async function loadList(path) {
  const r = await apiFetch("GET", path);
  if (!r.ok) throw new Error("HTTP " + r.status + (typeof r.body === "string" && r.body ? " " + r.body : ""));
  if (!Array.isArray(r.body)) throw new Error("Invalid catalog response");
  return r.body;
}

// catalogIndex loads the asset catalog once and returns lookups for display + editor pickers.
async function catalogIndex() {
  const [endpoints, groups, services] = await Promise.all([
    loadList("/admin/assets/endpoints"),
    loadList("/admin/assets/groups"),
    loadList("/admin/assets/services"),
  ]);
  const aliasByID = {};
  endpoints.forEach((e) => (aliasByID[e.id] = e.alias));
  // A built-in group's alias is its catalog key ("openai"); a rule shows the name the picker shows ("ChatGPT").
  groups.forEach((g) => (aliasByID[g.id] = g.built_in ? ruleCatalogGroupLabel(g.alias) : g.alias));
  services.forEach((s) => (aliasByID[s.id] = s.alias));
  return { endpoints, groups, services, aliasByID };
}

// ★★ THE INTERNET ACCESS LIST IS THE EDGE'S, AND A SAVE GOES TO THE CONTROL PLANE (2026-11-04, found by
// configuring a new organization from a browser). The list is the Edge's effective view — authored rules plus the
// defaults and bypasses only an Edge holds — so it cannot simply be read from the control plane. Read straight
// after a save, it came back without the rule just saved, and a reload a moment later showed it. So a save
// waits, briefly, until the Edge's list shows what was saved, and says so if it has not arrived.
//
// ★ THE WHOLE RULE, NOT A FEW FIELDS (2026-11-05). The first version compared the name, the
// priority and the subjects, so changing a rule's action — allow to deny, inspect to bypass, its DLP — ended the
// wait on the Edge's OLD copy and re-showed it with no warning. Both sides are the same rule object
// (policyrule.Rule: the control plane's answer to the save, and the Edge's authored entry), serialized by the same
// code, so they are compared whole and only key order is set aside.
//
// ★ AND NOTHING EMPTY IS TREATED AS ABSENT (the same day). The first whole comparison also
// dropped empty objects, so a rule's empty DLP block ({identifiers: null, on_match: ""}) and no DLP block read as
// the same rule. They are not: without its own block the rule takes the organization's DLP, which can block. The
// editor removes an empty block on save, so that change ended the wait on the old copy.
function egressRuleCanonical(v) {
  if (Array.isArray(v)) return v.map(egressRuleCanonical);
  if (v && typeof v === "object") {
    const out = {};
    Object.keys(v).sort().forEach((k) => { if (v[k] !== undefined) out[k] = egressRuleCanonical(v[k]); });
    return out;
  }
  return v;
}
function egressListShows(entries, expect) {
  if (!expect || !expect.id) return true;
  const hit = entries.find((e) => e && e.kind === "authored" && e.rule && e.rule.id === expect.id);
  if (expect.gone) return !hit;
  if (!hit || !expect.saved) return !!hit;
  // The save answers the stored rule plus an optional warning (rules_admin.go); the warning is not the rule.
  const want = Object.assign({}, expect.saved);
  delete want.warning;
  return JSON.stringify(egressRuleCanonical(hit.rule)) === JSON.stringify(egressRuleCanonical(want));
}
const EGRESS_SAVE_WAIT_TRIES = 10, EGRESS_SAVE_WAIT_MS = 1000;

async function renderRuleList(section, plane, direction, expect) {
  uiState(section, "loading");
  const current = freshRender(section);

  let idx;
  try { idx = await catalogIndex(); }
  catch (e) { if (!current()) return; uiState(section, "error", String(e.message || e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderRuleList(section, plane, direction) }); return; }

  // EGRESS: render the unified effective-egress list — authored rules + built-in default + the bypass scattered
  // across the inspection posture (known-bypass floor, legacy Optimize) + approved cert-pin bypass — all in one
  // place, since an operator expects the Internet Access view to reflect every egress decision, not just authored
  // rules.
  if (plane === "egress") {
    let resp, waited = 0;
    try {
      for (;;) {
        resp = await apiFetch("GET", "/admin/egress-effective-rules");
        if (!expect || !resp || !resp.ok || !resp.body || !Array.isArray(resp.body.rules) ||
          egressListShows(resp.body.rules, expect) || waited >= EGRESS_SAVE_WAIT_TRIES) break;
        waited++;
        await new Promise((resolve) => setTimeout(resolve, EGRESS_SAVE_WAIT_MS));
        if (!current()) return;
      }
    }
    catch (e) { if (!current()) return; uiState(section, "error", String(e.message || e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderRuleList(section, plane, direction) }); return; }
    if (expect && resp && resp.ok && resp.body && Array.isArray(resp.body.rules) && !egressListShows(resp.body.rules, expect)) {
      uiToast(bl({ en: "Saved. This list has not caught up yet; reload in a moment.", ja: "保存しました。この一覧にはまだ反映されていません。少し待ってから再読み込みしてください。" }), "info");
    }
    if (!resp || !resp.ok || !resp.body || !Array.isArray(resp.body.rules)) {
      if (!current()) return;
      uiState(section, "error", bl({ en: "Could not load internet-access rules.", ja: "インターネットアクセスのルールを読み込めませんでした。" }), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderRuleList(section, plane, direction) });
      return;
    }
    const entries = resp.body.rules;
    if (ruleNamesIdentities(entries.filter((e) => e && e.kind === "authored").map((e) => e.rule))) [idx.people, idx.idps] = await Promise.all([rulePeopleDirectory(), ruleIdpNames()]);
    const builtinDefaults = entries.filter((e) => e.kind === "builtin_default").map((e) => ({ policy_id: e.policy_id, decision: e.access, status: e.status }));
    if (!current()) return;
    section.innerHTML = "";
    if (!entries.length) { section.appendChild(emptyBox(bl({ en: "No rules yet. Add one with “+ Add rule”.", ja: "ルールはまだありません。「+ ルールを追加」から作成してください。" }))); return; }
    // Collapse the many per-host cert-pin bypass rules into a single summary row (Details opens the full list).
    // Cert-pin bypasses arrive as ordinary authored egress rules whose id starts with "certpin-rule-"; every
    // other authored rule (e.g. a development bypass rule) keeps its own row + Edit/Disable/Delete.
    const rows = [];
    const certPins = [];
    entries.forEach((entry) => {
      if (entry.kind === "authored" && entry.rule) {
        if (isCertPinSummaryRule(entry.rule) && !entry.destination_unresolved && !entry.service_unresolved && !entry.inspection_source_warning && !entry.dlp_policy_warning) { certPins.push(entry.rule); return; }
        rows.push(authoredRow(Object.assign({}, entry.rule, { destination_unresolved: entry.destination_unresolved, service_unresolved: entry.service_unresolved, inspection_source_warning: entry.inspection_source_warning, dlp_policy_warning: entry.dlp_policy_warning }), idx, section, plane, direction));
        return;
      }
      if (entry.kind === "builtin_default") { rows.push(builtinRow({ policy_id: entry.policy_id, name: entry.name, priority: entry.priority, decision: entry.access, status: entry.status, service_text: entry.service_text, inspection: entry.inspection }, section, plane, direction, builtinDefaults)); return; }
      rows.push(derivedRow(entry, section, plane, direction));
    });
    if (certPins.length) rows.push(certPinSummaryRow(certPins, idx, section, plane, direction));
    section.appendChild(ruleTable(rows, plane));
    ruleOpenAsked(plane, entries.filter((e) => e && e.kind === "authored" && e.rule).map((e) => e.rule), section, direction);
    return;
  }

  // INTERNAL ACCESS: authored rules only (no built-in default / bypass surfaces on the lateral plane).
  let rules;
  try { rules = await loadList("/admin/rules?plane=" + encodeURIComponent(plane)); }
  catch (e) { if (!current()) return; uiState(section, "error", String(e.message || e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderRuleList(section, plane, direction) }); return; }
  rules = rules.filter((r) => (r.direction || "outbound") === direction);
  if (ruleNamesIdentities(rules)) [idx.people, idx.idps] = await Promise.all([rulePeopleDirectory(), ruleIdpNames()]);

  if (!current()) return;
  section.innerHTML = "";

  if (!rules.length) { section.appendChild(emptyBox(bl({ en: "No rules yet. Add one with “+ Add rule”.", ja: "ルールはまだありません。「+ ルールを追加」から作成してください。" }))); return; }
  section.appendChild(ruleTable(rules.map((r) => authoredRow(r, idx, section, plane, direction)), plane));
  ruleOpenAsked(plane, rules, section, direction);
}

// _ruleToOpen is the rule another screen asked this one to open: Policy decision check names the rule each decision
// came from, and its link opens the rule's editor here once the list is read (this visit only), for a reader who
// may change rules; anyone else is shown the list.
let _ruleToOpen = null;
function rulesOpen(plane, id) {
  _ruleToOpen = { plane: plane === "east_west" ? "east_west" : "egress", id: String(id || "") };
  if (_ruleToOpen.plane === "east_west") _ewTop = "rules";
  if (typeof renderGroup === "function") renderGroup(_ruleToOpen.plane === "east_west" ? "eastwest-rules" : "egress-rules");
}
// Rules are changed under admin.policy.write; a reviewed certificate-pinning exception has a permission of its own.
function rulesMayChange(needed = "admin.policy.write") {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  if (Array.isArray(permissions) && (permissions.includes(needed) || permissions.includes("*"))) return true;
  return typeof signedInAsOperator === "function" && signedInAsOperator() && typeof operateTenant !== "undefined" && !!operateTenant;
}
function ruleOpenAsked(plane, rules, section, direction) {
  const asked = _ruleToOpen;
  if (!asked || asked.plane !== plane) return;
  _ruleToOpen = null;
  const rule = asked.id ? rules.find((r) => r && r.id === asked.id) : null;
  if (rule && rulesMayChange()) openRuleEditor(plane, direction, (expect) => renderRuleList(section, plane, direction, expect), rule);
}

// ★ "Contents" is an Internet Access column only (0.5.2, found writing the Connector Access help page, F35): a
// Connector Access rule's inspection setting is read by nothing (policyrule.EgressInspectionHosts takes egress rules
// only), and the column and the editor's field said "Inspected" about connections nobody inspects.
function ruleTable(rows, plane) {
  const egress = plane !== "east_west";
  return el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Rule", ja: "ルール" }),
      bl({ en: "Flow", ja: "通信" }),
      bl({ en: "Access", ja: "アクセス" }),
      ...(egress ? [bl({ en: "Contents", ja: "傍受" })] : []),
      bl({ en: "Status", ja: "状態" }),
      bl({ en: "Actions", ja: "操作" }),
      // ★ The short headings wrapped mid-word — the Japanese for "Access" broke across two lines — because the
      // flow column takes whatever width it likes. A heading a reader has to reassemble is a heading that
      // costs a glance.
    ].map((x) => el("th", { text: x, style: "white-space:nowrap" })))),
    el("tbody", {}, rows),
  ]);
}

// ---- badges / vocabulary ---------------------------------------------------

const ACCESS_LABEL = {
  allow: { en: "Allow", ja: "許可" },
  authenticate: { en: "Verify", ja: "本人確認" },
  deny: { en: "Deny", ja: "拒否" },
};

function accessBadge(access) {
  const kind = access === "deny" ? "danger" : access === "authenticate" ? "warn" : "ok";
  return uiBadge(bl(ACCESS_LABEL[access] || { en: access, ja: access }), kind);
}

function inspectionBadge(inspection) {
  return inspection === "bypass"
    ? uiBadge(bl({ en: "Not inspected", ja: "傍受しない" }), "warn")
    : uiBadge(bl({ en: "Inspected", ja: "傍受する" }), "off");
}

function statusBadge(active) {
  return uiBadge(active ? bl({ en: "Active", ja: "有効" }) : bl({ en: "Disabled", ja: "無効" }), active ? "ok" : "off");
}

// ★★ "ACTIVE" AND ENFORCING NOTHING (2026-08-17, measured as a customer administrator). An egress rule whose
// destination resolves to no endpoint compiles to a match-nothing sentinel — deliberately, so it stays visible
// rather than vanishing — and the compiler logs "a DENY here is NOT enforcing". Only the container log said
// so: this list showed the rule as Active / Deny against the hostname it names, while asking the policy checker
// about that exact hostname answered ALLOW. An administrator would believe the site was blocked.
//
// The route now answers the compiler's own question per rule, and the status column says both halves.
function statusCellFor(rule, active) {
  const cell = el("td", {}, statusBadge(active));
  if (rule && rule.destination_unresolved) {
    cell.appendChild(document.createTextNode(" "));
    cell.appendChild(uiBadge(bl({ en: "matches nothing", ja: "どの通信にも一致しない" }), "danger"));
    cell.appendChild(el("div", { class: "ui-view-desc", text: bl({
      en: "This destination is not in the endpoint catalog, so the rule enforces nothing.",
      ja: "この宛先は「グループとサービス」に登録されていないため、このルールはどの通信にも適用されていません。" }) }));
  }
  if (rule && rule.service_unresolved) {
    cell.appendChild(uiBadge(bl({en:"service unavailable",ja:"サービスが見つからない"}), "danger"));
    cell.appendChild(el("div", {class:"ui-view-desc", text:bl({en:(rule.action||{}).access==="allow"?"This service is unavailable or invalid, so the rule matches no traffic.":"This service is unavailable or invalid, so the rule applies on every port.",ja:(rule.action||{}).access==="allow"?"サービスが存在しないか、定義が正しくありません。このルールは、どの通信にも一致しません。":"サービスが存在しないか、定義が正しくありません。このルールは、すべてのポートに適用されます。"})}));
  }
  if (rule && rule.dlp_policy_warning === "missing") {
    cell.appendChild(uiBadge(bl({en:"DLP policy missing", ja:"DLP ポリシーが見つからない"}), "danger"));
    const id = rule.action.dlp.policy_id;
    cell.appendChild(el("div", {class:"ui-view-desc", text:bl({
      en:`Uploads subject to this rule’s DLP inspection are blocked. Edit the rule to replace policy ${id}.`,
      ja:`このルールの DLP 検査の対象になるアップロードは拒否されます。ルールを編集し、ポリシー ${id} の代わりに使うポリシーを選んでください。`
    })}));
  } else if (rule && rule.dlp_policy_warning === "unverified") {
    cell.appendChild(uiBadge(bl({en:"Could not verify DLP policy", ja:"DLP ポリシーを読み込めない"}), "warn"));
  }
  return cell;
}

// names says a rule's sources or destinations in the reader's words. A person (iduser:<subject>) is named as the
// Source picker names them: by the People directory's name when it lists them, with the source the rule records for
// them in parentheses — the IdP connection's name where the source is one. A subject a rule names without a source
// (written before sources were recorded) says so. An IdP group is followed by the sources whose people the directory
// lists in it, so a group that two IdPs fill says both (0.5.2).
function names(ids, idx, people) {
  return (ids || []).map((id) => {
    if (id === SUBJECT_ANY) return bl({ en: "Any", ja: "すべて" });
    if (typeof id === "string" && id.indexOf(IDGROUP_PREFIX) === 0) return ruleGroupLabel(id.slice(IDGROUP_PREFIX.length), idx && idx.people, idx && idx.idps);
    if (typeof id === "string" && id.indexOf(IDUSER_PREFIX) === 0) return rulePersonNames(id.slice(IDUSER_PREFIX.length), people, idx && idx.people, idx && idx.idps);
    if (typeof id === "string" && id.indexOf(AGENT_PREFIX) === 0) return "🤖 " + id.slice(AGENT_PREFIX.length); // agent / service account
    return idx.aliasByID[id] || id;
  }).join(", ");
}

// rulePersonNames names the people a rule's iduser:<subject> entry stands for: each person the rule's people list
// records for that subject, by name with their source.
function rulePersonNames(subject, people, directory, idps) {
  const named = (Array.isArray(people) ? people : []).filter((p) => p && typeof p.subject === "string" && p.subject.trim() === subject && typeof p.source === "string" && p.source.trim());
  if (!named.length) return subject + bl({ en: " (source not recorded)", ja: "（取り込み元の記録なし）" });
  return named.map((p) => {
    const source = p.source.trim();
    return rulePersonLabel((directory && directory.get(source + "\u0000" + subject)) || subject, source, idps);
  }).join(", ");
}

// ruleSourceName is a source in the reader's words: the IdP connection's name where the source is one ("Added by
// hand" for a person added on the People screen), else the source as the People screen shows it.
function ruleSourceName(source, idps) {
  if (source === "manual") return bl({ en: "Added by hand", ja: "手動で追加" });
  return (idps && idps.get(source)) || source;
}

// rulePersonLabel is a person named with their source: the name, then the source in parentheses.
function rulePersonLabel(name, source, idps) {
  const from = ruleSourceName(source, idps);
  return name + bl({ en: " (" + from + ")", ja: "（" + from + "）" });
}

// ruleGroupLabel is an IdP group named with the sources whose people the directory lists in it; the name alone where
// the directory lists nobody in it or cannot be read.
function ruleGroupLabel(group, directory, idps) {
  const sources = directory && directory.groups instanceof Map ? directory.groups.get(group) : null;
  if (!sources || !sources.size) return group;
  const from = [...sources].sort().map((s) => ruleSourceName(s, idps)).join(bl({ en: ", ", ja: "、" }));
  return group + bl({ en: " (" + from + ")", ja: "（" + from + "）" });
}

// ruleIdpNames reads the IdP connections' names, keyed by their id (a directory source is the id of the connection
// that imported the person). Best effort: names that cannot be read leave the source as it is.
async function ruleIdpNames() {
  const out = new Map();
  try {
    const r = await apiFetch("GET", "/admin/idp-connections", null, "control");
    const conns = r && r.ok && r.body && Array.isArray(r.body.connections) ? r.body.connections : [];
    conns.forEach((c) => {
      const id = c && typeof c.idp_id === "string" ? c.idp_id.trim() : "";
      const name = c && typeof c.display_name === "string" && c.display_name.trim() ? c.display_name.trim() : id;
      if (id) out.set(id, name);
    });
  } catch (e) { /* sources stay as they are */ }
  return out;
}

// rulePeopleDirectory reads the People directory's names, keyed by source and subject, and in groups, the sources
// that list people in each IdP group (as the Source picker builds groups: a person's department, people taken off
// the list left out). Best effort: a directory that cannot be read leaves people named by their subject, and
// complete says whether all of it was read.
async function rulePeopleDirectory() {
  const out = new Map();
  out.groups = new Map();
  out.complete = false;
  try {
    const dr = await readPeopleDirectory();
    out.complete = !!(dr && dr.ok);
    const items = dr && dr.ok && dr.body ? (dr.body.identities || dr.body.items || (Array.isArray(dr.body) ? dr.body : [])) : [];
    (Array.isArray(items) ? items : []).forEach((i) => {
      if (!i) return;
      const subject = typeof i.subject === "string" ? i.subject.trim() : "", source = typeof i.source === "string" ? i.source.trim() : "";
      const name = [i.display_name, i.email].find((v) => typeof v === "string" && v.trim());
      if (subject && source && name) out.set(source + "\u0000" + subject, name.trim());
      const group = typeof i.department === "string" ? i.department.trim() : "";
      if (group && subject && source && i.status !== "deleted") (out.groups.get(group) || out.groups.set(group, new Set()).get(group)).add(source);
    });
  } catch (e) { /* people stay named by their subject */ }
  return out;
}

// ruleNamesIdentities reports whether any of the rules names a person or an IdP group, so the People directory and
// the IdP connections are read only then.
function ruleNamesIdentities(rules) {
  return (rules || []).some((r) => r && (r.source || []).some((s) => typeof s === "string" && (s.indexOf(IDUSER_PREFIX) === 0 || s.indexOf(IDGROUP_PREFIX) === 0)));
}

// ruleAllowsAgentless reports whether a rule's "who" is an IdP identity group AND it grants (allow/authenticate)
// — i.e. it lets an unmanaged browser reach the destination after an IdP login (clientless). A deny rule, or a
// device-source rule, does not. (The backend still refuses agentless reach to a high-sensitivity destination
// regardless — a hard invariant — so the chip means "eligible", not "unconditionally reachable".)
function ruleAllowsAgentless(r) {
  const access = (r.action && r.action.access) || "";
  if (access === "deny") return false;
  return (r.source || []).some((s) => typeof s === "string" && s.indexOf(IDGROUP_PREFIX) === 0);
}

function browserChip() {
  return el("span", { class: "rule-browser-chip", title: bl({
    en: "An unmanaged browser can reach this after an IdP login (published, non-high-sensitivity apps only).",
    ja: "管理していないブラウザーからも、IdP でサインインすれば接続できます（公開したアプリのうち、重要度が「高」でないものだけ）。",
  }), text: "🌐 " + bl({ en: "browser", ja: "ブラウザー" }) });
}

function ruleExpr(r, idx) {
  const svc = bl({ en: " : ", ja: "：" }) + (r.service_id ? (idx.aliasByID[r.service_id] || r.service_id) : bl({ en: "Any", ja: "すべて" }));
  return names(r.source, idx, r.people) + " → " + names(r.destination, idx) + svc;
}

function httpErr(resp) {
  return (resp.body && (resp.body.error || resp.body.message)) || ("HTTP " + resp.status + (typeof resp.body === "string" && resp.body ? ": " + resp.body : ""));
}

// ---- rows ------------------------------------------------------------------

// authoredRow renders an operator-authored rule. The human-readable name is primary; the stable rule id +
// priority are shown only as a small <code> (they used to be the heading). Edit re-opens the rule in the editor
// (keeping its id); Toggle keeps a rule but makes it inert; Delete removes it.
// ruleRiskGateLabel says, in the list, at what risk a rule applies; nothing for a rule without a risk gate.
function ruleRiskGateLabel(level) {
  switch (String(level || "").trim()) {
    case "medium": return bl({ en: "Only at Medium risk or higher", ja: "リスクが中以上のときだけ" });
    case "high": return bl({ en: "Only at High risk or higher", ja: "リスクが高以上のときだけ" });
    case "critical": return bl({ en: "Only at Critical risk", ja: "リスクが重大なときだけ" });
    default: return "";
  }
}

function authoredRow(r, idx, section, plane, direction) {
  const active = r.status !== "disabled";

  const accessCell = el("td", {}, [accessBadge(r.action.access)]);
  if (r.action.require_workload_attestation) {
    accessCell.appendChild(document.createTextNode(" "));
    accessCell.appendChild(uiBadge(bl({ en: "Workload-attested", ja: "ワークロード認証" }), "off"));
  }
  // ★ THE RISK GATE IS PART OF WHAT A RULE DOES (2026-12-12, asked for while reading the Internet Access help):
  // a rule that applies only at High risk and one that applies to everyone read the same in the list until now.
  const gate = ruleRiskGateLabel(r.risk_at_least);
  if (gate) {
    accessCell.appendChild(document.createTextNode(" "));
    accessCell.appendChild(uiBadge(gate, "warn"));
  }
  // Warn-stage (learning-lifecycle dry-run): the rule ALLOWS + notifies instead of biting yet.
  if (r.stage === "warn") {
    accessCell.appendChild(document.createTextNode(" "));
    accessCell.appendChild(uiBadge(bl({ en: "Warn (dry-run)", ja: "警告のみ" }), "warn"));
  }

  const edit = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }),
    onClick: () => openRuleEditor(plane, direction, (expect) => renderRuleList(section, plane, direction, expect), r) });

  let pending = false;
  const run = async operation => {
    if (pending || section.isConnected === false) return;
    pending = true;
    const controls = [edit,toggle,del]; controls.forEach(e => e.disabled = true);
    try {
      if (await ruleEditorTenant() !== r.tenant_id) throw new Error(ruleUnknownOutcome());
      if (section.isConnected === false) return;
      const done = await operation();
      if (done) await renderRuleList(section,plane,direction,done === true ? undefined : done);
    } catch(e) { uiToast((e.message || String(e))+" "+ruleUnknownOutcome(),"err"); }
    finally { pending = false; controls.forEach(e => e.disabled = false); }
  };
  const toggle = el("button", { class:"ui-btn ui-btn-sm", text:active ? bl({en:"Disable",ja:"無効化"}) : bl({en:"Enable",ja:"有効化"}), onClick:()=>run(async()=>{
    const body = Object.assign({},r,{status:active ? "disabled" : "active"});
    const resp = await apiFetch("POST","/admin/rules",body);
    const saved = validateRuleSave(resp,body,r.tenant_id);
    uiToast(bl({en:"Rule status saved.",ja:"ルールの状態を保存しました。"}),"ok");
    return {id:saved.id,saved};
  })});
  const del = el("button", {class:"ui-btn ui-btn-sm ui-btn-danger",text:bl({en:"Delete",ja:"削除"}),onClick:()=>run(async()=>{
    if (!await uiConfirm({title:bl({en:"Delete this rule?",ja:"このルールを削除しますか？"}),body:r.name || r.id,confirmLabel:bl({en:"Delete",ja:"削除"}),danger:true})) return false;
    if (section.isConnected === false || await ruleEditorTenant() !== r.tenant_id) throw new Error(ruleUnknownOutcome());
    const resp = await apiFetch("DELETE","/admin/rules/"+encodeURIComponent(r.id));
    if (!resp?.ok) throw new Error(httpErr(resp));
    if (resp.status!==200 || resp.body?.status!=="deleted" || resp.body?.id!==r.id) throw new Error(ruleUnknownOutcome());
    uiToast(bl({en:"Rule deleted.",ja:"ルールを削除しました。"}),"ok");return {id:r.id,gone:true};
  })});

  return el("tr", {}, [
    el("td", {}, [
      el("strong", { text: ruleDisplayName(r.name) || bl({ en: "(unnamed rule)", ja: "（名前のないルール）" }) }),
      // The priority in the editor's word; the rule's id is plumbing the administrator never types or reads.
      el("div", { class: "ui-view-desc", text: bl({ en: "Priority ", ja: "優先度 " }) + r.priority }),
    ]),
    // The browser door is opened by Connector Access rules only.
    el("td", {}, plane === "east_west" && ruleAllowsAgentless(r)
      ? [el("span", { class: "rule-expr", text: ruleExpr(r, idx) }), document.createTextNode(" "), browserChip()]
      : [el("span", { class: "rule-expr", text: ruleExpr(r, idx) })]),
    accessCell,
    ...(plane === "east_west" ? [] : [el("td", {}, [inspectionBadge(r.action.inspection), r.action.saas_tenant_restriction ? el("div", { class: "ui-view-desc", text: bl({ en: "Company accounts only", ja: "会社のアカウントだけ" }) }) : null, r.inspection_source_warning ? el("div", {class:"ui-view-desc", text:inspectionSourceWarningText(r.inspection_source_warning)}) : null])]),
    statusCellFor(r, active),
    // A role that may only read the rules (Auditor) is refused all three by the server, so it is not offered them.
    el("td", { class: "ui-row-actions" }, rulesMayChange() ? [edit, document.createTextNode(" "), toggle, document.createTextNode(" "), del] : []),
  ]);
}

function inspectionSourceWarningText(reason) {
  if (reason === "identity_context_unavailable") return bl({en:"Only device sources can select TLS inspection. Person, identity-group and agent sources cannot decide it here; access rules still apply.",ja:"TLS を傍受するかどうかは、送信元が端末のときだけ決められます。送信元がユーザー・IdP グループ・エージェントのときも、アクセスの条件は適用されます。"});
  if (reason === "no_resolved_device") return bl({en:"No source device resolves for inspection. Check the selected device or group.",ja:"傍受の対象になる送信元の端末が見つかりません。選んだ端末やグループを確かめてください。"});
  return bl({en:"Check the inspection source before relying on this rule.",ja:"このルールを使う前に、傍受の対象になる送信元を確かめてください。"});
}

// hasImplJargon flags a backend-supplied name that leaks internal codenames / implementation language (a programme codename,
// "decrypt-all", "LOWEST precedence", etc.) so it is never shown verbatim as a user-facing heading.
function hasImplJargon(name) {
  if (!name) return true; // no human name → fall back to the plain heading
  return /\bTrack\s+[A-Z]\b/.test(name) || /decrypt-all|lowest precedence|default fallback|catch-all/i.test(name);
}

// builtinHeading returns a plain, user-facing heading for a built-in default rule. The catch-all internet
// default (and any built-in whose name carries implementation jargon) gets a fixed friendly label instead of
// the raw backend name; the raw id stays as the small <code> handle below.
function builtinHeading(p) {
  if (hasImplJargon(p.name)) return bl({ en: "Default: all internet access", ja: "既定：インターネットへのすべてのアクセス" });
  return ruleDisplayName(p.name);
}

// builtinRow renders a built-in policy (shipped via -policy / the bundle) as a rule row in the Internet Access
// view, so the default that decides every flow is visible and toggleable — not hidden behind "All policies".
// No Delete (its source of truth is the config) and no inline edit. The catch-all default allow is the
// precedence floor; disabling the last active allow makes egress default-deny, so it confirms with a lockout
// warning. Toggling goes through POST /admin/policies/{id}/status (durable override).
function builtinRow(p, section, plane, direction, builtIns) {
  const active = p.status !== "disabled";
  const access = p.decision === "deny" ? "deny" : p.decision === "authenticate" ? "authenticate" : "allow";

  const toggle = el("button", { class: "ui-btn ui-btn-sm", text: active ? bl({ en: "Disable", ja: "無効化" }) : bl({ en: "Enable", ja: "有効化" }),
    onClick: async () => {
      // Lockout guard: disabling the last active allow default leaves egress with no fallback allow → default-deny
      // for every flow no authored rule covers. Confirm before doing it.
      if (active && p.decision === "allow") {
        const otherAllow = builtIns.some((q) => q.policy_id !== p.policy_id && q.decision === "allow" && q.status !== "disabled");
        if (!otherAllow) {
          const ok = await uiConfirm({
            title: bl({ en: "Disable the default internet allow?", ja: "インターネットへのアクセスを許可する既定のルールを、無効にしますか？" }),
            body: bl({ en: "This is the catch-all every flow falls through to. With it off, any destination not matched by a specific Allow rule is denied (default-deny). You can re-enable it here at any time.", ja: "どのルールにも一致しない通信は、最後にこのルールで許可されます。無効にすると、許可のルールに一致しない宛先はすべて拒否されます。ここでいつでも有効に戻せます。" }),
            confirmLabel: bl({ en: "Disable", ja: "無効化" }), danger: true,
          });
          if (!ok) return;
        }
      }
      toggle.disabled = true;
      const resp = await apiFetch("POST", "/admin/policies/" + encodeURIComponent(p.policy_id) + "/status", { status: active ? "disabled" : "active" });
      if (!resp.ok) { toggle.disabled = false; uiToast(httpErr(resp), "err"); return; }
      uiToast(bl({ en: "Default updated.", ja: "既定のルールを更新しました。" }), "ok");
      renderRuleList(section, plane, direction);
    } });

  const idDesc = el("div", { class: "ui-view-desc" }, [uiBadge(bl({ en: "Built-in (default)", ja: "組み込み（既定）" }), "off")]);
  // ★ NOT THE RAW ID (2026-08-17, read as a customer). This printed "#1000000 · pol_northwind_baseline" on the
  // screen a customer reaches for first. The number is the precedence, which does matter — a customer needs to
  // know this rule is the last one consulted — and the internal identifier is ours, not theirs. It stays
  // available where identifiers belong: the title attribute, for anyone who is debugging.
  // ★ ITS PRIORITY, NOT "CONSULTED LAST" (0.5.2 walk, 2026-12-11). A built-in row is not always the last: the
  // installer's HTTPS allow has priority 100, and a rule of the organization's own at 101 or more is consulted after
  // it. The list is in the order rules are consulted, so the row says its number like every other row.
  if (Number.isFinite(Number(p.priority))) {
    idDesc.appendChild(document.createTextNode(" "));
    idDesc.appendChild(el("span", { class: "ui-view-desc", title: p.policy_id || "",
      text: bl({ en: "Priority ", ja: "優先度 " }) + Number(p.priority).toLocaleString("en-US") }));
  }

  return el("tr", {}, [
    el("td", {}, [
      el("strong", { text: builtinHeading(p) }),
      idDesc,
      el("div", { class: "ui-view-desc", text: bl({ en: "The baseline used when no rule above matches.", ja: "上のどのルールにも一致しないときに使われます。" })
        + (rulesMayChange() ? bl({ en: " You can turn it on or off here.", ja: "ここで有効・無効を切り替えられます。" }) : "") }),
    ]),
    el("td", {}, el("span", { class: "rule-expr", text: bl({ en: "Any → Any : ", ja: "すべて → すべて：" }) + (p.service_text ? ruleAnyText(p.service_text) : bl({ en: "Any", ja: "すべて" })) })),
    el("td", {}, accessBadge(access)),
    el("td", {}, inspectionBadge(p.inspection === "inspect" ? "inspect" : "bypass")),
    el("td", {}, statusBadge(active)),
    el("td", { class: "ui-row-actions" }, rulesMayChange() ? toggle : []),
  ]);
}

// derivedRow renders a bypass that lives on another surface — the known-bypass OS/cert floor, a legacy SaaS
// Optimize selection, or an approved cert-pin bypass — as a read-only Internet Access row so the view reflects
// EVERY egress decision in one place. The host/name is primary; the kind is a small badge. known_bypass entries
// toggle the whole OS/cert floor (all-or-nothing); cert-pin entries can be revoked (re-intercept the host);
// the rest are info-only (managed in their own view).
function derivedRow(entry, section, plane, direction) {
  const active = entry.status === "active";
  const kindLabel = {
    known_bypass: { en: "Not inspected (system)", ja: "傍受しない（システム）" },
    optimize_bypass: { en: "Optimize bypass (legacy)", ja: "傍受しない（以前の設定）" },
    cert_pin_bypass: { en: "Cert-pin bypass", ja: "傍受しない（証明書ピンニング）" },
  }[entry.kind];
  const kindText = kindLabel ? bl(kindLabel) : entry.kind;
  const title = entry.name || (entry.kind === "known_bypass"
    ? bl({ en: "Operating-system and certificate traffic", ja: "OS と証明書確認の通信" })
    : kindText);

  const nameChildren = [
    el("strong", { text: title }),
    el("div", { class: "ui-view-desc" }, uiBadge(kindText, "off")),
  ];
  // ★ THE WORDING IS THE SCREEN'S (2026-08-17, read as a customer). The API's detail is English prose, and it
  // rendered untranslated in a Japanese console — the same defect the setup checklist had. The API text stays
  // as the fallback for a kind this screen does not know, so a row is never left blank.
  const KIND_DETAIL = {
    known_bypass: { en: "These hosts check their own certificate, so inspecting them stops the operating system working. On or off as one set.",
                    ja: "これらの通信は自分で証明書を確かめるため、傍受すると OS が正しく動かなくなります。この除外は、まとめて有効・無効を切り替えます。" },
    optimize_bypass: { en: "Left over from an older setting. It still lets this traffic through uninspected.",
                       ja: "以前の設定の名残です。この通信は、いまも傍受せずに通しています。" },
    cert_pin_bypass: { en: "An application that refuses inspection, allowed through after being reviewed.",
                       ja: "傍受を受け付けないと確かめて登録したサイトです。傍受せずに通しています。" },
  };
  const detailText = KIND_DETAIL[entry.kind] ? bl(KIND_DETAIL[entry.kind]) : entry.detail;
  if (detailText) {
    const d = detailText + (entry.patterns && entry.patterns.length ? "  ·  " + entry.patterns.slice(0, 6).join(", ") + (entry.patterns.length > 6 ? " …" : "") : "");
    nameChildren.push(el("div", { class: "ui-view-desc", text: d }));
  }

  let actions;
  if (entry.toggle_kind === "known_bypass_master") {
    const tog = el("button", { class: "ui-btn ui-btn-sm", text: active ? bl({ en: "Disable", ja: "無効化" }) : bl({ en: "Enable", ja: "有効化" }),
      title: bl({ en: "Toggles the whole known-bypass set (the entire OS/cert floor)", ja: "OS と証明書確認の通信をまとめて切り替えます" }),
      onClick: async () => {
        const ok = await uiConfirm({
          title: active ? bl({ en: "Disable the entire OS / cert bypass set?", ja: "OS と証明書確認の通信を傍受しない設定を、無効にしますか？" }) : bl({ en: "Enable the OS / cert bypass set?", ja: "OS と証明書確認の通信を傍受しない設定を、有効にしますか？" }),
          body: bl({ en: "These hosts pin their certificates (Apple push, OS updates, OCSP, …). Decrypting them breaks the OS. Change this only if you know what you're doing.", ja: "これらの通信は証明書を固定しています（Apple のプッシュ通知、OS の更新、OCSP など）。傍受すると OS が正しく動かなくなります。影響を理解したうえで変更してください。" }),
          confirmLabel: active ? bl({ en: "Disable", ja: "無効化" }) : bl({ en: "Enable", ja: "有効化" }), danger: active,
        });
        if (!ok) return;
        tog.disabled = true;
        const resp = await apiFetch("POST", "/admin/inspection-posture", { known_bypass_enabled: !active });
        if (!resp.ok) { tog.disabled = false; uiToast(httpErr(resp), "err"); return; }
        uiToast(bl({ en: "Updated.", ja: "更新しました。" }), "ok");
        renderRuleList(section, plane, direction);
      } });
    actions = rulesMayChange() ? tog : [];
  } else if (entry.toggle_kind === "cert_pin_revoke" && entry.candidate_id) {
    const rev = el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Revoke", ja: "また傍受する" }),
      title: bl({ en: "Inspect this site again", ja: "このサイトをまた傍受する" }),
      onClick: async () => {
        const ok = await uiConfirm({
          title: bl({ en: "Revoke this cert-pin bypass?", ja: "このサイトをまた傍受しますか？" }),
          body: bl({ en: "This site will be inspected again. If it is built to refuse inspection, the connection may fail until you allow it through once more.", ja: "このサイトの除外を外して、また傍受します。傍受を受け付けないサイトだった場合は、「傍受しないサイト」でもう一度登録するまで接続できなくなることがあります。" }),
          confirmLabel: bl({ en: "Revoke", ja: "また傍受する" }), danger: true,
        });
        if (!ok) return;
        rev.disabled = true;
        const resp = await apiFetch("POST", "/admin/policy-candidates/" + encodeURIComponent(entry.candidate_id) + "/review", { decision: "suppressed", review_reason_code: "revoked_via_egress_view" });
        if (!resp.ok) { rev.disabled = false; uiToast(httpErr(resp), "err"); return; }
        uiToast(bl({ en: "Revoked.", ja: "また傍受するようにしました。" }), "ok");
        renderRuleList(section, plane, direction);
      } });
    actions = rulesMayChange("admin.policy_candidates.review") ? rev : [];
  } else {
    actions = el("span", { class: "ui-view-desc", text: bl({ en: "Managed elsewhere", ja: "ほかの画面で管理しています" }) });
  }

  return el("tr", {}, [
    el("td", {}, nameChildren),
    // ★ NOT A WALL OF OUR IDENTIFIERS (2026-08-17, read as a customer). The system-bypass row printed fifteen
    // catalogue ids in a monospace blob — apple_push, apple_software_update, apple_notarization_gatekeeper …
    // — which is the internal name of each group, not anything a customer reads. The count is the fact; the
    // names of the groups are already spelled out in the description underneath.
    el("td", {}, el("span", { class: "rule-expr", text: ruleFlowText(entry) })),
    el("td", {}, accessBadge(entry.access)),
    el("td", {}, inspectionBadge(entry.inspection)),
    el("td", {}, statusBadge(active)),
    el("td", { class: "ui-row-actions" }, actions),
  ]);
}

// Only the original unrestricted allow/bypass shape fits the compact presentation.
// Edited rules must retain their ordinary row and editor instead of hiding intent.
function isCertPinSummaryRule(rule) {
  return !!rule && typeof rule.id === "string" && rule.id.startsWith("certpin-rule-") &&
    rule.plane === "egress" && rule.action?.access === "allow" && rule.action?.inspection === "bypass" &&
    Object.keys(rule.action).every(key => key === "access" || key === "inspection") &&
    Array.isArray(rule.source) && rule.source.length === 1 && rule.source[0] === "*" &&
    Array.isArray(rule.destination) && rule.destination.length === 1 &&
    !rule.service_id && !rule.risk_at_least && !rule.allowed_tool_ids?.length;
}

// certPinSummaryRow collapses the per-host cert-pin bypass rules (authored egress rules whose id starts with
// "certpin-rule-") into a single row. The per-host list + controls live in the Details modal so the Internet
// Access view isn't flooded with one row per site. Access/Inspection are fixed (Allow + Bypass).
function certPinSummaryRow(rules, idx, section, plane, direction) {
  const n = rules.length;
  const allActive = rules.every((r) => r.status !== "disabled");
  const someActive = rules.some((r) => r.status !== "disabled");
  const statusCell = allActive ? statusBadge(true) : someActive ? uiBadge(bl({ en: "Mixed", ja: "一部だけ有効" }), "warn") : statusBadge(false);

  const details = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Details", ja: "詳細" }),
    onClick: () => openCertPinDetails(rules.slice(), idx, section, plane, direction) });

  return el("tr", {}, [
    el("td", {}, [
      el("strong", { text: bl({ en: "Cert-pin bypass", ja: "証明書ピンニングのため傍受しないサイト" }) }),
      el("div", { class: "ui-view-desc" }, uiBadge(bl({ en: n + " sites", ja: "サイト" + n + "件" }), "off")),
    ]),
    el("td", {}, el("span", { class: "rule-expr", text: bl({ en: n + " saved bypass rules", ja: "傍受しないルール" + n + "件" }) })),
    el("td", {}, accessBadge("allow")),
    el("td", {}, inspectionBadge("bypass")),
    el("td", {}, statusCell),
    el("td", { class: "ui-row-actions" }, details),
  ]);
}

// openCertPinDetails shows the per-host cert-pin bypass list in a modal table (Host / Status / Action). Each is
// an authored egress rule, so Re-intercept removes it (DELETE /admin/rules/{id} — the host goes back to being
// TLS-inspected) and Enable/Disable toggles it (POST /admin/rules). A success updates the in-modal list and the
// rule list behind it. `rules` is a local working copy of the cert-pin authored rules.
function openCertPinDetails(rules, idx, section, plane, direction) {
  const listHost = el("div", {});

  function rebuild() {
    listHost.innerHTML = "";
    if (!rules.length) { listHost.appendChild(emptyBox(bl({ en: "No cert-pin bypasses remain.", ja: "証明書ピンニングのため傍受しないサイトは、もうありません。" }))); return; }
    const rows = rules.map((r) => {
      const active = r.status !== "disabled";
      const host = names(r.destination, idx) || r.name || r.id;

      const rev = el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Re-intercept", ja: "また傍受する" }),
        title: bl({ en: "Remove this bypass — the host is TLS-inspected again", ja: "この除外を削除して、このサイトをまた傍受します" }),
        onClick: async () => {
          const ok = await uiConfirm({
            title: bl({ en: "Re-intercept this host?", ja: "このサイトをまた傍受しますか？" }),
            body: bl({ en: "This puts the site back under TLS inspection (the cert-pin bypass is deleted). If it really pins its certificate, the connection may break until you re-approve it.", ja: "このサイトの除外を削除して、また傍受します。傍受を受け付けないサイトだった場合は、「傍受しないサイト」でもう一度登録するまで接続できなくなることがあります。" }),
            confirmLabel: bl({ en: "Re-intercept", ja: "また傍受する" }), danger: true,
          });
          if (!ok) return;
          rev.disabled = true;
          const resp = await apiFetch("DELETE", "/admin/rules/" + encodeURIComponent(r.id));
          if (!resp.ok) { rev.disabled = false; uiToast(httpErr(resp), "err"); return; }
          uiToast(bl({ en: "Re-intercepting.", ja: "また傍受するようにしました。" }), "ok");
          const i = rules.indexOf(r); if (i >= 0) rules.splice(i, 1);
          rebuild();
          renderRuleList(section, plane, direction);
        } });

      const tog = el("button", { class: "ui-btn ui-btn-sm", text: active ? bl({ en: "Disable", ja: "無効化" }) : bl({ en: "Enable", ja: "有効化" }),
        onClick: async () => {
          tog.disabled = true;
          const resp = await apiFetch("POST", "/admin/rules", Object.assign({}, r, { status: active ? "disabled" : "active" }));
          if (!resp.ok) { tog.disabled = false; uiToast(httpErr(resp), "err"); return; }
          uiToast(active ? bl({ en: "Disabled.", ja: "無効にしました。" }) : bl({ en: "Enabled.", ja: "有効にしました。" }), "ok");
          r.status = active ? "disabled" : "active";
          rebuild();
          renderRuleList(section, plane, direction);
        } });

      return el("tr", {}, [
        el("td", {}, el("strong", { text: host })),
        el("td", {}, statusBadge(active)),
        el("td", { class: "ui-row-actions" }, rulesMayChange() ? [tog, document.createTextNode(" "), rev] : []),
      ]);
    });
    listHost.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [bl({ en: "Host", ja: "ホスト" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Action", ja: "操作" })].map((x) => el("th", { text: x })))),
      el("tbody", {}, rows),
    ]));
  }

  rebuild();
  const m = uiModal({ title: bl({ en: "Cert-pin bypass — " + rules.length + " sites", ja: "証明書ピンニングのため傍受しないサイト（" + rules.length + "件）" }), body: [listHost],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })] });
}

// Keep the authored reference present even before the asynchronous list arrives.
// A missing/deleted policy or a failed list fetch must not silently mean "None".
// The built-in destinations whose accounts a rule can restrict to the organization's own, as
// tenantrestriction.ProviderForDestination has them. confirms: DSSE Edge can tell that an upload went to the company
// account (goesToCompanyAccount), so "only record" can be offered.
const RULE_RESTRICTABLE = {
  "bi-grp-anthropic": { provider: "anthropic_claude", name: "Anthropic Claude", confirms: true },
  "bi-grp-openai": { provider: "openai_chatgpt", name: "ChatGPT", confirms: true },
  "bi-grp-google_workspace": { provider: "google_workspace", name: "Google Workspace", confirms: false },
  "bi-grp-microsoft_365": { provider: "microsoft_365", name: "Microsoft 365", confirms: true },
};

// ruleCompanyAccountFields are the two choices about company accounts. sync shows each only where it does something;
// apply writes to the action only what is shown. registered: the providers whose accounts the organization has
// registered, or null while that is not known.
function ruleCompanyAccountFields(action) {
  const restrictF = uiField({ name: "saasrestriction", label: bl({ en: "SaaS tenant restriction", ja: "SaaS テナント制限" }), type: "select", value: action.saas_tenant_restriction ? "company" : "", options: [
    { value: "", label: bl({ en: "Do not restrict", ja: "制限しない" }) },
    { value: "company", label: bl({ en: "Company accounts only", ja: "会社のアカウントだけに制限する" }) },
  ], hint: bl({ en: "Uses the accounts registered in SaaS Tenant Restriction.", ja: "「SaaS テナント制限」の画面に登録したアカウントを使います。" }) });
  const recordF = uiField({ name: "companyrecordonly", label: bl({ en: "On the company account, record what DLP finds and do not block", ja: "会社のアカウントへの送信は、DLP でブロックせず記録だけ残す" }), type: "checkbox", value: !!(action.dlp && action.dlp.company_account_record_only),
    hint: bl({ en: "Applies where DSSE Edge can tell it is the company account: Anthropic Claude, ChatGPT, and your company's SharePoint and OneDrive.", ja: "会社のアカウントだと DSSE Edge が確認できる通信が対象です（Anthropic Claude、ChatGPT、会社の SharePoint と OneDrive）。" }) });
  let registered = null, services = [], restricting = false, recordOnly = false;
  const named = (list) => registered ? list.filter((s) => !registered.includes(s.provider)).map((s) => s.name) : [];
  const register = (names) => bl({ en: "Register your company's accounts in SaaS Tenant Restriction first: " + names.join(", ") + ".", ja: "先に「SaaS テナント制限」の画面で、会社のアカウントを登録してください（" + names.join("、") + "）。" });
  function sync(state) {
    const all = state.destinations.map((id) => Object.hasOwn(RULE_RESTRICTABLE, id) ? RULE_RESTRICTABLE[id] : null);
    services = all.length && all.every(Boolean) && state.access !== "deny" && state.inspection === "inspect" ? all : [];
    restrictF.el.style.display = services.length ? "" : "none";
    const missing = named(services);
    restricting = !!services.length && restrictF.get() === "company";
    restrictF.setError(restricting && missing.length ? register(missing) : "");
    const offered = !!state.dlp && services.some((s) => s.confirms);
    recordF.el.style.display = offered ? "" : "none";
    recordOnly = offered && recordF.get();
    const unknown = recordOnly && !restricting ? named(services.filter((s) => s.confirms)) : [];
    recordF.setError(unknown.length ? register(unknown) : "");
    return !(restricting && missing.length) && !unknown.length;
  }
  return {
    els: [restrictF.el, recordF.el], sync,
    setRegistered(providers) { registered = providers; },
    apply(target) {
      if (restricting) target.saas_tenant_restriction = true;
      if (recordOnly && target.dlp) target.dlp.company_account_record_only = true;
    },
  };
}

// loadRuleRegisteredAccounts: the providers a rule may restrict, or null when that could not be read; the server then
// answers on save.
async function loadRuleRegisteredAccounts() {
  try {
    const r = await apiFetch("GET", "/admin/swg/tenant-restriction");
    if (!r || !r.ok || !Array.isArray(r.body?.rules)) return null;
    return r.body.rules.filter((x) => x && x.managed && x.value_configured && (x.provider !== "microsoft_365" || x.context_configured)).map((x) => x.provider);
  } catch (_) { return null; }
}

async function loadRuleDLPPolicies(field, selectedID) {
  const sel = field.el.querySelector("select");
  const none = () => el("option", { value: "", text: bl({ en: "None", ja: "なし" }) });
  const retained = () => el("option", { value: selectedID, text: selectedID });
  sel.replaceChildren(none(), ...(selectedID ? [retained()] : []));
  sel.value = selectedID;
  sel.disabled = true;
  try {
    const pr = await apiFetch("GET", "/admin/dlp-policies");
    if (!pr || !pr.ok || !pr.body || !Object.hasOwn(pr.body, "policies") ||
        (pr.body.policies !== null && !Array.isArray(pr.body.policies))) throw new Error("unavailable policies");
    const policies = pr.body.policies || [];
    if (!policies.every(p => p && typeof p.id === "string" && p.id && typeof p.name === "string" && p.name)) throw new Error("invalid policies");
    const missing = selectedID && !policies.some(p => p.id === selectedID);
    sel.replaceChildren(none(), ...policies.map(p => el("option", { value: p.id, text: p.name })), ...(missing ? [retained()] : []));
    sel.value = selectedID;
    sel.disabled = false;
    if (missing) field.setError(bl({ en: "The selected policy is not available. Choose a replacement to resume DLP inspection, or select None to remove this rule’s DLP policy assignment.", ja: "選んでいたポリシーが見つかりません。代わりのポリシーを選んで保存すると、DLP の検査が再開されます。このルールで DLP ポリシーを使わないときは、「なし」を選んでください。" }));
  } catch (e) {
    field.setError(bl({ en: "Cannot load DLP policies. The current selection is unchanged; reopen the editor to retry.", ja: "DLP ポリシーを読み込めませんでした。いまの選択はそのままです。もう一度読み込むには、編集画面を開き直してください。" }));
  }
}

// ---- editor ----------------------------------------------------------------

// openRuleEditor builds the two-axis rule editor in a modal. plane/direction fix the rule's plane + direction.
// Authenticate (with provider-aware step-up assurance) is available on both planes. onSaved re-renders the list.
// When `existing` (a rule object) is passed, the editor prefills every field and saves back to the same rule id
// (upsert) — i.e. Edit; otherwise it creates a new rule.
// ★ A PERSON IS THEIR SUBJECT WITHIN THEIR SOURCE (2026-12-18, review R3-2). Two identity providers of one
// organization can each list a subject for a different person; picked by subject alone, an allow for one admitted
// the other. Each person in the tree carries the source that lists them, the rule records both, and where the same
// subject comes from more than one source the label says which. People taken off the list are not offered.
function identityTreeFromDirectory(items, idps) {
  const byGroup = Object.create(null);
  if (!Array.isArray(items)) return [];
  const sourcesOf = Object.create(null);
  items.forEach((i) => {
    if (!i || i.status === "deleted") return;
    const g = typeof i.department === "string" ? i.department.trim() : "";
    const rawID = i.subject || i.id || i.email;
    const pid = typeof rawID === "string" ? rawID.trim() : "";
    const source = typeof i.source === "string" ? i.source.trim() : "";
    if (!g || !pid || !source) return;
    // Directory-provided names can be "__proto__" or "constructor". A plain object would both omit
    // those groups and let an IdP row mutate Object.prototype in this page.
    const people = byGroup[g] || (byGroup[g] = Object.create(null));
    people[source + "\u0000" + pid] = { id: pid, source, label: i.display_name || i.email || pid };
    (sourcesOf[pid] || (sourcesOf[pid] = new Set())).add(source);
  });
  return Object.keys(byGroup).sort().map((g) => ({
    group: g,
    people: Object.values(byGroup[g])
      .map((p) => {
        if (sourcesOf[p.id].size < 2) return p;
        return { ...p, label: rulePersonLabel(p.label, p.source, idps) };
      })
      .sort((a, b) => (a.label || "").localeCompare(b.label || "")),
  }));
}

// rulePersonKey is how the Source picker holds a person chosen with their source. It is the picker's own key and
// never sent: ruleSourceAndPeople turns it into the rule's iduser:<subject> entry and its people entry.
const IDPERSON_KEY = "idperson:";
function rulePersonKey(source, subject) { return IDPERSON_KEY + encodeURIComponent(source) + ":" + subject; }
function rulePersonFromKey(key) {
  if (typeof key !== "string" || key.indexOf(IDPERSON_KEY) !== 0) return null;
  const rest = key.slice(IDPERSON_KEY.length), at = rest.indexOf(":");
  if (at <= 0 || at === rest.length - 1) return null;
  return { source: decodeURIComponent(rest.slice(0, at)), subject: rest.slice(at + 1) };
}

// ruleSourceAndPeople is the rule's source and people from the Source picker's selection: each person chosen with
// their source becomes iduser:<subject> in source and {source, subject} in people.
function ruleSourceAndPeople(keys) {
  const source = [], people = [], seen = new Set();
  const add = (id) => { if (!seen.has(id)) { seen.add(id); source.push(id); } };
  (keys || []).forEach((k) => {
    const p = rulePersonFromKey(k);
    if (!p) { add(k); return; }
    people.push(p);
    add(IDUSER_PREFIX + p.subject);
  });
  return { source, people };
}

function maxAgeMinutesFromAction(action) {
  const seconds = action && action.max_age_seconds;
  // The API distinguishes an omitted age from zero (one connection request).
  // Return a string because uiField treats a numeric 0 as an empty value.
  return seconds == null ? "" : String(seconds / 60);
}

function parseMaxAgeMinutes(value, originalSeconds) {
  const raw = String(value == null ? "" : value).trim();
  if (raw === "") return null;
  // Do not use parseInt: it silently turns 0.01 minute, NaN or a negative
  // value into a different policy. Fractional minutes are valid only when
  // they represent a whole number of seconds.
  if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(raw)) throw new Error("Invalid max sign-in age");
  // A very large existing integer can lose a second when represented as a
  // decimal number of minutes. An untouched editor must not rewrite it.
  if (Number.isSafeInteger(originalSeconds) && originalSeconds >= 0 &&
      raw === maxAgeMinutesFromAction({ max_age_seconds: originalSeconds })) return originalSeconds;
  const seconds = Number(raw) * 60;
  const wholeSeconds = Math.round(seconds);
  if (!Number.isFinite(seconds) || !Number.isSafeInteger(wholeSeconds) ||
      (wholeSeconds === 0 && /[1-9]/.test(raw)) || Math.abs(seconds - wholeSeconds) > 1e-9) {
    throw new Error("Invalid max sign-in age");
  }
  return wholeSeconds;
}

async function openRuleEditor(plane, direction, onSaved, existing, onCancelled) {
  existing = existing || null;
  let savePending = false, writeAttempted = false;
  let savedOk = false; // set true on a successful save so onCancelled (below) does NOT fire on close
  let idx, editorTenant;
  // The rules already written, to choose where a new one starts. A list that cannot be read changes only
  // the number first shown in the priority field.
  let rulesNow = [], builtinPriorities = [];
  try { [idx, editorTenant, rulesNow, builtinPriorities] = await Promise.all([catalogIndex(), ruleEditorTenant(), (existing && existing.id) ? [] : loadList("/admin/rules").catch(() => []),
    (existing && existing.id) || plane !== "egress" ? [] : ruleBuiltinAllowPriorities()]); }
  catch (e) {
    // A caller may have created a draft endpoint for this editor. If the editor never
    // opens, its normal onClose cleanup cannot run.
    if (typeof onCancelled === "function") await onCancelled();
    uiToast(bl({ en: "Could not load the catalog: ", ja: "「グループとサービス」の一覧を読み込めませんでした：" }) + (e.message || e), "err");
    return;
  }

  const eAction = (existing && existing.action) || {};
  // existing WITH an id = Edit; existing WITHOUT an id = a PRE-FILLED new rule (e.g. adopting an observed flow) —
  // review + Save creates it. No existing = a blank new rule.
  const isEdit = !!(existing && existing.id);
  const draftRuleID = isEdit ? existing.id : "rule-" + crypto.randomUUID();
  const title = isEdit
    ? bl({ en: "Edit rule", ja: "ルールを編集" })
    : existing
      ? bl({ en: "Adopt observed flow into a rule", ja: "観測した通信からルールを作成" })
      : (plane === "east_west"
        ? bl({ en: "New Connector Access rule", ja: "コネクター経由のアクセスのルールを追加" })
        : bl({ en: "New internet access rule", ja: "インターネットアクセスのルールを追加" }));

  const prioF = uiField({ name: "prio", label: bl({ en: "Priority (lower wins)", ja: "優先度（小さいほど優先）" }), type: "number", value: existing && existing.priority != null ? existing.priority : ruleDefaultPriority(rulesNow, plane, builtinPriorities) });
  const nameF = uiField({ name: "name", label: bl({ en: "Name (optional)", ja: "名前（任意）" }), value: existing ? (existing.name || "") : "", placeholder: bl({ en: "e.g. Allow Finance → ERP", ja: "例：経理 → ERP を許可" }) });

  // Source / Destination subject pickers — every group AND every endpoint (operator + built-in catalog) is
  // individually selectable, sorted alphabetically so a just-added endpoint lands where expected. Type-to-filter.
  const subjects = idx.groups.map((g) => ({ id: g.id, label: g.built_in ? ruleCatalogGroupLabel(g.alias) : g.alias, kind: "group", tier0: g.tier0, builtIn: !!g.built_in }))
    .concat(idx.endpoints.map((e) => ({ id: e.id, label: e.alias, kind: "endpoint", platform: e.platform, builtIn: !!e.built_in,
      what: ruleEndpointWhat(e), address: e.kind === "network" ? (e.address || "") : "" })));
  subjects.sort((a, b) => (a.label || "").localeCompare(b.label || ""));
  // Source "who" can be a device/group OR — via the identity-group add — an IdP person/group (idgroup:<name>).
  // An identity source applies to the user from any device, browser included, which is how one rule covers
  // agentless (clientless) published-app access. Destination stays device/endpoint only.
  // Populate the identity-group picker with the REAL IdP groups the directory has seen (the synced Keycloak
  // department/group set) so the operator can SELECT a configured group instead of guessing its exact name.
  // Free-text still works for a group not yet represented in the directory.
  // IdP identity tree for the Source drill-down: the configured IdP's groups, each with its members, built from
  // the synced directory (department = the Keycloak group; a person's stable id is the subject). This lets the
  // operator pick a WHOLE group (idgroup:) OR drill in and pick INDIVIDUAL people (iduser:) — multi-select at
  // either level. Source-only — the Destination stays device/endpoint.
  // Agents are offered on Internet Access only, so the heading names them there only (0.5.2, help page review).
  const src = subjectPicker(plane === "egress" ? bl({ en: "Source (who — people, devices, or agents)", ja: "送信元（ユーザー・端末・エージェント）" }) : bl({ en: "Source (who — people or devices)", ja: "送信元（ユーザー・端末）" }), ruleSourceSubjects(subjects, existing && existing.source), { identityGroups: true, agents: plane === "egress", onAgentChange: () => syncAgent() });
  const dst = subjectPicker(bl({ en: "Destination (where)", ja: "宛先" }), subjects, { addServer: true });
  if (existing) { src.setSelected(existing.source, existing.people); dst.setSelected(existing.destination); }
  // Load the IdP identity drill-down (groups→members) LAZILY. The editor must open IMMEDIATELY, so a slow or
  // unreachable directory (control plane) can NEVER block it — blocking here made "add a Source" appear
  // unresponsive. When the directory resolves, inject the tree into the Source picker; on any failure the
  // free-text "+ Add" identity-group entry, the device/group list, and the agent add all still work.
  (async () => {
    try {
      const [dr, idps] = await Promise.all([readPeopleDirectory(), ruleIdpNames()]);
      if (!(dr && dr.ok && dr.body)) return;
      const items = dr.body.identities || dr.body.items || (Array.isArray(dr.body) ? dr.body : []);
      src.setIdpTree(identityTreeFromDirectory(items, idps));
    } catch (e) { /* directory optional — the free-text identity-group input still works */ }
  })();
  // Same lazily, for the agent (NHI) source: populate the "+ Add agent" list with the registered service
  // accounts / AI agents so the operator picks one instead of typing an id. Egress-only; failure is non-fatal
  // (the free-text agent add still works). NHIs live on the enforcement (Edge) plane, like the rules.
  if (plane === "egress") {
    (async () => {
      try {
        const nr = await apiFetch("GET", "/admin/non-human-identities", null);
        if (!(nr && nr.ok && nr.body)) return;
        const nhis = nr.body.identities || nr.body.items || (Array.isArray(nr.body) ? nr.body : []);
        src.setAgentList(nhis.map((n) => ({ id: (n && n.id) || "", name: (n && n.name) || "" })).filter((n) => n.id));
      } catch (e) { /* agent list optional — the free-text agent add still works */ }
    })();
  }

  // Agent tool boundary (S4): when the "who" is an agent (nhi:), the rule's target is a TOOL allowlist, not a
  // network destination — it compiles to the policy's allowed_tool_ids. A tool call is compared with it by the
  // route that evaluates tool calls, which a node registers only in lab mode; the hint says so. Shown only for
  // an agent source; the network Destination can then be Any.
  const toolsF = uiField({ name: "tools", label: bl({ en: "Allowed tools (agent boundary)", ja: "呼び出してよいツール（エージェント）" }), value: (existing && (existing.allowed_tool_ids || []).join(", ")) || "", placeholder: "read_repo, open_pr", hint: bl({ en: "The tools this agent may call. Leave empty for none. Tool calls are checked against it only on a node started in lab mode. The network Destination can be Any for an agent rule.", ja: "このエージェントが呼び出してよいツールです。空欄なら指定しません。ツールの呼び出しを照合するのは、ラボモードで起動した DSSE Edge だけです。エージェントのルールでは、宛先を「すべて」にできます。" }) });
  const agentWrap = el("div", { class: "asset-dyn" }, [toolsF.el]);
  const hasAgentSource = () => (src.selected() || []).some((s) => typeof s === "string" && s.indexOf(AGENT_PREFIX) === 0);
  // The tool list takes effect only through the lab-only tool-call route, so a deployment not in lab mode does not
  // offer it (GET /admin/session says lab_mode). A rule that already carries one keeps it when saved.
  function syncAgent() { agentWrap.style.display = (rulesLabMode() && hasAgentSource()) ? "" : "none"; }

  // Service.
  // Empty service_id compiles to no service scope on BOTH planes (east-west: any protocol; egress: any
  // destination port — compile_egress.go keeps a no-service rule port-agnostic). Label it Any, same as the
  // Source/Destination wildcard; a 443-only rule picks the explicit HTTPS service.
  const svcOptions = [{ value: "", label: bl({ en: "Any", ja: "すべて" }) }]
    .concat(idx.services.map((s) => ({ value: s.id, label: s.alias + " (" + (s.ports || []).map((p) => p.protocol + "/" + p.port).join(",") + ")" })));
  const svcF = uiField({ name: "svc", label: bl({ en: "Service (what)", ja: "サービス" }), type: "select", value: existing ? (existing.service_id || "") : "", options: svcOptions });

  // Access axis.
  const accessF = uiField({ name: "access", label: bl({ en: "Access", ja: "アクセス" }), type: "select", value: eAction.access || "allow", options: [
    { value: "allow", label: bl({ en: "Allow", ja: "許可" }) },
    { value: "authenticate", label: bl({ en: "Authenticate (verify identity)", ja: "本人確認を求める" }) },
    { value: "deny", label: bl({ en: "Deny", ja: "拒否" }) },
  ] });

  // Inspection axis.
  const inspF = uiField({ name: "insp", label: bl({ en: "Contents", ja: "傍受" }), type: "select", value: eAction.inspection || "inspect", options: [
    { value: "inspect", label: bl({ en: "Inspect (decrypt)", ja: "傍受する" }) },
    { value: "bypass", label: bl({ en: "Do not inspect it", ja: "傍受しない" }) },
  ] });

  // Step-up assurance for access=authenticate — provider-aware (the chosen IdP's type decides which acr/amr it
  // can satisfy). Shown only when Authenticate is chosen.
  const idpF = uiField({ name: "idp", label: bl({ en: "Identity provider", ja: "IdP" }), type: "select", value: "", options: [{ value: "", label: bl({ en: "(tenant default IdP)", ja: "（テナントの既定の IdP）" }) }] });
  const asrF = uiField({ name: "asr", label: bl({ en: "Required sign-in strength", ja: "求めるサインインの強さ" }), type: "select", value: "none", options: [{ value: "none", label: bl({ en: "No extra sign-in", ja: "追加のサインインなし" }) }] });
  const maxAgeF = uiField({ name: "maxage", label: bl({ en: "Require a sign-in within (minutes)", ja: "サインインからの経過時間の上限（分）" }), type: "number", value: maxAgeMinutesFromAction(eAction), hint: bl({ en: "Blank: no sign-in age requirement. 0: verify for this one connection request only (SSH, RDP or SMB); web requests cannot use 0.", ja: "空欄なら経過時間を問いません。0にすると、この接続1件だけに本人確認を求めます（SSH・RDP・SMB）。Web の通信には0を使えません。" }) });
  const maxAgeInput = maxAgeF.el.querySelector("input");
  maxAgeInput.min = "0";
  maxAgeInput.step = "any"; // e.g. 1.5 minutes is exactly 90 seconds
  const customAcrF = uiField({ name: "acr", label: bl({ en: "Custom acr (advanced)", ja: "acr を直接指定（上級者向け）" }), placeholder: "acr" });
  const customAmrF = uiField({ name: "amr", label: bl({ en: "Custom amr (comma-separated)", ja: "amr を直接指定（カンマ区切り）" }), placeholder: "fido, mfa" });
  customAcrF.el.style.display = "none"; customAmrF.el.style.display = "none";

  // Machine / no-logged-in-user path. When ON, a connection from an ENROLLED device with nobody signed in (a
  // service or automated job that cannot do a browser sign-in) is allowed automatically instead of held forever;
  // a high-risk device is still denied. OFF (default) = even an enrolled machine needs a person to sign in. Only
  // meaningful for Authenticate rules. (No posture gate — device attestation = a verified enrolled device.)
  const deviceAttestedF = uiField({ name: "device_attested_auto", label: bl({ en: "Allow machines with no signed-in user (no browser prompt)", ja: "誰もサインインしていない端末を許可（ブラウザーでの確認なし）" }), type: "checkbox", value: !!eAction.device_attested_auto, hint: bl({
    en: "Some traffic comes from a machine with nobody logged in — a background service or scheduled job that can't complete a browser sign-in. Turn this ON to let those connections through automatically, but only from an ENROLLED, known device. A device flagged high-risk is still blocked. Leave it OFF for your most sensitive destinations, so even an enrolled machine needs a person to sign in first.",
    ja: "誰もサインインしていない端末からの接続があります。バックグラウンドのサービスや定期実行のジョブなど、ブラウザーでサインインできないものです。オンにすると、登録済みの端末からのこうした接続を自動で通します。リスクが高いと判定された端末は拒否したままです。機密性の特に高い宛先ではオフのままにして、登録済みの端末でも人がサインインしていることを求めてください。",
  }) });

  const note = el("p", { class: "ui-field-hint", text: bl({
    en: "For access to internal resources, require a phishing-resistant sign-in (a passkey or security key) done recently. Not every identity provider can do this — the choices below are limited to what the selected provider supports.",
    ja: "社内のシステムへのアクセスには、直前にフィッシング耐性のある方法（パスキーやセキュリティキー）でサインインしていることを求めてください。対応していない IdP もあるため、下には、選んだ IdP が対応している方法だけを表示します。",
  }) });
  note.style.color = "var(--warn)";
  const googleWarn = el("p", { class: "ui-field-hint", text: bl({
    en: "⚠ The selected identity provider can't enforce a phishing-resistant sign-in. Choose “no step-up”, or pick a provider that supports one.",
    ja: "⚠ 選んだ IdP では、フィッシング耐性のあるサインインを強制できません。「追加のサインインなし」を選ぶか、対応している IdP を選んでください。",
  }) });
  googleWarn.style.color = "#c0392b"; googleWarn.style.display = "none";

  const idpSelect = idpF.el.querySelector("select");
  const asrSelect = asrF.el.querySelector("select");
  const idpTypes = {};
  let defaultType = "";

  // Presets map a menu choice to the assurance the broker checks: acr-based (Okta) sets min_acr; amr-based
  // (Entra) sets required_amr via the "amr:" prefix; "custom" reveals free-text acr/amr for generic OIDC.
  function presetsForType(type) {
    const none = ["none", bl({ en: "No extra sign-in", ja: "追加のサインインなし" })];
    const custom = ["custom", bl({ en: "Custom (advanced)", ja: "直接指定（上級者向け）" })];
    switch ((type || "").toLowerCase()) {
      case "okta": return [none,
        ["phr", bl({ en: "Phishing-resistant passkey", ja: "フィッシング耐性のあるパスキー" })],
        ["phrh", bl({ en: "Phishing-resistant hardware key", ja: "フィッシング耐性のあるセキュリティキー" })],
        ["urn:okta:loa:2fa:any", bl({ en: "Any two factors", ja: "2要素認証（方式は問わない）" })], custom];
      case "entra": return [none,
        ["amr:fido", bl({ en: "Phishing-resistant passkey (FIDO2)", ja: "フィッシング耐性のあるパスキー（FIDO2）" })],
        ["amr:mfa", bl({ en: "Multi-factor (MFA)", ja: "多要素認証（MFA）" })], custom];
      case "google": return [none];
      default: return [none, custom];
    }
  }
  function applyPreset(val) {
    if (!val || val === "none") return {};
    if (val === "custom") {
      const out = {};
      if (customAcrF.get()) out.min_acr = customAcrF.get();
      const amr = customAmrF.get().split(",").map((s) => s.trim()).filter(Boolean);
      if (amr.length) out.required_amr = amr;
      return out;
    }
    if (val.indexOf("amr:") === 0) return { required_amr: [val.slice(4)] };
    return { min_acr: val };
  }
  function typeForSelectedIdP() { return idpF.get() ? (idpTypes[idpF.get()] || "") : defaultType; }
  function toggleCustom() {
    const isCustom = asrF.get() === "custom";
    customAcrF.el.style.display = isCustom ? "" : "none";
    customAmrF.el.style.display = isCustom ? "" : "none";
  }
  function rebuildAssurance() {
    const ty = typeForSelectedIdP();
    const presets = presetsForType(ty);
    asrSelect.innerHTML = "";
    presets.forEach(([v, l]) => asrSelect.appendChild(el("option", { value: v, text: l })));
    // security-forward default for internal access: prefer a phishing-resistant preset when supported.
    if (plane === "east_west") { const phr = presets.find(([v]) => v === "phr" || v === "amr:fido"); if (phr) asrSelect.value = phr[0]; }
    googleWarn.style.display = ty.toLowerCase() === "google" ? "" : "none";
    toggleCustom();
  }
  // applyExistingAssurance reverse-maps a saved authenticate action onto the assurance controls: it picks the
  // matching preset if one exists (e.g. acr=phr, amr:fido), else falls back to the Custom acr/amr free-text.
  function applyExistingAssurance() {
    const a = eAction;
    let want = "none";
    if (a.min_acr) want = a.min_acr;
    else if (a.required_amr && a.required_amr.length) want = "amr:" + a.required_amr[0];
    const opt = want !== "none" && Array.from(asrSelect.options).some((o) => o.value === want);
    if (want === "none") asrSelect.value = "none";
    else if (opt) asrSelect.value = want;
    else {
      asrSelect.value = "custom";
      if (a.min_acr) customAcrF.set(a.min_acr);
      if (a.required_amr && a.required_amr.length) customAmrF.set(a.required_amr.join(", "));
    }
    toggleCustom();
  }

  asrSelect.addEventListener("change", toggleCustom);
  idpSelect.addEventListener("change", rebuildAssurance);

  apiFetch("GET", "/admin/idp-connections").then((r) => {
    if (r && r.ok && r.body && Array.isArray(r.body.connections)) {
      r.body.connections.forEach((c) => {
        idpTypes[c.idp_id] = c.type || "";
        if (c.idp_id === r.body.default_idp_id) defaultType = c.type || "";
        idpSelect.appendChild(el("option", { value: c.idp_id, text: c.idp_id + " (" + (c.type || "oidc") + ")" }));
      });
    }
    if (existing && eAction.required_idp_id) idpF.set(eAction.required_idp_id);
    rebuildAssurance();
    if (existing && eAction.access === "authenticate") applyExistingAssurance();
  }).catch(() => { rebuildAssurance(); if (existing && eAction.access === "authenticate") applyExistingAssurance(); });

  const assuranceWrap = el("div", { class: "asset-dyn" }, [
    el("div", { class: "ui-field-label", text: bl({ en: "Sign-in requirements (for Authenticate)", ja: "本人確認で求めるサインイン" }) }),
    note, idpF.el, asrF.el, maxAgeF.el, customAcrF.el, customAmrF.el, deviceAttestedF.el, googleWarn,
  ]);
  assuranceWrap.style.display = "none";

  // Coherence: deny cannot bypass inspection; assurance only for authenticate.
  const inspSelect = inspF.el.querySelector("select");
  function syncAccess() {
    const v = accessF.get();
    const bypassOpt = inspSelect.querySelector('option[value="bypass"]');
    if (v === "deny") { if (bypassOpt) bypassOpt.disabled = true; inspF.set("inspect"); }
    else if (bypassOpt) bypassOpt.disabled = false;
    assuranceWrap.style.display = v === "authenticate" ? "" : "none";
  }
  accessF.el.querySelector("select").addEventListener("change", syncAccess);
  syncAccess(); // reflect the initial / prefilled access value

  // DLP axis (egress only): scan the decrypted upload for identifiers and act on a match. Requires
  // Interception = Inspect (a bypassed flow has no plaintext). Third axis of the action: Access × Inspection × DLP.
  const dlpExisting = (existing && existing.action && existing.action.dlp) || null;
  // DLP is configured ONLY via a reusable named DLP Policy (docs/dlp_policy_ux_integration.md) — there is no
  // inline per-rule DLP config, so DLP settings live in exactly one place (the DLP Policies page) and a rule only
  // SELECTS one here. Options are loaded async from /admin/dlp-policies.
  const dlpPolicyF = uiField({ name: "dlppolicy", label: bl({ en: "DLP policy", ja: "DLP ポリシー" }), type: "select", value: (dlpExisting && dlpExisting.policy_id) || "", hint: bl({ en: "Apply a reusable DLP policy to this traffic. Create and edit policies (what to detect + action + account + device risk) on the DLP Policies page.", ja: "この通信に適用する DLP ポリシーを選びます。ポリシー（検出するもの、動作、アカウント、端末のリスク）は「DLP ポリシー」で作成・編集します。" }), options: [{ value: "", label: bl({ en: "None", ja: "なし" }) }] });
  // Populate only the egress control; initialize its saved reference synchronously.
  if (plane === "egress") loadRuleDLPPolicies(dlpPolicyF, (dlpExisting && dlpExisting.policy_id) || "");
  // Paid-feature gate: only show the DLP option on a rule when the tenant is licensed for DLP.
  const dlpLicensed = !(window.dsseEntitlements && window.dsseEntitlements.dlp === false);
  const dlpWrap = dlpLicensed ? el("div", { class: "asset-dyn" }, [dlpPolicyF.el]) : el("div", {});

  // Company accounts: shown for the services that can be told which accounts to accept.
  const companyF = plane === "egress" ? ruleCompanyAccountFields(eAction) : null;
  const syncCompany = () => !companyF || companyF.sync({ destinations: dst.selected(), access: accessF.get(), inspection: inspF.get(), dlp: dlpPolicyF.get() });
  if (companyF) {
    [dst.el, accessF.el, inspF.el, dlpPolicyF.el].concat(companyF.els).forEach((e) => e.addEventListener("change", syncCompany));
    syncCompany();
    loadRuleRegisteredAccounts().then((providers) => { companyF.setRegistered(providers); syncCompany(); });
  }

  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save rule", ja: "ルールを保存" }) });
  // Risk gate (optional): the rule bites only when the subject's CURRENT risk is at least this level (a device or
  // person marked high-risk from its row). Pair "High or higher" with Access = Require verification for the
  // canonical "high-risk → re-authenticate".
  const riskF = uiField({ name: "risk", label: bl({ en: "Apply only when risk is at least", ja: "送信元のリスクで絞り込む" }), type: "select", value: (existing && existing.risk_at_least) || "", hint: bl({ en: "Gate this rule on the subject's live risk (set from a device's or person's own row). Any = no gate.", ja: "送信元のいまのリスクがこの値以上のときだけ、このルールを適用します。リスクは端末やユーザーの一覧の行で設定します。「すべて」なら絞り込みません。" }), options: [
    { value: "", label: bl({ en: "Any (no risk gate)", ja: "すべて（絞り込まない）" }) },
    { value: "medium", label: bl({ en: "Medium or higher", ja: "中以上" }) },
    { value: "high", label: bl({ en: "High or higher", ja: "高以上" }) },
    { value: "critical", label: bl({ en: "Critical", ja: "重大" }) } ] });
  // Enforcement stage (East-West learning lifecycle): Warn = dry-run — an Authenticate/Deny rule ALLOWS the
  // connection but the user is notified it's monitored and will soon require auth; flip to Enforce when ready.
  // No effect on Allow rules (nothing to soften). See docs/east_west_policy_learning_lifecycle_gap.md.
  const stageF = uiField({ name: "stage", label: bl({ en: "Enforcement stage", ja: "適用の段階" }), type: "select", value: (existing && existing.stage) || "enforce", hint: bl({
    en: "Warn = dry-run: an Authenticate/Deny rule still ALLOWS the connection, but the user is notified it's monitored and will soon require authentication. Flip to Enforce when you trust the rule. (No effect on Allow rules.)",
    ja: "「警告のみ」では、本人確認や拒否のルールに一致しても接続を許可し、接続が監視されていることと、まもなく本人確認が必要になることをユーザーに通知します。拒否のルールでも、通知の内容は同じです。ルールに問題がないと確かめたら、「適用する」に切り替えてください。「許可」のルールには影響しません。",
  }), options: [
    { value: "enforce", label: bl({ en: "Enforce (rule bites)", ja: "適用する" }) },
    { value: "warn", label: bl({ en: "Warn (monitor + notify, don't block yet)", ja: "警告のみ（通知だけで、まだ適用しない）" }) },
  ] });
  const m = uiModal({ title, body: [prioF.el, nameF.el, src.el, agentWrap, dst.el, svcF.el, accessF.el, assuranceWrap].concat(plane === "egress" ? [inspF.el, companyF.els[0]] : []).concat([riskF.el]).concat(plane === "east_west" ? [stageF.el] : []).concat(plane === "egress" ? [dlpWrap, companyF.els[1]] : []),
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
    // Clean up a pre-created dependency only if no write was attempted. An unconfirmed response
    // may follow a committed rule that still references that dependency.
    onClose: () => { if (!savedOk && !writeAttempted && typeof onCancelled === "function") onCancelled(); } });

  submit.addEventListener("click", async () => {
    if (savePending || !m.el.isConnected || !prioF.validate()) return;
    const priority = Number(prioF.get());
    if (!/^-?\d+$/.test(prioF.get().trim()) || !Number.isSafeInteger(priority)) { uiToast(bl({en:"Priority must be a whole number.",ja:"優先度は整数で入力してください。"}),"err"); return; }
    const { source, people } = ruleSourceAndPeople(src.selected());
    let destination = dst.selected();
    const agentRule = source.some((s) => typeof s === "string" && s.indexOf(AGENT_PREFIX) === 0);
    // An agent rule's target is its TOOL boundary, not a network destination — default the destination to Any.
    if (agentRule && !destination.length) destination = [SUBJECT_ANY];
    if (!source.length || !destination.length) { uiToast(bl({ en: "Pick a source and a destination.", ja: "送信元と宛先を選択してください。" }), "err"); return; }

    let maxAgeSeconds = null;
    if (accessF.get() === "authenticate") {
      try { maxAgeSeconds = parseMaxAgeMinutes(maxAgeF.get(), eAction.max_age_seconds); maxAgeF.setError(""); }
      catch (_) { maxAgeF.setError(bl({ en: "Enter a non-negative number of minutes that equals whole seconds, or leave it blank.", ja: "0以上の値を分単位で入力するか、空欄にしてください。小数は、秒に直して整数になる値（0.5 など）だけ使えます。" })); return; }
    }

    const action = Object.assign({}, eAction, { access: accessF.get(), inspection: inspF.get() });
    for (const key of ["required_idp_id","min_acr","required_amr","max_age_seconds","device_attested_auto","dlp","saas_tenant_restriction"]) delete action[key];
    if (plane === "egress" && dlpPolicyF.get()) {
      // DLP is applied by referencing a named DLP policy (the only model) — it supplies detectors + action + scope.
      action.dlp = { policy_id: dlpPolicyF.get() };
    }
    if (!syncCompany()) return; // the field says which accounts to register
    if (companyF) companyF.apply(action);
    if (accessF.get() === "authenticate") {
      if (idpF.get()) action.required_idp_id = idpF.get();
      const a = applyPreset(asrF.get());
      if (a.min_acr) action.min_acr = a.min_acr;
      if (a.required_amr) action.required_amr = a.required_amr;
      if (maxAgeSeconds !== null) action.max_age_seconds = maxAgeSeconds;
      if (deviceAttestedF.get()) action.device_attested_auto = true; // machine/non-interactive: device attestation in lieu of a human ceremony
    }

    const body = { plane, priority, name: nameF.get(), source, destination, service_id: svcF.get() || undefined, action };
    if (people.length) body.people = people;
    if (riskF.get()) body.risk_at_least = riskF.get(); // risk gate → compiles to a risk_state_severity condition
    // Agent rule: carry the tool boundary → compiles to the policy's allowed_tool_ids.
    if (agentRule) { const tools = toolsF.get().split(",").map((s) => s.trim()).filter(Boolean); if (tools.length) body.allowed_tool_ids = tools; }
    if (plane === "east_west") body.direction = (existing && existing.direction) || direction;
    if (plane === "east_west") body.stage = stageF.get(); // learning-lifecycle stage (enforce|warn)
    // Preserve the rule ID on edits and retries, including a new draft with an unconfirmed response.
    body.id = draftRuleID;
    if (existing && existing.id) body.status = existing.status;

    savePending = true;
    const controls = [...m.el.querySelectorAll("button,input,select,textarea")].map(e => [e,e.disabled]);
    controls.forEach(([e]) => e.disabled = true);
    m.el.querySelectorAll(".rule-save-error").forEach(e => e.remove());
    try {
      if (await ruleEditorTenant() !== editorTenant) throw new Error(ruleUnknownOutcome());
      if (!m.el.isConnected) return;
      writeAttempted = true;
      const resp = await apiFetch("POST", "/admin/rules", body);
      const saved = validateRuleSave(resp, body, editorTenant);
      savedOk = true;
      m.close();
      const warning = resp.body && resp.body.warning;
      if (warning) uiToast(bl({ en: "Saved with a warning: ", ja: "保存しました（警告あり）：" }) + warning, "info");
      else uiToast(bl({ en: "Rule saved.", ja: "ルールを保存しました。" }), "ok");
      onSaved({ id: saved.id, saved });
    } catch(e) {
      if (m.el.isConnected) {
        const message = e.message || String(e), guidance = ruleUnknownOutcome();
        const notice = el("p",{class:"rule-save-error ui-callout ui-callout-warn",role:"alert",text:message.includes(guidance) ? message : message+" "+guidance});
        m.el.querySelector(".ui-modal-body").prepend(notice);
        notice.scrollIntoView({block:"nearest"});
      }
    } finally {
      savePending = false;
      controls.forEach(([e,disabled]) => e.disabled = disabled);
    }
  });

  syncAgent(); // reflect an agent source (show the tool-boundary field) on open, incl. Edit of an existing agent rule
  prioF.focus();
}

// subjectPicker is a searchable, scrollable multi-select over groups + endpoints — it scales to a large catalog
// (type to filter; checked items stay visible; a summary line shows the selection). Groups are listed mixed in,
// sorted alphabetically by label. Returns { el, setSelected, selected() }.
//
// opts.identityGroups (source only): also let the operator add an IdP identity GROUP (a person/group from the
// sign-in provider) as a subject. IdP groups aren't in the asset catalog (they come from the IdP token and are
// not synced), so they're referenced by name — added here and stored as `idgroup:<name>`. A rule whose "who" is
// an identity group applies to that user from ANY device, INCLUDING an agentless browser (clientless access) —
// the one addition that lets one access rule cover published-app access. See
// docs/published_app_access_egress_unification_design.md.
const IDGROUP_PREFIX = "idgroup:"; // matches policyrule.IdentityGroupPrefix
const IDUSER_PREFIX = "iduser:"; // matches policyrule.IdentityUserPrefix — a rule "who" that is one individual IdP user
const AGENT_PREFIX = "nhi:"; // matches policyrule.AgentPrefix — a rule "who" that is an agent / service account

function subjectPicker(labelText, subjects, opts) {
  opts = opts || {};
  const wrap = el("div", { class: "ui-field" }, el("div", { class: "ui-field-label", text: labelText }));
  const picker = el("div", { class: "subject-picker" });

  const anyCb = el("input", { type: "checkbox" });
  const anyRow = el("label", { class: "asset-check subject-row subject-any" }, [anyCb, uiBadge(bl({ en: "Any (wildcard)", ja: "すべて" }), "warn")]);
  const search = el("input", { class: "ui-input subject-search", type: "search", placeholder: bl({ en: "filter by name / platform…", ja: "名前や OS で絞り込み…" }) });
  const list = el("div", { class: "subject-list" });
  const summary = el("div", { class: "subject-summary" });
  const checks = Object.create(null);
  const rows = [];
  let idInput = null;
  // Disclosure hosts: "+ Add person / group" and "+ Add agent" each reveal a focused, checkable LIST (rendered
  // into these) so the operator SELECTS from a list rather than having to know + type an id — the +↦list↦
  // multi-select the source picker was missing. Populated by setIdpTree() / setAgentList() when their (lazy)
  // fetches resolve.
  let idpTreeHost = null;
  let agentListHost = null;

  const updateSummary = () => {
    if (anyCb.checked) { summary.textContent = bl({ en: "Selected: Any (wildcard)", ja: "選択中：すべて" }); return; }
    const sel = rows.filter((r) => r.cb.checked).map((r) => r.label);
    summary.textContent = sel.length ? bl({ en: "Selected: ", ja: "選択中：" }) + sel.join(", ") : bl({ en: "Nothing selected", ja: "未選択" });
  };
  const expandedGroups = Object.create(null); // IdP-group drill-down: group name -> expanded?
  const applyFilter = () => {
    const q = search.value.trim().toLowerCase();
    rows.forEach((r) => {
      let show;
      if (r.groupName) { // a drill-down PERSON row: shown when a search matches it, or its group is expanded, or it's checked
        show = q ? r.hay.includes(q) : (expandedGroups[r.groupName] || r.cb.checked);
      } else {
        show = !q || r.hay.includes(q) || r.cb.checked;
      }
      r.row.style.display = show ? "" : "none";
    });
  };

  // What "Any" being on or off does to every other control of the picker, in one place.
  const applyAny = () => {
    const on = anyCb.checked;
    search.disabled = on;
    rows.forEach((r) => { r.cb.disabled = on; });
    if (idInput) idInput.disabled = on;
    picker.classList.toggle("any-on", on);
    updateSummary();
  };
  anyCb.addEventListener("change", applyAny);

  // addSubjectRow renders one selectable subject — a catalog device/group, or an added identity group.
  // The label of each person or IdP group row, so a person prefilled by subject alone can take their name from the
  // directory when it arrives.
  const labelEls = Object.create(null);
  const addSubjectRow = (s) => {
    const cb = el("input", { type: "checkbox" });
    cb.addEventListener("change", updateSummary);
    checks[s.id] = cb;
    let chipEls;
    if (s.kind === "identity") {
      const person = String(s.id || "").indexOf(IDUSER_PREFIX) === 0 || String(s.id || "").indexOf(IDPERSON_KEY) === 0;
      const labelEl = el("span", { class: "subject-chip-label", text: s.label });
      labelEls[s.id] = labelEl;
      chipEls = [uiBadge(person ? bl({ en: "Person", ja: "ユーザー" }) : bl({ en: "IdP group", ja: "IdP グループ" }), "ok"), labelEl];
    } else if (s.kind === "agent") {
      chipEls = [uiBadge(bl({ en: "Agent", ja: "エージェント" }), "warn"), el("span", { class: "subject-chip-label", text: s.label })];
    } else {
      // ★ WHAT IT IS, AND WHERE (acceptance C, third walk): an application published as "H1 internal app" and a
      // network of the same name could not be told apart here — both read "Endpoint · H1 internal app".
      chipEls = [
        uiBadge(s.kind === "group" ? bl({ en: "Group", ja: "グループ" }) : ruleEndpointWhatLabel(s.what), s.kind === "group" ? "ok" : "off"),
        el("span", { class: "subject-chip-label", text: s.label }),
      ];
      if (s.address && s.address !== s.label) chipEls.push(el("span", { class: "subject-chip-address ui-view-desc", text: s.address }));
      if (s.builtIn) chipEls.push(uiBadge(bl({ en: "built-in", ja: "組み込み" }), "off"));
      // Named as Groups and services names the same mark (機密, "Mark as sensitive"), not by its internal name.
      if (s.tier0) chipEls.push(uiBadge(bl({ en: "Sensitive", ja: "機密" }), "danger"));
      if (s.platform === "macos") chipEls.push(uiBadge("macOS", "off"));
      if (s.platform === "windows") chipEls.push(uiBadge("Windows", "off"));
    }
    const row = el("label", { class: "asset-check subject-row" }, [cb, el("span", { class: "subject-chip" }, chipEls)]);
    list.appendChild(row);
    rows.push({ row, cb, label: s.label, hay: (s.label + " " + (s.kind || "") + " " + (s.platform || "") + " " + (s.address || "") + " " + ruleEndpointWhatLabel(s.what)).toLowerCase() });
    return cb;
  };
  subjects.forEach(addSubjectRow);

  // IdP identity DRILL-DOWN (source only): the configured IdP's groups, each expandable to its members, so the
  // operator can pick a WHOLE group (idgroup:<name>) OR INDIVIDUAL people (iduser:<id>) — multi-select at either
  // level. Groups + members come from the synced directory. Every checkbox registers in `checks`, so selection +
  // save use the same path as any other subject.
  const ensureIdentityUser = (id, label) => {
    id = (id || "").trim();
    if (!id) return null;
    const sid = IDUSER_PREFIX + id;
    if (checks[sid]) return checks[sid];
    return addSubjectRow({ id: sid, label: label || id, kind: "identity" });
  };
  // buildIdpTree renders the group→member drill-down. It is called LAZILY (setIdpTree) once the directory fetch
  // resolves — the editor must never block on that fetch, so a slow/unreachable directory cannot stop the Source
  // picker (or the whole editor) from opening. A group already represented as a flat row (e.g. materialized by
  // setSelected on Edit) is skipped to avoid a duplicate/checkbox race. Safe to call more than once.
  let _idpTreeBuilt = false;
  const buildIdpTree = (idpTree) => {
    if (_idpTreeBuilt || !idpTree || !idpTree.length) return;
    _idpTreeBuilt = true;
    const tree = el("div", { class: "subject-idp-tree" });
    idpTree.forEach(({ group, people }) => {
      const gid = IDGROUP_PREFIX + group;
      if (checks[gid]) return; // already present as a flat row — don't duplicate it in the tree
      const gcb = el("input", { type: "checkbox" });
      gcb.addEventListener("change", () => { updateSummary(); applyFilter(); });
      checks[gid] = gcb;
      const expand = el("button", { class: "ui-btn ui-btn-sm subject-idp-expand", type: "button", text: "▸" });
      const grow = el("label", { class: "asset-check subject-row subject-idp-group" }, [gcb, el("span", { class: "subject-chip" }, [uiBadge(bl({ en: "IdP group", ja: "IdP グループ" }), "ok"), el("span", { class: "subject-chip-label", text: group }), el("span", { class: "subject-idp-count", text: " (" + ((people && people.length) || 0) + ")" })])]);
      const grouprow = el("div", { class: "subject-idp-grouprow" }, [expand, grow]);
      tree.appendChild(grouprow);
      rows.push({ row: grouprow, cb: gcb, label: group, hay: (group + " idp group").toLowerCase() });
      expand.addEventListener("click", () => { expandedGroups[group] = !expandedGroups[group]; expand.textContent = expandedGroups[group] ? "▾" : "▸"; applyFilter(); });
      (people || []).forEach((pp) => {
        const uid = pp.source ? rulePersonKey(pp.source, pp.id) : IDUSER_PREFIX + pp.id;
        if (checks[uid]) {
          // Prefilled on Edit by subject: name them as the tree does, so two sources' people can be told apart.
          if (labelEls[uid] && pp.label) {
            labelEls[uid].textContent = pp.label;
            const r = rows.find((x) => x.cb === checks[uid]);
            if (r) { r.label = pp.label; r.hay = (pp.label + " " + r.hay).toLowerCase(); }
          }
          return;
        }
        const pcb = el("input", { type: "checkbox" });
        pcb.addEventListener("change", () => { updateSummary(); applyFilter(); });
        checks[uid] = pcb;
        const prow = el("label", { class: "asset-check subject-row subject-idp-person" }, [pcb, el("span", { class: "subject-chip" }, [uiBadge(bl({ en: "Person", ja: "ユーザー" }), "off"), el("span", { class: "subject-chip-label", text: pp.label })])]);
        prow.style.display = "none";
        tree.appendChild(prow);
        rows.push({ row: prow, cb: pcb, label: pp.label, hay: (pp.label + " " + group + " person").toLowerCase(), groupName: group });
      });
    });
    (idpTreeHost || list).appendChild(tree); // into the "+ Add person / group" disclosure panel (falls back to the list)
    applyFilter();
  };
  buildIdpTree(opts.idpTree);

  // buildAgentList renders the existing service accounts / AI agents (NHIs) as a checkable list into the
  // "+ Add agent" disclosure panel, so the operator picks an agent instead of having to know + type its id.
  let _agentListBuilt = false;
  const buildAgentList = (nhis) => {
    if (_agentListBuilt || !agentListHost || !nhis || !nhis.length) return;
    _agentListBuilt = true;
    nhis.forEach((n) => {
      const nid = ((n && (n.id || n.name)) || "").trim();
      if (!nid) return;
      const sid = AGENT_PREFIX + nid;
      if (checks[sid]) return;
      const cb = el("input", { type: "checkbox" });
      cb.addEventListener("change", () => { updateSummary(); applyFilter(); if (opts.onAgentChange) opts.onAgentChange(); });
      checks[sid] = cb;
      const lbl = (n.name && n.name !== nid) ? (n.name + " (" + nid + ")") : nid;
      const row = el("label", { class: "asset-check subject-row" }, [cb, el("span", { class: "subject-chip" }, [uiBadge(bl({ en: "Agent", ja: "エージェント" }), "warn"), el("span", { class: "subject-chip-label", text: lbl })])]);
      agentListHost.appendChild(row);
      rows.push({ row, cb, label: lbl, hay: (lbl + " " + nid + " agent").toLowerCase() });
    });
    applyFilter();
  };

  // Identity-group add (source only): reference an IdP group by name → an `idgroup:<name>` subject.
  const ensureIdentityGroup = (name) => {
    name = (name || "").trim();
    if (!name) return null;
    const id = IDGROUP_PREFIX + name;
    if (checks[id]) return checks[id]; // already present
    return addSubjectRow({ id, label: name, kind: "identity" });
  };
  if (opts.identityGroups) {
    // "+ Add person / group" DISCLOSURE: clicking it reveals a focused list of the configured IdP groups (each
    // expandable to its members) to multi-select — plus a free-text field for a group not in the directory.
    const toggle = el("button", { class: "ui-btn ui-btn-sm subject-add-toggle", type: "button", text: bl({ en: "＋ Add person / group ▾", ja: "+ ユーザー・IdP グループを追加 ▾" }) });
    idpTreeHost = el("div", { class: "subject-idp-tree-host" });
    idInput = el("input", { class: "ui-input", type: "text", placeholder: bl({ en: "…or a group name not listed", ja: "一覧にないグループ名を入力…" }) });
    const addBtn = el("button", { class: "ui-btn ui-btn-sm", type: "button", text: bl({ en: "Add", ja: "追加" }) });
    const addNow = () => { const cb = ensureIdentityGroup(idInput.value); if (cb) { cb.checked = true; idInput.value = ""; updateSummary(); applyFilter(); } };
    addBtn.addEventListener("click", addNow);
    idInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addNow(); } });
    // Who a person is on a device (the_person_at_a_steered_device.go): the one assigned to its OS account. Said
    // here because nothing else on the editor would tell an administrator that an unassigned device's person is
    // unknown, and what that does to a rule written for people.
    const personHint = el("p", { class: "ui-field-hint", text: bl({
      en: "Assign a person to a device's OS account in IdP integration, and connections from that account are treated as that person's. Who a connection from a device belongs to is decided by this assignment alone. A connection that cannot be confirmed as anyone's, for example because nothing is assigned, is not let through by an Allow rule with people or IdP groups as the source, even when a person the rule names is in fact using the device. Deny and Authenticate rules still apply to such connections, so that they cannot be stepped around. The IdP groups you can choose are the departments in the imported directory.",
      ja: "「IdP 連携」で端末の OS アカウントにユーザーを割り当てておくと、そのアカウントからの接続をそのユーザーのものとして扱います。端末からの接続が誰のものかは、この割り当てだけで決まります。割り当てがないなどの理由で誰のものか確かめられない接続は、送信元にユーザーや IdP グループを選んだ「許可」のルールでは通しません。ルールで選んだユーザーが実際にその端末を使っていても同じです。「拒否」と「本人確認を求める」のルールは、すり抜けを防ぐため、こうした接続にも適用されます。IdP グループとして選べるのは、取り込んだ名簿の部署です。",
    }) });
    const panel = el("div", { class: "subject-add-panel" }, [personHint, idpTreeHost, el("div", { class: "subject-idadd" }, [idInput, addBtn])]);
    panel.style.display = "none";
    toggle.addEventListener("click", () => { const open = panel.style.display === "none"; panel.style.display = open ? "" : "none"; toggle.textContent = bl({ en: "＋ Add person / group " + (open ? "▴" : "▾"), ja: "+ ユーザー・IdP グループを追加 " + (open ? "▴" : "▾") }); if (open) applyFilter(); });
    picker.appendChild(toggle);
    picker.appendChild(panel);
  }

  // Agent add (source only): reference a service account / AI agent by its NHI id → an `nhi:<id>` subject. A rule
  // whose "who" is an agent governs that automated actor (actor_nhi_id), and can carry a tool boundary.
  const ensureAgent = (id) => {
    id = (id || "").trim();
    if (!id) return null;
    const sid = AGENT_PREFIX + id;
    if (checks[sid]) return checks[sid];
    return addSubjectRow({ id: sid, label: id, kind: "agent" });
  };
  if (opts.agents) {
    // "+ Add agent" DISCLOSURE: reveals a list of the existing service accounts / AI agents (NHIs) to
    // multi-select — plus a free-text field for an agent id not in the registry.
    const toggle = el("button", { class: "ui-btn ui-btn-sm subject-add-toggle", type: "button", text: bl({ en: "＋ Add agent ▾", ja: "+ エージェントを追加 ▾" }) });
    agentListHost = el("div", { class: "subject-agent-host" });
    const agInput = el("input", { class: "ui-input", type: "text", placeholder: bl({ en: "…or an agent id not listed, e.g. ci-bot", ja: "一覧にないエージェントの ID（例：ci-bot）" }) });
    const agBtn = el("button", { class: "ui-btn ui-btn-sm", type: "button", text: bl({ en: "Add", ja: "追加" }) });
    const addAg = () => { const cb = ensureAgent(agInput.value); if (cb) { cb.checked = true; agInput.value = ""; updateSummary(); applyFilter(); if (opts.onAgentChange) opts.onAgentChange(); } };
    agBtn.addEventListener("click", addAg);
    agInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addAg(); } });
    const panel = el("div", { class: "subject-add-panel" }, [agentListHost, el("div", { class: "subject-idadd" }, [agInput, agBtn])]);
    panel.style.display = "none";
    toggle.addEventListener("click", () => { const open = panel.style.display === "none"; panel.style.display = open ? "" : "none"; toggle.textContent = bl({ en: "＋ Add agent " + (open ? "▴" : "▾"), ja: "+ エージェントを追加 " + (open ? "▴" : "▾") }); if (open) applyFilter(); });
    picker.appendChild(toggle);
    picker.appendChild(panel);
  }

  // "+ Add server" (destination only): a destination that is not in the list yet is made here, with the two
  // fields the Groups & Services page asks for, and comes back selected. A first rule used to stop at this
  // picker: its destination had to be created on another page before the rule could name it.
  if (opts.addServer) {
    const toggle = el("button", { class: "ui-btn ui-btn-sm subject-add-toggle", type: "button", text: bl({ en: "＋ Add server ▾", ja: "+ サーバーを追加 ▾" }) });
    const nameIn = el("input", { class: "ui-input", type: "text", placeholder: bl({ en: "Name, e.g. prod database", ja: "名前（例：本番のデータベース）" }) });
    const addrIn = el("input", { class: "ui-input", type: "text", placeholder: bl({ en: "IP, network range, or domain", ja: "IP アドレス・ネットワーク範囲・ドメイン" }) });
    const addBtn = el("button", { class: "ui-btn ui-btn-sm", type: "button", text: bl({ en: "Add", ja: "追加" }) });
    const problem = el("div", { class: "ui-field-hint subject-add-problem", style: "color:#a52434" });
    const addNow = async () => {
      const alias = nameIn.value.trim(), address = addrIn.value.trim();
      problem.textContent = "";
      if (!alias || !address) { problem.textContent = bl({ en: "Enter a name and an address.", ja: "名前とアドレスを入力してください。" }); return; }
      // Said here in the reader's language; the server checks the same thing and its answer is final.
      if (!ruleAddressLooksLikeOne(address)) {
        problem.textContent = bl({
          en: "Give an IP address (10.0.0.10), a network range (10.0.0.0/24), a host name (db.example.com) or a wildcard for the names beneath one (*.example.com).",
          ja: "アドレスには、IP アドレス（10.0.0.10）、ネットワーク範囲（10.0.0.0/24）、ホスト名（db.example.com）、その配下すべてを表すワイルドカード（*.example.com）のいずれかを入力してください。" });
        return;
      }
      addBtn.disabled = true;
      try {
        const r = await apiFetch("POST", "/admin/assets/endpoints", { alias, address, kind: "network", source: "manual", steered: false });
        if (!r.ok || !r.body || !r.body.id) {
          problem.textContent = (r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status);
          return;
        }
        const made = r.body;
        const cb = checks[made.id] || addSubjectRow({ id: made.id, label: made.alias || alias, kind: "endpoint", what: ruleEndpointWhat(made), address: made.address || address });
        // Adding a server here is choosing it. With "Any" on, the new row showed as checked while the rule
        // would still have been saved as "Any" — the picker's answer and its appearance disagreed (review,
        // 2026-11-14). Choosing a destination turns "Any" off, as checking a row by hand requires.
        if (anyCb.checked) { anyCb.checked = false; applyAny(); }
        cb.checked = true;
        nameIn.value = ""; addrIn.value = "";
        updateSummary(); applyFilter();
        if (opts.onServerAdded) opts.onServerAdded(made);
      } catch (e) { problem.textContent = String(e); }
      finally { addBtn.disabled = false; }
    };
    addBtn.addEventListener("click", addNow);
    addrIn.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addNow(); } });
    const panel = el("div", { class: "subject-add-panel" }, [el("div", { class: "subject-idadd" }, [nameIn, addrIn, addBtn]), problem]);
    panel.style.display = "none";
    toggle.addEventListener("click", () => { const open = panel.style.display === "none"; panel.style.display = open ? "" : "none"; toggle.textContent = bl({ en: "＋ Add server " + (open ? "▴" : "▾"), ja: "+ サーバーを追加 " + (open ? "▴" : "▾") }); });
    picker.appendChild(toggle);
    picker.appendChild(panel);
  }

  search.addEventListener("input", applyFilter);
  updateSummary();
  picker.appendChild(anyRow);
  picker.appendChild(search);
  picker.appendChild(list);
  picker.appendChild(summary);
  wrap.appendChild(picker);

  // setSelected prefills the picker (used by Edit). ["*"] turns on the Any wildcard; otherwise the matching
  // endpoint/group checkboxes are checked — and any `idgroup:<name>` id is materialized as an identity row.
  const setSelected = (ids, people) => {
    ids = ids || [];
    // A person named with their source is checked as that person; a subject the rule names alone (written before
    // sources were recorded) stays as it was, marked so, and is kept on save.
    const withSource = new Set();
    (Array.isArray(people) ? people : []).forEach((p) => {
      const source = p && typeof p.source === "string" ? p.source.trim() : "", subject = p && typeof p.subject === "string" ? p.subject.trim() : "";
      if (!source || !subject) return;
      withSource.add(IDUSER_PREFIX + subject);
      const key = rulePersonKey(source, subject);
      if (!checks[key]) addSubjectRow({ id: key, label: subject, kind: "identity" });
      if (checks[key]) checks[key].checked = true;
    });
    if (ids.indexOf(SUBJECT_ANY) >= 0) {
      anyCb.checked = true;
      search.disabled = true;
      rows.forEach((r) => { r.cb.disabled = true; });
      if (idInput) idInput.disabled = true;
      picker.classList.add("any-on");
    } else {
      ids.forEach((id) => {
        if (!checks[id] && id.indexOf(IDGROUP_PREFIX) === 0) ensureIdentityGroup(id.slice(IDGROUP_PREFIX.length));
        if (withSource.has(id)) return;
        if (!checks[id] && id.indexOf(IDUSER_PREFIX) === 0) ensureIdentityUser(id.slice(IDUSER_PREFIX.length), id.slice(IDUSER_PREFIX.length) + bl({ en: " (source not recorded)", ja: "（取り込み元の記録なし）" }));
        if (!checks[id] && id.indexOf(AGENT_PREFIX) === 0) ensureAgent(id.slice(AGENT_PREFIX.length));
        if (checks[id]) checks[id].checked = true;
      });
    }
    updateSummary();
    applyFilter();
  };

  return { el: wrap, setSelected, selected: () => (anyCb.checked ? [SUBJECT_ANY] : Object.keys(checks).filter((id) => checks[id].checked)), setIdpTree: buildIdpTree, setAgentList: buildAgentList };
}


// ruleFlowText is the one-line "who reaches what" for a row. A set with many destinations is stated as a
// count rather than as its members: fifteen internal group identifiers in a monospace run is not a sentence
// anybody reads, and the members are named in the row's own description.
// ruleEndpointWhat says what a catalogue endpoint stands for, from what made it: a published application, a
// device, or a network address an administrator named.
// ruleSourceSubjects is what the Source picker offers: devices, and the groups an administrator made of them.
// A server, a network or a built-in destination group is somewhere traffic goes, not somebody it comes from;
// a rule with one as its source matches no device, and the list offered every one of them. Anything an
// existing rule already names as its source stays in the list, so editing that rule cannot drop it unseen.
function ruleSourceSubjects(subjects, alreadySelected) {
  const keep = new Set(Array.isArray(alreadySelected) ? alreadySelected : []);
  return subjects.filter((s) => keep.has(s.id) || (s.kind === "group" ? !s.builtIn : s.what === "device"));
}

// ruleDefaultPriority is the number a new rule's priority field starts at: ahead of every rule already written
// for the same kind of access. A new rule used to start at 100 — the priority of the rule a new organization
// begins with, "everything allowed" — so a rule saved as offered was listed after it and never decided anything.
//
// ★ AND AHEAD OF THE BUILT-IN ROWS (0.5.2 walk, 2026-12-11). The operator's own organization starts with no rule of
// its own and two built-in allows, one of them HTTPS at priority 100. A first rule offered 100 tied with it, and
// between two allows the built-in wins the tie: a rule that inspected HTTPS or applied a DLP policy to it decided
// nothing for HTTPS, and nothing said so. The built-in rows' priorities count too.
function ruleDefaultPriority(rules, plane, builtinPriorities) {
  const taken = (Array.isArray(rules) ? rules : []).filter((r) => r && r.plane === plane && Number.isFinite(Number(r.priority))).map((r) => Number(r.priority))
    .concat((Array.isArray(builtinPriorities) ? builtinPriorities : []).map(Number).filter(Number.isFinite));
  if (!taken.length) return 100;
  return Math.max(1, Math.min(...taken) - 10);
}

// ruleBuiltinAllowPriorities: the priorities of the built-in rows on Internet Access. A list that cannot be read
// changes only the number first shown in the priority field, as with the authored rules.
async function ruleBuiltinAllowPriorities() {
  try {
    const r = await apiFetch("GET", "/admin/egress-effective-rules");
    if (!r || !r.ok || !r.body || !Array.isArray(r.body.rules)) return [];
    return r.body.rules.filter((e) => e && e.kind === "builtin_default" && e.status !== "disabled").map((e) => Number(e.priority)).filter(Number.isFinite);
  } catch (e) { return []; }
}

// ruleAddressLooksLikeOne is the Console's own first look at an address a rule could match. It lets anything
// with a colon through as a possible IPv6 address; the server is the one that decides.
function ruleAddressLooksLikeOne(address) {
  const a = String(address || "");
  if (!a || /\s/.test(a)) return false;
  if (a.includes(":")) return /^[0-9A-Fa-f:.]+(\/\d{1,3})?$/.test(a);
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(a)) return true;
  return a.length <= 253 && /^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$/.test(a);
}

function ruleEndpointWhat(e) {
  if (!e) return "endpoint";
  if (e.source === "application") return "application";
  if (e.connector) return "connector"; // enrolled like a device, and not one (a_connector_is_not_a_device_in_the_catalog.go)
  if (e.kind === "steered_device") return "device";
  if (e.kind === "network") return "network";
  return "endpoint";
}

function ruleEndpointWhatLabel(what) {
  switch (what) {
    case "application": return bl({ en: "Application", ja: "アプリ" });
    case "device": return bl({ en: "Device", ja: "端末" });
    case "connector": return bl({ en: "Connector", ja: "コネクター" });
    // Named as the screen that adds them names them ("+ Add server"): a domain read as a "Network" (0.5.2 walk).
    case "network": return bl({ en: "Server", ja: "サーバー" });
    default: return bl({ en: "Endpoint", ja: "接続先" });
  }
}

function ruleFlowText(entry) {
  const dest = String(entry.destination_text || "");
  const parts = dest.split(",").map((x) => x.trim()).filter(Boolean);
  const shown = parts.length > 3
    ? bl({ en: parts.length + " destination groups", ja: "宛先のグループ" + parts.length + "件" })
    : parts.length ? parts.map((p) => ruleAnyText(ruleCatalogGroupLabel(p))).join(", ") : ruleAnyText(dest);
  return ruleAnyText(entry.source_text) + " → " + shown + bl({ en: " : ", ja: "：" }) + ruleAnyText(entry.service_text);
}

// The server writes "Any" for an unrestricted side of a rule; it is a word on the screen, so it is translated here.
function ruleAnyText(text) { return text === "Any" ? bl({ en: "Any", ja: "すべて" }) : text; }

// ★ THE RULE EVERY NEW ORGANIZATION STARTS WITH IS NAMED BY THE SERVER, IN ENGLISH (2026-11-04). The name is
// stored, so an administrator can rename it; until they do, it is shown in the reader's language.
// ★ AND THE TWO THE INSTALLER STARTS A DEPLOYMENT WITH (0.5.2 walk, 2026-12-11): they were shown in English on the
// Japanese Internet Access screen.
const STARTING_POSTURE_RULE_NAME = "Everything, allowed and inspected — the rule to narrow first";
const STARTING_RULE_NAMES = {
  [STARTING_POSTURE_RULE_NAME]: "すべて許可・傍受（まず絞り込むべき広いルール）",
  "Allow HTTPS — the rule to narrow first": "HTTPS を許可（まず絞り込むべきルール）",
  "Allow outbound internet — the floor, narrow above it": "インターネットへの接続を許可（最後の受け皿。絞り込みはこれより上で）",
};
function ruleDisplayName(name) {
  if (Object.hasOwn(STARTING_RULE_NAMES, name)) return bl({ en: name, ja: STARTING_RULE_NAMES[name] });
  // A rule Inspection Settings made before 0.5.2 is named "Bypass: <catalog group>" (0.5.2 walk, 2026-12-11).
  const bypass = /^Bypass: ([a-z0-9_]+)$/.exec(String(name || ""));
  if (bypass) {
    const label = ruleCatalogGroupLabel(bypass[1]);
    if (label !== bypass[1]) return bl({ en: "Not inspected: ", ja: "傍受しない：" }) + label;
  }
  return name;
}

// ruleCatalogGroupLabel: a built-in catalog group by its readable name (effective_policy.js keeps the table); a
// name that is not one is returned as it is.
function ruleCatalogGroupLabel(name) {
  return typeof catalogGroupLabel === "function" ? catalogGroupLabel(name) : name;
}

function ruleUnknownOutcome() {
  return bl({en:"The outcome is unconfirmed. Reload the rule list and check it before creating or retrying a rule.",ja:"結果を確認できませんでした。ルールを作成したり、やり直したりする前に、ルールの一覧を再読み込みして確かめてください。"});
}
async function ruleEditorTenant() {
  const r = await apiFetch("GET","/admin/tenant");
  if (!r?.ok || typeof r.body?.tenant_id !== "string" || !r.body.tenant_id) throw new Error(ruleUnknownOutcome());
  return r.body.tenant_id;
}
function validateRuleSave(response, expected, tenant) {
  if (!response?.ok) throw new Error(httpErr(response));
  const saved = response.body;
  if (response.status!==200 || !saved || typeof saved.id!=="string" || !saved.id || saved.tenant_id!==tenant || (expected.id && saved.id!==expected.id)) throw new Error(ruleUnknownOutcome());
  for (const key of ["plane","direction","priority","name","service_id","status","stage","risk_at_least"]) {
    let value = expected[key];
    if (key==="status" && !value) value="active";
    if (key==="stage" && !value) value="enforce";
    if (key==="direction" && expected.plane==="east_west" && !value) value="outbound";
    if ((saved[key] ?? "") !== (value ?? "")) throw new Error(ruleUnknownOutcome());
  }
  for (const key of ["source","destination","allowed_tool_ids","people"]) {
    const want = expected[key] || [];
    if (JSON.stringify(saved[key] || []) !== JSON.stringify(want)) throw new Error(ruleUnknownOutcome());
  }
  const action = Object.assign({},expected.action,{inspection:expected.action?.inspection || "inspect"});
  for (const [key,value] of Object.entries(action)) {
    if (value===false || value===0 || value==="" || value==null) { if (saved.action?.[key] && saved.action[key]!==value) throw new Error(ruleUnknownOutcome()); }
    else if (!ruleExpectedValue(saved.action?.[key],value)) throw new Error(ruleUnknownOutcome());
  }
  return saved;
}

function ruleExpectedValue(actual, expected) {
  if (Array.isArray(expected)) return JSON.stringify(actual) === JSON.stringify(expected);
  if (expected && typeof expected === "object") return actual && Object.entries(expected).every(([key,value]) => ruleExpectedValue(actual[key],value));
  return actual === expected;
}

// rulesLabMode answers whether the deployment runs in lab mode, as GET /admin/session says (lab_mode).
function rulesLabMode() {
  return typeof idpSession !== "undefined" && !!idpSession && idpSession.lab_mode === true;
}
