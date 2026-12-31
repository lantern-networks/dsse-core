"use strict";

// dlpfindings.js — "DLP Findings" (Web & Traffic): the operator-facing visibility view of what Data-Loss
// Prevention has detected in inspected uploads. NON-SECRET throughout — identifier type + count + action + who/
// where + time, never the raw matched value. Backend: GET /admin/dlp-findings (dlp_match findings only —
// inspection events + an aggregated summary). See docs/dlp_vision_and_roadmap.md.

// Historical instance labels came from unverified account hints. Current SWG findings leave the class unknown.
// A built-in identifier by the name the policy editor uses (0.5.2 walk: the policy list read "my_number"; the findings
// did too). A custom identifier or a dataset is its own name, which may be in any language since 0.5.2.
function dlpFindingIdentifierLabel(id) {
  return typeof dlpIdentifierLabel === "function" ? dlpIdentifierLabel(id) : id;
}

// dlpFindingCountText is how many different values were found, or "" for a finding that does not say: before 0.5.4
// every occurrence was counted, and such a number would be read wrongly here. at_least: not all of it was read.
function dlpFindingCountText(f, id) {
  if (f.count_basis !== "different_values") return "";
  const hit = (Array.isArray(f.findings) ? f.findings : []).find((x) => dlpFindingsObject(x) && x.type === id);
  if (!hit || !Number.isSafeInteger(hit.count) || hit.count < 1) return "";
  return hit.at_least ? bl({ en: hit.count + " or more", ja: hit.count + "件以上" }) : bl({ en: String(hit.count), ja: hit.count + "件" });
}

function dlpInstanceBadge(cls) {
  if (cls === "corporate") return uiBadge(bl({ en: "Corporate hint (unverified)", ja: "会社のアカウントの可能性（未検証）" }), "off");
  if (cls === "personal") return uiBadge(bl({ en: "Personal / outside hint (unverified)", ja: "個人・社外のアカウントの可能性（未検証）" }), "off");
  return null;
}

// Source is split into three INDEPENDENT columns — Application, User, Device — each showing the field the flow
// carried, or "—". Device-only steered flows have no corporate session, so User falls back to the OS/signed-in
// identity, Device to the source IP.
function dlpAppCell(f) { return f.source_app ? el("code", { text: f.source_app }) : el("span", { class: "ui-view-desc", text: "—" }); }
// dlpUserCell names who sent the upload. On a steered device whose OS account an administrator assigned to a
// person, that person — by the People directory's name and department when it lists them, the recorded ID
// otherwise — with the OS account beneath, as AI service usage shows it (2026-12-14). Without an assigned person,
// the user the flow carried, then the unverified account hint.
function dlpUserCell(f, dir) {
  if (f.person) {
    // A finding that records the person's source is looked up with it, and only with it: two sources may list one
    // subject for two people (0.5.2).
    const source = typeof f.person_source === "string" ? f.person_source : "";
    const key = source ? (source + "\x1f" + f.person).toLowerCase() : String(f.person).toLowerCase();
    const hit = dir && dir.get(key);
    const label = (n) => source ? (typeof rulePersonLabel === "function" ? rulePersonLabel(n, source) : n + " (" + source + ")") : n;
    const os = f.user_id || f.corporate_user || "";
    const name = hit ? [el("strong", { text: label(hit.name) })].concat(hit.dept ? [el("span", { class: "ui-view-desc", style: "margin-left:6px", text: hit.dept })] : [])
      : [el("span", { text: label(f.person) })];
    return el("span", hit ? { title: f.person } : {}, name.concat(os && os !== f.person ? [el("div", { class: "ui-view-desc", text: os })] : []));
  }
  const u = f.corporate_user || f.user_id;
  return u ? el("span", { text: u }) : f.account ? el("span", { text: f.account + bl({ en: " (unverified hint)", ja: "（未検証）" }) }) : el("span", { class: "ui-view-desc", text: "—" });
}

// dlpPeopleDirectory reads the People directory for the persons named on findings, keyed by id, subject and email
// in lower case. Best effort: a directory that cannot be read, or is another organization's, leaves the IDs as
// recorded.
async function dlpPeopleDirectory(tenant) {
  const dir = new Map();
  try {
    const r = await readPeopleDirectory();
    if (r.ok && r.body?.tenant_id === tenant && Array.isArray(r.body.identities)) {
      r.body.identities.forEach((u) => {
        if (!u || u.tenant_id !== tenant || ["id", "subject", "email", "display_name", "department", "source"].some((k) => u[k] != null && typeof u[k] !== "string")) return;
        const info = { name: u.display_name || u.subject || u.id, dept: u.department || "" };
        if (!info.name) return;
        [u.id, u.subject, u.email].forEach((k) => { if (k) dir.set(k.toLowerCase(), info); });
        if (u.source && u.subject) dir.set((u.source + "\x1f" + u.subject).toLowerCase(), info);
      });
    }
  } catch (_) { /* the IDs stay as recorded */ }
  return dir;
}
function dlpDeviceCell(f) { const dvc = f.device_id || f.source_ip; return dvc ? el("span", { text: dvc }) : el("span", { class: "ui-view-desc", text: "—" }); }

function dlpActionBadge(action) {
  if (action === "block") return uiBadge(bl({ en: "Blocked", ja: "ブロック" }), "danger");
  if (action === "authenticate") return uiBadge(bl({ en: "Upload stopped (401)", ja: "送信を止めた（401）" }), "danger");
  if (action === "warn") return uiBadge(bl({ en: "Warning recorded", ja: "警告を記録" }), "warn");
  if (action === "not_inspected") return uiBadge(bl({ en: "Let through", ja: "そのまま送られた" }), "warn");
  if (action === "observe") return uiBadge(bl({ en: "Observed", ja: "観測" }), "off");
  return uiBadge(action || "—", "off");
}

function dlpFindingsObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function dlpFindingsInvalid() { return bl({en:"Could not load DLP findings correctly. Retry to confirm the results.",ja:"DLP の検出結果を正しく読み込めませんでした。もう一度試してください。"}); }
function dlpFindingsSelection() { return typeof operateTenant === "undefined" ? "" : (operateTenant || ""); }
// dlpFindingsSaid marks a sentence this screen wrote for a read that cannot succeed by trying again (no permission,
// an expired sign-in): it is shown as it is, without the retry.
function dlpFindingsSaid(text) { return Object.assign(new Error(text), { said: true }); }
function dlpFindingsRefused(response, what) {
  if (response?.status === 401) throw dlpFindingsSaid(bl({en:"Your sign-in has expired. Sign in again.",ja:"サインインの有効期限が切れています。もう一度サインインしてください。"}));
  if (response?.status === 403) throw dlpFindingsSaid(bl(what));
}
function dlpFindingsTenant(response) {
  dlpFindingsRefused(response, {en:"This screen requires permission to read the organization (admin.tenant.read).",ja:"テナントの情報を見る権限がないため、この画面を使えません。"});
  if (!response?.ok || response.status !== 200 || !dlpFindingsObject(response.body) ||
      typeof response.body.tenant_id !== "string" || !response.body.tenant_id.trim()) throw new Error(dlpFindingsInvalid());
  return response.body.tenant_id;
}
function dlpFindingsBody(response, tenant) {
  const body = response?.body, count = v => Number.isSafeInteger(v) && v >= 0;
  if (dlpFindingsTenant(response) !== tenant || body.schema_version !== "admin_dlp_findings.v1" ||
      body.no_secret_attestation !== true || !Array.isArray(body.findings) || !dlpFindingsObject(body.summary)) throw new Error(dlpFindingsInvalid());
  const sum = body.summary;
  if (!count(sum.total) || !count(sum.returned) || !count(sum.blocked) || sum.returned !== body.findings.length ||
      sum.returned > sum.total || sum.blocked > sum.total) throw new Error(dlpFindingsInvalid());
  for (const key of ["by_identifier", "by_action", "by_destination"]) {
    if (!dlpFindingsObject(sum[key]) || Object.values(sum[key]).some(v => !count(v) || v > sum.total)) throw new Error(dlpFindingsInvalid());
  }
  const seen = new Set();
  for (const row of body.findings) {
    if (!dlpFindingsObject(row) || typeof row.id !== "string" || !row.id || seen.has(row.id) ||
        typeof row.timestamp !== "string" || !Number.isFinite(Date.parse(row.timestamp)) || typeof row.action !== "string" ||
        (row.identifier_types !== null && (!Array.isArray(row.identifier_types) || row.identifier_types.some(id => typeof id !== "string" || !id)))) throw new Error(dlpFindingsInvalid());
    seen.add(row.id);
    for (const key of ["destination", "source_app", "user_id", "device_id", "corporate_user", "person", "account", "source_ip", "instance_class", "rule_id", "reason"]) {
      if (row[key] !== undefined && typeof row[key] !== "string") throw new Error(dlpFindingsInvalid());
    }
  }
  return body;
}

async function renderDLPFindingsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, el("div", {}, [
    el("h2", { class: "ui-view-title", text: bl({ en: "DLP Findings", ja: "DLP の検出結果" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "What Data-Loss Prevention detected in inspected uploads — identifier type, count, and the action taken. The raw value is never shown or stored.",
      ja: "DLP がアップロードを検査して見つけたものを、識別子の種類、件数、実行した動作とともに表示します。見つけた値そのものは、表示も保存もしません。",
    }) }),
  ])));
  const section = el("div", {});
  content.appendChild(section);
  let _filter = "";
  const fresh = freshRender(content);
  const current = () => fresh() && content.isConnected !== false && section.isConnected !== false;

  // The policy that caught a finding, by name. A finding keeps only an ID, which the screen showed raw when the
  // policy had since been deleted ("policy: rule-egress-…" or "dlpp_…"); it says the policy was deleted now, or
  // that the names could not be read, with the ID kept as a tooltip. Findings themselves stay valid either way.
  async function policyNames(tenant) {
    const names = Object.create(null);
    let read = false;
    try {
      const r = await apiFetch("GET", "/admin/dlp-policies");
      if (r.ok && Array.isArray(r.body?.policies)) {
        read = true;
        for (const p of r.body.policies) {
          if (p && p.tenant_id === tenant && typeof p.id === "string" && typeof p.name === "string") names[p.id] = p.name || p.id;
        }
      }
    } catch (_) { /* Without the names, each finding says so. */ }
    return { names, read };
  }

  async function load() {
    if (!current()) return;
    const latest = freshRender(section), selected = dlpFindingsSelection();
    const active = () => current() && latest();
    uiState(section, "loading");
    const suffix = _filter ? "?identifier=" + encodeURIComponent(_filter) : "";
    let body, names, people;
    try {
      const [response, organization] = await Promise.all([
        apiFetch("GET", "/admin/dlp-findings" + suffix, undefined, "control"), apiFetch("GET", "/admin/tenant"),
      ]);
      if (!active()) return;
      dlpFindingsRefused(response, {en:"You do not have permission to see DLP findings.",ja:"DLP の検出結果を見る権限がありません。"});
      const tenant = dlpFindingsTenant(organization);
      if (selected !== dlpFindingsSelection() || (selected && selected !== tenant)) throw new Error(dlpFindingsInvalid());
      body = dlpFindingsBody(response, tenant);
      names = body.findings.length ? await policyNames(tenant) : { names: Object.create(null), read: true };
      people = body.findings.some((f) => f.person) ? await dlpPeopleDirectory(tenant) : new Map();
      if (!active()) return;
      if (selected !== dlpFindingsSelection()) throw new Error(dlpFindingsInvalid());
    } catch (e) {
      if (active()) {
        if (e && e.said) uiState(section, "error", e.message);
        else uiState(section, "error", dlpFindingsInvalid(), {label:bl({en:"Retry",ja:"再試行"}),onClick:load});
      }
      return;
    }
    section.innerHTML = "";
    const sum = body.summary, findings = body.findings, byId = sum.by_identifier;

    // Counts are events, not occurrences or the sum of overlapping identifier types.
    const stopped401 = sum.by_action.authenticate || 0;
    const unread = sum.by_action.not_inspected || 0, detected = sum.total - unread;
    const chips = [el("span", { class: "ui-view-desc", text: bl({
      en: detected + " events · " + sum.blocked + " blocked" + (stopped401 ? " · " + stopped401 + " uploads stopped (401)" : "") + (unread ? " · " + unread + " files not inspected" : "") + " · Showing " + sum.returned + " · ",
      ja: "検出" + detected + "件（ブロック" + sum.blocked + "件" + (stopped401 ? "、送信を止めた" + stopped401 + "件" : "") + "）" + (unread ? "、検査できなかったファイル" + unread + "件" : "") + "。" + sum.returned + "件を表示しています",
    }) })];
    const allChip = el("button", { class: "ui-btn ui-btn-sm" + (_filter ? "" : " ui-btn-primary"), text: bl({ en: "All", ja: "すべて" }), onClick: () => { _filter = ""; load(); } });
    chips.push(allChip);
    Object.keys(byId).sort().forEach((id) => {
      chips.push(el("button", { class: "ui-btn ui-btn-sm" + (_filter === id ? " ui-btn-primary" : ""), text: dlpFindingIdentifierLabel(id) + " (" + byId[id] + ")", onClick: () => { _filter = (_filter === id ? "" : id); load(); } }));
    });
    section.appendChild(el("div", { class: "ui-toolbar" }, chips));

    if (!findings.length) {
      section.appendChild(emptyBox(_filter
        ? bl({ en: "No findings for this identifier.", ja: "この識別子の検出結果はありません。" })
        : bl({ en: "No DLP detections yet. Detections appear here once an Internet Access rule selects a DLP policy and an upload contains what the policy detects.", ja: "DLP の検出結果はまだありません。「インターネットアクセス」のルールで DLP ポリシーを選ぶと、そのポリシーで検出したものがここに表示されます。" })));
      return;
    }

    section.appendChild(simpleTable(
      [bl({ en: "Time", ja: "日時" }), bl({ en: "Identifiers", ja: "識別子" }), bl({ en: "Action", ja: "動作" }), bl({ en: "Application", ja: "アプリ" }), bl({ en: "User", ja: "ユーザー" }), bl({ en: "Device", ja: "端末" }), bl({ en: "Destination", ja: "宛先" })],
      findings.map((f) => {
        const idents = (f.identifier_types || []);
        const identCell = idents.length
          ? el("span", {}, idents.map((id) => {
            const count = dlpFindingCountText(f, id);
            return uiBadge(dlpFindingIdentifierLabel(id) + (count ? bl({ en: ": ", ja: "：" }) + count : ""), "warn");
          }))
          : f.action === "not_inspected" ? el("span", { text: f.reason === "too_large"
            ? bl({ en: "Not inspected: the file is too large", ja: "検査できず：大きすぎるファイル" })
            : bl({ en: "Not inspected: the file could not be read", ja: "検査できず：中身を読めないファイル" }) })
          : el("span", { class: "ui-view-desc", text: "—" });
        // Destination cell = host + (corporate/personal badge when the account instance was classified).
        const instBadge = f.company_account === true ? uiBadge(bl({ en: "Company account", ja: "会社のアカウント" }), "ok") : dlpInstanceBadge(f.instance_class);
        const destCell = el("div", {}, [
          f.destination ? el("div", {}, el("code", { text: f.destination })) : el("div", { class: "ui-view-desc", text: "—" }),
          instBadge ? el("div", {}, instBadge) : null,
        ]);
        // Action + the catching DLP policy, shown by NAME (rule_id holds the policy id; hover reveals the id).
        const policyText = names.names[f.rule_id] ? bl({ en: "policy: ", ja: "ポリシー：" }) + names.names[f.rule_id]
          : names.read ? bl({ en: "policy: deleted", ja: "ポリシー：削除済み" }) : bl({ en: "policy: name not loaded", ja: "ポリシー：名前を読み込めませんでした" });
        // A policy this reader can read opens in DLP Policies (0.5.2); a deleted or unread one stays as words.
        const policyLink = names.names[f.rule_id] && typeof dlpPoliciesOpen === "function"
          ? el("a", { href: "#", "data-dlp-policy": f.rule_id, text: policyText, onClick: (e) => { if (e && e.preventDefault) e.preventDefault(); dlpPoliciesOpen(f.rule_id); } })
          : null;
        const actionCell = el("div", {}, [
          el("div", {}, dlpActionBadge(f.action)),
          f.rule_id ? (policyLink ? el("div", { class: "ui-view-desc", style: "font-size:0.85em", title: f.rule_id }, policyLink)
            : el("div", { class: "ui-view-desc", style: "font-size:0.85em", title: f.rule_id, text: policyText })) : null,
        ]);
        return [
          el("span", { class: "ui-view-desc", text: f.timestamp ? window.dsseFormatTime(f.timestamp, { second: "2-digit" }) : "—" }),
          identCell,
          actionCell,
          dlpAppCell(f),
          dlpUserCell(f, people),
          dlpDeviceCell(f),
          destCell,
        ];
      })
    ));
  }
  return load();
}
