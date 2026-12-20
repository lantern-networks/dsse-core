"use strict";

// aiinsights.js — two distinct surfaces that used to be merged under one confusing "AI Insights" view:
//
//   1. renderAiServiceUsageView  — AI-service *visibility/governance*: which AI SaaS your users
//      reached THROUGH the SSE, and how it was governed. Backend: GET /admin/ai-usage-report.
//      (This is about monitoring others' AI usage. No LLM involved.)

const _AI_PLANE = "control";

// ---- 1. AI service usage (visibility / governance) -----------------------------------------

// The period the AI usage view is showing. Module-level so switching periods does not reset on re-render, and
// so it is the ONE place the view's window is decided — the report used to be a fixed 7 days that no screen
// printed, which meant a report cut short by the row cap looked exactly like a quiet week.
let _aiUsagePeriod = "7d";

function aiUsageSelection() { return typeof operateTenant === "string" ? operateTenant : ""; }
function aiUsageInvalid() { return bl({ en: "Could not verify the AI usage report. Retry to confirm usage.", ja: "AI サービスの利用状況を正しく読み込めませんでした。もう一度試してください。" }); }
function aiUsageReadFailure(status) {
  return bl(status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to view AI service usage.", ja: "AI サービスの利用状況を見る権限がありません。" }
    : { en: "The AI usage report could not be loaded.", ja: "AI サービスの利用状況を読み込めませんでした。" });
}
// aiUsageCoverageNote: the range the numbers cover, in the reader's language and the tenant's clock, like every other
// time on screen. The shared note wrote it in the browser's locale and zone ("Sep 17 – Sep 18" on a Japanese screen).
function aiUsageCoverageNote(coverage) {
  if (!coverage || !coverage.from || !coverage.to) return null;
  const format = (v, zone) => (typeof window !== "undefined" && typeof window.dsseFormatTime === "function")
    ? window.dsseFormatTime(v, zone ? undefined : { timeZoneName: undefined }) : String(v);
  const span = bl({ en: format(coverage.from, false) + " – " + format(coverage.to, true), ja: format(coverage.from, false) + "〜" + format(coverage.to, true) });
  const parts = [el("strong", { text: span })];
  if (coverage.truncated) {
    // The row limit decided the range: the range that is real first, then why it is not the one asked for.
    parts.push(el("span", { text: bl({ en: " · limit reached: older activity is not included", ja: "。件数の上限に達したため、これより前の利用は含まれていません。" }) }));
  } else if (coverage.retained_from) {
    parts.push(el("span", { text: bl({ en: " · records begin " + format(coverage.retained_from, true), ja: "。" + format(coverage.retained_from, true) + " より前の記録はありません。" }) }));
  }
  return el("div", { class: "ui-view-desc" }, parts);
}
// aiPersonalAccount: an AI account on a consumer mail provider. The same list and rule as the report's own
// (ai_visibility.go personalEmailDomains / classifyUserIdentity): a corporate user signed into an assistant with such
// an account is shadow AI as much as a row whose identity is one, and the badge marked only the second.
const AI_PERSONAL_EMAIL_DOMAINS = new Set(["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
  "ymail.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "aol.com", "gmx.com"]);
function aiPersonalAccount(account) {
  const v = String(account || "").trim(), at = v.lastIndexOf("@");
  return at > 0 && at < v.length - 1 && AI_PERSONAL_EMAIL_DOMAINS.has(v.slice(at + 1).toLowerCase());
}
function aiUsageBody(response, tenant, period) {
  const d = response?.body, object = v => v !== null && typeof v === "object" && !Array.isArray(v);
  const count = v => Number.isSafeInteger(v) && v >= 0;
  const date = v => typeof v === "string" && Number.isFinite(Date.parse(v));
  const invalid = () => { throw new Error(aiUsageInvalid()); };
  if (!response?.ok || response.status !== 200 || !object(d) || d.schema_version !== "admin_ai_usage_report.v2" ||
      d.tenant_id !== tenant || d.no_secret_attestation !== true || !date(d.generated_at) ||
      !Array.isArray(d.services) || !Array.isArray(d.by_activity)) invalid();
  for (const key of ["total_ai_sessions", "total_ai_accesses", "total_ai_messages", "total_bytes_sent", "total_bytes_received"]) {
    if (!count(d[key])) invalid();
  }
  const w = d.window, c = d.coverage;
  if (!object(w) || w.requested !== period || !date(w.from) || !date(w.to) || Date.parse(w.from) >= Date.parse(w.to) ||
      !object(c) || !["rows", "aggregate"].includes(c.source) || !date(c.from) || !date(c.to) ||
      Date.parse(c.from) < Date.parse(w.from) || Date.parse(c.from) > Date.parse(c.to) || c.to !== w.to ||
      !count(c.rows) || !count(c.row_cap) || typeof c.truncated !== "boolean" ||
      (c.retained_from !== undefined && (!date(c.retained_from) || Date.parse(c.retained_from) > Date.parse(c.to)))) invalid();
  const ids = new Set();
  for (const s of d.services) {
    if (!object(s) || typeof s.saas_application_id !== "string" || !s.saas_application_id || ids.has(s.saas_application_id) ||
        typeof s.name !== "string" || ["sessions", "access_count", "messages", "bytes_sent", "bytes_received"].some(k => !count(s[k]))) invalid();
    ids.add(s.saas_application_id);
  }
  for (const a of d.by_activity) {
    if (!object(a) || ["sessions", "accesses", "messages", "bytes_sent", "bytes_received"].some(k => !count(a[k]))) invalid();
    for (const k of ["identity", "identity_type", "corporate_user", "device", "app", "ai_account", "ai_email", "ai_name", "service"]) {
      if (typeof a[k] !== "string") invalid();
    }
    // Present only when the OS account is not the person itself, and absent from an Edge that predates it.
    if (a.os_account !== undefined && typeof a.os_account !== "string") invalid();
    // Present only when the record names the person's source, and absent from an Edge that predates it.
    if (a.corporate_user_source !== undefined && typeof a.corporate_user_source !== "string") invalid();
  }
  // Service sessions union wall-clock buckets, so activity sessions need not sum
  // to the service total. Additive counters must still agree, even for zero rows.
  for (const [total, service, activity] of [["total_ai_accesses", "access_count", "accesses"], ["total_ai_messages", "messages", "messages"], ["total_bytes_sent", "bytes_sent", "bytes_sent"], ["total_bytes_received", "bytes_received", "bytes_received"]]) {
    if (d.services.reduce((n, s) => n + s[service], 0) !== d[total] || d.by_activity.reduce((n, a) => n + a[activity], 0) !== d[total]) invalid();
  }
  if (d.services.reduce((n, s) => n + s.sessions, 0) !== d.total_ai_sessions) invalid();
  return d;
}

function renderAiServiceUsageView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "AI service usage", ja: "AI サービスの利用" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "Which AI services your users reached through DSSE, and who used them.", ja: "DSSE を経由して使われた AI サービスと、それを使ったユーザーを表示します。" }) }),
    ]),
    el("div", { style: "display:flex;gap:8px;align-items:center" }, [
      uiPeriodSegment(_aiUsagePeriod, (v) => { _aiUsagePeriod = v; renderAiServiceUsageView(content); }),
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderAiServiceUsageView(content) }),
    ]),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  return loadAiUsage(host, _aiUsagePeriod);
}

async function loadAiUsage(host, period = _aiUsagePeriod) {
  if (host.isConnected === false) return;
  const selection = aiUsageSelection(), fresh = freshRender(host);
  const current = () => fresh() && host.isConnected !== false && selection === aiUsageSelection();
  uiState(host, "loading");
  let d;
  // apiFetch routes this report to the control plane so usage in other regions
  // remains visible when an agent fails over or this Console is opened elsewhere.
  try {
    const path = "/admin/ai-usage-report?window=" + encodeURIComponent(period) + (selection ? "&expected_tenant_id=" + encodeURIComponent(selection) : "");
    const [r, organization] = await Promise.all([apiFetch("GET", path, undefined, _AI_PLANE), apiFetch("GET", "/admin/tenant", undefined, _AI_PLANE)]);
    if (!current()) return;
    if (!r.ok) throw new Error(aiUsageReadFailure(r.status));
    const tenant = organization?.body?.tenant_id;
    if (!organization?.ok || organization.status !== 200 || typeof tenant !== "string" || !tenant.trim() || (selection && selection !== tenant)) throw new Error(aiUsageInvalid());
    d = aiUsageBody(r, tenant, period);
  }
  catch (e) {
    if (!current()) return;
    // This screen's own sentences pass through; a network failure is a report that did not load.
    const said = e && [aiUsageInvalid(), aiUsageReadFailure(401), aiUsageReadFailure(403), aiUsageReadFailure(0)].includes(e.message) ? e.message : aiUsageReadFailure(0);
    uiState(host, "error", said, { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadAiUsage(host, period) });
    return;
  }
  // Attribution enrichment (P2): join the corporate_user against the People directory so the report shows a
  // display name + department, not a raw id/subject. The directory lives on the control plane (durable, synced);
  // best-effort — a miss falls back to the raw id, so the report never breaks if the directory is empty.
  // A person whose source the record names is looked up by that source and subject only: another source's person
  // with the same subject is someone else (bySource).
  const dir = new Map(), bySource = new Map();
  try {
    const hr = await apiFetch("GET", "/admin/human-identities", undefined, _AI_PLANE);
    if (hr.ok && hr.body?.tenant_id === d.tenant_id && Array.isArray(hr.body.identities)) {
      hr.body.identities.forEach((u) => {
        if (!u || u.tenant_id !== d.tenant_id || ["id", "subject", "email", "display_name", "department", "source"].some(k => u[k] != null && typeof u[k] !== "string")) return;
        const info = { name: u.display_name || u.subject || u.id, dept: u.department || "" };
        if (!info.name) return;
        [u.id, u.subject, u.email].forEach((k) => { if (k) dir.set(k.toLowerCase(), info); });
        if (u.source && u.subject) bySource.set(u.source + "\u0000" + u.subject, info);
      });
    }
  } catch (e) { /* directory optional */ }
  if (!current()) return;
  host.innerHTML = "";
  const stat = (label, val) => el("div", { style: "display:inline-block;margin-right:28px" }, [el("div", { class: "ui-view-desc", text: label }), el("div", { style: "font-size:22px;font-weight:650", text: String(val) })]);
  // Every label over a session count carries the same unit: the edge counts distinct 30-minute wall-clock
  // windows (sessionBucket in ai_visibility.go), not requests. "Sessions" alone is ambiguous.
  const tiles = [stat(bl({ en: "AI sessions · 30 min", ja: "AI のセッション（30分単位）" }), d.total_ai_sessions || 0), stat(bl({ en: "Sent to AI", ja: "AI への送信" }), fmtBytes(d.total_bytes_sent)), stat(bl({ en: "Received", ja: "受信" }), fmtBytes(d.total_bytes_received))];
  host.appendChild(el("div", { style: "margin:6px 0 16px" }, tiles));
  // What range these numbers actually cover — which is not always the period selected above.
  const cov = aiUsageCoverageNote(d.coverage);
  if (cov) host.appendChild(el("div", { style: "margin:-8px 0 16px" }, [cov]));

  const services = d.services || [];
  if (services.length) {
    host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "AI services", ja: "AI サービス" }) }));
    // The unit belongs in the column header, not in a paragraph above it.
    host.appendChild(simpleTable([bl({ en: "Service", ja: "サービス" }), bl({ en: "Sessions · 30 min", ja: "セッション（30分単位）" }), bl({ en: "Sent", ja: "送信" }), bl({ en: "Received", ja: "受信" })], services.map((s) => [
      el("strong", { text: s.name || "—" }), el("span", { text: String(s.sessions ?? 0) }), el("span", { text: fmtBytes(s.bytes_sent) }), el("span", { class: "ui-view-desc", text: fmtBytes(s.bytes_received) }),
    ])));
  } else {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No AI service accesses recorded yet.", ja: "AI サービスへのアクセスの記録はまだありません。" }) }));
  }

  const acts = d.by_activity || [];
  if (acts.length) {
    host.appendChild(el("h3", { class: "ui-field-label", style: "margin-top:20px", text: bl({ en: "Who is using which AI", ja: "誰がどの AI を使っているか" }) }));
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "AI names and emails are unverified request hints. They do not prove the signed-in SaaS account or exempt traffic from DLP.", ja: "AI サービス上の名前とメールアドレスは、通信から読み取った未検証の情報です。SaaS にサインインしたアカウントの証明にはなりません。会社のアカウントに見えても、DLP の対象から外れることはありません。" }) }));
    let prevWho = null;
    host.appendChild(simpleTable(
      [bl({ en: "Logged-in user", ja: "サインインしたユーザー" }), bl({ en: "Device", ja: "端末" }), bl({ en: "App", ja: "アプリ" }), bl({ en: "AI name hint", ja: "AI サービス上の名前（未検証）" }), bl({ en: "AI email hint", ja: "AI サービス上のメール（未検証）" }), bl({ en: "AI service", ja: "AI サービス" }), bl({ en: "Sessions · 30 min", ja: "セッション（30分単位）" }), bl({ en: "Sent", ja: "送信" }), bl({ en: "Received", ja: "受信" })],
      acts.map((a) => {
        // identity can be an unverified token-derived account. Only corporate_user may identify a directory user.
        const who = a.corporate_user || "—";
        const source = a.corporate_user_source || "";
        const whoKey = who + "\u0000" + source;
        const showWho = whoKey !== prevWho; prevWho = whoKey;
        // P2: show the directory display name (+ department) for the corporate_user; keep the raw id as a tooltip.
        // With the person's source recorded, the name is that source's person's, and the source follows it.
        const hit = !a.corporate_user ? null : source ? bySource.get(source + "\u0000" + a.corporate_user) : dir.get(String(a.corporate_user).toLowerCase());
        const named = (n) => source ? rulePersonLabel(n, source) : n;
        // A steered device's OS account, assigned to this person on the IdP screen, sits under the name: the
        // person is who the rules judged, the account is where the traffic came from.
        const osLine = a.os_account ? [el("div", { class: "ui-view-desc", text: a.os_account })] : [];
        const whoCell = !showWho ? el("span", {}, osLine)
          : hit ? el("span", { title: who }, [el("strong", { text: named(hit.name) })].concat(hit.dept ? [el("span", { class: "ui-view-desc", style: "margin-left:6px", text: hit.dept })] : [], osLine))
          : osLine.length ? el("span", {}, [el("strong", { text: a.corporate_user ? named(who) : who })].concat(osLine)) : el("strong", { text: a.corporate_user ? named(who) : who });
        // Name + Email as their own columns; blank when this AI service does not expose that field.
        const aiName = a.ai_name || (a.ai_account && !/@/.test(a.ai_account) ? a.ai_account : "");
        const aiEmail = a.ai_email || (/@/.test(a.ai_account || "") ? a.ai_account : "");
        // A personal account on a corporate assistant is the governance signal on this table, and it used to be
        // conveyed by a paragraph telling the reader to look for an "@gmail"-shaped address. Mark the row instead.
        const emailCell = el("span", { class: "ui-mono", text: aiEmail });
        const accountCell = a.identity_type === "user_personal" || aiPersonalAccount(aiEmail) || aiPersonalAccount(a.ai_account)
          ? el("span", {}, [emailCell, el("span", { style: "margin-left:8px" }, [uiBadge(bl({ en: "Possible shadow AI", ja: "シャドー AI の可能性" }), "warn")])])
          : emailCell;
        return [
          whoCell,
          el("span", { class: "ui-view-desc", text: a.device || "—" }),
          el("span", { class: "ui-view-desc", text: a.app || "—" }),
          el("span", { text: aiName }),
          accountCell,
          el("span", { text: a.service || "—" }),
          el("span", { class: "ui-view-desc", text: String(a.sessions ?? 0) }),
          el("span", { class: "ui-view-desc", text: fmtBytes(a.bytes_sent) }),
          el("span", { class: "ui-view-desc", text: fmtBytes(a.bytes_received) }),
        ];
      })
    ));
  }
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}

function aiIdentityTypeLabel(t) {
  return ({
    user: bl({ en: "user", ja: "ユーザー" }),
    user_personal: bl({ en: "personal (shadow AI)", ja: "個人のアカウント（シャドー AI）" }),
    user_opaque: bl({ en: "unresolved id", ja: "特定できない ID" }),
    ai_agent: bl({ en: "AI agent", ja: "AI エージェント" }),
    device: bl({ en: "device", ja: "端末" }),
    source_ip: bl({ en: "source IP", ja: "送信元 IP" }),
    unattributed: bl({ en: "unattributed", ja: "不明" }),
  })[t] || t || "—";
}

// ---- 2. Operations assistant (explains YOUR access decisions) ------------------------------
