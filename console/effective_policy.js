"use strict";

// effective_policy.js — two views on the shared ui.js primitives (product-quality pattern, see
// docs/console_ux_design_direction.md):
//   • renderEffectivePolicyView   — "Policy decision check" Explains, for a destination, the full precedence-
//     ordered decision basis: every rule that competes (your rules AND built-in policies you never authored),
//     with the winner and overridden matches marked, plus whether the connection is decrypted or passed
//     through and why. Backed by GET /admin/effective-policies and GET /admin/effective-policy.
//   • renderInspectionPostureView — "Inspection Settings" Surfaces the otherwise-invisible default: does the
//     Edge decrypt every steered HTTPS flow or only an allowlist, the trusted never-decrypt list, and the
//     SaaS bypass groups. Read + configurable. Backed by GET/POST /admin/inspection-posture (+ egress
//     rules for the SaaS bypass toggles).
//
// Loaded after app.js / ui.js (el, uiState, uiBadge, uiToast, uiConfirm, uiField, simpleTable, bl, apiFetch,
// escapeHtml in scope). app.js dispatches here for custom: "effective" and custom: "posture".

// --- shared label / badge helpers --------------------------------------------------------------------------

// A rule that asks for sign-in is "Verify" on Internet Access, and its compiled policy decides
// require_reauthentication: one word for both, as there.
function epDecisionLabel(d) {
  return ({
    allow: bl({ en: "Allow", ja: "許可" }),
    deny: bl({ en: "Deny", ja: "拒否" }),
    authenticate: bl({ en: "Verify", ja: "本人確認" }),
    require_reauthentication: bl({ en: "Verify", ja: "本人確認" }),
  })[d] || d || "—";
}

function epDecisionKind(d) {
  if (d === "allow") return "ok";
  if (d === "deny") return "danger";
  if (d === "require_reauthentication" || d === "authenticate") return "warn";
  return "off";
}

function epDecisionBadge(d) { return uiBadge(epDecisionLabel(d), epDecisionKind(d)); }

// epRuleOrigin says where a row's rule came from and where it is changed (0.5.2): a rule written on Internet Access
// (or Connector Access), one Inspection Settings made when a service was set not to be inspected (an ordinary
// Internet Access rule at its priority, named "Bypass: <group>"), one made for a site approved on Sites to Bypass,
// a built-in rule, or a policy added through the API, which no screen holds. ruleID is the rule to open.
function epRuleOrigin(entry, names) {
  if (entry.source === "built_in") return { kind: "built_in", plane: "egress", ruleID: "" };
  const m = entry.name && entry.name.match(/^Authored\s+(egress|east[\s-]?west)\s+rule\s+(.+)$/i);
  if (!m) return { kind: "api", plane: "", ruleID: "" };
  const ruleID = m[2].trim();
  if (!/^egress$/i.test(m[1])) return { kind: "connector_access", plane: "east_west", ruleID };
  if (ruleID.startsWith("certpin-rule-")) return { kind: "sites_to_bypass", plane: "egress", ruleID };
  const name = names && Object.hasOwn(names, ruleID) ? names[ruleID] : "";
  if (/^Bypass: /.test(name) && Number(entry.priority) === POSTURE_BYPASS_PRIORITY) return { kind: "inspection_settings", plane: "egress", ruleID };
  return { kind: "internet_access", plane: "egress", ruleID };
}
const EP_ORIGINS = {
  internet_access: [{ en: "Your rule", ja: "作成したルール" }, "ok"],
  connector_access: [{ en: "Your rule", ja: "作成したルール" }, "ok"],
  inspection_settings: [{ en: "Made by Inspection Settings", ja: "「傍受の設定」で作成" }, "off"],
  sites_to_bypass: [{ en: "Added from Sites to Bypass", ja: "「傍受しないサイト」で登録" }, "off"],
  built_in: [{ en: "Built-in", ja: "組み込み" }, "off"],
  api: [{ en: "Added through the API", ja: "API で追加" }, "off"],
};
function epOriginBadge(origin) {
  const [words, kind] = EP_ORIGINS[origin.kind] || EP_ORIGINS.api;
  return uiBadge(bl(words), kind);
}
// epOriginLink opens the screen that holds the rule — its editor, where the reader may change it — or null when no
// screen holds it. Built-in rules are listed, and turned on or off, on Internet Access too.
function epOriginLink(origin) {
  if (origin.kind === "api" || typeof rulesOpen !== "function") return null;
  const words = origin.plane === "east_west" ? { en: "Open Connector Access", ja: "「コネクター経由のアクセス」を開く" } : { en: "Open Internet Access", ja: "「インターネットアクセス」を開く" };
  // A site's rule is one of many shown together on Internet Access; the list opens, not an editor.
  const id = origin.kind === "built_in" || origin.kind === "sites_to_bypass" ? "" : origin.ruleID;
  return el("a", { href: "#", class: "ui-view-desc", style: "display:block;font-size:0.85em", text: bl(words),
    onClick: (e) => { if (e && e.preventDefault) e.preventDefault(); rulesOpen(origin.plane, id); } });
}

function epStatusBadge(status) {
  const disabled = status === "disabled";
  return uiBadge(disabled ? bl({ en: "Disabled", ja: "無効" }) : bl({ en: "Active", ja: "有効" }), disabled ? "off" : "ok");
}

function epMatchBadge(e) {
  if (e.winner) return uiBadge(bl({ en: "Winner", ja: "適用" }), "ok");
  if (e.shadowed) return uiBadge(bl({ en: "Overridden", ja: "不採用" }), "warn");
  if (e.matched) return uiBadge(bl({ en: "Matched", ja: "一致" }), "off");
  return el("span", { class: "ui-view-desc", text: "—" });
}

// epIsImplName flags a backend-supplied name that leaks internal codenames / implementation language (a programme codename,
// "decrypt-all", "LOWEST precedence", …) or the compiler's "Authored egress rule <id>" placeholder, so it is
// never shown verbatim as a user-facing heading. Mirrors rules.js hasImplJargon.
function epIsImplName(name) {
  if (!name) return true;
  return /\bTrack\s+[A-Z]\b/.test(name)
    || /decrypt-all|lowest precedence|default fallback|catch-all/i.test(name)
    || /^Authored\s+(?:egress|east[\s-]?west)\s+rule\b/i.test(name);
}

// epAuthoredID recovers the operator's original rule id (e.g. rule-45, certpin-rule-…) from the compiler's
// "Authored egress rule <id>" name, so the recognizable id — not the internal compiled policy id — is shown as
// the small <code> handle.
function epAuthoredID(name) {
  const m = name && name.match(/^Authored\s+(?:egress|east[\s-]?west)\s+rule\s+(.+)$/i);
  return m ? m[1].trim() : "";
}

// epRuleHost pulls a human destination host from a row if the backend carries one (defensive: today's
// effective-policy rows do not, so this normally yields "").
function epRuleHost(entry) {
  const d = entry.host || entry.destination;
  if (Array.isArray(d)) { const h = d.find((x) => x && x !== "*"); return h || ""; }
  return d && d !== "*" ? d : "";
}

// epRuleHeading derives a human-readable heading for a policy / trace row, in order: (0) for a rule compiled from
// Internet Access, the name it was given there (names, from epLoadRuleNames); (1) the backend name when it
// carries no implementation jargon, in the reader's language where Internet Access has it; (2) "Rule for <host>"
// when a destination host is available; (3) the fixed "Default: all internet access" for built-in defaults whose
// name was jargon; (4) "(unnamed rule)". The raw id is kept as the cell's tooltip by epPolicyCell.
function epRuleHeading(entry, names) {
  const ruleID = epAuthoredID(entry.name);
  if (ruleID && names && Object.hasOwn(names, ruleID)) {
    return names[ruleID] ? epReaderName(names[ruleID]) : bl({ en: "(unnamed rule)", ja: "（名前のないルール）" });
  }
  if (entry.name && !epIsImplName(entry.name)) return epReaderName(entry.name);
  const host = epRuleHost(entry);
  if (host) return bl({ en: "Rule for " + host, ja: host + " のルール" });
  if (entry.source === "built_in") return bl({ en: "Default: all internet access", ja: "既定：インターネットへのすべてのアクセス" });
  // A rule with a recognizable authored id but no human name (e.g. an auto-generated cert-pin bypass) should
  // be titled by that id — NOT "(unnamed rule)" while the same id also appears below it (that read as a
  // contradiction). The redundant <code> under the heading is then suppressed in epPolicyCell.
  const authored = epAuthoredID(entry.name);
  if (authored) return bl({ en: "Rule " + authored, ja: "ルール " + authored });
  return bl({ en: "(unnamed rule)", ja: "（名前のないルール）" });
}

// The names the installer and Inspection Settings give rules are English; Internet Access says them in the
// reader's language (ruleDisplayName, rules.js), and this screen says them the same way.
function epReaderName(name) {
  return typeof ruleDisplayName === "function" ? ruleDisplayName(name) : name;
}

// epPolicyCell — the rule's name, and the link to the screen that holds it; its id is plumbing and stays in the
// tooltip.
function epPolicyCell(entry, names) {
  const codeId = epAuthoredID(entry.name) || entry.policy_id;
  return el("td", { title: codeId || "" }, [el("strong", { text: epRuleHeading(entry, names) }), epOriginLink(epRuleOrigin(entry, names))]);
}

// epLoadRuleNames reads the names given to this tenant's Internet Access rules, by rule id. null when they could
// not be read: the rows then keep the heading their compiled name gives them.
async function epLoadRuleNames() {
  try {
    const r = await apiFetch("GET", "/admin/rules?plane=egress");
    if (!r || !r.ok || !Array.isArray(r.body)) return null;
    const names = Object.create(null);
    for (const rule of r.body) if (rule && typeof rule.id === "string" && rule.id) names[rule.id] = typeof rule.name === "string" ? rule.name.trim() : "";
    return names;
  } catch (_) { return null; }
}

// epGroupByRule folds the policies one rule is kept as (one per destination, per way of naming it, per source)
// into one row: on the trace, one rule read "Winner" and "Overridden" on two rows, because its second policy
// matched the same connection after its first. The row is the winner if any of them won, matched if any matched.
function epGroupByRule(entries) {
  const groups = [], byKey = new Map();
  for (const e of entries || []) {
    const key = [e.source, e.priority, e.decision, epAuthoredID(e.name) || e.policy_id].join("|");
    const g = byKey.get(key);
    if (!g) { const row = { ...e }; byKey.set(key, row); groups.push(row); continue; }
    g.winner = !!(g.winner || e.winner);
    g.matched = !!(g.matched || e.matched);
    g.shadowed = !g.winner && !!(g.shadowed || e.shadowed);
    if (e.status !== "disabled") g.status = e.status;
  }
  return groups;
}

// epReadFailure says why a read of the rules failed, in the reader's words.
function epReadFailure(r) {
  if (r && r.status === 403) return bl({ en: "You do not have permission to read this tenant's rules.", ja: "このテナントのルールを見る権限がありません。" });
  return bl({ en: "The rules could not be read.", ja: "ルールを読み込めませんでした。" });
}

// epCanSwitchBuiltIns: turning a built-in on or off needs admin.policy.write; a reader without it was shown the
// button and an English refusal. An operator inside a tenant acts on what the tenant delegated, which only the
// server knows, so the button stays and a refusal is said in words.
function epCanSwitchBuiltIns() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  if (Array.isArray(permissions) && (permissions.includes("admin.policy.write") || permissions.includes("*"))) return true;
  return typeof signedInAsOperator === "function" && signedInAsOperator() && typeof operateTenant !== "undefined" && !!operateTenant;
}

// epSwitchRefusal says why turning a built-in on or off was not done.
function epSwitchRefusal(resp) {
  const status = resp ? resp.status : 0;
  if (status === 403) return bl({ en: "Not changed: you do not have permission to change rules.", ja: "変更できませんでした。ルールを変更する権限がありません。" });
  if (status === 404) return bl({ en: "Not changed: this rule no longer exists. Reload the list.", ja: "変更できませんでした。このルールは見つかりませんでした。一覧を再読み込みしてください。" });
  if (status === 422) return bl({ en: "Not turned on: the sign-in this rule asks for is not set up. Check IdP integration.", ja: "有効にできませんでした。このルールが求める本人確認の設定が足りません。「IdP 連携」を確かめてください。" });
  if (status === 409) return bl({ en: "Not changed: this deployment does not switch rules from here.", ja: "変更できませんでした。この配備では、ここでルールを切り替えられません。" });
  return bl({ en: "Whether the change was saved could not be confirmed. Reload the list to check it.", ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
}

// Every source the server names (classifyInspection): the two that decide under "Inspect only what I list" were
// shown as their codes, decrypt_allowlist and bypass_default.
const EP_INSPECTION_SOURCES = {
  default_decrypt_all: { en: "decrypt-everything default", ja: "すべて傍受する既定の設定" },
  decrypt_allowlist: { en: "the list of what to inspect", ja: "傍受するものの一覧" },
  bypass_default: { en: "not on the list of what to inspect", ja: "傍受するものの一覧にないため" },
  known_bypass: { en: "the list of traffic we do not inspect", ja: "傍受しない通信の一覧" },
  authored_bypass: { en: "a rule you wrote", ja: "作成したルール" },
  cert_pin_materialized: { en: "an app that refuses inspection", ja: "傍受を受け付けないサイト" },
  static_bypass: { en: "set on this node", ja: "DSSE Edge ごとの設定" },
};

function epInspectionSourceText(ins) {
  if (!ins) return "";
  if (ins.source === "device_rule") return bl({ en: "a device-specific rule; verify from the source device", ja: "端末ごとのルールがあるため、送信元の端末で確かめてください" });
  let s = EP_INSPECTION_SOURCES[ins.source] ? bl(EP_INSPECTION_SOURCES[ins.source]) : (ins.source || "");
  // The detail is the built-in group that matched (apple_push), named as the built-in list names it.
  if (ins.detail) {
    const group = typeof catalogEntryName === "function" ? catalogEntryName({ id: ins.detail, name: ins.detail }) : ins.detail;
    s += bl({ en: " (" + group + ")", ja: "（" + group + "）" });
  }
  return s;
}

function epInspectionBadge(ins) {
  if (ins?.decision === "depends_on_device") return uiBadge(bl({en:"Depends on the device",ja:"端末によって異なる"}), "warn");
  if (ins?.decision === "bypass") return uiBadge(bl({en:"Not inspected",ja:"傍受しない"}), "warn");
  if (ins?.decision === "inspect") return uiBadge(bl({en:"Inspected",ja:"傍受する"}), "ok");
  return uiBadge(bl({en:"Not determined",ja:"未判定"}), "off");
}

// --- "Policy decision check" --------------------------------------------------------------------------------

function renderEffectivePolicyView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Policy decision check", ja: "ポリシー判定の確認" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Preview TCP/443 for a destination: every rule that competes — your rules and the built-in policies you never authored — in precedence order, with the winner and any rules it overrode, plus whether the connection is decrypted or bypassed, and why.",
        ja: "宛先への TCP/443 の通信がどう判定されるかを確かめます。関係するルールを、組み込みのものも含めて優先度の順に並べ、適用されるルールと、その通信を傍受するかどうか、その理由を表示します。",
      }) }),
    ]),
  ]));

  if (typeof answeringForTheDeployment === "function" && answeringForTheDeployment()) {
    content.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "You are viewing your organization’s rules and shared rules. To check a customer's rules, enter a tenant that has delegated access to you.",
      ja: "自社のルールと、すべてのテナントに共通のルールを表示しています。顧客のルールを確かめるには、運用を任されているテナントに入ってください。",
    }) }));
  }
  // Standing list of the shared and tenant policies in scope, including built-in policies.
  // The names of the tenant's own rules are read once, for the list and for every destination checked.
  const namesP = epLoadRuleNames();
  const allWrap = el("div", { style: "margin-bottom:18px" });
  content.appendChild(allWrap);
  renderAllPolicies(allWrap, namesP);

  // Destination lookup.
  const search = el("input", { class: "ui-input ui-search", type: "search",
    placeholder: bl({ en: "Destination, e.g. accounts.google.com", ja: "宛先（例：accounts.google.com）" }) });
  const explainBtn = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Explain", ja: "確認" }) });
  const result = el("div", {});
  const run = async () => {
    const dest = (search.value || "").trim();
    if (!dest) { search.focus(); return; }
    uiState(result, "loading", bl({ en: "Explaining…", ja: "確認しています…" }));
    let r;
    try { r = await apiFetch("GET", "/admin/effective-policy?destination=" + encodeURIComponent(dest)); }
    catch (e) { uiState(result, "error", epReadFailure(null), { label: bl({ en: "Retry", ja: "再試行" }), onClick: run }); return; }
    if (!r.ok) { uiState(result, "error", epReadFailure(r), { label: bl({ en: "Retry", ja: "再試行" }), onClick: run }); return; }
    renderEffectivePolicyResult(result, r.body || {}, await namesP);
  };
  explainBtn.addEventListener("click", run);
  search.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, explainBtn]));
  content.appendChild(result);
}

function renderEffectivePolicyResult(result, data, names) {
  result.innerHTML = "";
  const ins = data.inspection || {};

  // Summary: destination + final decision + connection handling. The deciding rule by its name; its id stays in
  // the tooltip.
  const winner = data.winner_policy_id ? (data.trace || []).find((e) => e.policy_id === data.winner_policy_id) : null;
  const winnerLine = data.winner_policy_id
    ? el("strong", { text: winner ? epRuleHeading(winner, names) : data.winner_policy_id, title: data.winner_policy_id, style: "margin-left:8px" })
    : el("span", { class: "ui-view-desc", text: bl({ en: " no rule matched — default deny", ja: " 一致するルールがないため、既定で拒否します" }) });
  result.appendChild(el("div", { class: "ui-preview", style: "font-family:inherit;font-size:14px" }, [
    el("div", { class: "ui-view-title", style: "font-size:15px;margin-bottom:8px", text: data.destination || "" }),
    el("div", {}, [el("strong", { text: bl({ en: "Decision: ", ja: "判定：" }) }), epDecisionBadge(data.final_decision), winnerLine]),
    el("div", { style: "margin-top:6px" }, [
      el("strong", { text: bl({ en: "Connection: ", ja: "接続：" }) }),
      epInspectionBadge(ins),
      el("span", { class: "ui-view-desc", style: "margin-left:8px", text: epInspectionSourceText(ins) }),
    ]),
  ]));

  // The API's note explains the answer's two layers to an API consumer, in English; the screen's own
  // description already says it in the reader's language, so the note is not shown.

  // Precedence-ordered trace, one row per rule.
  const rows = epGroupByRule(data.trace).map((e) => {
    const tr = el("tr", {}, [
      el("td", {}, epOriginBadge(epRuleOrigin(e, names))),
      el("td", {}, el("code", { text: String(e.priority) })),
      el("td", {}, epDecisionBadge(e.decision)),
      epPolicyCell(e, names),
      el("td", {}, epStatusBadge(e.status)),
      el("td", {}, epMatchBadge(e)),
    ]);
    if (e.winner) tr.style.background = "var(--panel2)";
    return tr;
  });
  result.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Source", ja: "種類" }), bl({ en: "Priority", ja: "優先度" }), bl({ en: "Decision", ja: "判定" }),
      bl({ en: "Rule", ja: "ルール" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Match", ja: "一致" }),
    ].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

async function renderAllPolicies(wrap, namesP) {
  wrap.innerHTML = "";
  // Reference list only — COLLAPSED by default so the destination verdict above is the focus (the raw
  // precedence dump is not the answer, just the basis). Expanding shows every policy the engine evaluates;
  // multi-pattern rules are grouped to ONE row (a rule with 10 patterns was showing as 10 identical rows).
  const details = el("details", { style: "margin-top:10px" });
  details.appendChild(el("summary", { style: "cursor:pointer;font-weight:600;color:var(--muted,#9ca3af)",
    text: bl({ en: "All policies (reference — precedence order, first match wins)", ja: "すべてのルール（優先度の順。最初に一致したものが適用されます）" }) }));
  const host = el("div", { style: "margin-top:8px" });
  details.appendChild(host);
  wrap.appendChild(details);
  uiState(host, "loading");
  let data;
  try {
    const r = await apiFetch("GET", "/admin/effective-policies");
    if (!r.ok) { uiState(host, "error", epReadFailure(r), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAllPolicies(wrap, namesP) }); return; }
    data = r.body || {};
  } catch (e) { uiState(host, "error", epReadFailure(null), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAllPolicies(wrap, namesP) }); return; }
  const names = namesP ? await namesP : null;
  const canSwitch = epCanSwitchBuiltIns();

  const policies = data.policies || [];
  if (!policies.length) { uiState(host, "empty", bl({ en: "No policies loaded.", ja: "読み込まれているルールはありません。" })); return; }

  // Group per-pattern duplicates: one authored rule with N destination patterns compiles to N engine policies
  // that display identically (same id/priority/decision) — that is why rule-46 showed up ~10 times. Collapse
  // each into ONE row. How many policies a rule was kept as is the compiler's business, not a count to show.
  const groups = [], byKey = new Map();
  for (const p of policies) {
    const key = [p.source, p.priority, p.decision, epAuthoredID(p.name) || p.name || p.policy_id].join("|");
    if (!byKey.has(key)) { byKey.set(key, p); groups.push(p); }
  }
  const rows = groups.map((p) => {
    // Status cell: badge + (built-in only, for a reader who may change rules) enable/disable. Your rules compile
    // from the rule editor — toggle those on Internet Access instead.
    const stCell = el("td", { class: "ui-row-actions" }, epStatusBadge(p.status));
    if (p.source === "built_in" && canSwitch) {
      const disabled = p.status === "disabled";
      const tg = el("button", { class: "ui-btn ui-btn-sm", style: "margin-left:8px",
        text: disabled ? bl({ en: "Enable", ja: "有効化" }) : bl({ en: "Disable", ja: "無効化" }) });
      tg.addEventListener("click", async () => {
        // ★ THE SAME GUARD AS INTERNET ACCESS (2026-12-11, found writing the Policy decision check help). Turning
        // off the last built-in allow denies every connection no rule allows, and Internet Access asks first; this
        // reference list switched it with one click.
        if (!disabled && p.decision === "allow" && !epAnotherBuiltInAllow(policies, p)) {
          const ok = await uiConfirm({
            title: bl({ en: "Disable the default internet allow?", ja: "インターネットへのアクセスを許可する既定のルールを、無効にしますか？" }),
            body: bl({ en: "This is the catch-all every flow falls through to. With it off, any destination not matched by a specific Allow rule is denied (default-deny). You can re-enable it here at any time.", ja: "どのルールにも一致しない通信は、最後にこのルールで許可されます。無効にすると、許可のルールに一致しない宛先はすべて拒否されます。ここでいつでも有効に戻せます。" }),
            confirmLabel: bl({ en: "Disable", ja: "無効化" }), danger: true,
          });
          if (!ok) return;
        }
        tg.disabled = true;
        let resp;
        try { resp = await apiFetch("POST", "/admin/policies/" + encodeURIComponent(p.policy_id) + "/status", { status: disabled ? "active" : "disabled" }); }
        catch (_) { resp = null; }
        if (!resp || !resp.ok) { tg.disabled = false; uiToast(epSwitchRefusal(resp), "err"); return; }
        uiToast(disabled ? bl({ en: "Policy enabled.", ja: "ルールを有効にしました。" }) : bl({ en: "Policy disabled.", ja: "ルールを無効にしました。" }), "ok");
        renderAllPolicies(wrap, namesP);
      });
      stCell.appendChild(tg);
    } else if (p.source !== "built_in") {
      // Only Internet Access rules are listed here; Connector Access rules are not.
      stCell.appendChild(el("span", { class: "ui-view-desc", style: "margin-left:8px",
        text: bl({ en: "(toggle in Internet Access)", ja: "（「インターネットアクセス」で切り替えます）" }) }));
    }
    const polCell = epPolicyCell(p, names);
    return el("tr", {}, [
      el("td", {}, epOriginBadge(epRuleOrigin(p, names))),
      el("td", {}, el("code", { text: String(p.priority) })),
      el("td", {}, epDecisionBadge(p.decision)),
      polCell,
      stCell,
    ]);
  });
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Source", ja: "種類" }), bl({ en: "Priority", ja: "優先度" }), bl({ en: "Decision", ja: "判定" }),
      bl({ en: "Rule", ja: "ルール" }), bl({ en: "Status", ja: "状態" }),
    ].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
  // The API's note explains its own fields to an API consumer, in English; it is not shown.
}

// --- "Inspection Settings" ---------------------------------------------------------------------------------

function renderInspectionPostureView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Inspection Settings", ja: "傍受の設定" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        // ★ Written for the reader, not from the model. It said "every steered HTTPS connection except the
        // trusted bypass list" and "still steered and policy-checked" — steer, bypass list and policy-check
        // are all our words, on the screen that decides whether a customer's traffic is read.
        en: "Whether the contents of your people's traffic are looked at. Anything listed as not inspected still goes through this service and is still allowed or blocked by your rules — only its contents are left unread.",
        ja: "ユーザーの通信を傍受して、中身を見られるようにするかどうかを設定します。「傍受しない」とした通信も DSSE Edge を通り、ルールによる許可や拒否を受けます。中身を読まないだけです。",
      }) }),
    ]),
  ]));
  const result = el("div", {});
  const upstreamTLS = el("section", { class: "ui-card", style: "margin:12px 0" });
  content.appendChild(el("button",{class:"ui-btn",text:bl({en:"Reload",ja:"再読み込み"}),onClick:()=>{
    loadInspectionPosture(result);
    loadTenantUpstreamTLS(upstreamTLS);
  }}));
  content.appendChild(upstreamTLS);
  content.appendChild(result);
  // This setting belongs to the selected tenant, not to the deployment-wide posture below.
  // Its read and capabilities must remain available even when that posture cannot be loaded.
  loadTenantUpstreamTLS(upstreamTLS);
  loadInspectionPosture(result);
}

function tenantUpstreamTLSContext() {
  const selection = typeof operateTenant === "undefined" ? null : operateTenant || null;
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const operator = typeof signedInAsOperator === "function" && signedInAsOperator();
  return { selection, operator, tenantID: selection || session?.tenant_id || "", principalID: session?.principal_id || "" };
}

function sameTenantUpstreamTLSContext(before) {
  const now = tenantUpstreamTLSContext();
  return before.selection === now.selection && before.operator === now.operator && before.tenantID === now.tenantID && before.principalID === now.principalID;
}

function validatedTenantUpstreamTLS(body, tenantID) {
  if (!body || typeof body !== "object" || Array.isArray(body) || typeof tenantID !== "string" || !tenantID ||
      body.tenant_id !== tenantID || body.scope !== "tenant" ||
      !["strict", "browser_compatible"].includes(body.mode) || typeof body.configurable !== "boolean") {
    throw new Error(bl({en:"The TLS settings could not be verified for this organization.",ja:"このテナントの TLS の設定を読み込めませんでした。"}));
  }
  return { tenant_id: body.tenant_id, scope: body.scope, mode: body.mode, configurable: body.configurable };
}

async function loadTenantUpstreamTLS(host) {
  if (host.__upstreamTLSPending) return;
  const context = tenantUpstreamTLSContext();
  const current = freshRender(host);
  const active = () => current() && host.isConnected !== false && sameTenantUpstreamTLSContext(context);
  const request = (method, path, body) => apiFetch(method, path, body, "control", undefined, context.selection || undefined);
  const retry = { label: bl({en:"Reload",ja:"再読み込み"}), onClick: () => loadTenantUpstreamTLS(host) };
  if (context.operator && !context.selection) {
    uiState(host, "empty", bl({
      en:"Choose an organization to view and change its origin TLS settings.",
      ja:"接続先との TLS の設定を表示・変更するテナントを選んでください。",
    }), typeof renderGroup === "function" ? {label:bl({en:"Open Tenants",ja:"「テナント」を開く"}),onClick:()=>renderGroup("tenants")} : undefined);
    return;
  }
  uiState(host, "loading");
  let data, tenant;
  try {
    if (!context.tenantID) throw new Error(bl({en:"Choose an organization to read its TLS settings.",ja:"TLS の設定を確かめるテナントを選んでください。"}));
    const [settings, organization] = await Promise.all([
      request("GET", "/admin/upstream-tls"), request("GET", "/admin/tenant"),
    ]);
    if (!active()) return;
    if (!settings?.ok || settings.status !== 200 || !organization?.ok || organization.status !== 200 ||
        organization.body?.tenant_id !== context.tenantID) {
      throw new Error(bl({en:"Could not load this organization's TLS settings.",ja:"このテナントの TLS の設定を読み込めませんでした。"}));
    }
    tenant = organization.body;
    data = validatedTenantUpstreamTLS(settings.body, context.tenantID);
  } catch (error) {
    if (active()) uiState(host, "error", error.message || String(error), retry);
    return;
  }
  if (!active()) return;
  host.innerHTML = "";
  host.appendChild(el("h3", {class:"ui-card-title",text:bl({en:"Origin TLS compatibility",ja:"接続先との TLS の互換性"})}));
  // The organization name is what the reader knows; its identifier stays in the tooltip.
  const organizationName = tenant.display_name || tenant.tenant_id;
  host.appendChild(el("p", {class:"ui-view-desc",title:tenant.tenant_id,text:bl({
    en:"Applies only to " + organizationName + ".",
    ja:organizationName + "だけに適用されます。",
  })}));
  const options = [
    {value:"browser_compatible",label:bl({en:"Same as browsers (default)",ja:"ブラウザーと同じ（既定）"})},
    {value:"strict",label:bl({en:"Strict",ja:"厳格"})},
  ];
  const mode = uiField({name:"upstream_tls_mode",label:bl({en:"Connection mode",ja:"接続モード"}),type:"select",value:data.mode,options});
  host.appendChild(mode.el);
  host.appendChild(el("p", {class:"ui-view-desc",text:bl({
    en:"With Strict, some older sites that open in a browser may not open through DSSE.",
    ja:"厳格にすると、ブラウザーで開ける古いサイトでも、DSSE 経由では開けない場合があります。",
  })}));
  // Keep the tradeoff visible until a saved change away from compatibility is confirmed.
  const tradeoff = el("p", {class:"ui-callout ui-callout-warn",text:bl({
    en:"Uses an older key exchange as well. If a site's server key leaks later, recorded traffic could be decrypted. Certificate checks and inspection stay on.",
    ja:"古い鍵交換方式も使います。接続先のサーバーの鍵があとで漏れると、記録された通信を解読されるおそれがあります。証明書の確認と検査は、これまでどおり続けます。",
  })});
  host.appendChild(tradeoff);
  const saved = el("p", {class:"ui-view-desc"});
  const readonly = el("p", {class:"ui-view-desc",text:bl({en:"Read-only in your current session.",ja:"いまは表示だけで、変更できません。"})});
  const notice = el("p", {role:"status","aria-live":"polite"});
  const save = el("button", {class:"ui-btn ui-btn-primary",text:bl({en:"Save",ja:"保存"})});
  let saveUnconfirmed = false;
  const repaint = () => {
    mode.el.querySelectorAll("select").forEach(input => input.disabled = !data.configurable || !!host.__upstreamTLSPending);
    save.disabled = !data.configurable || !!host.__upstreamTLSPending || saveUnconfirmed || mode.get() === data.mode;
    readonly.hidden = data.configurable;
    tradeoff.hidden = mode.get() !== "browser_compatible" && data.mode !== "browser_compatible" && !saveUnconfirmed;
    saved.textContent = (saveUnconfirmed
      ? bl({en:"Last confirmed mode: ",ja:"最後に確認できたモード："})
      : bl({en:"Saved mode: ",ja:"保存されているモード："})) + options.find(option => option.value === data.mode).label;
  };
  mode.el.addEventListener("change", repaint);
  save.addEventListener("click", async () => {
    if (!active() || host.__upstreamTLSPending || saveUnconfirmed || !data.configurable || mode.get() === data.mode) return;
    const chosen = mode.get();
    if (!options.some(option => option.value === chosen)) return;
    host.__upstreamTLSPending = true;
    notice.textContent = bl({en:"Saving…",ja:"保存しています…"});
    notice.setAttribute("role", "status");
    notice.title = "";
    repaint();
    try {
      const response = await request("POST", "/admin/upstream-tls", {mode:chosen});
      if (!active()) return;
      // A refusal changed nothing: it says so and why, and the saved mode stands. It used to read as a save
      // whose outcome was unknown.
      if (response && response.status >= 400 && response.status < 500) {
        notice.setAttribute("role", "alert");
        notice.title = typeof response.body?.error === "string" ? response.body.error : "";
        notice.textContent = response.status === 403
          ? bl({en:"Not saved: you do not have permission to change this setting.",ja:"保存できませんでした。この設定を変更する権限がありません。"})
          : bl({en:"Not saved: the change was refused. Reload and check the setting.",ja:"保存できませんでした。再読み込みして、いまの設定を確かめてください。"});
        return;
      }
      if (!response?.ok || response.status !== 200 || validatedTenantUpstreamTLS(response.body, context.tenantID).mode !== chosen) throw new Error("Unconfirmed TLS save");
      const readback = await request("GET", "/admin/upstream-tls");
      if (!active()) return;
      if (!readback?.ok || readback.status !== 200) throw new Error("Unconfirmed TLS readback");
      const verified = validatedTenantUpstreamTLS(readback.body, context.tenantID);
      if (verified.mode !== chosen) throw new Error("TLS readback differs");
      data = verified;
      notice.textContent = bl({en:"Saved for this organization. Allow time for the updated setting to take effect.",ja:"このテナントの設定を保存しました。反映まで少し時間がかかることがあります。"});
    } catch (_) {
      if (active()) {
        saveUnconfirmed = true;
        notice.setAttribute("role", "alert");
        notice.textContent = bl({en:"Save not confirmed. Reload to check the current setting before retrying.",ja:"反映されたかどうか確かめられませんでした。再読み込みして、いまの設定を確かめてから、もう一度試してください。"});
      }
    } finally {
      host.__upstreamTLSPending = false;
      if (active()) repaint();
    }
  });
  host.appendChild(saved);
  host.appendChild(readonly);
  host.appendChild(save);
  host.appendChild(notice);
  repaint();
}

async function loadInspectionPosture(result) {
  if(result.__posturePending)return;
  uiState(result, "loading");
  const current = freshRender(result);
  let data;
  try {
    // two-planes-deliberate: /admin/tenant supplies only WHICH organization this is, and every row is checked to belong to it; an organization's identity does not change between the two answers (2026-11-06).
    const [r,tenant] = await Promise.all([apiFetch("GET", "/admin/inspection-posture"),apiFetch("GET","/admin/tenant")]);
 if(!tenant?.ok)throw new Error("Organization unavailable");
    if (!r.ok) { if (!current()) return; uiState(result, "error", postureReadFailure(r), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadInspectionPosture(result) }); return; }
    data = validatedInspectionPosture(r.body,tenant.body);
  } catch (e) { if (!current()) return; uiState(result, "error", postureReadFailure(null), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadInspectionPosture(result) }); return; }
  if (!current()) return;
  result.innerHTML = "";
  result.__postureData=data;
  result.appendChild(el("p",{class:"ui-callout",text:bl({en:"These defaults apply to the whole deployment. Only the deployment operator can change them outside a customer context.",ja:"この既定値は配備全体に適用されます。変更できるのはオペレーターだけで、テナントを選んでいないときに限ります。"})}));
  // ★ EVERY STANDARD DEPLOYMENT READ AS BROKEN (2026-12-14, the help walk). This screen reads the control plane,
  // which holds the saved defaults every DSSE Edge applies and has no interception engine of its own, so on every
  // installed deployment it showed a warning that "live coverage is unavailable here". The saved defaults are the
  // normal answer; where one destination stands is what Policy Decision Check answers.
  if(!data.runtime_available)result.appendChild(el("p",{class:"ui-view-desc",text:bl({en:"To see whether a particular destination is inspected, use Policy Decision Check.",ja:"特定の宛先を傍受するかどうかは、「ポリシー判定の確認」で確かめられます。"})}));


  // Safety warnings (e.g. allowlist-only with no sign-in decrypted -> tenant restriction at risk).
  (data.warnings || []).forEach((w) => result.appendChild(el("div", { style: "margin:6px 0;display:flex;gap:8px;align-items:flex-start" }, [
    uiBadge(bl({ en: "Warning", ja: "警告" }), "warn"), el("span", { text: postureWarningText(w) }),
  ])));

  const modeLabel = {
    decrypt_all: bl({ en: "Inspect everything (default)", ja: "すべて傍受する（既定）" }),
    bypass_default: bl({ en: "Inspect only what I list", ja: "指定したものだけ傍受する" }),
  }[data.default_mode] || data.default_mode || "—";
  const bypassDefault = data.default_mode === "bypass_default";

  // Current mode summary.
  const decryptedHosts = data.intercept_hosts || [];
  result.appendChild(el("div", { class: "ui-preview", style: "font-family:inherit;font-size:14px" }, [
    el("div", { class: "ui-field-label", style: "margin-bottom:6px", text: data.runtime_available ? bl({ en: "What is inspected right now", ja: "いま傍受しているもの" }) : bl({en:"Configured inspection default",ja:"保存されている傍受の既定値"}) }),
    el("div", {}, uiBadge(modeLabel, data.default_mode === "decrypt_all" ? "warn" : "ok")),
    bypassDefault ? el("div", { class: "ui-view-desc", style: "margin-top:8px" }, [
      el("span", { text: bl({ en: "Decrypted hosts: ", ja: "傍受するホスト：" }) }),
      decryptedHosts.length ? el("code", { text: decryptedHosts.join(", ") }) : el("span", { text: bl({ en: "none", ja: "なし" }) }),
    ]) : null,
    el("div", { class: "ui-view-desc", style: "margin-top:6px",
      text: bl({ en: "Explicit bypass patterns: ", ja: "傍受しないと指定したパターンの数：" }) + (data.effective_bypass || []).length }),
    data.device_scoped ? el("div", { class: "ui-view-desc", text: bl({en:"Device-specific inspection rules also apply. The host lists above show settings shared by all source devices.",ja:"端末ごとの傍受のルールも適用されます。上のホストの一覧は、すべての端末に共通する設定です。"}) }) : null,
  ]));

  // Mode switch.
  const mkModeBtn = (mode, label) => {
    const b = el("button", { class: "ui-btn", style: "margin-right:8px", text: label });
    b.disabled = !data.configurable || data.default_mode === mode;
    b.addEventListener("click", () => inspectionPostureMutation(result, async () => {
      // Footgun guard: switching to allowlist-only with an EMPTY allowlist decrypts only what each tenant's Internet
      // Access rules set to Inspect (policyrule.EgressInspectionHosts); everything else loses interception, tenant
      // restriction and DLP until hosts / sign-in groups are added. What is set not to be inspected still wins.
      if (mode === "bypass_default") {
        const emptyAllowlist = !((data.decrypt_allowlist_groups || []).length) && !((data.decrypt_allowlist_hosts || []).length);
        if (emptyAllowlist) {
          const ok = await uiConfirm({
            title: bl({ en: "Switch with nothing listed?", ja: "何も指定しないまま切り替えますか？" }),
            body: bl({
              en: "Only destinations that Internet Access rules set to Inspect will be decrypted; nothing else is, and tenant restriction and data-loss prevention work only on what is decrypted, until you add hosts or sign-in presets below. Tip: pick the sign-in (and AI) presets first, then switch.",
              ja: "傍受するのは、「インターネットアクセス」のルールで「傍受する」とした宛先だけになります。下でホストかサインインのサービスを追加するまで、それ以外では SaaS テナント制限も DLP も働きません。先にサインインと AI のサービスを選んでから切り替えてください。",
            }),
            confirmLabel: bl({ en: "Switch anyway", ja: "このまま切り替える" }), danger: true,
          });
          if (!ok) return;
        }
      }
      return await saveInspectionPatch(result,data,{mode},bl({en:"Inspection mode changed.",ja:"傍受する範囲を変更しました。"}));
    }));
    return b;
  };
  result.appendChild(el("div", { class: "ui-toolbar" }, [
    mkModeBtn("decrypt_all", bl({ en: "Inspect everything", ja: "すべて傍受する" })),
    mkModeBtn("bypass_default", bl({ en: "Inspect only what I list", ja: "指定したものだけ傍受する" })),
  ]));

  // Decrypt allowlist editor — always editable (saved even under decrypt-everything; takes effect once you
  // switch to allowlist-only).
  result.appendChild(buildDecryptAllowlistEditor(data, bypassDefault, result));

  // Trusted bypass list on/off.
  const enabled = !!data.known_bypass_enabled;
  const tbtn = el("button", { class: "ui-btn",
    text: enabled ? bl({ en: "Inspect the operating-system traffic too", ja: "OS と証明書確認の通信も傍受する" })
                  : bl({ en: "Stop inspecting the operating-system traffic", ja: "OS と証明書確認の通信を傍受しない" }) });
  tbtn.disabled=!data.configurable;
  tbtn.addEventListener("click",()=>inspectionPostureMutation(result,()=>saveInspectionPatch(result,data,{known_bypass_enabled:!enabled},bl({en:"Updated.",ja:"更新しました。"}))));
  result.appendChild(el("div", { class: "ui-toolbar" }, [
    tbtn,
    uiBadge(enabled ? bl({ en: "OS bypass enabled", ja: "OS と証明書確認の通信：傍受しない" }) : bl({ en: "OS bypass disabled", ja: "OS と証明書確認の通信：傍受する" }), enabled ? "ok" : "warn"),
  ]));

  // SaaS bypass groups (authored as egress rules).
  if ((data.saas_bypass_groups || []).length) {
    try { const section=await buildSaasBypassSection(data,result);if(!current() || result.isConnected===false)return;result.appendChild(section); }
    catch(e){if(!current() || result.isConnected===false)return;const failure=el("div",{});uiState(failure,"error",bl({en:"Could not load service inspection rules. Their inspection state is unknown.",ja:"サービスごとの傍受のルールを読み込めませんでした。傍受しているかどうかはわかりません。"}),{label:bl({en:"Retry",ja:"再試行"}),onClick:()=>loadInspectionPosture(result)});result.appendChild(failure);}

  }

  // ★ THE API'S NOTE IS FOR AN API CONSUMER (2026-08-17, read as a customer administrator). It explains the
  // two modes by their internal names — "decrypt_all decrypts every steered HTTPS flow EXCEPT the bypass set;
  // bypass_default decrypts ONLY the allowlist…" — in English, on a Japanese screen. The screen says the same
  // thing in the reader's language and keeps the API's own wording for anything it does not recognise.
  if (data.note) result.appendChild(el("p", { class: "ui-view-desc", text: posturePlainNote(data) }));

  // The built-in "trusted bypass groups" listing lives on its own page (Built-in Bypass List); it is NOT
  // duplicated here — this page only sets the decrypt posture + the on/off toggle.
}

function buildDecryptAllowlistEditor(data, bypassDefault, result) {
  const body = [];
  body.push(el("div", { class: "ui-field-label", text: bl({ en: "What to inspect when 'inspect only what I list' is on", ja: "「指定したものだけ傍受する」ときに傍受するもの" }) }));
  if (!bypassDefault) {
    body.push(el("p", { class: "ui-view-desc", text: bl({
      en: "While everything is inspected this list does nothing, but it is saved and takes effect the moment you switch.",
      ja: "すべて傍受している間、この一覧は使われません。保存しておけば、切り替えたときから使われます。",
    }) }));
  }

  // SaaS decrypt presets grouped by category. Selecting keeps these decrypted even under allowlist-only
  // (sign-in preserves tenant restriction; AI/collaboration preserve data-loss prevention).
  body.push(el("p", { class: "ui-view-desc", text: bl({
    en: "Keep-decrypted presets (sign-in = tenant restriction; AI = data-loss prevention / agent governance):",
    ja: "傍受するサービス（サインインは SaaS テナント制限に、AI は DLP と「AI サービスの利用」に必要です）：",
  }) }));
  const catLabels = { sign_in: bl({ en: "Sign-in", ja: "サインイン" }), ai: bl({ en: "AI", ja: "AI" }), collaboration: bl({ en: "Collaboration", ja: "コラボレーション" }) };
  const groupBoxes = [];
  const checklist = el("div", { class: "ui-checklist" });
  let anyGroups = false;
  ["sign_in", "ai", "collaboration"].forEach((cat) => {
    const groups = (data.auth_decrypt_groups || []).filter((g) => (g.category || "sign_in") === cat);
    if (!groups.length) return;
    anyGroups = true;
    checklist.appendChild(el("div", { class: "ui-field-label", style: "margin:6px 0 2px;font-size:12px", text: catLabels[cat] || cat }));
    groups.forEach((g) => {
      const cb = el("input", { type: "checkbox" });
      cb.checked = !!g.selected;cb.disabled=!data.configurable;
      cb.dataset.group = g.name;
      groupBoxes.push(cb);
      // Same words as the list below it — the two are the same groups, and reading one name here and another
      // there is how a reader concludes they are different things.
      const words = bypassGroupWords(g.name);
      checklist.appendChild(el("label", { class: "ui-checkrow" }, [
        cb,
        el("strong", { text: words ? bl(words.label) : g.name }),
        el("span", { class: "ui-view-desc", title: g.name, text: words ? bl(words.what) : (g.description || "") }),
      ]));
    });
  });
  if (anyGroups) body.push(checklist);

  // Explicit hosts.
  const hostsF = uiField({ name: "decrypt_hosts", type: "textarea",
    label: bl({ en: "Other destinations to inspect (one per line; *.example.com covers everything under it)", ja: "ほかに傍受する宛先（1行に1つ。*.example.com と書くと、その配下すべてが対象になります）" }),
    value: (data.decrypt_allowlist_hosts || []).join("\n") });
  body.push(hostsF.el);

  const apply = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save this list", ja: "この一覧を保存" }) });
  apply.disabled=!data.configurable;
  hostsF.el.querySelectorAll("input,textarea").forEach(e=>e.disabled=!data.configurable);
  apply.addEventListener("click",()=>inspectionPostureMutation(result,async()=>{
    const hosts=hostsF.get().split("\n").map(s=>s.trim()).filter(Boolean),groups=groupBoxes.filter(c=>c.checked).map(c=>c.dataset.group);
    return await saveInspectionPatch(result,data,{decrypt_allowlist_hosts:hosts,decrypt_allowlist_groups:groups},bl({en:"Saved.",ja:"保存しました。"}));
  }));
  body.push(el("div", { class: "ui-toolbar" }, apply));

  return el("div", { class: "ui-preview", style: "font-family:inherit;font-size:14px;margin-top:12px" }, body);
}

async function buildSaasBypassSection(data, result) {
  // Toggling a group AUTHORS a real Egress bypass rule (Any → group ⇒ allow, not decrypted), visible and
  // editable in the Access Rules / Egress view — the rule is the single source of truth. A legacy posture
  // selection remains cleanup-only and never grants tenant bypass.
  const er = await apiFetch("GET", "/admin/rules?plane=egress");
  if(!er?.ok || !Array.isArray(er.body) || er.body.some(r=>!r || typeof r.id!=="string" || !Array.isArray(r.destination) || r.destination.some(d=>typeof d!=="string") || !r.action || r.tenant_id!==data.tenant_id))throw new Error("Invalid service rules");
  const egressRules=er.body;
  const bypassRuleFor = (name) => egressRules.filter((r) =>
    (r.destination || []).indexOf("bi-grp-" + name) !== -1 && r.action && r.action.inspection === "bypass" && r.status === "active");
  const postureSelected = (data.saas_bypass_groups || []).filter((g) => g.selected).map((g) => g.name);

  const body = [];
  body.push(el("div", { class: "ui-field-label", text: bl({ en: "Services you can leave uninspected", ja: "傍受しないことを選べるサービス" }) }));
  body.push(el("p", { class: "ui-view-desc", text: bl({
    en: "Selecting “Do not inspect it” adds an Allow rule for this service at priority 900000. Rules with smaller numbers decide access first. You can edit this rule in Internet Access. If you remove it, the default, allowlist and other exclusions determine whether the service is inspected.",
    ja: "「傍受しない」を選ぶと、このサービスへの接続を傍受せずに許可するルールが、優先度900000で作られます。優先度の数字が小さいルールほど、先に判定されます。このルールは「インターネットアクセス」で編集できます。ルールを削除したあと傍受するかどうかは、傍受する範囲、傍受するものの一覧、ほかの除外で決まります。",
  }) }));

  (data.saas_bypass_groups || []).forEach((g) => {
    const rules = bypassRuleFor(g.name);
    const on = rules.length > 0;
    const tog = el("button", { class: "ui-btn ui-btn-sm",
      text: on ? bl({ en: "Inspect it", ja: "傍受する" }) : bl({ en: "Do not inspect it", ja: "傍受しない" }) });
    const state = on
      ? uiBadge(bl({ en: "Bypass rule saved", ja: "傍受しないルールあり" }), "warn")
      : uiBadge(bl({ en: "No service bypass", ja: "傍受しないルールなし" }), "ok");
    tog.disabled=!data.can_manage_rules;
    tog.addEventListener("click",()=>inspectionPostureMutation(result,async()=>{
      if(on){
        const confirmed=await uiConfirm({title:bl({en:"Inspect this service again?",ja:"このサービスをまた傍受しますか？"}),body:bl({en:"The matching bypass rules will be removed. Review the Internet Access page if a rule also covers other destinations.",ja:"このサービスを傍受しないルールを削除します。ほかの宛先も含むルールがあるときは、「インターネットアクセス」で確かめてください。"}),confirmLabel:bl({en:"Inspect it",ja:"傍受する"})});if(!confirmed || result.isConnected===false)return;
        if(rules.some(r=>r.destination.length!==1))throw postureRefused(bl({en:"Nothing was removed: a bypass rule also covers other destinations. Edit it on the Internet Access page.",ja:"変更できませんでした。ほかの宛先も含む、傍受しないルールがあります。「インターネットアクセス」で編集してください。"}));
        // A refusal after an earlier rule was removed leaves the service half done, which is not "nothing changed".
        let removed=0;
        for(const rule of rules){const response=await apiFetch("DELETE","/admin/rules/"+encodeURIComponent(rule.id));if(!response?.ok){const failure=postureFailure(response);if(removed)failure.refused=false;throw failure}removed++;}
      }else{
        // Place the Allow at the same priority as a cert-pin bypass. Inspection is independent of access order.
        const response=await apiFetch("POST","/admin/rules",{plane:"egress",priority:POSTURE_BYPASS_PRIORITY,name:"Bypass: "+g.name,source:["*"],destination:["bi-grp-"+g.name],action:{access:"allow",inspection:"bypass"},status:"active"});if(!response?.ok)throw postureFailure(response);
      }
      // Re-read the authored rules: a 2xx or partial multi-write result is not proof of the desired state.
      const verify=await apiFetch("GET","/admin/rules?plane=egress");if(!verify?.ok || !Array.isArray(verify.body))throw new Error(postureUnknown());
      const bypass=verify.body.some(r=>r && r.status==="active" && r.action?.inspection==="bypass" && r.destination?.includes("bi-grp-"+g.name));if(bypass===on)throw new Error(postureUnknown());
      uiToast(bl({en:"Updated.",ja:"更新しました。"}),"ok");return true;
    }));
    let legacy = null;
    if (g.selected) {
      const clear = el("button", {class:"ui-btn ui-btn-sm", text:bl({en:"Clear older selection",ja:"以前の選択を外す"})});
      clear.disabled = !data.configurable;
      clear.addEventListener("click",()=>inspectionPostureMutation(result,()=>saveInspectionPatch(result,data,
        {bypass_groups:postureSelected.filter(n=>n!==g.name)},bl({en:"Older selection cleared. Saved rules were kept.",ja:"以前の選択を外しました。保存したルールはそのままです。"}))));
      legacy = el("div", {class:"ui-callout ui-callout-warn"},[
        el("span",{text:bl({en:"An older deployment selection is retained for review. It does not grant a bypass. Save a rule for this organization if needed. Clearing it leaves saved rules unchanged.",ja:"配備全体での以前の選択が残っています。この選択だけでは、傍受しないことにはなりません。必要なら、このテナントのルールとして保存してください。外しても、保存したルールは変わりません。"})}), clear]);
    }
    // ★ THE NAME A CUSTOMER READS, NOT OUR IDENTIFIER, AND NOT ENGLISH PROSE IN A JAPANESE CONSOLE
    // (2026-08-17, read as a customer administrator). This printed the group key in monospace —
    // google_auth, okta_auth, salesforce_auth — beside an English sentence from the API. The API text
    // stays as the fallback for a group this screen does not know, so a row is never blank.
    const words = bypassGroupWords(g.name);
    const reviews = rules.filter(r => matchesEarlierServicePreset(r, g.name))
      .map(r => earlierServiceRuleNotice(r, egressRules));
    body.push(el("div", {class:"saas-bypass-group"}, [el("div", { style: "display:flex;align-items:center;gap:8px;margin:6px 0" }, [
      tog, state,
      el("strong", { text: words ? bl(words.label) : g.name }),
      el("span", { class: "ui-view-desc", title: g.name, text: words ? bl(words.what) : (g.description || "") }),
    ]), ...reviews, legacy]));
  });

  return el("div", { class: "ui-preview", style: "font-family:inherit;font-size:14px;margin-top:12px" }, body);
}


// Keep new service rules at the same priority as the server's systemBypassFloorPriority.
const POSTURE_BYPASS_PRIORITY = 900000;

// The old Console and the retired Optimize migration wrote ordinary editable rules.
// Their saved fields can identify a candidate for review, never the author's intent.
function matchesEarlierServicePreset(rule, group) {
  const consoleShape = /^rule-[0-9]+$/.test(rule.id) && rule.name === "Bypass: " + group;
  const migrationShape = rule.id === "optimize-bypass-" + group && rule.name === "Optimize bypass: " + group;
  return (consoleShape || migrationShape) && rule.plane === "egress" && rule.status === "active" &&
    rule.priority === 60 && Array.isArray(rule.source) && rule.source.length === 1 && rule.source[0] === "*" &&
    rule.destination.length === 1 && rule.destination[0] === "bi-grp-" + group &&
    !rule.service_id && !rule.risk_at_least && !rule.allowed_tool_ids?.length && !rule.direction &&
    (!rule.stage || rule.stage === "enforce") && rule.action.access === "allow" &&
    rule.action.inspection === "bypass" && Object.keys(rule.action).length === 2;
}

function earlierServiceRuleNotice(rule, egressRules) {
  const label = r => (r.name ? epReaderName(r.name) + " (" + r.id + ")" : r.id);
  const lines = [el("p", { text: label(rule) + bl({ en: " — ", ja: " は、" }) + bl({
    en: "Priority 60. This matches an earlier service preset. The same rule could have been created manually.",
    ja: "優先度60のルールです。以前のサービスの設定で作られたルールと同じ形ですが、管理者が手で作ったものかもしれません。",
  }) })];
  const group = rule.destination[0];
  const later = egressRules.filter(r => !rule.destination_unresolved && r.plane === "egress" &&
    r.status === "active" && !r.destination_unresolved && r.priority > rule.priority &&
    ["deny", "authenticate"].includes(r.action.access) &&
    (r.destination.includes("*") || r.destination.includes(group)));
  if (later.length) {
    lines.push(el("p", { text: bl({
      en: "This Allow is evaluated before these rules for the same group or all destinations. Where their conditions overlap, the Allow takes precedence.",
      ja: "次のルールは、同じサービスかすべての宛先を対象にしていますが、この許可のルールよりあとに判定されます。条件が重なる通信には、この許可のルールが適用されます。",
    }) }), el("ul", {}, later.map(r => el("li", { text: label(r) + bl({ en: " — ", ja: "：" }) + epDecisionLabel(r.action.access) +
      bl({ en: ", ", ja: "、" }) + bl({ en: "priority ", ja: "優先度" }) + r.priority }))));
  }
  lines.push(el("p", { text: bl({
    en: "Review the order in Internet Access, including rules for individual sites or other groups. To use the current preset order, edit this rule and set its priority to 900000. Give any access rule that should win a smaller number.",
    ja: "「インターネットアクセス」で、個別のサイトやほかのグループを対象にしたルールも含めて、順番を確かめてください。いまのサービスの設定と同じ順番にするには、このルールを編集して優先度を900000にします。この許可のルールより優先したいルールには、900000より小さい数字を指定してください。",
  }) }));
  return el("div", { class: "ui-callout ui-callout-warn" }, lines);
}

// epAnotherBuiltInAllow says whether a built-in allow other than p stays on when p is turned off.
function epAnotherBuiltInAllow(policies, p) {
  return (policies || []).some((q) => q && q.source === "built_in" && q.policy_id !== p.policy_id && q.decision === "allow" && q.status !== "disabled");
}

// The bypass groups in the customer's own words. Each says WHAT IT IS and, where it matters, what turning the
// bypass on costs — because "bypass" means "we stop looking", and the reason to look is different per group.
const BYPASS_GROUP_WORDS = {
  m365_auth: { label: { en: "Microsoft 365 sign-in", ja: "Microsoft 365 のサインイン" },
               what: { en: "Inspect it to keep people signing in to your company's Microsoft 365 only.", ja: "傍受すると、会社の Microsoft 365 のテナント以外へのサインインを止められます。" } },
  google_auth: { label: { en: "Google Workspace sign-in", ja: "Google Workspace のサインイン" },
                 what: { en: "Inspect it to keep people signing in to your company's Google accounts only.", ja: "傍受すると、会社の Google アカウント以外でのサインインを止められます。" } },
  okta_auth: { label: { en: "Okta sign-in", ja: "Okta のサインイン" },
               what: { en: "Inspect it to apply your session and account controls.", ja: "傍受すると、セッションとアカウントの制御を適用できます。" } },
  salesforce_auth: { label: { en: "Salesforce sign-in", ja: "Salesforce のサインイン" },
                     what: { en: "Inspect it to apply your login and session controls.", ja: "傍受すると、サインインとセッションの制御を適用できます。" } },
  onelogin_auth: { label: { en: "OneLogin sign-in", ja: "OneLogin のサインイン" }, what: { en: "", ja: "" } },
  ping_auth: { label: { en: "Ping Identity sign-in", ja: "Ping Identity のサインイン" }, what: { en: "", ja: "" } },
  github_auth: { label: { en: "GitHub sign-in", ja: "GitHub のサインイン" }, what: { en: "", ja: "" } },
  openai: { label: { en: "ChatGPT", ja: "ChatGPT" },
            what: { en: "Inspect it to see what leaves your tenant in a prompt.", ja: "傍受すると、プロンプトで社外に送られる内容を検査できます。" } },
  anthropic: { label: { en: "Claude", ja: "Claude" },
               what: { en: "Inspect it to see what leaves your tenant in a prompt.", ja: "傍受すると、プロンプトで社外に送られる内容を検査できます。" } },
  google_gemini: { label: { en: "Gemini", ja: "Gemini" }, what: { en: "", ja: "" } },
  microsoft_copilot: { label: { en: "Microsoft Copilot", ja: "Microsoft Copilot" }, what: { en: "", ja: "" } },
  github_copilot: { label: { en: "GitHub Copilot", ja: "GitHub Copilot" }, what: { en: "", ja: "" } },
  slack: { label: { en: "Slack", ja: "Slack" },
           what: { en: "Inspect it to see files and messages leaving your tenant.", ja: "傍受すると、社外に送られるファイルやメッセージを検査できます。" } },
  zoom: { label: { en: "Zoom", ja: "Zoom" }, what: { en: "", ja: "" } },
  atlassian: { label: { en: "Atlassian (Jira / Confluence)", ja: "Atlassian (Jira / Confluence)" }, what: { en: "", ja: "" } },
  box: { label: { en: "Box", ja: "Box" }, what: { en: "", ja: "" } },
  dropbox: { label: { en: "Dropbox", ja: "Dropbox" }, what: { en: "", ja: "" } },
  google_workspace: { label: { en: "Google Workspace (all Google services)", ja: "Google Workspace（Google の全サービス）" },
                      what: { en: "Gmail, Drive and Docs, and every other Google service such as Search.", ja: "Gmail、ドライブ、ドキュメントのほか、検索なども含めた Google のすべてのサービスです。" } },
  microsoft_365: { label: { en: "Microsoft 365 (Outlook, OneDrive, Teams)", ja: "Microsoft 365（Outlook・OneDrive・Teams など）" },
                   what: { en: "Outlook, OneDrive, SharePoint, Teams and Office, with the Microsoft sign-in.", ja: "Outlook、OneDrive、SharePoint、Teams、Office と、Microsoft のサインインです。" } },
  notion: { label: { en: "Notion", ja: "Notion" }, what: { en: "", ja: "" } },
  // ★ NAMED FOR WHAT THEY HOLD (0.5.2, found writing the Inspection Settings help). These read "calls and sync",
  // and slack_media read "Slack calls": the groups hold SharePoint and OneDrive, Google Drive and Docs, and Slack's
  // file hosts (inspectionposture.SaaSBypassGroups). Left uninspected, files shared there are not checked by DLP.
  m365_optimize: { label: { en: "Microsoft 365 files and meetings", ja: "Microsoft 365 のファイルと会議" },
                   what: { en: "SharePoint, OneDrive and Teams. Not inspected, the files shared there are not checked by DLP.", ja: "ファイルの共有と同期、会議の通信です。傍受しないと、そこで共有されるファイルは DLP で検査されません。" } },
  google_optimize: { label: { en: "Google Drive, Docs and video", ja: "Google のファイルと動画" },
                     what: { en: "Google Drive and Docs content, and video. Not inspected, the files shared there are not checked by DLP.", ja: "Google ドライブやドキュメントの中身と、動画の配信です。傍受しないと、そこで共有されるファイルは DLP で検査されません。" } },
  slack_media: { label: { en: "Slack files", ja: "Slack のファイル" },
                 what: { en: "Not inspected, the files shared in Slack are not checked by DLP.", ja: "傍受しないと、Slack で共有されるファイルは DLP で検査されません。" } },
  zoom_media: { label: { en: "Zoom calls", ja: "Zoom の通話" }, what: { en: "", ja: "" } },
  // The rest are product names, which are the same in both languages. They are listed rather than left to
  // fall through so that no row shows an identifier: a reader who sees "huggingface" in monospace has been
  // handed our catalogue key, and one who sees it beside "Hugging Face" has been handed it twice.
  perplexity: { label: { en: "Perplexity", ja: "Perplexity" }, what: { en: "", ja: "" } },
  mistral: { label: { en: "Mistral", ja: "Mistral" }, what: { en: "", ja: "" } },
  cohere: { label: { en: "Cohere", ja: "Cohere" }, what: { en: "", ja: "" } },
  huggingface: { label: { en: "Hugging Face", ja: "Hugging Face" }, what: { en: "", ja: "" } },
  deepseek: { label: { en: "DeepSeek", ja: "DeepSeek" }, what: { en: "", ja: "" } },
  xai_grok: { label: { en: "Grok (xAI)", ja: "Grok (xAI)" }, what: { en: "", ja: "" } },
  poe: { label: { en: "Poe", ja: "Poe" }, what: { en: "", ja: "" } },
  meta_ai: { label: { en: "Meta AI", ja: "Meta AI" }, what: { en: "", ja: "" } },
  alibaba_qwen: { label: { en: "Qwen (Alibaba)", ja: "Qwen (Alibaba)" }, what: { en: "", ja: "" } },
  moonshot_kimi: { label: { en: "Kimi (Moonshot)", ja: "Kimi (Moonshot)" }, what: { en: "", ja: "" } },
  bytedance_doubao: { label: { en: "Doubao (ByteDance)", ja: "Doubao (ByteDance)" }, what: { en: "", ja: "" } },
  felo: { label: { en: "Felo", ja: "Felo" }, what: { en: "", ja: "" } },
};

// catalogGroupLabel: a built-in catalog group by the name a reader knows it by, on every screen that shows one (0.5.2
// walk, 2026-12-11: Groups & Services, the rule pickers and the rules made here showed "m365_auth", "slack_media").
// A name this table does not know is shown as it is.
function catalogGroupLabel(name) {
  const words = BYPASS_GROUP_WORDS[String(name || "").trim()];
  return words ? bl(words.label) : name;
}

function bypassGroupWords(name) {
  const words = BYPASS_GROUP_WORDS[String(name || "").trim()];
  if (!words) return null;
  // A group we know by name but have nothing extra to say about still gets its readable name.
  return { label: words.label, what: bl(words.what) ? words.what : { en: "", ja: "" } };
}


// posturePlainNote states the current posture in the reader's own words. Falls back to the API's note when the
// mode is one this screen does not know — an unexplained screen is worse than an awkward sentence.
function posturePlainNote(data) {
  const mode = String((data && (data.default_mode || data.mode)) || "").trim();
  // Said without "below": the note is the last thing on the screen.
  if (mode === "decrypt_all") {
    return bl({
      en: "Everything your people reach is inspected, except what is set not to be inspected.",
      ja: "ユーザーが開くものは、「傍受しない」としたものを除いて、すべて傍受します。" });
  }
  if (mode === "bypass_default") {
    return bl({
      en: "Only what is on the list of what to inspect, and what Internet Access rules set to Inspect, is inspected; everything else passes without being looked at. What is set not to be inspected is not inspected even then. Keep the sign-in services inspected, or the limit on which company accounts people may use stops working.",
      ja: "傍受するものの一覧に挙げたものと、「インターネットアクセス」のルールで「傍受する」としたものだけを傍受し、それ以外は中身を見ずに通します。「傍受しない」とした設定は、そのどちらよりも優先されます。サインインのサービスは傍受したままにしてください。外すと、どの会社のアカウントを使えるかの制限（SaaS テナント制限）が効かなくなります。" });
  }
  return (data && data.note) || "";
}

function postureUnknown(){return bl({en:"The outcome is unconfirmed. Reload to check the current settings before retrying.",ja:"反映されたかどうか確かめられませんでした。再読み込みして、いまの設定を確かめてから、もう一度試してください。"})}
// postureFailure is the error a failed write throws. A refusal (4xx) changed nothing and says why in the reader's
// words, marked refused; anything else leaves the outcome unknown. The server's own text stays in .detail.
function postureFailure(r){
 const raw=typeof r?.body?.error==="string"?r.body.error:"",status=Number(r?.status)||0;
 const e=new Error(status>=400&&status<500?postureRefusalWords(status,raw):postureUnknown());
 e.refused=status>=400&&status<500;e.detail=raw;return e;
}
// postureRefused is a refusal decided on this screen, before anything was written.
function postureRefused(message){const e=new Error(message);e.refused=true;return e}
function postureRefusalWords(status,raw){
 const t=String(raw||"");
 if(status===403&&/deployment operator, outside a customer context/i.test(t))return bl({en:"Not changed: only the operator, outside every tenant, can change the deployment's inspection defaults.",ja:"変更できませんでした。配備全体の既定値を変えられるのは、どのテナントにも入っていないオペレーターだけです。"});
 if(status===403)return bl({en:"Not changed: you do not have permission to change this.",ja:"変更できませんでした。この設定を変更する権限がありません。"});
 if(/IPv6 literal/i.test(t))return bl({en:"Not saved: an IPv6 address cannot be listed. Enter a host name.",ja:"保存できませんでした。IPv6 アドレスは指定できません。ホスト名で入力してください。"});
 if(/inspection host pattern|without a URL, path or port/i.test(t))return bl({en:"Not saved: enter each destination as a host name or *.example.com, without a URL, path or port.",ja:"保存できませんでした。宛先は、ホスト名か *.example.com の形で、URL・パス・ポートを付けずに入力してください。"});
 if(/unknown inspection preset/i.test(t))return bl({en:"Not saved: a selected service is no longer offered. Reload and choose again.",ja:"保存できませんでした。選んだサービスの中に、いまは選べないものがあります。再読み込みして、選び直してください。"});
 if(/Legacy bypass selections can only be removed/i.test(t))return bl({en:"Not saved: an older selection can only be cleared. Use Do not inspect it to keep a service uninspected.",ja:"保存できませんでした。以前の選択は外すことしかできません。傍受しないサービスは「傍受しない」で選んでください。"});
 if(status===409)return bl({en:"Not changed: this deployment does not change inspection settings from here.",ja:"変更できませんでした。この配備では、ここで傍受の設定を変えられません。"});
 return bl({en:"Not changed: the request was refused. Reload and check the settings.",ja:"変更できませんでした。再読み込みして、いまの設定を確かめてください。"});
}
// The server's warnings, in the reader's words. One it does not know keeps the server's text.
function postureWarningText(w){
 if(/^bypass_default is decrypting no SaaS sign-in host/.test(String(w)))return bl({en:"No sign-in service is inspected, so the limit on which company accounts people may use (SaaS tenant restriction) does not work. Choose a sign-in service, or add its sign-in hosts to the list of what to inspect.",ja:"サインインのサービスを1つも傍受していないため、どの会社のアカウントを使えるかの制限（SaaS テナント制限）が効きません。サインインのサービスを選ぶか、そのサインインのホストを傍受するものの一覧に加えてください。"});
 return String(w);
}
// A read of the inspection settings that failed, in the reader's words.
function postureReadFailure(r){
 if(r&&r.status===403)return bl({en:"You do not have permission to read the inspection settings.",ja:"傍受の設定を見る権限がありません。"});
 return bl({en:"The inspection settings could not be read.",ja:"傍受の設定を読み込めませんでした。"});
}
function validatedInspectionPosture(body,tenant){
 if(!body || typeof body!=="object" || !tenant || typeof tenant.tenant_id!=="string" || !tenant.tenant_id || body.tenant_id!==tenant.tenant_id || body.scope!=="deployment" || !["decrypt_all","bypass_default"].includes(body.default_mode))throw new Error("Invalid inspection settings or organization response");
 const data={...body};for(const key of ["configurable","runtime_available","can_manage_rules","known_bypass_enabled"]){if(typeof data[key]!=="boolean")throw new Error("Invalid inspection capability")}
 if(data.device_scoped!==undefined && typeof data.device_scoped!=="boolean")throw new Error("Invalid device inspection scope");
 for(const key of ["decrypt_allowlist_hosts","decrypt_allowlist_groups","bypass_groups","intercept_hosts","effective_bypass","warnings"]){if(key!=="warnings" && !Object.hasOwn(data,key))throw new Error("Incomplete inspection list");if(data[key]==null)data[key]=[];if(!Array.isArray(data[key]) || data[key].some(v=>typeof v!=="string"))throw new Error("Invalid inspection list")}
 for(const key of ["auth_decrypt_groups","saas_bypass_groups"]){if(!Array.isArray(data[key]) || data[key].some(g=>!g || typeof g.name!=="string" || !g.name || typeof g.selected!=="boolean" || !Array.isArray(g.patterns) || g.patterns.some(p=>typeof p!=="string")))throw new Error("Invalid inspection presets")}
 return data;
}
function validatedInspectionMutation(r,before,patch){
 if(!r?.ok)throw postureFailure(r);if(r.status!==200)throw new Error(postureUnknown());
 const saved=validatedInspectionPosture(r.body,{tenant_id:before.tenant_id});
 for(const [key,value]of Object.entries(patch)){
  const actual=saved[key==="mode"?"default_mode":key];
  if(Array.isArray(value)){const expected=[...new Set(value.map(v=>key==="decrypt_allowlist_hosts"?v.trim().toLowerCase():v.trim()).filter(Boolean))];if(JSON.stringify(expected)!==JSON.stringify(actual))throw new Error(postureUnknown())}
  else if(value!==actual)throw new Error(postureUnknown());
 }
 return saved;
}
async function saveInspectionPatch(result,data,patch,message){
 if(result.isConnected===false)return false;
 const r=await apiFetch("POST","/admin/inspection-posture",patch);validatedInspectionMutation(r,data,patch);if(result.isConnected!==false)uiToast(message,"ok");return true;
}
async function inspectionPostureMutation(result,operation){
 if(result.__posturePending || result.isConnected===false)return;result.__posturePending=true;
 const controls=[...result.querySelectorAll("button,input,textarea")].map(e=>[e,e.disabled]);controls.forEach(([e])=>e.disabled=true);
 result.querySelectorAll(".posture-error").forEach(e=>e.remove());let reload=false;
 // A refusal says why and that nothing changed; anything else is an outcome nobody can vouch for.
 try{reload=await operation()===true}catch(e){if(result.isConnected!==false)result.prepend(el("p",{class:"posture-error ui-callout ui-callout-warn",role:"alert",title:e?.detail||"",text:e?.refused?e.message:postureUnknown()}))}
 finally{result.__posturePending=false;controls.forEach(([e,disabled])=>e.disabled=disabled)}
 if(reload && result.isConnected!==false)await loadInspectionPosture(result);
}
