"use strict";

// applications.js — "Applications" view on the shared ui.js primitives (product-quality pattern, see
// docs/console_ux_design_direction.md): list with search + filters + badges + states, and a typed "Add
// application" form (no JSON). Replaces the raw-JSON applications card.
// Backend: GET /admin/applications -> {applications:[…]}, POST /admin/applications {application_id,name,
// application_type,status,application_sensitivity}.

let _appsState = { search: "", type: "all" };

// The signed-in administrator's permissions, or null when the Console does not know them. A control the server
// always refuses is not offered (the pattern of networkzones.js): read-only roles saw Add, Edit, Publish and Delete
// and met a refusal in English.
function appsPermissions() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) ? permissions : null;
}
function appsCan(permission) {
  const permissions = appsPermissions();
  return !!permissions && (permissions.includes(permission) || permissions.includes("*"));
}

// appsRefusal says why the server refused, in the reader's words. The server's sentence is English and names its own
// fields; an English reader keeps it, a Japanese reader is told what it means.
const APPS_REFUSALS = [
  [/destination is required to publish/, { en: "Enter the private destination.", ja: "社内の宛先を入力してください。" }],
  [/destination_port must be between/, { en: "Enter a port from 1 to 65535.", ja: "ポートは、1から65535までの数字で入力してください。" }],
  [/connector_group_id is invalid/, { en: "Choose the site again.", ja: "サイトを選び直してください。" }],
  [/routing_namespace is invalid/, { en: "The namespace takes letters, digits, _ and - only.", ja: "名前空間には、英数字、_、- だけが使えます。" }],
  [/existing destination is read-only/, { en: "This app's destination was added on Groups & Services, and you are not permitted to change it there.", ja: "このアプリの宛先は「グループとサービス」で追加されたものです。この宛先を変更する権限がありません。" }],
  [/config-seeded and cannot be deleted/, { en: "This app comes from the deployment's configuration and cannot be deleted here.", ja: "このアプリは配備の設定から作られているため、ここでは削除できません。" }],
];
function appsRefusal(r) {
  // An app read before its destination became a range is still offered the test: the server refuses it by code.
  if (r && r.body && typeof r.body === "object" && r.body.code === "range_route_not_testable") {
    return bl({ en: "An app whose destination is an address range has no single host to test.", ja: "宛先がアドレス範囲のアプリは、接続テストできません。" });
  }
  const said = r && r.body && typeof r.body === "object" ? String(r.body.error || r.body.message || "") : "";
  const known = APPS_REFUSALS.find(([pattern]) => pattern.test(said));
  if (known) return bl(known[1]);
  const status = r ? r.status : 0;
  const words = status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to do this.", ja: "この操作をする権限がありません。" }
    : status === 404 ? { en: "This application was not found. Reload the list.", ja: "このアプリは見つかりませんでした。一覧を再読み込みしてください。" }
    : status === 409 ? { en: "This conflicts with a change made meanwhile. Reload and try again.", ja: "ほかの変更と重なったため、実行できませんでした。再読み込みしてから、もう一度試してください。" }
    : status >= 400 && status < 500 ? { en: "The request was refused. Check what you entered.", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" }
    : { en: "It could not be confirmed whether this took effect. Reload the list and check before trying again.", ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" };
  return bl({ en: said || words.en, ja: words.ja });
}
function appsReadFailure(status) {
  return bl(status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to view the applications.", ja: "アプリの一覧を見る権限がありません。" }
    : { en: "The applications could not be loaded.", ja: "アプリの一覧を読み込めませんでした。" });
}

function renderApplicationsView(content) {
  content.innerHTML = "";
  const canWrite = appsCan("admin.applications.write");
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Applications", ja: "アプリ" }) }),
      // Rules choose a published internal app (its rule destination is made on publishing); an app that is only
      // added, and a SaaS app here, are not in the rules' destination lists.
      el("p", { class: "ui-view-desc", text: bl({ en: "Your internal apps and SaaS apps. A published internal app can be chosen as a rule destination.", ja: "社内アプリと SaaS アプリです。公開した社内アプリは、ルールの宛先として選べます。" }) }),
    ]),
    el("div", { class: "ui-row-actions" }, canWrite ? [
      el("button", { class: "ui-btn", text: bl({ en: "+ Publish private app", ja: "+ 社内アプリを公開" }), onClick: () => openPublishWizard(content) }),
      el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add application", ja: "+ アプリを追加" }), onClick: () => openAppForm(content) }),
    ] : []),
  ]));
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search applications…", ja: "アプリを検索…" }) });
  search.value = _appsState.search;
  search.addEventListener("input", () => { _appsState.search = search.value; renderAppList(host); });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種別" }), type: "select", value: _appsState.type, options: [
    { value: "all", label: bl({ en: "All types", ja: "すべて" }) },
    { value: "private_app", label: bl({ en: "Internal app", ja: "社内アプリ" }) },
    { value: "saas", label: bl({ en: "SaaS app", ja: "SaaS アプリ" }) },
  ] });
  typeF.el.style.marginBottom = "0";
  typeF.el.querySelector("select").addEventListener("change", () => { _appsState.type = typeF.get(); renderAppList(host); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, typeF.el, el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderAppList(host) })]));
  const host = el("div", {});
  content.appendChild(host);
  renderAppList(host);
}

// appSensitivityLabel names an application's sensitivity in the reader's words. The list printed the stored value,
// so an application published from a connector read "medium" in English on a Japanese screen (2026-11-08,
// acceptance C). The values come from the form (low/normal/high) and from built-in route profiles.
// "medium" is what the catalog stores when nothing was chosen, and only "high" changes what the Edge does, so it is
// the form's Normal: the list read 中, a value the form did not offer.
function appSensitivityLabel(v) {
  const labels = { low: { en: "Low", ja: "低" }, normal: { en: "Normal", ja: "標準" }, medium: { en: "Normal", ja: "標準" }, high: { en: "High", ja: "高" }, critical: { en: "Critical", ja: "重大" }, internal: { en: "Internal", ja: "社内" } };
  const key = String(v || "normal").trim().toLowerCase();
  return labels[key] ? bl(labels[key]) : String(v);
}
// appStatusLabel: the list printed "disabled" and "draft" as stored.
function appStatusLabel(v) {
  const labels = { active: { en: "Active", ja: "有効" }, disabled: { en: "Disabled", ja: "無効" }, draft: { en: "Draft", ja: "下書き" } };
  return labels[v] ? bl(labels[v]) : (v || "—");
}
function appTypeLabel(t) {
  return t === "saas" ? bl({ en: "SaaS app", ja: "SaaS アプリ" }) : t === "private_app" ? bl({ en: "Internal app", ja: "社内アプリ" }) : (t || "—");
}
// appTestable: the connection test probes the route the Edge would use. An app with no published or configured
// route has none, and the test went to a placeholder address and reported "no connector"; a disabled app is never
// routed. Neither is offered the test. Nor is an app whose destination is an address range: the probe takes one
// host, and the server refuses the test of a range (code range_route_not_testable).
function appTestable(a) {
  return a.application_type === "private_app" && a.status !== "disabled" && (a.published === true || a.route_ref === "route_profile_configured")
    && !appDestinationIsRange(a.destination);
}
// appDestinationIsRange: is the destination an address range (CIDR), by the shape the server reads one
// (net.ParseCIDR in connector_reachability.go reachabilityRouteIsRange)? An IPv4 or IPv6 address, "/", a prefix
// length the address family allows.
function appDestinationIsRange(destination) {
  const parts = String(destination || "").trim().split("/");
  if (parts.length !== 2 || !/^\d+$/.test(parts[1])) return false;
  const bits = Number(parts[1]);
  const octet = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
  if (new RegExp("^" + octet + "(\\." + octet + "){3}$").test(parts[0])) return bits <= 32;
  return parts[0].includes(":") && /^[0-9A-Fa-f:.]+$/.test(parts[0]) && bits <= 128;
}

async function renderAppList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let apps;
  try {
    const r = await apiFetch("GET", "/admin/applications");
    if (!r.ok) { if (!current()) return; uiState(host, "error", appsReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAppList(host) }); return; }
    apps = (r.body && r.body.applications) || [];
  } catch (e) { if (!current()) return; uiState(host, "error", appsReadFailure(0), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAppList(host) }); return; }
  const canWrite = appsCan("admin.applications.write");
  const q = _appsState.search.trim().toLowerCase();
  const filtered = apps.filter((a) => {
    if (_appsState.type !== "all" && a.application_type !== _appsState.type) return false;
    if (q && !((a.name || "").toLowerCase().includes(q) || (a.application_id || "").toLowerCase().includes(q))) return false;
    return true;
  });
  if (apps.length === 0) { if (!current()) return; uiState(host, "empty", bl({ en: "No applications yet. An internal app can be chosen in rules once it is published.", ja: "アプリはまだありません。社内アプリは、公開するとルールの宛先として選べるようになります。" })); return; }
  if (filtered.length === 0) { if (!current()) return; uiState(host, "empty", bl({ en: "No applications match your search.", ja: "一致するアプリはありません。" })); return; }
  const rows = filtered.sort((a, b) => (a.name || "").localeCompare(b.name || "")).map((a) => {
    const isPrivate = a.application_type === "private_app";
    const publishedBadge = a.published
      ? uiBadge(bl({ en: "Published", ja: "公開中" }), "ok")
      : (isPrivate ? uiBadge(bl({ en: "Not published", ja: "未公開" }), "off") : el("span", { text: "—" }));
    const actions = [];
    if (canWrite) actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openAppForm(document.getElementById("content"), a) }));
    if (isPrivate) {
      if (appTestable(a)) actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Test reachability", ja: "接続テスト" }), onClick: () => testReachability(a) }));
      if (canWrite && a.published) {
        actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Unpublish", ja: "公開を停止" }), onClick: () => unpublishApp(a) }));
      } else if (canWrite) {
        actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Publish", ja: "公開" }), onClick: () => openPublishWizard(document.getElementById("content"), a) }));
      }
    }
    if (canWrite) actions.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => deleteApp(a) }));
    return el("tr", {}, [
      el("td", {}, [el("a", { href: "#", "data-app-details": a.application_id, onClick: (e) => { if (e && e.preventDefault) e.preventDefault(); openAppDetails(a); } }, el("strong", { text: a.name || a.application_id })),
        el("div", { class: "ui-view-desc" }, el("code", { text: a.application_id }))]),
      el("td", { text: appTypeLabel(a.application_type) }),
      el("td", {}, uiBadge(appSensitivityLabel(a.application_sensitivity), (a.application_sensitivity === "high" || a.application_sensitivity === "critical") ? "warn" : "off")),
      el("td", {}, publishedBadge),
      el("td", {}, uiBadge(appStatusLabel(a.status), a.status === "active" ? "ok" : "off")),
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Application", ja: "アプリ" }) }),
      el("th", { text: bl({ en: "Type", ja: "種別" }) }),
      el("th", { text: bl({ en: "Sensitivity", ja: "重要度" }) }),
      el("th", { text: bl({ en: "Published", ja: "公開" }) }),
      el("th", { text: bl({ en: "Status", ja: "状態" }) }),
      el("th", { class: "ui-row-actions", text: bl({ en: "Actions", ja: "操作" }) }),
    ])),
    el("tbody", {}, rows),
  ]));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing " + filtered.length + " / " + apps.length, ja: apps.length + "件中" + filtered.length + "件を表示" }) }));
}

// appPublishedAsLabel: how a published internal app is published (the wizard's App type), or that it is not.
function appPublishedAsLabel(a) {
  if (a.application_type !== "private_app") return "—";
  if (!a.published) return bl({ en: "Not published", ja: "未公開" });
  const as = { web: { en: "Published as a web app", ja: "Web アプリとして公開中" }, tcp: { en: "Published as a TCP app", ja: "TCP アプリとして公開中" },
    network: { en: "Published as a network route", ja: "ネットワークルートとして公開中" } }[a.publish_protocol || "web"];
  return as ? bl(as) : bl({ en: "Published", ja: "公開中" });
}

// appRulesNaming finds the rules whose destination is this application (its rule destination, app-<id>), directly
// or through a group it is in, on Connector Access and Internet Access. Group membership is the server's (the
// group's members), as the rules are compiled with it. Throws when the rules cannot be read. A group list or a
// group's members that cannot be read is not taken for "not in it": unchecked says so — "forbidden" when this
// administrator may not read it, "unavailable" otherwise — and only answers that were read count as none.
async function appRulesNaming(appID) {
  const endpointID = "app-" + appID;
  const [ew, eg, gr] = await Promise.all([
    apiFetch("GET", "/admin/rules?plane=east_west"), apiFetch("GET", "/admin/rules?plane=egress"),
    apiFetch("GET", "/admin/assets/groups").catch(() => null),
  ]);
  if (!ew || !ew.ok || !Array.isArray(ew.body) || !eg || !eg.ok || !Array.isArray(eg.body)) throw new Error("rules not read");
  const rules = [...ew.body.filter((r) => r && (r.direction || "outbound") === "outbound").map((r) => ({ rule: r, plane: "east_west" })),
    ...eg.body.filter(Boolean).map((r) => ({ rule: r, plane: "egress" }))];
  const destinations = (x) => (Array.isArray(x.rule.destination) ? x.rule.destination : []);
  let unchecked = "";
  const missed = (r) => { if (unchecked !== "forbidden") unchecked = r && r.status === 403 ? "forbidden" : "unavailable"; };
  const groupsRead = !!(gr && gr.ok && Array.isArray(gr.body));
  if (!groupsRead && rules.some((x) => destinations(x).some((d) => d !== endpointID && d !== "*"))) missed(gr);
  const groups = groupsRead ? gr.body : [];
  const groupByID = new Map(groups.filter((g) => g && typeof g.id === "string").map((g) => [g.id, g]));
  const named = new Set(rules.flatMap((x) => destinations(x).filter((d) => groupByID.has(d))));
  const holding = new Set();
  await Promise.all([...named].map(async (id) => {
    let m;
    try {
      m = await apiFetch("GET", "/admin/assets/groups/" + encodeURIComponent(id) + "/members");
    } catch (_) { missed(null); return; }
    if (!m || !m.ok || !Array.isArray(m.body)) { missed(m); return; }
    if (m.body.includes(endpointID)) holding.add(id);
  }));
  const out = [];
  for (const x of rules) {
    const dest = destinations(x);
    if (dest.includes(endpointID)) out.push({ ...x, via: "" });
    else { const g = dest.find((d) => holding.has(d)); if (g) out.push({ ...x, via: groupByID.get(g).alias || g }); }
  }
  return { rules: out, unchecked };
}

// openAppDetails shows one application: how it is published and where it goes, the rules that name it (each opens
// in its own screen), and the last connection test run from this Console, with a button to run one.
function openAppDetails(a) {
  const kv = (label, value) => el("div", { class: "ui-kv-row" }, [el("div", { class: "ui-kv-key", text: label }),
    el("div", { class: "ui-kv-val" }, typeof value === "string" || value == null ? el("span", { text: value || "—" }) : value)]);
  const isPrivate = a.application_type === "private_app";
  const siteCell = el("span", {}, el("span", { text: a.connector_group_id ? "…" : "—" }));
  const body = [
    kv(bl({ en: "Type", ja: "種別" }), appTypeLabel(a.application_type)),
    kv(bl({ en: "Published", ja: "公開" }), appPublishedAsLabel(a)),
  ];
  if (isPrivate) {
    body.push(kv(bl({ en: "Destination", ja: "宛先" }), a.destination ? el("code", { text: a.destination + (a.destination_port ? ":" + a.destination_port : "") }) : "—"));
    body.push(kv(bl({ en: "Site", ja: "サイト" }), siteCell));
    if (a.routing_namespace) body.push(kv(bl({ en: "Routing namespace", ja: "名前空間" }), a.routing_namespace));
  }
  body.push(kv(bl({ en: "Sensitivity", ja: "重要度" }), appSensitivityLabel(a.application_sensitivity)));
  body.push(kv(bl({ en: "Status", ja: "状態" }), appStatusLabel(a.status)));

  const rulesBox = el("div", {}, el("span", { class: "ui-view-desc", text: "…" }));
  body.push(el("h4", { text: bl({ en: "Rules that name it", ja: "このアプリを宛先にしたルール" }), style: "margin:12px 0 4px;" }), rulesBox);

  const lastBox = el("div", {});
  const testBox = el("div", {});
  const drawLast = () => {
    lastBox.innerHTML = "";
    const last = _appsLastTest[a.application_id];
    lastBox.appendChild(kv(bl({ en: "Last test", ja: "前回のテスト" }), last
      ? el("span", {}, [reachVerdictBadge(last.res), el("span", { class: "ui-view-desc", text: " " + uiWhen(last.at) })])
      : bl({ en: "Not tested yet", ja: "まだテストしていません" })));
  };
  drawLast();
  body.push(el("h4", { text: bl({ en: "Connection test", ja: "接続テスト" }), style: "margin:12px 0 4px;" }), lastBox);
  const footer = [];
  const close = el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }) });
  footer.push(close);
  if (appTestable(a)) {
    const test = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Test reachability", ja: "接続テスト" }) });
    test.addEventListener("click", async () => {
      if (test.disabled) return;
      test.disabled = true;
      await reachRender(testBox, a);
      drawLast();
      test.disabled = false;
    });
    footer.push(test);
    body.push(testBox);
  }
  const m = uiModal({ title: a.name || a.application_id, body, footer });
  close.addEventListener("click", () => m.close());

  if (isPrivate && a.connector_group_id) {
    // By the site's name, as the publish wizard names it; its id when the site cannot be found.
    const showSite = (text) => { siteCell.innerHTML = ""; siteCell.appendChild(el("span", { text })); };
    apiFetch("GET", "/admin/sites").then((r) => {
      const site = ((r && r.ok && r.body && r.body.sites) || []).find((x) => x && x.site_id === a.connector_group_id);
      showSite(site ? (site.name || site.site_id) : a.connector_group_id);
    }).catch(() => showSite(a.connector_group_id));
  }
  appRulesNaming(a.application_id).then(({ rules: found, unchecked }) => {
    rulesBox.innerHTML = "";
    if (unchecked) {
      rulesBox.appendChild(el("p", { class: "ui-view-desc", "data-rules-unchecked": unchecked, text: unchecked === "forbidden"
        ? bl({ en: "Some rules could not be checked: you may not read the groups they name.", ja: "一部のルールを確認できませんでした。ルールの宛先のグループを読む権限がない可能性があります。" })
        : bl({ en: "Some rules could not be checked. Open this again later.", ja: "一部のルールを確認できませんでした。時間をおいて、もう一度開いてください。" }) }));
    } else if (!found.length) { rulesBox.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No rule names this app.", ja: "このアプリを宛先にしたルールはありません。" }) })); return; }
    for (const x of found) {
      const screen = x.plane === "east_west" ? bl({ en: "Connector Access", ja: "コネクター経由のアクセス" }) : bl({ en: "Internet Access", ja: "インターネットアクセス" });
      const name = x.rule.name ? (typeof ruleDisplayName === "function" ? ruleDisplayName(x.rule.name) : x.rule.name) : bl({ en: "(unnamed rule)", ja: "（名前のないルール）" });
      rulesBox.appendChild(el("div", { class: "ui-kv-row" }, [
        el("div", { class: "ui-kv-key" }, [el("strong", { text: name, title: x.rule.id }),
          x.via ? el("div", { class: "ui-view-desc", text: bl({ en: "through the group " + x.via, ja: "グループ「" + x.via + "」に含まれるため" }) }) : null]),
        el("div", { class: "ui-kv-val" }, [
          typeof accessBadge === "function" && x.rule.action ? accessBadge(x.rule.action.access) : null,
          typeof rulesOpen === "function" ? el("a", { href: "#", style: "margin-left:8px", text: bl({ en: "Open " + screen, ja: "「" + screen + "」を開く" }),
            onClick: (e) => { if (e && e.preventDefault) e.preventDefault(); m.close(); rulesOpen(x.plane, x.rule.id); } }) : el("span", { class: "ui-view-desc", text: screen }),
        ]),
      ]));
    }
  }).catch(() => {
    rulesBox.innerHTML = "";
    rulesBox.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "The rules could not be read.", ja: "ルールを読み込めませんでした。" }) }));
  });
  return m;
}

// The catalog POST replaces an entry. Preserve fields outside this form from a
// fresh detail read instead of resetting routing, classification and SaaS metadata.
async function appSaveBase(id, editing) {
  const r = await apiFetch("GET", "/admin/applications/" + encodeURIComponent(id));
  if (r.status === 404 && !editing) return {};
  if (!r.ok) throw new Error("HTTP " + r.status);
  const entry = r.body;
  if (!entry || typeof entry !== "object" || Array.isArray(entry) || entry.application_id !== id ||
      !["private_app", "saas"].includes(entry.application_type)) {
    throw new Error("Invalid application response");
  }
  const strings = ["tenant_id", "name", "service_family", "protocol", "destination_role",
    "application_sensitivity", "route_ref", "saas_provider", "saas_category", "saas_risk_tier", "status"];
  if (strings.some(key => typeof entry[key] !== "string") ||
      ["domain_pattern_count", "sni_pattern_count"].some(key => !Number.isSafeInteger(entry[key]) || entry[key] < 0) ||
      !Object.hasOwn(entry, "tags") || (entry.tags !== null && (!Array.isArray(entry.tags) || entry.tags.some(tag => typeof tag !== "string"))) ||
      !Object.hasOwn(entry, "updated_at") || (entry.updated_at !== null && typeof entry.updated_at !== "string")) {
    throw new Error("Invalid application response");
  }
  return entry;
}

// A stored value the form does not offer stays selectable, so an unrelated edit does not change it, and is named as
// the list names it. A stored "medium" takes the place of Normal, which it means: two Normals would be one too many.
function appOptionsWithCurrent(options, value, label) {
  if (!value || options.some(o => o.value === value)) return options;
  if (value === "medium") return options.map(o => (o.value === "normal" ? { value, label: o.label } : o));
  return options.concat([{ value, label: label ? label(value) : value }]);
}

function openAppForm(content, existing) {
  existing = existing || null;
  const idF = uiField({ name: "id", label: bl({ en: "Application ID", ja: "アプリ ID" }), required: true, value: existing ? existing.application_id : "",
    placeholder: "wiki", hint: bl({ en: "A short unique key. Editing an existing ID updates that application.", ja: "ほかと重ならない短い ID です。既存の ID を入力すると、そのアプリを更新します。" }),
    validate: (v) => (/\s/.test(v) ? bl({ en: "No spaces allowed.", ja: "空白は使えません。" }) : "") });
  if (existing) idF.el.querySelector("input").setAttribute("readonly", "true");
  const nameF = uiField({ name: "name", label: bl({ en: "Display name", ja: "アプリ名" }), required: true, value: existing ? existing.name : "", placeholder: bl({ en: "Wiki", ja: "社内 Wiki" }) });
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種別" }), type: "select", value: existing ? existing.application_type : "private_app", options: [
    { value: "private_app", label: bl({ en: "Internal app", ja: "社内アプリ" }) },
    { value: "saas", label: bl({ en: "SaaS app", ja: "SaaS アプリ" }) },
  ] });
  const sensF = uiField({ name: "sensitivity", label: bl({ en: "Sensitivity", ja: "重要度" }), type: "select", value: existing ? existing.application_sensitivity : "normal", options: appOptionsWithCurrent([
    { value: "low", label: bl({ en: "Low", ja: "低" }) },
    { value: "normal", label: bl({ en: "Normal", ja: "標準" }) },
    { value: "high", label: bl({ en: "High", ja: "高" }) },
  ], existing && existing.application_sensitivity, appSensitivityLabel) });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: existing ? existing.status : "active", options: appOptionsWithCurrent([
    { value: "active", label: bl({ en: "Active", ja: "有効" }) },
    { value: "disabled", label: bl({ en: "Disabled", ja: "無効" }) },
  ], existing && existing.status, appStatusLabel) });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: existing ? bl({ en: "Save changes", ja: "保存" }) : bl({ en: "Add application", ja: "アプリを追加" }) });
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: (e) => { if (e.target === backdrop) backdrop.remove(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: existing ? bl({ en: "Edit application", ja: "アプリを編集" }) : bl({ en: "Add an application", ja: "アプリを追加" }) }),
      el("div", { class: "ui-modal-body" }, [idF.el, nameF.el, typeF.el, sensF.el, statusF.el]),
      el("div", { class: "ui-modal-foot" }, [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => backdrop.remove() }), submit]),
    ]),
  ]);
  submit.addEventListener("click", async () => {
    if (submit.disabled || !idF.validate() || !nameF.validate()) return;
    submit.disabled = true;
    const fail = (m) => { submit.disabled = false; idF.setError(m); uiToast(m, "err"); };
    const edited = { application_id: idF.get(), name: nameF.get(), application_type: typeF.get(), application_sensitivity: sensF.get(), status: statusF.get() };
    let base;
    // The read of the current entry failed or could not be used: nothing was written.
    try { base = await appSaveBase(edited.application_id, Boolean(existing)); }
    catch (e) { fail(bl({ en: "The application's current settings could not be read, so nothing was saved. Try again.", ja: "アプリのいまの設定を読み込めなかったため、保存できませんでした。もう一度試してください。" })); return; }
    let r;
    try { r = await apiFetch("POST", "/admin/applications", { ...base, ...edited }); }
    catch (e) { fail(appsRefusal({ status: 0 })); return; }
    if (!r.ok) { fail(appsRefusal(r)); return; }
    backdrop.remove();
    uiToast(existing ? bl({ en: "Application saved.", ja: "アプリを保存しました。" }) : bl({ en: "Application added.", ja: "アプリを追加しました。" }), "ok");
    renderApplicationsView(document.getElementById("content"));
  });
  document.body.appendChild(backdrop);
  (existing ? nameF : idF).focus();
}

// openPublishWizard — Connector UX Slice 2. Publish a Private App: name -> type -> destination -> Site
// (from GET /admin/sites) -> Publish. The answer makes "Published != Allow" explicit: the server
// returns published_route / policy_assigned / users_allowed_now, surfaced to the operator so a freshly
// published app is clearly reachable-but-unauthorized until a policy is bound. There is no review before the
// publish, so the button says Publish.
function applicationWriteError(r) {
  const restriction = typeof uiRestrictionRefusal === "function" ? uiRestrictionRefusal(r) : null;
  if (restriction) return restriction;
  if (r.body && r.body.partial && r.body.error === "application_asset_update_unconfirmed") {
    return bl({ en: "The application changed, but saving its rule destination was not confirmed. Reload and check both before retrying.", ja: "アプリは変更しましたが、ルールで使う宛先が保存されたかどうか確かめられませんでした。再読み込みして、両方のいまの状態を確かめてから、もう一度試してください。" });
  }
  return appsRefusal(r);
}
// A CIDR collision in the reader's words: the server's relation, the route it collides with ("published_app:<id>",
// "site:<id>", "connector:<id>") and its five resolutions came through in English, with a permission name.
const APPS_COLLISION_RELATIONS = { equal: { en: "the same range", ja: "既存の範囲と同じ" }, contains: { en: "contains it", ja: "既存の範囲を含む" },
  contained_by: { en: "inside it", ja: "既存の範囲に含まれる" }, overlap: { en: "overlaps it", ja: "既存の範囲と一部が重なる" } };
const APPS_COLLISION_CHOICES = {
  use_fqdn: { en: "Publish by host name (FQDN) instead of a CIDR", ja: "CIDR ではなく、ホスト名（FQDN）で公開する" },
  assign_namespace: { en: "Give this CIDR a routing namespace", ja: "この CIDR に名前空間を指定して区別する" },
  bind_site: { en: "Choose a different site for this route", ja: "このルートに別のサイトを指定する" },
  narrow_host_route: { en: "Publish a single host instead of a broad CIDR", ja: "広い CIDR ではなく、1台のホストだけを公開する" },
  high_risk_override: { en: "Publish despite the overlap, accepting the risk", ja: "リスクを承知のうえで、重なったまま公開する" },
};
function appsCollisionLine(c, siteName) {
  const relation = APPS_COLLISION_RELATIONS[c.relation] ? bl(APPS_COLLISION_RELATIONS[c.relation]) : bl(APPS_COLLISION_RELATIONS.overlap);
  const source = String(c.source || "");
  const at = source.indexOf(":"), kind = at > 0 ? source.slice(0, at) : "", ref = at > 0 ? source.slice(at + 1) : "";
  const where = kind === "published_app" ? bl({ en: "the published app " + ref, ja: "公開中のアプリ「" + ref + "」" })
    : kind === "site" ? bl({ en: "the networks of site " + siteName(ref), ja: "サイト「" + siteName(ref) + "」のネットワーク" })
    : kind === "connector" ? bl({ en: "a connector's networks", ja: "コネクターのネットワーク" }) : "";
  return (c.cidr || "") + " ↔ " + (c.with_cidr || "") + bl({ en: " (" + relation + ")", ja: "（" + relation + "）" }) +
    (where ? bl({ en: ": ", ja: "：" }) + where : "") + (c.namespace ? bl({ en: ", namespace " + c.namespace, ja: "、名前空間「" + c.namespace + "」" }) : "");
}
function applicationPublishConfirmed(r, applicationID) {
  const body = r && r.body, app = body && body.application, review = body && body.review;
  return r && r.status === 200 && body && body.schema_version === "application_publish.v1" &&
    app && app.application_id === applicationID && app.published === true &&
    review && typeof review.published_route === "boolean" && typeof review.policy_assigned === "boolean" &&
    Number.isSafeInteger(review.users_allowed_now) && review.users_allowed_now >= 0;
}
function openPublishWizard(content, existing) {
  existing = existing || null;
  const idF = uiField({ name: "pub_id", label: bl({ en: "Application ID", ja: "アプリ ID" }), required: true, value: existing ? existing.application_id : "",
    placeholder: "jira", hint: bl({ en: "Short unique key. Publishing an existing private app re-uses its ID.", ja: "ほかと重ならない短い ID です。既存の社内アプリを公開するときは、その ID をそのまま使います。" }),
    validate: (v) => (/\s/.test(v) ? bl({ en: "No spaces allowed.", ja: "空白は使えません。" }) : "") });
  if (existing) idF.el.querySelector("input").setAttribute("readonly", "true");
  const nameF = uiField({ name: "pub_name", label: bl({ en: "App name", ja: "アプリ名" }), required: true, value: existing ? (existing.name || "") : "", placeholder: bl({ en: "Internal Jira", ja: "社内 Jira" }) });
  const typeF = uiField({ name: "pub_type", label: bl({ en: "App type", ja: "種別" }), type: "select", value: existing ? (existing.publish_protocol || "web") : "web", options: [
    { value: "web", label: bl({ en: "Web app", ja: "Web アプリ" }) },
    { value: "tcp", label: bl({ en: "TCP app", ja: "TCP アプリ" }) },
    { value: "network", label: bl({ en: "Network route", ja: "ネットワークルート" }) },
  ] });
  const destF = uiField({ name: "pub_dest", label: bl({ en: "Private destination", ja: "社内の宛先" }), required: true, value: existing ? (existing.destination || "") : "",
    placeholder: "jira.internal.example.com", hint: bl({ en: "Host the connector reaches on your private network.", ja: "コネクターが社内ネットワークで接続するホストです。" }) });
  const portF = uiField({ name: "pub_port", label: bl({ en: "Port", ja: "ポート" }), type: "text", value: existing && existing.destination_port ? String(existing.destination_port) : "",
    placeholder: "443", validate: (v) => (v && !/^\d{1,5}$/.test(v) ? bl({ en: "Port must be a number.", ja: "ポートは数字で入力してください。" }) : "") });
  // A site is required: the published route is carried by a connector of the site it names, and a publish without
  // one answered "Published route: yes" for an app no connector could reach.
  const siteF = uiField({ name: "pub_site", label: bl({ en: "Site", ja: "サイト" }), type: "select", required: true, value: existing ? (existing.connector_group_id || "") : "", options: [
    { value: "", label: bl({ en: "Loading sites…", ja: "サイトを読み込み中…" }) },
  ] });
  const siteNames = Object.create(null);
  const siteName = (id) => siteNames[id] || id;
  // Slice 5: routing namespace scopes a CIDR (network) route so overlapping private ranges can coexist across
  // sites. Shown for all types but only consulted for Network routes; a network route with no namespace is
  // "ambiguous" and blocked by default on a CIDR collision.
  const nsF = uiField({ name: "pub_namespace", label: bl({ en: "Routing namespace (CIDR routes)", ja: "名前空間（CIDR のルート用）" }), value: existing ? (existing.routing_namespace || "") : "",
    placeholder: "site-tokyo", hint: bl({ en: "Scopes a network/CIDR route so overlapping ranges can coexist across sites. Optional for FQDN/host apps.", ja: "CIDR のルートを区別するための名前です。サイトどうしでアドレス範囲が重なっていても共存できます。FQDN やホストのアプリでは省略できます。" }),
    validate: (v) => (v && !/^[A-Za-z0-9_-]+$/.test(v) ? bl({ en: "Letters, digits, _ and - only.", ja: "英数字、_、- だけが使えます。" }) : "") });
  // raw-IP guidance: when the destination is an IP address or range, nudge toward a host name. Nothing is looked up
  // (the hint used to say no DNS name had been found, and no lookup is made).
  const ipEvidence = el("div", { class: "ui-field-hint", style: "display:none" });
  const refreshIPEvidence = () => {
    const v = (destF.get() || "").trim();
    const isIPLiteral = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(v) || /^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(v) && v.indexOf(":") >= 0;
    if (isIPLiteral) {
      ipEvidence.style.display = "block";
      ipEvidence.textContent = bl({ en: "This is an IP address or range. Where the destination has a host name (FQDN), publishing by the name is recommended.", ja: "IP アドレスかアドレス範囲が入力されています。宛先にホスト名（FQDN）があれば、ホスト名で指定することをおすすめします。" });
    } else {
      ipEvidence.style.display = "none";
    }
  };
  // Populate the Site selector from the live Sites list (objects). A site is named by its name; its id is shown
  // only beside a name another site also has.
  apiFetch("GET", "/admin/sites").then((r) => {
    const sites = (r && r.ok && r.body && r.body.sites) || [];
    const sel = siteF.el.querySelector("select");
    sel.innerHTML = "";
    const seen = Object.create(null);
    sites.forEach((s) => { const n = s.name || s.site_id || ""; seen[n] = (seen[n] || 0) + 1; if (s.site_id && s.name) siteNames[s.site_id] = s.name; });
    const opts = [{ value: "", label: bl({ en: "— Select a Site —", ja: "サイトを選択してください" }) }].concat(sites.map((s) => {
      const n = s.name || s.site_id || "";
      return { value: s.site_id || "", label: n + (seen[n] > 1 && s.site_id && s.name ? " (" + s.site_id + ")" : "") };
    }));
    opts.forEach((o) => { const opt = el("option", { value: o.value, text: o.label }); if (o.value === (existing ? existing.connector_group_id : "")) opt.selected = true; sel.appendChild(opt); });
    if (sites.length === 0) sel.appendChild(el("option", { value: "", text: bl({ en: "No sites yet — create a site in Sites and add a connector to it first.", ja: "サイトはまだありません。先に「サイト」でサイトを作成し、コネクターを追加してください。" }) }));
  }).catch(() => {});

  const reviewBox = el("div", { class: "ui-preview" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Publish", ja: "公開" }) });
  // What publishing is for, in one line (the operator, acceptance C third walk: the walk's instructions made it a
  // step of Connector Access, and it is not one — a steered device needs only the Connector Access rule).
  // ★ AND WHAT THE BROWSER DOOR DOES TODAY (0.5.2 walk, 2026-12-11: the screen and the docs corrected). The
  // door is the Edge's -clientless-access, off unless a deployment turns it on, and the installer does not; its
  // relay (edgeplane.ProxyPublishedWebAppViaTunnel) sends GET requests over plain HTTP, one page at a time,
  // without the browser's cookies. The screen said only "for devices without the agent".
  const purpose = el("div", { class: "ui-field-hint", text: bl({
    en: "For devices without the agent, used from a browser. The browser door works only when the deployment turns it on (a deployment made by the installer does not), and it relays only GET requests to an HTTP application, one page at a time: HTTPS applications and applications with their own sign-in do not work through it, and forms cannot be sent. A steered device needs only a Connector Access rule.",
    ja: "エージェントを入れていない端末から、ブラウザーで使うための機能です。ただし、ブラウザーからの入口は、配備で有効にしたときだけ使えます（インストーラーで作った配備では無効です）。HTTP のアプリへの GET 要求だけを、1ページずつ中継します。HTTPS のアプリや、独自のサインインが必要なアプリは使えず、フォームも送信できません。エージェントを入れた端末からは、公開しなくても「コネクター経由のアクセス」のルールだけで使えます。" }) });
  const modal = uiModal({
    title: bl({ en: "Publish a Private App", ja: "社内アプリを公開" }),
    body: [purpose, idF.el, nameF.el, typeF.el, destF.el, ipEvidence, portF.el, siteF.el, nsF.el, reviewBox],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => modal.close() }), submit],
  });
  const destInput = destF.el.querySelector("input");
  if (destInput) destInput.addEventListener("input", refreshIPEvidence);
  refreshIPEvidence();
  // CIDR collision panel: render the detected collisions + the recommended choices, with an explicit
  // high-risk override checkbox that re-submits with override_cidr_collision=true.
  const renderCollision = (resp) => {
    reviewBox.innerHTML = "";
    const box = el("div", { class: "ui-field-error-msg", style: "display:block" });
    box.appendChild(el("div", { text: "⚠ " + bl({ en: "CIDR route collision — this network route overlaps an existing route in the same scope.", ja: "CIDR のルートが重複しています。このネットワークルートは、同じ名前空間にある既存のルートと重なっています。" }) }));
    if (resp.ambiguous) box.appendChild(el("div", { class: "ui-field-hint", text: bl({ en: "No namespace assigned — ambiguous CIDR is blocked by default.", ja: "名前空間が指定されていません。区別できない CIDR は、既定では公開できません。" }) }));
    (resp.collisions || []).forEach((c) => {
      box.appendChild(el("div", { class: "ui-view-desc", text: appsCollisionLine(c, siteName) }));
    });
    reviewBox.appendChild(box);
    // The override takes the permission to change connectors; a reader known not to hold it is told so instead of
    // being offered a box that the server refuses (the refusal only showed this panel again).
    const permissions = appsPermissions();
    const mayOverride = !permissions || appsCan("admin.connectors.write");
    // recommended choices.
    const choices = (resp.choices || []).filter((ch) => ch.id !== "high_risk_override");
    if (choices.length) {
      reviewBox.appendChild(el("h4", { text: bl({ en: "How to resolve", ja: "解決方法" }), style: "margin:10px 0 4px;" }));
      const ul = el("ul", { style: "margin:0 0 8px 18px;" });
      choices.forEach((ch) => {
        ul.appendChild(el("li", { text: (APPS_COLLISION_CHOICES[ch.id] ? bl(APPS_COLLISION_CHOICES[ch.id]) : (ch.label || ch.id)) + (ch.recommended ? bl({ en: " (recommended)", ja: "（推奨）" }) : "") }));
      });
      reviewBox.appendChild(ul);
    }
    if (!mayOverride) {
      reviewBox.appendChild(el("div", { class: "ui-field-hint", text: bl({ en: "Publishing despite the overlap takes the permission to change connectors, which you do not have.", ja: "重なったまま公開する権限がありません。コネクターを変更する権限が必要です。" }) }));
      submit.disabled = false;
      submit.onclick = () => doPublish(false);
      return;
    }
    // Explicit high-risk override.
    const overrideChk = el("input", { type: "checkbox" });
    const overrideLabel = el("label", { class: "ui-field-hint", style: "display:flex;gap:6px;align-items:center;" }, [overrideChk, el("span", { text: bl(APPS_COLLISION_CHOICES.high_risk_override) })]);
    reviewBox.appendChild(overrideLabel);
    submit.textContent = bl({ en: "Publish anyway (high-risk)", ja: "リスクを承知で公開" });
    submit.disabled = false;
    submit.onclick = () => {
      if (!overrideChk.checked) { uiToast(bl({ en: "Check the box to publish despite the overlap.", ja: "重なったまま公開するには、チェックボックスをオンにしてください。" }), "err"); return; }
      doPublish(true);
    };
  };
  async function doPublish(override) {
    if (submit.disabled) return;
    if (!idF.validate() || !nameF.validate() || !destF.validate() || !portF.validate() || !siteF.validate() || !nsF.validate()) return;
    submit.disabled = true;
    const submittedID = idF.get();
    const body = { name: nameF.get(), destination: destF.get(), publish_protocol: typeF.get(), connector_group_id: siteF.get(), routing_namespace: nsF.get() };
    if (portF.get()) body.destination_port = parseInt(portF.get(), 10);
    if (override) body.override_cidr_collision = true;
    let r;
    try { r = await apiFetch("POST", "/admin/applications/" + encodeURIComponent(submittedID) + "/publish", body); }
    catch (e) { submit.disabled = false; uiToast(appsRefusal({ status: 0 }), "err"); return; }
    if (r.status === 409 && r.body && r.body.error === "cidr_route_collision") {
      // An override the server did not accept comes back as the same collision: say so, not only redraw it.
      if (override) uiToast(bl({ en: "Publishing despite the overlap was not permitted. It takes the permission to change connectors.", ja: "重なったまま公開する権限がありません。コネクターを変更する権限が必要です。" }), "err");
      renderCollision(r.body);
      return;
    }
    if (!r.ok) {
      submit.disabled = false;
      const m = applicationWriteError(r);
      if (r.body && r.body.partial) reviewBox.textContent = m;
      else destF.setError(m);
      uiToast(m, "err");
      return;
    }
    if (!applicationPublishConfirmed(r, submittedID)) {
      submit.disabled = false;
      uiToast(bl({ en: "The response did not confirm publication. Reload the application before retrying.",
        ja: "公開されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" }), "err");
      return;
    }
    const review = (r.body && r.body.review) || {};
    // review: Published route / Policy assigned / Users allowed now. Make Published != Allow explicit.
    reviewBox.innerHTML = "";
    reviewBox.appendChild(el("div", { text: bl({ en: "Published route: ", ja: "公開ルート：" }) + (review.published_route ? bl({ en: "yes", ja: "あり" }) : bl({ en: "no", ja: "なし" })) }));
    reviewBox.appendChild(el("div", { text: bl({ en: "Policy assigned: ", ja: "ポリシーの割り当て：" }) + (review.policy_assigned ? bl({ en: "yes", ja: "あり" }) : bl({ en: "no", ja: "なし" })) }));
    reviewBox.appendChild(el("div", { text: applicationUsersAllowedLabel(review) + bl({ en: ": ", ja: "：" }) + applicationUsersAllowedValue(review) }));
    if (!review.policy_assigned) {
      reviewBox.appendChild(el("div", { class: "ui-field-hint", text: bl({ en: "Publishing is complete, but no user is authorized yet. To allow access, add a Connector Access rule whose destination is this app.", ja: "公開しましたが、まだ誰も許可されていません。アクセスを許可するには、このアプリを宛先にしたルールを「コネクター経由のアクセス」で追加してください。" }) }));
    }
    // The last step: test the connection to what was just published, through its site's connector.
    const published = r.body.application;
    if (appTestable(published)) {
      const testBox = el("div", {});
      const testBtn = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Test reachability", ja: "接続テスト" }) });
      testBtn.addEventListener("click", async () => {
        if (testBtn.disabled) return;
        testBtn.disabled = true;
        await reachRender(testBox, published);
        testBtn.textContent = bl({ en: "Re-test", ja: "もう一度テスト" });
        testBtn.disabled = false;
      });
      reviewBox.appendChild(el("h4", { text: bl({ en: "Check the connection", ja: "接続の確認" }), style: "margin:10px 0 4px;" }));
      reviewBox.appendChild(testBtn);
      reviewBox.appendChild(testBox);
    }
    submit.textContent = bl({ en: "Done", ja: "閉じる" });
    submit.disabled = false;
    submit.onclick = () => { modal.close(); renderApplicationsView(document.getElementById("content")); };
    uiToast(review.published_route
      ? bl({ en: "Private app published.", ja: "社内アプリを公開しました。" })
      : bl({ en: "Publication was saved, but this app has no active route. Check its status and destination.", ja: "公開の設定は保存しましたが、このアプリには有効なルートがありません。状態と宛先を確かめてください。" }),
    review.published_route ? "ok" : "warn");
  }
  // One handler owns the current step. Keeping the original listener alongside
  // the override/Done handlers would publish again when the user only closes.
  submit.onclick = () => doPublish(false);
  (existing ? destF : idF).focus();
}

// Who the rules let in, as the publish check and the reachability test both show it. A rule whose source is
// Any lets every user in, which a count cannot say: the server reports it as allows_everyone, and the line
// names everyone instead of a number.
function applicationUsersAllowedLabel(review) {
  return review && review.allows_everyone
    ? bl({ en: "Users allowed now", ja: "いま許可されているユーザー" })
    : bl({ en: "Users allowed now", ja: "いま許可されているユーザー数" });
}
function applicationUsersAllowedValue(review) {
  if (review && review.allows_everyone) return bl({ en: "Everyone", ja: "すべてのユーザー" });
  return String((review && review.users_allowed_now) || 0);
}

// testReachability — Connector UX Slice 3. Probe the app's destination through the connector that fronts
// it (DNS/TCP/TLS/HTTP, scoped to reachable_routes on the connector side) and show the result by layer plus the
// policy simulation. No real user traffic is flowed (bounded probe + a pure policy dry-run). Secret-safe: the
// server never returns key material; resolved IPs / cert fields shown here are visible only to an authorized
// admin and are NOT recorded in the audit trail.
async function testReachability(a) {
  const appID = a.application_id;
  const bodyBox = el("div", {}, [el("div", { class: "ui-view-desc", text: bl({ en: "Probing…", ja: "接続を確かめています…" }) })]);
  const closeBtn = el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }) });
  const retryBtn = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Re-test", ja: "もう一度テスト" }) });
  const modal = uiModal({
    title: bl({ en: "Reachability — " + (a.name || appID), ja: (a.name || appID) + "の接続テスト" }),
    body: [bodyBox],
    footer: [closeBtn, retryBtn],
  });
  closeBtn.addEventListener("click", () => modal.close());
  const run = async () => {
    retryBtn.disabled = true;
    await reachRender(bodyBox, a);
    retryBtn.disabled = false;
  };
  retryBtn.addEventListener("click", run);
  run();
}

// _appsLastTest keeps, by application, the last connection test this Console ran (when, and what the server
// answered), for the application's details. The server keeps no result of its own.
const _appsLastTest = Object.create(null);

// reachAsk asks the DSSE Edge to test the application. reachIsCurrent is false when that Edge does not have the
// application as it is published yet: it has no route for it, or still the destination it had before.
const REACH_WAIT_MS = 60000, REACH_ASK_EVERY_MS = 3000;
function reachAsk(a) {
  return apiFetch("POST", "/admin/applications/" + encodeURIComponent(a.application_id) + "/reachability", {});
}
function reachIsCurrent(r, a) {
  if (!r.ok) return !(r.status === 409 && r.body && r.body.code === "application_not_on_this_edge");
  const tested = r.body && r.body.destination;
  if (!tested || !tested.host || !a.destination) return true;
  return String(tested.host).toLowerCase() === String(a.destination).trim().toLowerCase() &&
    (!a.destination_port || !tested.port || Number(tested.port) === Number(a.destination_port));
}

// reachRender runs the connection test of one application and draws the result into bodyBox: the test dialog, the
// publish wizard's last step and the application's details all use it. It answers the result, or null when the
// test did not run.
async function reachRender(bodyBox, a) {
  const appID = a.application_id;
  // add() is a fail-safe append: it only appends real DOM Nodes. The reachability response is partial by design
  // (route_error / policy_simulation / probe / connector are each optional and may be absent for a given verdict),
  // so a section builder can legitimately yield null/undefined; routing every append through add() keeps a missing
  // section from throwing "appendChild: parameter 1 is not of type 'Node'" and aborting the whole modal render.
  const add = (node) => { if (node instanceof Node) bodyBox.appendChild(node); };

  const kvRow = (label, valueNode) => {
    const node = typeof valueNode === "string" || valueNode == null ? el("span", { text: valueNode && String(valueNode).length ? String(valueNode) : "—" }) : valueNode;
    return el("div", { class: "ui-kv-row" }, [el("div", { class: "ui-kv-key", text: label }), el("div", { class: "ui-kv-val" }, node)]);
  };
  // A failed layer's error is the connector's own English ("dial tcp …: i/o timeout"): an English reader sees it,
  // a Japanese reader has it on hover beside the failed badge and the advice below.
  const japanese = bl({ en: "", ja: "日本語" }) === "日本語";
  const layerRow = (label, layer) => {
    if (!layer || !layer.attempted) return kvRow(label, "—");
    const ok = !!layer.ok;
    const detail = ok ? (layer.latency_ms != null ? layer.latency_ms + " ms" : "") : (japanese ? "" : (layer.error || ""));
    return kvRow(label, el("span", { title: !ok && layer.error ? String(layer.error) : null }, [uiBadge(ok ? bl({ en: "OK", ja: "成功" }) : bl({ en: "Failed", ja: "失敗" }), ok ? "ok" : "warn"), el("span", { class: "ui-view-desc", text: detail ? " " + detail : "" })]));
  };
  const errLine = (text) => { bodyBox.innerHTML = ""; bodyBox.appendChild(el("div", { class: "ui-field-error-msg", style: "display:block", text: "⚠ " + text })); };

  bodyBox.innerHTML = "";
  bodyBox.appendChild(el("div", { class: "ui-view-desc", text: bl({ en: "Probing…", ja: "接続を確かめています…" }) }));
  let res;
  try {
    let r = await reachAsk(a);
    // What was just published reaches the DSSE Edge that runs the test with its next configuration: wait for it.
    if (!reachIsCurrent(r, a)) {
      bodyBox.innerHTML = "";
      bodyBox.appendChild(el("div", { class: "ui-view-desc", text: bl({ en: "Waiting for the DSSE Edge to receive what was published…", ja: "公開した内容が DSSE Edge に届くのを待っています…" }) }));
      for (let waited = 0; waited < REACH_WAIT_MS && !reachIsCurrent(r, a); waited += REACH_ASK_EVERY_MS) {
        await new Promise((done) => setTimeout(done, REACH_ASK_EVERY_MS));
        if (bodyBox.isConnected === false) return null; // the dialog was closed
        r = await reachAsk(a);
      }
      if (!reachIsCurrent(r, a)) {
        errLine(bl({ en: "The DSSE Edge has not received what was published yet. Wait a moment, then test again.", ja: "公開した内容が、まだ DSSE Edge に届いていません。しばらく待ってから、もう一度テストしてください。" }));
        return null;
      }
    }
    // The test changes nothing: a server failure is a test that did not run, not a change whose outcome is unknown.
    if (!r.ok) { errLine(r.status >= 500 ? bl({ en: "The test could not be run. Test again.", ja: "接続テストを実行できませんでした。もう一度テストしてください。" }) : appsRefusal(r)); return null; }
    res = r.body || {};
  } catch (e) { errLine(bl({ en: "The test could not be run. Test again.", ja: "接続テストを実行できませんでした。もう一度テストしてください。" })); return null; }

  bodyBox.innerHTML = "";
  // ★ AN APP PUBLISHED AS TCP IS TESTED BY A TCP CONNECTION (2026-12-12). The server probes it to TCP and sends
  // TLS and HTTP as not attempted; it was read as a web app and shown "failure layer: TLS" while the app worked.
  // Such a test shows DNS and TCP only, and its verdict is the TCP connection's: a TLS or HTTP failure reported by
  // a connector that still probes the whole web stack is not this app's failure.
  const tcpTest = reachTestIsTCP(res);
  const webFailure = tcpTest && (res.failure_layer === "tls" || res.failure_layer === "http");
  if (webFailure) {
    const tcpOK = !!(res.probe && res.probe.tcp && res.probe.tcp.ok);
    res = { ...res, reachable: tcpOK, failure_layer: tcpOK ? "" : "tcp", suggested_action: "" };
  }
  _appsLastTest[appID] = { at: new Date(), res };
  // Overall verdict.
  add(kvRow(bl({ en: "Reachability", ja: "結果" }), reachVerdictBadge(res)));

  // Selected connector.
  if (res.connector) {
    // By its name; the site's id beside it was an internal value.
    add(kvRow(bl({ en: "Connector", ja: "コネクター" }), res.connector.name || res.connector.connector_id || "—"));
  }
  if (res.destination && res.destination.host) {
    add(kvRow(bl({ en: "Destination", ja: "宛先" }), el("code", { text: res.destination.host + (res.destination.port ? ":" + res.destination.port : "") })));
  }
  // Per-layer results.
  const probe = res.probe;
  if (probe) {
    add(el("h4", { text: bl({ en: "Layers", ja: "レイヤーごとの結果" }), style: "margin:10px 0 4px;" }));
    add(layerRow("DNS", probe.dns));
    if (probe.resolved_ips && probe.resolved_ips.length) {
      add(kvRow(bl({ en: "Resolved IPs", ja: "名前解決した IP アドレス" }), el("code", { text: probe.resolved_ips.join(", ") })));
    }
    add(layerRow("TCP", probe.tcp));
    if (tcpTest) {
      add(el("div", { class: "ui-view-desc", text: bl({ en: "This app is tested by a TCP connection only.", ja: "このアプリは、TCP で接続できるかどうかだけを確かめました。" }) }));
    } else {
      add(layerRow("TLS", probe.tls));
      if (probe.tls_cert) {
        const c = probe.tls_cert;
        const until = c.not_after && typeof window !== "undefined" && typeof window.dsseFormatTime === "function" ? window.dsseFormatTime(c.not_after) : c.not_after;
        add(el("div", { class: "ui-view-desc", text: bl({ en: "Cert: ", ja: "証明書：" }) + (c.subject || "?") + (c.issuer ? " / " + bl({ en: "issued by ", ja: "発行者：" }) + c.issuer : "") + (c.not_after ? " / " + bl({ en: "expires ", ja: "有効期限：" }) + until : "") + (c.expired ? bl({ en: " (EXPIRED)", ja: "（期限切れ）" }) : "") }));
      }
      const trust = reachCertificateTrust(res.certificate_trust);
      if (trust) add(kvRow(bl({ en: "Certificate check", ja: "証明書の確認" }), trust));
      add(layerRow("HTTP", probe.http));
      // The connector asks over plain HTTP when the app does not answer TLS; that is not a failed layer (12-11).
      if (probe.tls && !probe.tls.attempted && probe.http && probe.http.ok) {
        add(el("div", { class: "ui-view-desc", text: bl({ en: "This application answered over plain HTTP, without TLS.", ja: "このアプリは、TLS を使わない HTTP で応答しました。" }) }));
      }
      if (probe.http_status) {
        add(kvRow(bl({ en: "HTTP status", ja: "HTTP ステータス" }), String(probe.http_status)));
      }
    }
  }

  const action = reachSuggestedAction(res);
  if (action) {
    add(el("div", { class: "ui-field-hint", text: bl({ en: "Suggested action: ", ja: "推奨する対処：" }) + action, style: "margin-top:8px;" }));
  }

  // Route-level residency error (Connector UX Slice 6) — shown SEPARATELY from the policy simulation. The
  // route is unavailable because the fronting connector's region is outside the tenant's residency boundary; this
  // is distinct from a policy denial below.
  if (res.route_error && res.route_error.kind === "residency") {
    add(el("h4", { text: bl({ en: "Route error (residency)", ja: "ルートを使えません（利用できるリージョンの外）" }), style: "margin:10px 0 4px;" }));
    add(kvRow(bl({ en: "Status", ja: "状態" }), uiBadge(bl({ en: "Unavailable — residency boundary", ja: "使えません（利用できるリージョンの外）" }), "danger")));
    if (res.route_error.connector_region) {
      add(kvRow(bl({ en: "Connector region", ja: "コネクターのリージョン" }), res.route_error.connector_region));
    }
    // In the reader's words; the server's sentence is English and says the same.
    add(el("div", { class: "ui-field-hint", text: bl({ en: "The connector's region is not one of the tenant's allowed regions, so this route cannot be used. This is separate from the policy decision.", ja: "コネクターのリージョンが、利用できるリージョンに含まれていないため、このルートは使えません。ポリシーの判定とは関係ありません。" }) }));
  }

  // Policy simulation (dry-run — no traffic flowed).
  const sim = res.policy_simulation;
  if (sim) {
    add(el("h4", { text: bl({ en: "Policy simulation (dry-run)", ja: "ポリシーによる判定（シミュレーション）" }), style: "margin:10px 0 4px;" }));
    add(kvRow(bl({ en: "Decision", ja: "判定" }), uiBadge(reachDecisionLabel(sim.decision), sim.permitted ? "ok" : "warn")));
    add(kvRow(bl({ en: "Policy assigned", ja: "ポリシーの割り当て" }), sim.policy_assigned ? bl({ en: "yes", ja: "あり" }) : bl({ en: "no", ja: "なし" })));
    add(kvRow(applicationUsersAllowedLabel(sim), applicationUsersAllowedValue(sim)));
    if (!sim.policy_assigned) {
      add(el("div", { class: "ui-field-hint", text: bl({ en: "Reachable does not mean allowed — to authorize users, add a Connector Access rule whose destination is this app.", ja: "接続できても、許可されているとは限りません。ユーザーに許可するには、このアプリを宛先にしたルールを「コネクター経由のアクセス」で追加してください。" }) }));
    }
  }
  return res;
}

// reachVerdictBadge: the verdict of a connection test, as the test dialog and the application's details show it.
function reachVerdictBadge(res) {
  const reachable = !!res.reachable;
  return res.status === "ok"
    ? (reachable ? uiBadge(bl({ en: "Reachable", ja: "接続できます" }), "ok") : uiBadge(bl({ en: "Failure layer: ", ja: "失敗したレイヤー：" }) + reachLayerLabel(res.failure_layer), "warn"))
    : uiBadge(res.status === "no_connector" ? bl({ en: "No reachable connector", ja: "接続できるコネクターがありません" })
      : res.status === "no_tunnel" ? bl({ en: "Connector tunnel not connected", ja: "コネクターのトンネルがつながっていません" })
      : bl({ en: "Probe failed", ja: "テストできませんでした" }), "warn");
}

// Whether the DSSE Edge trusts the certificate the site presented, checked as it checks the site when it connects to
// it itself: against public CAs and the CAs added in Internal site certificates, for the name tested. The verifier's
// own sentence is kept on hover.
const REACH_CERT_UNTRUSTED = {
  unknown_authority: { en: "Not trusted: it was not issued by a public CA or by a CA added in Internal site certificates. Add the CA that issued it there.",
                       ja: "信頼できません。公開の CA も、「社内サイトの証明書」に登録した CA も、この証明書を発行していません。発行した CA を「社内サイトの証明書」に登録してください。" },
  expired: { en: "Not trusted: the certificate has expired.", ja: "信頼できません。証明書の有効期限が切れています。" },
  not_yet_valid: { en: "Not trusted: the certificate is not valid yet.", ja: "信頼できません。証明書は、まだ有効になっていません。" },
  name_mismatch: { en: "Not trusted: the certificate was not issued for the name tested.", ja: "信頼できません。証明書は、テストした名前に対して発行されていません。" },
  invalid: { en: "Not trusted: the certificate could not be verified.", ja: "信頼できません。証明書を検証できませんでした。" },
};
function reachCertificateTrust(trust) {
  if (!trust || typeof trust !== "object") return null;
  if (trust.reason === "chain_not_reported") {
    return el("span", { text: bl({ en: "Not checked: this connector does not report the certificate. Update the connector.",
                                   ja: "確かめていません。このコネクターは証明書を報告しません。コネクターを更新してください。" }) });
  }
  if (trust.trusted === true) {
    const by = trust.reason === "trusted_internal_ca"
      ? (trust.internal_ca
          ? bl({ en: "Trusted: issued by " + trust.internal_ca + ", added in Internal site certificates.",
                 ja: "信頼できます。「社内サイトの証明書」に登録した「" + trust.internal_ca + "」が発行しています。" })
          : bl({ en: "Trusted: issued by a CA added in Internal site certificates.",
                 ja: "信頼できます。「社内サイトの証明書」に登録した CA が発行しています。" }))
      : bl({ en: "Trusted: issued by a public CA.", ja: "信頼できます。公開の CA が発行しています。" });
    return uiBadge(by, "ok");
  }
  const said = REACH_CERT_UNTRUSTED[trust.reason] || REACH_CERT_UNTRUSTED.invalid;
  return el("span", { title: trust.detail ? String(trust.detail) : null }, [uiBadge(bl(said), "warn")]);
}

// ★ THE CONNECTION TEST IN THE READER'S WORDS (0.5.2 walk, 2026-12-11). The server's suggested action is English and
// names its own fields ("Add it to the connector reachable_routes"), and the layer and the decision came through as
// "route" and "allow". The advice is given here, by status and failing layer, pointing at the screen that fixes it;
// a case this build does not know keeps the server's sentence.
const REACH_LAYERS = { route: { en: "route", ja: "ルート" } };
function reachLayerLabel(layer) { return REACH_LAYERS[layer] ? bl(REACH_LAYERS[layer]) : String(layer || "?").toUpperCase(); }
// Same words as the log screen (laDecisionLabel).
const REACH_DECISIONS = { allow: { en: "Allow", ja: "許可" }, deny: { en: "Deny", ja: "拒否" },
  require_reauthentication: { en: "Challenge", ja: "本人確認を求める" } };
function reachDecisionLabel(d) { return REACH_DECISIONS[d] ? bl(REACH_DECISIONS[d]) : String(d || "?"); }
const REACH_ACTIONS = {
  no_connector: { en: "The site this app is published through has no connected connector. Add a connector in Sites, or check that the enrolled one is running.",
    ja: "このアプリを公開しているサイトに、接続しているコネクターがありません。「サイト」でコネクターを追加するか、登録済みのコネクターが動いているか確かめてください。" },
  no_tunnel: { en: "The connector is enrolled, but its tunnel is not connected. Check the connector in Sites.",
    ja: "コネクターは登録されていますが、トンネルがつながっていません。「サイト」でコネクターの状態を確かめてください。" },
  probe_failed: { en: "The test through the connector did not finish. Test again, or check the connector in Sites.",
    ja: "コネクターを通したテストが完了しませんでした。もう一度テストするか、「サイト」でコネクターの状態を確かめてください。" },
  route: { en: "This destination is not in the site's networks, so the connector does not reach it. Add a network that contains it to the site's Networks.",
    ja: "この宛先はサイトのネットワークに含まれていないため、コネクターから接続できません。この宛先を含むネットワークを、サイトの「ネットワーク」に追加してください。" },
  dns: { en: "Check that the site's DNS resolves this name.", ja: "サイトの DNS で、この名前を解決できるか確かめてください。" },
  tcp: { en: "Check that the destination listens on this port and that the site's firewall lets it through.",
    ja: "宛先がこのポートで待ち受けているか、サイトのファイアウォールがこのポートを通すか確かめてください。" },
  tls: { en: "Check the destination's TLS settings and certificate.", ja: "宛先の TLS の設定と証明書を確かめてください。" },
  http: { en: "The destination answered, but the HTTP request failed. Check the destination's web service.",
    ja: "宛先にはつながりましたが、HTTP の要求が失敗しました。宛先の Web サービスを確かめてください。" },
};
// reachTestIsTCP: the server tested the app by a TCP connection only (an app published as TCP, or a service that is
// not a web one). It says so in the destination it probed, and the probe reports TLS and HTTP as not attempted.
function reachTestIsTCP(res) {
  const protocol = (res && res.destination && res.destination.probe_protocol) || (res && res.probe && res.probe.protocol) || "";
  return protocol === "tcp";
}
function reachSuggestedAction(res) {
  const key = res.status === "ok" ? res.failure_layer : res.status;
  if (key && REACH_ACTIONS[key]) return bl(REACH_ACTIONS[key]);
  return res.suggested_action || "";
}

// unpublishApp — withdraw a Private App's published route (reachability). Authorization (policy) is untouched.
async function unpublishApp(a) {
  const ok = await uiConfirm({
    title: bl({ en: "Unpublish private app?", ja: "社内アプリの公開を停止しますか？" }),
    body: bl({ en: "This withdraws the published route and takes the app out of the destinations rules can choose. Allow rules that name it stop matching; a device with the agent can still reach its address if another rule allows it. While a deny or sign-in rule names it, it is not unpublished.", ja: "公開ルートを取り下げ、ルールで選べる宛先からこのアプリを外します。許可のルールで指定していても、このアプリへの接続はそのルールに一致しなくなります。ただし、エージェントを入れた端末は、ほかのルールで許可されていれば、引き続きこのアプリのアドレスに接続できます。拒否や本人確認のルールで指定しているあいだは、公開を停止できません。" }),
    confirmLabel: bl({ en: "Unpublish", ja: "公開を停止" }),
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await apiFetch("POST", "/admin/applications/" + encodeURIComponent(a.application_id) + "/unpublish", {});
    if (!r.ok) { uiToast(applicationWriteError(r), "err"); if (r.body && r.body.partial) renderApplicationsView(document.getElementById("content")); return; }
    uiToast(bl({ en: "Private app unpublished.", ja: "社内アプリの公開を停止しました。" }), "ok");
    renderApplicationsView(document.getElementById("content"));
  } catch (e) { uiToast(appsRefusal({ status: 0 }), "err"); }
}

// deleteApp — permanently remove an operator-authored application. Deleting a PUBLISHED app also withdraws its
// route (it becomes unreachable), so the confirm dialog warns about that explicitly. Allow rules that name the app
// stop matching; while a deny or sign-in rule names it the server refuses (restriction_in_use) and the toast names
// those rules. Config-seed apps (derived from configuration) are not deletable and the server responds 404 —
// surfaced as a toast in the reader's words.
async function deleteApp(a) {
  const lines = [bl({ en: "This permanently removes the application from the catalog.", ja: "このアプリを削除します。元には戻せません。" })];
  if (a.published) {
    lines.push(bl({ en: "It is currently published: deleting it also withdraws its route.", ja: "このアプリは公開中です。削除すると、公開ルートも取り下げられます。" }));
  }
  lines.push(bl({ en: "Allow rules that name it stop matching; while a deny or sign-in rule names it, it is not deleted.", ja: "許可のルールで指定していても、このアプリへの接続はそのルールに一致しなくなります。拒否や本人確認のルールで指定しているあいだは、削除できません。" }));
  const ok = await uiConfirm({
    title: bl({ en: "Delete application?", ja: "このアプリを削除しますか？" }),
    body: lines.join(bl({ en: " ", ja: "" })),
    confirmLabel: bl({ en: "Delete", ja: "削除" }),
    danger: true,
  });
  if (!ok) return;
  try {
    const r = await apiFetch("DELETE", "/admin/applications/" + encodeURIComponent(a.application_id));
    if (!r.ok) { uiToast(applicationWriteError(r), "err"); if (r.body && r.body.partial) renderApplicationsView(document.getElementById("content")); return; }
    uiToast(bl({ en: "Application deleted.", ja: "アプリを削除しました。" }), "ok");
    renderApplicationsView(document.getElementById("content"));
  } catch (e) { uiToast(appsRefusal({ status: 0 }), "err"); }
}
