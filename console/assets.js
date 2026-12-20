"use strict";

// ---------------------------------------------------------------------------
// "Groups & Services" view — the named things your rules refer to: devices/servers (endpoints), groups, and
// services (port sets). Rewritten on the shared ui.js primitives (tables, modal forms, uiConfirm/uiToast/uiState)
// so it is consistent with the rest of the product UX (no inline forms / window.prompt / window.confirm).
// Backend: /admin/assets/{endpoints,groups,services}, /admin/assets/groups/{id}/members, /admin/catalog-groups,
// /admin/effective-policy. app.js dispatches here for custom:"assets".
// ---------------------------------------------------------------------------

let assetsTab = "endpoints"; // "endpoints" | "groups" | "services"
const _assetsFilter = { ep: "", epType: "all", grp: "", svc: "" }; // per-tab search/filter, kept across re-renders

function renderAssetsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Groups & Services", ja: "グループとサービス" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The named things your rules point at. Devices that connect appear here automatically; add servers and other destinations, group them, and name the port sets (services) your rules allow.",
        ja: "ルールで指定する対象に、名前を付けて管理します。接続した端末は自動で表示されます。サーバーなどの宛先を追加してグループにまとめたり、ポートの組み合わせをサービスとして登録したりできます。",
      }) }),
    ]),
  ]));
  const tabs = uiTabs([
    { id: "endpoints", label: bl({ en: "Devices & Servers", ja: "端末とサーバー" }) },
    { id: "groups", label: bl({ en: "Groups", ja: "グループ" }) },
    { id: "services", label: bl({ en: "Services", ja: "サービス" }) },
  ], assetsTab, (id) => { assetsTab = id; renderAssetsView(content); });
  content.appendChild(tabs);
  const section = el("div", {});
  content.appendChild(section);
  if (assetsTab === "groups") renderGroupsSection(section);
  else if (assetsTab === "services") renderServicesSection(section);
  else renderEndpointsSection(section);
}

async function loadAssetsArr(path) {
  const r = await apiFetch("GET", path);
  if (!r.ok) { const e = new Error("HTTP " + r.status); e.status = r.status; throw e; }
  if (r.body === null) return [];
  if (!Array.isArray(r.body)) throw new Error("Invalid catalog response");
  return r.body;
}
// Changes need admin.endpoints.write; read-only roles saw Add, Edit and Delete and met a refusal in English. The
// pattern of networkzones.js: not offered unless the session says the permission is held.
function assetsCanWrite() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) && (permissions.includes("admin.endpoints.write") || permissions.includes("*"));
}
// assetsReadFailure / assetsRefusal: a failed read showed "Error: HTTP 503", and a refused change "HTTP 403" or the
// server's English. An English reader keeps the server's sentence; a Japanese reader is told what it means.
function assetsReadFailure(e) {
  const status = e && e.status;
  return bl(status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to view this list.", ja: "この一覧を見る権限がありません。" }
    : { en: "The list could not be loaded.", ja: "一覧を読み込めませんでした。" });
}
function assetsRefusal(r) {
  const said = r && r.body && typeof r.body === "object" ? String(r.body.error || r.body.message || "") : "";
  const status = r ? r.status : 0;
  const rule = assetGroupRuleRefusal(r);
  if (rule) return rule;
  const words = status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to do this.", ja: "この操作をする権限がありません。" }
    : status === 404 ? { en: "It was not found. Reload the list.", ja: "対象が見つかりませんでした。一覧を再読み込みしてください。" }
    : status === 409 ? { en: "This conflicts with a change made meanwhile. Reload and try again.", ja: "ほかの変更と重なったため、実行できませんでした。再読み込みしてから、もう一度試してください。" }
    : status >= 400 && status < 500 ? { en: "The request was refused. Check what you entered.", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" }
    : { en: "It could not be confirmed whether this took effect. Reload the list and check before trying again.", ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" };
  return bl({ en: said || words.en, ja: words.ja });
}
// assetGroupRuleRefusal: a group's automatic membership the server refused because it could include nothing — an
// address range it cannot read, or an OS together with a range — in the words the form's own checks use. null for
// any other answer.
function assetGroupRuleRefusal(r) {
  const b = r && r.status === 400 && r.body && typeof r.body === "object" ? r.body : null;
  if (!b) return null;
  const said = String(b.error || b.message || "");
  if (b.code === "invalid_address_range") {
    const value = typeof b.value === "string" ? b.value : "";
    return bl({ en: said || "\"" + value + "\" is not an address range. Enter a range such as 10.0.0.0/24.",
      ja: "「" + value + "」はアドレス範囲として読めません。10.0.0.0/24 のような形で入力してください。" });
  }
  if (b.code === "platform_with_address_range") {
    return bl({ en: said || "Choose either an OS or a range, not both: together they match nothing.",
      ja: "OS とアドレス範囲は、どちらか一方だけを指定してください。両方を指定すると、何も一致しなくなります。" });
  }
  if (b.code === "steering_state_conflict") return assetSteeringConflictWords(said);
  if (b.code === "tag_with_device_condition") return assetTagConflictWords();
  return null;
}
// A steered endpoint is an enrolled device, which has no address; one that is not steered is a server or another
// destination, which has no OS. Each with the other's condition includes nothing (the server refuses it as
// steering_state_conflict).
function assetSteeringConflictWords(said) {
  return bl({ en: said || "Steered devices have no address range, and servers have no OS: this steering state with that condition matches nothing.",
    ja: "ステアリングの対象の端末にはアドレス範囲がなく、サーバーには OS がありません。この組み合わせには何も一致しません。" });
}
// assetTags reads the tags typed in a form, separated by commas: trimmed, without empty ones or repeats (the server
// matches a tag without regard to case).
function assetTags(value) {
  const out = [], seen = new Set();
  for (const raw of String(value || "").split(",")) {
    const t = raw.trim();
    if (t && !seen.has(t.toLowerCase())) { seen.add(t.toLowerCase()); out.push(t); }
  }
  return out;
}
function assetSteeringRefusal(r) {
  return !!(r && r.status === 400 && r.body && typeof r.body === "object" && r.body.code === "steering_state_conflict");
}
// A tag is given to servers, and an enrolled device carries none: a tag together with steered devices or an OS
// includes nothing (the server refuses it as tag_with_device_condition).
function assetTagConflictWords() {
  return bl({ en: "Tags are a server condition: devices carry no tags, so with steered devices or an OS this matches nothing.",
    ja: "タグはサーバーの条件です。端末にはタグがないため、「ステアリングの対象の端末」や OS と組み合わせると、何も一致しません。" });
}
function assetTagRefusal(r) {
  return !!(r && r.status === 400 && r.body && typeof r.body === "object" && r.body.code === "tag_with_device_condition");
}
// assetCIDR: an address range as the server reads it (net.ParseCIDR): an IPv4 or IPv6 address with a prefix length.
// An auto-include range the server cannot read matched nothing, silently.
function assetCIDR(v) {
  const m = String(v || "").trim().match(/^([^/]+)\/(\d{1,3})$/);
  if (!m) return false;
  const bits = Number(m[2]);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(m[1])) return bits <= 32 && m[1].split(".").every((o) => Number(o) <= 255 && (o === "0" || !o.startsWith("0")));
  if (!m[1].includes(":") || bits > 128 || !/^[0-9A-Fa-f:.]+$/.test(m[1])) return false;
  const halves = m[1].split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(":") : []));
  const v4tail = groups.length && groups[groups.length - 1].includes(".");
  if (v4tail && !/^\d{1,3}(\.\d{1,3}){3}$/.test(groups[groups.length - 1])) return false;
  const hex = v4tail ? groups.slice(0, -1) : groups;
  if (!hex.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return false;
  const count = hex.length + (v4tail ? 2 : 0);
  return halves.length === 2 ? count < 8 : count === 8;
}
function platLabel(p) { return p === "macos" ? "macOS" : p === "windows" ? "Windows" : "—"; }
function assetInspectionBadge(decision) {
  if (decision === "bypass") return uiBadge(bl({ en: "Bypassed", ja: "傍受しない" }), "warn");
  if (decision === "inspect") return uiBadge(bl({ en: "Inspected", ja: "傍受する" }), "ok");
  if (decision === "depends_on_device") return uiBadge(bl({ en: "Depends on device", ja: "端末によって異なる" }), "off");
  return uiBadge(bl({ en: "Unknown", ja: "不明" }), "off");
}

// ---- Devices & Servers (endpoints) ----------------------------------------

async function renderEndpointsSection(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let eps;
  try { eps = await loadAssetsArr("/admin/assets/endpoints"); }
  catch (e) { if (!current()) return; uiState(section, "error", assetsReadFailure(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderEndpointsSection(section) }); return; }
  eps = eps.filter((ep) => !ep.built_in);
  const canWrite = assetsCanWrite();
  // Reuse inspection results only while filtering this inventory view. A new
  // inventory read must also re-read the effective policy: rules may have changed
  // while the operator was on another page or before pressing Reload.
  const inspCache = Object.create(null);

  if (!current()) return;
  section.innerHTML = "";
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search by name or address…", ja: "名前やアドレスで検索…" }) });
  search.value = _assetsFilter.ep;
  const typeF = uiField({ name: "type", label: bl({ en: "Type", ja: "種別" }), type: "select", value: _assetsFilter.epType, options: [
    { value: "all", label: bl({ en: "All types", ja: "すべて" }) },
    { value: "device", label: bl({ en: "Devices", ja: "端末" }) },
    { value: "server", label: bl({ en: "Servers", ja: "サーバー" }) },
  ] });
  typeF.el.style.marginBottom = "0";
  const tableHost = el("div", {});
  const draw = () => {
    const q = _assetsFilter.ep.trim().toLowerCase();
    const filtered = eps.filter((ep) => {
      // A connector enrols like a device and is not one; it is neither a device nor a server here.
      const isDevice = ep.kind === "steered_device" && !ep.connector;
      if (_assetsFilter.epType === "device" && !isDevice) return false;
      if (_assetsFilter.epType === "server" && (isDevice || ep.connector)) return false;
      if (q && !((ep.alias || "").toLowerCase().includes(q) || (ep.address || "").toLowerCase().includes(q) || (ep.identity || "").toLowerCase().includes(q)
        || (Array.isArray(ep.tags) && ep.tags.some((t) => String(t).toLowerCase().includes(q))))) return false;
      return true;
    });
    if (!eps.length) { uiState(tableHost, "empty", bl({ en: "No devices or servers yet. Devices appear when they connect; add a server with “Add server”.", ja: "端末もサーバーもまだありません。端末は接続すると表示されます。サーバーは「サーバーを追加」から追加してください。" })); return; }
    if (!filtered.length) { uiState(tableHost, "empty", bl({ en: "No matches.", ja: "一致するものはありません。" })); return; }
    const rows = filtered.map((ep) => {
      const actions = el("div", { class: "ui-row-actions" });
      const certPin = ep.source === "cert_pin" || String(ep.id || "").startsWith("certpin-ep-");
      if (certPin) {
        actions.appendChild(el("span", { text: bl({ en: "Managed in Internet Access", ja: "「インターネットアクセス」で管理しています" }) }));
      } else if (ep.source === "application") {
        actions.appendChild(el("span", { text: bl({ en: "Managed in Applications", ja: "「アプリ」で管理しています" }) }));
      } else if (canWrite) actions.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: ep.kind === "network" ? bl({ en: "Edit", ja: "編集" }) : bl({ en: "Rename", ja: "名前を変更" }), onClick: () => openEndpointForm(section, ep) }));
      if (canWrite && !certPin && ep.source !== "enrolled" && ep.source !== "application") {
        actions.appendChild(document.createTextNode(" "));
        actions.appendChild(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => removeEndpoint(ep, section) }));
      }
      const insCell = el("td", { text: "" });
      if (ep.kind === "network" && ep.address) {
        const cached = inspCache[ep.address];
        const setBadge = (dec) => { insCell.innerHTML = ""; insCell.appendChild(assetInspectionBadge(dec)); };
        if (cached) setBadge(cached);
        else {
          insCell.textContent = "…";
          apiFetch("GET", "/admin/effective-policy?destination=" + encodeURIComponent(ep.address)).then((r) => {
            const ins = r && r.ok && r.body && r.body.inspection;
            if (!ins) { insCell.textContent = "—"; return; }
            inspCache[ep.address] = ins.decision; setBadge(ins.decision);
          }).catch(() => { insCell.textContent = "—"; });
        }
      } else { insCell.textContent = "—"; }
      return el("tr", {}, [
        el("td", {}, [el("strong", { text: ep.alias || bl({ en: "(unnamed)", ja: "（名前なし）" }) }),
          // The tags a server was given here; a site's or an application's entry carries none of the reader's.
          ep.kind === "network" && !certPin && ep.source !== "application" && Array.isArray(ep.tags) && ep.tags.length
            ? el("div", { class: "ui-view-desc", text: bl({ en: "Tags: ", ja: "タグ：" }) + ep.tags.join(", ") }) : null]),
        el("td", {}, uiBadge(ep.connector ? bl({ en: "Connector", ja: "コネクター" }) : ep.kind === "steered_device" ? bl({ en: "Device", ja: "端末" }) : bl({ en: "Server", ja: "サーバー" }), ep.kind === "steered_device" && !ep.connector ? "ok" : "off")),
        el("td", { text: ep.kind === "steered_device" && !ep.connector ? platLabel(ep.platform) : "—" }),
        el("td", {}, uiBadge(ep.source === "application" ? bl({ en: "Application", ja: "アプリ" }) : ep.source === "enrolled" ? bl({ en: "Automatic", ja: "自動" }) : bl({ en: "Added by you", ja: "手動で追加" }), "off")),
        el("td", {}, el("code", { text: ep.identity || ep.address || "—" })),
        insCell,
        el("td", { class: "ui-row-actions" }, actions),
      ]);
    });
    tableHost.innerHTML = "";
    tableHost.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [bl({ en: "Name", ja: "名前" }), bl({ en: "Type", ja: "種別" }), bl({ en: "Platform", ja: "OS" }), bl({ en: "Source", ja: "登録元" }), bl({ en: "Address", ja: "アドレス" }), bl({ en: "Interception", ja: "傍受" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
      el("tbody", {}, rows),
    ]));
    tableHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing " + filtered.length + " / " + eps.length, ja: eps.length + "件中" + filtered.length + "件を表示" }) }));
  };
  search.addEventListener("input", () => { _assetsFilter.ep = search.value; draw(); });
  typeF.el.querySelector("select").addEventListener("change", () => { _assetsFilter.epType = typeF.get(); draw(); });
  section.appendChild(el("div", { class: "ui-toolbar" }, [search, typeF.el, el("span", { class: "ui-spacer" }),
    ...(canWrite ? [el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add server", ja: "+ サーバーを追加" }), onClick: () => openEndpointForm(section) })] : [])]));
  section.appendChild(tableHost);
  draw();
}

function openEndpointForm(section, ep) {
  ep = ep || null;
  const network = !ep || ep.kind === "network";
  const aliasF = uiField({ name: "alias", label: bl({ en: "Name", ja: "名前" }), required: true, value: ep ? ep.alias : "", placeholder: bl({ en: "e.g. prod database", ja: "例：本番データベース" }) });
  const addrF = uiField({ name: "address", label: bl({ en: "Address", ja: "アドレス" }), required: true, value: ep ? ep.address : "", placeholder: bl({ en: "IP, network range, or domain", ja: "IP アドレス、アドレス範囲、ドメイン" }), hint: bl({ en: "e.g. 10.0.0.10, 10.0.0.0/24, or db.example.com", ja: "例：10.0.0.10、10.0.0.0/24、db.example.com" }) });
  // Tags put a server in the groups that include by tag (Groups). Only a server's are kept: a device's entry is
  // re-read from the enrolled devices, and only its name can be changed.
  const tagsF = uiField({ name: "tags", label: bl({ en: "Tags (optional)", ja: "タグ（任意）" }), value: ep && Array.isArray(ep.tags) ? ep.tags.join(", ") : "",
    placeholder: bl({ en: "e.g. prod, db", ja: "例：本番, 経理" }), hint: bl({ en: "Separate tags with commas.", ja: "複数のタグは、カンマで区切ります。" }) });
  // A connector is listed like a device and is not one; its hint called it a device.
  const body = network ? [aliasF.el, addrF.el, tagsF.el] : [aliasF.el, el("p", { class: "ui-field-hint", text: ep.connector
    ? bl({ en: "This connector was added when it was registered; you can rename it here.", ja: "このコネクターは、登録したときに自動で追加されました。ここでは名前だけを変更できます。" })
    : bl({ en: "This device connected automatically; you can rename it here.", ja: "この端末は、接続したときに自動で登録されました。ここでは名前だけを変更できます。" }) })];
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: ep ? bl({ en: "Save", ja: "保存" }) : bl({ en: "Add server", ja: "サーバーを追加" }) });
  const m = uiModal({ title: ep ? bl({ en: "Edit", ja: "編集" }) : bl({ en: "Add a server", ja: "サーバーを追加" }), body,
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (!aliasF.validate()) return;
    if (network && !addrF.validate()) return;
    submit.disabled = true;
    const payload = ep ? Object.assign({}, ep, { alias: aliasF.get() }) : { alias: aliasF.get(), kind: "network", source: "manual", steered: false };
    if (network) {
      payload.address = addrF.get();
      const tags = assetTags(tagsF.get());
      if (tags.length) payload.tags = tags; else delete payload.tags;
    }
    try {
      const r = await apiFetch("POST", "/admin/assets/endpoints", payload);
      if (!r.ok) { submit.disabled = false; const msg = assetsRefusal(r); (network ? addrF : aliasF).setError(msg); uiToast(msg, "err"); return; }
      m.close(); assetSavedToast(ep ? { en: "Saved.", ja: "保存しました。" } : { en: "Server added.", ja: "サーバーを追加しました。" }, payload.alias, r.body && r.body.alias);
      renderEndpointsSection(section);
    } catch (e) { submit.disabled = false; uiToast(assetsRefusal({ status: 0 }), "err"); }
  });
  aliasF.focus();
}

async function removeEndpoint(ep, section) {
  const ok = await uiConfirm({ title: bl({ en: "Remove this?", ja: ep.connector ? "このコネクターをこの一覧から削除しますか？" : ep.kind === "steered_device" ? "この端末を削除しますか？" : "このサーバーを削除しますか？" }), body: ep.connector
    ? bl({ en: "Removes \"" + (ep.alias || ep.id) + "\" from this list. The connector itself keeps running. Allow rules that name it stop matching it; while a deny or sign-in rule names it or a group it is in, it is not removed.", ja: "「" + (ep.alias || ep.id) + "」をこの一覧から削除します。コネクター自体は止まりません。許可のルールで指定していても、そのルールには一致しなくなります。拒否や本人確認のルールでこのコネクターか、それを含むグループを指定しているあいだは、削除できません。" })
    : bl({ en: "Removes \"" + (ep.alias || ep.id) + "\". Allow rules that name it stop matching it; while a deny or sign-in rule names it or a group it is in, it is not removed.", ja: "「" + (ep.alias || ep.id) + "」を削除します。許可のルールで指定していても、そのルールには一致しなくなります。拒否や本人確認のルールでこのサーバーか、それを含むグループを指定しているあいだは、削除できません。" }), confirmLabel: bl({ en: "Remove", ja: "削除" }), danger: true });
  if (!ok) return;
  let r;
  try { r = await apiFetch("DELETE", "/admin/assets/endpoints/" + encodeURIComponent(ep.id)); }
  catch (e) { uiToast(assetsRefusal({ status: 0 }), "err"); return; }
  if (!r.ok) { uiToast(uiRestrictionRefusal(r) || assetsRefusal(r), "err"); return; }
  uiToast(bl({ en: "Removed.", ja: "削除しました。" }), "ok");
  renderEndpointsSection(section);
}

// ---- Groups ---------------------------------------------------------------

// The steering state is whether an endpoint is an enrolled device whose traffic DSSE steers (steered) or a server or
// other destination it only addresses (not steered). It said "connected", which it never meant.
function dynamicSummary(rule) {
  const parts = [];
  if (rule.steered === true) parts.push(bl({ en: "steered devices", ja: "ステアリングの対象の端末" }));
  if (rule.steered === false) parts.push(bl({ en: "not steered", ja: "ステアリングの対象でない宛先" }));
  if (rule.platform) parts.push(platLabel(rule.platform));
  if (rule.tag) parts.push(bl({ en: "tag " + rule.tag, ja: "タグ「" + rule.tag + "」" }));
  if (rule.subnet) parts.push(rule.subnet);
  return bl({ en: "Auto: " + (parts.join(", ") || "any"), ja: "自動：" + (parts.join("、") || "すべて") });
}

async function renderGroupsSection(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let groups, eps;
  try { [groups, eps] = await Promise.all([loadAssetsArr("/admin/assets/groups"), loadAssetsArr("/admin/assets/endpoints")]); }
  catch (e) { if (!current()) return; uiState(section, "error", assetsReadFailure(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderGroupsSection(section) }); return; }
  groups = groups.filter((g) => !g.built_in);
  const canWrite = assetsCanWrite();

  if (!current()) return;
  section.innerHTML = "";
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search groups…", ja: "グループを検索…" }) });
  search.value = _assetsFilter.grp;
  const groupsHost = el("div", {});
  const draw = () => {
    const q = _assetsFilter.grp.trim().toLowerCase();
    const filtered = groups.filter((g) => !q || (g.alias || "").toLowerCase().includes(q));
    if (!groups.length) { uiState(groupsHost, "empty", bl({ en: "No groups yet. Create one to bundle members, or auto-include devices by a rule.", ja: "グループはまだありません。メンバーを選んでまとめるか、条件に合う端末を自動で含めるグループを作成してください。" })); return; }
    if (!filtered.length) { uiState(groupsHost, "empty", bl({ en: "No matches.", ja: "一致するものはありません。" })); return; }
    const rows = filtered.map((g) => {
      const tags = el("td", {});
      if (g.tier0) { tags.appendChild(uiBadge(bl({ en: "Sensitive", ja: "機密" }), "warn")); tags.appendChild(document.createTextNode(" ")); }
      if (g.dynamic) { tags.appendChild(uiBadge(dynamicSummary(g.dynamic), "off")); }
      if (g.static_members && g.static_members.length) { tags.appendChild(document.createTextNode(" ")); tags.appendChild(uiBadge(bl({ en: g.static_members.length + " chosen", ja: g.static_members.length + "件を選択" }), "off")); }
      return el("tr", {}, [
        el("td", {}, el("strong", { text: g.alias })),
        tags,
        el("td", { class: "ui-row-actions" }, [
          ...(canWrite ? [el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openGroupForm(section, eps, g) }), document.createTextNode(" ")] : []),
          el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Members", ja: "メンバー" }), onClick: () => showGroupMembers(g) }),
          ...(canWrite ? [document.createTextNode(" "), el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => removeGroup(g, section) })] : []),
        ]),
      ]);
    });
    groupsHost.innerHTML = "";
    groupsHost.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [bl({ en: "Group", ja: "グループ" }), bl({ en: "Members", ja: "メンバー" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
      el("tbody", {}, rows),
    ]));
  };
  search.addEventListener("input", () => { _assetsFilter.grp = search.value; draw(); });
  section.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    ...(canWrite ? [el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Create group", ja: "+ グループを作成" }), onClick: () => openGroupForm(section, eps) })] : [])]));
  section.appendChild(groupsHost);
  draw();
  renderCatalogGroups(section);
}

function assetGroupMemberRows(ids, endpoints) {
  if (!Array.isArray(ids) || !ids.every((id) => typeof id === "string" && id)) throw new Error("Invalid group member list");
  if (!Array.isArray(endpoints) || !endpoints.every((ep) => ep && typeof ep.id === "string" && ep.id)) throw new Error("Invalid endpoint list");
  const byID = new Map(endpoints.map((ep) => [ep.id, ep]));
  return ids.map((id) => byID.get(id) || { id, alias: id });
}

// A chosen member that is no longer in the catalog has only its id; it is said to be removed rather than left as a
// bare id that reads as a name.
function assetMemberLabel(id, alias) {
  return alias || bl({ en: id + " (removed)", ja: id + "（削除済み）" });
}

async function showGroupMembers(g) {
  const bodyHost = el("div", {}, el("span", { class: "ui-spinner" }));
  const m = uiModal({ title: bl({ en: "Members of " + g.alias, ja: g.alias + "のメンバー" }), body: [bodyHost], footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })] });
  try {
    const [ids, endpoints] = await Promise.all([
      loadAssetsArr("/admin/assets/groups/" + encodeURIComponent(g.id) + "/members"),
      loadAssetsArr("/admin/assets/endpoints"),
    ]);
    const list = assetGroupMemberRows(ids, endpoints);
    const known = new Set(endpoints.map((ep) => ep.id));
    bodyHost.innerHTML = "";
    if (!list.length) { bodyHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No members match right now.", ja: "いま一致するメンバーはありません。" }) })); return; }
    list.forEach((mem) => bodyHost.appendChild(el("div", { class: "ui-checkrow" }, [uiBadge(platLabel(mem.platform), "off"), el("span", { text: assetMemberLabel(mem.id, known.has(mem.id) ? mem.alias : "") })])));
  } catch (e) { bodyHost.textContent = assetsReadFailure(e); }
}

// Rules name a group or a service by its id. An edit is saved under the same id so those rules keep matching;
// deleting and adding it again would give it a new id that no rule names, and a deny rule would stop denying.
// The save counts only when the list read back holds the same id with what the server says it stored.
function assetCanonical(v) {
  return JSON.stringify(v, (k, x) => (x && typeof x === "object" && !Array.isArray(x)
    ? Object.fromEntries(Object.keys(x).sort().map((key) => [key, x[key]])) : x));
}
async function saveAssetInPlace(path, original, changes) {
  const payload = Object.assign({}, original, changes, { id: original.id });
  let r;
  try { r = await apiFetch("POST", path, payload); } catch (e) { return { state: "unknown" }; }
  if (!r.ok) return { state: "refused", message: assetsRefusal(r), rule: !!assetGroupRuleRefusal(r), steering: assetSteeringRefusal(r), tag: assetTagRefusal(r) };
  const stored = r.body;
  if (!stored || stored.id !== original.id) return { state: "unknown" };
  let list;
  try { list = await loadAssetsArr(path); } catch (e) { return { state: "unknown" }; }
  const listed = list.find((x) => x && x.id === original.id);
  if (!listed || assetCanonical(listed) !== assetCanonical(stored)) return { state: "unknown" };
  return { state: "saved", saved: listed };
}
// ★ THE NAME THE SERVER KEPT (0.5.2 walk, 2026-12-11). Servers, groups and services share one set of names, and
// the server saves a name already in use with "-2", "-3"… added. A group renamed to a name in use was saved as
// "<name>-2" while this screen said only "Saved." The reader is told the name it was saved under.
function assetSavedToast(done, asked, kept) {
  asked = String(asked || "").trim();
  if (kept && asked && kept !== asked) {
    uiToast(bl({ en: "\"" + asked + "\" is already in use, so it was saved as \"" + kept + "\".",
      ja: "「" + asked + "」という名前はすでに使われているため、「" + kept + "」として保存しました。" }), "info");
    return;
  }
  uiToast(bl(done), "ok");
}
function assetSaveUnconfirmed() {
  return bl({ en: "The save could not be confirmed. It may already be saved. Save again.",
    ja: "保存できたかどうか、確かめられませんでした。もう一度保存してください。すでに保存されていても、同じ内容で上書きされるだけです。" });
}

function openGroupForm(section, eps, g) {
  g = g || null;
  const rule0 = (g && g.dynamic) || {};
  const aliasF = uiField({ name: "alias", label: bl({ en: "Group name", ja: "グループ名" }), required: true, value: g ? g.alias : "", placeholder: bl({ en: "e.g. Windows servers", ja: "例：Windows サーバー" }) });
  // The mark is shown here and in the rule forms, and nothing else reads it: it said "extra protection", and it
  // protects nothing.
  const tier0F = uiField({ name: "tier0", type: "checkbox", value: !!(g && g.tier0), label: bl({ en: "Mark as sensitive", ja: "機密の印を付ける" }),
    hint: bl({ en: "Only a mark, shown here and in the rule forms. It does not change how traffic is handled.", ja: "この画面とルールの画面に印が出るだけで、通信の扱いは変わりません。" }) });
  const platF = uiField({ name: "plat", label: bl({ en: "Auto-include by platform", ja: "OS が一致する端末を自動で含める" }), type: "select", value: rule0.platform || "", options: [
    { value: "", label: bl({ en: "Any / off", ja: "指定なし" }) }, { value: "macos", label: "macOS" }, { value: "windows", label: "Windows" } ] });
  const subnetF = uiField({ name: "subnet", label: bl({ en: "Auto-include by network range", ja: "アドレス範囲が一致するものを自動で含める" }), value: rule0.subnet || "", placeholder: "10.0.0.0/24",
    validate: (v) => (v && !assetCIDR(v) ? bl({ en: "Enter a range such as 10.0.0.0/24.", ja: "10.0.0.0/24 のような形で入力してください。" }) : "") });
  const steeredF = uiField({ name: "steered", label: bl({ en: "Auto-include by steering state", ja: "ステアリングの対象かどうかで自動で含める" }), type: "select",
    value: rule0.steered === true ? "steered" : rule0.steered === false ? "not_steered" : "", options: [
      { value: "", label: bl({ en: "Any / off", ja: "指定なし" }) },
      { value: "steered", label: bl({ en: "Steered devices", ja: "ステアリングの対象の端末" }) },
      { value: "not_steered", label: bl({ en: "Not steered (servers and other destinations)", ja: "ステアリングの対象でない宛先（サーバーなど）" }) } ] });
  const tagF = uiField({ name: "tag", label: bl({ en: "Auto-include by tag", ja: "タグが一致するものを自動で含める" }), value: rule0.tag || "",
    placeholder: bl({ en: "e.g. prod", ja: "例：本番" }), hint: bl({ en: "Tags are given to servers on Devices & Servers.", ja: "タグは「端末とサーバー」で、サーバーに付けます。" }),
    validate: (v) => (v.includes(",") ? bl({ en: "Enter one tag.", ja: "タグは1つだけ入力してください。" }) : "") });
  // static members checklist
  const chosen = new Set((g && g.static_members) || []);
  const checks = {};
  const checklist = el("div", { class: "ui-checklist" });
  const addCheck = (id, label) => {
    const cb = el("input", { type: "checkbox" }); cb.checked = chosen.has(id); checks[id] = cb;
    checklist.appendChild(el("label", { class: "ui-checkrow" }, [cb, el("span", { text: label })]));
  };
  eps.filter((ep) => !ep.built_in).forEach((ep) => addCheck(ep.id, ep.alias));
  // A member this list does not offer is still shown, so an edit does not drop it unseen.
  chosen.forEach((id) => { if (!checks[id]) { const ep = eps.find((e) => e.id === id); addCheck(id, assetMemberLabel(id, ep && ep.alias)); } });
  if (!Object.keys(checks).length) checklist.appendChild(el("span", { class: "ui-view-desc", text: bl({ en: "Nothing to choose yet.", ja: "選べるものはまだありません。" }) }));
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: g ? bl({ en: "Save", ja: "保存" }) : bl({ en: "Create group", ja: "グループを作成" }) });
  const m = uiModal({ title: g ? bl({ en: "Edit group", ja: "グループを編集" }) : bl({ en: "Create a group", ja: "グループを作成" }), body: [
    aliasF.el, tier0F.el,
    el("div", { class: "ui-field-label", text: bl({ en: "Choose members", ja: "メンバーを選択" }) }), checklist,
    el("div", { style: "height:12px" }), steeredF.el, platF.el, subnetF.el, tagF.el,
  ], footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (submit.disabled || !aliasF.validate() || !subnetF.validate() || !tagF.validate()) return;
    // Every condition must hold, and an OS is a device's while a range is a server's address: both set matched
    // nothing at all.
    if (platF.get() && subnetF.get()) {
      subnetF.setError(bl({ en: "Choose either an OS or a range, not both: together they match nothing.", ja: "OS とアドレス範囲は、どちらか一方だけを指定してください。両方を指定すると、何も一致しなくなります。" }));
      return;
    }
    // Likewise a steering state with the other kind's condition.
    const steering = steeredF.get();
    if ((steering === "steered" && subnetF.get()) || (steering === "not_steered" && platF.get())) {
      steeredF.setError(assetSteeringConflictWords());
      return;
    }
    // And a tag, which only servers carry, with steered devices or an OS.
    if (tagF.get().trim() && (steering === "steered" || platF.get())) {
      tagF.setError(assetTagConflictWords());
      return;
    }
    const staticMembers = Object.keys(checks).filter((id) => checks[id].checked);
    const payload = { alias: aliasF.get(), tier0: tier0F.get() };
    if (staticMembers.length) payload.static_members = staticMembers;
    // A condition the server holds that this form does not know is kept as it was.
    const rule = Object.assign({}, rule0);
    delete rule.platform; delete rule.subnet; delete rule.steered; delete rule.tag;
    if (steering) rule.steered = steering === "steered";
    if (platF.get()) rule.platform = platF.get();
    if (subnetF.get()) rule.subnet = subnetF.get();
    if (tagF.get()) rule.tag = tagF.get();
    if (Object.keys(rule).length) payload.dynamic = rule;
    submit.disabled = true;
    if (g) {
      // The whole group is replaced, so a cleared list or rule is sent as cleared.
      const res = await saveAssetInPlace("/admin/assets/groups", g, Object.assign({ static_members: undefined, dynamic: undefined }, payload));
      if (res.state === "refused") { submit.disabled = false; (res.rule ? (res.tag ? tagF : res.steering ? steeredF : subnetF) : aliasF).setError(res.message); uiToast(res.message, "err"); return; }
      if (res.state !== "saved") { submit.disabled = false; uiToast(assetSaveUnconfirmed(), "err"); return; }
      m.close(); assetSavedToast({ en: "Saved.", ja: "保存しました。" }, payload.alias, res.saved && res.saved.alias);
      renderGroupsSection(section);
      return;
    }
    try {
      const r = await apiFetch("POST", "/admin/assets/groups", payload);
      if (!r.ok) { submit.disabled = false; const msg = assetsRefusal(r); (assetGroupRuleRefusal(r) ? (assetTagRefusal(r) ? tagF : assetSteeringRefusal(r) ? steeredF : subnetF) : aliasF).setError(msg); uiToast(msg, "err"); return; }
      m.close(); assetSavedToast({ en: "Group created.", ja: "グループを作成しました。" }, payload.alias, r.body && r.body.alias);
      renderGroupsSection(section);
    } catch (e) { submit.disabled = false; uiToast(assetsRefusal({ status: 0 }), "err"); }
  });
  aliasF.focus();
}

async function removeGroup(g, section) {
  const ok = await uiConfirm({ title: bl({ en: "Delete this group?", ja: "このグループを削除しますか？" }), body: bl({ en: "Deletes \"" + g.alias + "\". Allow rules that name the group stop matching its members; while a deny or sign-in rule names it, it is not deleted.", ja: "「" + g.alias + "」を削除します。許可のルールでこのグループを指定していても、グループのメンバーはそのルールに一致しなくなります。拒否や本人確認のルールで指定しているあいだは、削除できません。" }), confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
  if (!ok) return;
  let r;
  try { r = await apiFetch("DELETE", "/admin/assets/groups/" + encodeURIComponent(g.id)); }
  catch (e) { uiToast(assetsRefusal({ status: 0 }), "err"); return; }
  if (!r.ok) { uiToast(uiRestrictionRefusal(r) || assetsRefusal(r), "err"); return; }
  uiToast(bl({ en: "Group deleted.", ja: "グループを削除しました。" }), "ok");
  renderGroupsSection(section);
}

async function renderCatalogGroups(section) {
  let groups;
  try { const r = await apiFetch("GET", "/admin/catalog-groups"); groups = (r.ok && r.body && r.body.groups) || []; } catch (e) { return; }
  if (!groups.length) return;
  section.appendChild(el("h3", { class: "ui-field-label", style: "margin-top:22px", text: bl({ en: "Built-in groups (read-only)", ja: "組み込みのグループ（変更できません）" }) }));
  // The Optimize groups are media and sync traffic; whether they are intercepted is decided by the rules and the
  // inspection settings, so neither the category nor the column says it as a fact (the column read "Bypassed" for
  // groups that are intercepted unless a rule says otherwise).
  const catLabel = { sign_in: bl({ en: "Sign-in", ja: "サインイン" }), ai: "AI", collaboration: bl({ en: "Collaboration", ja: "コラボレーション" }), optimize: bl({ en: "Media and sync", ja: "通話・同期" }) };
  const rows = groups.map((g) => el("tr", {}, [
    // By the name a reader knows it by (0.5.2 walk: "m365_auth"); the catalog key stays on hover.
    el("td", {}, el("strong", { text: typeof catalogGroupLabel === "function" ? catalogGroupLabel(g.name) : g.name, title: g.name })),
    el("td", {}, uiBadge(g.axis === "bypass" ? bl({ en: "Not inspecting recommended", ja: "傍受しないことを推奨" }) : bl({ en: "Inspecting recommended", ja: "傍受することを推奨" }), "off")),
    el("td", { text: catLabel[g.category] || g.category }),
    el("td", { class: "ui-view-desc", text: (g.patterns || []).join(", ") }),
  ]));
  section.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Group", ja: "グループ" }), bl({ en: "Interception", ja: "傍受" }), bl({ en: "Category", ja: "分類" }), bl({ en: "Includes", ja: "対象" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

// ---- Services -------------------------------------------------------------

async function renderServicesSection(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let svcs;
  try { svcs = await loadAssetsArr("/admin/assets/services"); }
  catch (e) { if (!current()) return; uiState(section, "error", assetsReadFailure(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderServicesSection(section) }); return; }
  const canWrite = assetsCanWrite();

  if (!current()) return;
  section.innerHTML = "";
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search services…", ja: "サービスを検索…" }) });
  search.value = _assetsFilter.svc;
  const tableHost = el("div", {});
  const draw = () => {
    const q = _assetsFilter.svc.trim().toLowerCase();
    const filtered = svcs.filter((s) => {
      if (!q) return true;
      if ((s.alias || "").toLowerCase().includes(q)) return true;
      return (s.ports || []).some((pp) => (pp.protocol + "/" + pp.port).includes(q));
    });
    if (!svcs.length) { uiState(tableHost, "empty", bl({ en: "No services yet. Add one to name a port set your rules can allow.", ja: "サービスはまだありません。ルールで許可するポートの組み合わせに名前を付けて、追加してください。" })); return; }
    if (!filtered.length) { uiState(tableHost, "empty", bl({ en: "No matches.", ja: "一致するものはありません。" })); return; }
    const rows = filtered.map((svc) => {
      const ports = el("td", {});
      (svc.ports || []).forEach((pp) => { ports.appendChild(uiBadge(pp.protocol + "/" + pp.port, "off")); ports.appendChild(document.createTextNode(" ")); });
      // A built-in service is shipped with the product: the server holds no record of it to change or delete, so
      // neither button is offered (a Delete here used to answer "not found").
      const actions = svc.built_in || !canWrite ? [] : [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openServiceForm(section, svc) }), document.createTextNode(" "),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => removeService(svc, section) }),
      ];
      return el("tr", {}, [
        el("td", {}, el("strong", { text: svc.alias })),
        ports,
        el("td", { class: "ui-row-actions" }, actions),
      ]);
    });
    tableHost.innerHTML = "";
    tableHost.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [bl({ en: "Service", ja: "サービス" }), bl({ en: "Ports", ja: "ポート" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
      el("tbody", {}, rows),
    ]));
  };
  search.addEventListener("input", () => { _assetsFilter.svc = search.value; draw(); });
  section.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    ...(canWrite ? [el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add service", ja: "+ サービスを追加" }), onClick: () => openServiceForm(section) })] : [])]));
  section.appendChild(tableHost);
  draw();
}

function servicePortsFromRows(rows) {
  if (!Array.isArray(rows) || !rows.length) return null;
  const ports = [];
  for (const row of rows) {
    const text = String(row.port).trim();
    if (!/^\d+$/.test(text) || !["tcp", "udp"].includes(row.protocol)) return null;
    const port = Number(text);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    ports.push({ protocol: row.protocol, port });
  }
  return ports;
}

function openServiceForm(section, svc) {
  svc = svc || null;
  const aliasF = uiField({ name: "alias", label: bl({ en: "Service name", ja: "サービス名" }), required: true, value: svc ? svc.alias : "", placeholder: bl({ en: "e.g. PostgreSQL", ja: "例：PostgreSQL" }) });
  const portRows = [];
  const portsHost = el("div", {});
  const renderPorts = () => {
    portsHost.innerHTML = "";
    portRows.forEach((pr, i) => {
      const proto = el("select", { class: "ui-select" }, [el("option", { value: "tcp", text: "TCP" }), el("option", { value: "udp", text: "UDP" })]);
      proto.value = pr.protocol;
      const port = el("input", { class: "ui-input", type: "number", value: pr.port || "", placeholder: bl({ en: "port", ja: "ポート" }) });
      proto.addEventListener("change", () => { pr.protocol = proto.value; });
      port.addEventListener("input", () => { pr.port = port.value; });
      proto.style.maxWidth = "110px"; port.style.maxWidth = "140px";
      portsHost.appendChild(el("div", { class: "ui-toolbar" }, [proto, port, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => { portRows.splice(i, 1); renderPorts(); } })]));
    });
  };
  ((svc && svc.ports) || []).forEach((pp) => portRows.push({ protocol: pp.protocol, port: String(pp.port) }));
  if (!portRows.length) portRows.push({ protocol: "tcp", port: "" });
  renderPorts();
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: svc ? bl({ en: "Save", ja: "保存" }) : bl({ en: "Add service", ja: "サービスを追加" }) });
  const m = uiModal({ title: svc ? bl({ en: "Edit service", ja: "サービスを編集" }) : bl({ en: "Add a service", ja: "サービスを追加" }), body: [
    aliasF.el,
    el("div", { class: "ui-field-label", text: bl({ en: "Ports", ja: "ポート" }) }), portsHost,
    el("div", { style: "margin-top:6px" }, el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ Add port", ja: "+ ポートを追加" }), onClick: () => { portRows.push({ protocol: "tcp", port: "" }); renderPorts(); } })),
  ], footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (submit.disabled || !aliasF.validate()) return;
    const ports = servicePortsFromRows(portRows);
    if (!ports) { uiToast(bl({ en: "Enter a whole port number from 1 to 65535 in every row.", ja: "どの行にも、1から65535までのポート番号を入力してください。" }), "err"); return; }
    submit.disabled = true;
    if (svc) {
      const res = await saveAssetInPlace("/admin/assets/services", svc, { alias: aliasF.get(), ports });
      if (res.state === "refused") { submit.disabled = false; uiToast(res.message, "err"); return; }
      if (res.state !== "saved") { submit.disabled = false; uiToast(assetSaveUnconfirmed(), "err"); return; }
      m.close(); assetSavedToast({ en: "Saved.", ja: "保存しました。" }, aliasF.get(), res.saved && res.saved.alias);
      renderServicesSection(section);
      return;
    }
    try {
      const r = await apiFetch("POST", "/admin/assets/services", { alias: aliasF.get(), ports });
      if (!r.ok) { submit.disabled = false; uiToast(assetsRefusal(r), "err"); return; }
      m.close(); assetSavedToast({ en: "Service added.", ja: "サービスを追加しました。" }, aliasF.get(), r.body && r.body.alias);
      renderServicesSection(section);
    } catch (e) { submit.disabled = false; uiToast(assetsRefusal({ status: 0 }), "err"); }
  });
  aliasF.focus();
}

async function removeService(svc, section) {
  // What the rules that use it do afterwards (policyrule compile_egress.go / compile_eastwest.go): an allow matches
  // nothing, a deny or sign-in rule applies on every port.
  const ok = await uiConfirm({ title: bl({ en: "Delete this service?", ja: "このサービスを削除しますか？" }), body: bl({ en: "Deletes \"" + svc.alias + "\". Allow rules that use it stop matching, and deny and sign-in rules that use it apply on every port.", ja: "「" + svc.alias + "」を削除します。このサービスを使う許可のルールは一致しなくなり、拒否や本人確認のルールはすべてのポートに適用されるようになります。" }), confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
  if (!ok) return;
  let r;
  try { r = await apiFetch("DELETE", "/admin/assets/services/" + encodeURIComponent(svc.id)); }
  catch (e) { uiToast(assetsRefusal({ status: 0 }), "err"); return; }
  if (!r.ok) { uiToast(assetsRefusal(r), "err"); return; }
  uiToast(bl({ en: "Service deleted.", ja: "サービスを削除しました。" }), "ok");
  renderServicesSection(section);
}

// ---- shared tiny helper ----
function emptyBox(msg) { const h = el("div", {}); uiState(h, "empty", msg); return h; }
