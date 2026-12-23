"use strict";

// incoming.js — "Incoming Connections" on the shared ui.js pattern: reviewed exceptions for connections servers
// start to devices, applied to Windows devices as firewall rules. DSSE never changes the firewall's own default
// (decided 2026-12-10). Replaces the raw-JSON serverinit card.
// Backend: POST /admin/server-initiated {enabled}; GET /admin/legacy-exceptions {exceptions};
// POST /admin/legacy-exceptions {…}; GET /admin/legacy-exceptions/export; GET /admin/device-groups (the editor's destinations).

async function renderIncomingView(content) {
  const current = freshRender(content);
  content.innerHTML = "";
  const canWrite = incomingCanWrite();
  const addButton = canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add exception", ja: "+ 例外を追加" }), onClick: () => openExceptionForm(content) }) : null;
  if (addButton) addButton.disabled = true;
  // ★ THE "?" WAS MISSING HERE ALONE (2026-12-14, the help walk). The navigation adds it to the title as soon as a
  // screen returns, and this screen drew its title only after the first read had answered, so there was no title
  // to put it beside. The title is drawn first, and the "?" is put beside it here as well, so a redraw after a
  // change keeps it.
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("div", { style: "display:flex;align-items:center;gap:8px" }, [
        el("h2", { class: "ui-view-title", text: bl({ en: "Incoming Connections (server-initiated)", ja: "サーバーから端末への接続" }) }),
        uiBadge(bl({ en: "Windows Defender Firewall", ja: "Windows Defender ファイアウォール" }), "warn"),
      ]),
      el("p", { class: "ui-view-desc", text: bl({ en: "Registers allow and block exceptions for connections that internal servers start INTO a device — the reverse of normal client-initiated traffic, which the client-side steering never sees. While the exceptions are applied, each Windows device keeps them as Windows Defender Firewall inbound rules. The firewall's default behaviour and the device's own rules are not changed. macOS devices are out of scope. Connections a device makes OUT to internal systems are set in Connector Access.", ja: "社内のサーバーから端末へ入ってくる接続について、許可とブロックの例外を登録します。登録した例外は、適用すると、Windows の各端末で Windows Defender ファイアウォールに受信の規則として入ります。ファイアウォールの既定の動作と、端末にもともとある規則は変わりません。Mac の端末は対象外です。端末から社内のシステムへの接続は、「コネクター経由のアクセス」で設定します。" }) }),
    ]),
    ...(addButton ? [addButton] : []),
  ]));
  if (typeof attachHelpLink === "function") attachHelpLink(content, "serverinit");
  const body = el("div", {});
  content.appendChild(body);
  uiState(body, "loading");
  let blocked;
  try {
    blocked = incomingDefaultBody(await apiFetch("GET", "/admin/server-initiated"));
  } catch (e) {
    if (!current()) return;
    uiState(body, "error", bl({ en: "Whether the exceptions are applied could not be read. Try again before changing it.", ja: "例外の適用の状態を読み込めませんでした。変更する前に、もう一度試してください。" }),
      { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderIncomingView(content) });
    return;
  }
  if (!current()) return;
  body.innerHTML = "";
  // Show the LIVE state (readable via GET) so it is unambiguous whether the exceptions are applied, then offer to switch.
  body.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "Exceptions on Windows devices:", ja: "例外の適用：" }) }),
    // The setting, not a report from the devices: each Windows device follows it when it next reads the exceptions.
    uiBadge(blocked ? bl({ en: "On", ja: "適用する" }) : bl({ en: "Off", ja: "適用しない" }), blocked ? "ok" : "off"),
    ...(canWrite ? [el("button", { class: "ui-btn ui-btn-sm", text: blocked ? bl({ en: "Stop applying", ja: "適用をやめる" }) : bl({ en: "Apply exceptions", ja: "例外を適用" }), onClick: () => { if (current()) setIncoming(!blocked, content); } })] : []),
  ]));
  // ★ THE SCREEN SAID NO DEVICE APPLIES THEM, AND THEN THE DEVICES DID (2026-12-11, 2026-12-14). The Windows service
  // first installed never started the inbound mode, and this screen said so. The installed service now reads the
  // exceptions over its device transport and keeps them as the firewall rules of the group "DSSE Server-Initiated"
  // (clients/windows-wfp/steer/inbound_service_windows.go), so the screen says what a device does with them, and the
  // confirmations say which rules each choice puts in place or takes away. A test holds the old caveat out.
  // The sentence names the button, "Apply exceptions", not the state badge: one act, one word (2026-12-14).
  body.appendChild(el("p", { class: "ui-field-hint", text: bl({
    en: "After you choose \"Apply exceptions\", each Windows device keeps the exceptions as Windows Defender Firewall inbound rules (group \"DSSE Server-Initiated\"): an Allow exception lets its server's connections through, a Block exception stops them. An exception for a device group goes only to the devices in that group. Every other connection is handled as the device's firewall settings say. To see the rules on a device, open wf.msc there.",
    ja: "「例外を適用」を選ぶと、登録した例外が、Windows の各端末で Windows Defender ファイアウォールに受信の規則（グループ「DSSE Server-Initiated」）として入ります。許可の例外はそのサーバーからの接続を通し、ブロックの例外は止めます。端末グループを指定した例外は、そのグループの端末にだけ入ります。それ以外の接続は、端末のファイアウォールの設定どおりに扱われます。端末に入っている規則は、その端末で wf.msc を開くと確かめられます。",
  }) }));
  const host = el("div", {});
  body.appendChild(host);
  loadExceptions(host, content, addButton);
}

function incomingCanWrite() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) && (permissions.includes("admin.serverinitiated.write") || permissions.includes("*"));
}

function incomingDefaultBody(response) {
  if (!response?.ok || response.status !== 200 || typeof response.body?.server_initiated_enabled !== "boolean") {
    throw new Error("Incoming default unavailable");
  }
  return response.body.server_initiated_enabled;
}

async function setIncoming(enabled, content) {
  const ok = await uiConfirm({
    title: enabled ? bl({ en: "Set the exceptions to be applied?", ja: "例外を適用する設定にしますか？" }) : bl({ en: "Stop applying the exceptions?", ja: "例外の適用をやめますか？" }),
    body: enabled ? bl({ en: "Each Windows device puts the registered exceptions in place as Windows Defender Firewall inbound rules (group \"DSSE Server-Initiated\"). The firewall's default behaviour and the device's own rules do not change.", ja: "登録した例外が、Windows の各端末で Windows Defender ファイアウォールに受信の規則（グループ「DSSE Server-Initiated」）として入ります。ファイアウォールの既定の動作と、端末にもともとある規則は変わりません。" }) : bl({ en: "Each Windows device removes the rules of the group \"DSSE Server-Initiated\". The device's own firewall rules stay as they are. The registered exceptions stay in this list.", ja: "Windows の各端末から、グループ「DSSE Server-Initiated」の規則が取り除かれます。端末にもともとある規則は変わりません。登録した例外は、この一覧に残ります。" }),
    confirmLabel: enabled ? bl({ en: "Apply", ja: "適用" }) : bl({ en: "Stop applying", ja: "適用をやめる" }), danger: false,
  });
  if (!ok) return;
  const r = await apiFetch("POST", "/admin/server-initiated", { enabled });
  if (!r.ok) { uiToast((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status), "err"); return; }
  uiToast(enabled ? bl({ en: "Set to apply the exceptions.", ja: "例外を適用する設定にしました。" }) : bl({ en: "Set not to apply the exceptions.", ja: "例外を適用しない設定にしました。" }), "ok");
  if (content) renderIncomingView(content);
}

function incomingExceptionListBody(response) {
  const body = response?.body;
  if (!response?.ok || response.status !== 200 || body?.schema_version !== "admin_legacy_exceptions.v1" || !Array.isArray(body.exceptions)) {
    throw new Error("Incoming exceptions unavailable");
  }
  const textFields = ["id", "tenant_id", "business_owner", "expires_at", "source_server", "device_group", "service_family", "protocol", "mode", "status"];
  if (!body.exceptions.every((x) => x && typeof x === "object" && !Array.isArray(x) &&
      textFields.every((key) => typeof x[key] === "string") && x.id.trim() &&
      Number.isInteger(x.port) && x.port >= 0 && x.port <= 65535 &&
      Number.isInteger(x.max_session_seconds) && x.max_session_seconds >= 0 && Number.isFinite(Date.parse(x.expires_at)) &&
      typeof x.approval_required === "boolean" &&
      ["active", "disabled"].includes(x.status) && ["", "allow", "deny", "warn", "observe"].includes(x.mode))) {
    throw new Error("Incoming exceptions unavailable");
  }
  return body.exceptions;
}

async function loadExceptions(host, content, addButton) {
  const canWrite = !!addButton;
  if (addButton) addButton.disabled = true;
  uiState(host, "loading");
  const current = freshRender(host);
  let exc;
  try { exc = incomingExceptionListBody(await apiFetch("GET", "/admin/legacy-exceptions")); }
  catch (e) { if (!current()) return; uiState(host, "error", bl({ en: "The exceptions could not be verified. Retry before adding or changing one.", ja: "例外の一覧を読み込めませんでした。例外を追加・変更する前に、再試行してください。" }), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadExceptions(host, content, addButton) }); return; }
  if (!current()) return;
  if (!exc.length) { if (addButton) addButton.disabled = false; uiState(host, "empty", bl({ en: "No exceptions. Connections from servers are handled as the device's firewall settings say.", ja: "例外はまだありません。サーバーからの接続は、端末のファイアウォールの設定どおりに扱われます。" })); return; }
  const rows = exc.map((x) => el("tr", {}, [
    el("td", {}, el("code", { text: x.source_server || x.id || "" })),
    el("td", { text: x.device_group || "—" }),
    el("td", {}, uiBadge([x.service_family, x.protocol, x.port || ""].filter(Boolean).join(" / ") || bl({ en: "Any service", ja: "すべてのサービス" }), "off")),
    el("td", { text: x.business_owner || "—" }),
    el("td", { class: "ui-view-desc", text: incomingExpiryDay(x.expires_at) }),
    el("td", {}, [uiBadge(x.mode === "deny" ? bl({ en: "Block", ja: "ブロック" }) : (x.mode === "warn" || x.mode === "observe" ? x.mode : bl({ en: "Allow", ja: "許可" })), x.mode === "deny" ? "danger" : "ok"), x.status === "disabled" ? uiBadge(bl({ en: "Disabled", ja: "無効" }), "off") : null]),
    ...(canWrite ? [el("td", { class: "ui-row-actions" }, [
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openExceptionForm(content, x) }),
      el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => deleteException(x.id, content) }),
    ])] : []),
  ]));
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Server", ja: "サーバー" }), bl({ en: "To device group", ja: "宛先の端末グループ" }), bl({ en: "Service", ja: "サービス" }), bl({ en: "Owner", ja: "責任者" }), bl({ en: "Expires", ja: "期限" }), bl({ en: "Action", ja: "動作" }), ...(canWrite ? [bl({ en: "Manage", ja: "操作" })] : [])].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
  if (addButton) addButton.disabled = false;
}

// The editor stores the day it was given as midnight UTC, so that day is what the list shows, whatever the
// organization's time zone; any other moment is shown in the organization's.
function incomingExpiryDay(at) {
  if (!at) return "—";
  const day = { hour: undefined, minute: undefined, second: undefined, timeZoneName: undefined };
  return window.dsseFormatTime(at, /T00:00:00(\.0+)?(Z|\+00:00)$/.test(String(at)) ? { ...day, timeZone: "UTC" } : day);
}

async function deleteException(id, content) {
  const ok = await uiConfirm({ title: bl({ en: "Delete this exception?", ja: "この例外を削除しますか？" }), body: id, confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
  if (!ok) return;
  const r = await apiFetch("DELETE", "/admin/legacy-exceptions/" + encodeURIComponent(id));
  if (!r.ok) { uiToast((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status), "err"); return; }
  uiToast(bl({ en: "Exception deleted.", ja: "例外を削除しました。" }), "ok");
  renderIncomingView(content);
}

async function openExceptionForm(content, existing) {
  existing = existing || null;
  // Reuse the SAME asset catalog as the Egress / Connector Access rule editors so Source / Destination / Service
  // are SELECTED, not hand-typed. Values map to the Legacy-Exception fields (source_server = endpoint address,
  // device_group = group alias, protocol + port = selected catalog TCP port).
  let idx;
  try { idx = await catalogIndex(); } catch (e) {
    uiToast(bl({ en: "The asset catalog could not be read. Retry opening the editor after it recovers.", ja: "「グループとサービス」の一覧を読み込めませんでした。しばらくしてから、もう一度開いてください。" }), "err");
    return;
  }
  let deviceGroups;
  try { deviceGroups = await incomingDeviceGroupNames(); } catch (e) {
    uiToast(bl({ en: "The device groups could not be read. Retry opening the editor after it recovers.", ja: "端末グループを読み込めませんでした。しばらくしてから、もう一度開いてください。" }), "err");
    return;
  }
  const curTag = bl({ en: " (current)", ja: "（現在の値）" });

  const idF = uiField({ name: "id", label: bl({ en: "Exception ID", ja: "例外の ID" }), required: true, value: existing ? (existing.id || "") : "", placeholder: "ex-1" });
  if (existing) idF.el.querySelector("input").setAttribute("readonly", "true");

  // Source (server): the servers of the asset catalog that have an address. Value = the address (what enforcement
  // matches).
  const srcOpts = [{ value: "", label: bl({ en: "Select a server…", ja: "サーバーを選択…" }) }]
    .concat(incomingSourceServers(idx.endpoints || []).map((e) => ({ value: e.address, label: e.alias + " (" + e.address + ")" })));
  if (existing && existing.source_server && !srcOpts.some((o) => o.value === existing.source_server)) {
    srcOpts.push({ value: existing.source_server, label: existing.source_server + curTag });
  }
  const srcF = uiField({ name: "src", label: bl({ en: "Source (server)", ja: "送信元のサーバー" }), type: "select", value: existing ? (existing.source_server || "") : "", options: srcOpts, hint: bl({ en: "The server allowed to start the connection (from the asset catalog).", ja: "接続を始めてよいサーバーを、「グループとサービス」の一覧から選びます。" }) });

  // Destination (device group): the organization's device groups, by name. Value = the group name, which is what a
  // device is assigned to and what device_group is matched against.
  const grpOpts = [{ value: "", label: bl({ en: "Any device group", ja: "すべての端末グループ" }) }]
    .concat(deviceGroups.map((g) => ({ value: g.name, label: g.name })));
  if (existing && existing.device_group && !grpOpts.some((o) => o.value === existing.device_group)) {
    grpOpts.push({ value: existing.device_group, label: existing.device_group + curTag });
  }
  const grpF = uiField({ name: "grp", label: bl({ en: "Destination (device group)", ja: "宛先の端末グループ" }), type: "select", value: existing ? (existing.device_group || "") : "", options: grpOpts });

  // The current Windows export supports TCP. One exception represents one port;
  // never silently take ports[0] or turn a display name into a protocol family.
  const serviceChoices = incomingServiceChoices(idx.services || []);
  const svcOpts = [{ value: "", label: bl({ en: "Any service", ja: "すべてのサービス" }) }]
    .concat(serviceChoices.map((x) => ({ value: x.value, label: x.label })));
  const hasCurrent = existing && (existing.service_family || existing.protocol || existing.port);
  if (hasCurrent) svcOpts.push({ value: "__raw__", label: bl({ en: "Keep current condition: ", ja: "いまの条件のまま：" }) + [existing.service_family, existing.protocol, existing.port || ""].filter(Boolean).join(" / ") });
  const svcF = uiField({ name: "svc", label: bl({ en: "Service", ja: "サービス" }), type: "select", value: hasCurrent ? "__raw__" : "", options: svcOpts,
    hint: bl({ en: "Each selection is one TCP port. UDP services are not supported by the current Windows export. Choose Any only to remove the service restriction.", ja: "選択肢はそれぞれ TCP のポート1つに当たります。UDP のサービスは、いまの Windows 向けの設定では使えません。サービスで絞り込まないときだけ、「すべてのサービス」を選んでください。" }) });

  const ownerF = uiField({ name: "owner", label: bl({ en: "Business owner", ja: "業務の責任者" }), required: true, value: existing ? (existing.business_owner || "") : "", placeholder: "secops" });
  const expF = uiField({ name: "exp", label: bl({ en: "Expires", ja: "期限" }), type: "date", required: true, value: existing && existing.expires_at ? String(existing.expires_at).slice(0, 10) : "" });
  const modeF = uiField({ name: "mode", label: bl({ en: "Action", ja: "動作" }), type: "select", value: existing ? (existing.mode || "allow") : "allow", options: [{ value: "allow", label: bl({ en: "Allow", ja: "許可" }) }, { value: "deny", label: bl({ en: "Block", ja: "ブロック" }) }].concat(existing && ["warn", "observe"].includes(existing.mode) ? [{ value: existing.mode, label: existing.mode + curTag }] : []) });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: existing ? bl({ en: "Save", ja: "保存" }) : bl({ en: "Add exception", ja: "例外を追加" }) });
  const m = uiModal({ title: existing ? bl({ en: "Edit an incoming-connection exception", ja: "例外を編集" }) : bl({ en: "Add an incoming-connection exception", ja: "例外を追加" }), body: [idF.el, srcF.el, grpF.el, svcF.el, ownerF.el, expF.el, modeF.el], footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (!idF.validate()) return;
    if (!srcF.get()) { uiToast(bl({ en: "Pick a source server.", ja: "送信元のサーバーを選択してください。" }), "err"); return; }
    if (!ownerF.validate() || !expF.validate()) return;
    let payload;
    try {
      payload = incomingExceptionPayload(existing, { id: idF.get(), source_server: srcF.get(), device_group: grpF.get(), business_owner: ownerF.get(), mode: modeF.get() }, svcF.get(), serviceChoices, expF.get());
    } catch (e) { uiToast(String(e), "err"); return; }
    // ★ THE GROUP BY ITS ID TOO (2026-12-18, review R2-4). A rename does not change a group's id. An editor opened
    // before a rename still offers the old name; the server compares the two and refuses a name the id no longer
    // carries, instead of storing the exception for a name no group has (which a group created later would take).
    const chosenGroup = deviceGroups.find((g) => g.name === payload.device_group && g.id);
    if (chosenGroup) payload.device_group_id = chosenGroup.id;
    // ★ AND THE GROUP IT HAD WHEN LISTED (2026-12-18, review R3-3). The group list above is read when the editor
    // opens, but the exception came from the list on the page, which can be older. Renamed since, its old group
    // name could belong to a newer group; the server refuses the save when the exception has left that group.
    if (existing) payload.previous_device_group = existing.device_group || "";

    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/legacy-exceptions", payload);
      if (r.status === 409 && r.body && r.body.code === "device_group_changed") {
        m.close();
        uiToast(existing
          ? bl({ en: "The device groups have changed, so the exception was not saved. The list has been reloaded. Open it again with Edit and choose the Destination (device group).",
              ja: "端末グループが変わっていたため、保存しませんでした。一覧を読み込み直しました。もう一度「編集」から、「宛先の端末グループ」を選び直してください。" })
          : bl({ en: "The device groups have changed, so the exception was not added. The list has been reloaded. Use + Add exception again and choose the Destination (device group).",
              ja: "端末グループが変わっていたため、追加しませんでした。一覧を読み込み直しました。もう一度「+ 例外を追加」から入力し直し、「宛先の端末グループ」を選んでください。" }), "err");
        renderIncomingView(content);
        return;
      }
      if (!r.ok) { submit.disabled = false; uiToast((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status), "err"); return; }
      m.close(); uiToast(existing ? bl({ en: "Exception saved.", ja: "例外を保存しました。" }) : bl({ en: "Exception added.", ja: "例外を追加しました。" }), "ok"); renderIncomingView(content);
    } catch (e) { submit.disabled = false; uiToast(String(e), "err"); }
  });
  idF.focus();
}

// ★ THE EDITOR OFFERED THE WRONG THINGS (2026-12-14, the help walk). "Destination (device group)" listed the asset
// catalog's groups, which include the built-in SaaS destination groups, by their raw ids (alibaba_qwen, m365_auth,
// ...); a device is never in one of those. And "Source (server)" listed every catalog entry with an address,
// including the built-in wildcard domains, which no firewall rule can take as a remote address.
//
// incomingSourceServers keeps the servers an administrator defined in Groups & Services that have a concrete
// address: not built in, not a device or a connector, and not a wildcard domain.
function incomingSourceServers(endpoints) {
  return endpoints.filter((e) => e && !e.built_in && e.kind !== "steered_device" && !e.connector &&
    typeof e.address === "string" && e.address.trim() !== "" && !e.address.includes("*"));
}

// incomingDeviceGroupNames reads the organization's device groups (Devices, Device groups tab).
async function incomingDeviceGroupNames() {
  const r = await apiFetch("GET", "/admin/device-groups");
  const groups = r && r.ok && r.body && Array.isArray(r.body.groups) ? r.body.groups : null;
  if (!groups || groups.some((g) => !g || typeof g.name !== "string" || !g.name.trim())) throw new Error("Device groups unavailable");
  // A group an earlier version let take the name "*" is not offered: "*" means every device of the organization.
  return groups.map((g) => ({ id: typeof g.id === "string" ? g.id : "", name: g.name.trim() })).filter((g) => g.name !== "*");
}

// Keep non-editor fields and exact expiry instants when an unrelated field changes.
function incomingServiceChoices(services) {
  return services.flatMap((s) => (s.ports || []).filter((p) => String(p.protocol).toLowerCase() === "tcp" && Number.isInteger(p.port) && p.port > 0 && p.port <= 65535)
    .map((p, i, pairs) => ({ value: pairs.length === 1 ? s.id : JSON.stringify([s.id, "tcp", p.port]), label: s.alias + " (tcp/" + p.port + ")", protocol: "tcp", port: p.port })));
}
function incomingExceptionPayload(existing, fields, service, choices, expiryDate) {
  const payload = { ...fields };
  for (const key of ["status", "max_session_seconds", "approval_required"]) {
    if (existing && Object.hasOwn(existing, key)) payload[key] = existing[key];
  }
  if (service === "__raw__" && existing) {
    payload.service_family = existing.service_family || "";
    payload.protocol = existing.protocol || "";
    payload.port = existing.port || 0;
  } else if (service) {
    const choice = choices.find((x) => x.value === service);
    if (!choice) throw new Error(bl({ en: "Service is unavailable. Reload before saving.", ja: "サービスが見つかりませんでした。再読み込みしてから保存してください。" }));
    payload.service_family = "";
    payload.protocol = choice.protocol;
    payload.port = choice.port;
  } else {
    payload.service_family = ""; payload.protocol = ""; payload.port = 0;
  }
  if (expiryDate) payload.expires_at = existing && expiryDate === String(existing.expires_at || "").slice(0, 10) ? existing.expires_at : new Date(expiryDate).toISOString();
  return payload;
}
