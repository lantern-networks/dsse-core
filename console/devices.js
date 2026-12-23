"use strict";

// ---------------------------------------------------------------------------
// devices.js — "Enrolled Devices" view: the VERTICAL SLICE reference implementation of the product-quality UX
// (docs/console_ux_design_direction.md). It replaces the raw-JSON "enrolled" card with the full object
// lifecycle on the shared ui.js primitives: list (search + status filter + badges + empty/loading/error),
// a typed+validated enroll form (no JSON), and per-row lifecycle actions (enable / disable=revoke / remove)
// with proportional confirmation and toast feedback that refreshes the list in place.
//
// Backend (edge): GET /admin/enrolled-devices -> {devices:[{identity,enabled,note,group,enrolled_at,updated_at}]},
// POST /admin/enrolled-devices {identity,note,group}, POST /admin/enrolled-devices/{id}/{enable|disable},
// POST /admin/enrolled-devices/{id}/group {group} (M7: CP-authoritative device-group assignment — the
// union-model scope the agent-policy/agent-tuning resolution reads), DELETE /admin/enrolled-devices/{id}.
// app.js dispatches here for the GROUPS entry custom:"devices".
// ---------------------------------------------------------------------------

let _devicesState = { search: "", filter: "all", tab: "devices" };
let _devicesRoot = null;

// deviceMay says whether the signed-in administrator may make a change here. The session lists its permissions,
// the list the server checks, so a button the server always refuses is not shown. An operator inside a tenant
// acts under that tenant's delegation, which the list does not carry, and a caller without a session (an API
// token) is decided by the server: both keep the buttons.
function deviceMay(permission) {
  const s = typeof idpSession === "undefined" ? null : idpSession;
  if (!s || !Array.isArray(s.permissions)) return true;
  if (s.permissions.includes("*") || s.permissions.includes(permission)) return true;
  return Array.isArray(s.roles) && s.roles.includes("super_admin") && deviceTenantSelection() !== "";
}

// A refusal is an answer: the server looked at the request and changed nothing. Any 4xx but a timeout is one; a
// 5xx or no answer at all may have been applied and keeps its own "could not be confirmed" message.
function deviceRefused(r) { return !!r && r.status >= 400 && r.status < 500 && r.status !== 408; }

// deviceRefusalReason is the refusal in the reader's words. The server writes its reasons in English and names
// internal permissions, so its sentence is kept for the English screen; the Japanese one says what kind it was.
// afterFailed: the sentence follows "…できませんでした。", which already says the server refused, so a refusal
// with no reason of its own adds nothing on the Japanese screen.
function deviceRefusalReason(r, afterFailed) {
  const said = r && r.body && (r.body.error || r.body.message);
  const status = r && r.status;
  return bl({
    en: (typeof said === "string" && said.trim()) || ("HTTP " + status),
    ja: status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
      : status === 403 ? "この操作をする権限がありません。"
      : status === 404 ? "対象が見つかりませんでした。"
      : status === 409 ? "いまの状態と合わないため、サーバーが受け付けませんでした。"
      : status === 429 ? "要求が多すぎるため、サーバーが受け付けませんでした。"
      : afterFailed ? "" : "サーバーが受け付けませんでした。",
  });
}

// deviceConnectionLost: the fetch threw because the connection failed. The request may have reached the server.
function deviceConnectionLost(e) {
  return !!e && e.name === "TypeError" && ["Failed to fetch", "Load failed", "NetworkError when attempting to fetch resource."].includes(e.message);
}

// deviceUnknownOutcome is all a change says when there was no refusal to report: a server error or no answer may
// have been applied, so the screen does not say it failed.
function deviceUnknownOutcome(r) {
  const said = r && r.body && (r.body.error || r.body.message);
  const detail = (typeof said === "string" && said.trim()) || (r && r.status ? "HTTP " + r.status : "no answer from the server");
  return bl({ en: "Whether this took effect could not be confirmed (" + detail + "). Reload and check the current state before trying again.",
    ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
}

// deviceFailedChange is what a change the server did not make says. failed is the act that was not done
// ("Could not save group: " / "グループを保存できませんでした。"). A refusal changed nothing: the act, then the reason
// (reason when the screen words it itself), or the act alone when there is no reason to give. A server error or a
// lost answer may have been applied: only that is said, never that the act failed.
function deviceFailedChange(failed, r, reason) {
  if (!deviceRefused(r)) return deviceUnknownOutcome(r);
  return failed ? failed + (reason || deviceRefusalReason(r, true)) : (reason || deviceRefusalReason(r));
}

// deviceFailedThrow is deviceFailedChange for a change whose fetch threw: a lost connection is a lost answer; any
// other error is this screen's own and keeps its words.
function deviceFailedThrow(failed, e) {
  return deviceConnectionLost(e) ? deviceUnknownOutcome(null) : failed + deviceReadFailure(e);
}

// deviceWriteFailure is what a failed change says: the reason when it was refused, otherwise that it may have
// been applied. Never the server's English or a bare status on the Japanese screen.
function deviceWriteFailure(r) {
  if (deviceRefused(r)) return deviceRefusalReason(r);
  const said = r && r.body && (r.body.error || r.body.message);
  return bl({ en: (typeof said === "string" && said.trim()) || ("HTTP " + (r && r.status)),
    ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
}

// deviceReadRefusal is a read that got a status instead of a list: no permission, or a server that could not
// answer now.
function deviceReadRefusal(status) {
  return status === 401
    ? bl({ en: "Your sign-in has expired. Sign in again. (HTTP 401)", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" })
    : status === 403
    ? bl({ en: "You do not have permission to see this. (HTTP 403)", ja: "この一覧を見る権限がありません。" })
    : bl({ en: "The server could not answer. (HTTP " + status + ")", ja: "サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。" });
}

// renderDevicesView — the view entry (app.js custom:"devices"). Renders the page-level tab bar
// [Devices | Device groups] and dispatches to the selected tab's body. Device groups are a TAB of this page
// (not a separate left-nav item), per docs/admin_console_device_group_registry_and_tab_select_design.ja.md.
function renderDevicesView(content) {
  _devicesRoot = content;
  content.innerHTML = "";
  const tab = _devicesState.tab || "devices";
  const mkTab = (key, label) => el("button", {
    class: "ui-btn ui-btn-sm" + (tab === key ? " ui-btn-primary" : ""),
    text: label,
    onClick: () => { if (_devicesState.tab !== key) { _devicesState.tab = key; renderDevicesView(content); } },
  });
  content.appendChild(el("div", { class: "ui-tabbar", style: "display:flex;gap:8px;margin-bottom:16px" }, [
    mkTab("devices", bl({ en: "Devices", ja: "端末" })),
    mkTab("groups", bl({ en: "Device groups", ja: "端末グループ" })),
  ]));
  const body = el("div", {});
  content.appendChild(body);
  if (tab === "groups") renderGroupsTab(body);
  else renderDevicesTab(body);
}

// devicesOpenInState narrows the list to the devices in one state — the key of one of the counts above the table —
// and to nothing else. The Overview's device states open Devices this way.
function devicesOpenInState(key) {
  _devicesState.tab = "devices"; _devicesState.fleet = key || "all"; _devicesState.filter = "all"; _devicesState.search = "";
}

// The states a device can report besides steering, failing open and not reporting, each counted and offered above
// the table when a device is in it, as the Overview counts them (deviceStateOf's st.state).
const DEVICE_REPORTED_STATES = [
  { key: "dark", dot: "danger", label: { en: "blocked (dark)", ja: "遮断中" } },
  { key: "captive", dot: "warn", label: { en: "captive onboarding", ja: "キャプティブポータル対応中" } },
  { key: "stopped", dot: "off", label: { en: "stopped", ja: "停止中" } },
  { key: "error", dot: "off", label: { en: "agent error", ja: "エージェントのエラー" } },
  { key: "unknown", dot: "off", label: { en: "unknown", ja: "不明" } },
];

// deviceShowAll clears every narrowing the reader can see: the count chosen above the table, the status and the
// search. The search used to stay, so "Show all" still hid the devices it did not match.
function deviceShowAll(host) {
  _devicesState.fleet = "all"; _devicesState.filter = "all"; _devicesState.search = "";
  if (host.__deviceSearch) host.__deviceSearch.value = "";
  if (host.__deviceFilter) host.__deviceFilter.set("all");
  return renderList(host);
}

function renderDevicesTab(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Devices", ja: "端末" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Devices registered with DSSE Edge. Admission requires enabled enrollment and no connection block. Steering shows reported activity. Block status reflects the latest read; it does not confirm that every region has applied a change.",
        ja: "DSSE Edge に登録した端末です。接続できるのは、登録が有効で、接続をブロックされていない端末です。ステアリングの状態は、端末からの報告を表示しています。ブロックの状態は最後に読み込んだ時点のもので、すべてのリージョンに反映されたことを示すものではありません。",
      }) }),
    ]),
    deviceMay("admin.enrollment.write")
      ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add device", ja: "+ 端末を追加" }), onClick: () => openEnrollForm(content) })
      : null,
  ].filter(Boolean)));

  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search devices…", ja: "端末を検索…" }) });
  search.value = _devicesState.search;
  search.addEventListener("input", () => { _devicesState.search = search.value; renderList(listHost); });
  const filter = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: _devicesState.filter, options: [
    { value: "all", label: bl({ en: "All", ja: "すべて" }) },
    { value: "enabled", label: bl({ en: "Allowed", ja: "許可" }) },
    { value: "disabled", label: bl({ en: "Blocked", ja: "ブロック" }) },
  ] });
  filter.el.style.marginBottom = "0";
  filter.el.querySelector("select").addEventListener("change", () => { _devicesState.filter = filter.get(); renderList(listHost); });

  content.appendChild(el("div", { class: "ui-toolbar" }, [
    search,
    filter.el,
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderList(listHost) }),
  ]));

  const messages = el("div", {});
  content.appendChild(messages);
  const listHost = el("div", {});
  listHost.__deviceAdmissionMessages = messages;
  listHost.__deviceSearch = search;
  listHost.__deviceFilter = filter;
  content.appendChild(listHost);
  renderList(listHost);
}

// ---- device state model (redesign: one primary pill + severity + quiet signals) --------------------------
// docs/2026-07-25_trip_wrapup_and_aws_shutdown.ja.md + the "Devices — redesign proposal" mockup. deviceStateOf
// folds the enrolled-device record (d), the reverse-telemetry observed entry (obs), and the runtime posture (rt)
// into one runtime STATE: a single primary steering pill + a quiet config subline, a severity for the row stripe,
// and a signal list where only ANOMALIES get colour (a healthy device shows just "✓ managed"). No backend change
// — every field already comes from the existing /admin/steer-exclusions/observed + /admin/device-runtime calls.
// The device's certificate as one table cell: how long it has left, and when it renews itself. The expiry is
// the fact with a deadline; the renewal date is what says the deadline will never arrive. A device with no
// observed certificate says so — "not observed" is a state, not an empty cell that reads as fine. The facts are
// the deployment's, read from the control plane: every Edge reports what devices present to it.
//
// Counted from now, not from when the certificate was last presented: the server's days_left and renews_in_days
// are measured at that moment, so a device last seen a month ago read a month too many days left.
function deviceCertCell(cert, now = Date.now()) {
  if (!cert) {
    return el("span", { class: "dev-risk-ok", text: bl({ en: "not observed", ja: "未確認" }),
      title: bl({ en: "No DSSE Edge of this deployment has reported this device presenting a certificate yet.",
                  ja: "この端末が提示した証明書の報告は、まだどの DSSE Edge からも届いていません。" }) });
  }
  const day = 24 * 60 * 60 * 1000;
  const ends = Date.parse(cert.not_after || "");
  const renewsAt = Date.parse(cert.renews_at || "");
  const expired = isNaN(ends) ? cert.expired === true : now >= ends;
  const days = isNaN(ends) ? cert.days_left : Math.floor((ends - now) / day);
  const renewsIn = isNaN(renewsAt) ? cert.renews_in_days : Math.floor((renewsAt - now) / day);
  const tone = expired ? "danger" : (days != null && days <= 30 ? "warn" : "ok");
  const badge = uiBadge(expired ? bl({ en: "EXPIRED", ja: "期限切れ" })
    : bl({ en: days + "d left", ja: "残り" + days + "日" }), tone === "danger" ? "off" : tone);
  const renews = expired || renewsIn == null ? ""
    : renewsIn > 0 ? bl({ en: "renews in " + renewsIn + "d", ja: renewsIn + "日後に更新" })
    : bl({ en: "renewal due", ja: "更新の時期です" });
  return el("div", {
    title: (cert.issuer_common_name ? bl({ en: "Issued by ", ja: "発行元：" }) + cert.issuer_common_name : "") +
           (cert.not_after ? "\n" + bl({ en: "Expires ", ja: "有効期限：" }) + fmtTime(cert.not_after) : "") +
           (cert.last_seen_at ? "\n" + bl({ en: "Last presented ", ja: "最後に提示した日時：" }) + fmtTime(cert.last_seen_at) : ""),
  }, [badge, renews ? el("div", { class: "dev-sub", text: renews }) : null].filter(Boolean));
}

function fmtAgo(ts) {
  const m = Math.max(0, Math.floor((Date.now() - ts) / 60000));
  if (m < 60) return m + bl({ en: "m ago", ja: "分前" });
  return Math.floor(m / 60) + bl({ en: "h ago", ja: "時間前" });
}
// shortApp is the chip text for one excluded app; the full identifier stays in the chip's title.
// ★ EVERY WINDOWS APP READ "exe" (2026-12-14, the help walk). Splitting on "." was written for macOS signing
// identifiers (com.vendor.App → App), and on Windows it kept only the extension of "signed:tailscaled.exe".
// The kind prefix (signed:, publisher:, …) and any folder are dropped; a Windows file name keeps its name.
function shortApp(a) {
  a = String(a || "").trim();
  const value = a.replace(/^[a-z_]+:/i, "");
  const base = value.split(/[\/\\]/).pop() || value;
  if (/\.(exe|com|bat|cmd|ps1|msi|dll)$/i.test(base)) return base;
  const parts = base.split(".");
  return parts[parts.length - 1] || base || a;
}
// devicesNoteParts splits a device's note into the administrator's memo and the record an enrolment wrote. The
// record is read by enrolmentNoteText (grants.js); a sentence it does not recognise is the memo. A token issuer
// recorded only by an account id names nobody a reader can recognise, so that record says no more than how the
// device enrolled.
function devicesNoteParts(raw) {
  const note = typeof raw === "string" ? raw.trim() : "";
  if (!note) return { memo: "", record: "" };
  if (/^enrolled with a token issued by adm_[0-9a-f]+$/.test(note)) {
    return { memo: "", record: bl({ en: "Enrolled with an enrolment token", ja: "登録トークンで登録" }) };
  }
  const record = typeof enrolmentNoteText === "function" ? enrolmentNoteText(note) : note;
  return record !== note ? { memo: "", record } : { memo: note, record: "" };
}
function riskLabel(sev) { return sev === "critical" ? bl({ en: "Critical", ja: "重大" }) : sev === "high" ? bl({ en: "High", ja: "高" }) : sev === "medium" ? bl({ en: "Medium", ja: "中" }) : bl({ en: "Normal", ja: "通常" }); }
function riskTone(sev) { return (sev === "high" || sev === "critical") ? "danger" : (sev === "medium" ? "warn" : "off"); }
async function deviceRiskMarks(tenant) {
  const r = await apiFetch("GET", "/admin/risk-signals?expected_tenant_id=" + encodeURIComponent(tenant), undefined, "control");
  if (r && !r.ok && r.status === 403) return null;
  if (!r || !r.ok) throw new Error("HTTP " + (r && r.status || "unknown"));
  return deviceRiskSnapshot(r.body, tenant);
}
function deviceEffectiveRiskWithoutOverlay(value) {
  return ["none", "medium", "high", "critical"].includes(value) ? value : "unknown";
}
// deviceRiskFromGroup says whether a device's effective risk is its group's floor: the group's risk is above the
// device's own, and the effective risk is the group's (0.5.2, decision C11). Without the device's own risk (its read
// was refused or failed) where the value came from is not known, so it is not claimed.
function deviceRiskFromGroup(sev, grpSev, effSev, riskReadable) {
  return !!riskReadable && riskRank(grpSev) > 0 && riskRank(effSev) === riskRank(grpSev) && riskRank(sev || "none") < riskRank(grpSev);
}
// deviceRiskCell is the Risk column: the effective risk, marked when it comes from the device's group.
function deviceRiskCell(effSev, fromGroup, group) {
  if (effSev === "unknown") return uiBadge(bl({ en: "Unknown", ja: "不明" }), "off");
  if (!effSev || effSev === "none") return el("span", { class: "dev-risk-ok", text: bl({ en: "Normal", ja: "通常" }) });
  if (!fromGroup) return uiBadge(riskLabel(effSev), riskTone(effSev));
  const badge = uiBadge(riskLabel(effSev) + bl({ en: " (group floor)", ja: "（グループの下限）" }), riskTone(effSev));
  const name = String(group || "").trim();
  badge.title = bl({ en: "Devices in " + name + " are treated at least at this risk.", ja: "「" + name + "」の端末は、少なくともこのリスクとして扱われます。" });
  return badge;
}

// applyUpdateState folds what a device did with the release it was offered into the row it already has.
//
// ★ CHIPS ONLY WHEN THERE IS SOMETHING TO SAY. A device that took the release looks exactly as it does today;
// the ones worth walking over to are the ones that gained a chip. A screen that marks every row marks none.
//
// ★ AND "NEVER REPORTED" IS ITS OWN STATE, not "up to date". The inventory carries an agent_version from the
// heartbeat, so a device that has never completed an update still LOOKS current — on a fleet where the
// reporting lane is broken, every machine would read as fine.
function applyUpdateState(st, u, somethingIsOffered = true) {
  st.update = u || null;
  if (!u) return;
  if (u.state === "refused") {
    st.updateChip = "refused";
    st.signals.push({
      text: bl({ en: "refusing the update", ja: "更新を拒否中" }), tone: "danger",
      // The device's own sentence, unedited. It wrote it knowing why; a summary here would replace what
      // happened with what this file guessed it meant.
      title: u.reason || "",
    });
    if (u.rejected_manifest_sha256) {
      st.signals.push({
        text: bl({ en: "unverified release document", ja: "検証できないリリース情報" }), tone: "danger",
        title: bl({ en: "digest of the document this device refused: ", ja: "この端末が拒否したリリース情報のハッシュ値：" }) + u.rejected_manifest_sha256,
      });
    }
  } else if (u.state === "failed") {
    st.updateChip = "failed";
    st.signals.push({ text: bl({ en: "update failed", ja: "更新の失敗" }), tone: "danger", title: u.reason || "" });
  } else if (u.state === "pending") {
    st.updateChip = "pending";
    st.signals.push({
      text: bl({ en: "update pending", ja: "更新待ち" }), tone: "warn",
      title: (u.reported_version || "?") + " → " + (u.target_version || "?"),
    });
  } else if (u.state === "no_release") {
    // Not a hazard on the device — a gap in what the fleet publishes, or in what it knows about the device.
    st.updateChip = "no_release";
    // The server's two reasons, said in the reader's words; anything else stays as it was written.
    const reason = String(u.reason || "");
    const published = reason.match(/^no release is published for (.+)$/);
    const os = published && ({ windows: "Windows", macos: "macOS", darwin: "macOS", linux: "Linux" }[published[1].trim().toLowerCase()] || published[1].trim());
    const title = published ? bl({ en: reason, ja: os + " 向けのバージョンは公開されていません。" })
      : /does not know this device's platform/.test(reason)
        ? bl({ en: reason, ja: "この端末の OS が分からないため、どのバージョンを配布するか決められません。" })
        : reason;
    st.signals.push({ text: bl({ en: "no release for this device", ja: "配布できるバージョンなし" }), tone: "", title });
  } else if (u.state === "never_reported" && somethingIsOffered) {
    // Quiet, and counted: this is not a hazard on one device, it is a hole in what the fleet number covers.
    //
    // Only while this deployment offers a release. With nothing published there is no outcome a device could
    // have reported, and a deployment that does not distribute agents through this lane showed "no update
    // report" against every device for as long as it ran.
    st.updateChip = "never_reported";
  }
  // `unknown` deliberately sets NOTHING. It is what the endpoint says when it could not read the outcome
  // store, and the whole point is that this device's update state is not being asserted — so it must not
  // acquire a chip, and must not be counted under "never reported", which is a claim about the DEVICE.
}

// Inventory and transport admission are independent gates. Keep the stored
// inventory flag intact, and derive the display from both verified read results.
function deviceIsBlocked(d) { return d.transport_known !== false && (!d.enabled || d.transport_revoked === true); }
function deviceTenantSelection() { return typeof operateTenant === "string" ? operateTenant : ""; }
function deviceContextPath(path, tenant) {
  return tenant ? path + "?expected_tenant_id=" + encodeURIComponent(tenant) : path;
}
function deviceInventoryRows(inventory, selection) {
  const validID = value => typeof value === "string" && value.trim() !== "";
  if (!inventory || inventory.schema_version !== "admin_enrolled_inventory.v1" ||
      !validID(inventory.tenant_id) || (selection && inventory.tenant_id !== selection) ||
      !Array.isArray(inventory.devices) ||
      (inventory.unassigned !== undefined && (!Number.isInteger(inventory.unassigned) || inventory.unassigned < 0)) ||
      inventory.devices.some(d => !d || !validID(d.identity) || typeof d.enabled !== "boolean") ||
      new Set(inventory.devices.map(d => d.identity.trim().toLowerCase())).size !== inventory.devices.length) {
    throw new Error(bl({en: "The device inventory response could not be verified.", ja: "端末の一覧を読み込めませんでした。"}));
  }
  return inventory.devices.map(d => ({...d, admissionContext: {tenant: inventory.tenant_id, selection}}));
}
function deviceAdmissionRows(inventory, transport, selection) {
  const rows = deviceInventoryRows(inventory, selection);
  const validID = value => typeof value === "string" && value.trim() !== "";
  if (!transport || transport.schema_version !== "admin_transport_admission.v1" ||
      transport.tenant_id !== inventory.tenant_id || !Array.isArray(transport.revoked_identities) ||
      !Number.isInteger(transport.withheld_unattributable) || transport.withheld_unattributable < 0 ||
      transport.revoked_identities.some(id => !validID(id) || id !== id.trim().toLowerCase()) ||
      new Set(transport.revoked_identities).size !== transport.revoked_identities.length) {
    throw new Error(bl({en: "The connection block status could not be verified. Reload before changing devices.",
      ja: "接続のブロック状態を読み込めませんでした。端末を変更する前に再読み込みしてください。"}));
  }
  const revoked = new Set(transport.revoked_identities);
  return rows.map(d => ({...d, transport_known: true,
    transport_revoked: revoked.has(d.identity.trim().toLowerCase())}));
}

// A Windows agent installed to fail open treats a refusal as an outage and goes to its own network; a Mac
// set the same way closes once it sees the block. A device whose system is not reported is warned about too.
function deviceBlockedButFailsOpen(obs, rt) {
  return !!(obs && obs.fail_open_configured === true) && !/mac|darwin/i.test(String((rt && rt.os) || ""));
}

function deviceStateOf(d, obs, rt, effSev, runtimeFleetWide = true) {
  // st.state names the one bucket a device is counted in, here and on the Overview: blocked, steering, failopen,
  // stopped, dark, captive, error, unknown, not_reporting or not_reporting_failopen.
  const st = { state: "", severity: "", signals: [], steering: false, failOpen: false, offline: false, offlineFailOpen: false, excluded: 0, sub: "" };
  const p = (rt && rt.posture) || {};
  if (deviceIsBlocked(d)) {
    st.state = "blocked";
    st.severity = "danger"; st.pill = { text: bl({ en: "Blocked", ja: "ブロック" }), tone: "danger" };
    // ★ A BLOCKED DEVICE THAT WAS INSTALLED TO FAIL OPEN IS NOT CUT OFF (2026-12-11, found writing the Devices
    // help). Such a device cannot tell a refusal from an outage, so once blocked it goes to its own network,
    // straight to the internet. "Blocked" alone read as "stopped"; its last report says which it is.
    st.sub = deviceBlockedButFailsOpen(obs, rt)
      ? bl({ en: "connection blocked · installed to fail open: its traffic may be going straight to the internet",
             ja: "接続をブロック中（素通しにする設定のため、通信が DSSE Edge を通らずに直接インターネットへ出ている可能性があります）" })
      : bl({ en: "connection blocked", ja: "接続をブロック中" });
  } else if (!obs) {
    if (rt && rt.steer_active === true) {
      // steering per device-runtime, but no reverse-telemetry entry yet (e.g. an agent that reports runtime but
      // not the observed steer-state). Still steering — just without the exclusion/posture detail.
      st.state = "steering"; st.steering = true; st.pill = { text: bl({ en: "Steering", ja: "ステアリング中" }), tone: "ok" };
      // ★ WHERE it is steering, when that is somewhere other than the node we asked (2026-08-14). A device that
      // failed over used to read as not steering at all; naming the Edge turns "missing" into "over there",
      // which is the difference between an incident and a fact.
      st.sub = (rt.edge && String(rt.edge).trim())
        ? bl({ en: "via " + rt.edge, ja: rt.edge + " 経由" })
        : bl({ en: "state not reported", ja: "詳細の報告なし" });
    } else if (!runtimeFleetWide) {
      st.state = "unknown"; st.severity = "warn"; st.pill = { text: bl({ en: "Status unknown", ja: "不明" }), tone: "warn" };
      st.sub = bl({ en: "fleet runtime is unavailable", ja: "全端末の稼働状況を読み込めませんでした" });
    } else {
      st.state = "not_reporting"; st.offline = true; st.severity = "off"; st.pill = { text: bl({ en: "No report", ja: "報告なし" }), tone: "off" };
      st.sub = bl({ en: "not steering yet", ja: "ステアリング前" });
    }
  } else {
    const prot = (obs.posture || "").toLowerCase();
    const ts = obs.reported_at ? Date.parse(obs.reported_at) : NaN;
    const stale = !isNaN(ts) && (Date.now() - ts) > 5 * 60 * 1000;
    const foLabel = obs.fail_open_configured ? bl({ en: "fail-open", ja: "DSSE Edge に届かないときは素通し" }) : bl({ en: "fail-close", ja: "DSSE Edge に届かないときは遮断" });
    // region_failover_enabled means multi-region is WIRED — NOT that the device is currently failing over. The
    // report does not carry the device's HOME region, so a name comparison cannot tell "failed over" from "on
    // home" — and the macOS NE reports the synthetic seed "bootstrap" until its first signed region list, which
    // a hard-coded home ("region-a") misread as a live failover. Show the active region as fact, verdict-free.
    const region = !obs.region_failover_enabled
      ? bl({ en: "single edge", ja: "リージョン切り替えなし" })
      : bl({ en: "multi-region", ja: "複数リージョン" }) + (obs.active_region ? " · " + obs.active_region : "");
    if (stale) {
      // "Not reporting" (state unknown), NOT "Offline" (shut down): the edge only knows the device stopped
      // reporting — it can't tell a powered-off device from one that failed open and can no longer reach the edge
      // to report it. The "last report" age is the honest signal.
      st.offline = true;
      if (obs.fail_open_configured === true) {
        // Its last report said it passes traffic when it cannot reach the DSSE Edge, so it may be unprotected
        // now: shown apart from the other silent devices, in the warning colour.
        st.state = "not_reporting_failopen"; st.offlineFailOpen = true; st.severity = "warn";
        st.pill = { text: bl({ en: "Not reporting (set to pass traffic)", ja: "報告なし（素通しの設定）" }), tone: "warn" };
      } else {
        st.state = "not_reporting"; st.severity = "off"; st.pill = { text: bl({ en: "Not reporting", ja: "報告なし" }), tone: "off" };
      }
      st.sub = bl({ en: "last report ", ja: "最終報告：" }) + fmtAgo(ts);
    } else if (prot === "disarmed") {
      st.state = "failopen"; st.failOpen = true; st.severity = "danger"; st.pill = { text: bl({ en: "Fail-open engaged", ja: "素通し中" }), tone: "danger" };
      st.sub = bl({ en: "unmediated native egress", ja: "DSSE Edge を通さず直接インターネットへ" });
      st.signals.push({ text: bl({ en: "edge outage", ja: "DSSE Edge の障害" }), tone: "danger" });
    } else if (prot === "dark") {
      st.state = "dark"; st.severity = "danger"; st.pill = { text: bl({ en: "Blocked (dark)", ja: "遮断中" }), tone: "danger" }; st.sub = foLabel;
    } else if (prot === "stopped") {
      st.state = "stopped"; st.severity = "off"; st.pill = { text: bl({ en: "Stopped", ja: "停止中" }), tone: "off" }; st.sub = foLabel;
    } else if (prot === "captive_onboarding") {
      st.state = "captive"; st.severity = "warn"; st.pill = { text: bl({ en: "Captive onboarding", ja: "キャプティブポータル対応中" }), tone: "warn" }; st.sub = foLabel;
    } else if (prot === "steering") {
      st.state = "steering"; st.steering = true; st.pill = { text: bl({ en: "Steering", ja: "ステアリング中" }), tone: "ok" }; st.sub = foLabel + " · " + region;
    } else if (!prot && rt && rt.steer_active === true) {
      // The agent's device-runtime reports it is actively steering, but its reverse-telemetry hasn't populated the
      // newer steer-state posture field — the macOS NE doesn't yet report posture/fail-open/region the way the
      // Windows agent (Phase 1a) does. Trust steer_active: it IS steering; the config detail is just unreported.
      st.state = "steering"; st.steering = true; st.pill = { text: bl({ en: "Steering", ja: "ステアリング中" }), tone: "ok" };
      st.sub = (obs.fail_open_configured != null) ? (foLabel + " · " + region) : bl({ en: "state not reported", ja: "詳細の報告なし" });
    } else {
      // "error" is the one reported state left; the device's own word is not shown on the screen.
      st.state = prot === "error" ? "error" : "unknown";
      st.pill = { text: prot === "error" ? bl({ en: "Agent error", ja: "エージェントのエラー" }) : bl({ en: "Unknown", ja: "不明" }), tone: "off" }; st.sub = foLabel;
    }
    // Excluded apps are an operational fact, not a hazard — a fleet with zero exclusions is the exception — so
    // they must not colour the row or its severity. The admin/unmanaged accountability split stays on the Steer
    // Exclusions page, which exists for exactly that question.
    const excl = (obs.admin_app_signing_ids || []).concat(obs.unmanaged_app_signing_ids || []);
    st.excluded = excl.length;
    if (excl.length > 0) {
      // Count chip carries the FULL list as a tooltip; show the first few app names inline, then "+N more" so the
      // count and the visible chips never disagree (6 excluded must not read as only 3).
      const show = 3;
      st.signals.unshift({ text: excl.length + bl({ en: " excluded apps", ja: "件のアプリを除外" }), tone: "", title: excl.join(", ") });
      excl.slice(0, show).forEach((a) => st.signals.push({ text: shortApp(a), tone: "", title: a }));
      if (excl.length > show) st.signals.push({ text: "+" + (excl.length - show) + bl({ en: " more", ja: "件" }), tone: "", title: excl.slice(show).join(", ") });
    }
    if (p.firewall_enabled === false) { st.signals.push({ text: bl({ en: "firewall off", ja: "ファイアウォールがオフ" }), tone: "warn" }); if (st.severity === "") st.severity = "warn"; }
    if (p.disk_encryption_enabled === false) { st.signals.push({ text: bl({ en: "disk enc off", ja: "ディスク暗号化がオフ" }), tone: "warn" }); if (st.severity === "") st.severity = "warn"; }
    // ★ HOW OFTEN ITS macOS EXTENSION ENDED WITHOUT BEING TOLD TO STOP (2026-12-01), as the root guard on the
    // device counted it. The guard keeps the Mac closed meanwhile, so the traffic shows nothing; whatever made it
    // end once can make it end again. Always shown once there is one; a warning while the last is under a week old.
    const stops = Number(obs.extension_unexpected_stops || 0);
    if (stops > 0) {
      const lastStop = obs.extension_last_unexpected_stop_at ? Date.parse(obs.extension_last_unexpected_stop_at) : NaN;
      const recent = !isNaN(lastStop) && (Date.now() - lastStop) < 7 * 24 * 60 * 60 * 1000;
      st.signals.push({ text: bl({ en: "extension stopped ×" + stops, ja: "拡張機能が" + stops + "回停止" }), tone: recent ? "warn" : "",
        title: isNaN(lastStop) ? undefined : bl({ en: "stopped unexpectedly; last " + fmtAgo(lastStop), ja: "予期せず停止しました。最後は" + fmtAgo(lastStop) + "です。" }) });
      if (recent && st.severity === "") st.severity = "warn";
    }
  }
  // What the device REPORTS about itself, shown as fact rather than as a verdict.
  //
  // Only a FALSE reading used to appear (the two chips above), so "on" and "never measured" both rendered as
  // nothing at all — and an axis nobody measures is precisely what quietly failed this fleet: the Edge
  // required screen lock, no agent reads it, and every device sat noncompliant with no screen anywhere
  // saying why. Absence of a signal is information; it must not look like a clean bill of health.
  st.posture = postureFacts(p);
  if (d.transport_known === false) {
    st.signals.push({ text: bl({ en: "admission unknown", ja: "接続できるか不明" }), tone: "warn" });
    st.sub += (st.sub ? " · " : "") + bl({ en: "connection block status unavailable", ja: "接続のブロック状態を読み込めませんでした" });
    if (st.severity === "") st.severity = "warn";
  }
  if (effSev === "critical") st.severity = "danger";
  else if ((effSev === "high" || effSev === "medium") && st.severity !== "danger" && st.severity !== "off") st.severity = "warn";
  if (st.steering && st.signals.length === 0) st.signals.push({ text: bl({ en: "✓ managed", ja: "✓ 管理下" }), tone: "ok" });
  return st;
}

// overflowMenu — the row's "⋯": Block/Allow stays a first-class button; Group / Risk / Remove fold in here so the
// row isn't a wall of buttons. Risk levels below the device's group floor are disabled (they wouldn't take effect).
function overflowMenu(d, host, sev, grpSev, riskReadable = true, admissionReadable = true) {
  // Only what this administrator may change. With nothing to offer there is no "⋯".
  const mayEnrol = deviceMay("admin.enrollment.write");
  const mayRisk = riskReadable && deviceMay("admin.risk.write");
  if (!mayEnrol && !mayRisk) return null;
  const wrap = el("span", { class: "dev-ov" });
  const btn = el("button", { class: "ui-btn ui-btn-sm", text: "⋯", title: bl({ en: "More", ja: "その他" }) });
  btn.setAttribute("data-device-admission-control", "1");
  btn.setAttribute("data-device-risk-control", "1");
  btn.disabled = !admissionReadable || !!((host.__deviceAdmissionPending && host.__deviceAdmissionPending.has(d.identity)) ||
    (host.__deviceRiskPending && host.__deviceRiskPending.has(d.identity)));
  let menu = null;
  const onDoc = (e) => { if (!wrap.contains(e.target)) close(); };
  function close(e) {
    if (!menu || (e && e.type === "scroll" && menu.contains(e.target))) return;
    menu.remove(); menu = null;
    document.removeEventListener("click", onDoc, true);
    window.removeEventListener("scroll", close, true);
    window.removeEventListener("resize", close);
  }
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (menu) { close(); return; }
    const floorRank = riskRank(grpSev);
    const items = mayEnrol ? [
      el("button", { class: "dev-ov-item", text: bl({ en: "Assign group…", ja: "グループを割り当てる…" }), onClick: () => { close(); openAssignGroupForm(d, host); } }),
    ] : [];
    if (mayRisk && mayEnrol) items.push(el("div", { class: "dev-ov-sep" }));
    (mayRisk ? [["none", "Normal", "通常"], ["medium", "Medium", "中"], ["high", "High", "高"], ["critical", "Critical", "重大"]] : []).forEach(([val, en, ja]) => {
      const below = riskRank(val) < floorRank;
      const cur = (sev || "none") === val;
      items.push(el("button", {
        class: "dev-ov-item", disabled: below || undefined,
        text: (cur ? "✓ " : "") + bl({ en: "Risk: " + en, ja: "リスク：" + ja }) + (below ? bl({ en: " (below floor)", ja: "（グループの下限より低い）" }) : ""),
        onClick: () => { if (below) return; close(); setDeviceRisk(d, val, host); },
      }));
    });
    if (mayEnrol) {
      items.push(el("div", { class: "dev-ov-sep" }));
      // ★★★ THE RE-IMAGED MACHINE HAD NO DOOR EITHER (2026-08-29). Enrolment is once per device: the Edge
      // refuses a second one with "this identity is already enrolled — a renewal proves possession of the one
      // being replaced". A machine that was wiped, or whose agent was reinstalled, no longer holds the key that
      // would prove possession, so it can neither enrol nor renew. It is listed here, looking healthy, and
      // cannot come back. The grant that fixes it existed on the server with no caller anywhere in this Console.
      items.push(el("button", {
        class: "dev-ov-item",
        text: bl({ en: "Allow re-enrolment", ja: "再登録を許可" }),
        onClick: () => { close(); offerReEnrolment(d.identity, null, () => renderDevicesView(_devicesRoot)); },
      }));
      items.push(el("button", { class: "dev-ov-item dev-ov-danger", text: bl({ en: "Remove device", ja: "端末を削除" }), onClick: () => { close(); removeDevice(d, host); } }));
    }
    menu = el("div", { class: "dev-ov-menu" }, items);
    wrap.appendChild(menu);
    // Placed against the window: the table scrolls sideways in its own frame, which cuts anything that leaves it.
    // Below the button, or above it where there is more room; scrolling or resizing closes it.
    const at = btn.getBoundingClientRect(), below = window.innerHeight - at.bottom;
    const up = menu.offsetHeight + 8 > below && at.top > below;
    menu.style.right = Math.max(4, document.documentElement.clientWidth - at.right) + "px";
    menu.style[up ? "bottom" : "top"] = (up ? window.innerHeight - at.top + 4 : at.bottom + 4) + "px";
    menu.style.maxHeight = Math.max(120, (up ? at.top : below) - 12) + "px";
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    setTimeout(() => document.addEventListener("click", onDoc, true), 0);
  });
  wrap.appendChild(btn);
  return wrap;
}

function deviceRiskSnapshot(body, tenant) {
  const map = body && body.high_risk;
  if (!body || body.entity_type !== "device" || body.tenant_id !== tenant || !tenant ||
      !map || typeof map !== "object" || Array.isArray(map) ||
      !Number.isSafeInteger(body.withheld_unattributable) || body.withheld_unattributable < 0 ||
      Object.entries(map).some(([id, severity]) => !id || id !== id.trim() || !["medium", "high", "critical"].includes(severity))) {
    throw new Error("Invalid device risk response");
  }
  return map;
}

// Fetch rejects with a TypeError on a lost connection. Keep other errors intact,
// including validation failures and programming errors, so they remain diagnosable.
function deviceReadFailure(e) {
  if (e && e.name === "TypeError" && ["Failed to fetch", "Load failed", "NetworkError when attempting to fetch resource."].includes(e.message)) {
    return bl({en: "Cannot reach the management server. Check your connection, then retry.",
      ja: "サーバーに接続できませんでした。ネットワークを確かめてから、もう一度試してください。"});
  }
  // A plain Error carries a sentence this file wrote: shown without "Error: " in front. Any other kind is a
  // fault in the program and keeps its name.
  return e && e.name === "Error" && typeof e.message === "string" && e.message ? e.message : String(e);
}

async function renderList(host) {
  uiState(host, "loading");
  const selection = deviceTenantSelection(), renderCurrent = freshRender(host);
  const current = () => renderCurrent() && host.isConnected !== false && selection === deviceTenantSelection();
  let devices, tenant, inventoryBody;
  // ★ unassigned IS PART OF THE ANSWER (2026-08-12, seventeenth review). The endpoint withholds devices that
  // belong to no tenant — they are nobody's to see or act on — and reports how many. Reading only `devices`
  // threw that number away, so the guarantee that made withholding safe ("nothing vanishes, it becomes a
  // count") stopped at the API and never reached anyone. On a fleet where every device is unassigned the
  // screen said "No devices yet", which is the fleet vanishing, in the exact words that invite an operator to
  // enrol them a second time.
  let unassigned = 0, withheldBlocks = 0;
  try {
    const r = await apiFetch("GET", deviceContextPath("/admin/enrolled-devices", selection), undefined, "control");
    if (!current()) return;
    if (!r.ok) throw new Error(deviceReadRefusal(r.status));
    tenant = r.body && r.body.tenant_id;
    if (typeof tenant !== "string" || !tenant.trim() || (selection && selection !== tenant)) {
      throw new Error(bl({en: "The device organization could not be verified. Reload before continuing.",
        ja: "端末の一覧がどのテナントのものか、確かめられませんでした。再読み込みしてください。"}));
    }
    inventoryBody = r.body;
    devices = deviceInventoryRows(inventoryBody, selection);
    unassigned = r.body.unassigned === undefined ? 0 : r.body.unassigned;
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", deviceReadFailure(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderList(host) });
    return;
  }
  let admissionReadable = true;
  try {
    const transport = await apiFetch("GET", deviceContextPath("/admin/transport-admission", tenant), undefined, "control");
    if (!current()) return;
    if (!transport.ok) throw new Error("HTTP " + transport.status);
    devices = deviceAdmissionRows(inventoryBody, transport.body, selection);
    withheldBlocks = transport.body.withheld_unattributable;
  } catch (e) {
    if (!current()) return;
    admissionReadable = false;
    devices = devices.map(d => ({...d, transport_known: false}));
  }
  // Runtime facts the endpoint agent reports over the steer transport (OS, logged-in user, steer state, posture),
  // keyed by device identity. Best-effort — the list still renders if it is unavailable.
  // ★★ THE FLEET SPANS EDGES, SO THIS ASKS THE CONTROL PLANE (2026-08-14, from an operator whose Mac was
  // steering through region-b and read here as not steering at all, with no user). The Console's front door
  // proxies ONE Edge; a device that fails over — which is designed behaviour — disappears from it. The control
  // plane holds every Edge's shipped device-state history and answers for the whole fleet.
  //
  // The Edge is the fallback, not the preference: a deployment with no control plane still has one node's
  // truthful view of its own devices, and that is better than an empty page.
  let runtime = {}, runtimeFleetWide = false;
  try {
    const rr = await apiFetch("GET", "/admin/device-runtime", undefined, "control");
    if (rr.ok && rr.body && rr.body.schema_version === "admin_device_runtime.v1" &&
        rr.body.devices && typeof rr.body.devices === "object" && !Array.isArray(rr.body.devices)) {
      runtime = rr.body.devices;
      runtimeFleetWide = rr.body.fleet_wide === true;
    }
  } catch (e) { /* fall through to the local Edge */ }
  if (!runtimeFleetWide) {
    try {
      const rr = await apiFetch("GET", "/admin/device-runtime");
      if (rr.ok && rr.body && rr.body.devices && typeof rr.body.devices === "object" &&
          !Array.isArray(rr.body.devices)) runtime = {...rr.body.devices, ...runtime};
    } catch (e) { /* best-effort */ }
  }
  // What each device did with the release it was offered. Best-effort like every other overlay here: a fleet
  // that cannot be asked about updates is still a fleet whose steering state is worth seeing.
  //
  // ★ THIS LANE HAS BEEN INVISIBLE. Updates, rollbacks, refusals and the halt have all worked and been
  // reachable by curl and nothing else — so a release going out, or a device refusing one, showed up on no
  // screen an operator looks at.
  let updates = {}, updateOffering = {}, updateCoverage = null, updateFrozen = null, updateDegraded = "";
  try {
    const ru = await apiFetch("GET", "/admin/agent/device-updates");
    if (ru.ok && ru.body) {
      (ru.body.devices || []).forEach((u) => { updates[u.device_id] = u; });
      updateOffering = ru.body.offering || {};
      // ★ AN EMPTY COVERAGE IS NOT A COVERAGE OF ZERO. The endpoint withholds the numbers when it could not
      // read the telemetry, so "0/12 reported" is a sentence this screen must never assemble out of nothing —
      // it is the exact reading an operator would act on, and it would be describing a database, not a fleet.
      updateDegraded = ru.body.degraded || "";
      // ★ AND THE ROWS ARE NOT CONSUMED WHEN THE ANSWER IS DEGRADED (2026-08-12, fifteenth review).
      // Withholding the coverage was not enough on its own: the counts, the filter chips and the per-device
      // badges are all computed from the ROWS, so a telemetry outage still rendered as a fleet that had gone
      // quiet, one layer below the fix. The endpoint now says `unknown` rather than `never_reported`, and
      // this drops the overlay entirely so nothing here has to remember that.
      if (updateDegraded) { updates = {}; }
      updateCoverage = (ru.body.coverage && Object.keys(ru.body.coverage).length) ? ru.body.coverage : null;
      if (ru.body.frozen) updateFrozen = ru.body.frozen_reason || bl({ en: "rollout halted", ja: "配布を停止中" });
    }
  } catch (e) { /* best-effort */ }
  // The overlay is needed to edit risk. A refusal or outage cannot erase the
  // enrolled inventory; keep the server-resolved effective risk where present,
  // mark missing values Unknown, and disable risk edits until a verified read.
  let riskMap, riskReadable = true, riskUnavailable = false;
  try {
    riskMap = await deviceRiskMarks(tenant);
    if (!current()) return;
    if (riskMap === null) {
      riskReadable = false;
      riskMap = {};
    }
  } catch (e) {
    if (!current()) return;
    riskReadable = false;
    riskUnavailable = true;
    riskMap = {};
  }
  // Device-group RISK FLOOR: a group can carry a risk floor, and a member device's EFFECTIVE risk is
  // max(its own overlay risk, its group's floor). Fetch the registry so this list REFLECTS the group floor.
  // NOTE: this is the display (R3). Enforcement — the decision engine acting on the floor — is the separate R1
  // step, see docs/device_group_risk_floor_union_resolution_design.ja.md.
  let groupRisk = Object.create(null);
  try {
    const rg = await apiFetch("GET", "/admin/device-groups");
    if (rg.ok && rg.body && rg.body.groups) rg.body.groups.forEach((g) => { groupRisk[(g.name || "").trim().toLowerCase()] = g.risk || ""; });
  } catch (e) { /* best-effort */ }
  // Device steering-state (reverse telemetry): each device's live posture (fail-open/close), effective steer-
  // excluded apps, region-failover, and server-initiated rule count, keyed by identity.
  // Best-effort — the list still renders if telemetry is unavailable. Every page is read: a fleet larger than
  // one page (500) showed the devices past it as not reporting.
  const observed = [];
  try {
    let cursor = "";
    for (;;) {
      const rs = await apiFetch("GET", "/admin/steer-exclusions/observed?limit=500" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""));
      if (!rs.ok || !rs.body || !Array.isArray(rs.body.observed)) break;
      observed.push(...rs.body.observed);
      const next = typeof rs.body.next_cursor === "string" ? rs.body.next_cursor : "";
      if (!next || next === cursor || !rs.body.observed.length) break;
      cursor = next;
    }
  } catch (e) { /* best-effort: keep the pages already read */ }
  const steerState = observed.length ? byDeviceIdentity(observed) : {};
  // The certificate each device is actually presenting at the (T) handshake — expiry, issuer, and when it
  // renews next. Lives HERE because a device's certificate is a fact about the device, not a separate page
  // (operator decision 2026-07-31; the standalone Device-certificates screen is retired). Observed by the Edges
  // and held by the control plane, so a device no Edge has reported simply has no certificate fact — shown as
  // such, never as healthy.
  let certMap = {};
  try {
    const rc = await apiFetch("GET", "/admin/device-certificates");
    if (rc.ok && rc.body && rc.body.certificates) certMap = byDeviceIdentity(rc.body.certificates, "identity");
  } catch (e) { /* best-effort */ }
  if (devices.length === 0) {
    // ★ AND IT SAYS WHO CAN FIX IT AND HOW (2026-08-12, eighteenth review). The first version told the reader
    // an operator had to assign these devices, and no call could do it — a tenant-scoped admin was refused and
    // an unscoped one re-saved the empty tenant. Naming an action the product does not have is worse than
    // saying nothing: the reader goes looking, and the likeliest thing they find is "enrol it again".
    if (!current()) return;
    uiState(host, "empty", unassigned
      ? bl({ en: unassigned + " device(s) are enrolled here but belong to no tenant, so they are not listed. " +
                 "Open Tenants, choose Enter tenant on the tenant they should join, and add them by identity with " +
                 "+ Add device — that assigns them. Do not enrol them again; they are already here.",
             ja: unassigned + "台の端末は、どのテナントにも割り当てられていないため表示していません。「テナント」を開き、割り当て先のテナントで「テナントに入る」を選んでから、" +
                 "「+ 端末を追加」で端末 ID を指定してください。端末は登録済みなので、端末の側で登録し直さないでください。" })
      // Adding an ID issues no certificate, so it does not let a device connect: enrolling with a token does,
      // and that lists the device here by itself.
      : bl({ en: "No devices yet. A device appears here when it enrols with a token issued in Enrolment Tokens.",
             ja: "端末はまだありません。「登録トークン」で発行したトークンで端末を登録すると、ここに表示されます。" }));
    return;
  }

  // Fold each device into its runtime STATE once, so the fleet summary and the rows read from the same model.
  const enrich = devices.map((d) => {
    const rt = runtime[d.identity] || runtime[deviceKey(d.identity)] || {};
    // Every join on a device name goes through deviceKey — see ui.js for the two spellings that made this necessary.
    const obs = steerState[deviceKey(d.identity)];
    const sev = Object.hasOwn(riskMap, d.identity) ? riskMap[d.identity] : undefined; // the device's OWN overlay mark
    const grpSev = groupRisk[(d.group || "").trim().toLowerCase()] || "";
    // Effective risk is resolved SERVER-SIDE (effective_risk) with the decision path's helper (folds in device-store
    // metadata the Console can't see; never reads LOWER than enforcement). Fall back to max(overlay, floor) if omitted.
    const effSev = riskReadable
      ? (d.effective_risk && d.effective_risk.trim()) || riskMax(sev || "none", grpSev || "none")
      : deviceEffectiveRiskWithoutOverlay(d.effective_risk);
    const st = deviceStateOf(d, obs, rt, effSev, runtimeFleetWide);
    d.reportedFailOpen = deviceBlockedButFailsOpen(obs, rt);
    applyUpdateState(st, updates[d.identity], Object.keys(updateOffering).length > 0 || !!updateFrozen);
    return { d, rt, obs, sev, grpSev, effSev, st };
  });
  const withoutRuntime = enrich.filter(({d}) => !runtime[d.identity] && !runtime[deviceKey(d.identity)]).length;

  // Fleet summary — the counts an admin actually asks, before the table (and clickable as filters).
  const counts = {
    total: enrich.length,
    steering: enrich.filter((x) => x.st.steering).length,
    failopen: enrich.filter((x) => x.st.failOpen).length,
    excluded: enrich.filter((x) => x.st.excluded > 0).length,
    offline: enrich.filter((x) => x.st.offline && !x.st.offlineFailOpen).length,
    offlineFailOpen: enrich.filter((x) => x.st.offlineFailOpen).length,
    blocked: enrich.filter((x) => deviceIsBlocked(x.d)).length,
    admissionUnknown: enrich.filter((x) => x.d.transport_known === false).length,
    updPending: enrich.filter((x) => x.st.updateChip === "pending").length,
    updFailed: enrich.filter((x) => x.st.updateChip === "failed" || x.st.updateChip === "refused").length,
    updSilent: enrich.filter((x) => x.st.updateChip === "never_reported").length,
    updNone: enrich.filter((x) => x.st.updateChip === "no_release").length,
  };
  DEVICE_REPORTED_STATES.forEach(({ key }) => { counts[key] = enrich.filter((x) => x.st.state === key).length; });
  const ff = _devicesState.fleet || "all";
  const q = _devicesState.search.trim().toLowerCase();
  const filtered = enrich.filter(({ d, st }) => {
    if (admissionReadable && _devicesState.filter === "enabled" && deviceIsBlocked(d)) return false;
    if (admissionReadable && _devicesState.filter === "disabled" && !deviceIsBlocked(d)) return false;
    if (ff === "steering" && !st.steering) return false;
    if (ff === "failopen" && !st.failOpen) return false;
    if (ff === "excluded" && !(st.excluded > 0)) return false;
    if (ff === "offline" && (!st.offline || st.offlineFailOpen)) return false;
    if (ff === "offlineFailOpen" && !st.offlineFailOpen) return false;
    if (admissionReadable && ff === "blocked" && !deviceIsBlocked(d)) return false;
    if (DEVICE_REPORTED_STATES.some((x) => x.key === ff) && st.state !== ff) return false;
    if (ff === "updPending" && st.updateChip !== "pending") return false;
    if (ff === "updFailed" && !(st.updateChip === "failed" || st.updateChip === "refused")) return false;
    if (ff === "updSilent" && st.updateChip !== "never_reported") return false;
    if (ff === "updNone" && st.updateChip !== "no_release") return false;
    // agent_version is searchable because "which devices are still on 0.1.0" is the question this column
    // creates, and during a rollout it is the only one anyone asks.
    if (q && !((d.identity || "").toLowerCase().includes(q) || (d.note || "").toLowerCase().includes(q) || (d.group || "").toLowerCase().includes(q) || (d.agent_version || "").toLowerCase().includes(q))) return false;
    return true;
  });

  if (!current()) return;
  host.innerHTML = "";
  if (!runtimeFleetWide) host.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: "Fleet-wide device runtime is unavailable. Identity and enrollment come from the verified inventory; activity, OS and user details may be incomplete.",
    ja: "全端末の稼働状況を読み込めませんでした。端末 ID と登録情報は確認済みの一覧から表示していますが、稼働状況、OS、ユーザーは欠けていることがあります。",
  }) }));
  if (runtimeFleetWide && withoutRuntime) host.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: withoutRuntime + " enrolled device(s) have no runtime report yet. Their identity is registered, but OS, user and active steering cannot be confirmed.",
    ja: "登録済みの端末のうち" + withoutRuntime + "台から、稼働状況の報告がまだありません。端末 ID は登録されていますが、OS、ユーザー、いまのステアリングの状態は確認できません。",
  }) }));
  if (!admissionReadable) host.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: "Device inventory is available, but connection block status is not. Admission is unknown and device actions are disabled until a verified reload.",
    ja: "端末の一覧は読み込めましたが、接続のブロック状態を読み込めませんでした。接続できるかどうかは不明です。再読み込みで確認できるまで、端末は操作できません。",
  }) }));
  if (!riskReadable) host.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
    en: riskUnavailable ? "Risk status is unavailable. Devices remain visible; missing effective risk is Unknown and risk editing is unavailable." :
      "Risk settings cannot be read. Devices remain visible; missing effective risk is Unknown and risk editing is unavailable.",
    ja: riskUnavailable ? "リスクの状態を読み込めませんでした。端末は表示していますが、リスクが分からない端末は「不明」と表示し、リスクは変更できません。" :
      "リスクの設定を読み込めませんでした。端末は表示していますが、リスクが分からない端末は「不明」と表示し、リスクは変更できません。",
  }) }));
  const stat = (key, dot, n, label) => el("div", {
    class: "dev-stat" + (ff === key ? " is-active" : ""),
    onClick: () => { _devicesState.fleet = (ff === key ? "all" : key); renderList(host); },
  }, [
    el("span", { class: "dev-dot dev-dot-" + dot }),
    el("div", {}, [el("div", { class: "dev-n", text: String(n) }), el("div", { class: "dev-lbl", text: label })]),
  ]);
  host.appendChild(el("div", { class: "dev-fleet" }, [
    stat("all", "accent", counts.total, bl({ en: "devices", ja: "全端末" })),
    stat("steering", "ok", counts.steering, bl({ en: "steering", ja: "ステアリング中" })),
    stat("failopen", "danger", counts.failopen, bl({ en: "fail-open engaged", ja: "素通し中" })),
    stat("excluded", "off", counts.excluded, bl({ en: "excluded apps", ja: "アプリを除外中" })),
    counts.offlineFailOpen || ff === "offlineFailOpen" ? stat("offlineFailOpen", "warn", counts.offlineFailOpen, bl({ en: "not reporting (set to pass traffic)", ja: "報告なし（素通しの設定）" })) : null,
    stat("offline", "off", counts.offline, bl({ en: "not reporting", ja: "報告なし" })),
    stat("blocked", "danger", admissionReadable ? counts.blocked : "?", bl({ en: "blocked", ja: "ブロック中" })),
    ...DEVICE_REPORTED_STATES.map((x) => (counts[x.key] || ff === x.key ? stat(x.key, x.dot, counts[x.key], bl(x.label)) : null)),
    counts.admissionUnknown ? stat("all", "warn", counts.admissionUnknown, bl({ en: "admission unknown", ja: "接続できるか不明" })) : null,
  ].filter(Boolean)));
  if (!riskReadable && !riskUnavailable) {
    host.appendChild(el("div", { class: "ui-view-desc", role: "status", text: bl({
      en: "You do not have permission to read risk settings. Risk editing is unavailable; the list shows the reported effective risk, or Unknown when unavailable.",
      ja: "リスクの設定を見る権限がないため、リスクは変更できません。一覧には読み込めたリスクを表示し、読み込めなかった端末は「不明」と表示します。",
    }) }));
  }

  // The devices this answer WITHHELD. They belong to no tenant, so they are not in the rows above and no
  // action here reaches them — but they are enrolled, they are consuming a seat, and nobody is looking after
  // them. A count is what makes "withheld" different from "gone".
  if (unassigned > 0) {
    host.appendChild(el("div", { class: "ui-view-desc", style: "margin:4px 0 8px", text:
      bl({ en: "+ " + unassigned + " enrolled device(s) belong to no tenant and are not listed. An operator can assign one by adding it by identity while operating within this tenant.",
           ja: "ほかに" + unassigned + "台の端末が、どのテナントにも割り当てられていないため一覧に出ていません。このテナントに入った状態で端末 ID を指定して追加すると、このテナントに割り当てられます。" }) }));
  }

  if (withheldBlocks > 0) {
    host.appendChild(el("div", {class: "ui-view-desc", text: bl({
      en: withheldBlocks + " blocked identity/identities cannot be assigned to an organization and are not included in this list or its counts.",
      ja: "どのテナントのものか確認できないブロック対象が" + withheldBlocks + "件あります。この一覧と集計には含めていません。"})}));
  }

  // ── The release band. Only when there IS one: a deployment that has published nothing should look like one.
  if (Object.keys(updateOffering).length > 0 || updateFrozen) {
    const offering = Object.keys(updateOffering).sort().map((k) => updateOffering[k]);
    const uniq = offering.filter((v, i) => offering.indexOf(v) === i);
    const band = el("div", { class: "dev-fleet", style: "align-items:center" }, [
      el("div", {}, [
        el("div", { class: "dev-n", text: uniq.join(" / ") || "—" }),
        el("div", { class: "dev-lbl", text: updateFrozen ? bl({ en: "halted", ja: "配布を停止中" }) : bl({ en: "being offered", ja: "配布中" }) }),
      ]),
      // ★ COVERAGE BESIDE THE NUMBERS, not in a tooltip. "12 pending" over a fleet where 3 machines have never
      // reported is a different sentence from "12 pending" over one where all of them have.
      updateCoverage ? el("div", { class: "dev-lbl", style: "margin-left:auto;text-align:right" , text:
        bl({ en: "", ja: "" }) + updateCoverage.reported + "/" + updateCoverage.devices +
        bl({ en: " devices have reported an outcome", ja: "台が更新の結果を報告済み" }) +
        (updateCoverage.never_reported ? bl({ en: " · " + updateCoverage.never_reported + " never have", ja: "、" + updateCoverage.never_reported + "台は未報告" }) : "") +
        (updateCoverage.unassigned ? bl({ en: " · " + updateCoverage.unassigned + " in no tenant", ja: "、" + updateCoverage.unassigned + "台はテナントに未割り当て" }) : "") }) : null,
      // When the telemetry could not be read, say THAT rather than showing a fleet that has gone quiet.
      updateDegraded ? el("div", { class: "dev-lbl", style: "margin-left:auto;text-align:right;color:var(--danger)", text:
        bl({ en: "Update reporting could not be read — the states below are the inventory's, and no coverage is shown",
             ja: "更新の結果を読み込めませんでした。下の状態は端末の一覧にある値で、報告の割合は表示していません" }) }) : null,
    ].filter(Boolean));
    if (updateFrozen) {
      band.appendChild(el("div", { class: "dev-lbl", style: "flex-basis:100%;color:var(--danger)", text:
        bl({ en: "Halted: ", ja: "停止中：" }) + updateFrozen }));
    }
    host.appendChild(band);
  }

  // Update chips, shown only when they have something to say — a quiet fleet keeps the row it has today.
  if (counts.updPending || counts.updFailed || counts.updSilent || counts.updNone) {
    host.appendChild(el("div", { class: "dev-fleet" }, [
      counts.updPending ? stat("updPending", "warn", counts.updPending, bl({ en: "update pending", ja: "更新待ち" })) : null,
      counts.updFailed ? stat("updFailed", "danger", counts.updFailed, bl({ en: "update failed or refused", ja: "更新の失敗・拒否" })) : null,
      counts.updSilent ? stat("updSilent", "off", counts.updSilent, bl({ en: "no update report", ja: "更新の報告なし" })) : null,
      counts.updNone ? stat("updNone", "off", counts.updNone, bl({ en: "no release offered", ja: "配布できるバージョンなし" })) : null,
    ].filter(Boolean)));
  }

  if (filtered.length === 0) {
    host.appendChild(el("div", { class: "ui-state ui-state-warn" }, [
      el("span", { text: bl({
        en: "No devices match this filter — " + enrich.length + " are hidden by it, not missing.",
        ja: "この条件に一致する端末はありません。" + enrich.length + "台は絞り込みで隠れているだけで、なくなったわけではありません。" }) }),
      el("div", { class: "ui-state-actions" },
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Show all", ja: "すべて表示" }),
          onClick: () => deviceShowAll(host) })),
    ]));
    return;
  }

  const mayAdmit = deviceMay("admin.endpoints.write") && deviceMay("admin.enrollment.write");
  const mayRetry = deviceMay("admin.agents.write");
  const rows = filtered.sort((a, b) => (a.d.identity || "").localeCompare(b.d.identity || "")).map(({ d, rt, sev, grpSev, effSev, st }) => {
    const user = (rt.logged_in_users && rt.logged_in_users.length) ? rt.logged_in_users.join(", ") : bl({ en: "no user", ja: "ユーザーなし" });
    // The RUNNING agent version (server-joined as agent_version, from the agent's own heartbeat — the process
    // that reports it is the process that is executing, which is the distinction that matters on a box holding
    // new bytes and running old ones).
    //
    // A version with no recency is a trap: a device that stopped reporting keeps showing its last known
    // version forever, so "it is on 0.1.0" quietly becomes "it said 0.1.0 once" — a different claim that reads
    // identically. When the device is not reporting, the text says so rather than leaving the reader to
    // notice the offline chip elsewhere in the row and connect it themselves.
    const agentVer = (d.agent_version || "").trim();
    // ★ WHERE IT IS GOING, beside where it is. During a rollout "0.2.4" is only half the sentence an operator
    // is reading the row for; the other half is whether this machine is still expected to move.
    const upd = st.update;
    const movingTo = (upd && upd.state === "pending" && upd.target_version && upd.target_version !== agentVer)
      ? " → " + upd.target_version + bl({ en: " pending", ja: "（予定）" }) : "";
    const verText = agentVer
      ? agentVer + movingTo + (st.offline ? bl({ en: " (last reported)", ja: "（最終報告時）" }) : "")
      : bl({ en: "agent version unknown", ja: "エージェントのバージョン不明" });
    const verTitle = d.last_seen_at
      ? bl({ en: "reported " + fmtTime(d.last_seen_at), ja: "報告日時：" + fmtTime(d.last_seen_at) })
      : bl({ en: "this device has never reported a version", ja: "この端末からバージョンの報告はまだありません" });
    const meta = el("div", { class: "dev-meta" }, [
      el("span", { text: user }),
      el("span", { style: "color:#6b7382", text: "·" }),
      el("span", { text: rt.os || bl({ en: "unknown OS", ja: "OS 不明" }) }),
      el("span", { style: "color:#6b7382", text: "·" }),
      el("span", { text: verText, title: verTitle }),
      el("span", { class: "dev-grp", text: (d.group || "").trim() || bl({ en: "No group", ja: "グループなし" }) }),
    ]);
    // Where this machine is reaching us from. Shown only when we have it: a device restored from another
    // node's shipped history has no address here, and "—" would read as "it has no address" rather than as
    // "this node has not seen it connect".
    const from = (rt.source_ip || "").trim();
    if (from) {
      meta.appendChild(el("span", { style: "color:#6b7382", text: "·" }));
      meta.appendChild(el("span", { text: bl({ en: "from " + from, ja: "接続元：" + from }) }));
    }
    // The note written when the device was added. It was searchable and shown nowhere.
    // ★ AN ENROLMENT WRITES ITS OWN RECORD INTO THE SAME FIELD (2026-12-14, the help walk): who approved the
    // machine, in English and with an account id, which read here as the administrator's memo. A sentence an
    // enrolment wrote is shown as that record, in the reader's language, the way the Access Approvals screen
    // reads it (enrolmentNoteText); anything else is the memo, as typed.
    const note = devicesNoteParts(d.note);
    if (note.memo || note.record) {
      meta.appendChild(el("span", { style: "color:#6b7382", text: "·" }));
      meta.appendChild(note.memo
        ? el("span", { class: "dev-note", text: note.memo })
        : el("span", { class: "dev-enrolled", text: note.record }));
    }
    // Block and Allow write both the connection block and the device list; shown only to who may write both.
    const primary = !mayAdmit ? null
      : d.transport_known === false
      ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Admission unknown", ja: "接続できるか不明" }) })
      : !deviceIsBlocked(d)
      ? el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Block", ja: "ブロック" }), onClick: () => disableDevice(d, host) })
      : el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Allow", ja: "許可" }), onClick: () => enableDevice(d, host) });
    if (primary) {
      primary.setAttribute("data-device-admission-control", "1");
      primary.disabled = d.transport_known === false || !!(host.__deviceAdmissionPending && host.__deviceAdmissionPending.has(d.identity));
    }
    // ★ "TRY AGAIN" WHERE IT CHANGES SOMETHING (2026-12-08). A version that failed three times is never tried
    // again on that device; this asks it to, once. The server decides `retryable` from the device's own words,
    // so a device left behind by a rollback, or refusing for any other reason, is not offered a button that
    // would do nothing.
    const retryable = st.update;
    const retry = (mayRetry && retryable && retryable.retryable && retryable.target_version && !deviceIsBlocked(d))
      ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Try again", ja: "再試行" }),
          "data-device-update-retry": "1", onClick: () => retryDeviceUpdate(d, retryable, host) })
      : null;
    const signals = st.signals.length
      ? st.signals.map((s) => el("span", { class: "dev-chip" + (s.tone ? " dev-chip-" + s.tone : ""), text: s.text, title: s.title || undefined }))
      : [el("span", { class: "dev-risk-ok", text: "—" })];
    return el("tr", { class: st.severity ? "dev-sev-" + st.severity : "", "data-device-identity": d.identity }, [
      el("td", { class: "dev-lead" }, [el("div", { class: "dev-id", text: d.identity || "" }), meta]),
      el("td", {}, [uiBadge(st.pill.text, st.pill.tone), el("div", { class: "dev-sub", text: st.sub })]),
      el("td", {}, deviceCertCell(certMap[deviceKey(d.identity)])),
      el("td", {}, postureFactsCell(st.posture)),
      el("td", {}, el("div", { class: "dev-signals" }, signals)),
      el("td", { class: "dev-risk" }, deviceRiskCell(effSev, deviceRiskFromGroup(sev, grpSev, effSev, riskReadable), d.group)),
      el("td", { class: "ui-row-actions", style: "text-align:right" }, el("div", { style: "display:flex;gap:7px;justify-content:flex-end;align-items:center" }, [retry, primary, overflowMenu(d, host, sev, grpSev, riskReadable, admissionReadable)].filter(Boolean))),
    ]);
  });
  host.appendChild(el("div", { style: "overflow-x:auto;max-width:100%" }, el("table", { class: "ui-table dev-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Device", ja: "端末" }) }),
      el("th", { text: bl({ en: "Steering", ja: "ステアリング" }) }),
      el("th", { text: bl({ en: "Certificate", ja: "証明書" }) }),
      el("th", { text: bl({ en: "Reported by device", ja: "端末の報告" }) }),
      el("th", { text: bl({ en: "Signals", ja: "状況" }) }),
      el("th", { text: bl({ en: "Risk", ja: "リスク" }) }),
      el("th", { class: "ui-row-actions", text: bl({ en: "Actions", ja: "操作" }) }),
    ])),
    el("tbody", {}, rows),
  ])));
  // ★★ A HIDDEN DEVICE MUST SAY IT IS HIDDEN, AND WHERE THE HIDING CAME FROM (2026-08-13, from an operator who
  // could not find a device that was in the list all along). The fleet chip is kept in memory for the session,
  // so one click three screens ago goes on filtering — and "Showing 1 / 2" at the BOTTOM of the table is not
  // where somebody looking for a missing device is reading. A device that is absent and a device that is
  // filtered are the same picture, which is this product's most expensive shape.
  if (filtered.length < enrich.length) {
    const clear = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Show all", ja: "すべて表示" }),
      onClick: () => deviceShowAll(host) });
    host.appendChild(el("div", { class: "ui-state ui-state-warn" }, [
      el("span", { text: bl({
        en: (enrich.length - filtered.length) + " device(s) are hidden by the filter in force, not missing.",
        ja: (enrich.length - filtered.length) + "台は絞り込みで隠れているだけで、なくなったわけではありません。" }) }),
      el("div", { class: "ui-state-actions" }, clear),
    ]));
  }
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing ", ja: "表示中：" }) + filtered.length + " / " + devices.length }));
}


// isRemovedByAdministrator recognises the one refusal that has a specific remedy. Matched on the server's own
// wording rather than a status code, because the same 4xx covers "name in use by another tenant" and
// "unassigned", which this must NOT offer to lift.
function isRemovedByAdministrator(msg) {
  const m = String(msg || "").toLowerCase();
  return m.includes("removed by an administrator") || m.includes("allow re-enrolment");
}

// offerReEnrolment asks for the decision by name and, if it is given, makes it — then adds the device.
//
// It is a SEPARATE, NAMED decision on the server (its own route, its own audit action, its own grant number),
// because it is what lets a machine obtain a certificate in a removed device's name. This dialog says that in
// the words an operator can check, and does not bundle it into "add".
async function offerReEnrolment(deviceID, backdrop, done) {
  const ok = await uiConfirm({
    title: bl({ en: "Let this device enrol again?", ja: "この端末の再登録を許可しますか？" }),
    body: bl({
      en: "Enrolment happens once per device. \"" + deviceID + "\" has already enrolled, or was removed, and " +
          "either way DSSE Edge refuses a second enrolment under that name — replacing a certificate is a " +
          "renewal, which proves possession of the one being replaced. Allow this when the machine can no " +
          "longer prove possession: it was re-imaged, or its agent was reinstalled. It lets ANY machine enrol " +
          "under this name with a fresh token, not only the one you have in mind, and it is recorded as its " +
          "own decision.",
      ja: "登録は1台につき一度だけです。「" + deviceID + "」はすでに登録されているか、削除されています。どちらの場合も、" +
          "DSSE Edge は同じ名前での2回目の登録を拒否します。証明書を新しくするのは「更新」の扱いで、いまの証明書を持っていることを" +
          "示す必要があるからです。端末を初期化したり、エージェントを入れ直したりして、いまの証明書を示せなく" +
          "なったときに許可してください。許可すると、新しいトークンがあれば、意図した端末に限らず、どの端末でもこの名前で登録できます。" +
          "この許可は、ほかの操作とは別に記録されます。",
    }),
    confirmLabel: bl({ en: "Allow re-enrolment", ja: "再登録を許可" }), danger: true,
  });
  if (!ok) return;
  const r = await apiFetch("POST", "/admin/enrolled-devices/" + encodeURIComponent(deviceID) + "/allow-reenrolment", {});
  if (!r.ok) {
    uiToast(deviceFailedChange(bl({ en: "Could not allow re-enrolment: ", ja: "再登録を許可できませんでした。" }), r), "err");
    return;
  }
  // Only the removal path needs the device put back; a device that is already listed just needed the grant.
  if (backdrop) {
    const add = await apiFetch("POST", "/admin/enrolled-devices", { identity: deviceID });
    if (!add.ok) {
      // The grant was made either way; only the add is unknown when the answer is not a refusal.
      uiToast(deviceRefused(add)
        ? deviceFailedChange(bl({ en: "Re-enrolment allowed, but the device could not be added: ", ja: "再登録は許可しましたが、端末を追加できませんでした。" }), add)
        : bl({ en: "Re-enrolment allowed. Whether the device was added could not be confirmed (" + deviceWriteFailure(add) + "). Reload and check before trying again.",
               ja: "再登録は許可しました。端末の追加が反映されたかどうかは、確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" }), "err");
      return;
    }
    backdrop.remove();
  }
  uiToast(bl({ en: "Re-enrolment allowed. The device can enrol again with a fresh token.",
               ja: "再登録を許可しました。新しいトークンで登録できます。" }), "ok");
  if (done) done();
}

// What a device's group decides for it, said the same way in the add form and the assignment dialog. Captive
// portal tuning is not among them: it is set for the whole deployment, never per group.
function deviceGroupEffectHint() {
  return bl({ en: "The steering exclusions, agent release order and risk set for the group apply to this device.",
    ja: "グループごとに決めたステアリングの除外、エージェントの配布の順番、リスクが、この端末に適用されます。" });
}

function openEnrollForm(content) {
  const identity = uiField({ name: "identity", label: bl({ en: "Device ID", ja: "端末 ID" }), required: true,
    placeholder: "finance-laptop-01", hint: bl({ en: "The name on the device's certificate, checked when it connects.", ja: "端末の証明書に書かれた名前です。接続するときに照合します。" }),
    validate: (v) => (/\s/.test(v) ? bl({ en: "No spaces allowed.", ja: "空白は使えません。" }) : "") });
  // The group is chosen from the tenant's device groups, as "Assign group…" does. A typed name that matched no
  // group was saved, and the device then received none of the group's settings. Until the groups are read, and
  // if they cannot be, the only choice is no group; one can be assigned after the device is added.
  const group = uiField({ name: "group", label: bl({ en: "Device group (optional)", ja: "端末グループ（任意）" }), type: "select",
    value: "", options: [{ value: "", label: bl({ en: "No group", ja: "グループなし" }) }],
    hint: deviceGroupEffectHint() + bl({ en: " ", ja: "" }) + bl({ en: "Can be changed later.", ja: "あとから変更できます。" }) });
  const groupNotice = el("div", { class: "ui-view-desc", role: "status" });
  group.el.appendChild(groupNotice);
  const loadGroups = async () => {
    const tenant = deviceTenantSelection();
    try {
      const response = await apiFetch("GET", deviceContextPath("/admin/device-groups", tenant), undefined, "control");
      const select = group.el.querySelector("select");
      deviceAssignmentGroups(response, tenant).forEach(g => select.appendChild(el("option", { value: g.name, text: g.name })));
    } catch (e) {
      groupNotice.textContent = bl({ en: "Device groups could not be loaded. Assign a group after adding the device.",
        ja: "端末グループを読み込めませんでした。グループは、端末を追加したあとで割り当ててください。" });
    }
  };
  const note = uiField({ name: "note", label: bl({ en: "Note (optional)", ja: "メモ（任意）" }), type: "textarea", placeholder: bl({ en: "e.g. Finance laptop, owner …", ja: "例：経理のノート PC、使う人…" }) });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add device", ja: "端末を追加" }) });
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: (e) => { if (e.target === backdrop) backdrop.remove(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: bl({ en: "Add a device", ja: "端末を追加" }) }),
      el("div", { class: "ui-modal-body" }, [identity.el, group.el, note.el]),
      el("div", { class: "ui-modal-foot" }, [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => backdrop.remove() }),
        submit,
      ]),
    ]),
  ]);
  submit.addEventListener("click", async () => {
    if (!identity.validate() || !group.validate() || !note.validate()) return;
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/enrolled-devices", { identity: identity.get(), note: note.get(), group: group.get() });
      if (!r.ok) {
        submit.disabled = false;
        const msg = (r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status);
        // ★★★ THE REMEDY THE SERVER NAMES MUST HAVE A DOOR (2026-08-29, found by walking the install lane on a
        // real Mac). Removing a device writes a tombstone that survives 90 days, deliberately: a removal has to
        // stop a machine that still holds a certificate this deployment issued. The Edge then refuses enrolment
        // with "identity is disabled by an administrator", adding the device back is refused with "allow
        // re-enrolment to lift it" — and NOTHING in this Console could do that. The route existed and had no
        // caller. The name is what is spent, not the token: a token is not bound to a device name (the machine
        // names itself at /enroll), so the approval screen cannot warn, and six freshly approved tokens were
        // spent one after another on a Mac that could never be admitted under its own name again. The only
        // screen that CAN say this is the one an operator reaches by trying to add the device back — here.
        if (isRemovedByAdministrator(msg)) {
          identity.setError(bl({ en: msg, ja: "この ID の端末は、管理者が削除しました。" }));
          offerReEnrolment(identity.get(), backdrop, () => {
            renderDevicesView(_devicesRoot);
          });
          return;
        }
        // The refusals this form meets, in the reader's words; the server's sentence stays on the English screen.
        const why = r.status === 409 && /belongs to no tenant/.test(msg)
          ? bl({ en: msg, ja: "この ID の端末は、どのテナントにも割り当てられていません。テナントへの割り当ては、オペレーターが行います。" })
          : r.status === 404
          ? bl({ en: msg, ja: "この端末 ID は追加できません。" })
          : "";
        const said = deviceFailedChange(bl({ en: "Could not add device: ", ja: "端末を追加できませんでした。" }), r, why);
        identity.setError(why || said);
        uiToast(said, "err");
        return;
      }
      backdrop.remove();
      uiToast(bl({ en: "Device added.", ja: "端末を追加しました。" }), "ok");
      renderDevicesView(_devicesRoot);
    } catch (e) { submit.disabled = false; uiToast(deviceFailedThrow(bl({ en: "Could not add device: ", ja: "端末を追加できませんでした。" }), e), "err"); }
  });
  document.body.appendChild(backdrop);
  identity.focus();
  loadGroups();
}

// openAssignGroupForm — assign/change/clear a device's CP-authoritative group via TAB-SELECT: the admin picks
// from the created groups (the registry) instead of free-typing a name. Tabs = Unassigned + each registry group
// + "+ New" (create then reselect). Empty selection clears the assignment (device → tenant scope). The Edge
// still reads the group from the enrolled ledger (NOT device-reported metadata) to resolve per-group policies.
function deviceAssignmentGroups(response, tenant) {
  const body = response && response.body;
  if (!response || !response.ok) throw new Error(deviceReadRefusal(response && response.status || 0));
  const text = value => typeof value === "string" && value.trim() !== "";
  if (!body || body.schema_version !== "admin_device_group_registry.v1" || !text(body.tenant_id) ||
      (tenant && body.tenant_id !== tenant) || !Array.isArray(body.groups) ||
      body.groups.some(g => !g || !text(g.id) || !text(g.name) ||
        (g.description != null && typeof g.description !== "string") ||
        (g.tenant_id != null && g.tenant_id !== body.tenant_id)) ||
      new Set(body.groups.map(g => g.id)).size !== body.groups.length ||
      new Set(body.groups.map(g => g.name.trim().toLowerCase())).size !== body.groups.length) {
    throw new Error(bl({ en: "The group list could not be verified. Retry before changing the assignment.",
      ja: "受け取ったグループの一覧が正しくありませんでした。割り当てを変更する前に、もう一度試してください。" }));
  }
  return body.groups;
}

// Read the registry before offering edits. A failed read cannot stand in for an
// empty registry, and a detached editor must not publish a late response.
function openAssignGroupForm(d, host, preselect) {
  const context = d.admissionContext;
  const sameContext = () => host.isConnected !== false && (!context || context.selection === deviceTenantSelection());
  if (!sameContext()) return;
  const tenant = context ? context.tenant : d.tenant_id;
  const path = value => deviceContextPath(value, tenant);
  let groups = [], ready = false, saving = false, sequence = 0, closed = false;
  let selected = (typeof preselect === "string" ? preselect : (d.group || "")).trim();
  const tabsHost = el("div", { style: "display:flex;flex-wrap:wrap;gap:6px;margin:10px 0" });
  const info = el("p", { class: "ui-view-desc" });
  const loadState = el("div");
  const saveError = el("div", { class: "ui-state ui-state-error", role: "alert", style: "display:none" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Assign", ja: "割り当てる" }), disabled: true });
  const close = () => { closed = true; sequence++; backdrop.remove(); };
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: close });
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: e => { if (e.target === backdrop && !saving) close(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: bl({ en: "Device group", ja: "端末グループ" }) }),
      el("div", { class: "ui-modal-body" }, [
        el("p", { class: "ui-view-desc", text: bl({
          en: "Assign \"" + d.identity + "\" to a group. Pick a created group (or No group to remove it).",
          ja: "「" + d.identity + "」をグループに割り当てます。作成済みのグループを選ぶか、「グループなし」で外します。",
        }) + bl({ en: " ", ja: "" }) + deviceGroupEffectHint() }), loadState, tabsHost, info, saveError,
      ]),
      el("div", { class: "ui-modal-foot" }, [cancel, submit]),
    ]),
  ]);
  const active = () => {
    if (!sameContext()) { close(); return false; }
    return !closed && backdrop.isConnected;
  };
  const renderTabs = () => {
    tabsHost.innerHTML = "";
    const mk = (label, value) => el("button", {
      class: "ui-btn ui-btn-sm" + (selected === value ? " ui-btn-primary" : ""),
      text: label, disabled: saving || undefined,
      onClick: () => { if (!active() || !ready || saving) return; selected = value; renderTabs(); },
    });
    tabsHost.appendChild(mk(bl({ en: "No group", ja: "グループなし" }), ""));
    groups.forEach(g => tabsHost.appendChild(mk(g.name, g.name)));
    // Existing assignments can predate the registry. Retain them explicitly;
    // absence from a valid registry is not permission to clear an assignment.
    const current = groups.find(g => g.name === selected);
    if (selected && !current) tabsHost.appendChild(mk(selected, selected));
    tabsHost.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ New", ja: "+ グループを作成" }), disabled: saving || undefined, onClick: () => {
      if (!active() || !ready || saving) return;
      close();
      openCreateGroupForm(createdName => { if (sameContext()) return openAssignGroupForm(d, host, createdName); });
    } }));
    info.textContent = selected
      ? bl({ en: "Selected: ", ja: "選択中：" }) + selected + (current && current.description ? " — " + current.description : "") +
        (!current ? bl({ en: " (not in the group list; kept until you choose another assignment)", ja: "（一覧にないグループです。ほかを選ぶまで、この割り当てのままにします）" }) : "")
      : bl({ en: "No group (tenant scope).", ja: "グループなし（テナント全体が対象）。" });
  };
  const load = async () => {
    if (!active() || saving) return;
    const seq = ++sequence;
    ready = false; submit.disabled = true; tabsHost.innerHTML = ""; info.textContent = "";
    uiState(loadState, "loading");
    try {
      const response = await apiFetch("GET", path("/admin/device-groups"), undefined, "control");
      if (!active() || seq !== sequence) return;
      groups = deviceAssignmentGroups(response, tenant);
      ready = true; loadState.innerHTML = ""; renderTabs(); submit.disabled = false;
    } catch (e) {
      if (!active() || seq !== sequence) return;
      uiState(loadState, "error", bl({ en: "Could not load device groups. ", ja: "端末グループを読み込めませんでした。" }) + deviceReadFailure(e),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: load });
    }
  };
  submit.addEventListener("click", async () => {
    if (!active() || !ready || saving) return;
    saving = true;
    const assigned = selected;
    const controls = Array.from(backdrop.querySelectorAll("button"));
    controls.forEach(control => { control.disabled = true; });
    saveError.textContent = ""; saveError.style.display = "none";
    try {
      const r = await apiFetch("POST", path("/admin/enrolled-devices/" + encodeURIComponent(d.identity) + "/group"), { group: assigned }, "control");
      if (!active()) return;
      // Refused: nothing changed, and the reason is said. Any other failure may have been applied.
      if (deviceRefused(r)) {
        throw new Error(deviceRefusalReason(r) + bl({ en: " The assignment was not changed.", ja: "割り当ては変更していません。" }));
      }
      if (!r.ok) {
        throw new Error(bl({ en: "The assignment could not be confirmed (" + deviceWriteFailure(r) + "). It may already be applied; reload to review the current state before retrying.",
          ja: "割り当てが反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みして状態を確かめてから、もう一度試してください。" }));
      }
      const device = r.body && r.body.device;
      if (!r.body || r.body.schema_version !== "admin_enrolled_inventory.v1" || !device ||
          typeof device.identity !== "string" || device.identity.trim().toLowerCase() !== d.identity.trim().toLowerCase() ||
          (tenant && device.tenant_id !== tenant) || (device.group !== undefined && typeof device.group !== "string") ||
          (device.group || "") !== assigned) {
        throw new Error(bl({ en: "The response did not confirm this assignment. It may already be applied; reload to review the current state before retrying.",
          ja: "割り当てが反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みして状態を確かめてから、もう一度試してください。" }));
      }
      close();
      uiToast(assigned ? bl({ en: "Group set: " + assigned + ".", ja: "グループを「" + assigned + "」にしました。" }) : bl({ en: "Group cleared.", ja: "グループから外しました。" }), "ok");
      renderList(host);
    } catch (e) {
      if (!active()) return;
      saveError.textContent = String(e.message || e); saveError.style.display = "";
    } finally {
      saving = false;
      if (active()) controls.forEach(control => { control.disabled = false; });
    }
  });
  document.body.appendChild(backdrop);
  return load();
}

// ---- Device groups TAB (registry: list + create + delete) ----------------------------------------------

function renderGroupsTab(content) {
  content.innerHTML = "";
  const listHost = el("div", {});
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Device groups", ja: "端末グループ" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Named groups you create here become the scope you assign devices and group-targeted policies to. Create a group, then assign devices to it from the Devices tab.",
        ja: "ここで作ったグループに、端末と、グループを対象にしたポリシーを割り当てます。グループを作ってから、「端末」タブで端末を割り当ててください。",
      }) }),
    ]),
    deviceMay("admin.enrollment.write")
      ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Create group", ja: "+ グループを作成" }), onClick: () => openCreateGroupForm(() => renderGroupsList(listHost)) })
      : null,
  ].filter(Boolean)));
  content.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderGroupsList(listHost) }),
  ]));
  content.appendChild(listHost);
  renderGroupsList(listHost);
}

async function renderGroupsList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let groups;
  try {
    const r = await apiFetch("GET", "/admin/device-groups");
    if (!r.ok) { if (!current()) return; uiState(host, "error", deviceReadRefusal(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderGroupsList(host) }); return; }
    groups = (r.body && r.body.groups) || [];
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", deviceReadFailure(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderGroupsList(host) });
    return;
  }
  const mayChange = deviceMay("admin.enrollment.write");
  if (groups.length === 0) { if (!current()) return; uiState(host, "empty", bl({ en: "No groups yet. Create one, then assign devices to it from the Devices tab.", ja: "グループはまだありません。作成してから、「端末」タブで端末を割り当ててください。" })); return; }
  const rows = groups.map((g) => {
    const riskLabel = g.risk === "critical" ? bl({ en: "Critical", ja: "重大" }) : g.risk === "high" ? bl({ en: "High", ja: "高" }) : g.risk === "medium" ? bl({ en: "Medium", ja: "中" }) : bl({ en: "Normal", ja: "通常" });
    const riskTone = (g.risk === "high" || g.risk === "critical") ? "danger" : (g.risk === "medium" ? "warn" : "off");
    return el("tr", {}, [
      el("td", {}, el("code", { text: g.name || "" })),
      el("td", { class: "ui-view-desc", text: g.description || "—" }),
      el("td", {}, uiBadge(riskLabel, riskTone)),
      el("td", { text: String(g.device_count != null ? g.device_count : 0) }),
      mayChange ? el("td", { class: "ui-row-actions" }, el("div", { class: "ui-row-actions" }, [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openEditGroupForm(g, () => renderGroupsList(host)) }),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => deleteGroup(g, host) }),
      ])) : null,
    ].filter(Boolean));
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("div", { style: "overflow-x:auto;max-width:100%" }, el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Group", ja: "グループ名" }) }),
      el("th", { text: bl({ en: "Description", ja: "説明" }) }),
      el("th", { text: bl({ en: "Risk", ja: "リスク" }) }),
      el("th", { text: bl({ en: "Devices", ja: "端末数" }) }),
      mayChange ? el("th", { class: "ui-row-actions", text: bl({ en: "Actions", ja: "操作" }) }) : null,
    ].filter(Boolean))),
    el("tbody", {}, rows),
  ])));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing ", ja: "表示中：" }) + groups.length + " / " + groups.length }));
}

// deviceGroupRiskHint: a group's risk is a floor for its devices, not a value they take (0.5.2, decision C11).
function deviceGroupRiskHint() {
  return bl({ en: "Devices in this group are treated at least at this risk.", ja: "このグループの端末は、少なくともこのリスクとして扱われます。" });
}

// openCreateGroupForm — create a first-class group in the registry. onDone() runs after a successful create
// (the caller re-renders its list, or reopens the assign modal for the tab-select flow).
function openCreateGroupForm(onDone) {
  const name = uiField({ name: "name", label: bl({ en: "Group name", ja: "グループ名" }), required: true,
    placeholder: "finance", hint: bl({ en: "Shown as the group's tab when you assign a device.", ja: "端末を割り当てるときに、この名前で表示されます。" }),
    validate: (v) => (/\s/.test(v) ? bl({ en: "No spaces allowed.", ja: "空白は使えません。" }) : "") });
  const desc = uiField({ name: "description", label: bl({ en: "Description (optional)", ja: "説明（任意）" }), type: "textarea", placeholder: bl({ en: "e.g. Finance laptops", ja: "例：経理のノート PC" }) });
  const risk = uiField({ name: "risk", type: "select", label: bl({ en: "Risk (optional)", ja: "リスク（任意）" }), value: "none", hint: deviceGroupRiskHint(), options: [
    { value: "none", label: bl({ en: "Normal", ja: "通常" }) },
    { value: "medium", label: bl({ en: "Medium", ja: "中" }) },
    { value: "high", label: bl({ en: "High", ja: "高" }) },
    { value: "critical", label: bl({ en: "Critical", ja: "重大" }) },
  ] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create group", ja: "グループを作成" }) });
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: (e) => { if (e.target === backdrop) backdrop.remove(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: bl({ en: "Create a device group", ja: "端末グループを作成" }) }),
      el("div", { class: "ui-modal-body" }, [name.el, desc.el, risk.el]),
      el("div", { class: "ui-modal-foot" }, [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => backdrop.remove() }),
        submit,
      ]),
    ]),
  ]);
  submit.addEventListener("click", async () => {
    if (!name.validate()) return;
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/device-groups", { name: name.get(), description: desc.get(), risk: risk.get() === "none" ? "" : risk.get() });
      if (!r.ok) {
        submit.disabled = false;
        const reason = deviceGroupSaveReason(r);
        const msg = deviceFailedChange(bl({ en: "Could not create group: ", ja: "グループを作成できませんでした。" }), r, reason);
        name.setError(reason || msg);
        uiToast(msg, "err");
        return;
      }
      backdrop.remove();
      uiToast(bl({ en: "Group created.", ja: "グループを作成しました。" }), "ok");
      const createdName = (r.body && r.body.group && r.body.group.name) || name.get();
      if (typeof onDone === "function") onDone(createdName);
    } catch (e) { submit.disabled = false; uiToast(deviceFailedThrow(bl({ en: "Could not create group: ", ja: "グループを作成できませんでした。" }), e), "err"); }
  });
  document.body.appendChild(backdrop);
  name.focus();
}

// openEditGroupForm — PATCH an existing registry group (rename / description / risk). The id is immutable; a
// rename carries the member device assignments, the steering exclusions and the rollout order that name the group
// to the new name server-side (the response reports what moved). onDone() re-renders the list.
function openEditGroupForm(g, onDone) {
  const name = uiField({ name: "name", label: bl({ en: "Group name", ja: "グループ名" }), required: true, value: g.name || "",
    placeholder: "finance", hint: bl({ en: "Renaming re-points the assigned devices, and the steering exclusions, rollout order and Incoming Connections exceptions that name this group, to the new name.",
      ja: "名前を変えると、割り当て済みの端末も、このグループを指定したステアリングの除外・配布の順番・「サーバーから端末への接続」の例外も、新しい名前に付け替えます。" }),
    validate: (v) => (/\s/.test(v) ? bl({ en: "No spaces allowed.", ja: "空白は使えません。" }) : "") });
  const desc = uiField({ name: "description", label: bl({ en: "Description (optional)", ja: "説明（任意）" }), type: "textarea", value: g.description || "", placeholder: bl({ en: "e.g. Finance laptops", ja: "例：経理のノート PC" }) });
  const risk = uiField({ name: "risk", type: "select", label: bl({ en: "Risk (optional)", ja: "リスク（任意）" }), value: g.risk || "none", hint: deviceGroupRiskHint(), options: [
    { value: "none", label: bl({ en: "Normal", ja: "通常" }) },
    { value: "medium", label: bl({ en: "Medium", ja: "中" }) },
    { value: "high", label: bl({ en: "High", ja: "高" }) },
    { value: "critical", label: bl({ en: "Critical", ja: "重大" }) },
  ] });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save changes", ja: "変更を保存" }) });
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: (e) => { if (e.target === backdrop) backdrop.remove(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: bl({ en: "Edit device group", ja: "端末グループを編集" }) }),
      el("div", { class: "ui-modal-body" }, [name.el, desc.el, risk.el]),
      el("div", { class: "ui-modal-foot" }, [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => backdrop.remove() }),
        submit,
      ]),
    ]),
  ]);
  submit.addEventListener("click", async () => {
    if (!name.validate()) return;
    submit.disabled = true;
    try {
      const r = await apiFetch("PATCH", "/admin/device-groups/" + encodeURIComponent(g.id), { name: name.get(), description: desc.get(), risk: risk.get() === "none" ? "" : risk.get() });
      if (!r.ok) {
        submit.disabled = false;
        const reason = deviceGroupSaveReason(r);
        const msg = deviceFailedChange(bl({ en: "Could not save group: ", ja: "グループを保存できませんでした。" }), r, reason);
        name.setError(reason || msg);
        uiToast(msg, "err");
        return;
      }
      backdrop.remove();
      uiToast(deviceGroupSaved(r.body), "ok");
      if (typeof onDone === "function") onDone();
    } catch (e) { submit.disabled = false; uiToast(deviceFailedThrow(bl({ en: "Could not save group: ", ja: "グループを保存できませんでした。" }), e), "err"); }
  });
  document.body.appendChild(backdrop);
  name.focus();
}

// deviceGroupSaved says what a save moved to the new name: the devices assigned to the group, and the steering
// exclusions, rollout order entries and incoming exceptions that named it.
function deviceGroupSaved(body) {
  const count = v => (Number.isSafeInteger(v) && v > 0 ? v : 0);
  const devices = count(body && body.reassigned_devices);
  const exclusions = Array.isArray(body && body.renamed_steer_exclusions) ? body.renamed_steer_exclusions.length : 0;
  const waves = count(body && body.renamed_rollout_waves);
  const incoming = Array.isArray(body && body.renamed_incoming_exceptions) ? body.renamed_incoming_exceptions.length : 0;
  const moved = [
    devices ? bl({ en: devices + " device(s)", ja: "端末" + devices + "台" }) : "",
    exclusions ? bl({ en: exclusions + " steering exclusion(s)", ja: "ステアリングの除外" + exclusions + "件" }) : "",
    waves ? bl({ en: waves + " rollout order entr" + (waves === 1 ? "y" : "ies"), ja: "配布の順番" + waves + "件" }) : "",
    incoming ? bl({ en: incoming + " Incoming Connections exception(s)", ja: "「サーバーから端末への接続」の例外" + incoming + "件" }) : "",
  ].filter(Boolean);
  if (!moved.length) return bl({ en: "Group saved.", ja: "グループを保存しました。" });
  return bl({ en: "Group saved; re-pointed to the new name: " + moved.join(", ") + ".",
    ja: "グループを保存し、" + moved.join("、") + "を新しい名前に付け替えました。" });
}

// A group save the server refused, in the reader's words: a name already taken, and a new name the rollout order
// already holds (the order cannot name one group twice, so the rename was refused). "" for any other answer.
function deviceGroupSaveReason(r) {
  const said = String((r && r.body && (r.body.error || r.body.message)) || "");
  // "*" stands for every device where a group is chosen, so no group may take it (review R2-4).
  if (r && r.status === 409 && /means every device/.test(said)) {
    return bl({ en: "\"*\" means every device and cannot be a group's name.", ja: "「*」はすべての端末を表すため、グループの名前にできません。" });
  }
  // An unused enrolment token issued before tokens recorded their group's id puts its device in the group by the name
  // it was issued with, and cannot be moved to a new name (review R2-5). A token issued since follows the group.
  if (r && r.status === 409 && r.body && r.body.code === "group_has_enrolment_tokens") {
    return bl({ en: "Unused enrolment tokens issued by a DSSE version before 0.5.2 name this group by its name. Revoke them on Enrolment Tokens, rename the group, then choose the group under its new name and approve the devices again.",
      ja: "0.5.2 より前のバージョンの DSSE で発行した未使用の登録トークンが、このグループを名前で指定しています。「登録トークン」でそのトークンを失効させてから名前を変え、新しい名前のグループを選んで、端末をもう一度承認してください。" });
  }
  if (r && r.status === 409 && /already exists/.test(said)) {
    return bl({ en: said, ja: "同じ名前のグループがすでにあります。" });
  }
  if (r && r.status === 409 && /could not be moved to its new name/.test(said)) {
    return bl({ en: "The new name is already in the rollout order on Agent Releases. Remove it from the rollout order first.",
      ja: "新しい名前は、「エージェントの配布」の「配布の順番」にすでにあります。先に、「配布の順番」からその名前を外してください。" });
  }
  return "";
}

// deviceGroupInUse words a delete refused because steering exclusions, the rollout order or incoming exceptions still
// name the group (409 group_in_use): what names it, and that those are changed first. The English screen keeps the server's
// names. The Japanese one counts the exclusions instead: an exclusion with no description comes named by its id,
// which the Steering Exclusions list does not show; and a rollout wave is named by this group's own name.
function deviceGroupInUse(body) {
  const list = v => (Array.isArray(v) ? v.filter(x => typeof x === "string" && x.trim()).map(x => x.trim()) : []);
  const exclusions = list(body && body.steer_exclusions), waves = list(body && body.rollout_waves);
  const incoming = list(body && body.incoming_exceptions), tokens = list(body && body.enrolment_tokens);
  const parts = [];
  if (exclusions.length) parts.push(bl({ en: "Steering Exclusions (" + exclusions.join(", ") + ")", ja: "「ステアリングの除外」の" + exclusions.length + "件" }));
  if (waves.length) parts.push(bl({ en: "the rollout order on Agent Releases (" + waves.join(", ") + ")", ja: "「エージェントの配布」の「配布の順番」" }));
  if (incoming.length) parts.push(bl({ en: "exceptions on Incoming Connections (" + incoming.join(", ") + ")", ja: "「サーバーから端末への接続」の例外" + incoming.length + "件" }));
  if (tokens.length) parts.push(bl({ en: "unused enrolment tokens (" + tokens.join(", ") + ")", ja: "未使用の登録トークン" + tokens.length + "件" }));
  if (!parts.length) {
    return bl({ en: "Steering Exclusions, the rollout order on Agent Releases, exceptions on Incoming Connections or unused enrolment tokens name this group. Remove it there first, and revoke the tokens on Enrolment Tokens.",
      ja: "「ステアリングの除外」、「エージェントの配布」の「配布の順番」、「サーバーから端末への接続」の例外、未使用の登録トークンのいずれかが、このグループを指定しています。先に、それぞれの画面でこのグループの指定を外し、登録トークンは失効させてください。" });
  }
  const end = tokens.length
    ? bl({ en: " Remove it there first, and revoke the tokens on Enrolment Tokens.", ja: "先に、それぞれの画面でこのグループの指定を外し、登録トークンは失効させてください。" })
    : bl({ en: " Remove it there first.", ja: "先に、そこでこのグループの指定を外してください。" });
  return bl({ en: parts.join(" and ") + " name this group." + end,
    ja: parts.join(parts.length > 2 ? "、" : "と、") + "が、このグループを指定しています。" + end });
}

async function deleteGroup(g, host) {
  const ok = await uiConfirm({
    title: bl({ en: "Delete this group?", ja: "このグループを削除しますか？" }),
    body: bl({ en: "Deletes the group \"" + g.name + "\". It is refused while devices are assigned to it, or while steering exclusions, the rollout order, Incoming Connections exceptions or unused enrolment tokens name it.",
      ja: "グループ「" + g.name + "」を削除します。割り当てられている端末があるときや、ステアリングの除外・配布の順番・「サーバーから端末への接続」の例外・未使用の登録トークンのいずれかでこのグループを指定しているときは、削除できません。" }),
    confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true,
  });
  if (!ok) return;
  const failed = bl({ en: "Could not delete group: ", ja: "グループを削除できませんでした。" });
  try {
    const r = await apiFetch("DELETE", "/admin/device-groups/" + encodeURIComponent(g.id));
    if (!r.ok) {
      const said = String((r.body && (r.body.error || r.body.message)) || "");
      // The server checks what names the group before it deletes anything; when that cannot be read it deletes
      // nothing and says so, which is a refusal to retry later, not an unknown outcome.
      if (r.status === 503 && /could not be read on this server/.test(said)) {
        uiToast(bl({ en: "What names this group could not be read, so it was not deleted. Try again shortly.",
          ja: "グループを削除できませんでした。このグループを指定している設定を読み込めませんでした。しばらくしてから、もう一度試してください。" }), "err");
        return;
      }
      // The server's own sentence for assigned devices ends "or use force", a parameter no screen offers.
      const why = r.status === 409 && r.body && r.body.code === "group_in_use" ? deviceGroupInUse(r.body)
        : r.status === 409 && /assigned devices/.test(said)
        ? bl({ en: "Devices are still assigned to this group. Assign them to another group in the Devices tab first.",
               ja: "割り当てられている端末があります。先に「端末」タブで、端末をほかのグループに割り当ててください。" })
        : "";
      uiToast(deviceFailedChange(failed, r, why), "err");
      return;
    }
    uiToast(bl({ en: "Group deleted.", ja: "グループを削除しました。" }), "ok");
    renderGroupsList(host);
  } catch (e) { uiToast(deviceFailedThrow(failed, e), "err"); }
}

function deviceAdmissionBusy(host, identity, busy) {
  for (const row of host.querySelectorAll("[data-device-identity]")) {
    if (row.getAttribute("data-device-identity") !== identity) continue;
    for (const button of row.querySelectorAll("[data-device-admission-control]")) {
      button.disabled = busy || !!(button.getAttribute("data-device-risk-control") &&
        host.__deviceRiskPending && host.__deviceRiskPending.has(identity));
    }
  }
}

function deviceAdmissionNotice(host, d, enabled, message) {
  const notices = host.__deviceAdmissionNotices || (host.__deviceAdmissionNotices = new Map());
  const previous = notices.get(d.identity);
  if (previous) { previous.remove(); notices.delete(d.identity); }
  if (!message) return;
  const box = el("div", { class: "ui-callout ui-callout-warn", role: "alert", style: "margin-bottom:12px" }, [
    el("strong", { text: d.identity }),
    el("div", { text: message, style: "white-space:pre-wrap" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }),
      onClick: () => changeDeviceAdmission(d, host, enabled) }),
  ]);
  (host.__deviceAdmissionMessages || host).appendChild(box);
  notices.set(d.identity, box);
}

async function changeDeviceAdmission(d, host, enabled) {
  const context = d.admissionContext;
  const active = () => host.isConnected !== false && (!context || context.selection === deviceTenantSelection());
  if (!active()) return;
  const path = value => deviceContextPath(value, context && context.tenant);
  const matchesTenant = body => !context || (body && body.tenant_id === context.tenant);
  const pending = host.__deviceAdmissionPending || (host.__deviceAdmissionPending = new Set());
  if (pending.has(d.identity)) return;
  pending.add(d.identity);
  deviceAdmissionBusy(host, d.identity, true);
  let transportDone = false, failure = "", remainingBlock = false, refusal = null;
  try {
    if (!enabled) {
      const ok = await uiConfirm({
        title: bl({ en: "Block this device?", ja: "この端末をブロックしますか？" }),
        body: bl({ en: "Blocks \"" + d.identity + "\" locally and requests closure of its active sessions. Other regions may keep a propagated block after you allow the device here.", ja: "「" + d.identity + "」をブロックし、接続中の通信を切るよう求めます。あとで許可に戻しても、ほかのリージョンに伝わったブロックが残ることがあります。" })
          + (d.reportedFailOpen ? " " + bl({ en: "This device was installed to fail open. Once blocked, it can no longer reach DSSE Edge, so its traffic goes straight to the internet instead.",
            ja: "この端末は、DSSE Edge に届かないときは素通しにする設定でインストールされています。ブロックすると DSSE Edge に届かなくなるため、通信は直接インターネットへ出ます。" }) : ""),
        confirmLabel: bl({ en: "Block", ja: "ブロック" }), danger: true,
      });
      if (!ok || !active()) return;
    }
    deviceAdmissionNotice(host, d, enabled, "");
    // The server's sentence on the English screen; on the Japanese one, what kind of answer it was.
    const replyError = r => {
      if (deviceRefused(r)) refusal = r;
      const said = r.body && (r.body.error || r.body.message);
      return new Error(bl({ en: (typeof said === "string" && said) || ("HTTP " + r.status),
        ja: deviceRefused(r) ? deviceRefusalReason(r) : "サーバーがエラーを返しました。" }));
    };
    const identityMatches = value => typeof value === "string" && value.trim().toLowerCase() === d.identity.trim().toLowerCase();
    // Do not change admission after an unconfirmed transport operation. A retry is explicit and repeats
    // the same intended state; it never reverses a possibly applied operation as an automatic rollback.
    const transport = await apiFetch("POST", path("/admin/transport-admission/" + (enabled ? "restore" : "revoke")),
      enabled ? { identity: d.identity } : { identity: d.identity, reason: "blocked from Devices" }, "control");
    if (!active()) return;
    if (!transport.ok) throw replyError(transport);
    if (!transport.body || !matchesTenant(transport.body) || !identityMatches(transport.body.identity) ||
        transport.body[enabled ? "restored" : "revoked"] !== true ||
        (enabled && typeof transport.body.transport_revoked !== "boolean")) {
      throw new Error(bl({ en: "The transport response did not confirm the requested device state.",
        ja: "サーバーが返した内容からは、接続の変更を確かめられませんでした。" }));
    }
    transportDone = true;
    if (enabled && transport.body.transport_revoked) {
      remainingBlock = true;
      throw new Error(bl({en: "A connection block still applies to this device. Its inventory admission was not changed. Resolve the remaining block, then reload or retry.",
        ja: "この端末には、まだ接続のブロックが残っているため、一覧の状態は「許可」に戻していません。残っているブロックを解除してから、再読み込みするか、もう一度試してください。"}));
    }
    const inventory = await apiFetch("POST", path("/admin/enrolled-devices/" + encodeURIComponent(d.identity) +
      (enabled ? "/enable" : "/disable")), undefined, "control");
    if (!active()) return;
    if (!inventory.ok) throw replyError(inventory);
    const device = inventory.body && inventory.body.device;
    if (!device || !matchesTenant(inventory.body) || !identityMatches(device.identity) || device.enabled !== enabled) {
      throw new Error(bl({ en: "The inventory response did not confirm the requested device state.",
        ja: "サーバーが返した内容からは、端末の一覧の変更を確かめられませんでした。" }));
    }
  } catch (e) {
    // A refusal is said as one: the server changed nothing at that step. Only an answer that is not a refusal
    // leaves the step's outcome unknown.
    const sep = bl({ en: " ", ja: "" });
    failure = remainingBlock ? String(e.message || e)
      : refusal && !transportDone
      ? deviceRefusalReason(refusal) + sep + bl({ en: "Nothing was changed.", ja: "何も変更していません。" })
      : refusal
      ? bl({ en: "The connection change was made, but the device list refused its update.",
          ja: "接続の変更は反映されましたが、端末の一覧は更新できませんでした。" }) + sep + deviceRefusalReason(refusal, true) + sep +
        bl({ en: "Reload to check the state.", ja: "再読み込みして状態を確かめてください。" })
      : (transportDone
      ? bl({ en: "The transport change was acknowledged, but the device admission update could not be confirmed. The operation may be partly applied. Reload the state and retry when the error is resolved.",
          ja: "接続の変更は受け付けられましたが、端末の一覧の更新が反映されたかどうか、確かめられませんでした。一部だけ反映された可能性があります。再読み込みして状態を確かめ、エラーを解消してから、もう一度試してください。" })
      : bl({ en: "The transport change could not be confirmed, so the device admission update was not sent. The transport may already have changed. Reload the state and retry when the error is resolved.",
          ja: "接続の変更が反映されたかどうか確かめられなかったため、端末の一覧の更新は送っていません。接続の変更だけが反映されている可能性があります。再読み込みして状態を確かめ、エラーを解消してから、もう一度試してください。" })) + "\n" + deviceReadFailure(e);
  } finally {
    pending.delete(d.identity);
    deviceAdmissionBusy(host, d.identity, false);
  }
  if (!active()) return;
  if (failure) deviceAdmissionNotice(host, d, enabled, failure);
  else uiToast((enabled ? bl({ en: "Device allowed: ", ja: "接続を許可しました：" })
    : bl({ en: "Device blocked: ", ja: "端末をブロックしました：" })) + d.identity, "ok");
  // A refresh failure must not turn an acknowledged write into a failed mutation or discard its warning.
  try { await renderList(host); } catch (e) { uiToast(String(e), "err"); }
}

async function disableDevice(d, host) { return changeDeviceAdmission(d, host, false); }

// retryDeviceUpdate asks one device to try the offered version again. It reaches the device in its next plan.
async function retryDeviceUpdate(d, u, host) {
  const version = u.target_version;
  const ok = await uiConfirm({
    title: bl({ en: "Try " + version + " again on " + d.identity + "?", ja: d.identity + " で " + version + " への更新をもう一度試しますか？" }),
    body: bl({ en: "Only this device. It tries again when it next checks for updates.",
               ja: "対象はこの端末だけです。端末が次に更新を確かめるときに、もう一度試します。" }),
    confirmLabel: bl({ en: "Try again", ja: "再試行" }),
  });
  if (!ok) return;
  const tenant = (d.admissionContext && d.admissionContext.tenant) || d.tenant_id;
  const r = await apiFetch("POST", deviceContextPath("/admin/agent/device-updates/retry", tenant),
    { device_id: d.identity, version: version }, "control");
  if (!r.ok) {
    // A device that has not reported its CPU type is refused: which build it is offered is not known.
    const reason = r.status === 409 && r.body && r.body.code === "cpu_type_not_reported"
      ? bl({ en: "This device has not reported its CPU type yet, so the version for it is not known. Ask again after the device reports an update.",
             ja: "この端末は、プロセッサーの種類（Apple シリコンか Intel かなど）をまだ報告していないため、どのバージョンを試すか決められません。端末が更新の結果を報告してから、もう一度依頼してください。" })
      : undefined;
    uiToast(deviceFailedChange(bl({ en: "Could not ask for a retry: ", ja: "もう一度試すよう依頼できませんでした。" }), r, reason), "err");
    return;
  }
  uiToast(bl({ en: "Asked. " + d.identity + " tries " + version + " again at its next check.",
               ja: "依頼しました。" + d.identity + " は、次に確認するときに " + version + " への更新をもう一度試します。" }), "ok");
  try { await renderList(host); } catch (e) { uiToast(String(e), "err"); }
}
async function enableDevice(d, host) { return changeDeviceAdmission(d, host, true); }

// setDeviceRisk marks / clears a device's risk from its own row (no free-text id) — replaces the Device Risk
// page. "high" marks high-risk (a risk-gated policy then bites, e.g. re-auth); "none" clears it.
function deviceRiskBusy(host, identity, busy) {
  for (const row of host.querySelectorAll("[data-device-identity]")) {
    if (row.getAttribute("data-device-identity") !== identity) continue;
    for (const button of row.querySelectorAll("[data-device-risk-control]")) {
      button.disabled = busy || !!(host.__deviceAdmissionPending && host.__deviceAdmissionPending.has(identity));
    }
  }
}

function deviceRiskNotice(host, d, severity, message) {
  const notices = host.__deviceRiskNotices || (host.__deviceRiskNotices = new Map());
  const previous = notices.get(d.identity);
  if (previous) { previous.remove(); notices.delete(d.identity); }
  if (!message) return;
  const box = el("div", { class: "ui-callout ui-callout-warn", role: "alert", style: "margin-bottom:12px" }, [
    el("strong", { text: d.identity }),
    el("div", { text: message, style: "white-space:pre-wrap" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }),
      onClick: () => setDeviceRisk(d, severity, host) }),
  ]);
  (host.__deviceAdmissionMessages || host).appendChild(box);
  notices.set(d.identity, box);
}

async function setDeviceRisk(d, severity, host) {
  const pending = host.__deviceRiskPending || (host.__deviceRiskPending = new Set());
  if (pending.has(d.identity)) return;
  pending.add(d.identity);
  deviceRiskBusy(host, d.identity, true);
  deviceRiskNotice(host, d, severity, "");
  let notice = "";
  try {
    const r = await apiFetch("POST", "/admin/risk-signals", {
      entity_type: "device", entity_id: d.identity, severity, evidence_ref: "console",
    }, "control");
    // Refused: the risk is as it was, and the notice says why rather than that it may have changed.
    if (deviceRefused(r)) {
      notice = deviceRefusalReason(r) + bl({ en: " The risk was not changed.", ja: "リスクは変更していません。" });
    } else {
      if (!r.ok) throw new Error(bl({ en: String((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status)), ja: "サーバーがエラーを返しました。" }));
      const b = r.body;
      if (!b || b.entity_type !== "device" || typeof b.entity_id !== "string" ||
          b.entity_id.trim().toLowerCase() !== d.identity.trim().toLowerCase() || b.severity !== severity ||
          b.applied !== true || b.high_risk !== (severity === "high" || severity === "critical") ||
          (b.not_stored_durably !== undefined && typeof b.not_stored_durably !== "string")) {
        throw new Error(bl({ en: "The response did not confirm the requested device risk.",
          ja: "サーバーが返した内容からは、リスクの変更を確かめられませんでした。" }));
      }
      if (b.not_stored_durably && b.not_stored_durably.trim()) {
        notice = bl({ en: "Risk applied, but saving was not confirmed. Retry once the store is healthy.\n" + b.not_stored_durably,
          ja: "リスクは反映されましたが、保存されたかどうか、確かめられませんでした。保存先が復旧してから、もう一度試してください。" });
      }
    }
  } catch (e) {
    notice = bl({ en: "The risk change could not be confirmed. It may already be applied. Reload the state and retry when the error is resolved.",
      ja: "リスクの変更が反映されたかどうか、確かめられませんでした。すでに反映されている可能性があります。再読み込みして状態を確かめ、エラーを解消してから、もう一度試してください。" }) + "\n" + deviceReadFailure(e);
  } finally {
    pending.delete(d.identity);
    deviceRiskBusy(host, d.identity, false);
  }
  if (notice) deviceRiskNotice(host, d, severity, notice);
  else uiToast(severity === "none" ? bl({ en: "Risk cleared.", ja: "リスクを解除しました。" })
    : bl({ en: "Risk set: " + riskLabel(severity) + ".", ja: "リスクを「" + riskLabel(severity) + "」にしました。" }), "ok");
  try { await renderList(host); } catch (e) { uiToast(String(e), "err"); }
}

async function removeDevice(d, host) {
  const ok = await uiConfirm({
    title: bl({ en: "Remove this device?", ja: "この端末を削除しますか？" }),
    // ★ IT USED TO SAY "you would have to add the device again", AND THAT DOES NOT WORK. The removal leaves a
    // tombstone that adding is refused against; only an explicit re-enrolment grant lifts it. A dialog that
    // names the wrong remedy is worse than one that names none — it sends the operator down a path the server
    // will refuse, which is how six unusable enrolment tokens got minted for one Mac.
    body: bl({
      en: "Removes \"" + d.identity + "\" and keeps the removal in force on every DSSE Edge, so a machine still " +
          "holding this deployment's certificate for that name cannot come back. Adding the device again will " +
          "be refused until an administrator explicitly allows re-enrolment.",
      ja: "「" + d.identity + "」を削除します。この名前の証明書をまだ持っている端末が戻ってこられないよう、" +
          "すべての DSSE Edge で拒否し続けます。管理者が再登録を許可するまで、この端末は追加し直せません。",
    }),
    // "Remove", not "Remove permanently": an administrator can let the name enrol again.
    confirmLabel: bl({ en: "Remove", ja: "削除" }), danger: true,
  });
  if (!ok) return;
  await act("DELETE", "/admin/enrolled-devices/" + encodeURIComponent(d.identity), host, bl({ en: "Device removed.", ja: "端末を削除しました。" }),
    bl({ en: "Could not remove the device: ", ja: "端末を削除できませんでした。" }));
}

async function act(method, path, host, successMsg, failurePrefix) {
  try {
    // Plane is not passed: apiFetch routes CP-authored writes to the control plane from one table (app.js).
    const r = await apiFetch(method, path);
    if (!r.ok) { uiToast(deviceFailedChange(failurePrefix || "", r), "err"); return; }
    uiToast(successMsg, "ok");
    renderList(host);
  } catch (e) { uiToast(deviceFailedThrow(failurePrefix || "", e), "err"); }
}

function fmtTime(s) {
  if (!s) return "—";
  try { return window.dsseFormatTime(s); } catch (e) { return s; }
}

function postureMark(v) { return v === true ? "✓" : (v === false ? "✗" : "—"); }

// Risk severity ordering for the union-model group floor: none < medium < high < critical.
function riskRank(sev) { return ({ medium: 1, high: 2, critical: 3 })[(sev || "").trim().toLowerCase()] || 0; }
function riskMax(a, b) { return riskRank(a) >= riskRank(b) ? (a || "none") : (b || "none"); }


// postureFacts turns a device's reported posture into a fixed list of rows — one per axis, ALWAYS present.
// A missing reading reads "not reported", never blank, because "we did not measure this" and "this is fine"
// must not look the same.
function postureFacts(p) {
  p = p || {};
  const yes = bl({ en: "on", ja: "オン" });
  const no = bl({ en: "off", ja: "オフ" });
  const unknown = bl({ en: "not reported", ja: "未報告" });
  const row = (label, v) => ({
    label,
    text: v === true ? yes : v === false ? no : unknown,
    tone: v === true ? "ok" : v === false ? "warn" : "off",
  });
  // Only the axes THIS channel carries. enforcement_agent_healthy is deliberately absent: the Windows agent
  // does report it, but on the heartbeat, not in the device-runtime posture this view reads — printing "not
  // reported" for a signal the device is in fact sending would be exactly the wrong-signal problem this
  // column exists to end. The Steering column already answers "is the agent working".
  return [
    row(bl({ en: "Disk encryption", ja: "ディスク暗号化" }), p.disk_encryption_enabled),
    row(bl({ en: "Firewall", ja: "ファイアウォール" }), p.firewall_enabled),
  ];
}

// postureFactsCell renders those rows compactly for the device row.
function postureFactsCell(facts) {
  return el("div", { class: "dev-posture" }, (facts || []).map((f) =>
    el("span", { class: "dev-posture-item", title: f.label }, [
      el("span", { class: "ui-view-desc", text: f.label + bl({ en: ": ", ja: "：" }) }),
      uiBadge(f.text, f.tone),
    ])));
}
