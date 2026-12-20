"use strict";

// tenantsettings.js — the tenant's own settings. Today that is the display name and the timezone.
//
// The timezone has been settable through the API for a while and there was nowhere to set it, so in practice
// every tenant read every timestamp in UTC. A capability with no way to reach it is a capability nobody has.
//
// The preview is the point of this screen rather than decoration. A zone name is an abstraction — "Asia/Tokyo"
// tells an operator nothing about whether the log line they are looking at will now read the way they expect —
// so the same instant is shown in the chosen zone as it is chosen. Picking from a list and seeing the clock move
// is the difference between configuring something and hoping.
//
// Backend: GET/POST /admin/tenant on the CONTROL PLANE, which is not an arbitrary choice.
//
// The Console reads the tenant clock from GET /admin/session, and the front door routes the auth surface to the
// control plane while routing /admin/* to the Edge. Both planes keep their own tenant model. So a timezone
// written through the ordinary Edge route is stored, reported back correctly by that same route, and NEVER
// reaches the session — the setting looks applied and does nothing. Verified live: writing to the Edge left the
// session on UTC; writing here made it read Asia/Tokyo immediately.
//
// Write where the value is read. Anything else is a setting that silently fails.
const _TENANT_PLANE = "control";

// Zones an operator is realistically choosing between, with UTC first because it is the default and a deliberate
// answer rather than an absence. The field also accepts anything the IANA database knows — the Edge validates
// against the real zone database, so a typo is refused where it can still be seen rather than surfacing weeks
// later as a report covering the wrong day.
const _TZ_COMMON = [
  "UTC",
  "Asia/Tokyo", "Asia/Seoul", "Asia/Shanghai", "Asia/Singapore", "Asia/Kolkata", "Asia/Dubai",
  "Europe/London", "Europe/Berlin", "Europe/Paris", "Europe/Madrid",
  "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "America/Sao_Paulo",
  "Australia/Sydney", "Pacific/Auckland",
];

// The city each zone is known by. A zone set by hand that is not listed here is shown as it is stored.
const _TZ_CITY = {
  "Asia/Tokyo": { en: "Tokyo", ja: "東京" }, "Asia/Seoul": { en: "Seoul", ja: "ソウル" },
  "Asia/Shanghai": { en: "Shanghai", ja: "上海" }, "Asia/Singapore": { en: "Singapore", ja: "シンガポール" },
  "Asia/Kolkata": { en: "Kolkata", ja: "コルカタ" }, "Asia/Dubai": { en: "Dubai", ja: "ドバイ" },
  "Europe/London": { en: "London", ja: "ロンドン" }, "Europe/Berlin": { en: "Berlin", ja: "ベルリン" },
  "Europe/Paris": { en: "Paris", ja: "パリ" }, "Europe/Madrid": { en: "Madrid", ja: "マドリード" },
  "America/New_York": { en: "New York", ja: "ニューヨーク" }, "America/Chicago": { en: "Chicago", ja: "シカゴ" },
  "America/Denver": { en: "Denver", ja: "デンバー" }, "America/Los_Angeles": { en: "Los Angeles", ja: "ロサンゼルス" },
  "America/Sao_Paulo": { en: "São Paulo", ja: "サンパウロ" }, "Australia/Sydney": { en: "Sydney", ja: "シドニー" },
  "Pacific/Auckland": { en: "Auckland", ja: "オークランド" },
};

// tenantZoneLabel names a zone as a reader knows it, Tokyo (UTC+9), rather than by its database name
// (Asia/Tokyo), which is what is stored and sent. The offset is today's, so a zone with daylight saving reads as
// it is now.
function tenantZoneLabel(zone, at) {
  const z = String(zone || "").trim() || "UTC";
  const city = _TZ_CITY[z];
  if (z === "UTC" || !city) return z;
  let offset = "";
  try {
    const part = new Intl.DateTimeFormat("en-US", { timeZone: z, timeZoneName: "shortOffset" })
      .formatToParts(at || new Date()).find((p) => p.type === "timeZoneName");
    offset = part ? part.value.replace(/^GMT/, "UTC") : "";
    if (offset === "UTC") offset = "UTC+0";
  } catch (e) { offset = ""; }
  return bl(city) + (offset ? bl({ en: " (" + offset + ")", ja: "（" + offset + "）" }) : "");
}

// tenantSettingsRefusal says why a save was refused, in the reader's language.
function tenantSettingsRefusal(r) {
  const said = String((r && r.body && typeof r.body === "object" && (r.body.error || r.body.message)) || "");
  if (/not a known IANA zone/.test(said)) return bl({ en: "This time zone is not known.", ja: "このタイムゾーンは使えません。" });
  if (/display_name is invalid/.test(said)) return bl({ en: "The display name contains characters that cannot be used.", ja: "表示名に使えない文字が含まれています。" });
  if (/could not be read; no changes were saved/.test(said)) {
    return bl({ en: "The settings could not be read, so nothing was saved. Try again.", ja: "テナント設定を読み込めなかったため、保存できませんでした。もう一度試してください。" });
  }
  if (/could not be confirmed in storage/.test(said)) {
    return bl({ en: "The change could not be confirmed. Reload and check before trying again.",
                ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
  }
  // The caller is a save: a server error or no answer may have been applied, and says only that.
  if (typeof adminOutcomeUnknown === "function" && adminOutcomeUnknown(r)) return adminUnknownOutcome(r);
  if (typeof adminRefusalText === "function") return adminRefusalText(r);
  return bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" });
}

function renderTenantSettingsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Tenant settings", ja: "テナント設定" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "How this tenant is named, and the timezone its operators read times in.",
        ja: "このテナントの名前と、時刻を表示するタイムゾーンを設定します。" }) }),
    ]),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  loadTenantSettings(host, content);
}

async function loadTenantSettings(host, content) {
  uiState(host, "loading");
  const current = freshRender(host);
  let tenant;
  try {
    const r = await apiFetch("GET", "/admin/tenant", undefined, _TENANT_PLANE);
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 403
        ? bl({ en: "You don't have permission to view the tenant settings.", ja: "テナント設定を見る権限がありません。" })
        : bl({ en: "The tenant settings could not be read.", ja: "テナント設定を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadTenantSettings(host, content) });
      return;
    }
    tenant = r.body || {};
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }),
      onClick: () => loadTenantSettings(host, content) });
    return;
  }

  if (!current()) return;
  host.innerHTML = "";
  const card = el("div", { class: "ui-card" });
  if (tenant.shared_fleet_warning) card.appendChild(el("p", {role: "status", text: sharedFleetTenantWarning(tenant)}));

  // A tenant never given a name carries its identifier as its name (the server fills it in). The field shows it
  // empty rather than showing the identifier, and saving it empty keeps it as it is.
  const named = !!tenant.display_name && tenant.display_name !== tenant.tenant_id;
  const nameF = uiField({ name: "display_name", label: bl({ en: "Display name", ja: "表示名" }),
    value: named ? tenant.display_name : "", placeholder: bl({ en: "Not named yet", ja: "まだ名前がありません" }) });

  const currentZone = tenant.timezone || "UTC";
  const options = _TZ_COMMON.slice();
  if (!options.includes(currentZone)) options.unshift(currentZone); // keep a zone somebody set by hand
  const tzF = uiField({
    name: "timezone", label: bl({ en: "Timezone", ja: "タイムゾーン" }), type: "select", value: currentZone,
    options: options.map((z) => ({ value: z, label: tenantZoneLabel(z) })),
    // What it changes is the clock times are shown in. It used to promise that day boundaries ("yesterday" in a
    // report) follow it too; no screen computes a day from it today.
    hint: bl({
      en: "Times are stored in UTC. This sets the time zone the Console shows them in.",
      ja: "時刻は UTC で保存し、画面ではこのタイムゾーンで表示します。" }),
  });

  // The preview: the same instant, in the zone being chosen. A zone name means little until the clock moves.
  // ★ IN THE CONSOLE'S LANGUAGE (0.5.1 walk). It was always English ("Thursday, 10 December 2026 at 08:47:23 GMT+9
  // (GMT+9)") on a Japanese screen, with the offset printed twice.
  const preview = el("div", { class: "ui-preview", style: "margin-top:8px" });
  const paint = (zone) => {
    const now = new Date();
    let inZone, inUTC;
    try {
      inZone = tenantSettingsClock(now, zone);
      inUTC = tenantSettingsClock(now, "UTC", true);
    } catch (e) {
      preview.innerHTML = "";
      preview.appendChild(el("div", { text: bl({
        en: "This browser does not recognise that zone — the Edge will still check it against the IANA database when you save.",
        ja: "このブラウザーはこのタイムゾーンを扱えません。保存するときに、サーバー側で確かめます。" }) }));
      return;
    }
    preview.innerHTML = "";
    preview.appendChild(el("div", { text: bl({ en: "Right now, in " + tenantZoneLabel(zone) + ":", ja: tenantZoneLabel(zone) + "の現在時刻：" }) }));
    preview.appendChild(el("div", { text: inZone }));
    if (zone !== "UTC") preview.appendChild(el("div", { class: "ui-view-desc", text: bl({ en: "UTC: " + inUTC, ja: "UTC：" + inUTC }) }));
  };
  paint(currentZone);
  tzF.el.addEventListener("change", () => paint(tzF.get()));
  tzF.el.addEventListener("input", () => paint(tzF.get()));

  // Saving needs admin.tenant.write; a role that can only read these settings (Analyst, Auditor) sees them, and a
  // Save the server would refuse is shown disabled with the reason.
  const mayWrite = typeof adminSessionMay === "function" ? adminSessionMay("admin.tenant.write") : true;
  const save = el("button", { class: "ui-btn ui-btn-primary", style: "margin-top:12px",
    text: bl({ en: "Save", ja: "保存" }) });
  if (!mayWrite) {
    save.disabled = true;
    save.title = bl({ en: "You don't have permission to change the tenant settings.", ja: "テナント設定を変更する権限がありません。" });
    [nameF, tzF].forEach((f) => { const input = f.el && typeof f.el.querySelector === "function" ? f.el.querySelector("input, select") : null; if (input) input.disabled = true; });
  }
  save.addEventListener("click", async () => {
    if (!mayWrite) return;
    save.disabled = true;
    // Send the tenant back whole: the self-scoped update takes the model, and posting only the changed fields
    // would clear the rest.
    const body = Object.assign({}, tenant, { display_name: String(nameF.get() || "").trim() || tenant.display_name, timezone: tzF.get() });
    let r;
    try {
      r = await saveTenantWithFleetConfirmation("/admin/tenant", body, _TENANT_PLANE);
    } catch (e) {
      // The request may have reached the authority even when its reply was lost.
      // Keep the edit and let the operator verify the saved value before retrying.
      uiToast(bl({
        en: "Could not confirm the save. Reload to verify the setting before retrying.",
        ja: "保存できたかどうか確かめられませんでした。再読み込みして、いまの設定を確かめてから、もう一度試してください。" }), "err");
      return;
    } finally {
      save.disabled = false;
    }
    if (r.cancelled) return;
    if (!r.ok) {
      const msg = tenantSettingsRefusal(r);
      tzF.setError(msg);
      uiToast(msg, "err");
      return;
    }
    uiToast(bl({
      en: "Saved. Times across the Console now read in " + tenantZoneLabel(tzF.get()) + ".",
      ja: "保存しました。時刻を" + tenantZoneLabel(tzF.get()) + "で表示します。" }), "ok");
    // Reload so every view picks up the new zone rather than showing a mix until the next navigation.
    // Re-read the session so every other view adopts the new zone immediately. Without this the Console
    // would show a mix — this page in the new zone, everything else in the old one — until a reload, which
    // reads as the setting not having worked.
    if (typeof ensureSignedIn === "function") { await ensureSignedIn(); }
    // ensureSignedIn adopts the signed-in administrator's own zone; an operator inside an organization reads
    // that organization's (review of 2026-11-07).
    if (typeof adoptOperatedOrganizationClock === "function") { await adoptOperatedOrganizationClock(); }
    // And the header, which names the tenant: a new name stayed out of it until the page was reloaded.
    if (typeof renderTenantIndicator === "function") { renderTenantIndicator(); }
    renderTenantSettingsView(content);
  });

  card.appendChild(nameF.el);
  card.appendChild(tzF.el);
  card.appendChild(preview);
  card.appendChild(save);
  host.appendChild(card);
}

// tenantSettingsClock writes an instant in a zone, in the Console's language: a Japanese date then 8:47:23 JST, or
// Friday, 11 December 2026 at 08:47:23 GMT+9. Throws for a zone this browser does not know.
function tenantSettingsClock(at, zone, unnamed) {
  return (typeof lang !== "undefined" && lang === "ja")
    ? new Intl.DateTimeFormat("ja-JP", { timeZone: zone, year: "numeric", month: "long", day: "numeric",
        hour: "numeric", minute: "2-digit", timeZoneName: unnamed ? undefined : "short" }).format(at)
    : new Intl.DateTimeFormat("en-GB", { timeZone: zone, dateStyle: "full", timeStyle: unnamed ? "short" : "long" }).format(at);
}
