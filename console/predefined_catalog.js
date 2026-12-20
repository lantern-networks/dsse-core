"use strict";

// ---------------------------------------------------------------------------
// "Built-in Bypass List" view (the predefined catalog) — the curated set of well-known un-interceptable services (Apple push/iCloud,
// OS updates, OCSP…) that the edge no-decrypt-bypasses by DEFAULT, so they work out of the box and do not
// generate cert-pinning detection noise. Each entry carries vendor / category / risk metadata and a version.
//
// A tenant admin can OVERRIDE an individual entry — finer-grained than the all-or-nothing known-bypass toggle
// on the inspection posture:
//   - Disable: stop applying this curated bypass; the rules and the inspection settings then decide (warned: an
//     inspected pinned service may break).
//   - Restore default: clear the override (the entry is bypassed again).
// The server also takes force_inspect, which does exactly what disabled does (knownbypass drops the entry either
// way; nothing forces interception). The screen offered it as "Force-inspect", which it is not, so it offers only
// Disable and shows a saved force_inspect as disabled.
//
// Backend (edge): GET /admin/predefined-catalog, POST /admin/predefined-catalog/overrides {entry_id, mode,
// reason}, POST /admin/predefined-catalog/overrides/{id}/clear. Loaded after app.js (apiFetch / bl / escapeHtml
// in scope); app.js dispatches here for the GROUPS entry flagged custom:"catalog".
// ---------------------------------------------------------------------------

// listOff: the deployment-wide switch for the whole list is off, so no entry is bypassed whatever its own state.
function catalogModeBadge(mode, listOff) {
  const m = String(mode || "").trim();
  if (m === "force_inspect" || m === "disabled") {
    return `<span style="padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;background:#f3f4f6;color:#4b5563">${escapeHtml(bl({ en: "disabled", ja: "無効" }))}</span>`;
  }
  if (listOff) {
    return `<span style="padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;background:#f3f4f6;color:#4b5563">${escapeHtml(bl({ en: "list turned off", ja: "一覧全体がオフ" }))}</span>`;
  }
  return `<span style="padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;background:#dcfce7;color:#166534">${escapeHtml(bl({ en: "bypassed (default)", ja: "傍受しない（既定）" }))}</span>`;
}
// Overriding an entry takes admin.policy.write; a read-only role was offered the buttons and refused.
function catalogCanWrite() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) && (permissions.includes("admin.policy.write") || permissions.includes("*"));
}
// The signed feed is one document for the whole deployment: the server applies or rolls it back only for the operator
// answering for the deployment, and this screen is otherwise opened inside a tenant, where both were offered and
// always refused.
function catalogForDeployment() {
  return typeof answeringForTheDeployment === "function" && !!answeringForTheDeployment();
}
function catalogFeedWritable() {
  return catalogCanWrite() && catalogForDeployment();
}
// Overriding an entry is a tenant's own choice about its own traffic: offered inside a tenant, not to the operator
// answering for the whole deployment, who reads the list as it is shipped and applies its signed updates.
function catalogOverridesOffered() {
  return catalogCanWrite() && !catalogForDeployment();
}

// The risk an entry carries is the risk of NOT inspecting its traffic (knownbypass.Group.Risk: low, medium, high), in
// the reader's words; a value a signed update adds that this table does not know is shown as it came.
const CATALOG_RISK_WORDS = { high: { en: "High", ja: "高" }, medium: { en: "Medium", ja: "中" }, low: { en: "Low", ja: "低" } };
function catalogRiskLabel(risk) {
  const r = String(risk || "").trim();
  return CATALOG_RISK_WORDS[r] ? bl(CATALOG_RISK_WORDS[r]) : (r || "—");
}
function catalogRiskBadge(risk) {
  const r = String(risk || "").trim();
  const style = r === "high" ? "background:#fee2e2;color:#991b1b"
    : r === "medium" ? "background:#fef3c7;color:#92400e"
    : "background:#e5e7eb;color:#374151";
  return `<span style="padding:1px 6px;border-radius:4px;white-space:nowrap;${style}">${escapeHtml(catalogRiskLabel(r))}</span>`;
}

// catalogDiff compares two versions of the list by entry id: the entries added, the entries taken out, and for an
// entry in both, the host names added and taken out and a change of risk. Older and newer are entry arrays.
function catalogDiff(older, newer) {
  const byID = (rows) => new Map((Array.isArray(rows) ? rows : []).map((e) => [String(e.id), e]));
  const was = byID(older), now = byID(newer);
  const patterns = (e) => (Array.isArray(e.patterns) ? e.patterns : []);
  const added = [], removed = [], changed = [];
  for (const [id, e] of now) if (!was.has(id)) added.push(e);
  for (const [id, e] of was) if (!now.has(id)) removed.push(e);
  for (const [id, e] of now) {
    const before = was.get(id);
    if (!before) continue;
    const gone = patterns(before).filter((p) => !patterns(e).includes(p));
    const plus = patterns(e).filter((p) => !patterns(before).includes(p));
    const risk = String(before.risk || "") !== String(e.risk || "") ? { from: before.risk || "", to: e.risk || "" } : null;
    if (gone.length || plus.length || risk) changed.push({ entry: e, added: plus, removed: gone, risk });
  }
  return { added, removed, changed };
}
function catalogDiffSummary(d) {
  const parts = [];
  if (d.added.length) parts.push(bl({ en: d.added.length + " added", ja: "追加" + d.added.length + "件" }));
  if (d.removed.length) parts.push(bl({ en: d.removed.length + " removed", ja: "削除" + d.removed.length + "件" }));
  if (d.changed.length) parts.push(bl({ en: d.changed.length + " changed", ja: "変更" + d.changed.length + "件" }));
  return parts.length ? parts.join(bl({ en: ", ", ja: "、" })) : bl({ en: "no change", ja: "違いなし" });
}
// catalogPreviousVersion: what a version in the history is compared with — the next older version applied, or, for
// the oldest, the list this release ships (st.builtin) when it is older. null when there is nothing to compare with.
function catalogPreviousVersion(st, versions, version) {
  const older = versions.filter((h) => h.catalog_version < version).sort((a, b) => b.catalog_version - a.catalog_version)[0];
  if (older) return { version: older.catalog_version, entries: older.entries, builtin: false };
  const b = st && st.builtin;
  if (b && Number.isSafeInteger(b.version) && b.version < version && Array.isArray(b.entries)) return { version: b.version, entries: b.entries, builtin: true };
  return null;
}
// openCatalogDiff shows what one version changed, entry by entry, by the names the list itself uses.
function openCatalogDiff(h, prev) {
  const d = catalogDiff(prev.entries, h.entries);
  const section = (title, rows) => rows.length ? [el("div", { class: "ui-field-label", text: title }), el("ul", { style: "margin:0 0 10px 18px" }, rows)] : [];
  const li = (e, detail) => el("li", {}, [el("strong", { text: catalogEntryName(e), title: String(e.id || "") }), detail ? el("div", { class: "ui-view-desc", text: detail }) : null]);
  const hosts = (list) => list.join(", ");
  const body = [el("p", { class: "ui-view-desc", text: prev.builtin
    ? bl({ en: "Compared with the built-in list (v" + prev.version + ").", ja: "組み込みの一覧（v" + prev.version + "）と比べた違いです。" })
    : bl({ en: "Compared with v" + prev.version + ".", ja: "v" + prev.version + " と比べた違いです。" }) })];
  body.push(...section(bl({ en: "Added", ja: "追加した項目" }), d.added.map((e) => li(e, hosts(Array.isArray(e.patterns) ? e.patterns : [])))));
  body.push(...section(bl({ en: "Removed", ja: "削除した項目" }), d.removed.map((e) => li(e, ""))));
  body.push(...section(bl({ en: "Changed", ja: "変更した項目" }), d.changed.map((c) => li(c.entry, [
    c.added.length ? bl({ en: "Host names added: ", ja: "追加したホスト名：" }) + hosts(c.added) : "",
    c.removed.length ? bl({ en: "Host names removed: ", ja: "削除したホスト名：" }) + hosts(c.removed) : "",
    c.risk ? bl({ en: "Risk: ", ja: "リスク：" }) + catalogRiskLabel(c.risk.from) + " → " + catalogRiskLabel(c.risk.to) : "",
  ].filter(Boolean).join(bl({ en: " · ", ja: "　" }))))));
  if (!d.added.length && !d.removed.length && !d.changed.length) body.push(el("p", { class: "ui-view-desc", text: bl({ en: "No entry changed.", ja: "項目に違いはありません。" }) }));
  const m = uiModal({ title: bl({ en: "What v" + h.catalog_version + " changed", ja: "v" + h.catalog_version + " の変更点" }), body,
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })] });
  return m;
}

function renderPredefinedCatalogView(content) {
  content.innerHTML = "";
  const h = document.createElement("h2");
  h.className = "group-title";
  h.textContent = bl({ en: "Built-in Bypass List", ja: "傍受しないサイト（組み込み）" });
  content.appendChild(h);
  const d = document.createElement("p");
  d.className = "group-desc";
  d.textContent = catalogForDeployment() ? bl({
    en: "The curated set of well-known un-interceptable services (Apple push/iCloud, OS updates, OCSP) that DSSE Edge " +
      "does not intercept by default, so they work out of the box and do not flood the Sites to Bypass recommendations. " +
      "Each tenant can disable entries for itself, inside the tenant. The signed updates below apply to the whole deployment.",
    ja: "傍受すると動かなくなる、よく知られたサービス（Apple のプッシュ通知や iCloud、OS の更新、OCSP など）を、最初から傍受しないようにした一覧です。" +
      "これらのサービスは設定しなくても動き、「傍受しないサイト」の候補にも挙がりません。" +
      "項目ごとの無効化は、テナントに入って、テナントごとに行います。下の署名付きの更新は、配備全体に反映されます。",
  }) : bl({
    en: "The curated set of well-known un-interceptable services (Apple push/iCloud, OS updates, OCSP) that DSSE Edge " +
      "does not intercept by default, so they work out of the box and do not flood the Sites to Bypass recommendations. " +
      "Disable an entry to stop excluding it here: Internet Access rules and Inspection Settings then decide, and an " +
      "intercepted pinned service may break. Restore default to stop intercepting it again.",
    ja: "傍受すると動かなくなる、よく知られたサービス（Apple のプッシュ通知や iCloud、OS の更新、OCSP など）を、最初から傍受しないようにした一覧です。" +
      "これらのサービスは設定しなくても動き、「傍受しないサイト」の候補にも挙がりません。" +
      "項目ごとに「無効化」を選ぶと、この一覧による除外をやめ、「インターネットアクセス」のルールと「傍受の設定」に従います。傍受されると、そのサービスが動かなくなることがあります。「既定に戻す」と、また傍受しなくなります。",
  });
  content.appendChild(d);

  const bar = document.createElement("div");
  bar.style.cssText = "margin:8px 0;display:flex;gap:8px;align-items:center";
  const reloadBtn = document.createElement("button");
  reloadBtn.textContent = bl({ en: "Reload", ja: "再読み込み" });
  bar.appendChild(reloadBtn);
  const ver = document.createElement("span");
  ver.className = "group-desc";
  ver.style.marginLeft = "8px";
  bar.appendChild(ver);
  content.appendChild(bar);

  const container = document.createElement("div");
  content.appendChild(container);

  // Signed feed section: status + apply a vendor-signed catalog + rollback.
  const feedHeader = document.createElement("h3");
  feedHeader.textContent = bl({ en: "Signed catalog feed", ja: "署名付きの更新" });
  feedHeader.style.cssText = "margin-top:24px";
  content.appendChild(feedHeader);
  const feedDesc = document.createElement("p");
  feedDesc.className = "group-desc";
  feedDesc.textContent = bl({
    en: "The vendor ships the catalog as a signed feed (ed25519). Applying a newer signed feed replaces the " +
      "built-in default; an invalid/expired/older feed is rejected and the current catalog is kept. Applying a feed " +
      "and rolling back to a prior version affect the whole deployment, so only the operator does them; entry overrides affect only the selected organization.",
    ja: "提供元は、この一覧の更新を署名付き（ed25519）で配布します。新しい更新を適用すると、組み込みの一覧が置き換わります。" +
      "署名が正しくない更新、期限切れの更新、古い更新は受け付けず、いまの一覧をそのまま使います。" +
      "更新の適用や、前のバージョンに戻す操作は配備全体に反映されるため、オペレーターだけが行えます。項目ごとの変更は、選択中のテナントだけに反映されます。",
  });
  content.appendChild(feedDesc);
  const feedContainer = document.createElement("div");
  content.appendChild(feedContainer);

  const message = document.createElement("p");
  message.className = "group-desc";
  bar.after(message);
  const view = catalogView(content, container, ver, feedContainer, reloadBtn, message);
  container._catalogView = feedContainer._catalogView = view;
  reloadBtn.addEventListener("click", view.load);
  view.load();
}

// ★ THE BUILT-IN ENTRIES IN THE READER'S WORDS (0.5.2 walk, 2026-12-11). The list showed each entry by its catalog
// key (apple_push), its category key (software_update) and the catalog's engineering note in English, and the
// source as "builtin". Entries a signed update adds that this table does not know keep what the update says.
const CATALOG_ENTRY_WORDS = {
  apple_push: { name: { en: "Apple Push Notification service (APNs)", ja: "Apple のプッシュ通知（APNs）" }, what: { en: "Notifications to Apple devices.", ja: "Apple の端末への通知です。" } },
  apple_software_update: { name: { en: "Apple software updates", ja: "Apple のソフトウェアの更新" }, what: { en: "Updates to macOS and other Apple software, and iTunes media.", ja: "macOS などの更新と、iTunes のメディアの配信です。" } },
  apple_app_store: { name: { en: "App Store, Game Center and iWork", ja: "App Store・Game Center・iWork" }, what: { en: "", ja: "" } },
  apple_certificate_validation: { name: { en: "Apple certificate checks (OCSP/CRL)", ja: "Apple の証明書の確認（OCSP・CRL）" }, what: { en: "Checks that a certificate has not been revoked.", ja: "証明書が失効していないかを確かめる通信です。" } },
  apple_code_signing_timestamp: { name: { en: "Apple code-signing timestamps", ja: "Apple のコード署名のタイムスタンプ" }, what: { en: "Used by codesign --timestamp; inspected, no Developer ID signature can be made on the Mac.", ja: "codesign --timestamp が使う通信です。傍受すると、その Mac で Developer ID の署名ができなくなります。" } },
  apple_notarization_gatekeeper: { name: { en: "Apple notarization (Gatekeeper)", ja: "Apple の公証（Gatekeeper）" }, what: { en: "Used by stapler and when an app is opened for the first time.", ja: "stapler と、アプリを初めて開くときの確認が使う通信です。" } },
  apple_account_id: { name: { en: "Apple Account sign-in", ja: "Apple アカウントのサインイン" }, what: { en: "", ja: "" } },
  apple_icloud: { name: { en: "iCloud (including Private Relay)", ja: "iCloud（プライベートリレーを含む）" }, what: { en: "", ja: "" } },
  apple_device_management: { name: { en: "Apple device management (ABM/ASM, MDM, VPP)", ja: "Apple の端末管理（ABM・ASM・MDM・VPP）" }, what: { en: "", ja: "" } },
  apple_time: { name: { en: "Apple time synchronisation", ja: "Apple の時刻合わせ" }, what: { en: "", ja: "" } },
  apple_captive_dns: { name: { en: "Apple captive portal detection and DNS", ja: "Apple のキャプティブポータルの検出と DNS" }, what: { en: "", ja: "" } },
  apple_other_services: { name: { en: "Other Apple services", ja: "Apple のそのほかのサービス" }, what: { en: "Services Apple lists in its guidance for enterprise networks.", ja: "Apple が企業ネットワーク向けの案内で挙げているサービスです。" } },
  windows_update: { name: { en: "Windows Update and Delivery Optimization", ja: "Windows Update と配信の最適化" }, what: { en: "Large update downloads. Microsoft 365 sign-in is not included.", ja: "大きな更新ファイルの配信です。Microsoft 365 のサインインは含みません。" } },
  google_chrome_account_manager: { name: { en: "Chrome account sign-in", ja: "Chrome のアカウントのサインイン" }, what: { en: "Inspected, Chrome can keep re-checking the profile and Gmail sign-in can fail.", ja: "傍受すると、Chrome のプロファイルの確認が繰り返されたり、Gmail にサインインできなかったりすることがあります。" } },
  github_asset_cdn: { name: { en: "GitHub CDN (githubassets.com)", ja: "GitHub の CDN（githubassets.com）" }, what: { en: "It cannot be inspected. The rest of GitHub, github.com included, is inspected.", ja: "傍受できない通信です。github.com など、GitHub のほかの通信は傍受します。" } },
  ca_certificate_validation: { name: { en: "Certificate checks by public CAs (OCSP/CRL)", ja: "パブリック CA の証明書の確認（OCSP・CRL）" }, what: { en: "Inspected, the checks of the inspection certificates themselves stop.", ja: "傍受すると、傍受用の証明書の確認が止まります。" } },
  fido2_passkey_hybrid_cable: { name: { en: "Passkeys across devices (FIDO2 hybrid transport)", ja: "端末をまたぐパスキー（FIDO2 ハイブリッド方式）" }, what: { en: "Relays a sign-in made with a QR code and a phone; inspected, that sign-in fails.", ja: "QR コードとスマートフォンでサインインするときの中継です。傍受すると、このサインインができなくなります。" } },
};
const CATALOG_CATEGORY_WORDS = {
  push: { en: "Notifications", ja: "通知" }, software_update: { en: "Software updates", ja: "ソフトウェアの更新" },
  app_store: { en: "App stores", ja: "アプリストア" }, certificate_validation: { en: "Certificate checks", ja: "証明書の確認" },
  identity: { en: "Accounts", ja: "アカウント" }, push_and_storage: { en: "Notifications and storage", ja: "通知とストレージ" },
  device_management: { en: "Device management", ja: "端末の管理" }, time: { en: "Time", ja: "時刻" },
  connectivity: { en: "Connectivity checks", ja: "接続の確認" }, other: { en: "Other", ja: "その他" },
  authentication: { en: "Sign-in", ja: "サインイン" }, developer_platform: { en: "Developer services", ja: "開発者向けのサービス" },
};
function catalogEntryName(e) { const w = CATALOG_ENTRY_WORDS[e.id]; return w ? bl(w.name) : (e.name || e.id); }
function catalogEntryWhat(e) { const w = CATALOG_ENTRY_WORDS[e.id]; return w ? bl(w.what) : (e.description || ""); }
function catalogCategoryLabel(c) { return CATALOG_CATEGORY_WORDS[c] ? bl(CATALOG_CATEGORY_WORDS[c]) : (c || ""); }
// The vendor column is the catalog's own text; the one entry that is not a proper noun is said in the reader's words.
const CATALOG_VENDOR_WORDS = { "Public CAs": { en: "Public CAs", ja: "パブリック CA" } };
function catalogVendorLabel(v) { return CATALOG_VENDOR_WORDS[v] ? bl(CATALOG_VENDOR_WORDS[v]) : (v || "—"); }
function catalogSourceLabel(src) {
  return src === "builtin" ? bl({ en: "built in", ja: "組み込み" }) : src === "feed" ? bl({ en: "signed update", ja: "署名付きの更新" }) : src;
}

function paintCatalogFeed(container, st) {
  const source = String(st.source || "builtin");
  const staleBadge = st.stale ? ` <span style="padding:1px 6px;border-radius:4px;background:#fef3c7;color:#92400e">${escapeHtml(bl({ en: "stale (last-known-good)", ja: "期限切れ（最後に正常だったバージョンを使用中）" }))}</span>` : "";
  const hist = Array.isArray(st.history) ? st.history : [];
  // Deduplicate history by catalog_version (newest applied_at wins) for the rollback list.
  const byVer = {};
  hist.forEach((h) => { byVer[h.catalog_version] = h; });
  const versions = Object.values(byVer).sort((a, b) => b.catalog_version - a.catalog_version);
  const curVer = st.current ? st.current.catalog_version : null;
  // Applying and rolling back are offered only where the server accepts them (catalogFeedWritable); elsewhere the
  // status and history are shown as they are.
  const writable = catalogFeedWritable();
  const histRows = versions.map((h) => {
    const isCur = h.catalog_version === curVer;
    const action = isCur
      ? `<span class="group-desc">${escapeHtml(bl({ en: "current", ja: "使用中" }))}</span>`
      : writable ? `<button data-rollback="${escapeHtml(String(h.catalog_version))}">${escapeHtml(bl({ en: "Roll back", ja: "戻す" }))}</button>` : "";
    // What this version changed from the one before it (or from the built-in list, for the first update).
    const prev = catalogPreviousVersion(st, versions, h.catalog_version);
    const changes = prev
      ? `${escapeHtml(catalogDiffSummary(catalogDiff(prev.entries, h.entries)))} <button data-diff="${escapeHtml(String(h.catalog_version))}">${escapeHtml(bl({ en: "Show changes", ja: "違いを見る" }))}</button>`
      : `<span class="group-desc">—</span>`;
    return `<tr><td>v${escapeHtml(String(h.catalog_version))}</td><td>${escapeHtml(h.signing_key_id || "")}</td><td>${escapeHtml(h.applied_at ? uiWhen(h.applied_at) : "")}</td><td>${changes}</td><td>${action}</td></tr>`;
  }).join("");

  container.innerHTML =
    `<p><strong>${escapeHtml(bl({ en: "List in use:", ja: "使用中の一覧：" }))}</strong> ${escapeHtml(catalogSourceLabel(source))} · ` +
    `<strong>${escapeHtml(bl({ en: "version:", ja: "バージョン：" }))}</strong> v${escapeHtml(String(st.catalog_version != null ? st.catalog_version : "?"))}${staleBadge}</p>` +
    (writable ? `<p class="group-desc">${escapeHtml(bl({ en: "Paste a vendor-signed feed envelope (JSON) and apply:", ja: "提供元が署名した更新（JSON）を貼り付けて適用します。" }))}</p>` +
      `<textarea id="feed-envelope" rows="5" style="width:100%;font-family:monospace;font-size:12px" placeholder='{"type":"predefined_catalog_feed", ...}'></textarea>` +
      `<div style="margin:6px 0"><button id="feed-apply"><strong>${escapeHtml(bl({ en: "Apply signed feed", ja: "署名付きの更新を適用" }))}</strong></button></div>` : "") +
    (versions.length ? `<table class="data-table"><thead><tr>` +
      `<th>${escapeHtml(bl({ en: "Version", ja: "バージョン" }))}</th><th>${escapeHtml(bl({ en: "Signer", ja: "署名鍵" }))}</th><th>${escapeHtml(bl({ en: "Applied", ja: "適用日時" }))}</th><th>${escapeHtml(bl({ en: "Changes from the version before", ja: "前のバージョンとの違い" }))}</th><th>${escapeHtml(writable ? bl({ en: "Action", ja: "操作" }) : "")}</th>` +
      `</tr></thead><tbody>${histRows}</tbody></table>` : "");

  const applyBtn = container.querySelector("#feed-apply");
  if (applyBtn) applyBtn.addEventListener("click", () => applyFeed(container));
  container.querySelectorAll("button[data-rollback]").forEach((b) => {
    b.addEventListener("click", () => rollbackFeed(parseInt(b.dataset.rollback, 10), container));
  });
  container.querySelectorAll("button[data-diff]").forEach((b) => {
    b.addEventListener("click", () => {
      const h = versions.find((x) => x.catalog_version === parseInt(b.dataset.diff, 10));
      const prev = h && catalogPreviousVersion(st, versions, h.catalog_version);
      if (prev) openCatalogDiff(h, prev);
    });
  });
}

async function applyFeed(container) {
  const ta = container.querySelector("#feed-envelope");
  const txt = (ta && ta.value || "").trim();
  if (!txt) { uiToast(bl({ en: "Paste a signed feed envelope first.", ja: "署名付きの更新を貼り付けてください。" }), "err"); return; }
  let env;
  try { env = JSON.parse(txt); } catch (e) { uiToast(bl({ en: "Not valid JSON.", ja: "JSON として読み取れません。" }), "err"); return; }
  if (!catalogEnvelope(env)) { uiToast(bl({ en: "A valid signed catalog envelope is required.", ja: "署名付きの更新として正しい形式ではありません。" }), "err"); return; }
  const view = container._catalogView;
  if (await view.write("/admin/predefined-catalog/feed", env, "deployment", a => catalogApplied(a) && catalogSameEnvelope(a.envelope, env))) {
    ta.value = "";
    await view.load();
  }
}

async function rollbackFeed(version, container) {
  if (!(await uiConfirm({
    title: bl({ en: "Roll back the catalog to v" + version + "?", ja: "一覧を v" + version + " に戻しますか？" }),
    confirmLabel: bl({ en: "Roll back", ja: "戻す" }),
  }))) return;
  const view = container._catalogView;
  const target = view.feed()?.history?.filter(h => h.catalog_version === version).at(-1);
  if (!target) return;
  if (await view.write("/admin/predefined-catalog/feed/rollback", { catalog_version: version }, "deployment",
      a => catalogApplied(a) && a.catalog_version === version && catalogSameEnvelope(a.envelope, target.envelope))) await view.load();
}

// listOff (optional): the deployment-wide switch that turns the whole list off, read from Inspection Settings; true
// only when it is known to be off.
function paintCatalog(container, ver, doc, listOff) {
  if (ver) ver.textContent = bl({ en: "catalog version ", ja: "一覧のバージョン：" }) + String(doc.version != null ? doc.version : "?");
  const entries = Array.isArray(doc.entries) ? doc.entries : [];
  // From the whole deployment the list is read as shipped: one tenant's overrides are not the deployment's state.
  const forDeployment = catalogForDeployment();
  const overrides = Object.create(null);
  if (!forDeployment) (Array.isArray(doc.overrides) ? doc.overrides : []).forEach((o) => { overrides[String(o.entry_id)] = String(o.mode || ""); });

  if (entries.length === 0) {
    container.innerHTML = `<p class="group-desc">${escapeHtml(bl({ en: "(empty catalog)", ja: "一覧は空です。" }))}</p>`;
    return;
  }

  const canWrite = catalogOverridesOffered();
  const rows = entries.map((e) => {
    const id = String(e.id || "");
    const mode = overrides[id] || "";
    const patterns = Array.isArray(e.patterns) ? e.patterns : [];
    const patternList = patterns.map((p) => `<code>${escapeHtml(p)}</code>`).join("<br>");
    let actions = "";
    if (!canWrite) {
      actions = "";
    } else if (mode === "") {
      actions = `<button data-act="disabled" data-id="${encodeURIComponent(id)}">${escapeHtml(bl({ en: "Disable", ja: "無効化" }))}</button>`;
    } else {
      actions = `<button data-act="clear" data-id="${encodeURIComponent(id)}">${escapeHtml(bl({ en: "Restore default", ja: "既定に戻す" }))}</button>`;
    }
    return `<tr>
      <td><strong title="${escapeHtml(id)}">${escapeHtml(catalogEntryName(e))}</strong><br><span class="group-desc">${escapeHtml(catalogEntryWhat(e))}</span></td>
      <td>${escapeHtml(catalogVendorLabel(e.vendor))}<br><span class="group-desc">${escapeHtml(catalogCategoryLabel(e.category))}</span></td>
      <td>${catalogRiskBadge(e.risk)}</td>
      <td style="font-size:12px">${patternList}</td>
      <td class="nowrap">${catalogModeBadge(mode, listOff)}</td>
      ${canWrite ? `<td class="nowrap">${actions}</td>` : ""}
    </tr>`;
  }).join("");

  const offNote = listOff ? `<p class="group-desc" role="note">${escapeHtml(bl({ en: "The whole list is turned off for the deployment, so none of these entries is excluded from interception now. It is switched on the \"Operating-system and certificate traffic\" row of Internet Access.", ja: "配備全体で一覧がオフになっているため、いまはどの項目も傍受の対象から外していません。オンにするには、「インターネットアクセス」の「OS と証明書確認の通信」の行で切り替えます。" }))}</p>` : "";
  container.innerHTML = offNote + `<table class="data-table">
    <colgroup><col class="c-entry"><col class="c-vendor"><col class="c-risk"><col class="c-patterns"><col class="c-state">${canWrite ? `<col class="c-actions">` : ""}</colgroup>
    <thead><tr>
      <th>${escapeHtml(bl({ en: "Entry", ja: "項目" }))}</th>
      <th>${escapeHtml(bl({ en: "Vendor / Category", ja: "ベンダー／分類" }))}</th>
      <th title="${escapeHtml(bl({ en: "The risk of not inspecting this traffic", ja: "この通信を傍受しないことのリスク" }))}">${escapeHtml(bl({ en: "Risk", ja: "リスク" }))}</th>
      <th>${escapeHtml(bl({ en: "Patterns", ja: "パターン" }))}</th>
      <th>${escapeHtml(bl({ en: "State", ja: "状態" }))}</th>
      ${canWrite ? `<th>${escapeHtml(bl({ en: "Actions", ja: "操作" }))}</th>` : ""}
    </tr></thead>
    <tbody>${rows}</tbody></table>`;

  container.querySelectorAll("button[data-act]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const act = btn.dataset.act;
      const id = decodeURIComponent(btn.dataset.id);
      if (act === "clear") {
        clearCatalogOverride(id, container, ver);
      } else {
        setCatalogOverride(id, act, container, ver);
      }
    });
  });
}

// Disabling an entry (and a legacy force_inspect, which the server treats the same) stops excluding it here; the rules
// and the inspection settings then decide, and an intercepted pinned service may break. Asked first.
async function setCatalogOverride(id, mode, container, ver) {
  if (mode === "force_inspect" || mode === "disabled") {
    if (!(await uiConfirm({
      title: bl({ en: "Disable this entry?", ja: "この項目を無効にしますか？" }),
      body: bl({
        en: "This tenant stops excluding the entry from interception. Whether it is intercepted is then decided by the Internet Access rules and Inspection Settings, and if it is, the service may break: it pins its certificate to refuse interception.",
        ja: "このテナントでは、この項目を傍受の対象から外さなくなります。傍受するかどうかは「インターネットアクセス」のルールと「傍受の設定」で決まります。このサービスは証明書ピンニングで傍受を拒むため、傍受すると動かなくなることがあります。",
      }),
      confirmLabel: bl({ en: "Disable", ja: "無効化" }),
      danger: true,
    }))) return;
  }
  const view = container._catalogView;
  if (await view.write("/admin/predefined-catalog/overrides", { entry_id: id, mode }, "tenant",
      o => catalogOverride(o) && o.entry_id === id && o.mode === mode)) await view.load();
}

async function clearCatalogOverride(id, container, ver) {
  const view = container._catalogView;
  if (await view.write("/admin/predefined-catalog/overrides/" + encodeURIComponent(id) + "/clear", {}, "tenant",
      o => catalogObject(o) && o.entry_id === id && typeof o.cleared === "boolean")) await view.load();
}

// Verify API shape and context before making an editable view. This is response
// validation, not a replacement for the server's signature or permission checks.
function catalogObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function catalogText(v) { return typeof v === "string" && v.trim() !== ""; }
function catalogVersion(v) { return Number.isSafeInteger(v) && v > 0; }
function catalogSame(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((v, i) => catalogSame(v, b[i]));
  if (!catalogObject(a) || !catalogObject(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every(k => Object.hasOwn(b, k) && catalogSame(a[k], b[k]));
}
function catalogEntries(rows) {
  if (!Array.isArray(rows) || !rows.length) return false;
  const ids = new Set();
  return rows.every(e => {
    if (!catalogObject(e) || !catalogText(e.id) || e.id.trim() !== e.id || ids.has(e.id)) return false;
    ids.add(e.id);
    return ["name", "vendor", "category", "risk", "description"].every(k => e[k] === undefined || typeof e[k] === "string") &&
      (e.patterns === undefined || e.patterns === null || Array.isArray(e.patterns) && e.patterns.every(p => typeof p === "string"));
  });
}
function catalogOverride(o, requireTimestamp = true) {
  return catalogObject(o) && catalogText(o.entry_id) && ["force_inspect", "disabled"].includes(o.mode) &&
    (o.reason === undefined || typeof o.reason === "string") &&
    ((!requireTimestamp && (o.updated_at === undefined || o.updated_at === "")) || catalogText(o.updated_at) && Number.isFinite(Date.parse(o.updated_at)));
}
function catalogDocument(d) {
  if (!catalogObject(d) || !catalogVersion(d.version) || !["builtin", "feed"].includes(d.source) || !catalogEntries(d.entries) || !Array.isArray(d.overrides)) return false;
  const ids = new Set();
  // Overrides for entries absent from the currently selected feed are legitimate.
  return d.overrides.every(o => { if (!catalogOverride(o, false) || ids.has(o.entry_id)) return false; ids.add(o.entry_id); return true; });
}
function catalogEnvelope(e) {
  return catalogObject(e) && e.type === "predefined_catalog_feed" && e.status === "active" &&
    ["version", "signing_key_id", "checksum", "signature"].every(k => catalogText(e[k])) &&
    ["created_at", "expires_at"].every(k => e[k] === undefined || e[k] === "" || typeof e[k] === "string" && Number.isFinite(Date.parse(e[k]))) &&
    (e.metadata === undefined || e.metadata === null || catalogObject(e.metadata)) &&
    catalogObject(e.payload) && catalogVersion(e.payload.version) && catalogEntries(e.payload.entries);
}
function catalogApplied(a) {
  return catalogObject(a) && catalogEnvelope(a.envelope) && catalogVersion(a.catalog_version) &&
    a.catalog_version === a.envelope.payload.version && catalogSame(a.entries, catalogMaterializedEntries(a.envelope.payload.entries)) &&
    a.envelope_version === a.envelope.version && a.signing_key_id === a.envelope.signing_key_id &&
    a.created_at === (a.envelope.created_at || "") && a.expires_at === (a.envelope.expires_at || "") &&
    catalogText(a.applied_at) && Number.isFinite(Date.parse(a.applied_at));
}
function catalogFeedStatus(s) {
  if (!catalogObject(s) || !catalogVersion(s.catalog_version) || typeof s.stale !== "boolean" ||
      !(s.history === null || Array.isArray(s.history))) return false;
  const history = s.history || [];
  if (s.source === "builtin") return s.current === null && !s.stale && history.length === 0;
  return s.source === "feed" && catalogApplied(s.current) && s.catalog_version === s.current.catalog_version &&
    history.length > 0 && history.every(catalogApplied) && catalogSame(s.current, history[history.length - 1]);
}
function catalogContext(r, tenant, scope) {
  const b = r && r.body;
  if (!r || !r.ok || r.status !== 200 || !catalogObject(b) || b.tenant_id !== tenant || b.scope !== scope) throw new Error("invalid context");
  return b.data;
}
function catalogMessage(kind) {
  if (kind === "changed") return bl({ en: "The organization changed. Reload before continuing.", ja: "テナントが切り替わりました。再読み込みしてから操作してください。" });
  if (kind === "unknown") return bl({ en: "Could not confirm the result. Your input is retained. Reload and check the saved state before trying again.", ja: "反映されたかどうか確かめられませんでした。入力した内容は残っています。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
  return bl({ en: "Could not verify the catalog response. Reload to try again.", ja: "一覧を正しく読み込めませんでした。再読み込みしてください。" });
}
// catalogRefusal: the server answered with a refusal, so nothing changed. It was reported as a result that could not
// be confirmed. An English reader keeps the server's sentence; a Japanese reader is told what it means.
function catalogRefusal(r) {
  const said = r && catalogObject(r.body) && typeof r.body.error === "string" ? r.body.error : "";
  const status = r ? r.status : 0;
  const feed = status === 400 ? catalogFeedRefusal(said) : null;
  if (feed) return bl(feed);
  const words = /one document for this deployment/.test(said) ? { en: said, ja: "この一覧の更新は配備全体に反映されるため、テナントに入っていないオペレーターだけが行えます。" }
    : status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to do this.", ja: "この操作をする権限がありません。" }
    : { en: "The change was refused.", ja: "サーバーが受け付けませんでした。" };
  return bl({ en: said || words.en, ja: words.ja });
}
// catalogFeedRefusal: why the server refused a signed update or a roll back (catalogfeed.Apply / Rollback and
// signedconfig.Validate), in words for both readers; the server's sentence names its own fields. null for any other
// refusal. Nothing was changed in each case: the list in use stays as it was.
function catalogFeedRefusal(said) {
  const notApplied = { en: "Not applied: ", ja: "適用できませんでした。" };
  const applied = (en, ja) => ({ en: notApplied.en + en, ja: notApplied.ja + ja });
  let m;
  if (/^(read|parse) feed envelope/.test(said)) {
    return applied("this is not a signed catalog update.", "署名付きの更新として正しい形式ではありません。");
  }
  if (/^feed validation failed/.test(said) && / expired at /.test(said)) {
    return applied("this update has expired.", "この更新は有効期限が切れています。");
  }
  if (/^feed validation failed/.test(said)) {
    return applied("its signature or its contents are not valid.", "署名か内容が正しくありません。");
  }
  if ((m = /feed catalog version (\d+) is not newer than the applied version (\d+)/.exec(said))) {
    return applied("this update (v" + m[1] + ") is not newer than the version in use (v" + m[2] + "). To go back to an earlier version, use Roll back.",
      "この更新（v" + m[1] + "）は、使用中のバージョン（v" + m[2] + "）と同じか、それより前のものです。前のバージョンに戻すには、そのバージョンの行で「戻す」を選んでください。");
  }
  if ((m = /catalog version (-?\d+) is not in the feed history/.exec(said))) {
    return { en: "v" + m[1] + " is not in the history. Reload the list.", ja: "v" + m[1] + " は履歴に見つかりませんでした。一覧を再読み込みしてください。" };
  }
  return null;
}
// catalogListOff reads the deployment-wide switch that turns the whole list off. The state column said "bypassed"
// for every entry while it was off. Best effort: an answer that cannot be read leaves the column as it was.
async function catalogListOff() {
  try {
    const r = await apiFetch("GET", "/admin/inspection-posture");
    return !!(r && r.ok && catalogObject(r.body) && r.body.known_bypass_enabled === false);
  } catch (_) { return false; }
}
function catalogView(content, container, ver, feedContainer, reloadButton, message) {
  const fresh = freshRender(content);
  const current = () => fresh() && content.isConnected !== false && container.isConnected !== false && feedContainer.isConnected !== false;
  const selection = () => typeof operateTenant === "string" ? operateTenant : "";
  let loaded = false, pending = false, tenant = "", selected = "", revision = 0, feed = null;
  const active = n => loaded && current() && revision === n && selection() === selected;
  const lock = () => {
    reloadButton.disabled = pending;
    for (const host of [container, feedContainer]) host.querySelectorAll("button,textarea").forEach(b => { b.disabled = pending || !loaded; });
  };
  const fail = kind => { loaded = false; if (current()) { message.textContent = catalogMessage(kind); message.setAttribute("role", "alert"); lock(); } };
  const owner = r => r && r.ok && r.status === 200 && catalogObject(r.body) && catalogText(r.body.tenant_id) ? r.body.tenant_id : "";
  const path = p => p + "?scoped=1&expected_tenant_id=" + encodeURIComponent(tenant);
  const load = async () => {
    if (pending || !current()) return;
    loaded = false; feed = null; const stamp = ++revision, chosen = selection();
    const draft = feedContainer.querySelector("#feed-envelope")?.value || "";
    message.textContent = bl({ en: "Loading…", ja: "読み込み中…" });
    container.innerHTML = ""; feedContainer.innerHTML = ""; ver.textContent = ""; lock();
    try {
      const who = owner(await apiFetch("GET", "/admin/tenant"));
      if (!current() || revision !== stamp) return;
      if (selection() !== chosen || chosen && chosen !== who) { fail("changed"); return; }
      if (!who) throw new Error("missing owner");
      const suffix = "?scoped=1&expected_tenant_id=" + encodeURIComponent(who);
      const [cr, fr, listOff] = await Promise.all([apiFetch("GET", "/admin/predefined-catalog" + suffix), apiFetch("GET", "/admin/predefined-catalog/feed" + suffix), catalogListOff()]);
      if (!current() || revision !== stamp) return;
      if (selection() !== chosen) { fail("changed"); return; }
      const doc = catalogContext(cr, who, "tenant");
      if (!catalogDocument(doc)) throw new Error("invalid catalog");
      // Feed support is optional. An unavailable feed must not be described as
      // an active builtin catalog; the independently verified catalog still works.
      const unavailable = fr && !fr.ok && fr.status === 503;
      const status = unavailable ? null : catalogContext(fr, who, "deployment");
      if (!unavailable && (!catalogFeedStatus(status) || status.source !== doc.source || status.catalog_version !== doc.version ||
          status.current && !catalogSame(status.current.entries, doc.entries))) throw new Error("inconsistent feed");
      tenant = who; selected = chosen; feed = status; loaded = true;
      paintCatalog(container, ver, doc, listOff);
      if (status) {
        paintCatalogFeed(feedContainer, status);
        // The paste box is there only where the feed can be applied (catalogFeedWritable).
        const box = feedContainer.querySelector("#feed-envelope");
        if (box) box.value = draft;
      }
      else feedContainer.textContent = bl({ en: "Feed status unavailable on this edge. Catalog entries above were verified separately.", ja: "更新の状態を読み込めませんでした。上の一覧は、更新の状態とは別に読み込んで確かめたものです。" });
      message.textContent = ""; lock();
    } catch (_) { if (current() && revision === stamp) fail("invalid"); }
  };
  const write = async (url, body, scope, matches) => {
    const stamp = revision;
    if (pending || !active(stamp)) { if (!pending) fail("changed"); return false; }
    pending = true; lock();
    try {
      const who = owner(await apiFetch("GET", "/admin/tenant"));
      if (!who) { fail("invalid"); return false; }
      if (who !== tenant || !active(stamp)) { fail("changed"); return false; }
      const r = await apiFetch("POST", path(url), body);
      if (!active(stamp)) { fail("unknown"); return false; }
      // 409 is the server saying the organization changed; any other 4xx is a refusal that changed nothing, and the
      // screen stays as it was.
      if (r && !r.ok && r.status === 409) { fail("changed"); return false; }
      if (r && !r.ok && r.status >= 400 && r.status < 500) { message.textContent = catalogRefusal(r); message.setAttribute("role", "alert"); return false; }
      const data = catalogContext(r, tenant, scope);
      if (!matches(data)) { fail("unknown"); return false; }
      loaded = false; return true;
    } catch (_) { fail("unknown"); return false; }
    finally { pending = false; if (current()) lock(); }
  };
  return { load, write, feed: () => feed };
}

function catalogMaterializedEntries(rows) {
  return rows.map(e => ({ id: e.id, name: e.name || "", vendor: e.vendor || "", category: e.category || "", risk: e.risk || "", description: e.description || "", patterns: e.patterns || null }));
}
function catalogSameEnvelope(a, b) {
  const normalized = e => ({ ...e, created_at: e.created_at || "", expires_at: e.expires_at || "", metadata: e.metadata || null });
  return catalogSame(normalized(a), normalized(b));
}
