"use strict";

// agentreleases.js — "Agent Releases": put a new agent version in front of a fleet, from here and nowhere else.
//
// ★ WHY THIS SCREEN EXISTS (2026-08-13). Publishing a release was a command-line act: hash the package by
// hand, hand-write a manifest, sign it with a file-based key on somebody's laptop, curl it in, curl the bytes
// in after it. The most consequential operation in the product — it decides what code runs, as root,
// unattended, on every machine — was the one with no screen and the least protection around it.
//
// The browser hashes the package it is holding, so the digest describes the bytes actually uploaded rather
// than something typed in beside them. The control plane signs, with a key in a token that never enters a
// process. Nobody handles a signing key and nobody copies a hash.
//
// ★ TWO STEPS, AND THE SECOND ONE IS WHAT REACHES DEVICES. Publishing stores a signed manifest; devices are
// still offered the PREVIOUS release until its bytes arrive. That is deliberate in the API and it is shown
// here rather than smoothed over — a release waiting for its package is a normal state, and hiding it would
// leave an operator believing a rollout started when nothing has moved.
//
// Backend (control plane): GET/POST/DELETE /admin/agent-updates, PUT /admin/agent-update-artifact,
// GET /admin/agent-update-sign-floor.

// Everything here is the control plane's. An Edge that pulls its published set refuses the write, and answers
// the read with a copy that is one poll behind.
const _AR_PLANE = "control";

// The targets in the words an operator uses. "darwin/arm64" is our vocabulary; nobody administering a fleet of
// laptops thinks in it, and learning it should not be a precondition for shipping an update.
const _AR_TARGETS = [
  { platform: "darwin", arch: "arm64", t: { en: "Mac (Apple silicon)", ja: "Mac（Apple シリコン）" } },
  { platform: "darwin", arch: "amd64", t: { en: "Mac (Intel)", ja: "Mac（Intel）" } },
  { platform: "windows", arch: "amd64", t: { en: "Windows (64-bit)", ja: "Windows（64ビット）" } },
  { platform: "windows", arch: "arm64", t: { en: "Windows (Arm)", ja: "Windows（Arm）" } },
];

function arTargetKey(p, a) { return p + "/" + a; }

function arTargetLabel(p, a) {
  const t = _AR_TARGETS.find((x) => x.platform === p && x.arch === a);
  return t ? bl(t.t) : p + "/" + a;
}

// The connector's targets, named as the agent's are rather than as "linux/amd64".
function arConnectorTargetLabel(p, a) {
  if (p === "linux" && a === "amd64") return "Linux (x86-64)";
  if (p === "linux" && a === "arm64") return "Linux (Arm64)";
  return p + "/" + a;
}

// The tenant this screen is about, by the name the header shows. Every read here is pinned to the tenant the
// Console is in (the operator's own outside any tenant), which is the one the header names.
function arOrganizationName(tenant) {
  const name = typeof operatingOrganizationName === "string" ? operatingOrganizationName.trim() : "";
  return name || tenant;
}

// What an envelope says, without asking the reader to open one. The payload is base64 of the manifest JSON;
// this reads it only to SHOW it. Nothing here is a check — the signature was verified by the control plane
// before it stored this, and a check written in the browser would be one an attacker simply does not run.
function arManifestOf(env) {
  if (!env) return null;
  try {
    return JSON.parse(atob(String(env.payload_b64 || env.payload || "")));
  } catch (e) {
    return null;
  }
}

// The package the browser is holding, hashed in the browser.
//
// ★ THE DIGEST MUST DESCRIBE THE BYTES THAT ARE UPLOADED, and this is the only arrangement in which it does:
// anything typed alongside the file describes what somebody believed about a different copy. A mismatch would
// not surface until every device in the fleet refused the download.
async function arHash(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// A version out of the file name when it is there. Convenience only, and the field stays editable: a guess
// that silently becomes the published version is worse than no guess.
//
// ★ THE VERSION, NOT WHAT FOLLOWS IT (0.4.1 final acceptance A, 2026-11-09). Release files carry the platform,
// the architecture, a build stamp and the extension after the version — DsseAgent-0.4.1-windows-x64.msi,
// LanternDsseAgent-0.4.1-20261109030427.pkg — and reading everything after the core as a pre-release filled
// the field with "0.4.1-windows-x64.msi". What is kept: build metadata after "+" (0.2.1+3f8f2b02,
// 0.4.1+source-…), and a conventional pre-release tag (0.5.0-rc.1).
function arGuessVersion(name) {
  const base = String(name).replace(/\.(msi|pkg|zip|dmg|exe)$/i, "");
  const m = base.match(/(\d+\.\d+\.\d+)(-(?:alpha|beta|rc|pre|dev)(?:\.?[0-9A-Za-z]+)*)?(\+[0-9A-Za-z.-]+)?/i);
  return m ? m[1] + (m[2] || "") + (m[3] || "") : "";
}

// The kind of device a package is for, from its name. The extension says which system; the architecture is taken
// only from the name. A name that does not say keeps the reader's choice when it is for the same system: an .msi
// chosen for Windows (Arm) must not move the target to x64 because the name says nothing about the architecture.
function arGuessTarget(name, current) {
  const n = String(name).toLowerCase();
  const arm = /arm64|aarch64/.test(n), intel = /amd64|x86_64|x64|intel/.test(n);
  for (const [ext, platform] of [[".msi", "windows"], [".pkg", "darwin"]]) {
    if (!n.endsWith(ext)) continue;
    if (arm && !intel) return { platform, arch: "arm64" };
    if (intel && !arm) return { platform, arch: "amd64" };
    if (current && current.platform === platform) return null;
    return { platform, arch: platform === "windows" ? "amd64" : "arm64" };
  }
  return null;
}

// What the signed-in session may change here. A button the server always refuses reads as a fault in the
// reader's account, so the read-only roles see the settings without it.
function arMay(permission) {
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const permissions = session && session.permissions;
  return Array.isArray(permissions) && (permissions.includes(permission) || permissions.includes("*"));
}

// A 4xx carrying an answer is a refusal: the server looked at the request and changed nothing. It is said as one,
// with the reason in the reader's words, instead of "it may already be saved", which sends the reader looking
// for a change that did not happen. Anything else (5xx, no answer, an answer that does not match) is not
// a refusal and returns null. The server's own text is kept for the English screen and as a tooltip.
function arRefusal(r) {
  if (!r || !Number.isInteger(r.status) || r.status < 400 || r.status > 499) return null;
  const raw = r.body && typeof r.body === "object" ? String(r.body.error || r.body.message || "").trim() : "";
  const said = (en, ja) => ({ en: en + (raw ? " (" + raw + ")" : ""), ja, raw });
  if (r.status === 401) return said("Your sign-in has ended. Sign in again.", "サインインの有効期限が切れています。もう一度サインインしてください。");
  if (r.status === 403 && r.body && r.body.elevation_required) {
    return said("This needs a time-limited permission for this tenant, and none is running.","この操作には、このテナントでの作業の許可が必要です。");
  }
  if (r.status === 403 && /has not delegated/.test(raw)) {
    return said("This tenant has not handed its management to the operator.", "このテナントから運用を任されていないため、この操作はできません。");
  }
  if (r.status === 403) return said("Your role does not allow this.", "この操作をする権限がありません。");
  // A downgrade is refused as "has already signed X ... will not sign the older Y" (agent_update_sign_ratchet.go),
  // which names no "signing floor"; only a floor that cannot be compared does. A release file signed elsewhere is
  // held to the same floor, and its refusal says "publish" where this one says "sign".
  if (r.status === 409 && /will not publish /.test(raw)) {
    return said("A newer version is already published for these devices, and this server does not publish an older one.",
      "この種類の端末には、より新しいバージョンをすでに公開しているため、古いバージョンは公開しません。");
  }
  if (r.status === 409 && /signing floor|will not sign the older/.test(raw)) {
    return said("A newer version is already published for these devices, and this server does not sign an older one.",
      "この種類の端末には、より新しいバージョンをすでに公開しているため、古いバージョンには署名しません。");
  }
  if (r.status === 409 && /pulls/.test(raw)) {
    return said("This server takes this setting from the control plane and does not change it.",
      "このサーバーでは変更できません。この設定は管理サーバーで変更します。");
  }
  if (r.status === 409) {
    return said("The tenant or the published release changed after this screen was loaded. Reload and try again.",
      "この画面を読み込んだあとに、テナントか公開の内容が変わりました。再読み込みしてから、もう一度試してください。");
  }
  if (r.status === 412 && /holds no update-signing key/.test(raw)) {
    return said("This server holds no signing key. Choose a signed release file.", "このサーバーには署名鍵がありません。署名済みリリースファイルを選んでください。");
  }
  if (r.status === 412 && /pins no update-signing key/.test(raw)) {
    return said("This server has no key to check update signatures with. Check the deployment's settings.",
      "このサーバーには、更新の署名を確かめる鍵が設定されていません。配備の設定を確かめてください。");
  }
  if (r.status === 400 || r.status === 412 || r.status === 422) {
    return said("The server did not accept what was sent.", "入力した内容を受け付けませんでした。内容を確かめてください。");
  }
  // Every refusal is shown after what was not done (「保存できませんでした。」), which already says the server refused:
  // with no reason to give, nothing is added on the Japanese screen.
  return said("The server refused the request.", "");
}
function arRefusalError(r) {
  const refusal = arRefusal(r);
  if (!refusal) return null;
  const e = new Error(refusal.en);
  e.refusal = refusal;
  return e;
}

function arReleaseReadError() { return bl({ en: "Could not verify release information. Retry before publishing or choosing a version.", ja: "配布の情報を読み込めませんでした。公開やバージョンを選ぶ前に、もう一度試してください。" }); }
function arSigningReadError() { return bl({ en: "Signing information could not be verified. Retry before publishing; the signing key and minimum versions are unknown.", ja: "署名の情報を読み込めませんでした。署名鍵と最低バージョンが分からないため、公開する前にもう一度試してください。" }); }
function arKnownTarget(key) { return _AR_TARGETS.some(t => arTargetKey(t.platform, t.arch) === key); }
function arReleaseResponse(response, schema, scope) {
  const d = response?.body;
  if (!response?.ok || response.status !== 200 || !arReadObject(d) || d.schema_version !== schema || d.tenant_id !== scope) throw new Error(arReleaseReadError());
  return d;
}
// This checks the display contract, not cryptographic trust or installer bytes.
// Signature verification remains the authority's and the endpoint's responsibility.
function arCatalogueBody(response, scope) {
  const d = arReleaseResponse(response, "admin_agent_updates.v1", scope);
  const text = v => typeof v === "string" && v.trim() !== "";
  const date = v => typeof v === "string" && Number.isFinite(Date.parse(v));
  for (const map of [d.envelopes, d.pending]) {
    if (!arReadObject(map)) throw new Error(arReleaseReadError());
    for (const [key, envelope] of Object.entries(map)) {
      if (!arKnownTarget(key) || !arReadObject(envelope) || envelope.type !== "dsse_agent_update_manifest.v1" || envelope.version !== "1" ||
          !text(envelope.signing_key_id) || !date(envelope.created_at) || !text(envelope.signature) ||
          !/^[a-f0-9]{64}$/.test(envelope.payload_sha256) || typeof envelope.payload_b64 !== "string" || !envelope.payload_b64) throw new Error(arReleaseReadError());
      const m = arManifestOf(envelope);
      if (!arReadObject(m) || m.schema !== "1" || arTargetKey(m.platform, m.arch) !== key || !text(m.version) ||
          !text(m.channel) || !["dsse", "mdm"].includes(m.delivery) || !["pkg", "msi"].includes(m.artifact_kind) ||
          typeof m.artifact_url !== "string" || (m.delivery === "dsse" && !text(m.artifact_url)) ||
          !/^[a-f0-9]{64}$/.test(m.artifact_sha256) || !Number.isSafeInteger(m.artifact_size) || m.artifact_size <= 0 ||
          !date(m.released_at) || !date(m.not_after)) throw new Error(arReleaseReadError());
    }
  }
  // The kinds of device this tenant has a version of its own for. A control plane older than the field sends
  // none, and no row offers Withdraw.
  if (d.own_targets === undefined) d.own_targets = [];
  if (!Array.isArray(d.own_targets) || d.own_targets.some(key => !arKnownTarget(key))) throw new Error(arReleaseReadError());
  return d;
}
function arSigningBody(response, scope) {
  const d = arReleaseResponse(response, "admin_agent_update_sign_floor.v1", scope), key = d.signing_public_key;
  if (!arReadObject(d.floors) || typeof key !== "string" || !(key === "no" || /^[a-f0-9]{64}$/.test(key) || /^04[a-f0-9]{128}$/.test(key)) ||
      Object.entries(d.floors).some(([target, version]) => !arKnownTarget(target) || typeof version !== "string" || !version.trim())) throw new Error(arSigningReadError());
  return d;
}

function arRolloutSelection() { return typeof operateTenant === "string" ? operateTenant : ""; }
function arRolloutReadError() { return bl({ en: "Could not verify rollout settings. Retry before making changes.", ja: "配布の設定を読み込めませんでした。変更する前に、もう一度試してください。" }); }
// Membership hints come from the tenant inventory, not from a failed or partial read.
function arDeviceGroupsBody(response, tenant) {
  const b = response?.body;
  if (!response?.ok || response.status !== 200 || !arReadObject(b) ||
      b.schema_version !== "admin_enrolled_inventory.v1" || b.tenant_id !== tenant || !Array.isArray(b.devices)) throw new Error();
  const identities = new Set(), groups = new Set();
  for (const d of b.devices) {
    if (!arReadObject(d) || typeof d.identity !== "string" || !d.identity || d.identity.trim() !== d.identity ||
        identities.has(d.identity) || (d.tenant_id === undefined ? "" : d.tenant_id) !== tenant ||
        (d.group !== undefined && (typeof d.group !== "string" || d.group.trim() !== d.group))) throw new Error();
    identities.add(d.identity);
    if (d.group) groups.add(d.group);
  }
  return [...groups].sort();
}
function arDeviceGroupsReadError() { return bl({
  en: "Device group memberships could not be verified. Retry before changing rollout order.",
  ja: "端末が所属するグループを読み込めませんでした。配布の順番を変える前に、もう一度試してください。" }); }
function arReadObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
function arRolloutPlanBody(response, tenant) {
  const d = response?.body, p = d?.plan;
  const invalid = () => { throw new Error(arRolloutReadError()); };
  if (!response?.ok || response.status !== 200 || !arReadObject(d) || d.schema_version !== "admin_agent_rollout.v1" ||
      d.tenant_id !== tenant || !arReadObject(p) || typeof p.frozen !== "boolean" ||
      ["desired_version", "release_channel", "intent", "reason", "updated_at"].some(k => typeof p[k] !== "string") ||
      !["", "rollout", "rollback", "freeze", "follow", "schedule"].includes(p.intent)) invalid();
  const whole = n => Number.isSafeInteger(n) && n >= 0;
  if (p.window !== undefined && p.window !== null) {
    const w = p.window, clock = v => typeof v === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(v.trim());
    if (!arReadObject(w) || !clock(w.local_start) || !clock(w.local_end) ||
        typeof w.require_ac_power !== "boolean" || typeof w.require_unattended !== "boolean" ||
        !whole(w.require_idle_minutes) || !whole(w.deadline_days) || w.deadline_days > 365) invalid();
  }
  if (p.waves !== undefined && p.waves !== null) {
    const w = p.waves, groups = new Set();
    if (!arReadObject(w) || (w.waves !== null && !Array.isArray(w.waves)) ||
        (w.default_delay_days !== undefined && w.default_delay_days !== null && !whole(w.default_delay_days))) invalid();
    for (const row of w.waves || []) {
      if (!arReadObject(row) || typeof row.group !== "string" || !row.group.trim() || !whole(row.delay_days) ||
          (row.priority !== undefined && !Number.isSafeInteger(row.priority))) invalid();
      const key = row.group.trim().toLowerCase();
      if (groups.has(key)) invalid();
      groups.add(key);
    }
  }
  return p;
}

// Check the fields this editor requested. The authority merges unrelated settings
// under its lock; comparing them with the old form would falsely imply a CAS.
function arRolloutSaveConfirmed(response, tenant, request) {
  let p;
  try { p = arRolloutPlanBody(response, tenant); } catch (_) { return false; }
  if (p.intent !== request.intent) return false;
  if (request.intent === "rollout") return p.desired_version === request.desired_version && p.release_channel === (request.release_channel || "");
  if (request.intent === "follow") return p.desired_version === "" && p.release_channel === "";
  if (request.intent === "freeze") return p.frozen === request.frozen && p.reason === request.reason;
  if (request.intent !== "schedule") return false;
  if (request.window && (!p.window || Object.keys(request.window).some(k => p.window[k] !== request.window[k]))) return false;
  if (request.waves) {
    const expected = request.waves, actual = p.waves;
    if (!actual || (expected.default_delay_days ?? null) !== (actual.default_delay_days ?? null) ||
        (expected.waves || []).length !== (actual.waves || []).length) return false;
    if ((expected.waves || []).some((w, i) => {
      const a = actual.waves[i];
      return a.group !== w.group || a.delay_days !== w.delay_days || (a.priority ?? 0) !== (w.priority ?? 0);
    })) return false;
  }
  return !!(request.window || request.waves);
}

// The verified read owns this dialog's tenant and render context. Leaving it
// suppresses late UI completion, but cannot cancel a write already on the server.
function arRolloutDialog(opts) {
  let closed = false, pending = false, observer;
  const notice = el("div", { role: "status" });
  const close = () => { if (closed) return; closed = true; observer?.disconnect(); backdrop.remove(); document.removeEventListener("keydown", onKey); };
  const active = () => {
    if (closed) return false;
    if (opts.host.isConnected === false || typeof opts.context?.tenant !== "string" || !opts.context.current()) { close(); return false; }
    return true;
  };
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => { if (!pending) close(); } });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }) });
  const onKey = e => { if (e.key === "Escape" && !pending) close(); };
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: e => { if (e.target === backdrop && !pending) close(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: opts.title }),
      el("div", { class: "ui-modal-body" }, [...opts.body, notice]),
      el("div", { class: "ui-modal-foot" }, [cancel, submit]),
    ]),
  ]);
  const lock = () => backdrop.querySelectorAll("input,select,textarea,button").forEach(n => { n.disabled = pending; });
  document.body.appendChild(backdrop);
  document.addEventListener("keydown", onKey);
  submit.addEventListener("click", async () => {
    if (!active() || pending) return;
    const request = opts.request();
    if (!request) return;
    pending = true; lock(); notice.textContent = ""; notice.setAttribute("role", "status");
    try {
      const r = await apiFetch("PUT", "/admin/agent-rollout?expected_tenant_id=" + encodeURIComponent(opts.context.tenant), request, _AR_PLANE);
      if (!active()) return;
      const refused = arRefusalError(r);
      if (refused) throw refused;
      if (!arRolloutSaveConfirmed(r, opts.context.tenant, request)) throw new Error();
      close();
      uiToast(bl({ en: "Saved. Devices pick it up on their next check.", ja: "保存しました。端末は次に確認するときに反映します。" }), "ok");
      renderAgentReleaseList(opts.host);
    } catch (e) {
      if (active()) {
        notice.setAttribute("role", "alert");
        const refusal = e && e.refusal;
        notice.title = refusal ? refusal.raw : "";
        notice.textContent = refusal
          ? bl({ en: "Not saved: " + refusal.en, ja: "保存できませんでした。" + refusal.ja })
          : bl({ en: "The save could not be confirmed. The change may already be saved. Retry with Save, or cancel and reload the settings before making another change.",
            ja: "保存されたかどうか、確かめられませんでした。すでに保存されている可能性があります。「保存」でもう一度試すか、キャンセルして設定を再読み込みしてから変更してください。" });
      }
    } finally { pending = false; if (active()) lock(); }
  });
  observer = new MutationObserver(() => { active(); });
  observer.observe(document.body, { childList: true, subtree: true });
  active();
}

// The artifact upload is raw bytes, so it cannot go through apiFetch (which sends JSON). The session and the
// headers are built from the same globals rather than copied, so a change to how the Console authenticates
// does not leave this one call behind.
async function arUploadArtifact(file, platform, arch, context) {
  const base = baseForPlane(_AR_PLANE);
  const token = localStorage.getItem("adminToken") || "";
  const signedIn = idpSession && idpSession.auth_method === "admin_session";
  const headers = { "content-type": "application/octet-stream" };
  if (!signedIn && token) headers["authorization"] = "Bearer " + token;
  if (signedIn && idpSession.csrf_token) headers["x-csrf-token"] = idpSession.csrf_token;
  if (operateTenant) headers["x-operate-tenant"] = operateTenant;
  const path = "/admin/agent-update-artifact?platform=" + encodeURIComponent(platform) +
    "&arch=" + encodeURIComponent(arch) + "&expected_tenant_id=" + encodeURIComponent(context.scope) +
    "&expected_manifest_sha256=" + encodeURIComponent(context.manifestSHA256);
  try {
    const res = await fetch(base + path, { method: "PUT", headers, credentials: "include", redirect: "error", cache: "no-store", body: file });
    const text = await res.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch (e) { parsed = text; }
    return { ok: res.ok && !res.redirected, status: res.status, body: parsed };
  } catch (e) {
    return { ok: false, status: 0, body: { error: String(e) } };
  }
}

// Keep remediation tied to the failed check. A byte mismatch is not evidence
// that refreshing the catalogue will repair the stored package.
function arArtifactDownloadError(reason) {
  if (reason === "scope") return bl({
    en: "Download blocked: the package response does not match the selected organization. Check the organization selection and reload the release list.",
    ja: "ダウンロードを止めました。サーバーが返したテナントが、選択中のテナントと一致しません。テナントの選択を確かめ、配布の一覧を再読み込みしてください。" });
  if (reason === "size" || reason === "digest") return bl({
    en: "Download blocked: the package " + (reason === "size" ? "size" : "SHA-256 digest") + " does not match the published release. Do not distribute this package. Ask the deployment operator to investigate the stored artifact and delivery path.",
    ja: "ダウンロードを止めました。パッケージの" + (reason === "size" ? "サイズ" : "SHA-256 ハッシュ") + "が公開済みのリリースと一致しません。このパッケージは配布せず、配備のオペレーターに、保存されたファイルと配信経路の調査を依頼してください。" });
  if (reason === "verification") return bl({
    en: "The package integrity check could not be completed. No package was saved. Check browser support and try again; this does not establish that the package is corrupt.",
    ja: "パッケージの完全性を確認できなかったため、保存していません。ブラウザーがハッシュの計算に対応しているかを確かめて、もう一度試してください。パッケージが壊れていると分かったわけではありません。" });
  if (reason === "transfer") return bl({
    en: "The package transfer could not be completed. No package was saved. Check your connection and access, then reload the release list and try again.",
    ja: "パッケージを取得できなかったため、保存していません。接続とアクセス権を確かめ、配布の一覧を再読み込みしてから、もう一度試してください。" });
  return bl({ en: "The package could not be verified. Reload the release list and try again.",
    ja: "受け取ったパッケージが、一覧にあるリリースのものか確かめられませんでした。配布の一覧を再読み込みしてから、もう一度ダウンロードしてください。" });
}

// Download the active package described by this verified catalogue snapshot.
// Header checks bind the response context; the selected manifest's digest and
// size decide which bytes may be handed to the browser as a download.
async function arDownloadArtifact(platform, arch, manifest, context) {
  const current = context?.current;
  if (typeof current !== "function" || !current()) return;
  const scope = context.scope, manifestSHA256 = context.manifestSHA256, expected = { ...manifest };
  let failure = "catalogue";
  try {
    if (typeof scope !== "string" || !/^[a-f0-9]{64}$/.test(manifestSHA256) ||
        expected.platform !== platform || expected.arch !== arch || !arKnownTarget(arTargetKey(platform, arch)) ||
        typeof expected.version !== "string" || !expected.version ||
        !Number.isSafeInteger(expected.artifact_size) || expected.artifact_size <= 0 ||
        !/^[a-fA-F0-9]{64}$/.test(expected.artifact_sha256)) throw new Error();
    const headers = {}, token = localStorage.getItem("adminToken") || "";
    const signedIn = idpSession && idpSession.auth_method === "admin_session";
    if (!signedIn && token) headers["authorization"] = "Bearer " + token;
    if (signedIn && idpSession.csrf_token) headers["x-csrf-token"] = idpSession.csrf_token;
    if (operateTenant) headers["x-operate-tenant"] = operateTenant;
    const path = "/admin/agent-update-artifact?platform=" + encodeURIComponent(platform) +
      "&arch=" + encodeURIComponent(arch) + "&artifact_scope=publication&expected_tenant_id=" + encodeURIComponent(scope) +
      "&expected_manifest_sha256=" + encodeURIComponent(manifestSHA256);
    failure = "transfer";
    const res = await fetch(baseForPlane(_AR_PLANE) + path, { headers, credentials: "include", redirect: "error", cache: "no-store" });
    if (!current()) return;
    if (!res.ok || res.status !== 200) throw new Error();
    failure = "scope";
    if (!res.headers.has("X-Dsse-Agent-Update-Scope") || res.headers.get("X-Dsse-Agent-Update-Scope") !== scope) throw new Error();
    failure = "catalogue";
    if (res.headers.get("X-Dsse-Agent-Update-Manifest-SHA256") !== manifestSHA256 ||
        res.headers.get("X-Dsse-Agent-Update-Version") !== expected.version) throw new Error();
    failure = "transfer";
    const blob = await res.blob();
    if (!current()) return;
    failure = "size";
    if (blob.size !== expected.artifact_size) throw new Error();
    failure = "verification";
    const digest = await arHash(blob);
    if (!current()) return;
    failure = "digest";
    if (digest !== expected.artifact_sha256.toLowerCase()) throw new Error();
    failure = "catalogue";
    const ext = platform === "windows" ? "msi" : "pkg", url = URL.createObjectURL(blob), a = document.createElement("a");
    a.href = url; a.download = "dsse-agent-" + expected.version + "-" + platform + "-" + arch + "." + ext;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (_) {
    if (current()) uiToast(arArtifactDownloadError(failure), "err");
  }
}

// ★ THE WINDOW IS A RULE AN OPERATOR OWNS, AND IT HAD NO SCREEN (2026-08-13, raised by the operator). The plan
// has carried a maintenance window since the rollout lane was built — devices honour it, the Edge signs it, the
// admin API accepts it under intent=schedule — and the only way to set one was a hand-written PUT. A setting
// that exists in the product and nowhere in the product's interface is a setting nobody has.
//
// ★★ HOW IT COMBINES WITH THE DEVICE'S OWN, which is not "the stricter of the two" (agentupdate.RaiseWindow).
// The times and the deadline here REPLACE the device's; the conditions are only ADDED to the device's, never
// removed. Both agents start from the same defaults (DefaultPlan in clients/macos/updateplatform and
// clients/windows-wfp/updater): 02:00–04:00 device local time, on mains power, nobody using it, 14 days at the
// most, and a Mac also waits for 10 minutes without input. So the summary states what devices actually do,
// defaults included, rather than only the boxes somebody ticked.
const _AR_DEVICE_WINDOW = { local_start: "02:00", local_end: "04:00", mac_idle_minutes: 10, deadline_days: 14 };
function arWindowSummary(w) {
  const d = _AR_DEVICE_WINDOW;
  const start = (w && String(w.local_start || "").trim()) || d.local_start;
  const end = (w && String(w.local_end || "").trim()) || d.local_end;
  const idle = w && w.require_idle_minutes > 0 ? w.require_idle_minutes : 0;
  const macIdle = Math.max(idle, d.mac_idle_minutes);
  const deadline = w && w.deadline_days > 0 ? w.deadline_days : d.deadline_days;
  const parts = [];
  if (start === "00:00" && end === "23:59") parts.push(bl({ en: "any time of day", ja: "時間帯の制限なし" }));
  else parts.push(bl({ en: start + "–" + end + " device local time", ja: "端末の現地時刻で " + start + "〜" + end }));
  parts.push(bl({ en: "on mains power", ja: "電源に接続中" }));
  parts.push(bl({ en: "nobody using it", ja: "誰も使っていない" }));
  if (idle === macIdle) parts.push(bl({ en: "idle " + idle + " min", ja: idle + "分間操作なし" }));
  else if (idle === 0) parts.push(bl({ en: "a Mac idle " + macIdle + " min", ja: "Mac は" + macIdle + "分間操作なし" }));
  else parts.push(bl({ en: "idle " + macIdle + " min on a Mac, " + idle + " min on Windows", ja: "Mac は" + macIdle + "分、Windows は" + idle + "分間操作なし" }));
  parts.push(bl({ en: "installed within " + deadline + " days regardless", ja: deadline + "日以内には必ず更新" }));
  const summary = parts.join(bl({ en: " · ", ja: "、" }));
  return w ? summary : bl({ en: "device defaults: ", ja: "端末の既定：" }) + summary;
}

// openAgentWindowForm edits the window and nothing else: intent=schedule leaves the halt and the wave schedule
// exactly as they were, which is why this form cannot accidentally release a frozen fleet.
// An unset window opens on the device defaults, so saving it unchanged changes nothing: it used to open on
// 00:00–23:59, and saving that moved every device from its night window to any hour of the day.
function openAgentWindowForm(host, current, context) {
  const w = current || {}, d = _AR_DEVICE_WINDOW;
  const startF = uiField({ name: "start", label: bl({ en: "From", ja: "開始" }), value: w.local_start || d.local_start,
    placeholder: "01:00", hint: bl({ en: "The device's own local time, not yours.", ja: "端末の現地時刻です（管理者の時刻ではありません）。" }) });
  const endF = uiField({ name: "end", label: bl({ en: "Until", ja: "終了" }), value: w.local_end || d.local_end, placeholder: "05:00" });
  // Mains power and nobody using the device are always required: the plan can only add conditions to the
  // device's own, and both are already among the device defaults, so a box to untick changed nothing. The
  // request still states both, so a device whose local plan file had lowered them is raised back.
  const always = el("div", { class: "ui-field-hint", text: bl({
    en: "A device always waits until it is on mains power and nobody is using it.",
    ja: "電源に接続されていることと、誰も使っていないことは、いつも条件に含まれます。" }) });
  const idleF = uiField({ name: "idle", label: bl({ en: "Minutes with no activity first", ja: "操作がない時間（分）" }),
    value: String(w.require_idle_minutes || 0),
    hint: bl({ en: "Even at 0, a Mac waits for " + d.mac_idle_minutes + " minutes without input. A Windows device cannot measure this, so above 0 it updates only once the deadline has passed.",
               ja: "0にしても、Mac は操作のない状態が" + d.mac_idle_minutes + "分続くまで待ちます。Windows の端末は操作のない時間を測れないため、0より大きくすると、期限の日数が過ぎるまで更新しません。" }) });
  const deadlineF = uiField({ name: "deadline", label: bl({ en: "Install anyway after (days)", ja: "条件を待たずに更新するまでの日数" }),
    value: String(w.deadline_days || 0),
    hint: bl({ en: "Stops a device that is never idle from never updating. 0 keeps the device default of " + d.deadline_days + " days.",
               ja: "使われ続けている端末が、いつまでも更新されないのを防ぎます。0にすると、端末の既定の" + d.deadline_days + "日になります。" }) });

  const note = el("div", { class: "ui-field-hint", text: bl({
    en: "The times and the number of days here replace the device's own.",
    ja: "時間帯と日数は、端末の既定の代わりに、ここで決めた値を使います。" }) });

  arRolloutDialog({ host, context,
    title: bl({ en: "When updates may install", ja: "更新してよいとき" }),
    body: [startF.el, endF.el, always, idleF.el, deadlineF.el, note],
    request: () => {
      const hhmm = /^([01]\d|2[0-3]):[0-5]\d$/;
      if (!hhmm.test(startF.get())) { startF.setError(bl({ en: "Use HH:MM, e.g. 01:00", ja: "HH:MM の形式で入力してください（例：01:00）。" })); return; }
      if (!hhmm.test(endF.get())) { endF.setError(bl({ en: "Use HH:MM, e.g. 05:00", ja: "HH:MM の形式で入力してください（例：05:00）。" })); return; }
      const idle = Number(idleF.get());
      const deadline = Number(deadlineF.get());
      if (!Number.isSafeInteger(idle) || idle < 0) { idleF.setError(bl({ en: "A whole number of minutes.", ja: "分は0以上の整数で入力してください。" })); return; }
      if (!Number.isSafeInteger(deadline) || deadline < 0 || deadline > 365) { deadlineF.setError(bl({ en: "A whole number of days from 0 to 365.", ja: "日数は0から365までの整数で入力してください。" })); return; }

      return { intent: "schedule", window: {
        local_start: startF.get(), local_end: endF.get(), require_idle_minutes: idle,
        require_unattended: true, require_ac_power: true, deadline_days: deadline,
      } };
    },
  });
}

// ★ THE ROLLOUT ORDER HAD NO SCREEN EITHER (2026-08-13). Same gap as the window, one object over: the plan
// carries a wave schedule, the Edge signs it, devices compute their own start from it — and the only way to
// author one was a hand-written PUT. Review 30 called it "the schedule an operator authored" while no operator
// could author one.
function arWavesSummary(waves) {
  const list = (waves && waves.waves) || [];
  if (!list.length) {
    if (waves?.default_delay_days !== undefined && waves.default_delay_days !== null) return bl({
      en: "all groups after " + waves.default_delay_days + "d", ja: "すべてのグループ：" + waves.default_delay_days + "日後" });
    return bl({ en: "everything at once, as soon as a release is published",
                ja: "公開したらすぐ、すべての端末へ（段階に分けない）" });
  }
  const ordered = list.slice().sort((a, b) => (a.delay_days || 0) - (b.delay_days || 0));
  const summary = ordered.map((w) => {
    const d = w.delay_days || 0;
    const when = d === 0
      ? bl({ en: w.group + " immediately", ja: w.group + "：すぐ" })
      : bl({ en: w.group + " after " + d + "d", ja: w.group + "：" + d + "日後" });
    return when + (w.priority ? bl({ en: " (priority " + w.priority + ")", ja: "（優先度" + w.priority + "）" }) : "");
  }).join(" → ");
  return summary + (waves.default_delay_days !== undefined && waves.default_delay_days !== null
    ? bl({ en: "; other groups after " + waves.default_delay_days + "d", ja: "、その他のグループ：" + waves.default_delay_days + "日後" }) : "");
}

// openAgentWavesForm edits the rollout order and nothing else — intent=schedule again, so the halt and the
// window are untouched.
function openAgentWavesForm(host, current, groupsInUse, context) {
  const rows = ((current && current.waves) || []).map((w) => ({ group: w.group || "", days: String(w.delay_days || 0), priority: w.priority }));
  if (!rows.length) rows.push({ group: "", days: "0" });

  const list = el("div", {});
  const draw = () => {
    list.innerHTML = "";
    rows.forEach((row, i) => {
      const g = el("input", { class: "ui-input", value: row.group, placeholder: bl({ en: "group name", ja: "グループ名" }) });
      g.addEventListener("input", () => { row.group = g.value; });
      const d = el("input", { class: "ui-input", value: row.days, style: "max-width:7em" });
      d.addEventListener("input", () => { row.days = d.value; });
      list.appendChild(el("div", { class: "ui-form-row" }, [
        g, el("span", { class: "ui-muted", text: bl({ en: "starts after", ja: "の開始は" }) }), d,
        el("span", { class: "ui-muted", text: bl({ en: "days", ja: "日後" }) }),
        el("button", { class: "ui-btn ui-btn-sm", text: "−", onClick: () => { rows.splice(i, 1); if (!rows.length) rows.push({ group: "", days: "0" }); draw(); } }),
      ]));
    });
    list.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ Add a group", ja: "+ グループを追加" }),
      onClick: () => { rows.push({ group: "", days: "0" }); draw(); } }));
  };
  draw();

  // ★ THE TWO RULES AN OPERATOR HAS TO KNOW, because both are silent when they bite. Priority and the default
  // cannot be set on this screen, so they are named only when the saved order already has them.
  const hasPriority = rows.some((r) => r.priority), def = current && current.default_delay_days;
  const hasDefault = def !== undefined && def !== null;
  const rules = el("div", { class: "ui-field-hint", text: [
    hasPriority
      ? bl({ en: "A device in more than one of these groups follows the group with the highest priority, and the longest delay among equal priorities.",
             ja: "端末が、ここにあるグループに複数入っているときは、優先度の最も高いグループの日数に従います。優先度が同じなら、日数の長いほうに従います。" })
      : bl({ en: "A device in more than one of these groups follows the longest delay.",
             ja: "端末が、ここにあるグループに複数入っているときは、日数の長いほうに従います。" }),
    hasDefault
      ? bl({ en: "A device in none of them starts after " + def + " days.", ja: "ここにあるグループに1つも入っていない端末は、" + def + "日後に更新を始めます。" })
      : bl({ en: "A device in none of them follows the longest delay here.", ja: "ここにあるグループに1つも入っていない端末は、ここで最も長い日数に従います。" }),
    hasPriority || hasDefault
      ? bl({ en: "The saved priorities and default stay as they are.", ja: "保存されている優先度と既定の日数は、この画面では変わりません。" }) : "",
    bl({ en: "To remove the order, empty every group name and save.", ja: "順番をなくすには、グループ名をすべて空にして保存します。" }),
  ].filter(Boolean).join(bl({ en: " ", ja: "" })) });

  const reality = el("div", { class: "ui-field-hint", text: groupsInUse.length
    ? bl({ en: "Groups in the enrolled-device inventory: " + groupsInUse.join(", "),
           ja: "端末の一覧にあるグループ：" + groupsInUse.join("、") })
    : bl({ en: "No group assignments were reported in this inventory snapshot. Unlisted devices still use the default delay.",
           ja: "読み込んだ端末の一覧には、グループに所属している端末がありません。グループのない端末にも、既定の日数が適用されます。" }) });

  arRolloutDialog({ host, context,
    title: bl({ en: "Rollout order", ja: "配布の順番" }),
    body: [list, rules, reality],
    request: () => {
      const waves = [];
      for (const row of rows) {
        const group = (row.group || "").trim();
        if (!group) continue;
        const days = Number(row.days);
        if (!Number.isSafeInteger(days) || days < 0) {
          uiToast(bl({ en: "Days must be a whole number, 0 or more.", ja: "日数は0以上の整数で入力してください。" }), "err");
          return;
        }
        waves.push({ group: group, delay_days: days, ...(row.priority !== undefined ? { priority: row.priority } : {}) });
      }
      // No group named is how a saved order is removed; with nothing saved before, there is nothing to change.
      if (!waves.length && !(current && current.waves && current.waves.length)) {
        uiToast(bl({ en: "Name at least one group, or cancel to leave the order as it is.",
                     ja: "グループを1つ以上入力してください。順番を変えない場合は、キャンセルしてください。" }), "err");
        return;
      }
      return { intent: "schedule", waves: { ...(current || {}), waves } };
    },
  });
}

function renderAgentReleasesView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Agent Releases", ja: "エージェントの配布" }) }),
    ]),
    // ★ PUBLISHING IS THE OPERATOR'S (2026-08-17, measured signed in as a customer administrator: POST
    // /admin/agent-updates answers 403). What an organization needs from this screen is WHICH version its
    // devices are being offered; deciding what the deployment distributes is not theirs, and a button that
    // cannot work is worse than no button — it reads as a permission problem with their account.
    //
    // ★★★ AND THE OPERATOR MUST BE ABLE TO OFFER IT TO AN ORGANIZATION (2026-08-28, measured by publishing a
    // real signed, notarised package and then asking a device for it: 404, "no agent updates are published by
    // this edge"). The published set is per organization — GET /admin/agent-updates answered `darwin/arm64`
    // for the operator's own and `[]` for all three customers — and this button was hidden the moment the
    // operator ENTERED one. So the only organization on the deployment that could ever be offered a release
    // was the operator's, and no customer's devices could be updated at all.
    //
    // The predicate was "standing outside every organization". The question it should ask is "may this caller
    // act for the deployment", which is true of an operator inside an organization through the envelope — the
    // same rule every other cross-organization act on this Console follows, elevation and all. A customer
    // administrator still sees nothing, which is the part that was right. So does a read-only member of the
    // operator's organization, whom the server refuses for want of the publishing permission.
    ...(signedInAsOperator() && arMay("admin.platform.write")
      ? [el("button", {
          class: "ui-btn ui-btn-primary",
          text: bl({ en: "+ Publish a version", ja: "+ バージョンを公開" }),
          onClick: () => openAgentReleaseForm(host),
        })]
      : []),
  ]));
  const host = el("div", {});
  content.appendChild(el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }),
      onClick: () => renderAgentReleaseList(host) }),
  ]));
  content.appendChild(host);
  renderAgentReleaseList(host);
}

async function renderAgentReleaseList(host) {
  if (host.isConnected === false) return;
  uiState(host, "loading");
  const fresh = freshRender(host), selection = arRolloutSelection(), deployment = answeringForTheDeployment();
  const session = typeof idpSession === "undefined" ? null : idpSession, authority = baseForPlane(_AR_PLANE);
  const token = () => typeof localStorage === "undefined" ? "" : localStorage.getItem("adminToken") || "", credential = token();
  const current = () => fresh() && host.isConnected !== false && selection === arRolloutSelection() && deployment === answeringForTheDeployment() &&
    session === (typeof idpSession === "undefined" ? null : idpSession) && authority === baseForPlane(_AR_PLANE) && credential === token();
  // Publication caches belong to this verified page/context. An unavailable new
  // read must not leave a previous tenant's data available to the publish form.
  delete window._arLastPublished;
  delete window._arCanSign;
  window._arReleaseReadContext = null;
  let catalogue, signing = null, rolloutTenant;
  try {
    // The authenticated server resolves bearer, break-glass and session scope.
    // Subsequent requests are pinned to this response, not a browser-side role guess.
    const updates = await apiFetch("GET", "/admin/agent-updates", undefined, _AR_PLANE);
    if (!current()) return;
    const scope = updates?.body?.tenant_id, tenant = updates?.body?.request_tenant_id;
    if (typeof scope !== "string" || scope.trim() !== scope || typeof tenant !== "string" || tenant.trim() !== tenant ||
        (selection && (selection !== tenant || selection !== scope)) || (scope !== "deployment" && scope !== tenant)) throw new Error();
    rolloutTenant = tenant;
    catalogue = arCatalogueBody(updates, scope);
    try {
      const floor = await apiFetch("GET", "/admin/agent-update-sign-floor?expected_tenant_id=" + encodeURIComponent(scope), undefined, _AR_PLANE);
      if (!current()) return;
      signing = arSigningBody(floor, scope);
    } catch (_) { signing = null; }
  } catch (_) {
    if (!current()) return;
    uiState(host, "error", arReleaseReadError(), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderAgentReleaseList(host) });
    return;
  }
  if (!current()) return;

  let plan = null, planUnread = false;
  try {
    const r = await apiFetch("GET", "/admin/agent-rollout?expected_tenant_id=" + encodeURIComponent(rolloutTenant), undefined, _AR_PLANE);
    if (!current()) return;
    plan = arRolloutPlanBody(r, rolloutTenant);
  } catch (_) { planUnread = true; }
  if (!current()) return;

  // Show the groups recorded in the same tenant inventory. An unreadable roster
  // cannot establish that no devices belong to a configured wave.
  let groupsInUse = null;
  try {
    const g = await apiFetch("GET", "/admin/enrolled-devices?expected_tenant_id=" + encodeURIComponent(rolloutTenant), undefined, _AR_PLANE);
    if (!current()) return;
    groupsInUse = arDeviceGroupsBody(g, rolloutTenant);
  } catch (_) {
    if (!current()) return;
  }

  const published = catalogue.envelopes, pending = catalogue.pending;
  const floors = signing?.floors || {};
  const signingKey = signing?.signing_public_key;
  if (!current()) return;
  window._arLastPublished = published; // so the form can reuse the address this target used last time
  host.innerHTML = "";

  if (planUnread) host.appendChild(el("div", { class: "ui-state ui-state-error" }, [
    el("p", { text: arRolloutReadError() }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }), onClick: () => { if (current()) renderAgentReleaseList(host); } }),
  ]));

  if (groupsInUse === null) host.appendChild(el("div", { class: "ui-state ui-state-warn", role: "alert" }, [
    el("p", { text: arDeviceGroupsReadError() }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }), onClick: () => { if (current()) renderAgentReleaseList(host); } }),
  ]));

  // ★ SAID BEFORE THE TABLE, NOT AFTER A FAILED ATTEMPT. A control plane with no signing key cannot publish
  // from this screen at all, and finding that out by filling in a form and pressing the button is the version
  // of this that wastes an operator's afternoon.
  window._arCanSign = signing ? signingKey !== "no" : undefined;
  window._arReleaseReadContext = { host, current, scope: catalogue.tenant_id, signingKnown: signing !== null, canSign: window._arCanSign };
  if (!signing) host.appendChild(el("div", { class: "ui-state ui-state-warn" }, [
    el("p", { text: arSigningReadError() }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }), onClick: () => { if (current()) renderAgentReleaseList(host); } }),
  ]));
  // ★★ AND IT IS SAID ONLY TO WHOEVER CAN ACT ON IT (2026-08-28, caught the same day it was written). The
  // sentence below tells the reader to sign a manifest with the deployment's key and choose the file "below" —
  // and the form it names is rendered only for the operator, because publishing is the operator's. A customer
  // administrator was being given an instruction with no control anywhere on their screen, which is the exact
  // shape this file's own comment above the Publish button warns about.
  //
  // What an organization needs from this screen is which version its devices are being offered. That the
  // deployment cannot sign is the operator's problem to fix and nobody else's to read.
  if (signing && !window._arCanSign && answeringForTheDeployment()) {
    // ★★★ IT SAID "NOTHING CAN BE PUBLISHED FROM HERE" AND THAT WAS NOT TRUE (2026-08-28, measured on a
    // deployment this product's own installer built). The signing key has NO on-disk fallback by design — it
    // belongs in a token — so a control plane without one cannot SIGN. Publishing an envelope signed elsewhere
    // is the route the product was designed around and this screen accepts it. The old sentence sent every
    // operator of a file-key deployment to a terminal to find out, which is the risk this lane removed.
    host.appendChild(el("div", { class: "ui-state ui-state-warn" }, [
      el("strong", { text: bl({
        en: "This control plane holds no signing key, so it cannot sign a release here.",
        ja: "このサーバーには署名鍵がないため、ここではリリースに署名できません。" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Publish a release that was signed elsewhere instead: sign the manifest with this deployment's " +
            "update-signing key — the one kept out of every node, in the deployment's authority directory — " +
            "and choose the signed file in “Publish a version”, alongside the package. Everything after that is the same.",
        ja: "ほかの場所で署名したリリースを公開してください。この配備の更新用の署名鍵（どのサーバーにも置かず、配備の CA の" +
            "保管場所にある鍵）でリリースファイルに署名し、「バージョンを公開」で、パッケージと一緒に" +
            "署名済みリリースファイルを選びます。その後の手順は同じです。" }) }),
    ]));
  }

  const rows = _AR_TARGETS.map((target) => {
    const key = arTargetKey(target.platform, target.arch);
    const active = arManifestOf(published[key]);
    const waiting = arManifestOf(pending[key]);

    let badge, version, second = null;
    if (waiting) {
      version = waiting.version || "—";
      badge = uiBadge(bl({ en: "Waiting for the package", ja: "パッケージ待ち" }), "warn");
      // What devices are getting RIGHT NOW, which is the previous release — the single most misread thing on
      // a screen like this.
      second = el("div", { class: "ui-muted", text: active
        ? bl({ en: "devices still get " + (active.version || "—"), ja: "端末にはまだ " + (active.version || "—") + " を配布しています" })
        : bl({ en: "devices are getting nothing yet", ja: "端末にはまだ何も配布していません" }) });
    } else if (active) {
      version = active.version || "—";
      badge = uiBadge(bl({ en: "Being distributed", ja: "配布中" }), "ok");
    } else {
      version = "—";
      badge = uiBadge(bl({ en: "Nothing published", ja: "未公開" }), "off");
    }

    // ★ A TENANT'S OWN VERSION IS MARKED, AND THE OPERATOR CAN TAKE IT BACK (2026-12-19). A version published inside
    // a tenant replaces the one published for every tenant, for that kind of device, and nothing on this screen
    // said which rows were which or returned the tenant to the shared version.
    const own = catalogue.tenant_id !== "deployment" && catalogue.own_targets.includes(key);
    let withdrawing = false;
    const withdraw = own && signedInAsOperator() && arMay("admin.platform.write")
      ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Withdraw", ja: "取り下げる" }) }) : null;
    if (withdraw) withdraw.addEventListener("click", async () => {
      if (withdrawing || !current()) return;
      withdrawing = true; withdraw.disabled = true;
      try { await arWithdrawTenantRelease(host, target, { current, scope: catalogue.tenant_id }); }
      finally { withdrawing = false; if (current()) withdraw.disabled = false; }
    });
    const ownLine = own ? el("div", { class: "ui-muted" }, [
      el("span", { text: bl({ en: "This tenant's own version ", ja: "このテナント専用のバージョン " }) }), withdraw].filter(Boolean)) : null;

    const floorFor = floors[key];
    let downloading = false;
    const download = active ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Download", ja: "ダウンロード" }) }) : null;
    if (download) download.addEventListener("click", async () => {
      if (downloading || !current()) return;
      downloading = true; download.disabled = true;
      try { await arDownloadArtifact(target.platform, target.arch, active, { current, scope: catalogue.tenant_id, manifestSHA256: published[key].payload_sha256 }); }
      finally { downloading = false; if (current()) download.disabled = false; }
    });
    return el("tr", {}, [
      el("td", {}, [el("div", { text: arTargetLabel(target.platform, target.arch) })]),
      el("td", {}, [el("div", { text: version }), second, ownLine].filter(Boolean)),
      el("td", {}, badge),
      el("td", { class: "ui-muted", text: active && active.not_after ? uiWhen(active.not_after) : "—" }),
      el("td", { class: "ui-muted", text: !signing ? bl({ en: "Unknown", ja: "不明" }) : floorFor
        ? bl({ en: "no older than " + floorFor, ja: floorFor + " 以上" })
        : "—" }),
      // ★ THE FIRST INSTALL HAS NO OTHER SOURCE. A device with no agent cannot use the device-facing route —
      // it has no transport identity yet — so without this the operator is told to install something the
      // product never hands them. Only an ACTIVE release: a manifest whose package has not arrived would
      // download nothing and look like a broken button.
      el("td", {}, download || el("span", { class: "ui-muted", text: "—" })),
    ]);
  });

  // ★ THE TIMING RULE IS SHOWN ABOVE THE VERSIONS, because "why has this device not updated" is answered here
  // at least as often as by the version table: a fleet on mains-power-only with nothing plugged in is not
  // behind, it is waiting.
  const w = plan && plan.window;
  // The read-only roles (analyst, auditor) see the settings; the server refuses them every change.
  const mayChange = arMay("admin.agents.write");
  const change = (disabled, onClick) => mayChange ? [el("button", {
    class: "ui-btn ui-btn-sm", disabled: disabled ? "disabled" : undefined, text: bl({ en: "Change", ja: "変更" }), onClick })] : [];
  host.appendChild(el("div", { class: "ui-toolbar" }, [
    el("div", {}, [
      el("div", { class: "ui-muted", text: bl({ en: "When updates may install", ja: "更新してよいとき" }) }),
      el("div", { text: plan === null
        ? bl({ en: "could not be read", ja: "読み込めませんでした" })
        : arWindowSummary(w) }),
    ]),
    el("span", { class: "ui-spacer" }),
    ...change(plan === null, () => { if (current() && plan !== null) openAgentWindowForm(host, w, { tenant: rolloutTenant, current }); }),
  ]));

  // A halt is set through the API during an incident; lifting it is a decision somebody makes here, with a
  // reason the audit log keeps (the server requires one in both directions).
  if (plan && plan.frozen) host.appendChild(el("div", { class: "ui-toolbar" }, [
    el("div", {}, [
      el("div", { class: "ui-muted", text: bl({ en: "Updates", ja: "更新" }) }),
      el("div", { text: bl({ en: "Paused", ja: "停止中" }) + (plan.reason ? bl({ en: ": ", ja: "：" }) + plan.reason : "") }),
    ]),
    el("span", { class: "ui-spacer" }),
    ...(mayChange ? [el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Resume updates", ja: "更新を再開" }),
      onClick: () => { if (current()) openAgentResumeForm(host, { tenant: rolloutTenant, current }); } })] : []),
  ]));

  // ★★★ WHICH VERSION THIS TENANT RUNS, WHICH IS THEIRS AND HAD NO SCREEN (2026-08-28). The operator decides
  // which versions EXIST — a tenant holds neither the vendor's signing identity nor this deployment's
  // update-signing key, so it cannot mint one. Choosing among the versions offered to it is the other half,
  // and it is the tenant's: their plan has carried the field for months, the device-facing manifest route now
  // reads it, and until this row there was nowhere to set it but a hand-written PUT.
  host.appendChild(el("div", { class: "ui-toolbar" }, [
    el("div", {}, [
      el("div", { class: "ui-muted", text: bl({ en: "The version this tenant runs", ja: "このテナントで使うバージョン" }) }),
      el("div", { text: plan === null
        ? bl({ en: "could not be read", ja: "読み込めませんでした" })
        : arRunningSummary(plan, published) }),
    ]),
    el("span", { class: "ui-spacer" }),
    ...change(plan === null, () => { if (current() && plan !== null) openAgentVersionForm(host, plan, published, { tenant: rolloutTenant, current }); }),
  ]));

  host.appendChild(el("div", { class: "ui-toolbar" }, [
    el("div", {}, [
      el("div", { class: "ui-muted", text: bl({ en: "Rollout order", ja: "配布の順番" }) }),
      el("div", { text: plan === null
        ? bl({ en: "could not be read", ja: "読み込めませんでした" })
        : arWavesSummary(plan.waves) }),
    ]),
    el("span", { class: "ui-spacer" }),
    ...change(plan === null || groupsInUse === null, () => { if (current() && plan !== null && groupsInUse !== null) openAgentWavesForm(host, plan.waves, groupsInUse, { tenant: rolloutTenant, current }); }),
  ]));

  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      el("th", { text: bl({ en: "Devices", ja: "端末の種類" }) }),
      el("th", { text: bl({ en: "Version", ja: "バージョン" }) }),
      el("th", { text: bl({ en: "State", ja: "状態" }) }),
      el("th", { text: bl({ en: "Stops being offered", ja: "配布の終了" }) }),
      // The floor is checked when this server signs, and when it publishes a release file signed elsewhere.
      el("th", { text: bl({ en: "Lowest version this server will publish", ja: "このサーバーで公開できる最低バージョン" }) }),
      el("th", { text: bl({ en: "The installer", ja: "インストーラー" }) }),
    ])),
    el("tbody", {}, rows),
  ]));

  // Operators publish a tenant replacement here, including while managing a customer.
  // Tenant administrators obtain programs from Sites; this does not grant publication rights.
  if (signedInAsOperator() && arMay("admin.platform.write")) {
    host.appendChild(arConnectorProgramsSection(current, rolloutTenant));
  }
}

// Connector publication writes one tenant override, including in the deployment view.
// Use the verified tenant read; the selected-tenant string is empty in that view.
function arConnectorProgramsSection(parentCurrent = () => true, tenant) {
  const selection = arRolloutSelection(), session = typeof idpSession === "undefined" ? null : idpSession;
  const authority = baseForPlane(_AR_PLANE), token = () => typeof localStorage === "undefined" ? "" : localStorage.getItem("adminToken") || "";
  const credential = token();
  const context = () => parentCurrent() && selection === arRolloutSelection() &&
    session === (typeof idpSession === "undefined" ? null : idpSession) && authority === baseForPlane(_AR_PLANE) && credential === token();
  const current = () => card.isConnected !== false && context();
  const card = el("div", { class: "ui-card", style: "margin-top:18px" });
  card.appendChild(el("strong", { text: bl({ en: "Connector programs", ja: "コネクターのプログラム" }) }));
  if (typeof tenant !== "string" || !tenant || tenant.trim() !== tenant) {
    card.appendChild(el("div", { role: "alert", text: bl({
      en: "The publication organization could not be verified. Reload before uploading.",
      ja: "公開先のテナントを読み込めませんでした。アップロードする前に再読み込みしてください。" }) }));
    return card;
  }
  // The tenant by the name the reader knows it by; its ID stays as the tooltip.
  const tenantName = arOrganizationName(tenant);
  card.appendChild(el("div", { class: "ui-field-hint", style: "margin-top:8px" }, [
    el("span", { text: bl({ en: "Publication organization: ", ja: "公開先のテナント：" }) }),
    el("strong", { text: tenantName, title: tenant }),
  ]));
  card.appendChild(el("div", { class: "ui-view-desc", text: bl({
    en: "These programs are available to this organization from Sites → Add connector. Uploading replaces "
      + "the program for the selected platform and architecture in this organization only. It does not change "
      + "other organizations or the shared deployment programs. Shared programs remain available where this "
      + "organization has no replacement. To publish for another organization, choose Exit tenant if needed, then open Tenants and choose Enter tenant on that organization.",
    ja: "このテナントでは、「サイト」の「コネクターを追加」から、下のプログラムを取得できます。アップロードすると、"
      + "選んだ OS とアーキテクチャのプログラムを、このテナントでだけ置き換えます。ほかのテナントや、配備で共通の"
      + "プログラムは変わりません。このテナントで置き換えていない OS とアーキテクチャでは、共通のプログラムを取得できます。"
      + "別のテナントに公開するには、必要なら「テナントを出る」を選んでから「テナント」を開き、対象のテナントで「テナントに入る」を選んでください。" }) }));
  const list = el("div", { style: "margin-top:8px" });
  card.appendChild(list);

  const refresh = connectorProgramsLoader(list, (programs) => {
    if (!programs.length) {
      list.appendChild(el("div", { class: "ui-view-desc", text: bl({
        en: "None yet for this organization. Add a program before installing a connector here.",
        ja: "このテナントで取得できるプログラムはまだありません。このテナントでコネクターを導入する前に、ここで追加してください。" }) }));
    }
    for (const p of programs) {
      list.appendChild(el("div", { style: "margin-top:4px" }, [
        el("span", { text: arConnectorTargetLabel(p.platform, p.arch), title: p.platform + "/" + p.arch }),
        el("span", { style: "margin-left:10px", class: "ui-view-desc", text: connectorProgramSize(p.size) }),
        el("span", { style: "margin-left:10px", class: "ui-view-desc",
          text: p.version ? bl({ en: "build " + p.version, ja: "ビルド " + p.version })
                          : bl({ en: "build not stated", ja: "ビルド不明" }) }),
      ]));
    }
  }, context);
  refresh();

  const fileF = el("input", { class: "ui-input", type: "file", style: "max-width:340px" });
  const pairF = el("select", { class: "ui-input", style: "max-width:200px" });
  for (const t of ["linux/amd64", "linux/arm64"]) pairF.appendChild(el("option", { value: t, text: arConnectorTargetLabel(...t.split("/")) }));
  const verF = el("input", { class: "ui-input", type: "text", style: "max-width:200px", placeholder: "0.3.0+9d0ccdb" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add it", ja: "追加" }) });
  const error = el("div", { role: "alert", class: "ui-callout ui-callout-warn", style: "display:none;margin-top:8px" });
  card.appendChild(error);
  let pending = false;
  submit.addEventListener("click", async () => {
    if (pending || !current()) return;
    const file = fileF.files && fileF.files[0];
    if (!file) { uiToast(bl({ en: "Choose the program first.", ja: "先にプログラムを選んでください。" }), "err"); return; }
    const [platform, arch] = String(pairF.value).split("/"), version = String(verF.value || "").trim();
    pending = true;
    for (const c of [fileF, pairF, verF, submit]) c.disabled = true;
    error.textContent = ""; error.style.display = "none";
    let sent = false;
    try {
      if (platform !== "linux" || !["amd64", "arm64"].includes(arch) ||
          !Number.isSafeInteger(file.size) || file.size < 0 || file.size > 64 * 1024 * 1024) throw new Error();
      const bytes = await file.arrayBuffer();
      if (!current()) return;
      if (bytes.byteLength !== file.size) throw new Error();
      const sum = await crypto.subtle.digest("SHA-256", bytes);
      if (!current()) return;
      const digest = [...new Uint8Array(sum)].map(b => b.toString(16).padStart(2, "0")).join("");
      sent = true;
      const r = await arUploadConnectorProgram(bytes, platform, arch, digest, version);
      if (!current()) return;
      const refused = arRefusalError(r);
      if (refused) throw refused;
      arConnectorProgramAck(r, { platform, arch, version, sha256: digest, size: bytes.byteLength });
      const target = arConnectorTargetLabel(platform, arch);
      uiToast(bl({ en: "Added for " + tenantName + " (" + target + ").",
                   ja: "「" + tenantName + "」に " + target + " 用のプログラムを追加しました。" }), "ok");
      fileF.value = "";
      refresh();
    } catch (e) {
      if (current()) {
        error.textContent = arConnectorUploadError(sent, e && e.refusal);
        error.title = e && e.refusal ? e.refusal.raw : "";
        error.style.display = "";
        if (sent) refresh();
      }
    } finally {
      pending = false;
      for (const c of [fileF, pairF, verF, submit]) c.disabled = false;
    }
  });
  card.appendChild(el("div", { style: "display:flex;align-items:center;gap:10px;margin-top:12px;flex-wrap:wrap" },
    [fileF, pairF, verF, submit]));
  card.appendChild(el("div", { class: "ui-field-hint", style: "margin-top:4px", text: bl({
    en: "The build is optional and worth stating: -verify asks whether every node runs the same build, and a "
      + "connector installed from a program nobody could name is outside that question.",
    ja: "ビルドの記入は任意ですが、書いておくことをお勧めします。配備のインストーラーの -verify は、すべてのサーバーが同じビルドかを確かめます。"
      + "ビルドの分からないプログラムから入れたコネクターは、その確認から外れます。" }) }));
  return card;
}

function arConnectorUploadError(sent, refusal) {
  if (refusal) return bl({ en: "The program was not added: " + refusal.en, ja: "プログラムを追加できませんでした。" + refusal.ja });
  return sent ? bl({
    en: "The connector upload could not be confirmed. It may already be saved. Your file and settings are retained; check the catalogue before choosing Add it to retry. A retry is another audited upload.",
    ja: "コネクターのプログラムが保存されたかどうか、確かめられませんでした。保存済みの可能性があります。ファイルと入力はそのまま残しています。一覧を確かめてから、「追加」でもう一度試してください。もう一度試すと、別のアップロードとして監査ログに記録されます。" }) : bl({
    en: "The connector program could not be prepared; no upload was sent. Check the selected file (maximum 64 MiB) and browser hashing support, then try again.",
    ja: "コネクターのプログラムを準備できなかったため、送信していません。選んだファイル（最大64MiB）と、ブラウザーがハッシュの計算に対応しているかを確かめて、もう一度試してください。" });
}

function arConnectorProgramAck(response, expected) {
  const p = response?.body;
  if (!response?.ok || response.status !== 200 || !arReadObject(p) ||
      p.platform !== expected.platform || p.arch !== expected.arch ||
      p.file_name !== "dsse-connector-" + expected.platform + "-" + expected.arch + ".tar.gz" ||
      p.sha256 !== expected.sha256 || p.size !== expected.size || (p.version === undefined ? "" : p.version) !== expected.version ||
      typeof p.published_at !== "string" || !Number.isFinite(Date.parse(p.published_at)) ||
      (p.published_by !== undefined && typeof p.published_by !== "string")) throw new Error();
  return p;
}

// arUploadConnectorProgram publishes the bytes. Raw, like the agent artifact beside it, and for the same
// reason: apiFetch sends JSON and this is a file.
async function arUploadConnectorProgram(bytes, platform, arch, digest, version) {
  const base = baseForPlane(_AR_PLANE);
  const token = localStorage.getItem("adminToken") || "";
  const signedIn = idpSession && idpSession.auth_method === "admin_session";
  const headers = { "content-type": "application/octet-stream", "x-artifact-sha256": digest };
  if (version) headers["x-artifact-version"] = version;
  if (!signedIn && token) headers["authorization"] = "Bearer " + token;
  if (signedIn && idpSession.csrf_token) headers["x-csrf-token"] = idpSession.csrf_token;
  if (operateTenant) headers["x-operate-tenant"] = operateTenant;
  const path = "/admin/connector-program?platform=" + encodeURIComponent(platform) +
    "&arch=" + encodeURIComponent(arch);
  try {
    const res = await fetch(base + path, { method: "PUT", headers, credentials: "include", redirect: "error", cache: "no-store", body: bytes });
    const text = await res.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch (e) { parsed = text; }
    return { ok: res.ok && !res.redirected, status: res.status, body: parsed };
  } catch (e) {
    return { ok: false, status: 0, body: { error: String(e) } };
  }
}

// arRunningSummary says, in one line, what this tenant's devices are being offered and why.
//
// ★ THE TWO STATES ARE NOT "SET" AND "UNSET". Following what the deployment offers is a choice with a
// consequence — this tenant moves when the operator publishes — and naming a version is a different one. A
// summary that said "not set" for the first would describe the ordinary state as a gap.
function arRunningSummary(plan, published) {
  if (plan?.frozen) return bl({ en: "Updates paused", ja: "更新を停止中" }) +
    (plan.reason ? bl({ en: ": ", ja: "：" }) + plan.reason : "") + bl({ en: " · ", ja: "、" }) +
    arRunningSummary({ ...plan, frozen: false }, published);
  const want = plan && String(plan.desired_version || "").trim();
  const offered = arOfferedVersions(published);
  if (!want) {
    return offered.length
      ? bl({ en: "whatever this deployment offers — now " + offered.join(", "),
             ja: "この配備が提供するバージョンに従う（現在は " + offered.join("、") + "）" })
      : bl({ en: "whatever this deployment offers", ja: "この配備が提供するバージョンに従う" });
  }
  // ★ AND A NAMED VERSION NOTHING PUBLISHES IS A HOLD, said as one. It is a legitimate thing to do — it keeps
  // a fleet where it is — and it is not the same as being up to date, so it must not read like it.
  if (offered.length && !offered.some((v) => v.toLowerCase() === want.toLowerCase())) {
    return bl({ en: want + " — held here; this deployment offers " + offered.join(", ") + ", and these devices are not moved onto it",
                ja: want + " で留めています（この配備は " + offered.join("、") + " を提供していますが、端末はそこへ移りません）" });
  }
  return bl({ en: want + " — named by this tenant", ja: want + "（このテナントが指定）" });
}

// openAgentVersionForm lets a tenant say which version its own fleet runs.
//
// ★ IT OFFERS WHAT IS PUBLISHED AND ACCEPTS ANY VERSION. Choosing from the list is the ordinary act; typing
// one that is not offered is how a fleet is HELD where it is, deliberately, and refusing that would take away
// the one control a tenant has when a release is going badly.
// Each version once: the same release published for a Mac and for Windows is one version, not two.
function arOfferedVersions(published) {
  const versions = Object.keys(published || {}).map((k) => {
    const m = arManifestOf(published[k]);
    return m && m.version;
  }).filter(Boolean);
  return [...new Set(versions)];
}

function openAgentVersionForm(host, plan, published, context) {
  const offered = arOfferedVersions(published);
  const current = (plan && String(plan.desired_version || "").trim()) || "";
  const followF = el("input", { type: "radio", name: "ar-version" });
  const nameF = el("input", { type: "radio", name: "ar-version" });
  followF.checked = current === "";
  nameF.checked = current !== "";
  const versionF = uiField({
    name: "version", label: bl({ en: "Version", ja: "バージョン" }), value: current,
    placeholder: offered[0] || "0.3.0",
    hint: offered.length
      ? bl({ en: "Offered now: " + offered.join(", "), ja: "現在提供中：" + offered.join("、") })
      : bl({ en: "Nothing is published yet.", ja: "まだ何も公開されていません。" }),
  });
  arRolloutDialog({ host, context,
    title: bl({ en: "The version this tenant runs", ja: "このテナントで使うバージョン" }),
    body: [
      el("div", { class: "ui-field" }, [
        el("label", { class: "ui-check" }, [followF, document.createTextNode(" " + bl({
          en: "Follow what this deployment offers", ja: "この配備が提供するバージョンに従う" }))]),
        el("div", { class: "ui-field-hint", text: bl({
          en: "These devices move when a new version is published for them.",
          ja: "新しいバージョンが公開されると、端末はそのバージョンに移ります。" }) }),
        el("label", { class: "ui-check" }, [nameF, document.createTextNode(" " + bl({
          en: "Run a version we name", ja: "指定したバージョンを使う" }))]),
        el("div", { class: "ui-field-hint", text: bl({
          en: "These devices stay on it. Naming one this deployment does not publish holds them where they are — " +
              "which is what to do while a release is going badly.",
          ja: "端末はそのバージョンに留まります。この配備が提供していないバージョンを指定すると、端末はいまのバージョンから" +
              "動きません。リリースに問題が出ているときは、これを使います。" }) }),
      ]),
      versionF.el,
    ],
    request: () => {
      const want = nameF.checked ? versionF.get().trim() : "";
      if (nameF.checked && !want) {
        versionF.setError(bl({ en: "Name the version, or follow what is offered.",
                               ja: "バージョンを入力するか、「この配備が提供するバージョンに従う」を選んでください。" }));
        return;
      }
      return want ? { intent: "rollout", desired_version: want } : { intent: "follow" };
    },
  });
  (nameF.checked ? versionF : { focus: () => followF.focus() }).focus();
}

// openAgentResumeForm lifts a halt: intent=freeze with frozen=false. The version, the window and the order stay
// as they are, so devices resume under the schedule they already had.
function openAgentResumeForm(host, context) {
  const reasonF = uiField({ name: "reason", label: bl({ en: "Why updates resume", ja: "再開する理由" }), required: true,
    hint: bl({ en: "Kept in the audit log.", ja: "監査ログに残ります。" }) });
  arRolloutDialog({ host, context,
    title: bl({ en: "Resume updates", ja: "更新を再開" }),
    body: [
      el("div", { class: "ui-field-hint", text: bl({
        en: "Devices start updating again, as “When updates may install” and “Rollout order” say.",
        ja: "端末は、「更新してよいとき」と「配布の順番」に従って、ふたたび更新を始めます。" }) }),
      reasonF.el,
    ],
    request: () => {
      const reason = String(reasonF.get() || "").trim();
      if (!reason) { reasonF.setError(bl({ en: "Say why updates resume.", ja: "再開する理由を入力してください。" })); return; }
      return { intent: "freeze", frozen: false, reason };
    },
  });
  reasonF.focus();
}

// Where a publication lands. Outside any tenant it is the deployment's catalogue, offered to every tenant; inside
// one it is that tenant's own shelf, which from then on takes the place of the catalogue's release for that kind
// of device in that tenant (ForTenant on the server), until Withdraw on its row takes it back. It is said first.
function arPublicationScopeNote(scope) {
  const text = scope === "deployment"
    ? bl({ en: "Publishes for the devices of every tenant. A tenant that was given its own version of this kind of device keeps getting that one.",
           ja: "すべてのテナントの端末に公開します。ただし、この種類の端末にテナント専用のバージョンを公開しているテナントには、そちらを配布します。" })
    : bl({ en: "Publishes for the devices of " + arOrganizationName(scope) + " only. From then on, its devices of this kind get the version published here instead of the one published for every tenant.",
           ja: "「" + arOrganizationName(scope) + "」の端末だけに公開します。以後、このテナントでは、この種類の端末に、すべてのテナント向けのバージョンではなく、ここで公開したバージョンを配布します。" });
  return el("div", { class: "ui-field-hint", text });
}

// The external manifest names the upload target and version. Match its declared
// bytes against the selected package before asking the authority to verify and
// publish its signature. This is not browser-side signature verification.
function arSignedPackage(env, file, digest) {
  const m = arManifestOf(env);
  if (!arReadObject(m) || !arKnownTarget(arTargetKey(m.platform, m.arch)) ||
      typeof m.version !== "string" || !m.version.trim() || !Number.isSafeInteger(m.artifact_size) ||
      m.artifact_size <= 0 || m.artifact_size !== file.size || typeof m.artifact_sha256 !== "string" ||
      m.artifact_sha256.toLowerCase() !== digest.toLowerCase()) {
    throw new Error(bl({
      en: "The signed file must name a supported target and version, and its package size and digest must match the selected file.",
      ja: "署名済みリリースファイルの内容が、選んだパッケージと合いません。対象かバージョンが正しくないか、パッケージのサイズかハッシュ値が違います。" }));
  }
  return m;
}

// arWithdrawTenantRelease takes back the version published for this tenant only, for one kind of device, after
// asking. The tenant's devices of that kind are then offered the version published for every tenant.
async function arWithdrawTenantRelease(host, target, context) {
  const label = arTargetLabel(target.platform, target.arch);
  const ok = await uiConfirm({
    title: bl({ en: "Withdraw this tenant's own version for " + label + "?", ja: "このテナント専用のバージョンを取り下げますか？" }),
    body: bl({ en: "This tenant's " + label + " devices are then offered the version published for every tenant. A device does not move back to an older version.",
               ja: "取り下げると、このテナントの「" + label + "」の端末には、すべてのテナント向けに公開したバージョンを配布します。端末が古いバージョンに戻ることはありません。" }),
    confirmLabel: bl({ en: "Withdraw", ja: "取り下げる" }),
  });
  if (!ok || !context.current()) return;
  let r = null;
  try {
    r = await apiFetch("DELETE", "/admin/agent-updates?platform=" + encodeURIComponent(target.platform) + "&arch=" +
      encodeURIComponent(target.arch) + "&expected_tenant_id=" + encodeURIComponent(context.scope), undefined, _AR_PLANE);
  } catch (_) { r = null; }
  if (!context.current()) return;
  if (r && r.status === 404) {
    uiToast(bl({ en: "This tenant has no version of its own for these devices. Reload to see what they are offered.",
                 ja: "この種類の端末には、このテナント専用のバージョンがありません。再読み込みして、配布しているバージョンを確かめてください。" }), "err");
    return;
  }
  const refusal = arRefusal(r);
  if (refusal) {
    uiToast(bl({ en: "Not withdrawn: " + refusal.en, ja: "取り下げられませんでした。" + refusal.ja }), "err");
    return;
  }
  const offered = arWithdrawAck(r, context.scope, target);
  if (offered === null) {
    uiToast(bl({ en: "Whether the version was withdrawn could not be confirmed. Reload to check.",
                 ja: "取り下げたかどうか、確かめられませんでした。再読み込みして確かめてください。" }), "err");
    return;
  }
  uiToast(offered
    ? bl({ en: "Withdrawn. These devices are now offered " + offered + ", the version published for every tenant.",
           ja: "取り下げました。この種類の端末には、すべてのテナント向けに公開した " + offered + " を配布します。" })
    : bl({ en: "Withdrawn. No version is published for every tenant for these devices, so none is offered to them.",
           ja: "取り下げました。この種類の端末には、すべてのテナント向けのバージョンを公開していないため、配布するバージョンはありません。" }), "ok");
  renderAgentReleaseList(host);
}
// The version now offered ("" for none) when the answer confirms this withdrawal, or null.
function arWithdrawAck(response, scope, target) {
  try {
    const b = arReleaseResponse(response, "admin_agent_updates.v1", scope), w = b.withdrawn;
    if (!arReadObject(w) || w.platform !== target.platform || w.arch !== target.arch || !arReadObject(w.versions) ||
        typeof b.offered !== "string") return null;
    return b.offered;
  } catch (_) { return null; }
}

// Match the acknowledged scope and package before continuing the two-step
// publication. HTTP success alone is not confirmation of the requested release.
function arPublicationAck(response, scope, manifest, expectedHash) {
  const b = arReleaseResponse(response, "admin_agent_updates.v1", scope), p = b.published;
  if (!arReadObject(p) || p.platform !== manifest.platform || p.arch !== manifest.arch || p.version !== manifest.version ||
      p.artifact_size !== manifest.artifact_size || typeof p.artifact_sha256 !== "string" ||
      p.artifact_sha256.toLowerCase() !== manifest.artifact_sha256.toLowerCase() ||
      !/^[a-f0-9]{64}$/.test(b.manifest_sha256) || !["pending", "active"].includes(b.state) ||
      (expectedHash !== undefined && (typeof expectedHash !== "string" || b.manifest_sha256 !== expectedHash.toLowerCase()))) throw new Error();
  return b.manifest_sha256;
}
function arArtifactAck(response, scope, manifest, manifestSHA256) {
  const b = arReleaseResponse(response, "admin_agent_updates.v1", scope), p = b.stored;
  if (!arReadObject(p) || p.platform !== manifest.platform || p.arch !== manifest.arch || p.version !== manifest.version ||
      p.bytes !== manifest.artifact_size || typeof p.artifact_sha256 !== "string" ||
      p.artifact_sha256.toLowerCase() !== manifest.artifact_sha256.toLowerCase() ||
      b.manifest_sha256 !== manifestSHA256 || b.active !== true || typeof b.activated !== "boolean") throw new Error();
}

// ★ THE FORM IS THE SCREEN'S REASON TO EXIST. A page that shows what is published and cannot publish sends the
// reader back to a terminal — which is exactly where the risk this lane was built to remove lives.
function openAgentReleaseForm(host) {
  if (window._arReleaseDialog?.active()) return;
  const read = window._arReleaseReadContext;
  if (!read || read.host !== host || !read.current() || !read.signingKnown || typeof read.scope !== "string") {
    uiToast(arReleaseReadError(), "err");
    return;
  }
  let chosen = null;
  const canSign = read.canSign === true;

  const fileInput = el("input", { class: "ui-input", type: "file", accept: ".pkg,.msi" });
  const fileField = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label" }, [bl({ en: "Package file", ja: "パッケージファイル" }),
      el("span", { class: "ui-field-req", text: "*" })]),
    fileInput,
    el("span", { class: "ui-field-hint", text: bl({
      en: "The file is checked here and sent as it is. Nothing is typed about it.",
      ja: "ファイルはこの画面で確かめてから、そのまま送信します。ファイルについて入力する項目はありません。" }) }),
  ]);

  // The release signed somewhere this control plane's key is not. Required when it holds no signer, and
  // available even when it does: a deployment moving its key into a token should not have to change screens.
  let chosenEnvelope = null;
  const envInput = el("input", { class: "ui-input", type: "file", accept: ".json" });
  // With a signed file, the devices, the version and the address published are the file's own; the fields beside
  // it are shown, not used, so they are locked rather than left to be edited to no effect.
  const signedNote = el("span", { class: "ui-field-hint", hidden: "hidden", text: bl({
    en: "With a signed release file, the devices, the version and the download address are the file's own.",
    ja: "署名済みリリースファイルを選ぶと、対象の端末、バージョン、ダウンロード先は、そのファイルの内容になります。" }) });
  const envField = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label" }, [
      bl({ en: "Signed release file", ja: "署名済みリリースファイル" }),
      canSign ? el("span", { class: "ui-field-hint", text: bl({ en: " (optional)", ja: "（任意）" }) })
                        : el("span", { class: "ui-field-req", text: "*" })]),
    envInput,
    el("span", { class: "ui-field-hint", text: bl({
      en: "Signed away from this control plane, with the key no node holds. What it says about the package is " +
          "checked against the package you chose before anything is published.",
      ja: "どのサーバーにも置いていない鍵で、このサーバーの外で署名したファイルです。その内容が選んだパッケージと一致するかを、" +
          "公開する前にこの画面で確かめます。" }) }),
    signedNote,
  ]);
  // Every change of the signed file — a new one, or none — is a new selection; a read that began under an
  // earlier selection says nothing about the current one.
  let envelopeSelection = 0;
  envInput.addEventListener("change", async () => {
    chosenEnvelope = envInput.files && envInput.files[0];
    const selection = ++envelopeSelection;
    lock();
    // ★ WHAT IS PUBLISHED IS WHAT THE SIGNED FILE SAYS (0.4.1 final acceptance A, 2026-11-09). With a signed
    // file the version, the devices and the download address come from it, and the fields beside it kept
    // showing a guess from the package's name — the walk saw "0.4.1-windows-x64.msi" in the version field and
    // an empty address, and the release that went out was 0.4.1+source-…. The fields now show the file's own
    // values. Nothing is decided here: the file is checked against the package when Publish is pressed.
    //
    // ★ AND ONLY THE FILE STILL CHOSEN WHEN THE READ FINISHES (review FINAL-A-R1, 2026-11-09). The read is
    // asynchronous: choosing A, then B before A was read, let A's values land on a form that will publish B;
    // choosing A, then no file, let A's values replace what the operator had typed for a locally signed
    // release. A read that finishes under a later selection is dropped.
    if (!chosenEnvelope) return;
    let m = null;
    try { m = arManifestOf(JSON.parse(await chosenEnvelope.text())); } catch (e) { m = null; }
    if (selection !== envelopeSelection || !arReadObject(m)) return;
    if (typeof m.version === "string" && m.version.trim()) versionF.set(m.version.trim());
    if (arKnownTarget(arTargetKey(m.platform, m.arch))) targetF.set(arTargetKey(m.platform, m.arch));
    if (typeof m.artifact_url === "string" && m.artifact_url.trim()) urlF.set(m.artifact_url.trim());
  });

  const targetF = uiField({
    name: "target", label: bl({ en: "Which devices", ja: "対象の端末" }), type: "select",
    value: arTargetKey("darwin", "arm64"),
    options: _AR_TARGETS.map((t) => ({ value: arTargetKey(t.platform, t.arch), label: bl(t.t) })),
  });

  const versionF = uiField({
    name: "version", label: bl({ en: "Version", ja: "バージョン" }), required: true, placeholder: "0.3.0",
    hint: bl({ en: "What the agent will report once it has updated.", ja: "更新後にエージェントが報告するバージョンです。" }),
  });

  const urlF = uiField({
    name: "url", label: bl({ en: "Where devices download it", ja: "端末のダウンロード先" }), required: true,
    placeholder: "https://…/steer/agent-update-artifact?platform=darwin&arch=arm64",
    hint: bl({
      en: "Typed once per kind of device; it is filled in from last time after that.",
      ja: "端末の種類ごとに一度入力すれば、次からは前回の値が入ります。" }),
  });

  // Filling in from the file is the point of choosing it first: the version and the target are in its name,
  // and the address was used last time for that target.
  fileInput.addEventListener("change", () => {
    chosen = fileInput.files && fileInput.files[0];
    if (!chosen) return;
    if (chosenEnvelope) return; // the signed file names the version and the devices
    const v = arGuessVersion(chosen.name);
    if (v && !versionF.get()) versionF.set(v);
    const [platform, arch] = String(targetF.get()).split("/");
    const t = arGuessTarget(chosen.name, { platform, arch });
    if (t) targetF.set(arTargetKey(t.platform, t.arch));
    const prev = arManifestOf((window._arLastPublished || {})[targetF.get()]);
    if (prev && prev.artifact_url && !urlF.get()) urlF.set(prev.artifact_url);
  });

  targetF.el.addEventListener("change", () => {
    const prev = arManifestOf((window._arLastPublished || {})[targetF.get()]);
    if (prev && prev.artifact_url) urlF.set(prev.artifact_url);
  });

  let pending = false, closed = false, staged = null, observer;
  const progress = el("div", { class: "ui-muted", role: "status" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Publish", ja: "公開" }) });
  const close = () => {
    if (closed) return;
    closed = true; observer?.disconnect(); backdrop.remove(); document.removeEventListener("keydown", onKey);
    if (window._arReleaseDialog === controller) delete window._arReleaseDialog;
  };
  const active = () => {
    if (closed) return false;
    if (host.isConnected === false || !read.current()) { close(); return false; }
    return true;
  };
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => { if (!pending) close(); } });
  const onKey = e => { if (e.key === "Escape" && !pending) close(); };
  const backdrop = el("div", { class: "ui-modal-backdrop", onClick: e => { if (e.target === backdrop && !pending) close(); } }, [
    el("div", { class: "ui-modal", role: "dialog" }, [
      el("div", { class: "ui-modal-head", text: bl({ en: "Publish a version", ja: "バージョンを公開" }) }),
      el("div", { class: "ui-modal-body" }, [arPublicationScopeNote(read.scope), fileField, envField, targetF.el, versionF.el, urlF.el, progress]),
      el("div", { class: "ui-modal-foot" }, [cancel, submit]),
    ]),
  ]);
  const controller = { active };
  window._arReleaseDialog = controller;
  const signedFields = () => [targetF, versionF, urlF].flatMap((f) =>
    f.el && typeof f.el.querySelectorAll === "function" ? Array.from(f.el.querySelectorAll("input,select,textarea")) : []);
  const lock = () => {
    const fromFile = new Set(chosenEnvelope ? signedFields() : []);
    backdrop.querySelectorAll("input,select,textarea").forEach(n => { n.disabled = pending || staged !== null || fromFile.has(n); });
    signedNote.hidden = !chosenEnvelope;
    cancel.disabled = submit.disabled = pending;
    submit.textContent = staged
      ? bl({ en: "Retry package", ja: "パッケージをもう一度送信" })
      : bl({ en: "Publish", ja: "公開" });
  };
  document.body.appendChild(backdrop); document.addEventListener("keydown", onKey);
  submit.addEventListener("click", async () => {
    if (!active() || pending) return;
    // Capture this attempt before the first await; programmatic input changes
    // must not substitute another file even while the controls are disabled.
    const file = staged ? staged.file : chosen, signedFile = chosenEnvelope;
    let version = staged ? staged.manifest.version : versionF.get();
    const artifactURL = urlF.get(), parts = String(targetF.get()).split("/");
    if (!file) { uiToast(bl({ en: "Choose the package file.", ja: "パッケージファイルを選んでください。" }), "err"); return; }
    if (!staged && !canSign && !signedFile) {
      uiToast(bl({ en: "Choose the signed release file — this control plane cannot sign one.", ja: "署名済みリリースファイルを選んでください。このサーバーでは署名できません。" }), "err"); return;
    }
    if (!staged && !signedFile && (!versionF.validate() || !urlF.validate())) return;
    pending = true; lock(); progress.setAttribute("role", "status");
    let sent = staged !== null, published = staged !== null;
    try {
      if (!staged) {
        progress.textContent = bl({ en: "Checking the package…", ja: "パッケージを確認中…" });
        const digest = await arHash(file);
        if (!active()) return;
        const now = new Date(), iso = d => d.toISOString().replace(/\.\d+Z$/, "Z");
        let envelope, manifest = { version, platform: parts[0], arch: parts[1], channel: "stable", delivery: "dsse",
          artifact_kind: parts[0] === "windows" ? "msi" : "pkg", artifact_url: artifactURL,
          artifact_sha256: digest, artifact_size: file.size, released_at: iso(now), not_after: iso(new Date(now.getTime() + 180 * 24 * 3600 * 1000)) };
        if (signedFile) {
          progress.textContent = bl({ en: "Checking the signed file…", ja: "署名済みリリースファイルを確認中…" });
          try { envelope = JSON.parse(await signedFile.text()); }
          catch (_) { throw new Error(bl({ en: "That is not a signed release file.", ja: "署名済みリリースファイルではありません。" })); }
          if (!active()) return;
          manifest = arSignedPackage(envelope, file, digest); version = manifest.version;
        }
        if (!active()) return;
        progress.textContent = bl({ en: "Publishing…", ja: "公開中…" }); sent = true;
        const signed = await apiFetch(signedFile ? "PUT" : "POST", "/admin/agent-updates?expected_tenant_id=" + encodeURIComponent(read.scope), signedFile ? envelope : manifest, _AR_PLANE);
        if (!active()) return;
        const refused = arRefusalError(signed);
        if (refused) throw refused;
        const manifestSHA256 = arPublicationAck(signed, read.scope, manifest, signedFile ? envelope.payload_sha256 : undefined);
        published = true;
        // Keep the acknowledged file and manifest for this dialog. An upload retry
        // must not sign or publish again, or replace another writer's newer release.
        staged = { file, manifest, manifestSHA256 };
      }
      const { manifest, manifestSHA256 } = staged;
      progress.textContent = bl({ en: "Sending the package…", ja: "パッケージを送信中…" });
      const upload = await arUploadArtifact(file, manifest.platform, manifest.arch, { scope: read.scope, manifestSHA256 });
      if (!active()) return;
      const refusedUpload = arRefusalError(upload);
      if (refusedUpload) throw refusedUpload;
      arArtifactAck(upload, read.scope, manifest, manifestSHA256);
      close();
      uiToast(bl({ en: version + " is now what these devices are offered.", ja: version + " の配布を始めました。" }), "ok");
      renderAgentReleaseList(host);
    } catch (e) {
      if (!active()) return;
      const refusal = e && e.refusal;
      progress.title = refusal ? refusal.raw : "";
      if (!sent) { progress.textContent = ""; uiToast(e.message || String(e), "err"); }
      else if (refusal) {
        progress.setAttribute("role", "alert");
        progress.textContent = published
          ? bl({ en: version + " was published, but the server refused its package: " + refusal.en,
                 ja: version + " は公開しましたが、パッケージを送れませんでした。" + refusal.ja })
          : bl({ en: "Not published: " + refusal.en, ja: "公開できませんでした。" + refusal.ja });
      } else {
        progress.setAttribute("role", "alert");
        progress.textContent = published
          ? bl({ en: version + " was published, but package delivery could not be confirmed. It may already be active. Retry package sends the same file without publishing again. If the release changed, cancel and reload before continuing.",
                 ja: version + " は公開しましたが、パッケージを送れたかどうか、確かめられませんでした。すでに有効になっている可能性があります。「パッケージをもう一度送信」を押すと、公開はし直さずに同じファイルを送ります。公開の内容が変わった場合は、キャンセルして再読み込みしてください。" })
          : bl({ en: "Publication could not be confirmed. The release may already be saved. Retry with Publish, or cancel and reload before making another change.",
                 ja: "公開されたかどうか、確かめられませんでした。すでに保存されている可能性があります。「公開」でもう一度試すか、キャンセルして再読み込みしてから変更してください。" });
      }
    } finally { pending = false; if (active()) lock(); }
  });
  observer = new MutationObserver(() => { active(); });
  observer.observe(document.body, { childList: true, subtree: true });
  active();
}
