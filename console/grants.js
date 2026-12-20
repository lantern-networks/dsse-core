"use strict";

// grants.js — "Access Approvals" on the shared ui.js pattern. These are the access approvals minted after a user signs in
// through your identity provider: access is permitted only while an approval is live, and Revoke is
// checked by the receiving server; other servers need the configuration update.
//
// Loaded after app.js (apiFetch / bl / escapeHtml / el / ui* in scope). app.js dispatches here for
// custom: "grants". Backend: GET /admin/grants -> {grants:[…]} + POST /admin/grants/{id}/revoke.

// _grantsShowAll: list filter state — false (default) shows only live approvals; true includes history.
let _grantsShowAll = false;

function grantRFC3339Time(value) {
  const m = typeof value === "string" && /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.exec(value);
  if (!m) return NaN;
  const [year,month,day,hour,minute,second] = m.slice(1).map(Number);
  const days = new Date(Date.UTC(2000 + year % 400,month,0)).getUTCDate();
  if (month < 1 || month > 12 || day < 1 || day > days || hour > 23 || minute > 59 || second > 59) return NaN;
  return Date.parse(value);
}
function grantExpiryTime(g) { return grantRFC3339Time(g.expires_at); }

function grantStatus(g, nowMs) {
	if (g.revoked && g.reauthenticate_after) return { label: { en: "Revoked", ja: "失効済み" }, kind: "off" };
  if (g.revoked && g.consumed_at) return { label: { en: "Used", ja: "使用済み" }, kind: "off" };
  if (g.revoked) return { label: { en: "Revoked", ja: "失効済み" }, kind: "off" };
  const exp = grantExpiryTime(g);
  if (!Number.isFinite(exp)) return { label: { en: "Unknown expiry", ja: "期限が不明" }, kind: "warn" };
  if (exp <= nowMs) return { label: { en: "Expired", ja: "期限切れ" }, kind: "warn" };
  return { label: { en: "Active", ja: "有効" }, kind: "ok" };
}

function grantTime(s) {
  if (!s) return "—";
  const t = Date.parse(s);
  if (isNaN(t)) return s;
  // Compact: approvals are short-lived — minute precision, no seconds, so ten columns stay readable.
  return window.dsseFormatTime(t, { year: "2-digit", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", second: undefined });
}

// grantRemaining renders how long an ACTIVE approval has left ("in 14 min"), so Expires answers the
// operator's real question — "is this still letting someone in, and for how much longer?"
function grantRemaining(g, nowMs) {
  if (g.revoked) return "";
  const exp = grantExpiryTime(g);
  if (isNaN(exp) || exp <= nowMs) return "";
  const min = Math.round((exp - nowMs) / 60000);
  if (min < 60) return bl({ en: "in " + min + " min", ja: "残り" + min + "分" });
  const h = Math.floor(min / 60), m = min % 60;
  return bl({ en: "in " + h + " h " + m + " min", ja: "残り" + h + "時間" + m + "分" });
}

// acrMeaning translates the raw assurance code (acr) the IdP asserted into what it MEANS for the
// operator. Unknown codes fall through to the raw value — an operator-configured acr is meaningful as-is.
// enrolmentNoteText says what the enrolment record says, in the reader's language. The Edge writes these four
// sentences into the device ledger (enroll_endpoint.go, enroll_eligibility_idp.go,
// connector_enrolment_identity.go), and the ledger keeps them — so a record written by any version reads the
// same here. Anything else is a note an administrator typed, and is shown as typed.
//
// ★ 2026-11-04, acceptance A, third run: "enrolled with a token issued by …" in English on the Japanese screen.
function enrolmentNoteText(note) {
  const n = String(note || "").trim();
  let m;
  if ((m = /^enrolled with a token issued by (.+)$/.exec(n))) {
    // "label (principal id)" since 2026-11-06; the reader is told who, and the id is for the record.
    const who = (/^(.+) \(([^()\s]+)\)$/.exec(m[1]) || [null, m[1]])[1];
    return bl({ en: "Enrolled with a token issued by " + who, ja: who + " が発行した登録トークンで登録" });
  }
  if ((m = /^enrolled via IdP login by (.+) \(issuer (.*)\)$/.exec(n))) {
    const issuer = m[2].trim();
    return bl({ en: "Enrolled by " + m[1] + " signing in" + (issuer ? " at " + issuer : ""),
      ja: m[1] + " のサインインで登録" + (issuer ? "（" + issuer + "）" : "") });
  }
  if ((m = /^enrolled as a connector for site (.+)$/.exec(n))) {
    return bl({ en: "Enrolled as the connector of site " + m[1], ja: "サイト「" + m[1] + "」のコネクターとして登録" });
  }
  if (n === "enrolled via POST /enroll") {
    return bl({ en: "Enrolled; who approved it was not recorded", ja: "登録（承認した人の記録なし）" });
  }
  return n;
}

function acrMeaning(acr) {
  const a = (acr || "").trim();
  if (a === "phishing_resistant") return { label: { en: "Phishing-resistant passkey", ja: "フィッシング耐性のあるパスキー" }, kind: "ok" };
  // ★ NOTHING REPORTED IS NOT A PASSWORD (2026-12-11, found writing the Access Approvals help). Google sends no
  // assurance level and Entra usually none, so a sign-in with a second factor read "Password (single factor)".
  if (a === "") return { label: { en: "Not reported by the IdP", ja: "IdP からの情報なし" }, kind: "off" };
  if (a === "0" || a === "1") return { label: { en: "Password (single factor)", ja: "パスワードのみ" }, kind: "warn" };
  return null;
}

// AMR_LABELS translates RFC 8176 authentication-method values (amr) to readable methods.
const AMR_LABELS = {
  pwd: { en: "Password", ja: "パスワード" },
  password: { en: "Password", ja: "パスワード" },
  otp: { en: "One-time code", ja: "ワンタイムパスワード" },
  totp: { en: "One-time code (app)", ja: "ワンタイムパスワード（アプリ）" },
  sms: { en: "One-time code (SMS)", ja: "ワンタイムパスワード（SMS）" },
  webauthn: { en: "Passkey (WebAuthn)", ja: "パスキー（WebAuthn）" },
  hwk: { en: "Hardware key", ja: "ハードウェアキー" },
  swk: { en: "Software key", ja: "ソフトウェアキー" },
  fpt: { en: "Biometric", ja: "生体認証" },
  face: { en: "Biometric (face)", ja: "生体認証（顔）" },
  pin: { en: "PIN", ja: "PIN" },
  mfa: { en: "Multi-factor", ja: "多要素認証" },
  user: { en: "User presence", ja: "ユーザーの存在確認" },
};

// signInMethod: the amr claim when the IdP sent one; otherwise the method is implied by the assurance
// level the ceremony enforced (a phishing_resistant grant WAS a passkey sign-in; acr=1 was a password).
function signInMethod(g) {
  const amr = (g.amr || []).filter(Boolean);
  if (amr.length) return amr.map((m) => bl(AMR_LABELS[String(m).toLowerCase()] || { en: m, ja: m })).join(" + ");
  if ((g.acr || "").trim() === "phishing_resistant") return bl({ en: "Passkey (WebAuthn)", ja: "パスキー（WebAuthn）" });
  // The IdP did not say how the person signed in; the screen does not guess a password.
  return bl({ en: "Not reported by the IdP", ja: "IdP からの情報なし" });
}

function renderGrantsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Access Approvals", ja: "アクセス承認" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Access granted after identity-provider sign-in. Revoking an approval requires a new identity verification before access can be granted again. Every DSSE Edge applies it on its own, usually within half a minute.",
        ja: "IdP でサインインして本人確認を済ませた人に与える、アクセスの承認です。承認を失効させると、次にアクセスするにはもう一度本人確認が必要です。失効は、ふつう30秒以内にすべての DSSE Edge に反映されます。",
      }) }),
    ]),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderGrantsList(host) }),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  renderGrantsList(host);
}

async function renderGrantsList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let grants;
  try {
    // two-planes-deliberate: /admin/tenant supplies only WHICH organization this is, and every row is checked to belong to it; an organization's identity does not change between the two answers (2026-11-06).
    const [r, tenant] = await Promise.all([apiFetch("GET", "/admin/grants"), apiFetch("GET", "/admin/tenant")]);
    if (!r?.ok || !tenant?.ok) throw grantReadError(!r?.ok ? r : tenant);
    grants = validatedAccessGrants(r.body, tenant.body);
  } catch (e) {
    if (!current()) return;
    // Said in the reader's words; what the server or the check said is kept as the tooltip only.
    uiState(host, "error", e?.reader ? e.message : grantUnreadable(), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderGrantsList(host) });
    const box = host.querySelector && host.querySelector(".ui-state");
    const detail = e?.reader ? e.detail : String(e?.message || "");
    if (box && detail) box.setAttribute("title", detail);
    drawGrantNotices(host); return;
  }

  if (!grants.length) {
    if (!current()) return;
    uiState(host, "empty", bl({ en: "No access approvals yet. One appears here after a person signs in through your identity provider.", ja: "アクセス承認はまだありません。ユーザーが IdP でサインインすると、ここに表示されます。" }));
    drawGrantNotices(host); return;
  }

  // Resolve the opaque IdP subject (g.user_id — a sub/UUID) to a readable person via the synced directory. The
  // raw sub is unreadable, so the User column shows the person's name + email; it falls back to the raw id only
  // if the directory is unavailable or the user isn't in it.
  // The grant itself carries the person (email / username / display name captured from the verified ID
  // token at mint time). The synced directory is only a FALLBACK for grants minted before that existed.
  const dir = {};
  try {
    const dr = await apiFetch("GET", "/admin/human-identities", null, "control");
    const items = (dr && dr.ok && dr.body) ? (dr.body.identities || dr.body.items || (Array.isArray(dr.body) ? dr.body : [])) : [];
    items.forEach((i) => {
      const rec = { name: ((i && i.display_name) || "").trim(), email: ((i && i.email) || "").trim(), subject: ((i && i.subject) || "").trim() };
      [i && i.id, i && i.subject, i && i.email].forEach((k) => { if (k) dir[k] = rec; });
    });
  } catch (e) { /* directory optional — fall back to the raw id */ }
  const resolveUser = (uid) => dir[uid] || null;

  // IdP display names (so the column says "Keycloak Lab", not "keycloak-lab") — best-effort.
  const idpNames = {};
  try {
    const ir = await apiFetch("GET", "/admin/idp-connections");
    ((ir && ir.ok && ir.body && (ir.body.connections || ir.body.idp_connections)) || []).forEach((c) => {
      if (c && c.idp_id) idpNames[c.idp_id] = (c.display_name || "").trim();
    });
  } catch (e) { /* best-effort */ }

  // Device notes (the operator's own label for mac-dev-1 etc.) — best-effort.
  const deviceNotes = {};
  try {
    const er = await apiFetch("GET", "/admin/enrolled-devices");
    ((er && er.ok && er.body && er.body.devices) || []).forEach((d) => {
      if (d && d.identity) deviceNotes[d.identity] = (d.note || "").trim();
    });
  } catch (e) { /* best-effort */ }

  const now = Date.now();
  const buildRow = (g) => {
    const st = grantStatus(g, now);

    // WHO: prefer the identity the grant itself recorded; directory fallback. When neither knows the
    // person (grants minted before identity capture, against a since-reset IdP), SAY it is unknown —
    // an unexplained raw subject id is exactly the kind of display this page must not have.
    const person = resolveUser(g.user_id);
    const displayName = g.user_display_name || (person && person.name) || g.username || "";
    const email = g.user_email || (person && person.email) || "";
    const primary = displayName || email || "";
    const userKids = primary
      ? [el("strong", { text: primary })]
      : [el("span", { text: bl({ en: "Unknown user", ja: "不明なユーザー" }) }),
         el("div", { class: "ui-view-desc" }, el("code", { text: g.user_id || "—" }))];
    if (email && email !== primary) userKids.push(el("div", { class: "ui-view-desc", text: email }));
    if (g.username && g.username !== primary) userKids.push(el("div", { class: "ui-view-desc", text: g.username }));

    // DEVICE the approval is bound to (the East-West gate only honors it from this device). The operator
    // note is shown only when it reads like a human label — machine seed markers are not information.
    const note = (g.device_id && deviceNotes[g.device_id]) || "";
    const humanNote = note && !/^[a-z0-9_]+$/.test(note) ? note : "";
    const deviceKids = g.device_id
      ? [el("span", { text: g.device_id })]
      : [el("span", { class: "ui-view-desc", text: bl({ en: "Not device-bound", ja: "端末の指定なし" }) })];
    if (humanNote) deviceKids.push(el("div", { class: "ui-view-desc", text: enrolmentNoteText(humanNote) }));

    // WHAT the ceremony was run for (recorded at approval; older approvals predate the field).
    const destCell = g.scope ? el("code", { text: g.scope }) : el("span", { class: "ui-view-desc", text: "—" });

    // Assurance: what the level MEANS, with the raw code kept underneath for auditability.
    const meaning = acrMeaning(g.acr);
    const acrKids = meaning ? [uiBadge(bl(meaning.label), meaning.kind)] : [el("code", { text: g.acr || "—" })];
    if (meaning && g.acr) acrKids.push(el("div", { class: "ui-view-desc" }, el("code", { text: "acr=" + g.acr })));

    // One validity cell: when it expires (the operator's live question, with time left) over when it
    // was granted — two related times don't need two columns.
    const expireKids = [document.createTextNode(grantTime(g.expires_at))];
    const remain = grantRemaining(g, now);
    if (remain) expireKids.push(el("div", { class: "ui-view-desc", text: remain }));
    expireKids.push(el("div", { class: "ui-view-desc", text: bl({ en: "granted ", ja: "承認：" }) + grantTime(g.issued_at) }));

    return el("tr", {}, [
      el("td", {}, userKids),
      el("td", {}, deviceKids),
      el("td", {}, destCell),
      el("td", { text: idpNames[g.idp_id] || g.idp_id || "—" }),
      el("td", {}, acrKids),
      el("td", { text: signInMethod(g) }),
      el("td", {}, expireKids),
      el("td", {}, uiBadge(bl(st.label), st.kind)),
      el("td", { class: "ui-row-actions" }, g.revoked ? null : grantRevokeButton(g, host, primary || email || g.user_id)),
    ]);
  };
  // Searchable: person (name / email / username), device, destination, IdP, or status.
  const hay = (g) => {
    const person = resolveUser(g.user_id);
    return [g.user_display_name, g.user_email, g.username, person && person.name, person && person.email,
      person && person.subject, g.user_id, g.device_id, g.scope, idpNames[g.idp_id], g.idp_id,
      bl(grantStatus(g, now).label)].filter(Boolean).join(" ");
  };
  const table = (list) => el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "User", ja: "ユーザー" }), bl({ en: "Device", ja: "端末" }), bl({ en: "Approved for", ja: "承認の対象" }),
      bl({ en: "Identity provider", ja: "IdP" }), bl({ en: "Assurance", ja: "保証レベル" }),
      bl({ en: "Sign-in method", ja: "サインイン方法" }), bl({ en: "Expires", ja: "期限" }),
      bl({ en: "Status", ja: "状態" }), bl({ en: "Actions", ja: "操作" }),
    ].map((t) => el("th", { text: t })))),
    el("tbody", {}, list.map(buildRow)),
  ]);

  // Default to LIVE approvals — the operator's working set. Revoked/expired history is one click away
  // (and still searchable there), instead of burying the few active grants under weeks of dead rows.
  const active = grants.filter((g) => grantStatus(g, now).kind === "ok");
  const showAll = _grantsShowAll || active.length === 0; // nothing active -> show history rather than an empty page
  const shown = showAll ? grants : active;
  const filterBar = el("div", { class: "ui-row-actions", style: "margin-bottom:8px" }, [
    el("button", {
      class: "ui-btn ui-btn-sm" + (showAll ? "" : " ui-btn-primary"),
      text: bl({ en: "Active", ja: "有効" }) + " (" + active.length + ")",
      onClick: () => { _grantsShowAll = false; renderGrantsList(host); },
    }),
    el("button", {
      class: "ui-btn ui-btn-sm" + (showAll ? " ui-btn-primary" : ""),
      text: bl({ en: "All (incl. used/revoked/expired)", ja: "すべて（使用済み、失効済み、期限切れを含む）" }) + " (" + grants.length + ")",
      onClick: () => { _grantsShowAll = true; renderGrantsList(host); },
    }),
  ]);

  if (!current()) return;
  host.innerHTML = "";
  drawGrantNotices(host);
  host.appendChild(filterBar);
  host.appendChild(paSearchTable(bl({ en: "Search by user, email, device, destination, or identity provider…", ja: "ユーザー、メールアドレス、端末、宛先、IdP で検索…" }), shown, hay, table, bl({ en: "No matches.", ja: "一致する承認はありません。" })));
}

function accessGrantObject(v) { return v && typeof v === "object" && !Array.isArray(v); }
function accessGrantText(v) { return typeof v === "string" && v.trim() !== ""; }
function validatedAccessGrants(body, tenant) {
  if (!accessGrantObject(tenant) || !accessGrantText(tenant.tenant_id) || !accessGrantObject(body) || !Array.isArray(body.grants)) throw new Error("Invalid access approval response");
  const ids = new Set();
  for (const g of body.grants) {
    if (!accessGrantObject(g) || !accessGrantText(g.grant_id) || g.tenant_id !== tenant.tenant_id || ids.has(g.grant_id) ||
        (g.revoked !== undefined && typeof g.revoked !== "boolean") ||
		(g.reauthenticate_after !== undefined && (!Number.isFinite(grantRFC3339Time(g.reauthenticate_after)) || !g.revoked)) ||
        (g.consumed_at !== undefined && (!Number.isFinite(grantRFC3339Time(g.consumed_at)) || !g.revoked || !g.authentication_request_id)) ||
        ["user_id","user_email","username","user_display_name","device_id","idp_id","acr","scope","issued_at","expires_at"].some(k => g[k] !== undefined && typeof g[k] !== "string") ||
        (g.amr !== undefined && (!Array.isArray(g.amr) || g.amr.some(v => typeof v !== "string")))) throw new Error("Invalid access approval record");
    ids.add(g.grant_id);
  }
  return body.grants;
}
function grantUnconfirmed() { return bl({en:"The revocation outcome is unconfirmed. Check the approval and retry revocation.",ja:"失効させられたかどうか、確かめられませんでした。一覧で承認の状態を見てから、もう一度失効させてください。"}); }
// grantFail is an error in the reader's words; the server's own sentence rides along as .detail, for a tooltip.
function grantFail(message, detail) { const e = new Error(message); e.reader = true; e.detail = detail || ""; return e; }
function grantServerText(r) { const b = r?.body; return typeof b === "string" ? b : accessGrantText(b?.error) ? b.error : ""; }
function grantUnreadable() { return bl({ en: "The access approvals could not be read. Try again.", ja: "アクセス承認を読み込めませんでした。もう一度試してください。" }); }
function grantNoRole(raw) {
  return /has not delegated/.test(raw)
    ? bl({ en: "This tenant has not delegated its management to the operator, so its access approvals are not available here.", ja: "このテナントから運用を任されていないため、アクセス承認を扱えません。" })
    : null;
}
function grantReadError(r) {
  const raw = grantServerText(r);
  if (r?.status === 403) return grantFail(grantNoRole(raw) || bl({ en: "Your role does not allow viewing access approvals.", ja: "アクセス承認を見る権限がありません。" }), raw);
  return grantFail(grantUnreadable(), raw || (r?.status ? "HTTP " + r.status : ""));
}
// grantRefusal says what a refused revocation means. A server that refused (403, 404) did nothing; anything else
// does not say whether the approval was revoked, and is reported as unconfirmed.
function grantRefusal(r) {
  const raw = grantServerText(r);
  const refused = message => { const e = grantFail(message, raw); e.refused = true; return e; };
  if (r?.status === 403) return refused(grantNoRole(raw) || bl({ en: "Your role does not allow revoking access approvals.", ja: "アクセス承認を失効させる権限がありません。" }));
  if (r?.status === 404) return refused(bl({ en: "This approval no longer exists. Reload the list.", ja: "この承認は見つかりませんでした。一覧を再読み込みしてください。" }));
  return grantFail(grantUnconfirmed(), raw);
}
function grantRevokeOutcome(r, g) {
  const b = r?.body;
  const boundary = accessGrantObject(b) && Number.isFinite(grantRFC3339Time(b.reauthenticate_after));
  const legacy = accessGrantObject(b) && b.fresh_identity_required === false && !b.reauthenticate_after;
  const widened = accessGrantObject(b) && b.reauthentication_scope === "tenant" && boundary;
  if (accessGrantObject(b) && b.reauthentication_scope !== undefined && !["approval","tenant"].includes(b.reauthentication_scope)) throw new Error(grantUnconfirmed());
  const same = accessGrantObject(b) && b.grant_id === g.grant_id && b.tenant_id === g.tenant_id && (boundary || legacy) && !(boundary && b.fresh_identity_required === false);
  if (r?.ok && r.status === 200 && same && b.status === "revoked" && (b.persistence === undefined || b.persistence === "saved_non_atomic")) return {partial:false,nonAtomic:b.persistence === "saved_non_atomic",legacy,widened};
  if (!r?.ok && r?.status === 500 && same && b.status === "partial" && b.applied === true && b.persistence === "unconfirmed") return {partial:true,legacy,widened};
  if (r?.ok || (accessGrantObject(b) && b.status === "partial")) throw new Error(grantUnconfirmed());
  throw grantRefusal(r);
}
function grantRevokeButton(g, host, label, retry = false, partial = false) {
  const button = el("button", {class:"ui-btn ui-btn-sm ui-btn-danger", text: retry ? (partial ? bl({en:"Retry saving revocation",ja:"失効の保存を再試行"}) : bl({en:"Retry revocation",ja:"失効を再試行"})) : bl({en:"Revoke",ja:"失効"}), onClick: async () => {
    if (button.disabled) return; button.disabled = true;
    try { await revokeGrant(g, host, label, retry); } finally { button.disabled = false; }
  }});
  return button;
}
function drawGrantNotices(host) {
  for (const notice of (host.__grantNotices || new Map()).values()) {
    host.appendChild(el("div", {class:"ui-callout ui-callout-warn",role:"alert"}, [
      el("p",{text:(notice.label || bl({en:"Access approval",ja:"アクセス承認"})) + bl({en:": ",ja:"："}) + notice.message,title:notice.detail || null}),
      notice.retry === false ? null : grantRevokeButton(notice.grant,host,notice.label,true,notice.partial),
    ]));
  }
}
async function revokeGrant(g, host, label, retry = false) {
  const pending = host.__grantPending || (host.__grantPending = new Set());
  const notices = host.__grantNotices || (host.__grantNotices = new Map());
  const key = g.tenant_id + "\0" + g.grant_id;
  if (pending.has(key)) return; pending.add(key);
  try {
    if (!retry && !await uiConfirm({
      title:bl({en:"Revoke this access?",ja:"この承認を失効させますか？"}),
      body:bl({en:"Revoke this approval. When fresh identity verification is activated fleet-wide, a new identity verification is required before access can be granted again. During an upgrade, only this approval is revoked; the result will show whether fresh verification is enforced. If revocation protection requires consolidation, other approvals in this organization may also require fresh verification. Every DSSE Edge applies the revocation on its own, usually within half a minute. This cannot be undone.",ja:"この承認を失効させます。元に戻せません。失効は、ふつう30秒以内にすべての DSSE Edge に反映されます。すべてのサーバーで再度の本人確認が有効なら、この人が次にアクセスするときに、もう一度本人確認を求めます。失効を確実にするために範囲をこのテナント全体に広げることがあり、そのときは、このテナントのほかの承認にも、もう一度本人確認を求めることがあります。バージョンの更新中で、再度の本人確認がまだすべてのサーバーで有効でないときは、範囲を広げず、この承認だけを失効させます。このときは、IdP にサインインしたままの人に、本人確認をやり直さずに新しい承認が与えられることがあります。どちらになったかは、結果に表示します。"}),
      confirmLabel:bl({en:"Revoke",ja:"失効"}),danger:true,
    })) return;
    let r;
    try { r = await apiFetch("POST", "/admin/grants/" + encodeURIComponent(g.grant_id) + "/revoke"); }
    catch (_) { throw new Error(grantUnconfirmed()); }
    const outcome = grantRevokeOutcome(r,g);
    if (outcome.partial) {
      notices.set(key,{grant:g,label,partial:true,message:bl({en:"Revoked on this server, but persistence is unconfirmed. Restore storage and retry saving this revocation before restarting.",ja:"このサーバーでは失効させましたが、保存されたかどうか、確かめられません。サーバーを再起動する前に保存先を復旧して、失効をもう一度保存してください。"}) + (outcome.legacy ? " " + bl({en:"Fresh identity verification is not yet enforced across the fleet.",ja:"再度の本人確認は、まだすべてのサーバーで有効になっていません。"}) : "") + (outcome.widened ? " " + bl({en:"Revocation boundaries were consolidated. Other approvals in this organization also require fresh identity verification.",ja:"失効の範囲をテナント全体に広げました。このテナントのほかの承認にも、もう一度本人確認が必要です。"}) : "")});
    } else if (outcome.legacy) {
      notices.set(key,{grant:g,label,retry:false,message:bl({en:"Approval revoked. Fresh identity verification is not yet enforced across the fleet; an existing identity-provider sign-in may authorize a new approval.",ja:"承認を失効させました。ただし、再度の本人確認がまだすべてのサーバーで有効になっていないため、IdP にサインインしたままの人には、本人確認をやり直さずに新しい承認が与えられることがあります。"}) + (outcome.nonAtomic ? " " + bl({en:"Saved without atomic replacement.",ja:"書き込みが途中で止まると内容が壊れるおそれのある保存先に保存しました。"}) : "")});
    } else if (outcome.widened) {
      notices.set(key,{grant:g,label,retry:false,message:bl({en:"Approval revoked. Revocation boundaries were consolidated for this organization. Other approvals may also require fresh identity verification.",ja:"承認を失効させました。失効の範囲をこのテナント全体に広げたため、ほかの承認にも、もう一度本人確認を求めることがあります。"}) + (outcome.nonAtomic ? " " + bl({en:"Saved without atomic replacement.",ja:"書き込みが途中で止まると内容が壊れるおそれのある保存先に保存しました。"}) : "")});
    } else if (outcome.nonAtomic) {
      notices.set(key,{grant:g,label,retry:false,message:bl({en:"Revoked and saved without atomic replacement. This save completed, but interrupted future writes could damage the snapshot. Use storage that supports atomic replacement.",ja:"失効を保存しました。ただし、この保存先では、今後の書き込みが途中で止まると、保存した内容が壊れるおそれがあります。書き込みが途中で止まっても内容が壊れない保存先を使ってください。"})});
    } else { notices.delete(key); if (host.isConnected !== false) uiToast((label || bl({en:"Access approval",ja:"アクセス承認"})) + bl({en:": ",ja:"："}) + bl({en:"Revocation accepted.",ja:"失効を受け付けました。"}),"ok"); }
  } catch (e) { notices.set(key,{grant:g,label,message:e.message || String(e),detail:e.detail || "",...(e.refused ? {retry:false} : {})}); }
  finally { pending.delete(key); }
  if (host.isConnected !== false) await renderGrantsList(host);
}
