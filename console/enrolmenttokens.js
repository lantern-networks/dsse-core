"use strict";

// enrolmenttokens.js — "Enrolment Tokens": the admin's side of Day-0.
//
// An admin approves a MACHINE here and hands the resulting token to whoever is setting it up. No end user is
// involved: an IT admin images a batch of laptops before knowing who will use them, and the person is
// authenticated later, at access, by the IdP.
//
// Backend: GET /admin/enrolment-tokens -> {tokens, outstanding, outstanding_cap, max_lifetime_hours,
// expiring_within_48h}; POST /admin/enrolment-tokens {label, group, expires_in_hours};
// POST /admin/enrolment-tokens/{id}/revoke.

// ★★★ THE CONTROL PLANE SERVES THESE, AND THIS FILE SAID THE OPPOSITE (2026-09-05, measured against both
// doors of a running deployment once the Console's two planes were actually separated). The note here read
// "The EDGE serves these … The control-plane prefix would 404". The Edge answers:
//
//	409  this Edge does not hold this deployment's enrolment tokens and cannot answer for them — it forwards
//	     the one act it performs, spending a token, to the control plane. Ask the control plane: it is what
//	     the Admin Console talks to
//
// and the control-plane prefix answers 200 with the tokens. Nobody noticed because both of this Console's
// upstreams pointed at the control plane, so "the Edge plane" was the control plane and the wrong routing
// could not produce a wrong answer.
//
// Explicit here rather than in CP_AUTHORED_WRITES: that table is generated from the Edge's
// configWriteRejectedWhenSourced guard set and checked by ops/checks/cp_authored_routes_in_sync.sh, and this
// route refuses for its own reason, so an entry there would fail the gate. The reads are in
// CP_AUTHORED_READS, which says the same thing about the same resource.
const _ENROL_PLANE = "control";
let _enrolSearch = "";
let _enrolMaxLifetimeHours = 720;

// Who approved this device, in a form a person can act on.
//
// This column used to print the raw principal id — a 32-character hex string that answers the question "who
// approved this machine?" with a value nobody can look up from the screen they are on. Which administrator
// authorised a device is the entire point of the enrolment-token feature; rendering it unreadably keeps the
// record and loses the accountability.
//
// The authority does not currently expose a name for a principal (its session introspection returns only the
// id), so this shows what it honestly can: a labelled, shortened REFERENCE, which reads as a pointer rather
// than posing as a name, and is enough to match against an audit entry. issued_by_label is used when the
// backend starts carrying one — see the open item on recording the approver's name at issuance, which is the
// real fix because an id resolves to nothing once the account is deleted.
// Three sources, in the order they can be trusted to still be true.
//
// The label recorded AT ISSUANCE is the only one that survives the account being deleted, which is the case
// this record exists for — approvals outlive the people who granted them. Resolving the id against the current
// account list covers tokens issued before that was recorded, and stops working the moment somebody leaves.
// The shortened reference is the honest last resort: it says "this is a pointer", rather than dumping
// thirty-two characters of hex into a table cell and calling it an answer.
function approvedByLabel(t, byPrincipal) {
  const recorded = (t.issued_by_label || "").trim();
  if (recorded) return recorded;
  const id = (t.issued_by || "").trim();
  if (!id) return "—";
  const resolved = byPrincipal && byPrincipal[id];
  if (resolved) return resolved;
  const short = id.replace(/^adm_/, "").slice(0, 8);
  return bl({ en: "an administrator · ref " + short, ja: "管理者（" + short + "）" });
}

// The current account list, used only to name principals that were recorded before the label was. Best-effort:
// a failure here must not blank a page about devices.
async function loadAdminLabels() {
  try {
    const r = await apiFetch("GET", "/admin/admins", undefined, _ENROL_PLANE);
    if (!r.ok || !r.body || !r.body.admins) return {};
    const out = {};
    r.body.admins.forEach((a) => {
      if (a && a.principal_id && a.email) out[a.principal_id] = a.email;
    });
    return out;
  } catch (e) {
    return {};
  }
}

// Whether this session may approve and revoke devices. The roles that only read (analyst, auditor) hold
// admin.enrollment.read without write, and the server refuses them both acts, so they are not offered. With no
// Console session the permissions are unknown and the buttons stay: the server still decides.
function enrolCanApprove() {
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const held = session && session.permissions;
  if (!Array.isArray(held)) return true;
  return held.includes("admin.enrollment.write") || held.includes("*");
}

// What a device presenting a token of this tenant meets when this deployment issues no device identity for the
// tenant, and the one act that changes it. Registering the tenant's own device CA does not: it admits devices
// that already hold a certificate, and a device enrolling with a token has none yet.
function enrolTokensUnusableNotice() {
  return el("div", { class: "ui-callout ui-callout-warn", role: "alert" }, [
    el("strong", { text: bl({ en: "This deployment does not issue this tenant's device identities yet.",
                              ja: "この配備は、このテナントの端末の身元をまだ発行していません。" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "Until it does, a device presenting an enrolment token is refused. Open Certificates and, under "
        + "“This tenant's device identity”, choose “Let this deployment issue them”.",
      ja: "このままでは、登録トークンを使っても端末を登録できません。「証明書」を開き、「このテナントの端末の身元」で"
        + "「この配備で発行する」を押してください。" }) }),
  ]);
}

// Why the server refused to issue, in the reader's words. Its sentences are English and name internal ids and
// headers. The cases an administrator meets are said here; any other is said by its kind on the Japanese screen
// and as the server wrote it on the English one.
// enrolTokenGroupRefusal is the code of a refusal about the device group chosen for a token, or "".
function enrolTokenGroupRefusal(r) {
  const code = r && r.status === 409 && r.body && typeof r.body.code === "string" ? r.body.code : "";
  return ["device_group_changed", "device_group_unknown", "device_group_reserved"].includes(code) ? code : "";
}

function enrolTokenRefusalText(r) {
  const status = r ? r.status : 0;
  const raw = String((r && r.body && (r.body.error || r.body.message)) || "").trim();
  const code = enrolTokenGroupRefusal(r);
  if (code === "device_group_changed") {
    return bl({ en: "That device group no longer exists or has been renamed. Close this form, open it again, and choose the group.",
                ja: "選んだ端末グループは、削除されたか、名前が変わっています。この画面を閉じて開き直し、端末グループを選び直してください。" });
  }
  if (code) {
    return bl({ en: "No device group has this name. Check the name.", ja: "この名前の端末グループはありません。名前を確かめてください。" });
  }
  if (status === 409 && /OPERATOR organization/.test(raw)) {
    return bl({ en: "This is the operator's own tenant, which holds no devices. Enrol your company's own devices in a tenant of their own.",
                ja: "自社のテナントには、端末を登録できません。自社の端末は、専用のテナントを作って登録してください。" });
  }
  const cap = /(\d+) unused tokens are already outstanding and the limit is (\d+), so only (\d+) more/.exec(raw);
  if (status === 409 && cap) {
    return bl({
      en: cap[1] + " unused tokens are already waiting for a device and the limit is " + cap[2] + ", so " + cap[3]
        + " more can be issued. Revoke the ones you do not need, or wait for them to expire.",
      ja: "未使用のトークンがすでに" + cap[1] + "件あり、上限は" + cap[2] + "件です。あと" + cap[3]
        + "件まで発行できます。使わないトークンを失効させるか、期限が切れてから発行してください。" });
  }
  const lifecycle = /organization is (suspended|archived)/.exec(raw);
  if (status === 409 && lifecycle) {
    return lifecycle[1] === "archived"
      ? bl({ en: "This tenant is archived, so no new device can be approved for it.",
             ja: "このテナントはアーカイブ済みのため、新しい端末を承認できません。" })
      : bl({ en: "This tenant is suspended, so no new device can be approved for it.",
             ja: "このテナントは停止中のため、新しい端末を承認できません。" });
  }
  if (status === 404 && /not in the registry/.test(raw)) {
    return bl({ en: "This tenant is not registered, so no device can be approved for it.",
                ja: "このテナントは登録されていないため、端末を承認できません。" });
  }
  if (status === 401) {
    return bl({ en: raw || "Your sign-in has expired. Sign in again.",
                ja: "サインインの有効期限が切れています。もう一度サインインしてください。" });
  }
  if (status === 403) {
    return bl({ en: raw || "You do not have permission to approve devices.", ja: "端末を承認する権限がありません。" });
  }
  if (status === 400) {
    return bl({ en: raw || "HTTP 400", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" });
  }
  return bl({ en: raw || ("HTTP " + status), ja: "端末を承認できませんでした。サーバーが受け付けませんでした。" });
}

// Why a revocation was refused, in the reader's words. A server error after the request was sent leaves the
// outcome unknown, and is said as such.
function enrolRevokeRefusalText(r) {
  const status = r ? r.status : 0;
  const raw = String((r && r.body && (r.body.error || r.body.message)) || "").trim();
  if (status === 401) return bl({ en: raw || "Your sign-in has expired. Sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" });
  if (status === 403) return bl({ en: raw || "You do not have permission to revoke tokens.", ja: "トークンを失効させる権限がありません。" });
  if (status === 404) return bl({ en: raw || "No such token.", ja: "このトークンは見つかりませんでした。一覧を再読み込みしてください。" });
  if (status === 409 && /already revoked/.test(raw)) return bl({ en: "This token is already revoked.", ja: "このトークンは、すでに失効しています。" });
  if (status >= 500) {
    return bl({ en: raw || ("HTTP " + status),
                ja: "反映されたかどうか確かめられませんでした。一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
  }
  return bl({ en: raw || ("HTTP " + status), ja: "トークンを失効させられませんでした。サーバーが受け付けませんでした。" });
}

// What revoking a token that a device already used does, said from the answer's own facts. The server's note is
// English and points at a screen by an old name.
function enrolSpentTokenNote(body) {
  const who = String((body && body.token && body.token.used_by) || "").trim();
  return bl({
    en: "This token had already been used" + (who ? " by " + who : "") + ". Revoking it does not remove that "
      + "device's access: block the device on Devices instead.",
    ja: "このトークンは、すでに" + (who ? "端末「" + who + "」の" : "") + "登録に使われています。失効させても、"
      + "その端末のアクセスは止まりません。止めるには、「端末」でその端末をブロックしてください。" });
}

function renderEnrolmentTokensView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Enrolment Tokens", ja: "登録トークン" }) }),
      // Three sentences of standing explanation, read once and then in the way forever. What a token does is
      // stated where it is issued, in the form itself, at the moment it matters.
    ]),
    enrolCanApprove()
      ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Approve a device", ja: "+ 端末を承認" }), onClick: () => openEnrolTokenForm(content) })
      : null,
  ]));

  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search by label…", ja: "端末を検索…" }) });
  search.value = _enrolSearch;
  const host = el("div", {});
  search.addEventListener("input", () => { _enrolSearch = search.value; renderEnrolTokenList(host); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderEnrolTokenList(host) })]));
  content.appendChild(host);
  renderEnrolTokenList(host);
}

// A token's state is what an admin actually asks about — "can this still be used, and if not, why" — so it is
// computed once here and drives both the badge and the actions.
function enrolTokenState(t) {
  if (t.revoked_at) return { key: "revoked", label: bl({ en: "Revoked", ja: "失効済み" }), tone: "danger" };
  if (t.used_at) return { key: "used", label: bl({ en: "Used", ja: "使用済み" }), tone: "off" };
  if (t.expires_at && new Date(t.expires_at) <= new Date()) return { key: "expired", label: bl({ en: "Expired", ja: "期限切れ" }), tone: "off" };
  return { key: "waiting", label: bl({ en: "Waiting for device", ja: "登録待ち" }), tone: "ok" };
}

function enrolTimeLeft(expiresAt) {
  if (!expiresAt) return "—";
  const ms = new Date(expiresAt) - new Date();
  if (ms <= 0) return bl({ en: "expired", ja: "期限切れ" });
  const hours = Math.floor(ms / 3600000);
  if (hours >= 48) return bl({ en: String(Math.floor(hours / 24)) + " days left", ja: "残り" + Math.floor(hours / 24) + "日" });
  if (hours >= 1) return bl({ en: String(hours) + " hours left", ja: "残り" + hours + "時間" });
  return bl({ en: "under an hour left", ja: "残り1時間未満" });
}

async function renderEnrolTokenList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  // Keep the fallback name lookup with this render. An older tenant's slow admin response must not
  // replace a newer tenant's names while its token list is still in flight.
  const adminLabels = await loadAdminLabels();
  let body;
  const retry = { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderEnrolTokenList(host) };
  try {
    const r = await apiFetch("GET", "/admin/enrolment-tokens", undefined, _ENROL_PLANE);
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 401 || r.status === 403
        ? bl({ en: "You cannot read this tenant's enrolment tokens (HTTP " + r.status + ").",
               ja: r.status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
                 : "このテナントの登録トークンを見る権限がありません。" })
        : bl({ en: "The enrolment tokens could not be read (HTTP " + r.status + ").",
               ja: "登録トークンの一覧を読み込めませんでした。" }), retry);
      return;
    }
    body = r.body || {};
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", bl({ en: "The enrolment tokens could not be read.", ja: "登録トークンの一覧を読み込めませんでした。" }), retry);
    return;
  }

  const tokens = body.tokens || [];
  if (body.max_lifetime_hours) _enrolMaxLifetimeHours = body.max_lifetime_hours;
  if (!current()) return;
  host.innerHTML = "";

  // Unused tokens that have not been picked up are the thing this page has to make visible. They are live
  // credentials, and without a count nobody notices them accumulating until issuing starts failing.
  const outstanding = body.outstanding || 0;
  const cap = body.outstanding_cap || 0;
  const expiringSoon = (body.expiring_within_48h || []).length;
  if (outstanding || expiringSoon) {
    const parts = [bl({
      en: outstanding === 1 ? "1 approved device has not been set up yet"
                            : outstanding + " approved devices have not been set up yet",
      ja: "承認済みで、まだセットアップしていない端末：" + outstanding + "台" })];
    if (cap) parts.push(bl({ en: "limit " + cap, ja: "上限" + cap + "台" }));
    if (expiringSoon) parts.push(bl({ en: expiringSoon + " expiring within 48 hours", ja: "48時間以内に期限が切れるもの：" + expiringSoon + "件" }));
    // The line was built and never shown from August to December: the count this comment exists for reached nobody.
    host.appendChild(el("p", { class: "ui-view-desc", text: parts.join(" · ") }));
  }

  // ★★ A TOKEN NOTHING CAN USE (2026-08-17, measured). This node's POST /enroll issues for exactly ONE
  // organization — it verifies the token against that organization, assigns it to the device, and signs with
  // the node's single device-identity CA. A customer administrator of any OTHER organization can mint a token
  // here and get a real secret back; the device then gets "invalid or missing eligibility token" and the
  // administrator goes looking at the device, the installer and the network. Say it on the screen that issues
  // them, not only in the response of the call that made one.
  if (body.tenant_warning) {
    // Composed here from the structured field rather than printing the server's sentence: that sentence is
    // English, and this screen is not. The server keeps saying it for anything that is not this console.
    //
    // ★ THE WARNING ASKS WHAT /enroll ASKS, SO ITS REMEDY IS THE ONE /enroll NEEDS (2026-12-12, found writing the
    // help). The server warns only when this deployment holds no device-identity authority for the tenant, and
    // the card sent the reader to register the tenant's own device CA. That admits devices which already hold a
    // certificate from it and does nothing for a device enrolling with a token, which has none: the token stayed
    // refused. What makes it work is letting this deployment issue the tenant's device identities.
    host.appendChild(enrolTokensUnusableNotice());
  }

  const q = _enrolSearch.trim().toLowerCase();
  const filtered = tokens.filter((t) => !q || (t.label || "").toLowerCase().includes(q) || (t.used_by || "").toLowerCase().includes(q));
  // The empty states go in a place of their own: uiState empties its container, and given the page it wiped the
  // warning above, so a tenant with no tokens yet (the one about to issue its first) never saw it.
  const emptyHost = el("div", {});
  if (!tokens.length) {
    if (!current()) return;
    host.appendChild(emptyHost);
    uiState(emptyHost, "empty", bl({
      en: "No devices approved yet. Approve one to let it enrol — its installer needs the token you get back.",
      ja: "承認した端末はまだありません。端末を承認するとトークンが発行され、そのトークンで端末を登録できます。" }));
    return;
  }
  if (!filtered.length) {
    if (!current()) return;
    host.appendChild(emptyHost);
    uiState(emptyHost, "empty", bl({ en: "No matches.", ja: "一致する端末はありません。" }));
    return;
  }

  const rows = filtered.map((t) => {
    const state = enrolTokenState(t);
    const actions = el("div", { class: "ui-row-actions" });
    if (state.key === "waiting" && enrolCanApprove()) {
      actions.appendChild(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Revoke", ja: "失効" }), onClick: () => revokeEnrolToken(t, host) }));
    }
    // What the token BECAME is the useful column once it has been used: an admin looking at this months later
    // wants the device, not the token.
    const outcome = t.used_by
      ? el("div", {}, [el("strong", { text: t.used_by }), el("div", { class: "ui-view-desc", text: bl({ en: "enrolled " + window.dsseFormatTime(t.used_at), ja: window.dsseFormatTime(t.used_at) + "に登録" }) })])
      : el("span", { class: "ui-view-desc", text: state.key === "waiting" ? enrolTimeLeft(t.expires_at) : "—" });

    return el("tr", {}, [
      el("td", {}, [el("strong", { text: t.label || bl({ en: "(no label)", ja: "（説明なし）" }) }),
        t.group ? el("div", { class: "ui-view-desc", text: bl({ en: "group " + t.group, ja: "グループ：" + t.group }) }) : el("span", {})]),
      el("td", {}, uiBadge(state.label, state.tone)),
      el("td", {}, outcome),
      el("td", { class: "ui-view-desc", text: approvedByLabel(t, adminLabels) }),
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });

  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Device", ja: "端末" }), bl({ en: "Status", ja: "状態" }),
      bl({ en: "Enrolled as / time left", ja: "登録した名前／残り時間" }),
      bl({ en: "Approved by", ja: "承認した管理者" }), bl({ en: "Actions", ja: "操作" }),
    ].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

async function openEnrolTokenForm(content) {
  const labelF = uiField({ name: "label", label: bl({ en: "What is this device?", ja: "端末の説明" }), required: true,
    placeholder: bl({ en: "e.g. Sales laptop for the Osaka office", ja: "例：大阪オフィスの営業用ノート PC" }),
    hint: bl({ en: "Only you see this. It is how you will recognise the device before it has a name.", ja: "管理者にだけ表示されます。端末に名前が付くまでは、これで見分けます。" }) });

  // The lifetime is the issuer's call because only they know whether the installer is going to the next desk or
  // into a courier's hands. The options name the SITUATION rather than a number, so the choice is made on what
  // the admin actually knows.
  const validF = uiField({ name: "valid", label: bl({ en: "How long until it is set up?", ja: "セットアップまでの期間" }), type: "select", value: "72",
    options: [
      { value: "8", label: bl({ en: "Today — being set up now", ja: "今日中（いまセットアップする）" }) },
      { value: "72", label: bl({ en: "A few days — handing it over soon", ja: "数日（近いうちに渡す）" }) },
      { value: "168", label: bl({ en: "A week — kitting a batch", ja: "1週間（まとめて準備する）" }) },
      { value: "336", label: bl({ en: "Two weeks — shipping it out", ja: "2週間（配送する）" }) },
    ],
    hint: bl({ en: "The token stops working after this. A shorter window is safer; re-approve if it lapses.", ja: "この期間を過ぎると、トークンは使えなくなります。短いほど安全です。過ぎたときは、もう一度承認してください。" }) });

  // ★ CHOSEN FROM THE GROUPS THAT EXIST, NOT TYPED (2026-12-12, found writing the help). A typed name was not
  // checked anywhere: a misspelt group was stored on the token, the device joined a group no rule names, and
  // nothing said so. Device configuration already offers the registry; this form now does the same. When the
  // registry cannot be read, the field stays a text box rather than taking the choice away.
  const groups = await enrolDeviceGroupNames();
  const groupHint = bl({ en: "Policy group the device joins. It cannot choose its own.", ja: "端末が入るグループです。端末の側では選べません。" });
  const groupF = groups
    ? uiField({ name: "group", type: "select", value: "", label: bl({ en: "Device group (optional)", ja: "端末グループ（任意）" }),
        options: [{ value: "", label: bl({ en: "No group", ja: "グループなし" }) }]
          .concat(groups.map((g) => ({ value: g.name, label: g.name }))),
        hint: groupHint })
    : uiField({ name: "group", label: bl({ en: "Device group (optional)", ja: "端末グループ（任意）" }), hint: groupHint });

  // Kitting is the ordinary case, not the exception. An admin images fifty laptops at once, and making them
  // repeat this dialog fifty times is the kind of friction that ends with somebody going back to one shared
  // secret for the whole batch. Each token is still one machine, once — the batch is a convenience for the
  // person, not a weaker credential.
  const countF = uiField({ name: "count", label: bl({ en: "How many devices?", ja: "台数" }), value: "1",
    hint: bl({ en: "One token per device. For a batch you will get a file to work through — the tokens cannot be shown again.",
               ja: "トークンは1台に1つです。2台以上のときはファイルで受け取ります。トークンはあとから表示できません。" }) });

  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Approve device", ja: "端末を承認" }) });
  const m = uiModal({
    title: bl({ en: "Approve a device", ja: "端末を承認" }),
    body: [labelF.el, countF.el, validF.el, groupF.el],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    if (submit.disabled || !labelF.validate()) return;
    const count = enrolTokenCount(countF);
    if (count === null) return;
    submit.disabled = true;
    try {
      // ★ THE GROUP BY ITS ID TOO (2026-12-18, review R3-4). A rename does not change a group's id. A form opened
      // before a rename still offers the old name; the server compares the two and refuses a name the id no
      // longer carries, instead of issuing a token for a name no group has, or one a newer group has taken.
      const chosen = groups ? groups.find((g) => g.name === groupF.get() && g.id) : null;
      const r = await apiFetch("POST", "/admin/enrolment-tokens",
        { label: labelF.get(), group: groupF.get(), ...(chosen ? { group_id: chosen.id } : {}), expires_in_hours: Number(validF.get()), count },
        _ENROL_PLANE);
      if (!r.ok && r.status === 409 && r.body && r.body.partial === true &&
          Array.isArray(r.body.tokens) && r.body.tokens.length > 0 && enrolTokenRowsValid(r.body.tokens)) {
        m.close();
        showEnrolTokenOnce({ ...r.body, requested_count: count });
        renderEnrolmentTokensView(content);
        return;
      }
      if (!r.ok) {
        submit.disabled = false;
        const uncertainPartial = (r.status === 409 && r.body && r.body.partial === true) || r.status >= 500;
        const msg = uncertainPartial ? enrolTokenResponseWarning() : enrolTokenRefusalText(r);
        (!uncertainPartial && enrolTokenGroupRefusal(r) ? groupF : labelF).setError(msg); uiToast(msg, "err"); return;
      }
      if (!enrolTokenCompleteBody(r.body, count)) {
        const msg = enrolTokenResponseWarning();
        submit.disabled = false; labelF.setError(msg); uiToast(msg, "err"); return;
      }
      m.close();
      showEnrolTokenOnce(r.body);
      renderEnrolmentTokensView(content);
    } catch (e) {
      submit.disabled = false; const msg = enrolTokenResponseWarning();
      labelF.setError(msg); uiToast(msg, "err");
    }
  });
  labelF.focus();
}

// This tenant's device groups ({id, name}), from the same registry the Devices screen edits; null when it cannot
// be read, so the caller can fall back rather than offer an empty choice as if there were no groups. A group an
// earlier version let take the name "*" is left out: "*" means every device, and no token can name it.
async function enrolDeviceGroupNames() {
  try {
    const r = await apiFetch("GET", "/admin/device-groups", undefined, _ENROL_PLANE);
    if (!r || !r.ok || !r.body || !Array.isArray(r.body.groups)) return null;
    const groups = [];
    r.body.groups.forEach((g) => {
      const name = g && typeof g.name === "string" ? g.name.trim() : "";
      if (name && name !== "*" && !groups.some((x) => x.name === name)) groups.push({ id: typeof g.id === "string" ? g.id : "", name });
    });
    return groups;
  } catch (e) {
    return null;
  }
}

// Keep the two issuance forms within the API's per-request bound without silently changing the count.
function enrolTokenCount(field) {
  const raw = String(field.get()).trim();
  const count = /^[0-9]+$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(count) || count < 1 || count > 500) {
    field.setError(bl({ en: "Enter a whole number from 1 to 500.", ja: "1から500までの整数を入力してください。" }));
    return null;
  }
  field.setError("");
  return count;
}

function enrolTokenCompleteBody(body, count) {
  return !!body && body.partial !== true && Array.isArray(body.tokens) && body.tokens.length === count &&
    enrolTokenRowsValid(body.tokens);
}

// A batch cannot be read off a screen. Fifty secrets in a modal is a list nobody can transcribe without losing
// one, so the file IS the deliverable — and since the tokens exist in this response and nowhere else, the
// download has to happen before the dialog closes.
function downloadTokenBatch(rows, count) {
  const header = "label,token_id,secret,expires_at\n";
  const csv = header + rows.map((r) => [
    r.token.label || "",
    r.token.id,
    r.secret,
    r.token.expires_at,
  ].map(value => '"' + String(value == null ? "" : value).replace(/"/g, '""') + '"').join(",")).join("\n") + "\n";
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "enrolment-tokens-" + count + ".csv";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// The secret exists in this one response and nowhere else — the Edge keeps only a hash — so the modal has to be
// unmistakable about that. A lost token is re-approved, not looked up.
function enrolTokenRowsValid(rows) {
  return rows.every(r => r && r.token && typeof r.token === "object" && !Array.isArray(r.token) &&
    typeof r.token.id === "string" && r.token.id.length > 0 && typeof r.secret === "string" && r.secret.length > 0);
}
function enrolTokenResponseWarning() {
  return bl({
    en: "Token issuance could not be confirmed. Tokens may already have been created. Resolve the failure and reload the unused-token list before issuing more; revoke any unneeded tokens.",
    ja: "トークンが発行されたかどうか、確かめられませんでした。すでに発行されている可能性があります。原因を取り除き、未使用のトークンの一覧を再読み込みして確かめてから、足りない分を発行してください。不要なトークンは失効させてください。"
  });
}
function showEnrolTokenOnce(body) {
  const rows = (body && body.tokens) || [];
  if (!Array.isArray(rows) || !enrolTokenRowsValid(rows)) {
    uiToast(enrolTokenResponseWarning(), "err"); return;
  }
  const notice = body && body.partial === true ? [el("p", { class: "ui-view-desc", text: bl({
    en: "Issuance stopped: " + rows.length + " of " + body.requested_count + " requested tokens were returned. Save these tokens and investigate the failure before issuing more.",
    ja: "発行が途中で止まりました。" + body.requested_count + "件のうち、受け取ったのは" + rows.length + "件です。受け取ったトークンを保存し、原因を確かめてから追加で発行してください。"
  }) })] : [];
  // The server issues the token and says, beside it, when no device can use it yet. That sentence reached
  // nobody: it was dropped here, on Device configuration and in the one-device bundle.
  if (body && typeof body.warning === "string" && body.warning.trim()) notice.push(enrolTokensUnusableNotice());
  if (rows.length > 1) {
    let downloaded = false;
    const dl = el("button", { class: "ui-btn ui-btn-primary",
      text: bl({ en: "Download the tokens", ja: "トークンをダウンロード" }) });
    const m2 = uiModal({
      title: bl({ en: rows.length + " devices approved", ja: rows.length + "台を承認しました" }),
      body: [
        ...notice,
        el("p", { class: "ui-view-desc", text: bl({
          en: "This is the only time these tokens are shown. Download them now — they cannot be retrieved later, and an approval that is lost has to be made again.",
          ja: "トークンが表示されるのは、この一度だけです。いますぐダウンロードしてください。あとから取り出せないので、なくした分は、もう一度承認してください。" }) }),
        el("p", { class: "ui-view-desc", text: bl({
          en: "The file contains live credentials, one per device. Delete it once the machines are set up.",
          ja: "このファイルには、端末1台ごとに使える資格情報が入っています。セットアップが終わったら削除してください。" }) }),
        dl,
      ],
      footer: [el("button", { class: "ui-btn", text: bl({ en: "Done", ja: "閉じる" }),
        onClick: () => {
          // Closing without downloading throws the batch away, so say so rather than letting it happen quietly.
          if (!downloaded) {
            uiToast(bl({ en: "Closed without downloading — those approvals cannot be recovered and will have to be made again.",
                         ja: "ダウンロードせずに閉じました。これらのトークンは取り出せないため、もう一度承認してください。" }), "err");
          }
          m2.close();
        } })],
    });
    dl.addEventListener("click", () => {
      downloadTokenBatch(rows, rows.length);
      downloaded = true;
      dl.textContent = bl({ en: "Downloaded — download again", ja: "もう一度ダウンロード" });
    });
    return;
  }
  const secret = (body && body.secret) || (rows.length === 1 && rows[0].secret);
  if (typeof secret !== "string" || !secret) { uiToast(enrolTokenResponseWarning(), "err"); return; }
  // ★★★ THE TOKEN IS A FILE, NOT A FIELD (2026-08-30). This offered the secret as text to read, and said to
  // "put it in the device's installer settings" — there are no installer settings. What the installer reads is
  // a file named enrolment_token.txt sitting next to it, so that is what this hands over. Typing a 43-character
  // secret by hand was never a step anyone should have been asked for, and a mistyped one fails at the Edge
  // with the same sentence as a token that was never issued.
  const dlToken = el("button", { class: "ui-btn ui-btn-primary",
    text: bl({ en: "Download enrolment_token.txt", ja: "enrolment_token.txt をダウンロード" }) });
  dlToken.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([String(secret) + "\n"], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "enrolment_token.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    dlToken.textContent = bl({ en: "Downloaded — download again", ja: "もう一度ダウンロード" });
  });
  const m = uiModal({
    title: bl({ en: "Device approved — take the token now", ja: "端末を承認しました" }),
    body: [
        ...notice,
      el("p", { class: "ui-view-desc", text: bl({
        en: "This is the only time this token is shown. If it is lost, approve the device again — it cannot be looked up.",
        ja: "このトークンが表示されるのは、この一度だけです。いますぐダウンロードしてください。あとから取り出せないので、なくしたときは、もう一度承認してください。" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Put this file in the same folder as the installer, together with install_profile.json and profile_signing_key.txt from Device configuration. Then open the installer — it takes them from there, and nothing has to be typed or copied into a system folder.",
        ja: "このファイルを、「端末の設定」で作った install_profile.json と profile_signing_key.txt と一緒に、インストーラーと同じフォルダーに置いてください。あとはインストーラーを開くだけです。必要なファイルはそこから読み込まれるので、入力やシステムのフォルダーへのコピーは要りません。" }) }),
      el("div", { class: "ui-preview", text: String(secret) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "It works for one machine, once. Nobody needs to sign in to use it. Delete the file once the machine is set up.",
        ja: "1台に一度だけ使えます。使うときにサインインは要りません。セットアップが終わったら、このファイルを削除してください。" }) }),
    ],
    footer: [dlToken, el("button", { class: "ui-btn", text: bl({ en: "Done", ja: "閉じる" }), onClick: () => m.close() })],
  });
}

async function revokeEnrolToken(t, host) {
  const name = t.label || t.id;
  const ok = await uiConfirm({
    title: bl({ en: "Revoke this approval?", ja: "このトークンを失効させますか？" }),
    body: bl({
      en: "“" + name + "” can no longer be set up with this token. Approve it again to issue a new one.",
      ja: "「" + name + "」は、このトークンではセットアップできなくなります。もう一度承認すると、新しいトークンが発行されます。" }),
    confirmLabel: bl({ en: "Revoke", ja: "失効" }), danger: true,
  });
  if (!ok) return;
  let r;
  try { r = await apiFetch("POST", "/admin/enrolment-tokens/" + encodeURIComponent(t.id) + "/revoke", {}, _ENROL_PLANE); }
  catch (e) {
    uiToast(bl({ en: "Revocation could not be confirmed. Reload the list to check its state.",
                 ja: "反映されたかどうか確かめられませんでした。一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。" }), "err");
    return;
  }
  if (!r.ok) { uiToast(enrolRevokeRefusalText(r), "err"); return; }
  // An admin who revokes AFTER the device enrolled is reaching for the wrong control, and the API says so.
  // Surfacing that is the difference between them fixing the problem and believing it is already fixed.
  const note = r.body && r.body.note;
  uiToast(note ? enrolSpentTokenNote(r.body) : bl({ en: "Approval revoked.", ja: "トークンを失効させました。" }), note ? "err" : "ok");
  renderEnrolTokenList(host);
}
