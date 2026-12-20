"use strict";

// licensing.js — "Licensing & Seats": what an MSSP holds, how it is divided, and who cannot enrol.
//
// Built around the three things that actually generate work for an operator, in that order of urgency:
//
//   1. somebody cannot enrol a device and has rung up          → shown FIRST, with the reason
//   2. a licence has arrived and has to go in                  → one button, always previewed
//   3. a tenant needs seats                                  → edited in place, in the table
//
// The blocked list is at the top on purpose. A page that leads with totals and buries the one tenant that
// cannot work is a page an operator reads after the phone call instead of before it.
//
// Backend: GET /admin/license, POST /admin/license (with ?dry_run=true), POST /admin/seat-allocations,
// DELETE /admin/seat-allocations/{tenant}.

let _licSearch = "";

function renderLicensingView(content) {
  content.innerHTML = "";
  content.__licApply = null;
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Licensing & Seats", ja: "ライセンスとシート" }) }),
      // ★ TWO READERS, ONE SCREEN (2026-08-17, measured as a customer administrator). The operator divides a
      // pool among organizations; a customer asks whether ITS devices can enrol and how many seats it holds.
      // The description described only the first, on a screen every customer sees in their navigation.
      el("p", { class: "ui-view-desc", text: answeringForTheDeployment()
        ? bl({ en: "How many devices you may enrol, how that is divided among your tenants, and which of them cannot enrol right now.",
               ja: "ライセンスで登録できる端末の数、テナントごとの割り当て、いま端末を新しく登録できないテナントを表示します。" })
        : bl({ en: "How many devices your tenant may enrol, and how many of those seats are in use.",
               ja: "このテナントが登録できる端末の数と、そのうち使っている数を表示します。" }) }),
    ]),
    // ★ AND THE CONTROLS ARE THE OPERATOR'S. Measured signed in as a customer administrator: "Apply a
    // licence" answers 403, "Give seats to a tenant" answers 403, "Take back" answers 403. Three buttons that
    // cannot work, on a screen the customer's own navigation offers them — which is the failure the operator
    // nav was reshaped to avoid, arriving from the other side.
    ...(answeringForTheDeployment()
      ? [content.__licApply = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Apply a licence", ja: "ライセンスを適用" }),
          onClick: () => openApplyLicence(content) })]
      : []),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  loadLicensing(host, content);
}

// licensingReason is the server's per-tenant sentence (enrolment_licensing.go: RefuseEnrolment, QuotaNote) in the
// reader's language. A sentence this screen does not know is shown as it came rather than dropped.
function licensingReason(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  let m;
  if (/^no valid licence is installed/.test(s)) {
    return bl({ en: "No valid licence is installed.", ja: "有効なライセンスがありません。" });
  }
  if ((m = /^the licence stopped admitting new devices on ([^;]+);/.exec(s))) {
    return bl({ en: "The licence stopped admitting new devices on " + licensingDay(m[1]) + ".",
                ja: licensingDay(m[1]) + "に、ライセンスによる新しい端末の登録が止まりました。" });
  }
  if ((m = /^this tenant has (\d+) device\(s\) against a quota of (\d+)/.exec(s))) {
    return bl({ en: m[1] + " devices against an allowance of " + m[2] + ".", ja: "割り当て" + m[2] + "台に対して、" + m[1] + "台を登録しています。" });
  }
  if (/^no quota set for this tenant/.test(s)) {
    return bl({ en: "No allowance set; enrolment is not limited by one.", ja: "割り当てがありません。登録できる端末の数は、割り当てでは制限されません。" });
  }
  if ((m = /^past its quota of (\d+) \(using (\d+)\)/.exec(s))) {
    return bl({ en: "Has reached its allowance of " + m[1] + " (" + m[2] + " in use); enrolment is not refused.",
                ja: "割り当ての" + m[1] + "台に達しています（使用中：" + m[2] + "台）。新しい端末も登録できます。" });
  }
  return s;
}

// licenceErrorText is a licence check's refusal (vendorlicense, license_store.go) in the reader's language. The
// English screen keeps the verifier's own sentence, which names the exact check.
function licenceErrorText(raw) {
  const s = String(raw || "").trim();
  const ja =
    /does not look like a licence file/.test(s) ? "ライセンスファイルとして読み込めませんでした。ベンダーから届いたファイルを、そのまま指定してください。"
    : /no recipient key is configured/.test(s) ? "この配備には、暗号化されたライセンスを開く鍵が設定されていません。"
    : /not readable with the configured key/.test(s) ? "このライセンスは、この配備あてに暗号化されたものではありません。"
    : /no vendor public key configured/.test(s) ? "この配備はライセンスを使わない設定のため、ライセンスを検証できません。"
    : /not signed by any accepted vendor key|licence signature is not|declared digest|decode licence (signature|payload)/.test(s)
      ? "ライセンスの署名を検証できませんでした。ベンダーから届いたファイルを、そのまま指定してください。"
    : /is addressed to/.test(s) ? "このライセンスは、別のオペレーターあてに発行されたものです。"
    : /does not advance past/.test(s) ? "このライセンスは、すでに適用したものと同じか、それより古いものです。"
    : /save could not be confirmed/i.test(s) ? "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。"
    : /licensing is not configured/.test(s) ? "このサーバーでは、ライセンスを扱っていません。"
    : "ライセンスの内容に誤りがあります。ベンダーに問い合わせてください。";
  return bl({ en: s || "The licence could not be checked.", ja: ja });
}

// licensingRefusal says why a licensing request was refused, in the reader's language. licence: the request was a
// licence file (checked or applied), whose 400 is the verifier naming what is wrong with the file. preview: the
// request was the check of a licence, which changes nothing.
function licensingRefusal(r, licence, preview) {
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  let m;
  if ((m = /exceed the licensed pool: (\d+) already allocated to other tenants, (\d+) in the pool/.exec(said))) {
    return bl({ en: "Not saved: the licence has " + m[2] + " seats, and " + m[1] + " are already given to other tenants.",
                ja: "保存できませんでした。ライセンスの" + m[2] + "シートのうち、" + m[1] + "シートはほかのテナントに割り当て済みです。" });
  }
  if (/exceed the licensed pool/.test(said)) return bl({ en: "Not saved: more seats than the licence holds.", ja: "保存できませんでした。ライセンスのシート数を超えます。" });
  if (/cannot be negative|seats is required/.test(said)) return bl({ en: "Enter a number of seats, 0 or more.", ja: "シート数は、0以上の整数で入力してください。" });
  if (/no allocation for that tenant/.test(said)) return bl({ en: "This tenant has no seats to take back.", ja: "このテナントには、割り当てがありません。" });
  if (/could not be confirmed/i.test(said)) {
    return bl({ en: "The change could not be confirmed. Reload and check before trying again.",
                ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
  }
  if (/licensing is not configured/.test(said)) return bl({ en: "This server does not handle licensing.", ja: "このサーバーでは、ライセンスを扱っていません。" });
  if (licence && r && r.status === 400 && said) return licenceErrorText(said);
  // A server error or no answer: a change may have been applied, and says only that; a check did not run.
  if (typeof adminOutcomeUnknown === "function" && adminOutcomeUnknown(r)) {
    return preview ? bl({ en: "Could not check the licence. Try again.", ja: "ライセンスを確かめられませんでした。もう一度試してください。" }) : adminUnknownOutcome(r);
  }
  return typeof adminRefusalText === "function" ? adminRefusalText(r)
    : bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" });
}

// licensingSeatsRefused: why seats cannot be given on this deployment at all, or "" when they can. With no licence
// the pool is 0 seats, and every allocation above it is refused unless oversubscription is allowed.
function licensingSeatsRefused(body) {
  if (body.licensed || body.oversubscription_allowed) return "";
  return body.enforced
    ? bl({ en: "Seats can be given once a licence is applied.", ja: "ライセンスを適用するまで、シートは割り当てられません。" })
    : bl({ en: "This deployment does not use a licence, so there are no seats to give.", ja: "この配備はライセンスを使わない設定のため、割り当てるシートがありません。" });
}

async function loadLicensing(host, content) {
  uiState(host, "loading");
  const current = freshRender(host);
  let body;
  try {
    const r = await apiFetch("GET", "/admin/license");
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 403
        ? bl({ en: "You don't have permission to view licensing.", ja: "ライセンスとシートを見る権限がありません。" })
        : bl({ en: "Licensing could not be read.", ja: "ライセンスとシートの情報を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadLicensing(host, content) });
      return;
    }
    body = r.body || {};
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadLicensing(host, content) }); return; }

  if (!current()) return;
  host.innerHTML = "";
  // ★ INSIDE A TENANT, THAT TENANT'S ROW. The server answers an operator with every tenant's row wherever they
  // are; inside one tenant this screen is about that tenant, as it is for the tenant's own administrators.
  const inside = typeof operateTenant !== "undefined" && operateTenant ? String(operateTenant) : "";
  if (inside && Array.isArray(body.tenants)) body = Object.assign({}, body, { tenants: body.tenants.filter((t) => t.tenant_id === inside) });
  const tenants = body.tenants || [];

  // A licence cannot be applied to a deployment that does not use one: there is nothing to verify it against, and
  // every attempt was refused after the file had been chosen.
  const apply = content && content.__licApply;
  if (apply && body.enforced === false && !body.licensed) {
    apply.disabled = true;
    apply.title = bl({ en: "This deployment does not use a licence, so none can be applied.", ja: "この配備はライセンスを使わない設定のため、ライセンスを適用できません。" });
  }

  // 1. WHO CANNOT WORK. First, always, and only when there is something to say.
  const blocked = tenants.filter((t) => t.blocked);
  if (blocked.length) {
    const rows = blocked.map((t) => el("li", {}, [
      el("strong", { text: typeof orgName === "function" ? orgName(t) : (t.display_name || t.tenant_id), title: t.tenant_id }),
      document.createTextNode(bl({ en: " — ", ja: "：" }) + licensingReason(t.reason)),
    ]));
    host.appendChild(el("div", { class: "ui-callout ui-callout-warn" }, [
      el("strong", { text: bl({
        en: blocked.length === 1 ? "1 tenant cannot enrol new devices"
                                 : blocked.length + " tenants cannot enrol new devices",
        ja: "端末を新しく登録できないテナント：" + blocked.length + "件" }) }),
      el("ul", {}, rows),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Devices they already run are unaffected — only new enrolments are refused.",
        ja: "動いている端末には影響しません。止まっているのは新しい登録だけです。" }) }),
    ]));
  }

  // 2. WHAT YOU HOLD, and what changes next.
  host.appendChild(licenceSummary(body));

  // 3. WHERE IT WENT, editable in place.
  const search = el("input", { class: "ui-input ui-search", type: "search",
    placeholder: bl({ en: "Search tenants…", ja: "テナントを検索…" }) });
  search.value = _licSearch;
  const tableHost = el("div", {});
  search.addEventListener("input", () => { _licSearch = search.value; renderTenantTable(tableHost, body, host, content); });
  host.appendChild(el("div", { class: "ui-toolbar" }, [
    search, el("span", { class: "ui-spacer" }),
    ...(answeringForTheDeployment()
      ? [el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Give seats to a tenant", ja: "テナントにシートを割り当てる" }),
          disabled: licensingSeatsRefused(body) ? true : undefined, title: licensingSeatsRefused(body) || undefined,
          onClick: () => openAllocate(null, body, host, content) })]
      : []),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }),
      onClick: () => loadLicensing(host, content) }),
  ]));
  host.appendChild(tableHost);
  renderTenantTable(tableHost, body, host, content);
}

// What the operator holds. Deliberately short: seats, what is left to give out, and the NEXT thing that will
// change — not a list of every date, which reads as reference material rather than as something to act on.
function licenceSummary(body) {
  const box = el("div", { class: "ui-card" });
  // Enforcement that counts nothing is not enforcement, and a seat table reading zero looks exactly like an
  // empty fleet. Seats are counted per tenant; an enrolled entry with no tenant is counted against no pool, so
  // the limit cannot bite and nothing on this page would have said so.
  if (body.seat_counting === "not_counting") {
    box.appendChild(el("div", { class: "ui-preview", style: "margin-bottom:10px" }, [
      el("div", {}, el("strong", { text: bl({
        en: "The seat limit is not being applied", ja: "シート上限が適用されていません" }) })),
      // The server's note is English; the Japanese screen says the same from the count it carries.
      el("div", { text: bl({ en: String(body.seat_counting_note || ""),
        ja: typeof body.untenanted_devices === "number"
          ? "登録済みの端末のうち" + body.untenanted_devices + "台は、どのテナントにも属していないため、シートとして数えられず、上限もかかりません。"
          : "" }) }),
      el("div", { text: bl({
        en: "Usage below reads zero for that reason, not because no devices are enrolled.",
        ja: "下の使用数が0なのはそのためで、端末が登録されていないからではありません。" }) }),
    ]));
  }
  if (!body.licensed && !body.enforced) {
    // This deployment does not gate enrolment on a licence. Saying "no devices can enrol" here would be false.
    box.appendChild(el("p", {}, el("strong", { text: bl({
      en: "Licensing is not enforced on this deployment", ja: "この配備では、ライセンスによる制限をしていません" }) })));
    box.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "Devices enrol without a seat limit.",
      ja: "シート数の上限なしで端末を登録できます。" }) }));
    return box;
  }
  if (!body.licensed) {
    const neverLicensed = body.state === "no_licence_installed";
    box.appendChild(el("p", {}, [
      el("strong", { text: neverLicensed
        ? bl({ en: "No licence installed", ja: "ライセンス未適用" })
        : bl({ en: "The installed licence no longer verifies", ja: "適用したライセンスを検証できません" }) }),
    ]));
    box.appendChild(el("p", { class: "ui-view-desc", text: neverLicensed
      ? bl({ en: "Apply the licence file your vendor sent. No devices can enrol until you do.",
             ja: "ベンダーから届いたライセンスファイルを適用してください。適用するまで、端末は登録できません。" })
      : bl({ en: "It was accepted once and does not verify now. Devices already running are unaffected; no new one can enrol.",
             ja: "このライセンスは一度は受け付けられましたが、いまは検証できません。動いている端末には影響しませんが、新しい登録はできません。" }) }));
    // ★ WHICH CHECK FAILED, FROM THE VERIFIER (2026-08-17). This used to assert the cause — "usually a vendor
    // signing key that has been withdrawn" — and on the lab that guess was wrong: the licence was addressed to
    // an MSSP id the deployment had since been renamed away from. Three causes, three different responses, and
    // the verifier names the one that happened. Guessing sent an operator after a replacement key while no
    // device could enrol.
    if (!neverLicensed && body.verification_error) {
      box.appendChild(el("p", { class: "ui-view-desc" }, [
        el("strong", { text: bl({ en: "Why: ", ja: "理由：" }) }),
        document.createTextNode(licenceErrorText(body.verification_error)),
      ]));
    }
    return box;
  }

  const seats = body.seats || 0;
  const unallocated = body.unallocated || 0;
  box.appendChild(el("p", {}, [
    el("strong", { text: bl({ en: seats + " seats licensed", ja: "ライセンスのシート数：" + seats }) }),
    document.createTextNode(" · "),
    el("span", { text: bl({ en: unallocated + " not yet given to a tenant", ja: "未割り当て：" + unallocated }) }),
    body.is_evaluation ? document.createTextNode(" ") : document.createTextNode(""),
    body.is_evaluation ? uiBadge(bl({ en: "Evaluation", ja: "評価版" }), "warn") : el("span", {}),
  ]));
  if (unallocated < 0) {
    box.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "You have given out " + (-unallocated) + " more seats than you hold.",
      ja: "持っている数より" + (-unallocated) + "シート多く割り当てています。" }) }));
  }

  // ★★ WHAT IS ACTUALLY IN USE, which the line above does not say. "Not yet given to a tenant" counts the
  // operator's PLAN; the licence is billed in agents, so the count of agents is its own line. Absent for a
  // customer administrator — the backend sends it only to the operator, because a deployment-wide device count
  // tells a small customer how many devices belong to organizations they cannot see.
  if (typeof body.agents_enrolled === "number") {
    const enrolled = body.agents_enrolled;
    const left = typeof body.seats_remaining === "number" ? body.seats_remaining : seats - enrolled;
    box.appendChild(el("p", {}, [
      el("strong", { text: bl({ en: enrolled + " agents enrolled", ja: "登録済みのエージェント：" + enrolled }) }),
      document.createTextNode(" · "),
      el("span", { text: left >= 0
        ? bl({ en: left + " of the licence left", ja: "ライセンスの残り：" + left })
        : bl({ en: (-left) + " over the licence", ja: "ライセンスの超過：" + (-left) }) }),
    ]));
    if (body.usage_note) {
      box.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: String(body.usage_note),
        ja: "登録済みの" + enrolled + "台に対して、ライセンスは" + seats + "台分です。" +
            "登録は止めておらず、どの端末にも影響はありません。ライセンスはエージェントの数で数えるため、" +
            "超えた分は、ベンダーとの契約で調整が必要です。" }) }));
    }
  }

  // What happens NEXT — one line, whichever comes first.
  const next = nextLicenceEvent(body);
  if (next) box.appendChild(el("p", { class: "ui-view-desc", text: next }));

  // The blocks, only when there is more than one — otherwise the seat count already says it.
  const grants = (body.grants || []).filter((g) => !g.feature);
  if (grants.length > 1) {
    box.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "Made up of " + grants.map((g) => g.seats + " seats until " + licensingDay(g.ends_at)).join(", "),
      ja: "内訳：" + grants.map((g) => g.seats + "シート（" + licensingDay(g.ends_at) + "まで）").join("、") }) }));
  }
  const features = body.features || [];
  if (features.length) {
    box.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "Optional capabilities licensed: " + features.map(licensingFeatureName).join(", "),
      ja: "契約済みの追加機能：" + features.map(licensingFeatureName).join("、") }) }));
  }
  return box;
}

// The single most useful sentence on the page: what will change, and when. An operator does not need four dates;
// they need the next one.
function nextLicenceEvent(body) {
  const events = [];
  const push = (at, text) => { if (at) events.push({ at: new Date(at), text }); };
  push(body.next_pool_change_at, bl({
    en: "Seats change to " + body.next_pool_seats + " on " + licensingDay(body.next_pool_change_at),
    ja: licensingDay(body.next_pool_change_at) + "に、シート数が" + body.next_pool_seats + "に変わります" }));
  push(body.expires_at, bl({
    en: "Renewal due " + licensingDay(body.expires_at),
    ja: "更新期限：" + licensingDay(body.expires_at) }));
  push(body.enrolment_stops_at, bl({
    en: "New enrolments stop " + licensingDay(body.enrolment_stops_at),
    ja: licensingDay(body.enrolment_stops_at) + "に、新しい登録が止まります" }));
  push(body.service_ends_at, bl({
    en: "Service ends " + licensingDay(body.service_ends_at),
    ja: licensingDay(body.service_ends_at) + "に、サービスが終了します" }));
  const now = new Date();
  const upcoming = events.filter((e) => e.at > now).sort((a, b) => a.at - b.at);
  return upcoming.length ? upcoming[0].text : null;
}

function renderTenantTable(host, body, outerHost, content) {
  const q = _licSearch.trim().toLowerCase();
  // By the name on screen as well as the id: the id is no longer shown, and a search for what is shown found nothing.
  const tenants = (body.tenants || []).filter((t) => !q || t.tenant_id.toLowerCase().includes(q) || String(t.display_name || "").toLowerCase().includes(q));
  host.innerHTML = "";
  // The table lists tenants that have seats or enrolled devices. An empty one says that, and nothing about what
  // seats would make possible: devices enrol without them unless the deployment says otherwise.
  if (!(body.tenants || []).length) {
    uiState(host, "empty", answeringForTheDeployment()
      ? bl({ en: "No tenant has seats or enrolled devices yet.", ja: "シートを割り当てたテナントも、端末を登録したテナントも、まだありません。" })
      : bl({ en: "This tenant has no seats and no enrolled devices yet.", ja: "このテナントには、まだシートの割り当ても、登録した端末もありません。" }));
    return;
  }
  if (!tenants.length) { uiState(host, "empty", bl({ en: "No matches.", ja: "一致するテナントはありません。" })); return; }

  const mayAllocate = answeringForTheDeployment();
  const refused = licensingSeatsRefused(body);
  const rows = tenants.map((t) => {
    // Dividing the pool is the operator's act; a customer reading its own row has nothing to press here.
    const actions = el("div", { class: "ui-row-actions" }, mayAllocate ? [
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Change seats", ja: "シート数を変更" }),
        disabled: refused ? true : undefined, title: refused || undefined,
        onClick: () => openAllocate(t, body, outerHost, content) }),
    ] : []);
    if (mayAllocate && t.allocated > 0) {
      actions.appendChild(document.createTextNode(" "));
      actions.appendChild(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger",
        text: bl({ en: "Take back", ja: "回収" }), onClick: () => removeAllocation(t, outerHost, content) }));
    }
    // The name a person uses, with the identifier underneath rather than instead of it. This page is read
    // while somebody is on the phone about a tenant that cannot enrol; making the reader translate ids in
    // their head is how the wrong tenant gets changed.
    // ★ The id is on hover (0.5.1 walk: internal ids are not shown on screen).
    const nameCell = el("td", { title: t.tenant_id }, el("strong", { text: typeof orgName === "function" ? orgName(t) : (t.display_name || t.tenant_id) }));
    return el("tr", {}, [
      nameCell,
      el("td", { text: t.allocated > 0 ? String(t.allocated) : bl({ en: "none", ja: "なし" }) }),
      el("td", { text: uiSeatsInUse(t.used, t.connectors) }),
      el("td", {}, t.blocked
        ? el("div", {}, [uiBadge(bl({ en: "Cannot enrol", ja: "登録できません" }), "danger"),
                         el("div", { class: "ui-view-desc", text: licensingReason(t.reason) })])
        : uiBadge(bl({ en: "OK", ja: "登録できます" }), "ok")),
      el("td", { class: "ui-row-actions" }, actions),
    ]);
  });
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [
      bl({ en: "Tenant", ja: "テナント" }), bl({ en: "Seats given", ja: "割り当てたシート数" }),
      bl({ en: "In use", ja: "使用中" }), bl({ en: "Can enrol?", ja: "登録できるか" }),
      bl({ en: "Actions", ja: "操作" }),
    ].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

// licensingDay is a contract date: the day, in the organization's zone, without the time.
function licensingDay(at) {
  return window.dsseFormatTime(at, { hour: undefined, minute: undefined, timeZoneName: undefined });
}

// licensingFeatureName is an optional capability by the name a reader knows (the checklist's own words when it is
// loaded); the licence names it with the vendor's key.
function licensingFeatureName(key) {
  if (typeof setupFeatureName === "function") return setupFeatureName(key);
  const k = String(key || "").trim();
  return ({ dlp: "DLP", dspm: "DSPM" })[k.toLowerCase()] || k;
}

// licensingName is the tenant's name as a person reads it, never its internal id.
function licensingName(t) { return typeof orgName === "function" ? orgName(t) : ((t && t.display_name) || (t && t.tenant_id) || ""); }

async function openAllocate(tenant, body, host, content) {
  // ★ CHOSEN BY NAME, NOT TYPED AS AN ID (0.5.1 walk review). A new allocation asked for the tenant's internal id in
  // a text box; the tenant is chosen from the list now, and an existing one is named in the title and not asked.
  let choices = [];
  if (!tenant) {
    let read = null;
    try {
      const r = await apiFetch("GET", "/admin/tenants");
      read = (r.ok && r.body && Array.isArray(r.body.tenants)) ? r.body.tenants : null;
    } catch (e) { read = null; }
    if (!read) { uiToast(bl({ en: "The tenants could not be read.", ja: "テナントの一覧を読み込めませんでした。" }), "err"); return; }
    // Not the operator's own organization: no device is ever enrolled there, so seats given to it count nothing.
    choices = read.filter((t) => !t.is_operator);
    if (!choices.length) { uiToast(bl({ en: "There is no tenant to give seats to. Create one in Tenants first.", ja: "シートを割り当てられるテナントがありません。先に「テナント」でテナントを作成してください。" }), "err"); return; }
  }
  const idF = tenant
    ? { el: null, validate: () => true, get: () => tenant.tenant_id }
    : uiField({ name: "tenant", label: bl({ en: "Tenant", ja: "テナント" }), type: "select", required: true, value: choices[0].tenant_id,
        options: choices.map((t) => ({ value: t.tenant_id, label: licensingName(t) })) });
  const seatsF = uiField({ name: "seats", label: bl({ en: "Seats", ja: "シート数" }), required: true,
    value: tenant ? String(tenant.allocated) : "",
    validate: (v) => (/^\d+$/.test(String(v).trim()) ? "" : bl({ en: "Enter a whole number, 0 or more.", ja: "0以上の整数を入力してください。" })),
    hint: bl({ en: (body.unallocated || 0) + " seats are not yet given to anyone.",
               ja: "未割り当てのシート数：" + (body.unallocated || 0) }) });
  const noteF = uiField({ name: "note", label: bl({ en: "Note (optional)", ja: "メモ（任意）" }) });

  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }) });
  const m = uiModal({
    title: tenant ? bl({ en: "Change seats for " + licensingName(tenant), ja: licensingName(tenant) + "のシート数を変更" })
                  : bl({ en: "Give seats to a tenant", ja: "テナントにシートを割り当てる" }),
    body: [idF.el, seatsF.el, noteF.el].filter(Boolean),
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    if (!idF.validate() || !seatsF.validate()) return;
    submit.disabled = true;
    let r;
    try {
      r = await apiFetch("POST", "/admin/seat-allocations",
        { tenant_id: idF.get(), seats: Number(seatsF.get()), note: noteF.get() });
    } catch (e) { r = { ok: false, status: 0 }; }
    if (!r.ok) {
      submit.disabled = false;
      const msg = licensingRefusal(r);
      seatsF.setError(msg); uiToast(msg, "err"); return;
    }
    m.close();
    // Reducing below what a tenant is already using is allowed — say so rather than letting it look like it
    // failed. Nothing they run stops. Whether new devices are refused depends on how the deployment was started
    // (-enforce-seat-quota; by default the allowance is only watched), so the toast points at the column that
    // carries the server's own answer instead of claiming one.
    if (r.body && r.body.below_current_use) {
      uiToast(bl({ en: "Saved. This is below what it already uses. Its devices keep working; whether it can enrol more is shown under “Can enrol?”.",
                   ja: "保存しました。割り当てが、いまの使用数を下回っています。動いている端末はそのまま使えます。新しく登録できるかどうかは、一覧の「登録できるか」に表示されます。" }), "err");
    } else {
      uiToast(bl({ en: "Saved.", ja: "保存しました。" }), "ok");
    }
    loadLicensing(host, content);
  });
  // An existing tenant is named in the title and has no field to focus; the seats are what is being changed.
  (tenant ? seatsF : idF).focus();
}

async function removeAllocation(tenant, host, content) {
  const ok = await uiConfirm({
    title: bl({ en: "Take back these seats?", ja: "シートを回収しますか？" }),
    // What removing the allowance does: the tenant no longer has one, so its enrolment is not limited by one. It
    // does not stop the tenant enrolling (enrolment_licensing.go: a tenant with no allowance is not over one).
    body: bl({
      en: "“" + licensingName(tenant) + "” will have no allowance. The " + tenant.used + " devices it runs keep working, and its enrolment is no longer limited by an allowance.",
      ja: "「" + licensingName(tenant) + "」への割り当てをやめます。動いている" + tenant.used + "台はそのまま使えます。このテナントが登録できる端末の数は、割り当てでは制限されなくなります。" }),
    confirmLabel: bl({ en: "Take back", ja: "回収" }), danger: true,
  });
  if (!ok) return;
  let r;
  try { r = await apiFetch("DELETE", "/admin/seat-allocations/" + encodeURIComponent(tenant.tenant_id)); }
  catch (e) { r = { ok: false, status: 0 }; }
  if (!r.ok) { uiToast(licensingRefusal(r), "err"); return; }
  uiToast(bl({ en: "Seats returned to the pool.", ja: "シートを未割り当てに戻しました。" }), "ok");
  loadLicensing(host, content);
}

// Applying is always previewed. The API will say what the file would do — including whether it leaves the
// operator over-allocated — and finding THAT out afterwards is how a tenant's enrolment breaks with nobody
// realising why.
async function openApplyLicence(content) {
  const area = el("textarea", { class: "ui-input", rows: "6",
    placeholder: bl({ en: "Paste the licence file here, or choose it below.",
                      ja: "ライセンスファイルの中身を貼り付けるか、下からファイルを選んでください。" }) });
  const file = el("input", { class: "ui-input", type: "file", accept: ".json,.lic,.txt" });
  file.addEventListener("change", async () => {
    if (file.files && file.files[0]) area.value = await file.files[0].text();
  });
  const preview = el("div", {});
  const applyBtn = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Check this licence", ja: "ライセンスを確認" }) });
  let verified = false;
  let previewedRaw = "";

  const m = uiModal({
    title: bl({ en: "Apply a licence", ja: "ライセンスを適用" }),
    body: [
      el("p", { class: "ui-view-desc", text: bl({
        en: "The file your vendor sent. It is checked before anything changes.",
        ja: "ベンダーから届いたファイルを使います。適用する前に検証します。" }) }),
      area, file, preview,
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), applyBtn],
  });

  applyBtn.addEventListener("click", async () => {
    const raw = area.value.trim();
    if (!raw) { uiToast(bl({ en: "Paste or choose a licence file first.", ja: "先にライセンスファイルを指定してください。" }), "err"); return; }
    // The preview authorizes only the exact licence bytes it displayed. A pasted edit or a
    // newly chosen file must be checked again before the apply request is sent.
    if (verified && raw !== previewedRaw) {
      verified = false;
      previewedRaw = "";
      preview.innerHTML = "";
      applyBtn.textContent = bl({ en: "Check this licence", ja: "ライセンスを確認" });
    }
    applyBtn.disabled = true;

    if (!verified) {
      let r;
      try {
        r = await apiFetch("POST", "/admin/license?dry_run=true", raw);
      } catch (_) {
        applyBtn.disabled = false;
        uiToast(bl({ en: "Could not check the licence. Try again.", ja: "ライセンスを確かめられませんでした。もう一度試してください。" }), "err");
        return;
      }
      applyBtn.disabled = false;
      if (!r.ok) {
        preview.innerHTML = "";
        preview.appendChild(el("p", { class: "ui-view-desc", text: licensingRefusal(r, true, true) }));
        return;
      }
      const c = (r.body && r.body.change) || {};
      preview.innerHTML = "";
      const lines = [
        bl({ en: "Seats: " + c.seats_now + " → " + c.seats_after, ja: "シート数：" + c.seats_now + " → " + c.seats_after }),
        bl({ en: "Renewal due " + licensingDay(c.expires_at), ja: "更新期限：" + licensingDay(c.expires_at) }),
      ];
      if (c.is_evaluation) lines.push(bl({ en: "This is an evaluation licence.", ja: "これは評価版ライセンスです。" }));
      if (c.over_allocated_after > 0) {
        lines.push(bl({
          en: "You would be " + c.over_allocated_after + " seats over what you have already given out, so some tenants will need less.",
          ja: "適用すると、割り当て済みのシート数がライセンスの数を" + c.over_allocated_after + "シート上回ります。一部のテナントの割り当てを減らしてください。" }));
      }
      lines.forEach((t) => preview.appendChild(el("p", { class: "ui-view-desc", text: t })));
      verified = true;
      previewedRaw = raw;
      applyBtn.textContent = bl({ en: "Apply it", ja: "適用" });
      return;
    }

    let r;
    try {
      r = await apiFetch("POST", "/admin/license", raw);
    } catch (_) {
      applyBtn.disabled = false;
      uiToast(licensingRefusal({ ok: false, status: 0 }, true), "err");
      return;
    }
    if (!r.ok) {
      applyBtn.disabled = false;
      uiToast(licensingRefusal(r, true), "err"); return;
    }
    m.close();
    uiToast(bl({ en: "Licence applied.", ja: "ライセンスを適用しました。" }), "ok");
    renderLicensingView(content);
  });
}
