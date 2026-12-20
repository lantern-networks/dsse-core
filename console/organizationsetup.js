"use strict";

// organizationsetup.js — "What still has to be done before this organization works".
//
// ★ A REGISTRY ROW IS THE ENTRANCE, NOT THE FINISH. An organization can exist in every list, be selectable in
// every menu, and enforce nothing — and until this screen existed the only way to find out was to know which
// twelve routes to call and what each answer meant.
//
// ★ IT SHOWS WHAT EACH THING LETS YOU DO, AND SETS IT. A checklist that reports done/not-done tells an
// operator something is missing and not what they lose by leaving it, so it gets worked in the order that
// matters least. Every row therefore carries the capability in plain words, the measured fact behind the
// state, and a control that takes you to where it is configured — a screen that can only describe is one
// somebody has to leave to get anything done.
//
// ★ IT ASKS BOTH PLANES AND KEEPS WHO ANSWERED. The two planes hold different halves: device identity and
// inspection live on the Edge, the registry row and the administrators on the control plane, and each reports
// the other's as "not held here". Merging in the screen keeps WHICH NODE ANSWERED WHAT, so the day the two
// disagree a person can find it. It is kept on hover, not printed: node names and plane names are the product's
// plumbing, and the reader of this checklist needs what is set and what is not (0.5.1 walk: every row read
// "from region-b/node-b (control plane)").
//
// Backend: GET /admin/organization-setup (both planes; X-Operate-Tenant selects the organization).

// Where each item is actually configured. The API says which ROUTE sets a thing; a person needs the SCREEN.
// Empty means the control lives in this checklist itself.
//
// ★ `here` IS A SCREEN OUTSIDE THE TENANT. Tenants and Licensing & Seats are the operator's own screens and do not
// exist inside a tenant, so entering the tenant to reach them landed somewhere else. Those items are opened
// where the checklist is ("edit" opens the tenant's record on Tenants). Everything else is set inside the tenant.
const SETUP_DESTINATION = {
  // Named as the navigation names each screen, so the button and the place it leads to read the same.
  registry: { here: "tenants", t: { en: "Open Tenants", ja: "「テナント」を開く" } },
  identity: { here: "edit", t: { en: "Edit tenant", ja: "テナントを編集" } },
  regions: { here: "edit", t: { en: "Edit tenant", ja: "テナントを編集" } },
  device_identity: { group: "certs", t: { en: "Open Certificates", ja: "「証明書」を開く" } },
  inspection_authority: { group: "certs", t: { en: "Open Certificates", ja: "「証明書」を開く" } },
  policy: { group: "egress-rules", t: { en: "Open Internet Access", ja: "「インターネットアクセス」を開く" } },
  administrator: { group: "administrators", t: { en: "Open Administrators", ja: "「管理者」を開く" } },
  seats: { here: "licensing", t: { en: "Open Licensing & Seats", ja: "「ライセンスとシート」を開く" } },
  features: { here: "licensing", t: { en: "Open Licensing & Seats", ja: "「ライセンスとシート」を開く" } },
  enrolment: { group: "enrolment-tokens", t: { en: "Open Enrolment tokens", ja: "「登録トークン」を開く" } },
  idp: { group: "idp", t: { en: "Open IdP", ja: "「IdP 連携」を開く" } },
};

// ★ THE WORDING IS THE SCREEN'S, NOT THE API'S. The checklist came back in English and rendered inside a
// Japanese console, which is the one thing this Console has never done. The API's label and capability stay —
// they are what a non-Console consumer reads — and the screen keeps its own, keyed by the item's stable key.
//
// UNKNOWN KEYS FALL BACK TO THE API TEXT rather than being dropped. A checklist that silently omits an item
// the server added is the failure this whole surface exists to prevent, and it would look identical to an
// organization that has nothing left to do.
const SETUP_WORDS = {
  registry:    { l: { en: "Tenant record", ja: "テナントの作成" },
                 e: { en: "everything else — until this exists there is nothing to configure", ja: "ほかのすべての設定の前提になります" } },
  identity:    { l: { en: "Name and time zone", ja: "名前とタイムゾーン" },
                 e: { en: "reports and log timestamps read in this tenant's own working day", ja: "レポートとログの時刻を、このテナントの現地時刻で表示します" } },
  device_identity: { l: { en: "Device identity", ja: "端末の身元" },
                 e: { en: "this tenant's endpoints are admitted as theirs, and nobody else's", ja: "このテナントの端末を、このテナントのものとして受け入れます" } },
  inspection_authority: { l: { en: "Traffic inspection authority", ja: "傍受ルート証明書" },
                 e: { en: "their traffic is inspected under an authority that is theirs, not the deployment's", ja: "このテナントの通信を、このテナント専用のルート証明書で傍受します" } },
  policy:      { l: { en: "Access rules", ja: "アクセスルール" },
                 e: { en: "what this tenant's people and devices may reach", ja: "このテナントのユーザーと端末が、どこに接続できるかを決めます" } },
  administrator: { l: { en: "Their administrator", ja: "テナントの管理者" },
                 e: { en: "the tenant runs itself instead of asking the operator for every change", ja: "変更のたびにオペレーターに頼まず、テナント自身で運用できます" } },
  // Not "a ceiling": going past an allowance refuses enrolment only where the deployment is started with
  // -enforce-seat-quota; otherwise it is recorded and the device enrols (enrolment_licensing.go).
  seats:       { l: { en: "Device allowance", ja: "シートの割り当て" },
                 e: { en: "how many of the licence's seats are set aside for this tenant", ja: "ライセンスのシートのうち、このテナントに割り当てる数を決めます" } },
  features:    { l: { en: "Paid features", ja: "追加機能" },
                 e: { en: "the optional capabilities this tenant has bought", ja: "このテナントが購入した追加機能を使えるようにします" } },
  enrolment:   { l: { en: "Joining token", ja: "登録トークン" },
                 e: { en: "a new endpoint can enrol into this tenant", ja: "新しい端末をこのテナントに登録できます" } },
  idp:         { l: { en: "Sign-in", ja: "サインイン" },
                 e: { en: "their people sign in with the accounts they already have", ja: "このテナントのユーザーが、ふだん使っているアカウントでサインインできます" } },
  regions:     { l: { en: "Where they are served", ja: "リージョン" },
                 e: { en: "their traffic and data stay inside the regions they agreed to", ja: "通信とデータを、決めたリージョンの中にとどめます" } },
  delegation:  { l: { en: "Who runs it", ja: "運用の担当" },
                 e: { en: "the operator does this tenant's day-to-day work on its behalf", ja: "オペレーターが、このテナントの日常の運用を代わりに行います" } },
};

// setupDetail composes the measured fact in the reader's language from the values the API returned.
//
// The API measures; the screen words it. Anything without a template here falls back to the API's own
// sentence, so an item added on the server still shows its evidence rather than a blank cell.
function setupDetail(item) {
  const v = item.values || {};
  const n = (x) => (typeof x === "number" ? x : 0);
  const list = (x) => (Array.isArray(x) && x.length ? x.join(", ") : "");
  switch (item.key) {
    case "device_identity": {
      const days = typeof v.soonest_days === "number" && v.soonest_days >= 0 ? v.soonest_days : null;
      return n(v.count) ? bl({ en: v.count + " certificate authority(ies)" + (days === null ? "" : " · soonest expires in " + days + " days"),
                               ja: "CA：" + v.count + "件" + (days === null ? "" : "（いちばん早く期限が切れるものは、あと" + days + "日）") })
                        : bl({ en: "no certificate authority — their devices cannot be admitted", ja: "CA がありません。このテナントの端末は受け入れられません。" });
    }
    case "inspection_authority": {
      if (!v.root) return bl({ en: "signed by the deployment's own authority", ja: "配備共通の傍受ルート証明書を使っています" });
      // When it ends soon, the row says when and what stops: the day it ends, every device of the tenant is
      // refused, and before this nothing on any screen said so unless the certificates page was opened.
      const ending = setupEndingSoon(item);
      return ending ? String(v.root) + bl({
        en: " — expires in " + ending.days + (ending.days === 1 ? " day" : " days") + " (" + ending.day + "). When it does, this tenant's devices can no longer connect",
        ja: "（あと" + ending.days + "日、" + setupJaDay(ending.day) + "に期限切れ。切れると、このテナントの端末は接続できなくなります）" })
                    : String(v.root);
    }
    case "policy":
      return n(v.count) ? bl({ en: v.count + " rule(s)", ja: "ルール" + v.count + "件" })
                        : bl({ en: "no rules — nothing is enforced for them", ja: "ルールがありません。何も制御されません。" });
    case "administrator":
      return n(v.count) ? bl({ en: v.count + " administrator(s)", ja: "管理者" + v.count + "人" })
                        : bl({ en: "nobody here can administer it", ja: "このテナントを管理できる人がいません" });
    case "seats":
      return n(v.seats) ? bl({ en: v.seats + " device(s)", ja: "端末" + v.seats + "台" })
                        : bl({ en: "none — enrolment is not limited by an allowance", ja: "割り当てがありません。登録できる端末の数は、割り当てでは制限されません。" });
    case "features":
      return (Array.isArray(v.features) && v.features.length ? v.features.map(setupFeatureName).join(bl({ en: ", ", ja: "、" })) : "")
        || bl({ en: "none granted", ja: "ありません" });
    case "enrolment":
      return n(v.count) ? bl({ en: v.count + " outstanding", ja: "使えるトークン" + v.count + "件" })
                        : bl({ en: "none — no new device can join", ja: "ありません。新しい端末を登録できません。" });
    case "idp":
      return n(v.count) ? bl({ en: v.count + " identity provider(s)", ja: "IdP " + v.count + "件" })
                        : bl({ en: "none — their people cannot sign in", ja: "IdP がありません。このテナントのユーザーはサインインできません。" });
    case "identity": {
      // The zone by the name the reader knows (Tokyo, UTC+9), not the database's (Asia/Tokyo).
      const zone = typeof tenantZoneLabel === "function" ? tenantZoneLabel(v.timezone || "UTC") : (v.timezone || "UTC");
      return (v.name && item.state === "done") ? (v.name + bl({ en: " · ", ja: "・" }) + zone)
                    : bl({ en: "no name of its own", ja: "名前がありません" });
    }
    case "regions":
      return (v.home || list(v.allowed)) ? [v.home, list(v.allowed)].filter(Boolean).join(" · ")
                                         : bl({ en: "unpinned — any region", ja: "指定なし（どのリージョンでも使えます）" });
    case "registry":
      return item.state === "done" ? bl({ en: "registered", ja: "登録済み" }) : bl({ en: "not registered", ja: "未登録" });
    case "delegation":
      return item.state === "done" ? bl({ en: "the operator runs it", ja: "オペレーターが運用しています" })
                                   : bl({ en: "the tenant runs itself", ja: "テナント自身で運用しています" });
    default:
      return item.detail;
  }
}

// setupFeatureName is an optional capability by the name a reader knows. The licence names it with the vendor's
// key; the ones this product ships are spelled as the screens spell them, and any other is shown as the vendor
// wrote it.
function setupFeatureName(key) {
  const k = String(key || "").trim();
  const known = { dlp: "DLP", dspm: "DSPM" };
  return known[k.toLowerCase()] || k;
}

// setupJaDay writes 2026-12-10 as a Japanese date: year, month and day, each with its Japanese unit.
function setupJaDay(day) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(day || ""));
  return m ? m[1] + "年" + Number(m[2]) + "月" + Number(m[3]) + "日" : String(day || "");
}

// setupEndingSoon answers, for an item the API marked as ending soon, how many days are left and the day it ends;
// null for anything else, and for an answer that does not carry both as it should.
function setupEndingSoon(item) {
  const v = (item && item.values) || {};
  if (v.ending_soon !== true || item.state !== "done") return null;
  if (typeof v.days_left !== "number" || !Number.isInteger(v.days_left) || v.days_left < 0) return null;
  const day = typeof v.ends_at === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v.ends_at) ? v.ends_at.slice(0, 10) : "";
  if (!day) return null;
  return { days: v.days_left, day: day };
}

// setupWords returns the screen's wording for an item, falling back to whatever the API said.
function setupWords(item) {
  const w = SETUP_WORDS[item.key];
  return { label: w ? bl(w.l) : item.label, enables: w ? bl(w.e) : item.enables };
}

const SETUP_STATE = {
  done: { tone: "ok", t: { en: "Set", ja: "設定済み" } },
  missing: { tone: "warn", t: { en: "Not set", ja: "未設定" } },
  not_here: { tone: "off", t: { en: "Unknown", ja: "不明" } },
};

// organizationSetupMerged asks both planes and combines them item by item.
//
// For each item the answer that is NOT "held elsewhere" wins; when both defer, it stays deferred rather than
// being invented. The node that answered is kept on the row, because the merge is the screen's and a reader
// has to be able to see it.
async function organizationSetupMerged(tenantId) {
  const ask = async (plane) => {
    try {
      // Named per call, so filling a list of organizations cannot leave the console pointed at one of them.
      const r = await apiFetch("GET", "/admin/organization-setup", undefined, plane, undefined, tenantId);
      // The selector may be ignored for a caller without cross-tenant rights. Check EACH plane before
      // merging: a matching control answer must not launder another tenant's Edge facts into this row.
      return r.ok && r.body && r.body.tenant_id === tenantId && Array.isArray(r.body.items) ? r.body : null;
    } catch (e) { return null; }
  };
  const [edge, control] = await Promise.all([ask("edge"), ask("control")]);
  if (!edge && !control) return null;
  // ★ WHICH PLANE DID NOT ANSWER, kept and shown. With the Edge unreachable the first version listed only
  // the plane that DID answer — which reads as "that node owns all of this" rather than "the other one was
  // asked and said nothing". Silence about a failed half is the mistake this whole two-plane merge exists to
  // avoid, and it had crept back into the one line that reports the merge.
  const silent = [];
  if (!edge) silent.push("edge");
  if (!control) silent.push("control");
  const merged = {};
  const order = [];
  [control, edge].forEach((answer) => {
    if (!answer || !Array.isArray(answer.items)) return;
    answer.items.forEach((item) => {
      if (!merged[item.key]) order.push(item.key);
      const held = merged[item.key];
      const better = !held || (held.state === "not_here" && item.state !== "not_here");
      if (better) merged[item.key] = Object.assign({}, item, { answered_by: answer.measured_on || "" });
    });
  });
  const items = order.map((k) => merged[k]);
  const blocking = items.filter((i) => i.blocking && i.state === "missing");
  const unknown = items.filter((i) => i.blocking && i.state === "not_here");
  // Items nobody could answer. Counted separately from "not set", because a count that adds the two together
  // tells a reader there is more to do than there is.
  const unanswered = items.filter((i) => i.state === "not_here").length;
  return {
    tenant_id: tenantId,
    items: items,
    done: items.filter((i) => i.state === "done").length,
    total: items.length,
    blocking: blocking,
    unknown: unknown,
    // Same three-valued answer the API gives, recomputed over the merged set: neither plane can say "yes"
    // alone, and a screen that rounded "nothing I can see is wrong" up to a green tick would be the most
    // expensive kind of wrong this checklist exists to prevent.
    operational: blocking.length ? "no" : (unknown.length ? "unknown" : "yes"),
    // What is set and working today and stops on a known day: named in the list, where an operator looks.
    ending: items.map((i) => ({ item: i, ending: setupEndingSoon(i) })).filter((e) => e.ending)
      .sort((a, b) => a.ending.days - b.ending.days),
    unanswered: unanswered,
    silent: silent,
    // ★ EACH NODE ONCE. Where the console reaches only one plane — which is every deployment whose Edge
    // admin surface it cannot see — both answers come from the same node, and this listed it twice: "Asked:
    // local/local-edge-001 · local/local-edge-001", which reads as two nodes agreeing when it is one node
    // answered twice.
    asked: [...new Set([control, edge].filter(Boolean).map((a) => a.measured_on || "?"))],
    // WHICH organization the planes actually answered for. Kept so the screen can refuse to label somebody
    // else's answer with this organization's name.
    answered_for: (control && control.tenant_id) || (edge && edge.tenant_id) || "",
  };
}

// organizationSetupBadge is the one-glance answer for the organizations list.
function organizationSetupBadge(summary) {
  if (!summary) return uiBadge(bl({ en: "Unknown", ja: "不明" }), "off");
  // ★ THE DENOMINATOR IS WHAT COULD BE ANSWERED. Counting the unanswerable items as "not done" understates
  // an organization whenever a plane is unreachable — with the Edge down, a healthy organization read "3/13"
  // and looked half-abandoned. Five of those thirteen were simply unseen.
  const answerable = summary.total - (summary.unanswered || 0);
  const label = summary.done + "/" + answerable + (summary.unanswered ? bl({ en: " (+" + summary.unanswered + " unknown)", ja: "（未確認" + summary.unanswered + "件）" }) : "");
  if (summary.operational === "no") return uiBadge(label + bl({ en: " · not working yet", ja: "・未稼働" }), "warn");
  if (summary.operational === "unknown") return uiBadge(label + bl({ en: " · partly unseen", ja: "・一部未確認" }), "off");
  const ending = (summary.ending || [])[0];
  if (ending) {
    return uiBadge(label + bl({
      en: " · stops in " + ending.ending.days + (ending.ending.days === 1 ? " day" : " days"),
      ja: "・あと" + ending.ending.days + "日で停止" }), "warn");
  }
  return uiBadge(label + bl({ en: " · working", ja: "・稼働中" }), "ok");
}

// renderOrganizationSetup draws the checklist for the organization currently being operated within.
function renderOrganizationSetup(host, tenantId, onChanged, opts) {
  uiState(host, "loading");
  // The Reload button in this very toolbar is how two renders overlap; without this the older answer wins.
  const current = freshRender(host);
  const again = () => renderOrganizationSetup(host, tenantId, onChanged, opts);
  organizationSetupMerged(tenantId).then((summary) => {
    if (!current()) return;
    host.innerHTML = "";
    if (!summary) {
      uiState(host, "error", bl({ en: "The setup could not be read.", ja: "セットアップの状況を読み込めませんでした。" }),
        { label: bl({ en: "Retry", ja: "再試行" }), onClick: again });
      return;
    }
    // ★ AN ANSWER ABOUT A DIFFERENT ORGANIZATION MUST NOT BE SHOWN AS THIS ONE'S. A read carrying
    // X-Operate-Tenant is silently ignored for a caller who may not use it — correct, it keeps a tenant
    // administrator from ever reaching across — and the answer then describes the CALLER's organization while
    // the screen's title says another. Measured with a credential lacking cross-tenant rights: all three
    // organizations returned tenant_reference_lab's numbers.
    if (summary.tenant_id && summary.answered_for && summary.answered_for !== summary.tenant_id) {
      host.appendChild(el("p", { class: "ui-view-desc", title: summary.answered_for + " ≠ " + summary.tenant_id, text: bl({
        en: "You may not read this tenant's setup (the answer was for another tenant).",
        ja: "このテナントの状況を見る権限がありません。サーバーが返したのは別のテナントの情報だったため、表示していません。" }) }));
      return;
    }
    const head = el("div", { class: "ui-toolbar" }, [
      organizationSetupBadge(summary),
      el("span", { class: "ui-spacer" }),
      (summary.silent && summary.silent.length)
        ? el("span", { class: "ui-view-desc", title: summary.asked.join(" · ") + " · no answer: " + summary.silent.join(", "),
            text: bl({ en: "Some items could not be read.", ja: "一部の項目を読み込めませんでした。" }) })
        : el("span", { title: summary.asked.join(" · ") }),
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: again }),
    ]);
    host.appendChild(head);

    // The blocking items first and named, because "5/13" does not tell anybody what to do next.
    if (summary.blocking.length) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "Not working yet — " + summary.blocking.map((i) => setupWords(i).label).join(", "),
        ja: "まだ使えません。足りないもの：" + summary.blocking.map((i) => setupWords(i).label).join("、") }) }));
    }

    if (summary.ending && summary.ending.length) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "Stops soon — " + summary.ending.map((e) => setupWords(e.item).label + " (" + e.ending.days + (e.ending.days === 1 ? " day" : " days") + ")").join(", "),
        ja: "まもなく止まります：" + summary.ending.map((e) => setupWords(e.item).label + "（あと" + e.ending.days + "日）").join("、") }) }));
    }

    // ★ A TENANT THAT HAS NOT LET THE OPERATOR RUN IT IS NOT ENTERED FROM HERE (0.5.2, decision C4). Every read
    // inside it is refused, so a button that entered it opened a screen of dashes. Its own administrators set it
    // up; the operator's own screens (Tenants, Licensing & Seats) still open, and the one act inside it left to the
    // operator, inviting its first administrator, is done here without entering it. The caller says, from the
    // tenant's operator_managed; a caller that does not say leaves every button as it was.
    const delegated = !(opts && opts.delegated === false);
    const rows = summary.items.map((item) => {
      const state = SETUP_STATE[item.state] || SETUP_STATE.not_here;
      const dest = SETUP_DESTINATION[item.key];
      const action = [];
      if (!delegated && item.key === "administrator" && item.state === "missing") {
        action.push(organizationFirstAdministratorControl(tenantId, again));
      } else if (item.state !== "not_here" && dest && (delegated || dest.here)) {
        action.push(el("button", {
          class: "ui-btn ui-btn-sm" + (item.state === "missing" ? " ui-btn-primary" : ""),
          // ★ ENTER THE ORGANIZATION, DO NOT JUST DRAW ITS SCREEN (2026-08-16, found by pressing the button).
          // renderGroup alone rendered the destination BEHIND the modal, fetched with the borrowed
          // selection — and then closing the modal handed the selection back, leaving an operator looking at
          // one organization's certificates while every action they took went to another. No banner, because
          // the console was no longer operating within anybody.
          //
          // "Go and set this up for THIS organization" means going there, which is what entering is for: it
          // persists the choice, shows the banner, and puts the whole console in one place instead of two.
          text: bl(dest.t), onClick: () => {
            if (!dest.here) { enterTenantAndOpen(tenantId, dest.group); return; }
            if (opts && typeof opts.openHere === "function") { opts.openHere(dest.here); return; }
            if (typeof orgOpenHere === "function") orgOpenHere(dest.here, tenantId);
          },
        }));
      }
      if (item.key === "delegation") {
        action.length = 0;
        action.push(organizationDelegationControl(item, tenantId, again));
      }
      const words = setupWords(item);
      return el("tr", { title: item.answered_by || "" }, [
        el("td", {}, [
          el("strong", { text: words.label }),
          // The capability, in plain words. This is the column that decides whether an operator bothers.
          el("div", { class: "ui-view-desc", text: words.enables }),
        ]),
        el("td", {}, [
          uiBadge(bl(state.t), state.tone),
          el("div", { class: "ui-view-desc", text: item.state === "not_here" ? bl({ en: "no server answered for this item", ja: "この項目について応答したサーバーがありません" }) : setupDetail(item) }),
        ]),
        el("td", { class: "ui-row-actions" }, action),
      ]);
    });
    host.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [
        bl({ en: "What it does", ja: "項目" }),
        bl({ en: "Now", ja: "状態" }),
        bl({ en: "Set it", ja: "操作" }),
      ].map((x) => el("th", { text: x })))),
      el("tbody", {}, rows),
    ]));
  });
}

// organizationDelegationControl is the operator's side of the delegation. The operator chooses it when creating the
// tenant; after that only the tenant's administrators let the operator run it (0.5.2, decision C4), so a tenant
// that does not is offered no button, only who can. The operator can still hand back a tenant it runs.
function organizationDelegationControl(item, tenantId, onDone) {
  const on = item.state === "done";
  if (!on) {
    return el("div", { class: "ui-view-desc", text: bl({
      en: "Only the tenant's administrators can let you run it, on their Operator access screen.",
      ja: "運用を任せる設定は、テナントの管理者が「オペレーターのアクセス」で行います。" }) });
  }
  const btn = el("button", {
    class: "ui-btn ui-btn-sm",
    text: bl({ en: "Hand back", ja: "運用をテナントに戻す" }),
  });
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      // Named, not borrowed: this is a WRITE, and the one thing a write must never take from a global that
      // another screen can move underneath it is which organization it lands in.
      const r = await apiFetch("PUT", "/admin/operator-delegation", { managed: false }, "control", undefined, tenantId);
      if (!r.ok) { btn.disabled = false; uiToast(setupDelegationRefusal(r), "err"); return; }
      uiToast(bl({ en: "The tenant runs itself again.", ja: "テナント自身での運用に戻しました。" }), "ok");
      if (onDone) onDone();
    } catch (e) { btn.disabled = false; uiToast(setupDelegationRefusal({ ok: false, status: 0 }), "err"); }
  });
  return el("div", {}, [btn]);
}

// organizationFirstAdministratorControl invites the first administrator of a tenant that runs itself, without
// entering it: the one act inside such a tenant the server lets the operator do, and only while it has nobody who
// can administer it. A new link is not offered on the handover, because once the invitation exists the tenant has
// an administrator and the server refuses the operator a second one.
function organizationFirstAdministratorControl(tenantId, onDone) {
  const open = () => {
    const emailF = uiField({ name: "email", label: bl({ en: "Their first administrator (email)", ja: "最初の管理者のメールアドレス" }),
      required: true, placeholder: "admin@acme.example",
      validate: (v) => (/.+@.+\..+/.test(String(v || "").trim()) ? "" : bl({ en: "Enter a valid email address.", ja: "正しいメールアドレスを入力してください。" })) });
    const send = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Invite", ja: "招待" }) });
    const m = uiModal({
      title: bl({ en: "Invite their first administrator", ja: "最初の管理者を招待" }),
      body: [emailF.el],
      footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), send],
    });
    send.addEventListener("click", async () => {
      if (send.disabled || !emailF.validate()) return;
      send.disabled = true;
      const invited = await inviteFirstAdministrator(tenantId, String(emailF.get() || "").trim());
      if (!invited.ok) { send.disabled = false; emailF.setError(invited.reason); return; }
      m.close();
      openInvitationHandover(invited.invitation, { onClosed: onDone });
    });
    emailF.focus();
  };
  return el("button", { class: "ui-btn ui-btn-sm ui-btn-primary", text: bl({ en: "Invite their administrator", ja: "管理者を招待" }), onClick: open });
}

// setupDelegationRefusal says why the delegation could not be changed, in the reader's language.
function setupDelegationRefusal(r) {
  const said = String((r && r.body && (r.body.error || r.body.message)) || "");
  if (r && r.status === 403 && /own administrators of .* can let the operator run it/.test(said)) {
    return bl({ en: "Only the tenant's administrators can let you run it.",
                ja: "運用を任せられるのは、テナントの管理者だけです。" });
  }
  // The switch is a change: a server error or no answer may have been applied, and says only that.
  if (typeof adminOutcomeUnknown === "function" && adminOutcomeUnknown(r)) return adminUnknownOutcome(r);
  return typeof adminRefusalText === "function" ? adminRefusalText(r)
    : bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" });
}
