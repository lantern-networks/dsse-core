"use strict";

// operatorhome.js — where an operator lands, instead of a customer's dashboard.
//
// ★ AN OPERATOR'S SCREEN CANNOT BE A SUBSET OF A CUSTOMER'S. super_admin holds none of the customer-side
// write permissions — that is the design, not a limitation — so the customer Overview shows an operator a
// deployment full of things they cannot touch, and hides the three they actually work on. Three blocks:
// the organizations they run, the capacity they have to allocate, and what they are distributing.
//
// ★ IT COUNTS ONLY WHAT IT CAN SEE, AND SAYS SO. The setup state of each organization comes from both planes
// (see organizationsetup.js); a block that cannot be answered says so rather than showing a zero, because a
// zero here reads as "nothing to do".

function renderOperatorHomeView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Overview", ja: "概要" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The tenants you run, the seats you can still give them, the agent releases they are offered, and the DSSE Edges your devices connect through.",
        ja: "運用しているテナント、まだ割り当てられるシート、テナントに配布しているエージェント、端末の通信が通る DSSE Edge の状況を表示します。" }) }),
    ]),
  ]));
  const orgs = el("div", {});
  const licence = el("div", {});
  const distribution = el("div", {});
  // ★ WHERE THE OPERATOR'S OWN DEVICES GO (decided again 2026-12-11). The operator's own organization
  // has no devices — the server refuses to enrol one there — so a company running DSSE for itself makes a tenant
  // for its own devices, as for a customer. Said where an operator lands, not discovered from a refusal.
  content.appendChild(el("div", { class: "ui-panel" }, [
    el("h3", { class: "ui-panel-title", text: bl({ en: "Tenants", ja: "テナント" }) }),
    el("p", { class: "ui-view-desc", "data-own-devices-note": "1", text: bl({
      en: "Devices are enrolled into a tenant, never into your own organization. For your own company's devices, create a tenant in Tenants, as you would for a customer.",
      ja: "自社のテナントには、端末を登録できません。自社の端末も、顧客の端末と同じように、「テナント」で専用のテナントを作って登録してください。" }) }),
    orgs]));
  content.appendChild(el("div", { class: "ui-panel" }, [
    el("h3", { class: "ui-panel-title", text: bl({ en: "Capacity", ja: "シートの割り当て" }) }), licence]));
  content.appendChild(el("div", { class: "ui-panel" }, [
    el("h3", { class: "ui-panel-title", text: bl({ en: "What you are distributing", ja: "配布しているエージェント" }) }), distribution]));
  // ★ AND THE DEPLOYMENT ITSELF. Three blocks about what an operator hands out, and none about what hands it
  // out — see operatormachines.js for the machine that could not be found on any screen.
  const machines = el("div", {});
  content.appendChild(el("div", { class: "ui-panel" }, [
    el("h3", { class: "ui-panel-title", text: bl({ en: "Your machines", ja: "運用しているサーバー" }) }), machines]));
  const backup = el("div", {});
  content.appendChild(el("div", { class: "ui-panel" }, [
    el("h3", { class: "ui-panel-title", text: bl({ en: "Backup", ja: "バックアップ" }) }), backup]));
  renderOperatorBackup(backup);
  renderOperatorOrganizations(orgs);
  renderOperatorCapacity(licence);
  renderOperatorDistribution(distribution);
  renderOperatorMachines(machines);
}

// operatorHomeTenantsUnread is the sentence for a tenant list that could not be read; a bare status code is what
// this screen exists to avoid.
function operatorHomeTenantsUnread() {
  return bl({ en: "The tenants could not be read.", ja: "テナントの一覧を読み込めませんでした。" });
}

// operatorHomeRelease names one published release by the kind of device and its version — "Mac (Apple silicon)
// 0.5.2" — from the signed manifest the catalogue carries (read with the same helpers Agent Releases uses). A key
// it cannot read is shown by the device kind alone.
function operatorHomeRelease(key, envelope) {
  const [platform, arch] = String(key || "").split("/");
  const kind = typeof arTargetLabel === "function" ? arTargetLabel(platform, arch) : String(key || "");
  const manifest = typeof arManifestOf === "function" ? arManifestOf(envelope) : null;
  const version = manifest && typeof manifest.version === "string" ? manifest.version.trim() : "";
  return version ? kind + " " + version : kind;
}

// When the deployment was last backed up. Only the time: whether the file is still where it was put is not known here.
async function renderOperatorBackup(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let at = null;
  try {
    const r = await apiFetch("GET", "/admin/deployment-backup", undefined, "control");
    if (!current()) return;
    if (!r.ok || !r.body || !("last_backup_at" in r.body)) { uiState(host, "error", bl({ en: "The time of the last backup could not be read.", ja: "最後のバックアップの日時を読み込めませんでした。" })); return; }
    at = r.body.last_backup_at;
  } catch (e) { if (!current()) return; uiState(host, "error", String(e)); return; }
  host.innerHTML = "";
  host.appendChild(el("p", { text: at
    ? bl({ en: "Last backup: ", ja: "最後のバックアップ：" }) + window.dsseFormatTime(at) + bl({ en: " (", ja: "（" }) + ovAgo(at) + bl({ en: ")", ja: "）" })
    : bl({ en: "No backup is recorded. The time appears here once a backup is taken on the server with dsse-install -backup.",
           ja: "バックアップの記録がありません。サーバーで dsse-install -backup を実行すると、ここに日時が表示されます。" }) }));
}

// Block 1 — the organizations, each with how far its setup got. The point of the block is the ones that are
// NOT working: an operator's queue is the organizations that were created and then left half-done.
async function renderOperatorOrganizations(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let tenants = [];
  try {
    const r = await apiFetch("GET", "/admin/tenants", undefined, "control");
    if (!current()) return;
    if (!r.ok) { uiState(host, "error", operatorHomeTenantsUnread()); return; }
    tenants = ((r.body && r.body.tenants) || []).filter((t) => !t.is_operator);
  } catch (e) { if (!current()) return; uiState(host, "error", String(e)); return; }
  if (!tenants.length) { uiState(host, "empty", bl({ en: "No tenants yet.", ja: "テナントはまだありません。" })); return; }

  const rows = tenants.map((t) => el("tr", { "data-op-setup": t.tenant_id }, [
    el("td", { title: t.tenant_id }, [el("strong", { text: typeof orgName === "function" ? orgName(t) : (t.display_name || t.tenant_id) })]),
    // The status in the reader's words (acceptance C: "active" was shown as the word itself).
    el("td", {}, uiBadge(typeof orgStatusLabel === "function" ? orgStatusLabel(t.status) : (t.status || "active"), (t.status || "active") === "active" ? "ok" : "warn")),
    el("td", { class: "ui-view-desc", text: "…" }),
    el("td", { class: "ui-row-actions" }, [
      // The same words as the button on Tenants for the same act, offered on the same condition: a tenant that
      // has not let the operator run it refuses every read inside it (0.5.2, decision C4).
      t.operator_managed === true
        ? el("button", { class: "ui-btn ui-btn-sm ui-btn-primary", text: bl({ en: "Enter tenant", ja: "テナントに入る" }), onClick: () => enterTenant(t.tenant_id) })
        : uiBadge(bl({ en: "not delegated", ja: "任されていない" }), "off"),
    ]),
  ]));
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Tenant", ja: "テナント" }), bl({ en: "Status", ja: "状態" }),
      bl({ en: "Setup", ja: "セットアップ" }), bl({ en: "", ja: "" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));

  // One at a time, after the table is up: a slow plane costs that row and not the block. The organization is
  // named per call rather than by assigning the console's selection — see fillOrgSetupColumn.
  for (const t of tenants) {
    const cell = host.querySelector('[data-op-setup="' + String(t.tenant_id).replace(/"/g, '\\"') + '"] td:nth-child(3)');
    if (!cell) continue;
    let summary = null;
    try { summary = await organizationSetupMerged(t.tenant_id); } catch (e) { summary = null; }
    // The table this cell belongs to may have been replaced while that read was in flight; stop rather than
    // fill a row nobody is looking at.
    if (!current()) return;
    cell.innerHTML = "";
    const badge = organizationSetupBadge(summary);
    badge.style.cursor = "pointer";
    badge.addEventListener("click", () => openOrgSetup(t, summary));
    cell.appendChild(badge);
  }
}

// Block 2 — capacity. What the licence grants against what has been given out, so "how many can I still
// promise" is a number on screen rather than a subtraction somebody does in their head.
async function renderOperatorCapacity(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  try {
    // ★ SEAT ALLOCATIONS ARE WRITE-ONLY (405 in the browser, first run). POST allocates and DELETE removes;
    // the READ is the licence, which is also the only place the pool total and per-organization USE exist.
    // Reading the write route returned "HTTP 405" into the panel — an error message where a number belongs.
    const r = await apiFetch("GET", "/admin/license", undefined, "control");
    if (!r.ok) {
      if (!current()) return;
      // A bare status code is the thing this block exists to avoid — see the note above about reading the
      // write route and printing "HTTP 405" where a number belongs. Every outcome gets a sentence.
      uiState(host, "empty", r.status === 404
        ? bl({ en: "This deployment has no licence pool.", ja: "この配備では、シートを管理していません。" })
        : r.status === 403
          ? bl({ en: "The licence pool is not readable from inside a tenant. Leave the tenant to see it.",
                 ja: "シートの総数は、テナントの中からは読めません。テナントを出ると表示されます。" })
          : bl({ en: "The licence pool could not be read.", ja: "シートの総数を読み込めませんでした。" }));
      return;
    }
    const body = r.body || {};
    const allocations = (body.tenants || []).map((t) => ({ tenant_id: (typeof orgName === "function" ? orgName(t) : (t.display_name || t.tenant_id)), seats: t.allocated || 0, used: t.used || 0, connectors: t.connectors || 0 }));
    const allocated = typeof body.allocated === "number" ? body.allocated : allocations.reduce((n, a) => n + a.seats, 0);
    const pool = typeof body.seats === "number" ? body.seats : (body.licensed ? null : 0);
    if (!current()) return;
    host.innerHTML = "";
    host.appendChild(el("div", { class: "ui-toolbar" }, [
      uiBadge(bl({ en: "Given out: ", ja: "割り当て済み：" }) + allocated, "ok"),
      pool === null ? uiBadge(bl({ en: "Pool unknown", ja: "総数不明" }), "off")
                    : (pool === 0 ? uiBadge(bl({ en: "No licence", ja: "ライセンスなし" }), "off")
                                  : uiBadge(bl({ en: "Left: ", ja: "残り：" }) + Math.max(0, pool - allocated), pool - allocated > 0 ? "ok" : "warn")),
      el("span", { class: "ui-spacer" }),
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Open Licensing & Seats", ja: "「ライセンスとシート」を開く" }), onClick: () => renderGroup("licensing") }),
    ]));
    // Without a licence, the outcome depends on whether this deployment requires one: unenforced means no limit,
    // enforced means nobody can enrol. Saying "no limit" in the second case tells the operator the opposite.
    if (!body.licensed) {
      host.appendChild(el("p", { class: "ui-view-desc", text: body.enforced
        ? bl({
          en: "No licence is in effect, so no tenant can enrol a new device.",
          ja: "有効なライセンスがないため、どのテナントも端末を新しく登録できません。" })
        : bl({
          en: "Licensing is not enforced on this deployment, so nothing limits how many devices any tenant enrols.",
          ja: "この配備ではライセンスによる制限をしていないため、どのテナントも端末を上限なく登録できます。" }) }));
    }
    if (!allocations.length) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "No tenant has an allowance yet.", ja: "シートを割り当てたテナントはまだありません。" }) }));
      return;
    }
    // USE beside allowance: "allocated 0, using 1" is the row that explains a complaint, and a table with
    // only the allowance cannot show it.
    host.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, [bl({ en: "Tenant", ja: "テナント" }), bl({ en: "Allowance", ja: "割り当て" }),
        bl({ en: "In use", ja: "使用中" })].map((x) => el("th", { text: x })))),
      el("tbody", {}, allocations.map((a) => el("tr", {}, [
        el("td", { text: a.tenant_id }),
        el("td", { text: a.seats ? String(a.seats) : bl({ en: "none", ja: "なし" }) }),
        el("td", { text: uiSeatsInUse(a.used, a.connectors) })]))),
    ]));
  } catch (e) { if (!current()) return; uiState(host, "error", String(e)); }
}

// Block 3 — what is being distributed. The releases an operator has published, which is the other thing they
// own on behalf of every organization at once.
//
// ★ TWO DEFECTS, AND EITHER ONE ALONE MADE THIS BLOCK PERMANENTLY EMPTY (2026-08-17).
//
//  1. IT READ KEYS THE ROUTE DOES NOT HAVE. GET /admin/agent-updates answers {envelopes, pending} — maps keyed
//     by "platform/arch" — and this block asked for `offerings || releases`, so it resolved to [] whatever was
//     published and printed "No agent release is published, so no endpoint can update itself." A false
//     statement, on the landing screen, about the thing the operator is responsible for. agentreleases.js has
//     read the right keys all along, which is what makes a hand-written second reader of the same route a
//     liability: nothing fails when the shape and the reader disagree.
//  2. IT ASKED THE WRONG ORGANIZATION. Publishing is per organization — the route scopes to the caller, so an
//     operator publishing inside Northwind publishes to Northwind's devices. Read with no organization named
//     it answers for the OPERATOR'S OWN tenant, where nothing is ever published and nothing ever will be.
//
// So the block asks each organization, by name, one at a time — the same shape as block 1. An organization
// that has not delegated management answers 403 (the envelope working as designed), and that is reported as
// "not delegated" rather than as an error: the operator genuinely cannot see it, and the standing delegation
// is the customer's to give.
async function renderOperatorDistribution(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  let tenants = [];
  try {
    const r = await apiFetch("GET", "/admin/tenants", undefined, "control");
    if (!current()) return;
    if (!r.ok) { uiState(host, "error", operatorHomeTenantsUnread()); return; }
    tenants = ((r.body && r.body.tenants) || []).filter((t) => !t.is_operator);
  } catch (e) { if (!current()) return; uiState(host, "error", String(e)); return; }
  if (!tenants.length) { uiState(host, "empty", bl({ en: "No tenants yet.", ja: "テナントはまだありません。" })); return; }

  const rows = tenants.map((t) => el("tr", { "data-op-dist": t.tenant_id }, [
    el("td", { title: t.tenant_id }, [el("strong", { text: typeof orgName === "function" ? orgName(t) : (t.display_name || t.tenant_id) })]),
    el("td", { class: "ui-view-desc", text: "…" }),
    el("td", { class: "ui-view-desc", text: "…" }),
  ]));
  if (!current()) return;
  host.innerHTML = "";
  const summary = el("div", { class: "ui-toolbar" }, [
    el("span", { class: "ui-view-desc", text: bl({ en: "Reading…", ja: "読み込み中…" }) }),
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Open Agent Releases", ja: "「エージェントの配布」を開く" }), onClick: () => renderGroup("agents") }),
  ]);
  host.appendChild(summary);
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Tenant", ja: "テナント" }),
      bl({ en: "Devices can update to", ja: "端末が更新できるバージョン" }),
      bl({ en: "Waiting for its file", ja: "ファイルの到着待ち" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));

  let published = 0, withSomething = 0, undelegated = 0, unreadable = 0;
  for (const t of tenants) {
    const row = host.querySelector('[data-op-dist="' + String(t.tenant_id).replace(/"/g, '\\"') + '"]');
    if (!row) continue;
    let live = null, waiting = null, note = null, envelopes = {}, pending = {};
    try {
      const r = await apiFetch("GET", "/admin/agent-updates?expected_tenant_id=" + encodeURIComponent(t.tenant_id), undefined, "control", undefined, t.tenant_id);
      if (r.ok) {
        const b = r.body;
        const catalogue = value => value && typeof value === "object" && !Array.isArray(value);
        if (!b || b.schema_version !== "admin_agent_updates.v1" || b.tenant_id !== t.tenant_id ||
            b.request_tenant_id !== t.tenant_id || !catalogue(b.envelopes) || !catalogue(b.pending)) {
          throw new Error("Invalid tenant release catalogue");
        }
        live = Object.keys(b.envelopes);
        waiting = Object.keys(b.pending);
        envelopes = b.envelopes; pending = b.pending;
      } else if (r.status === 403) {
        note = bl({ en: "not delegated", ja: "任されていない" });
        undelegated += 1;
      } else {
        note = bl({ en: "unreadable", ja: "読み込めません" });
        unreadable += 1;
      }
    } catch (e) { note = bl({ en: "unreadable", ja: "読み込めません" }); unreadable += 1; }
    if (!current()) return;
    const cells = row.querySelectorAll("td");
    cells[1].innerHTML = ""; cells[2].innerHTML = "";
    if (note !== null) {
      cells[1].appendChild(uiBadge(note, "off"));
      cells[2].textContent = "—";
      continue;
    }
    published += live.length;
    if (live.length) withSomething += 1;
    // ★ THE VERSION, FOR EACH KIND OF DEVICE. The column is headed "Devices can update to" and listed the map's
    // keys — darwin/arm64, windows/amd64 — which are neither versions nor words anyone uses for a laptop.
    cells[1].textContent = live.length ? live.map((k) => operatorHomeRelease(k, envelopes[k])).join(bl({ en: ", ", ja: "、" })) : bl({ en: "nothing", ja: "なし" });
    if (!live.length) cells[1].className = "ui-view-desc";
    cells[2].textContent = waiting.length ? waiting.map((k) => operatorHomeRelease(k, pending[k])).join(bl({ en: ", ", ja: "、" })) : "—";
  }
  if (!current()) return;
  // ★ The summary counts what it could read and says what it could not — a "0" that silently included
  // organizations the operator was refused would read as "nothing to do".
  summary.replaceChild(el("span", {}, [
    uiBadge(bl({ en: "Published: ", ja: "公開中：" }) + published, published ? "ok" : "off"),
    undelegated ? uiBadge(bl({ en: "Not delegated: ", ja: "任されていない：" }) + undelegated, "off") : el("span", {}),
    unreadable ? uiBadge(bl({ en: "Unreadable: ", ja: "読み込めず：" }) + unreadable, "warn") : el("span", {}),
  ]), summary.firstChild);
  if (!published && withSomething === 0 && undelegated === 0 && unreadable === 0) {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "No tenant has a published release, so no endpoint can update itself.",
      ja: "どのテナントにも公開中のバージョンがないため、端末は自動で更新されません。" }) }));
  }
}
