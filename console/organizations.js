"use strict";

// organizations.js — "Organizations" (tenants) on the shared ui.js pattern: list + search, edit modal, delete, and
// the deleted tenants whose records can then be erased. Creation is the wizard (organizationwizard.js).
// Backend (control plane): GET /admin/tenants -> {tenants:[…]}, POST /admin/tenants, DELETE /admin/tenants/{id},
// GET /admin/tenants/deleted -> {deleted:[…]}, POST /admin/tenants/{id}/purge,
// GET /admin/fleet/tenant-erasure/{id}. (Operator only.)
//
// ★ DELETING AND ERASING ARE TWO ACTS, WITH TWO BUTTONS (found on a walk of the 0.5.1 release). One confirmation
// used to delete the tenant and then erase its records on this node, and said afterwards "erasure confirmed on this
// node — other nodes must be checked separately". Deletion is routine; erasure is the irreversible act that follows
// the end of a contract, with its own decision and its own record. So deleting leaves the tenant in the list of
// deleted tenants, and erasing is asked for there, by typing the tenant's name. And an erasure is not called done
// until every node that holds the tenant's records says it holds nothing (GET /admin/fleet/tenant-erasure).

let _orgSearch = "";
// Erasures this screen started and could not confirm on this node, kept so the operator can retry them.
const _orgErasures = new Map();
// Deletions in flight, so a second click cannot send a second DELETE.
const _orgDeleting = new Set();
let _orgErasureOwner = "";
function orgErasureOwner() { return idpSession ? String(idpSession.tenant_id) + ":" + String(idpSession.principal_id) : ""; }
function orgErasureCurrent(host, owner) { return host.isConnected !== false && answeringForTheDeployment() && owner === orgErasureOwner(); }

// orgName is the name a person reads for a tenant: never the internal id, which stays on hover. A deleted tenant
// whose erasure has been ordered has no name any more: the server erases it with the order, so that the customer's
// name does not outlive its records.
function orgName(t2) {
  const id = String((t2 && t2.tenant_id) || "");
  const named = String((t2 && t2.display_name) || "").trim();
  if (named && named !== id) return named;
  if (t2 && t2.erasure_ordered) return bl({ en: "(name erased)", ja: "（名前は消去済み）" });
  return bl({ en: "Unnamed tenant", ja: "名前のないテナント" });
}

function renderOrgErasureNotices(host) {
  const box = host.__orgErasureNotices;
  if (!box) return;
  if (_orgErasureOwner !== orgErasureOwner()) { _orgErasures.clear(); _orgErasureOwner = orgErasureOwner(); }
  box.innerHTML = "";
  if (!answeringForTheDeployment()) return;
  for (const [id, state] of _orgErasures) {
    const notice = el("div", {class: "ui-state", role: "alert", "data-tenant-erasure": id, title: id}, [
      el("strong", {text: state.name || id}), el("p", {text: (state.message && bl(state.message)) || (state.busy
        ? bl({en: "Erasing its records…", ja: "記録を消去しています…"})
        : bl({en: "The erasure is not confirmed. Retry to check and complete it.", ja: "消去できたかどうか、まだ確かめられていません。もう一度消去して、結果を確かめてください。"}))}),
    ]);
    if (!state.busy) notice.appendChild(el("button", {class: "ui-btn ui-btn-sm", text: bl({en: "Retry erasure", ja: "もう一度消去"}),
      onClick: () => eraseOrgRecords(id, host, state)}));
    box.appendChild(notice);
  }
}
function orgErasureAcknowledged(body, id) {
  return body && body.tenant_id === id && typeof body.complete === "boolean" &&
    body.remaining && body.remaining.tenant_id === id && Number.isSafeInteger(body.remaining.total) && body.remaining.total >= 0 &&
    Array.isArray(body.failures) && body.failures.every(x => typeof x === "string");
}
async function eraseOrgRecords(id, host, state) {
  if (state.busy || !orgErasureCurrent(host, state.owner)) return;
  state.busy = true; state.message = ""; renderOrgErasureNotices(host);
  try {
    // The erasure names the lifetime that was deleted: an organization made again under the id since is not erased.
    const purge = await apiFetch("POST", "/admin/tenants/" + encodeURIComponent(id) + "/purge",
      {confirm_tenant_id: id, incarnation: state.incarnation || undefined}, "control");
    if (!orgErasureCurrent(host, state.owner)) return;
    if (purge.status === 409 && purge.body && /legal hold/i.test(String(purge.body.error || ""))) {
      state.message = {en: "This tenant is under a legal hold, so its records cannot be erased. Release the legal hold first.",
        ja: "このテナントはリーガルホールド中のため、記録を消去できません。先にリーガルホールドを解除してください。"};
      throw new Error("legal hold");
    }
    if (!purge.ok || !orgErasureAcknowledged(purge.body, id)) throw new Error("unconfirmed erasure response");
    if (!purge.body.complete || purge.body.remaining.total !== 0 || purge.body.failures.length) {
      const cleanup = purge.body.artifact_cleanup;
      if (cleanup && cleanup.manifests === "absence_confirmed" &&
          (cleanup.local === "unconfirmed" || cleanup.shared === "unconfirmed")) {
        state.message = {en: "Release manifests were removed, but installer file cleanup is not confirmed. Repair the artifact storage, then retry erasure. Other erasure failures may also remain.",
          ja: "リリースの一覧は消去しましたが、インストーラーのファイルを消去できたかどうか確かめられません。配布ファイルの保存先を直してから、もう一度消去してください。ほかにも消去できていない記録が残っている可能性があります。"};
      }
      throw new Error("incomplete erasure");
    }
    _orgErasures.delete(id);
    uiToast(state.retry
      ? bl({en: "The erasure ran again. Each server's progress is shown under Deleted tenants.",
          ja: "消去をもう一度行いました。サーバーごとの進み具合は「削除したテナント」に表示されます。"})
      : bl({en: "Erasure started for “" + (state.name || id) + "”. Each server's progress is shown under Deleted tenants.",
          ja: "「" + (state.name || id) + "」の記録の消去を始めました。サーバーごとの進み具合は「削除したテナント」に表示されます。"}), "ok");
  } catch (_) {
    state.message = state.message || {en: "The erasure is not confirmed. Repair the reported storage failure, then retry erasure.",
      ja: "消去できたかどうか確かめられませんでした。保存先の障害を直してから、もう一度消去してください。"};
  } finally {
    state.busy = false;
    if (orgErasureCurrent(host, state.owner)) { renderOrgErasureNotices(host); renderDeletedOrgs(host); }
  }
}

function renderOrganizationsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Tenants", ja: "テナント" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "Your tenants: how far each one's setup has got, and whether they have delegated their management to you.", ja: "テナントごとに、セットアップがどこまで進んだかと、運用を任されているかを表示します。" }) }),
    ]),
    // The wizard, not the form. A one-page form produces a registry row and says nothing about what that
    // leaves undone. openOrgForm stays for EDITING an organization that already exists.
    el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add tenant", ja: "+ テナントを追加" }), onClick: () => openOrganizationWizard(content) }),
  ]));
  const search = el("input", { class: "ui-input ui-search", type: "search", placeholder: bl({ en: "Search tenants…", ja: "テナントを検索…" }) });
  search.value = _orgSearch;
  const host = el("div", {});
  search.addEventListener("input", () => { _orgSearch = search.value; renderOrgList(host); });
  content.appendChild(el("div", { class: "ui-toolbar" }, [search, el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => { renderOrgList(host); renderDeletedOrgs(host); } })]));
  host.__orgErasureNotices = el("div", {});
  host.__deletedOrgs = el("div", {});
  content.appendChild(host.__orgErasureNotices);
  content.appendChild(host);
  content.appendChild(host.__deletedOrgs);
  renderOrgErasureNotices(host);
  renderOrgList(host);
  renderDeletedOrgs(host);
}

function orgStatusKind(s) { return s === "active" ? "ok" : s === "suspended" ? "warn" : "off"; }
// One table for the list and the editor: the list showed the code ("active") while the editor's choices were in
// the reader's language (2026-11-07, three-region acceptance rerun). An unknown state is shown as it came.
const ORG_STATUS_LABELS = {
  active: { en: "Active", ja: "有効" },
  suspended: { en: "Suspended", ja: "停止中" },
  archived: { en: "Archived", ja: "アーカイブ済み" },
};
function orgStatusLabel(s) { const k = s || "active"; return ORG_STATUS_LABELS[k] ? bl(ORG_STATUS_LABELS[k]) : k; }

async function renderOrgList(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  const seatsP = orgSeatsByTenant();
  let tenants;
  try {
    const r = await apiFetch("GET", "/admin/tenants");
    if (!r.ok) { if (!current()) return; uiState(host, "error", r.status === 403 ? bl({ en: "You don't have permission to manage tenants.", ja: "テナントの一覧を見る権限がありません。" }) : bl({ en: "Could not read the tenants.", ja: "テナントの一覧を読み込めませんでした。" }), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderOrgList(host) }); return; }
    // The operator tenant (is_operator) is the SSE operator's own tenant, not a customer — exclude it from the
    // customer list and counts entirely (multi-tenant Admin Console Q5).
    tenants = ((r.body && r.body.tenants) || []).filter((t2) => !t2.is_operator);
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => renderOrgList(host) }); return; }
  const q = _orgSearch.trim().toLowerCase();
  const filtered = tenants.filter((t2) => !q || (t2.display_name || "").toLowerCase().includes(q) || (t2.tenant_id || "").toLowerCase().includes(q));
  if (!tenants.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No tenants yet.", ja: "テナントはまだありません。" })); return; }
  if (!filtered.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No matches.", ja: "一致するテナントはありません。" })); return; }
  const rows = filtered.map((t2) => el("tr", {}, [
    // ★ THE NAME, NOT THE ID (0.5.1 walk). Each row carried tenant_3zst… under the name, on the screen whose
    // creation form says the identifier is never shown to anyone outside. It stays on hover.
    el("td", { title: t2.tenant_id }, [el("strong", { text: orgName(t2) })]),
    el("td", {}, uiBadge(orgStatusLabel(t2.status), orgStatusKind(t2.status))),
    el("td", { text: t2.plan || "—" }),
    el("td", { text: t2.home_region || "—" }),
    el("td", { class: "ui-view-desc" }, [el("span", {text: (t2.allowed_regions || []).join(", ") || "—"}), t2.shared_fleet_warning ? el("div", {role: "status", text: sharedFleetTenantWarning(t2)}) : null].filter(Boolean)),
    // Filled in once Licensing & Seats answers, so the list does not wait on it (fillOrgSeatColumns).
    el("td", { "data-devices-for": t2.tenant_id }, el("span", { class: "ui-view-desc", text: "…" })),
    el("td", { "data-seats-for": t2.tenant_id }, el("span", { class: "ui-view-desc", text: "…" })),
    // ★ THE COLUMN THAT ANSWERS "DOES IT ACTUALLY WORK". Filled in per row after the table is drawn, because it
    // asks both planes and the list must not wait on that.
    el("td", { "data-setup-for": t2.tenant_id }, el("span", { class: "ui-view-desc", text: "…" })),
    el("td", { class: "ui-row-actions" }, [
      // The same words as the Overview's button for the same act. Not offered for a tenant that has not let the
      // operator run it: every read inside it is refused, and the Setup column says why (0.5.2, decision C4).
      orgDelegated(t2) ? el("button", { class: "ui-btn ui-btn-sm ui-btn-primary", text: bl({ en: "Enter tenant", ja: "テナントに入る" }), title: bl({ en: "Work inside this tenant", ja: "このテナントに入って操作します" }), onClick: () => enterTenant(t2.tenant_id) }) : null,
      orgDelegated(t2) ? document.createTextNode(" ") : null,
      el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openOrgForm(document.getElementById("content"), t2) }),
      document.createTextNode(" "),
      el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => removeOrg(t2, host) }),
    ]),
  ]));
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Tenant", ja: "テナント" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Plan", ja: "プラン" }), bl({ en: "Home region", ja: "既定のリージョン" }), bl({ en: "Allowed regions", ja: "利用できるリージョン" }), bl({ en: "Devices", ja: "端末" }), bl({ en: "Seats (in use / given)", ja: "シート（使用中／割り当て）" }), bl({ en: "Setup", ja: "セットアップ" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Showing " + filtered.length + " of " + tenants.length, ja: tenants.length + "件中" + filtered.length + "件を表示" }) }));
  fillOrgSeatColumns(host, filtered, seatsP).catch(() => {});
  fillOrgSetupColumn(host, filtered);
}

// orgDelegated: whether the tenant lets the operator run it (its standing delegation, operator_managed on the
// tenant list). Only then is there anything to see or change inside it.
function orgDelegated(t) { return !!(t && t.operator_managed === true); }

// orgRefusal says why a tenant save or deletion was not done, in the reader's language. Every caller is a change:
// an answer that is not a refusal may have been applied, and says only that.
function orgRefusal(r) {
  if (orgOutcomeUnknown(r)) return orgUnknownOutcome();
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  return orgRefusalReason(r) || (typeof adminRefusalText === "function" ? adminRefusalText(r)
    : bl({ en: said || "The server refused this request.", ja: "サーバーが受け付けませんでした。" }));
}

// orgFailedChange is what a tenant change the server did not make says after the act that was not done (failed:
// {en, ja}, e.g. "削除できませんでした。"): the act and its reason, or the act alone when the screen has no words for
// the reason. An unknown outcome says only that, never that the act failed.
function orgFailedChange(failed, r) {
  if (orgOutcomeUnknown(r)) return orgUnknownOutcome();
  const reason = orgRefusalReason(r);
  if (reason) return bl(failed) + reason;
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  return bl({ en: failed.en + String(b.error || b.message || "").trim(), ja: failed.ja });
}

// orgOutcomeUnknown: a server error, a timeout, no answer, or a save the server could not confirm.
function orgOutcomeUnknown(r) {
  const status = r && r.status;
  const said = String((r && r.body && typeof r.body === "object" && (r.body.error || r.body.message)) || "");
  return !status || status >= 500 || status === 408 || /could not be confirmed in storage/.test(said);
}
function orgUnknownOutcome() {
  return bl({ en: "The change could not be confirmed. Reload and check before trying again.",
              ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" });
}

// orgRefusalReason is the reason the screen gives for a refused tenant change, or null.
function orgRefusalReason(r) {
  const b = r && r.body && typeof r.body === "object" ? r.body : {};
  const said = String(b.error || b.message || "");
  if (/display_name is invalid/.test(said)) return bl({ en: "The display name contains characters that cannot be used.", ja: "表示名に使えない文字が含まれています。" });
  if (/^plan is invalid/.test(said)) return bl({ en: "The plan contains characters that cannot be used.", ja: "プランに使えない文字が含まれています。" });
  if (/not a known IANA zone/.test(said)) return bl({ en: "This time zone is not known.", ja: "このタイムゾーンは使えません。" });
  if (/allowed_regions entry .* is invalid|^home_region is invalid/.test(said)) return bl({ en: "A region name cannot be used.", ja: "使えないリージョンの名前が含まれています。" });
  if (/legal hold/i.test(said)) {
    return bl({ en: "This tenant is under a legal hold, so it cannot be deleted. Enter the tenant and release the legal hold in Logs & Audit first.",
                ja: "このテナントはリーガルホールド中です。先にテナントに入り、「ログと監査」でリーガルホールドを解除してください。" });
  }
  if (/erasure is in progress or requires recovery/.test(said)) {
    return bl({ en: "This tenant's records are being erased, so it cannot be deleted now.", ja: "このテナントの記録を消去している途中です。" });
  }
  if (r && r.status === 412) {
    return bl({ en: "This tenant was made again after the list was read. Reload, and delete it again if you still mean to.",
                ja: "一覧を読み込んだあとに、このテナントが作り直されました。再読み込みして、それでも削除する場合は、もう一度削除してください。" });
  }
  return typeof adminRefusal === "function" ? adminRefusal(r) : null;
}

// openOrgForm edits a tenant the registry already holds. The time zone and the regions are chosen, not typed:
// the regions this deployment's servers report, and the zones the creation wizard offers. A region typed by hand
// was stored unchecked, and a tenant pinned to a region that does not exist is served nowhere. A value saved
// before (a region no server reports today, a zone set by hand) stays on the list so saving does not drop it.
async function openOrgForm(content, existing) {
  existing = existing || null;
  if (!existing) return;
  const reported = typeof deploymentRegions === "function" ? await deploymentRegions() : [];
  const known = [...new Set([...reported, ...(existing.allowed_regions || []), existing.home_region || ""].map((x) => String(x || "").trim()).filter(Boolean))].sort();
  // A tenant never given a name carries its identifier as its name; the field shows it empty rather than showing
  // the identifier, and leaving it empty keeps it as it was.
  const named = !!existing.display_name && existing.display_name !== existing.tenant_id;
  const nameF = uiField({ name: "name", label: bl({ en: "Display name", ja: "表示名" }), required: named, value: named ? existing.display_name : "", placeholder: "Acme Corp" });
  const zones = (typeof _TZ_COMMON !== "undefined" && Array.isArray(_TZ_COMMON)) ? _TZ_COMMON.slice() : ["UTC"];
  const zone = String(existing.timezone || "").trim() || "UTC";
  if (!zones.includes(zone)) zones.unshift(zone);
  const zoneLabel = (z) => (typeof tenantZoneLabel === "function" ? tenantZoneLabel(z) : z);
  const zoneF = uiField({ name: "zone", label: bl({ en: "Time zone", ja: "タイムゾーン" }), type: "select", value: zone,
    options: zones.map((z) => ({ value: z, label: zoneLabel(z) })) });
  const statusF = uiField({ name: "status", label: bl({ en: "Status", ja: "状態" }), type: "select", value: existing.status || "active",
    options: Object.keys(ORG_STATUS_LABELS).map((value) => ({ value, label: orgStatusLabel(value) })) });
  const planF = uiField({ name: "plan", label: bl({ en: "Plan (optional)", ja: "プラン（任意）" }), value: existing.plan || "", placeholder: "enterprise" });
  const homeF = uiField({ name: "home", label: bl({ en: "Home region", ja: "既定のリージョン" }), type: "select", value: existing.home_region || "",
    options: [{ value: "", label: bl({ en: "— not pinned —", ja: "指定しない" }) }].concat(known.map((r) => ({ value: r, label: r }))) });
  const allowed = new Set(existing.allowed_regions || []);
  const regionBoxes = known.map((r) => {
    const cb = el("input", { type: "checkbox", value: r });
    cb.checked = allowed.has(r);
    return { region: r, box: cb, el: el("label", { class: "ui-check", style: "margin-right:12px" }, [cb, document.createTextNode(" " + r)]) };
  });
  const regionsEl = el("div", { class: "ui-field" }, [
    el("div", { class: "ui-field-label", text: bl({ en: "Allowed regions", ja: "利用できるリージョン" }) }),
    regionBoxes.length ? el("div", {}, regionBoxes.map((b) => b.el))
                       : el("div", { class: "ui-view-desc", text: bl({ en: "No region is reporting.", ja: "報告しているリージョンがありません。" }) }),
    el("div", { class: "ui-field-hint", text: bl({ en: "None ticked: any region.", ja: "1つも選ばないと、どのリージョンでも使えます。" }) }),
  ]);
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save changes", ja: "保存" }) });
  const m = uiModal({ title: bl({ en: "Edit tenant", ja: "テナントを編集" }),
    body: [nameF.el, zoneF.el, statusF.el, planF.el, homeF.el, regionsEl, existing.shared_fleet_warning ? el("p", {role: "status", text: sharedFleetTenantWarning(existing)}) : null].filter(Boolean),
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (!nameF.validate()) return;
    submit.disabled = true;
    const regions = regionBoxes.filter((b) => b.box.checked).map((b) => b.region);
    try {
      const r = await saveTenantWithFleetConfirmation("/admin/tenants", { tenant_id: existing.tenant_id, display_name: String(nameF.get() || "").trim() || existing.display_name, timezone: zoneF.get(), status: statusF.get(), plan: planF.get(), home_region: homeF.get(), allowed_regions: regions });
      if (r.cancelled) {submit.disabled = false; return;}
      if (!r.ok) { submit.disabled = false; const msg = orgRefusal(r); nameF.setError(msg); uiToast(msg, "err"); return; }
      m.close(); uiToast(bl({ en: "Tenant saved.", ja: "テナントを保存しました。" }), "ok");
      renderOrganizationsView(content);
    } catch (e) { submit.disabled = false; uiToast(String(e), "err"); }
  });
  nameF.focus();
}

// orgEditById opens the edit form for a tenant named by id, from the registry, so a caller holding only the id
// (the setup checklist opened from the creation wizard) still edits the whole record rather than blanking it.
async function orgEditById(tenantId) {
  let rec = null;
  try {
    const r = await apiFetch("GET", "/admin/tenants");
    rec = (r.ok && r.body && Array.isArray(r.body.tenants)) ? r.body.tenants.find((t2) => t2.tenant_id === tenantId) || null : null;
  } catch (e) { rec = null; }
  if (!rec) { uiToast(bl({ en: "The tenant could not be read.", ja: "テナントを読み込めませんでした。" }), "err"); return; }
  await openOrgForm(document.getElementById("content"), rec);
}

// removeOrg deletes a tenant, and only that. Its records stay until they are erased from the deleted tenants.
async function removeOrg(t2, host) {
  if (_orgDeleting.has(t2.tenant_id) || !answeringForTheDeployment()) return;
  const owner = orgErasureOwner();
  const name = orgName(t2);
  const ok = await uiConfirm({ title: bl({ en: "Delete this tenant?", ja: "このテナントを削除しますか？" }),
    body: bl({ en: "Deletes “" + name + "” together with its administrators' accounts. This cannot be undone. Its records — logs, audit and the like — remain; you can erase them afterwards from Deleted tenants.",
               ja: "「" + name + "」と、その管理者のアカウントを削除します。元には戻せません。ログや監査の記録などは残り、あとで「削除したテナント」から消去できます。" }),
    confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
  if (!ok || !orgErasureCurrent(host, owner) || _orgDeleting.has(t2.tenant_id)) return;
  _orgDeleting.add(t2.tenant_id);
  try {
    // The deletion names the lifetime of the organization this screen read: one made again since is not deleted.
    const r = await apiFetch("DELETE", "/admin/tenants/" + encodeURIComponent(t2.tenant_id) +
      "?incarnation=" + encodeURIComponent(t2.incarnation || ""), undefined, "control");
    if (!orgErasureCurrent(host, owner)) return;
    // ★ A REFUSAL IS NOT AN UNKNOWN OUTCOME. A 4xx carrying a reason (a legal hold, an erasure under way, a
    // tenant made again since the list was read) means nothing was deleted, and the reader needs the reason, not
    // "could not be confirmed". Only an answer that does not say is reported as unconfirmed.
    if (!r.ok && r.status >= 400 && r.status < 500 && r.body && typeof r.body === "object" && r.body.error) {
      uiToast(orgFailedChange({ en: "Not deleted. ", ja: "削除できませんでした。" }, r), "err");
      return;
    }
    if (!r.ok || r.body?.deleted !== true || r.body?.tenant_id !== t2.tenant_id) throw new Error("unconfirmed deletion");
    uiToast(bl({ en: "Deleted “" + name + "”. Its records remain until you erase them from Deleted tenants.",
                 ja: "「" + name + "」を削除しました。記録は、「削除したテナント」から消去するまで残ります。" }), "ok");
  } catch (_) {
    if (orgErasureCurrent(host, owner)) uiToast(bl({en: "Tenant deletion could not be confirmed. Reload and check its state before trying again.", ja: "削除できたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。"}), "err");
  } finally {
    _orgDeleting.delete(t2.tenant_id);
    if (orgErasureCurrent(host, owner)) { renderOrgList(host); renderDeletedOrgs(host); }
  }
}

// renderDeletedOrgs lists the deleted tenants, whether their records are still held, and the erasure of each.
async function renderDeletedOrgs(host) {
  const box = host && host.__deletedOrgs;
  if (!box) return;
  const current = freshRender(box);
  let deleted;
  try {
    const r = await apiFetch("GET", "/admin/tenants/deleted", undefined, "control");
    if (!current()) return;
    // A control plane from before this list answers 404: there is nothing to show, and nothing to say about it.
    if (r.status === 404) { box.innerHTML = ""; return; }
    if (!r.ok || !r.body || !Array.isArray(r.body.deleted)) throw new Error("unreadable");
    deleted = r.body.deleted;
  } catch (e) {
    if (!current()) return;
    box.innerHTML = "";
    box.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Deleted tenants could not be read.", ja: "削除したテナントを読み込めませんでした。" }) }));
    return;
  }
  box.innerHTML = "";
  if (!deleted.length) return;
  const rows = deleted.map((d) => {
    const progress = el("td", {}, el("span", { class: "ui-view-desc", text: "…" }));
    const action = el("td", { class: "ui-row-actions" });
    const row = el("tr", {}, [
      el("td", { title: d.tenant_id }, [el("strong", { text: orgName(d) })]),
      el("td", { class: "ui-view-desc", text: d.deleted_at ? window.dsseFormatTime(d.deleted_at) : "—" }),
      progress,
      action,
    ]);
    fillErasureProgress(progress, action, d, host);
    return row;
  });
  box.appendChild(el("h3", { class: "ui-panel-title", style: "margin-top:24px", text: bl({ en: "Deleted tenants", ja: "削除したテナント" }) }));
  box.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, [bl({ en: "Tenant", ja: "テナント" }), bl({ en: "Deleted", ja: "削除した日時" }), bl({ en: "Records", ja: "記録" }), bl({ en: "Actions", ja: "操作" })].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows),
  ]));
}

// fillErasureProgress says, for one deleted tenant, whether its records are still held and — once an erasure was
// ordered — how many servers have confirmed holding nothing. "Erased" needs every server that answered to say so.
async function fillErasureProgress(cell, action, d, host) {
  const erase = (label, primary) => el("button", { class: "ui-btn ui-btn-sm " + (primary ? "ui-btn-danger" : ""), text: label, onClick: () => eraseDeletedOrg(d, host) });
  const show = (badge, detail) => { cell.innerHTML = ""; cell.appendChild(badge); if (detail) cell.appendChild(el("div", { class: "ui-view-desc", text: detail })); };
  if (!d.erasure_ordered) {
    show(uiBadge(bl({ en: "Still held", ja: "未消去" }), "warn"));
    action.appendChild(erase(bl({ en: "Erase records…", ja: "記録を消去…" }), true));
    return;
  }
  try {
    const r = await apiFetch("GET", "/admin/fleet/tenant-erasure/" + encodeURIComponent(d.tenant_id), undefined, "control");
    if (!r.ok || !r.body || !Array.isArray(r.body.nodes)) throw new Error("unreadable");
    const nodes = r.body.nodes;
    const clean = nodes.filter((n) => n.clean === true && n.remaining === 0).length;
    const quiet = nodes.filter((n) => n.stale === true).length;
    if (r.body.complete === true && nodes.length) {
      show(uiBadge(bl({ en: "Erased", ja: "消去済み" }), "ok"), bl({ en: "Confirmed on all " + nodes.length + " server(s)", ja: nodes.length + "台すべてのサーバーで確認しました" }));
      return;
    }
    show(uiBadge(bl({ en: "Erasing", ja: "消去中" }), "warn"), !nodes.length
      ? bl({ en: "Waiting for the servers to report", ja: "サーバーからの報告を待っています" })
      : bl({ en: "Confirmed on " + clean + " of " + nodes.length + " server(s)" + (quiet ? "; " + quiet + " not answering" : ""),
             ja: nodes.length + "台中" + clean + "台で消去を確認しました" + (quiet ? "。" + quiet + "台から応答がありません" : "") }));
    action.appendChild(erase(bl({ en: "Erase again", ja: "もう一度消去" }), false));
  } catch (e) {
    show(uiBadge(bl({ en: "Unknown", ja: "不明" }), "off"), bl({ en: "The servers' reports could not be read.", ja: "サーバーからの報告を読み込めませんでした。" }));
  }
}

// eraseDeletedOrg asks for the erasure of one deleted tenant's records, by typing its name, and starts it. Once the
// erasure has been ordered, the decision has been taken and recorded; running it again on this server is a retry,
// asked with a plain confirmation (and the name is gone by then).
async function eraseDeletedOrg(d, host) {
  const id = d.tenant_id;
  if ((_orgErasures.get(id) || {}).busy || !answeringForTheDeployment()) return;
  const owner = orgErasureOwner();
  const ok = d.erasure_ordered
    ? await uiConfirm({ title: bl({ en: "Run the erasure again?", ja: "もう一度消去しますか？" }),
        body: bl({ en: "Runs the erasure that was already ordered again, and checks its result.", ja: "すでに始めた消去をもう一度行い、結果を確かめます。" }),
        confirmLabel: bl({ en: "Erase again", ja: "もう一度消去" }), danger: true })
    : await confirmOrgErasure(d);
  if (!ok || !orgErasureCurrent(host, owner)) return;
  if ((_orgErasures.get(id) || {}).busy) return;
  const state = {owner, busy: false, message: "", incarnation: d.incarnation || "", name: orgName(d), retry: !!d.erasure_ordered};
  _orgErasures.set(id, state); _orgErasureOwner = owner;
  await eraseOrgRecords(id, host, state);
}

// confirmOrgErasure asks for the tenant's name to be typed: there is no undo behind an erasure, and a click is one
// row away from the wrong customer.
function confirmOrgErasure(d) {
  const name = orgName(d);
  const typed = (d.display_name && d.display_name !== d.tenant_id) ? d.display_name : d.tenant_id;
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (settled) return; settled = true; m.close(); resolve(v); };
    // What to type is in the label, not only in the placeholder, which goes as soon as typing starts. A tenant with no
    // name has only its identifier, and that is what is asked for, by name.
    const named = typed !== d.tenant_id;
    const field = uiField({ name: "confirm", placeholder: typed, label: named
      ? bl({ en: "To confirm, type “" + typed + "”", ja: "確認のため「" + typed + "」と入力してください" })
      : bl({ en: "To confirm, type this identifier: " + typed, ja: "確認のため、次の識別子を入力してください：" + typed }) });
    const go = el("button", { class: "ui-btn ui-btn-danger", text: bl({ en: "Erase records", ja: "記録を消去" }), onClick: () => done(true) });
    go.disabled = true;
    const input = field.el.querySelector("input");
    if (input) input.addEventListener("input", () => { go.disabled = input.value.trim() !== typed; });
    const m = uiModal({
      title: bl({ en: "Erase the records of “" + name + "”?", ja: "「" + name + "」の記録を消去しますか？" }),
      body: [el("p", { text: bl({
        en: "Erases this tenant's logs, audit trail, device ledger and every other record it left, on every server. This cannot be undone. Logs already moved to the external archive are not erased by this. That the erasure was done, by whom and when, is kept in your own records.",
        ja: "このテナントのログ、監査の記録、端末の台帳など、残っている記録をすべてのサーバーから消去します。元には戻せません。外部アーカイブに退避済みのログは、この操作では消去されません。誰がいつ消去したかは、オペレーター側の記録に残ります。" }) }), field.el],
      footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => done(false) }), go],
      onClose: () => { if (!settled) { settled = true; resolve(false); } },
    });
    field.focus();
  });
}

// orgSeatsByTenant reads each tenant's seats from Licensing & Seats (GET /admin/license; its per-tenant rows are the
// operator's): the seats given to it, the seats in use, and how many of those are connectors. null when it cannot be
// read, and then the two columns say "—" rather than 0.
async function orgSeatsByTenant() {
  try {
    const r = await apiFetch("GET", "/admin/license");
    if (!r || !r.ok || !r.body || !Array.isArray(r.body.tenants)) return null;
    const out = Object.create(null);
    for (const t of r.body.tenants) if (t && typeof t.tenant_id === "string") out[t.tenant_id] = t;
    return out;
  } catch (_) { return null; }
}

// fillOrgSeatColumns: the devices a tenant has in use (its seats in use, less its connectors, which hold a seat and
// are not devices), and its seats as "in use / given". A tenant Licensing & Seats does not list has neither.
async function fillOrgSeatColumns(host, tenants, seatsP) {
  const seats = await seatsP;
  for (const t2 of tenants) {
    const id = String(t2.tenant_id).replace(/"/g, '\\"');
    const devices = host.querySelector('[data-devices-for="' + id + '"]');
    const given = host.querySelector('[data-seats-for="' + id + '"]');
    if (!devices || !given) continue;
    devices.innerHTML = ""; given.innerHTML = "";
    if (!seats) { devices.appendChild(el("span", { text: "—" })); given.appendChild(el("span", { text: "—" })); continue; }
    const s = seats[t2.tenant_id] || {};
    const used = Math.max(Number(s.used) || 0, 0), connectors = Math.min(Math.max(Number(s.connectors) || 0, 0), used);
    const allocated = Math.max(Number(s.allocated) || 0, 0);
    devices.appendChild(el("span", { text: String(used - connectors) }));
    given.appendChild(el("span", { text: used + " / " + (allocated > 0 ? String(allocated) : bl({ en: "none", ja: "なし" })) }));
    // More in use than given is what an operator is called about; Licensing & Seats says why.
    if (allocated > 0 && used > allocated) {
      const over = uiBadge(bl({ en: "over", ja: "超過" }), "warn");
      over.style.marginLeft = "6px";
      given.appendChild(over);
    }
  }
}

// fillOrgSetupColumn asks each organization's setup state after the table is on screen.
//
// ★ ONE ORGANIZATION AT A TIME, AND THE ANSWER IS NEVER GUESSED. Each cell asks both planes for that
// organization (X-Operate-Tenant selects it), so a slow or missing plane costs that row and not the list. A
// cell that cannot be answered says so rather than defaulting to a tick.
async function fillOrgSetupColumn(host, tenants) {
  for (const t2 of tenants) {
    const cell = host.querySelector('[data-setup-for="' + String(t2.tenant_id).replace(/"/g, '\\"') + '"]');
    if (!cell) continue;
    let summary = null;
    // ★ NO LONGER BY ASSIGNING THE SELECTION — see the note on openOrgSetup.
    try { summary = await organizationSetupMerged(t2.tenant_id); } catch (e) { summary = null; }
    cell.innerHTML = "";
    const badge = organizationSetupBadge(summary);
    badge.style.cursor = "pointer";
    badge.title = bl({ en: "Open this tenant's setup", ja: "このテナントのセットアップを開きます" });
    badge.addEventListener("click", () => openOrgSetup(t2, summary));
    cell.appendChild(badge);
    // ★ AND WHY THERE IS NO "ENTER TENANT" (2026-08-17; 0.5.2, decision C4). Without the customer's delegation
    // every admin read inside that organization is refused, so the button is not offered and this says why.
    if (!orgDelegated(t2)) {
      cell.appendChild(document.createTextNode(" "));
      cell.appendChild(uiBadge(bl({ en: "not delegated", ja: "任されていない" }), "off"));
    }
  }
}

// orgOpenHere opens, without entering the tenant, a screen of the operator's own where a checklist item is set:
// "edit" the tenant's record on Tenants, or another screen of the operator's navigation by its id.
function orgOpenHere(where, tenantId) {
  if (where === "edit") { renderGroup("tenants"); orgEditById(tenantId); return; }
  renderGroup(where);
}

// openOrgSetup shows the checklist for one organization, with every row settable.
//
// ★ IT DOES NOT BORROW THE SELECTION (2026-08-16). Every read here names its organization on the call, and every
// action that needs a context ENTERS the organization for real, with a banner. The modal title says whose
// checklist this is.
function openOrgSetup(t2, summary) {
  const body = el("div", {});
  const note = el("div", {});
  const m = uiModal({
    title: bl({ en: orgName(t2) + " — setup", ja: orgName(t2) + "のセットアップ" }),
    body: [note, body],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })],
  });
  // ★ SOME ITEMS ARE SET OUT HERE, NOT INSIDE THE TENANT. The record, its name, clock and regions are edited on
  // Tenants, and seats on Licensing & Seats; neither screen exists inside a tenant, so entering it to set them
  // landed on some other screen. Those buttons open the place here instead.
  // ★★ THE LIST OFFERED ACTIONS THAT BOUNCE (2026-08-17; 0.5.2, decision C4). A tenant that has not let the operator
  // run it refuses every screen inside it, so the checklist offers none of them (the same operator_managed that
  // decides "Enter tenant"), and that is said first.
  const delegated = orgDelegated(t2);
  renderOrganizationSetup(body, t2.tenant_id, () => {}, { delegated, openHere: (where) => { m.close(); orgOpenHere(where, t2.tenant_id); } });
  if (!delegated) {
    note.appendChild(el("div", { class: "ui-callout ui-callout-warn" }, [
      el("strong", { text: bl({ en: "This tenant runs itself.", ja: "テナント自身で運用しています。" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Its own administrators set it up. While it has none, you can invite the first.",
        ja: "セットアップは、このテナントの管理者が行います。管理者がまだいないときは、最初の管理者を招待できます。" }) }),
    ]));
  }
}
