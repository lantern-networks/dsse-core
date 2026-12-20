"use strict";

// dlppolicies.js — "DLP Policies" (Web & Traffic): the reusable named DLP Policy objects (S5,
// docs/dlp_policy_ux_integration.md). A DLP Policy bundles WHAT to detect (identifiers from the Sensitive-Data
// library) + the ACTION (+ device-risk conditions, S4). An Internet Access rule SELECTS a policy by name instead
// of repeating inline config. Backend: GET/POST/DELETE /admin/dlp-policies.
//
// ★ NO ACCOUNT SCOPE (2026-12-20). The editor offered "Any account", "Corporate or unverified" and "Personal /
// outside or unverified", with the tenant's company domains beside them, and the risk condition offered "Only to"
// personal accounts. The DSSE Edge does not verify which account receives an upload, so every choice acted as
// "any account". The choices are gone; a policy saved here is saved for any account, and a policy saved
// earlier with a scope keeps working as it always has, for any account.

function dlpActionLabel(a) {
  return { observe: bl({ en: "Observe", ja: "観測" }), warn: bl({ en: "Record a warning", ja: "警告を記録" }), block: bl({ en: "Block", ja: "ブロック" }), authenticate: bl({ en: "Stop upload (HTTP 401)", ja: "送信を止める（HTTP 401）" }) }[a] || a || "—";
}

// Every dependency is required for a safe edit: an unavailable detector library
// must not turn an existing selection into an empty one on the next save.
// The failures name what could not be read, in the reader's words (they used to read "classifiers: HTTP 503").
function dlpEditorList(response, key, validItem) {
  const what = { policies: { en: "DLP policies", ja: "DLP ポリシー" }, classifiers: { en: "custom identifiers", ja: "カスタム識別子" },
    datasets: { en: "Exact-Data-Match datasets", ja: "完全一致データ" } }[key] || { en: key, ja: key };
  const failed = () => new Error(response && response.status === 403
    ? bl({ en: "You do not have permission to read the " + what.en + ".", ja: what.ja + "を見る権限がありません。" })
    : bl({ en: "Could not load the " + what.en + ".", ja: what.ja + "を読み込めませんでした。" }));
  if (!response || !response.ok) throw failed();
  const body = response.body;
  if (!body || !Object.hasOwn(body, key) ||
      (body[key] !== null && !Array.isArray(body[key]))) throw failed();
  const list = body[key] || []; // These APIs may encode an empty slice as null.
  if (!list.every(validItem)) throw failed();
  return list;
}

// What the server's refusal of a policy says, in the reader's words.
function dlpPolicyRefusalReason(raw) {
  if (/unknown identifier/.test(raw)) return bl({ en: "A selected identifier is not in Sensitive Data. Deselect it, or create it again in Sensitive Data.", ja: "選んだ識別子のなかに、「機密データ」にないものがあります。選択を外すか、「機密データ」で作り直してください。" });
  if (/at least one identifier/.test(raw)) return bl({ en: "Pick at least one identifier to detect.", ja: "検出する識別子を1つ以上選んでください。" });
  if (/name is required/.test(raw)) return bl({ en: "Enter a policy name.", ja: "ポリシーの名前を入力してください。" });
  if (/device_risk/.test(raw)) return bl({ en: "Check the device risk condition: the numbers cannot be negative, and the detections or the types must be above 0.", ja: "端末のリスクの条件を確かめてください。検出の回数と種類の数は0以上にし、少なくとも一方を1以上にしてください。" });
  return "";
}

// dlpPolicyAnswerError: a save or delete that did not succeed. A 4xx with an explanation is a refusal and says why;
// anything else (a 5xx, no answer) may or may not have been applied, and says that.
function dlpPolicyAnswerError(r, verb) {
  if (r && r.status >= 400 && r.status < 500 && ((r.body && typeof r.body === "object") || r.status === 401)) {
    const refusal = dlpRefusal(r, verb, dlpPolicyRefusalReason);
    return dlpReaderError(refusal.message, refusal.detail);
  }
  return dlpReaderError(verb === "delete"
    ? bl({ en: "Whether the policy was deleted could not be confirmed. Open DLP Policies again and check the list before trying again.", ja: "反映されたかどうか確かめられませんでした。「DLP ポリシー」を開き直して、いまの状態を確かめてから、もう一度試してください。" })
    : bl({ en: "Whether the policy was saved could not be confirmed. Open DLP Policies again and check the list before trying again.", ja: "反映されたかどうか確かめられませんでした。「DLP ポリシー」を開き直して、いまの状態を確かめてから、もう一度試してください。" }),
  r && r.body && typeof r.body.error === "string" ? r.body.error : r && r.status ? "HTTP " + r.status : "");
}

// ★ A THRESHOLD THE EDITOR KEEPS BUT DID NOT SHOW (2026-12-12). A policy may carry min_count (set through the API):
// it acts only when one upload holds at least that many of one of its identifiers (dlp.Rule.threshold; below 2 is
// the same as 1). The editor keeps the value on save without a control for it, so it is shown, read-only, in the
// list and the editor, instead of a policy that behaves differently from what the screen says.
function dlpPolicyMinCount(p) {
  const n = p && p.min_count;
  return Number.isSafeInteger(n) && n > 1 ? n : 0;
}
function dlpPolicyMinCountText(p, short) {
  const n = dlpPolicyMinCount(p);
  return short ? bl({ en: "when " + n + " or more of one identifier", ja: "同じ識別子に" + n + "件以上一致したとき" })
    : bl({ en: "Acts only when one upload contains " + n + " or more of one of these identifiers. This cannot be changed on this screen.",
           ja: "1回のアップロードで、同じ識別子に" + n + "件以上一致したときだけ動作します。この件数は、この画面では変更できません。" });
}

// A built-in identifier by the name the editor offers it under (0.5.2 walk, 2026-12-11: the list read "my_number");
// a custom identifier or a dataset is its own name.
function dlpIdentifierLabel(id) {
  const b = (typeof DLP_BUILTIN_IDENTIFIERS !== "undefined" ? DLP_BUILTIN_IDENTIFIERS : []).find((x) => x.id === id);
  return b ? bl(b.label) : id;
}

// Editing needs a complete detector library; reading a policy does not. Keep that stricter dependency at the
// edit boundary.
async function dlpEditorDependencies() {
  const [cr, fr] = await Promise.all([
    apiFetch("GET", "/admin/dlp-classifiers"), apiFetch("GET", "/admin/dlp-fingerprints"),
  ]);
  const named = (x) => x && typeof x.name === "string" && x.name.trim() !== "";
  return {
    custom: dlpEditorList(cr, "classifiers", named),
    edm: dlpEditorList(fr, "datasets", named),
  };
}

function dlpWholeCount(raw) {
  const text = String(raw).trim();
  if (!/^\d+$/.test(text)) return null;
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

// _dlpPolicyToOpen is the policy another screen asked this one to open: a DLP finding names the policy that caught
// it, and its link opens that policy's editor here (the list, for a reader who may not change policies).
let _dlpPolicyToOpen = "";
function dlpPoliciesOpen(id) {
  _dlpPolicyToOpen = String(id || "");
  if (typeof renderGroup === "function") renderGroup("dlp-policies");
}

async function renderDLPPoliciesView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, el("div", {}, [
    el("h2", { class: "ui-view-title", text: bl({ en: "DLP Policies", ja: "DLP ポリシー" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "What to detect, and what to do when it is found. Select a policy on an Internet Access rule to apply it to that rule's traffic.",
      ja: "検出するものと、検出したときの動作をまとめます。「インターネットアクセス」のルールで選ぶと、そのルールの通信に適用されます。",
    }) }),
  ])));
  const section = el("div", {});
  content.appendChild(section);
  let _policies = [];
  let _library = { custom: [], edm: [] };
  // Opened from a finding's link: that policy's editor opens once the list is read, this visit only.
  let asked = _dlpPolicyToOpen;
  _dlpPolicyToOpen = "";

  async function load() {
    const current = freshRender(section);
    uiState(section, "loading");
    try {
      const pr = await apiFetch("GET", "/admin/dlp-policies");
      const named = (x) => x && typeof x.name === "string" && x.name.trim() !== "";
      const policies = dlpEditorList(pr, "policies", (x) => named(x) && typeof x.id === "string" && x.id && Array.isArray(x.identifiers) && x.identifiers.every((id) => typeof id === "string" && id));
      if (!current()) return;
      _policies = policies;
    } catch (e) { if (!current()) return; uiState(section, "error", String((e && e.message) || e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: load }); return; }
    render();
    const policy = asked ? _policies.find((p) => p.id === asked) : null;
    asked = "";
    if (policy && dlpCanWrite()) prepareEditor(policy);
  }

  function render() {
    section.innerHTML = "";
    const canWrite = dlpCanWrite();
    section.appendChild(el("div", { class: "ui-toolbar" }, [
      canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add policy", ja: "+ ポリシーを追加" }), onClick: () => prepareEditor(null) }) : null,
      el("span", { class: "ui-view-desc", text: bl({ en: _policies.length + " policies", ja: _policies.length + "件" }) }),
    ]));
    if (!_policies.length) {
      section.appendChild(emptyBox(canWrite
        ? bl({ en: "No DLP policies yet. Add one, then select it on an Internet Access rule.", ja: "DLP ポリシーはまだありません。追加したら、「インターネットアクセス」のルールで選んでください。" })
        : bl({ en: "No DLP policies yet.", ja: "DLP ポリシーはまだありません。" })));
      return;
    }
    section.appendChild(simpleTable(
      [bl({ en: "Name", ja: "名前" }), bl({ en: "Detects", ja: "検出するもの" }), bl({ en: "Action", ja: "動作" }), bl({ en: "Device risk", ja: "端末のリスク" })].concat(canWrite ? [""] : []),
      _policies.map((p) => [
        el("span", { text: p.name }),
        el("span", {}, (p.identifiers || []).map((id) => uiBadge(dlpIdentifierLabel(id), "warn"))),
        el("span", {}, [uiBadge(dlpActionLabel(p.on_match), ["block", "authenticate"].includes(p.on_match) ? "err" : p.on_match === "observe" ? "off" : "warn"),
          dlpPolicyMinCount(p) ? el("div", { class: "ui-view-desc", text: dlpPolicyMinCountText(p, true) }) : null]),
        el("span", { class: "ui-view-desc", text: (p.device_risk && p.device_risk.length) ? bl({ en: p.device_risk.length + " condition(s)", ja: "条件" + p.device_risk.length + "件" }) : "—" }),
      ].concat(canWrite ? [el("div", { class: "ui-row-actions" }, [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => prepareEditor(p) }),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => remove(p) }),
      ])] : []))
    ));
  }

  let editorLoading = false;
  async function prepareEditor(existing) {
    if (editorLoading) return;
    editorLoading = true;
    const current = freshRender(section);
    try {
      const deps = await dlpEditorDependencies();
      if (!current() || section.isConnected === false) return;
      _library = { custom: deps.custom, edm: deps.edm };
      openEditor(existing);
    } catch (e) {
      if (current() && section.isConnected !== false) {
        uiToast(bl({ en: "Cannot open the editor: ", ja: "編集画面を開けませんでした。" }) + String(e.message || e), "err");
      }
    } finally { editorLoading = false; }
  }

  function openEditor(existing) {
    const nameF = uiField({ name: "name", label: bl({ en: "Policy name", ja: "ポリシーの名前" }), required: true, value: existing ? existing.name : "", placeholder: bl({ en: "Block PII uploads", ja: "個人情報の送信をブロック" }) });
    const actionF = uiField({ name: "action", label: bl({ en: "Action on match", ja: "検出したときの動作" }), type: "select", value: existing ? existing.on_match : "observe", options: [
      { value: "observe", label: dlpActionLabel("observe") }, { value: "warn", label: dlpActionLabel("warn") }, { value: "block", label: dlpActionLabel("block") }, { value: "authenticate", label: dlpActionLabel("authenticate") },
    ], hint: bl({ en: "Block returns HTTP 403. Stop upload returns HTTP 401 and does not open a sign-in page.", ja: "「ブロック」は HTTP 403 を返します。「送信を止める」は HTTP 401 を返し、サインイン画面は開きません。" }) });
    // Identifier picker from the library.
    const have = (existing && existing.identifiers) || [];
    const idFields = [];
    const idBox = el("div", { style: "margin-left:1rem" });
    const group = (title, items) => {
      if (!items.length) return;
      idBox.appendChild(el("div", { class: "ui-view-desc", style: "margin:0.3rem 0 0.15rem", text: title }));
      items.forEach((it) => { const f = uiField({ name: "id_" + it.id, label: it.label, type: "checkbox", value: have.indexOf(it.id) >= 0 }); idFields.push({ id: it.id, f }); idBox.appendChild(f.el); });
    };
    group(bl({ en: "Built-in identifiers", ja: "組み込みの識別子" }), DLP_BUILTIN_IDENTIFIERS.map((b) => ({ id: b.id, label: bl(b.label) })));
    group(bl({ en: "Custom identifiers", ja: "カスタム識別子" }), _library.custom.map((c) => ({ id: c.name, label: c.name })));
    group(bl({ en: "Exact-Data-Match datasets", ja: "完全一致データ" }), _library.edm.map((d) => ({ id: d.name, label: d.name + " (" + d.count + ")" })));

    // A successfully loaded library can still lack a previously selected detector.
    // Keep that reference visible until the operator explicitly removes it.
    const availableIDs = new Set(idFields.map((x) => x.id));
    const missingIDs = have.filter((id) => !availableIDs.has(id));
    group(bl({ en: "Unavailable identifiers — restore in Sensitive Data or deselect", ja: "使えなくなった識別子（「機密データ」で作り直すか、選択を外してください）" }), missingIDs.map((id) => ({ id, label: id })));

    // Device-risk condition (S4,): a COMPOSITE condition (not a raw count) that raises the device's risk so
    // risk-based rules act. Defaults chosen to catch real exfil while excluding FP noise (≥2 distinct types, same
    // destination, short burst).
    const dr = (existing && existing.device_risk && existing.device_risk[0]) || null;
    const drEnableF = uiField({ name: "dr_on", label: bl({ en: "Raise device risk on an abnormal burst", ja: "短時間に検出が集中したら、端末のリスクを上げる" }), type: "checkbox", value: !!dr, hint: existing?.device_risk?.length > 1 ? bl({ en: "These fields edit the first condition; additional conditions are retained. Turning this off removes all device-risk conditions.", ja: "ここで編集するのは1つ目の条件です。ほかの条件はそのまま残ります。オフにすると、端末のリスクの条件がすべて削除されます。" }) : "" });
    const drCountF = uiField({ name: "dr_count", label: bl({ en: "Detections (min)", ja: "検出の回数（最小）" }), type: "text", value: String(dr ? dr.min_count : 10) });
    const drTypesF = uiField({ name: "dr_types", label: bl({ en: "Distinct confidential types (min)", ja: "機密データの種類の数（最小）" }), type: "text", value: String(dr ? dr.min_distinct_types : 2), hint: bl({ en: "≥2 excludes single-type false positives (e.g. telemetry ids).", ja: "2以上にすると、1種類だけの誤検知（テレメトリーの ID など）を除けます。" }) });
    const drSameF = uiField({ name: "dr_same", label: bl({ en: "All to the same destination", ja: "同じ宛先への送信に限る" }), type: "checkbox", value: dr ? !!dr.same_destination : true });
    const riskWindow = dr ? dr.window_seconds : 300;
    const riskWindowOptions = [
      { value: "300", label: bl({ en: "5 minutes", ja: "5分" }) }, { value: "900", label: bl({ en: "15 minutes", ja: "15分" }) }, { value: "3600", label: bl({ en: "1 hour", ja: "1時間" }) },
    ];
    if (!riskWindowOptions.some((x) => x.value === String(riskWindow))) {
      riskWindowOptions.push({ value: String(riskWindow), label: bl({ en: riskWindow + " s", ja: riskWindow + "秒" }) });
    }
    const drWinF = uiField({ name: "dr_win", label: bl({ en: "Within", ja: "集計する時間" }), type: "select", value: String(riskWindow), options: riskWindowOptions });
    const drBox = el("div", { style: "margin-left:1rem" }, [drCountF.el, drTypesF.el, drSameF.el, drWinF.el]);
    const syncDr = () => { drBox.style.display = drEnableF.get() ? "" : "none"; };
    drEnableF.el.querySelector("input").addEventListener("change", syncDr);

    const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }), onClick: onSave });
    const saveError = el("div", { class: "ui-state ui-state-error", role: "alert", style: "display:none" });
    const m = uiModal({
      title: existing ? bl({ en: "Edit DLP policy", ja: "DLP ポリシーを編集" }) : bl({ en: "Add DLP policy", ja: "DLP ポリシーを追加" }),
      body: [nameF.el, actionF.el, el("div", { class: "ui-view-desc", style: "margin:0.4rem 0 0.15rem", text: bl({ en: "Detect", ja: "検出するもの" }) }), idBox,
        dlpPolicyMinCount(existing) ? el("p", { class: "ui-view-desc", role: "note", "data-dlp-min-count": "", text: dlpPolicyMinCountText(existing, false) }) : null,
        el("div", { class: "ui-view-desc", style: "margin:0.6rem 0 0.15rem", text: bl({ en: "Device risk (optional)", ja: "端末のリスク（任意）" }) }), drEnableF.el, drBox, saveError],
      footer: [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }),
        submit,
      ],
    });
    nameF.focus();
    syncDr();

    async function onSave() {
      if (submit.disabled) return;
      saveError.style.display = "none"; saveError.title = "";
      if (!nameF.validate()) { nameF.focus(); return; }
      const ids = idFields.filter((x) => x.f.get()).map((x) => x.id);
      const unresolved = ids.filter((id) => missingIDs.includes(id));
      if (unresolved.length) {
        saveError.textContent = bl({ en: "Restore or deselect unavailable identifiers before saving: ", ja: "保存する前に、使えなくなった識別子を作り直すか、選択を外してください：" }) + unresolved.join(bl({ en: ", ", ja: "、" }));
        saveError.style.display = "";
        saveError.scrollIntoView({ block: "nearest" });
        return;
      }
      if (!ids.length) { uiToast(bl({ en: "Pick at least one identifier to detect.", ja: "検出する識別子を1つ以上選んでください。" }), "err"); return; }
      let minCount = 0, minTypes = 0;
      if (drEnableF.get()) {
        minCount = dlpWholeCount(drCountF.get());
        minTypes = dlpWholeCount(drTypesF.get());
        drCountF.setError(""); drTypesF.setError("");
        const invalid = bl({ en: "Enter a whole number of 0 or more.", ja: "0以上の整数を入力してください。" });
        if (minCount === null) { drCountF.setError(invalid); drCountF.focus(); return; }
        if (minTypes === null) { drTypesF.setError(invalid); drTypesF.focus(); return; }
        if (minCount === 0 && minTypes === 0) {
          drCountF.setError(bl({ en: "At least one detection threshold must be greater than 0.", ja: "検出の回数と種類の数の、少なくとも一方を1以上にしてください。" })); drCountF.focus(); return;
        }
      }
      // Preserve settings this editor does not expose (status, threshold, metadata). The account scope is saved
      // as any account, the only way the DSSE Edge applies a policy (see the note at the top of this file).
      const obj = { ...existing, name: nameF.get(), identifiers: ids, on_match: actionF.get(), instance_scope: "" };
      if (existing) obj.id = existing.id;
      obj.device_risk = drEnableF.get() ? [{
        ...(existing?.device_risk?.[0] || { severity: "high" }),
        min_count: minCount,
        min_distinct_types: minTypes,
        same_destination: drSameF.get(),
        window_seconds: Number(drWinF.get()),
        destination_class: "",
      }, ...(existing?.device_risk?.slice(1) || [])] : [];
      submit.disabled = true;
      try {
        const r = await apiFetch("POST", "/admin/dlp-policies", obj);
        if (!r.ok) throw dlpPolicyAnswerError(r, "save");
        _policies = (r.body && r.body.policies) || _policies;
        uiToast(bl({ en: "Policy saved", ja: "ポリシーを保存しました。" }), "ok");
        m.close();
        render();
      } catch (e) {
        const shown = e && e.readerWords ? e : dlpPolicyAnswerError(null, "save");
        saveError.textContent = shown.message;
        saveError.title = shown.detail || "";
        saveError.style.display = "";
        saveError.scrollIntoView({ block: "nearest" });
      } finally { submit.disabled = false; }
    }
  }

  async function remove(p) {
    // A policy an Internet Access rule selects is refused by the server, with the rules' names: deleting it used
    // to turn its action into Observe on every one of them, while this dialog said they would stop applying DLP.
    const ok = await uiConfirm({ title: bl({ en: "Delete policy?", ja: "ポリシーを削除しますか？" }), body: bl({ en: 'Deletes "' + p.name + '". A policy that an Internet Access rule selects cannot be deleted: choose another policy or None on those rules first.', ja: '「' + p.name + '」を削除します。「インターネットアクセス」のルールで選んでいるときは削除できないので、先にそのルールで別のポリシーか「なし」を選んでください。' }), confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true });
    if (!ok) return;
    try {
      const r = await apiFetch("DELETE", "/admin/dlp-policies?id=" + encodeURIComponent(p.id));
      if (!r.ok && r.status === 409 && r.body && r.body.code === "policy_in_use") {
        const names = (Array.isArray(r.body.rules) ? r.body.rules : []).map(String);
        throw dlpReaderError(bl({ en: 'Not deleted: these Internet Access rules select "' + p.name + '": ' + names.join(", ") + ". Choose another policy or None on them first.",
          ja: "「" + p.name + "」を削除できませんでした。次の「インターネットアクセス」のルールで選ばれています：" + names.join("、") + "。そのルールで別のポリシーか「なし」を選んでから、もう一度削除してください。" }));
      }
      if (!r.ok) throw dlpPolicyAnswerError(r, "delete");
      _policies = (r.body && r.body.policies) || _policies.filter((x) => x.id !== p.id);
      uiToast(bl({ en: "Policy deleted", ja: "ポリシーを削除しました。" }), "ok");
      render();
    } catch (e) { uiToast((e && e.readerWords ? e : dlpPolicyAnswerError(null, "delete")).message, "err"); }
  }

  await load();
}
