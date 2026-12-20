"use strict";

// dlpallowlist.js — "DLP Allowlist" (Web & Traffic): the operator list of KNOWN-SAFE values DLP should ignore, to
// cut false positives (a test card 4111 1111 1111 1111, a sample My Number used in a template, a benign shared
// mailbox). Numeric grouping and email case normalize; other values compare exactly. An allowed value raises no
// finding and never trips a block. Backend: GET/POST /admin/dlp-allowlist (the whole list POSTed atomically). The
// scanner keeps only salted hashes; values are stored and distributed for management — so the UI warns
// against entering real secrets.

async function renderDLPAllowlistView(content, opts) {
  content.innerHTML = "";
  if (!(opts && opts.embedded)) content.appendChild(el("div", { class: "ui-view-head" }, el("div", {}, [
    el("h2", { class: "ui-view-title", text: bl({ en: "DLP Allowlist", ja: "許可リスト" }) }),
  ])));
  content.appendChild(el("p", { class: "ui-view-desc", text: bl({
    en: "Values DLP should treat as known-safe and ignore — a test card, a sample My Number in a template, a benign shared mailbox. Numeric identifiers ignore grouping, and email addresses ignore case. Other values, including custom identifiers and secrets, must match exactly. Other matches remain detectable.",
    ja: "安全とわかっていて、DLP で無視する値です（テスト用のカード番号、テンプレートの見本のマイナンバー、問題のない共有メールボックスなど）。数字の識別子は区切り方を、メールアドレスは大文字と小文字の違いを無視して比べます。カスタム識別子や秘密情報などのほかの値は、完全に一致したときだけ無視します。一致しない値は、これまでどおり検出されます。",
  }) }));
  // Safety note: these are stored to let you manage them — do not paste real secrets.
  content.appendChild(el("div", { class: "ui-view-desc", style: "border-left:3px solid var(--ui-warn,#c60);padding:0.4rem 0.75rem;margin:0.25rem 0 0.75rem", text: bl({
    en: "⚠ Only add values you have confirmed are NOT sensitive. Do not paste real customer data or live secrets here.",
    ja: "⚠ 機密でないと確かめた値だけを追加してください。実際の業務データや使用中の秘密情報は貼り付けないでください。",
  }) }));
  const section = el("div", {});
  content.appendChild(section);
  let _values = [];

  const library = dlpLibraryView(content, section, "values", "/admin/dlp-allowlist", rows => { _values = rows; render(); });
  async function load() { return library.load(); }

  async function save(next, okMsg, stamp, verb) {
    const expected = [...new Set(next.map(v => v.trim()))];
    const rows = await library.write("POST", "/admin/dlp-allowlist", {values:next}, stamp,
      actual => JSON.stringify(actual) === JSON.stringify(expected),
      { verb, explain: (raw) => /too many allowlist values/.test(raw) ? bl({ en: "The allowlist holds up to 1,000 values.", ja: "許可リストは1,000件までです。" }) : "" });
    if (!library.current()) return;
    _values = rows;
    uiToast(okMsg || bl({ en: "Saved", ja: "保存しました。" }), "ok");
    render();
  }

  function render() {
    section.innerHTML = "";
    const canWrite = dlpCanWrite();
    section.appendChild(el("div", { class: "ui-toolbar" }, [
      canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add value", ja: "+ 値を追加" }), onClick: addValue }) : null,
      el("span", { class: "ui-view-desc", text: bl({ en: _values.length + " allowlisted", ja: _values.length + "件" }) }),
    ]));
    if (!_values.length) {
      section.appendChild(emptyBox(canWrite
        ? bl({ en: "No allowlisted values. Add a test card or sample identifier that keeps triggering false positives.", ja: "許可リストの値はまだありません。誤検知が続くテスト用のカード番号や、見本の識別子を追加してください。" })
        : bl({ en: "No allowlisted values.", ja: "許可リストの値はまだありません。" })));
      return;
    }
    section.appendChild(simpleTable(
      [bl({ en: "Known-safe value", ja: "安全とわかっている値" })].concat(canWrite ? [""] : []),
      _values.map((v, i) => [el("code", { text: v })].concat(canWrite
        ? [el("div", { class: "ui-row-actions" }, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => remove(i) }))]
        : []))
    ));
  }

  function addValue() {
    const stamp = library.stamp();
    const valueF = uiField({ name: "value", label: bl({ en: "Value DLP should ignore (e.g. a test card)", ja: "DLP で無視する値（例：テスト用のカード番号）" }), placeholder: "4111 1111 1111 1111" });
    const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add", ja: "追加" }), onClick: onSave });
    const saveError = el("div", { class: "ui-state ui-state-error", role: "alert", style: "display:none" });
    const modal = uiModal({ title: bl({ en: "Add a known-safe value", ja: "安全とわかっている値を追加" }), body: [valueF.el, saveError], footer: [
      el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => modal.close() }), submit,
    ] });
    valueF.focus();
    async function onSave() {
      if (submit.disabled) return;
      saveError.style.display = "none"; saveError.title = "";
      const val = String(valueF.get()).trim();
      if (!val) { valueF.focus(); return; }
      if (_values.some((x) => x === val)) { uiToast(bl({ en: "Already on the list.", ja: "すでにリストにあります。" }), "info"); return; }
      submit.disabled = true;
      try { await save(_values.concat([val]), bl({ en: "Value allowlisted", ja: "許可リストに追加しました。" }), stamp); if (library.current()) modal.close(); }
      catch (e) { if (!library.current()) return; saveError.textContent = String(e.message || e); saveError.title = (e && e.detail) || ""; saveError.style.display = ""; saveError.scrollIntoView({ block: "nearest" }); }
      finally { submit.disabled = false; }
    }
  }

  async function remove(i) {
    const stamp = library.stamp();
    const ok = await uiConfirm({
      title: bl({ en: "Remove from allowlist?", ja: "許可リストから削除しますか？" }),
      body: bl({ en: 'DLP will resume flagging "' + _values[i] + '".', ja: '「' + _values[i] + '」を、DLP でまた検出するようになります。' }),
      confirmLabel: bl({ en: "Remove", ja: "削除" }), danger: true,
    });
    if (!ok) return;
    try { await save(_values.filter((_, idx) => idx !== i), bl({ en: "Removed", ja: "削除しました。" }), stamp, "delete"); }
    catch (e) { if (library.current()) uiToast(String(e.message || e), "err"); }
  }

  return load();
}
