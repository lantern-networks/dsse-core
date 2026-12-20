"use strict";

// dlpfingerprints.js — "DLP Exact-Data-Match" (Web & Traffic): the operator fingerprints a SENSITIVE dataset (a
// list of exact values — customer record ids, employee numbers, account keys) under a named identifier, and DLP
// then detects any of those exact values in egress and reports them under that name. NON-SECRET storage: the
// values are fingerprinted (salted-hashed) at upload and NEVER stored or shown back — the list shows only each
// dataset's name + value count. Backend: GET/POST/DELETE /admin/dlp-fingerprints. See docs/dlp_vision_and_roadmap.md.

// What the server's refusal of a dataset says (dlp.ValidateFingerprintValues and the route's limits), in the
// reader's words. "value N" counts the non-empty lines sent.
function dlpFingerprintRefusalReason(raw) {
  const n = (/value (\d+)/.exec(raw) || [])[1];
  if (n && /128-byte/.test(raw)) return bl({ en: "Value " + n + " is longer than 128 characters.", ja: n + "番目の値が長すぎます。半角で128文字までです。" });
  if (n && /single ASCII token/.test(raw)) return bl({ en: "Value " + n + " has a character that cannot be used: only ASCII letters, digits and - _ . @ +, with no spaces.", ja: n + "番目の値に、使えない文字があります。使えるのは半角英数字と - _ . @ + だけで、空白は使えません。" });
  if (/at least one supported value/.test(raw)) return bl({ en: "No value can be used: enter at least one value of 5 or more characters, not counting - and _.", ja: "使える値がありません。- と _ を除いて5文字以上の値を、1つ以上入力してください。" });
  if (/invalid name or too many values/.test(raw)) return bl({ en: "The name cannot be used, or there are more than 100,000 values.", ja: "名前が使えないか、値が100,000件を超えています。" });
  if (/dataset name/.test(raw)) return bl({ en: "The name cannot be used. ", ja: "この名前は使えません。" }) + dlpLibraryNameError();
  if (/too many values/.test(raw)) return bl({ en: "Up to 100,000 values.", ja: "値は100,000件までです。" });
  return "";
}

async function renderDLPFingerprintsView(content, opts) {
  content.innerHTML = "";
  if (!(opts && opts.embedded)) content.appendChild(el("div", { class: "ui-view-head" }, el("div", {}, [
    el("h2", { class: "ui-view-title", text: bl({ en: "DLP Exact-Data-Match", ja: "完全一致データ" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "Fingerprint your own sensitive data — a column of customer record ids, employee numbers, account keys — so DLP flags those exact values wherever they appear in uploads. The values are hashed on upload and never stored or shown back; only the dataset name and count are kept.",
      ja: "会社の機密データ（顧客レコードの ID、社員番号、口座番号など）を登録すると、アップロードの中にその値と完全に一致するものがあれば DLP が検出します。値は登録時にハッシュに変換され、元の値を保存したり表示したりすることはありません。残るのはデータセットの名前と件数だけです。",
    }) }),
  ])));
  const section = el("div", {});
  content.appendChild(section);
  let _datasets = [];

  const library = dlpLibraryView(content, section, "datasets", "/admin/dlp-fingerprints", rows => { _datasets = rows; render(); });
  async function load() { return library.load(); }

  function render() {
    section.innerHTML = "";
    const canWrite = dlpCanWrite();
    section.appendChild(el("div", { class: "ui-toolbar" }, [
      canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add dataset", ja: "+ データセットを追加" }), onClick: () => addDataset() }) : null,
      el("span", { class: "ui-view-desc", text: bl({ en: _datasets.length + " datasets", ja: _datasets.length + "件" }) }),
    ]));
    if (!_datasets.length) {
      section.appendChild(emptyBox(canWrite ? bl({
        en: "No datasets yet. Add one — paste the exact values (one per line) you want DLP to catch precisely, like a list of customer ids.",
        ja: "データセットはまだありません。DLP で検出したい値（顧客 ID の一覧など）を、1行に1つずつ貼り付けて追加してください。",
      }) : bl({ en: "No datasets yet.", ja: "データセットはまだありません。" })));
      return;
    }
    section.appendChild(simpleTable(
      [bl({ en: "Dataset (identifier)", ja: "データセット（識別子）" }), bl({ en: "Values fingerprinted", ja: "登録した値の数" })].concat(canWrite ? [""] : []),
      _datasets.map((d) => [
        el("code", { text: d.name }),
        el("span", { text: String(d.count) }),
      ].concat(canWrite ? [el("div", { class: "ui-row-actions" }, [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Replace…", ja: "置き換える…" }), onClick: () => addDataset(d.name) }),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => remove(d.name) }),
      ])] : []))
    ));
  }

  // addDataset(existingName?): open an editor for a new or replacement dataset. Values are POSTed (hashed server-
  // side); on success only the count comes back. Replacing keeps the name: a changed name used to save a second
  // dataset and leave this one as it was, under a dialog titled "Replace".
  function addDataset(existingName) {
    const stamp = library.stamp();
    const replacing = typeof existingName === "string" && existingName !== "";
    const nameF = uiField({
      name: "name", label: bl({ en: "Dataset name (identifier)", ja: "データセットの名前（識別子）" }), required: true,
      value: replacing ? existingName : "",
      placeholder: bl({ en: "customer_record", ja: "顧客番号" }),
      hint: replacing
        ? bl({ en: "The name stays the same. The values you enter replace all of this dataset's values.", ja: "名前は変わりません。入力した値で、このデータセットの値がすべて置き換わります。" })
        : dlpLibraryNameHint({ en: "customer_record", ja: "顧客番号" }) + bl({ en: " Detections are reported under this name.", ja: "検出結果には、この名前で表示されます。" }),
      validate: (v) => dlpLibraryNameProblem(v),
    });
    if (replacing) { const input = nameF.el.querySelector("input"); if (input) input.readOnly = true; }
    const valuesF = uiField({
      name: "values", label: bl({ en: "Exact values (one per line)", ja: "完全に一致させる値（1行に1つ）" }), type: "textarea",
      placeholder: "CUST-100482\nCUST-100915\nEMP-556677",
      hint: bl({ en: "Use single ASCII tokens (letters, digits, - _ . @ +), up to 128 characters. Case, - and _ are normalized; values shorter than 5 normalized characters are ignored. At least one supported value is required. Only hashes are stored.", ja: "半角英数字と - _ . @ + だけでできた、空白を含まない128文字以内の値を入力します。大文字と小文字の違いと、- や _ の有無は無視して比べます。そのうえで5文字に満たない値は使いません。使える値が1つ以上必要です。保存されるのはハッシュだけです。" }),
    });
    const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Fingerprint", ja: "登録" }), onClick: onSave });
    const saveError = el("div", { class: "ui-state ui-state-error", role: "alert", style: "display:none" });
    const modal = uiModal({
      title: existingName ? bl({ en: "Replace dataset", ja: "データセットを置き換える" }) : bl({ en: "Add Exact-Data-Match dataset", ja: "データセットを追加" }),
      body: [nameF.el, valuesF.el, saveError],
      footer: [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => modal.close() }),
        submit,
      ],
    });
    if (replacing) valuesF.focus(); else nameF.focus();

    async function onSave() {
      if (submit.disabled) return;
      saveError.style.display = "none"; saveError.title = "";
      if (!nameF.validate()) { nameF.focus(); return; }
      const values = valuesF.get().split("\n").map((s) => s.trim()).filter(Boolean);
      if (!values.length) { valuesF.setError(bl({ en: "Add at least one value.", ja: "値を1つ以上入力してください。" })); return; }
      submit.disabled = true;
      try {
        let cnt;
        const rows = await library.write("POST", "/admin/dlp-fingerprints", {name:nameF.get(),values}, stamp, (actual, body) => {
          const saved = body.dataset;
          const matched = actual.find(d => d.name === nameF.get());
          if (!dlpLibraryObject(saved) || saved.name !== nameF.get() || !Number.isSafeInteger(saved.count) || saved.count <= 0 || !matched || matched.count !== saved.count) return false;
          cnt = saved.count; return true;
        }, { explain: dlpFingerprintRefusalReason });
        if (!library.current()) return;
        _datasets = rows;
        uiToast(bl({ en: cnt + " values fingerprinted", ja: cnt + "件の値を登録しました。" }), "ok");
        modal.close();
        render();
      } catch (e) {
        if (!library.current()) return;
        saveError.textContent = String(e.message || e);
        saveError.title = (e && e.detail) || "";
        saveError.style.display = "";
        saveError.scrollIntoView({ block: "nearest" });
      } finally { submit.disabled = false; }
    }
  }

  async function remove(name) {
    const stamp = library.stamp();
    const ok = await uiConfirm({
      title: bl({ en: "Delete dataset?", ja: "データセットを削除しますか？" }),
      body: bl({ en: 'Deletes "' + name + '". A dataset that a DLP policy uses cannot be deleted.', ja: '「' + name + '」を削除します。DLP ポリシーが使っているデータセットは削除できません。' }),
      confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true,
    });
    if (!ok) return;
    try {
      const rows = await library.write("DELETE", "/admin/dlp-fingerprints?name=" + encodeURIComponent(name), undefined, stamp,
        (actual, body) => typeof body.removed === "boolean" && !actual.some(d => d.name === name));
      if (!library.current()) return;
      _datasets = rows;
      uiToast(bl({ en: "Dataset deleted", ja: "データセットを削除しました。" }), "ok");
      render();
    } catch (e) { if (library.current()) uiToast(String(e.message || e), "err"); }
  }

  return load();
}
