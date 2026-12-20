"use strict";

// Shared read/write contract for the three Sensitive Data editors. A bad read is
// never an empty library, and an unconfirmed write must be reconciled by reloading.
function dlpLibraryObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
// The server's rule (dlp.identifierNameOK): 2–40 characters, a letter first, then letters, combining marks, digits,
// '_' or '-' — in any script since 0.5.2, so 「社員番号」 is a name (walk of 2026-12-11).
function dlpLibraryName(v) { return typeof v === "string" && /^\p{L}[\p{L}\p{Mn}\p{Mc}\p{Nd}_-]{1,39}$/u.test(v); }
function dlpLibraryNameHint(example) {
  return bl({ en: "2–40 characters, in any language (e.g. " + example.en + "): letters, digits, _ and -. It cannot start with a digit, _ or -, and spaces and other symbols cannot be used.",
    ja: "2〜40文字で、日本語も使えます（例：" + example.ja + "）。使えるのは、かな・漢字・英字などの文字と数字、アンダースコア（_）、ハイフン（-）です。先頭に数字・_・- は使えません。空白やほかの記号も使えません。" });
}
function dlpLibraryNameError() {
  return bl({ en: "Use 2–40 letters, digits, _ and - only. It cannot start with a digit, _ or -.",
    ja: "2〜40文字の、文字・数字・アンダースコア（_）・ハイフン（-）だけの名前にしてください。先頭に数字・_・- は使えません。" });
}
function dlpLibraryReservedError() {
  return bl({ en: "A built-in identifier already has this name. Choose another.", ja: "この名前は組み込みの識別子が使っています。別の名前にしてください。" });
}
// The server also refuses the names of the built-in identifiers (dlp.reservedNames), which the shape rule accepts.
function dlpLibraryNameProblem(v) {
  if (!dlpLibraryName(v)) return dlpLibraryNameError();
  if (["my_number", "corporate_number", "credit_card", "api_key", "email", "phone"].includes(v)) return dlpLibraryReservedError();
  return "";
}
// dlpCanWrite: whether this session may change DLP settings. The Analyst and Auditor roles can read DLP and are
// always refused a change, so they are not offered one. An operator inside a tenant acts with that tenant
// administrator's permissions while the tenant lets the operator run it; the server decides that.
function dlpCanWrite() {
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const permissions = session ? session.permissions : null;
  if (Array.isArray(permissions) && (permissions.includes("admin.dlp.write") || permissions.includes("*"))) return true;
  return !!(session && session.is_operator_tenant && typeof operateTenant === "string" && operateTenant);
}
// An error whose message is already in the reader's words; detail keeps the server's own text for a tooltip.
function dlpReaderError(message, detail) {
  const e = new Error(message);
  e.readerWords = true;
  e.detail = detail || "";
  return e;
}
// dlpRefusal puts a refused change (a 4xx answer) in the reader's words: what was not done and why. explain maps a
// 400's text to a sentence for the screen that sent it. Nothing here is for a 5xx, where the outcome is unknown.
function dlpRefusal(response, verb, explain) {
  const status = response ? response.status : 0;
  const raw = response && dlpLibraryObject(response.body) && typeof response.body.error === "string" ? response.body.error : "";
  const detail = raw || (status ? "HTTP " + status : "");
  const not = verb === "delete" ? { en: "Not deleted", ja: "削除" } : { en: "Not saved", ja: "保存" };
  // Japanese: what was not done, then why, as the Console says it on every screen (「保存できませんでした。」 and the reason).
  const because = (en, ja, then) => ({ detail, message: bl({ en: not.en + ": " + en + "." + (then ? " " + then.en : ""), ja: not.ja + "できませんでした。" + ja + (then ? then.ja : "") }) });
  if (status === 401) return because("your sign-in has expired; sign in again", "サインインの有効期限が切れています。もう一度サインインしてください。");
  if (status === 403) {
    if (/not licensed/i.test(raw)) return because("DLP is not available to this tenant", "このテナントでは DLP を使えません。");
    if (/not delegated/i.test(raw)) return { detail, message: bl({ en: not.en + ": this tenant has not let the operator run it.", ja: "このテナントから運用を任されていないため、" + not.ja + "できません。" }) };
    return because("your role cannot make this change", "この変更をする権限がありません。");
  }
  if (status === 409 && dlpLibraryObject(response.body) && response.body.code === "identifier_in_use") return { detail, inUse: true, message: dlpIdentifierInUse(response.body, verb) };
  if (status === 409) return because("the tenant changed", "テナントが切り替わりました。", { en: "Reload the list before editing.", ja: "一覧を再読み込みしてから編集してください。" });
  const reason = status === 400 && typeof explain === "function" ? explain(raw) : "";
  if (reason) return { detail, message: bl({ en: not.en + ". ", ja: not.ja + "できませんでした。" }) + reason };
  // 「保存できませんでした。」 already says the server refused: with no reason to give, it is the whole message.
  if (status === 400) return verb === "delete" ? because("what was entered was not accepted", "")
    : { detail, message: bl({ en: not.en + ": what was entered was not accepted.", ja: "入力した内容を受け付けませんでした。内容を確かめてください。" }) };
  return because("the server refused it", "");
}
// A custom identifier or Exact-Data-Match dataset that DLP policies (or DLP rules set through the API) use keeps its
// name and stays in the library (409 identifier_in_use): they find it by name, and would detect nothing for a name
// that is gone. Says who uses it and what to do first. A dataset has no rename, so it is only refused a delete.
function dlpIdentifierInUse(body, verb) {
  const list = (v) => (Array.isArray(v) ? v : []).map(String);
  const names = list(body.identifiers), policies = list(body.policies), rules = list(body.rules);
  const en = [], ja = [];
  if (policies.length) { en.push("the DLP policies " + policies.join(", ")); ja.push("DLP ポリシー（" + policies.join("、") + "）"); }
  if (rules.length) { en.push(rules.length + " DLP rule(s) set through the API"); ja.push("API で設定した DLP ルール（" + rules.length + "件）"); }
  const subject = { en: '"' + names.join('", "') + '"', ja: "「" + names.join("」「") + "」" };
  const where = rules.length ? (policies.length ? "そのポリシーとルール" : "そのルール") : "そのポリシー";
  if (verb === "delete") return bl({ en: "Not deleted: " + subject.en + " is used by " + en.join(" and ") + ". Remove it from them first.",
    ja: subject.ja + "を削除できませんでした。" + ja.join("と ") + "が使っています。先に" + where + "から外してください。" });
  return bl({ en: "Not saved: " + subject.en + " is used by " + en.join(" and ") + ", so it cannot be renamed. Add an identifier with the new name, choose it in them, then delete " + subject.en + ".",
    ja: "保存できませんでした。" + subject.ja + "は " + ja.join("と ") + "が使っているため、名前を変えられません。新しい名前の識別子を追加して、" + where + "で選び直してから、" + subject.ja + "を削除してください。" });
}
function dlpLibraryInvalid() { return bl({en:"Could not load this list correctly. Reload before editing.",ja:"一覧を正しく読み込めませんでした。再読み込みしてから編集してください。"}); }
function dlpLibraryOrganizationChanged() { return bl({en:"The organization changed or is unavailable. Reload before editing.",ja:"テナントが切り替わったか、テナントの情報を読み込めませんでした。一覧を再読み込みしてから編集してください。"}); }
// A delete is pressed in the list, where no editor is open, so it is not told to close one.
function dlpLibraryListChanged(verb) {
  if (verb === "delete") return bl({en:"The list or organization changed. Reload the list before trying again.",ja:"一覧かテナントが変わりました。一覧を再読み込みしてから、もう一度試してください。"});
  return bl({en:"The list or organization changed. Close the editor and reload before editing.",ja:"一覧かテナントが変わりました。編集画面を閉じ、一覧を再読み込みしてから編集してください。"});
}
function dlpLibraryTenant(response) {
  if (response?.status === 403) throw new Error(bl({en:"This screen requires permission to read the organization (admin.tenant.read).",ja:"テナントの情報を見る権限がないため、この画面を使えません。"}));
  if (!response?.ok || response.status !== 200 || !dlpLibraryObject(response.body) ||
      typeof response.body.tenant_id !== "string" || !response.body.tenant_id.trim()) throw new Error(dlpLibraryOrganizationChanged());
  return response.body.tenant_id;
}
function dlpLibraryList(response, key, tenant) {
  if (!response?.ok || response.status !== 200) throw new Error(dlpLibraryInvalid());
  if (dlpLibraryTenant(response) !== tenant || !Object.hasOwn(response.body, key) ||
      (response.body[key] !== null && !Array.isArray(response.body[key]))) throw new Error(dlpLibraryInvalid());
  const rows = response.body[key] || []; // The APIs encode empty slices as null.
  const names = new Set();
  for (const row of rows) {
    if (key === "values") {
      if (typeof row !== "string" || !row.trim() || names.has(row)) throw new Error(dlpLibraryInvalid());
      names.add(row); continue;
    }
    if (!dlpLibraryObject(row) || !dlpLibraryName(row.name) || names.has(row.name)) throw new Error(dlpLibraryInvalid());
    names.add(row.name);
    if (key === "datasets") {
      if (!Number.isSafeInteger(row.count) || row.count < 0) throw new Error(dlpLibraryInvalid());
    } else if (key === "classifiers") {
      if ((row.description !== undefined && typeof row.description !== "string") ||
          (row.case_insensitive !== undefined && typeof row.case_insensitive !== "boolean") ||
          !["regex", "keyword"].includes(row.kind) ||
          (row.kind === "regex" && (typeof row.pattern !== "string" || !row.pattern.trim())) ||
          (row.kind === "keyword" && (!Array.isArray(row.keywords) || !row.keywords.length || row.keywords.some(k => typeof k !== "string" || !k.trim())))) throw new Error(dlpLibraryInvalid());
    }
  }
  return rows;
}
function dlpLibrarySameClassifiers(actual, expected) {
  const canonical = rows => rows.map(r => ({name:r.name,kind:r.kind,description:r.description || "",case_insensitive:!!r.case_insensitive,
    pattern:r.pattern || "",keywords:r.keywords || []}));
  return JSON.stringify(canonical(actual)) === JSON.stringify(canonical(expected));
}
// A delete is pressed in the list, with no editor and no input to keep, so it is not told about either.
function dlpLibraryUnconfirmed(verb) {
  if (verb === "delete") return bl({en:"The result could not be confirmed. Reload the list before making another change.",ja:"反映されたかどうか確かめられませんでした。一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。"});
  return bl({en:"The result could not be confirmed. Your input is kept. Close the editor and reload the list before making another change.",ja:"反映されたかどうか確かめられませんでした。入力した内容は残っています。編集画面を閉じ、一覧を再読み込みして、いまの状態を確かめてから、もう一度試してください。"});
}
function dlpLibrarySelection() {
  return typeof operateTenant === "undefined" ? "" : (operateTenant || "");
}

function dlpLibraryView(content, section, key, endpoint, onLoaded) {
  const fresh = freshRender(content);
  const current = () => fresh() && content.isConnected !== false && section.isConnected !== false;
  let loaded = false, pending = false, tenant = "", selection = "", revision = 0;
  function lock() { section.querySelectorAll("button").forEach(b => { b.disabled = pending; }); }
  function error(message) {
    if (current()) uiState(section, "error", message, {label:bl({en:"Reload list",ja:"一覧を再読み込み"}),onClick:load});
  }
  async function load() {
    if (pending || !current()) return;
    loaded = false; revision++;
    const latest = freshRender(section), selected = dlpLibrarySelection();
    uiState(section, "loading");
    try {
      const [response, organization] = await Promise.all([apiFetch("GET", endpoint), apiFetch("GET", "/admin/tenant")]);
      if (!current() || !latest()) return;
      if (selected !== dlpLibrarySelection()) throw new Error(dlpLibraryOrganizationChanged());
      const owner = dlpLibraryTenant(organization), rows = dlpLibraryList(response, key, owner);
      if (selected && selected !== owner) throw new Error(dlpLibraryOrganizationChanged());
      tenant = owner; selection = selected; loaded = true; onLoaded(rows);
    } catch (e) { if (current() && latest()) { loaded = false; error(String(e.message || e)); } }
  }
  function active(stamp) {
    return loaded && current() && selection === dlpLibrarySelection() && revision === stamp;
  }
  // opts.verb ("save" or "delete") and opts.explain (a 400's text in the reader's words) shape a refusal's message.
  async function write(method, path, body, stamp, matches, opts) {
    const verb = (opts && opts.verb) || (method === "DELETE" ? "delete" : "save");
    if (pending || !active(stamp)) throw new Error(dlpLibraryListChanged(verb));
    pending = true; lock();
    try {
      const organization = await apiFetch("GET", "/admin/tenant");
      if (!active(stamp) || dlpLibraryTenant(organization) !== tenant) throw new Error(dlpLibraryOrganizationChanged());
      // Bind the request at the server as well: credentials/context may change
      // after this preflight, including while apiFetch offers an elevation retry.
      if (method === "DELETE") path += (path.includes("?") ? "&" : "?") + "expected_tenant_id=" + encodeURIComponent(tenant);
      else body = {...body, expected_tenant_id:tenant};
      let response;
      try { response = await apiFetch(method, path, body); }
      catch (_) { loaded = false; error(dlpLibraryUnconfirmed(verb)); throw new Error(dlpLibraryUnconfirmed(verb)); }
      if (!response?.ok) {
        // A 401 was not acted on, whatever its body: it is said as an expired sign-in.
        if (!response?.status || response.status >= 500 || (!dlpLibraryObject(response.body) && response.status !== 401)) {
          loaded = false; revision++; error(dlpLibraryUnconfirmed(verb)); throw new Error(dlpLibraryUnconfirmed(verb));
        }
        // A 4xx with an explanation is a refusal: nothing changed, and the reader is told why. A 409 means the
        // tenant changed under the editor, so the list must be read again before editing; an identifier in use is
        // the exception, where the list is still current.
        const refusal = dlpRefusal(response, verb, opts && opts.explain);
        if (response.status === 409 && !refusal.inUse) { loaded = false; revision++; error(refusal.message); }
        throw dlpReaderError(refusal.message, refusal.detail);
      }
      let rows;
      try {
        if (!active(stamp)) throw new Error("obsolete response");
        rows = dlpLibraryList(response, key, tenant);
        if (!matches(rows, response.body)) throw new Error("unmatched acknowledgement");
      } catch (_) { loaded = false; error(dlpLibraryUnconfirmed(verb)); throw new Error(dlpLibraryUnconfirmed(verb)); }
      revision++;
      return rows;
    } finally { pending = false; if (current()) lock(); }
  }
  return {load,write,current,stamp:()=>revision};
}
