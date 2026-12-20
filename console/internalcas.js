"use strict";

// Each entry trusts one public CA certificate for this organization's upstream TLS connections.
// An authority without a name is called by its certificate's subject, not by its id (0.5.2 walk, 2026-12-11: the
// list and the removal warning read "ica-95cae46a-…").
function internalCALabel(a) { return (a.name && a.name.trim()) || a.subject || a.id; }

function internalCAObject(v) { return v && typeof v === "object" && !Array.isArray(v); }
function internalCAText(v) { return typeof v === "string" && v.trim() !== ""; }
function internalCAPEM(v) {
  return typeof v === "string" && /^-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----$/.test(v.trim());
}
function validatedInternalCAs(body, tenant) {
  if (!internalCAObject(tenant) || !internalCAText(tenant.tenant_id) || !internalCAObject(body) || !Array.isArray(body.internal_cas)) throw new Error("Invalid internal certificate list or organization response");
  const ids = new Set();
  for (const a of body.internal_cas) {
    if (!internalCAObject(a) || !internalCAText(a.id) || a.tenant_id !== tenant.tenant_id || ids.has(a.id) || !internalCAPEM(a.certificate_pem) ||
        ["name","subject","not_after","created_at","updated_at"].some(k => a[k] !== undefined && typeof a[k] !== "string") ||
        (a.expired !== undefined && typeof a.expired !== "boolean")) throw new Error("Invalid internal certificate record");
    ids.add(a.id);
  }
  return body.internal_cas;
}
function internalCAUnconfirmed() { return bl({en:"The outcome is unconfirmed. Reload the list and retry if needed; your input has been kept.",ja:"反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、必要ならもう一度試してください。入力した内容は残っています。"}); }
// internalCARefusal: the server's answer in the reader's words. Its sentences are English ("this is not a certificate
// authority; …", "no such authority in this organization"); an English reader keeps them, a Japanese reader is told
// what they mean.
const INTERNAL_CA_REFUSALS = [
  [/ expired on /, {ja:"この CA の証明書は、有効期限が切れています。"}],
  [/could not be read/, {ja:"この証明書を読み取れませんでした。CA の証明書を、そのまま貼り付けてください。"}],
  [/not a certificate authority/, {ja:"これは CA の証明書ではありません。社内サイトの証明書を発行した CA の証明書を貼り付けてください。"}],
  [/paste exactly one public CA certificate/, {ja:"CA の証明書を1つだけ、そのまま貼り付けてください。秘密鍵やほかの証明書は含めないでください。"}],
  [/no such authority/, {ja:"この CA は見つかりませんでした。一覧を再読み込みしてください。"}],
  [/cannot store internal certificate authorities|no store for internal certificate authorities/, {ja:"この配備では、社内サイトの CA をまだ保存できません。"}],
  [/Storage did not confirm/, {ja:"保存されたかどうか確かめられなかったため、変更は反映していません。再読み込みして、いまの状態を確かめてから、もう一度試してください。"}],
];
function internalCARefusal(r) {
  const said = internalCAText(r?.body?.error) ? r.body.error : "";
  const known = INTERNAL_CA_REFUSALS.find(([pattern]) => pattern.test(said));
  const status = r?.status || 0;
  const ja = known ? known[1].ja
    : status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
    : status === 403 ? "この操作をする権限がありません。"
    : status >= 400 && status < 500 ? "入力した内容を受け付けませんでした。内容を確かめてください。"
    : "";
  if (!said && !ja) return internalCAUnconfirmed();
  return bl({en: said || internalCAUnconfirmed(), ja: ja || internalCAUnconfirmed()});
}
function internalCAReadFailure(status) {
  return bl(status === 401 ? {en:"Your sign-in has expired. Reload the page and sign in again.",ja:"サインインの有効期限が切れています。もう一度サインインしてください。"}
    : status === 403 ? {en:"You are not permitted to view the internal site certificates.",ja:"社内サイトの証明書を見る権限がありません。"}
    : status === 503 ? {en:"This deployment cannot store internal certificate authorities yet.",ja:"この配備では、社内サイトの CA をまだ保存できません。"}
    : {en:"The internal site certificates could not be loaded.",ja:"社内サイトの証明書を読み込めませんでした。"});
}
// Adding and removing take admin.policy.write; read-only roles were offered both and refused.
function internalCACanWrite() {
  const permissions = typeof idpSession === "undefined" ? null : idpSession?.permissions;
  return Array.isArray(permissions) && (permissions.includes("admin.policy.write") || permissions.includes("*"));
}
function internalCAOutcome(r, action, expected) {
  if (!r?.ok) throw new Error(internalCARefusal(r));
  const a = r.body;
  if (r.status !== 200 || !internalCAObject(a) || a.id !== expected.id || a.tenant_id !== expected.tenant_id) throw new Error(internalCAUnconfirmed());
  if (action === "delete") { if (a.deleted !== true) throw new Error(internalCAUnconfirmed()); }
  else {
    try { validatedInternalCAs({internal_cas:[a]},{tenant_id:expected.tenant_id}); } catch (_) { throw new Error(internalCAUnconfirmed()); }
    if (a.name !== expected.name.trim() || a.certificate_pem.replace(/\s/g,"") !== expected.certificate_pem.replace(/\s/g,"")) throw new Error(internalCAUnconfirmed());
  }
}

async function renderInternalCAsView(content) {
  content.innerHTML = "";
  const fresh = freshRender(content);
  // The form is on the page only for a reader who may add; the list always is.
  const current = () => fresh() && content.isConnected !== false && (canWrite ? form : list).isConnected !== false;
  let tenantID = "", loaded = false, pending = false, draft = null;
  const list = el("div",{});
  const status = el("p",{role:"status","aria-live":"polite"});
  const name = el("input",{class:"ui-input",type:"text",placeholder:bl({en:"A name you will recognise",ja:"わかりやすい名前"}),"aria-label":bl({en:"Name",ja:"名前"})});
  const material = el("textarea",{class:"ui-input",rows:8,placeholder:"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----","aria-label":bl({en:"CA certificate",ja:"CA の証明書"})});
  const add = el("button",{class:"ui-btn ui-btn-primary",text:bl({en:"Add",ja:"追加"}),onClick:save});
  const reloadButton = el("button",{class:"ui-btn",text:bl({en:"Reload",ja:"再読み込み"}),onClick:reload});
  const canWrite = internalCACanWrite();
  const form = el("div",{class:"ui-card",style:"margin-top:18px;padding:16px;max-width:760px"},[
    el("h3",{text:bl({en:"Add an authority",ja:"CA を追加"})}), name, material,
    el("p",{class:"ui-view-desc",text:bl({en:"Paste exactly one public CA certificate that issued your internal site's certificate. Do not include a private key or a certificate chain.",ja:"社内サイトの証明書を発行した CA の証明書を、1つだけ貼り付けてください。秘密鍵や証明書チェーンは含めないでください。"})}),add,
  ]);
  content.appendChild(el("div",{class:"ui-view-head"},[
    el("div",{},[el("h2",{class:"ui-view-title",text:bl({en:"Internal site certificates",ja:"社内サイトの証明書"})}),
      el("p",{class:"ui-view-desc",text:bl({en:"Authorities trusted for your organization's internal sites. Every DSSE Edge receives a change on its own, usually within half a minute.",ja:"社内サイトの証明書を確かめるときに信頼する CA です。変更は、ふつう30秒以内に、すべての DSSE Edge へ自動で届きます。"})})]),reloadButton,
  ]));
  content.append(list,status,...(canWrite ? [form] : []));
  function lock() {
    name.disabled = material.disabled = add.disabled = pending || !loaded;
    reloadButton.disabled = pending;
    list.querySelectorAll("button").forEach(b=>{b.disabled=pending});
  }
  function message(text, error=false) { status.textContent = text; status.className = error ? "ui-callout ui-callout-warn" : ""; }
  async function reload() {
    if (pending || !current()) return;
    loaded=false;lock();uiState(list,"loading");const latest=freshRender(list);
    try {
      const [r,t]=await Promise.all([apiFetch("GET","/admin/internal-cas"),apiFetch("GET","/admin/tenant")]);
      if (!current() || !latest()) return;
      if (!r?.ok || !t?.ok) throw Object.assign(new Error(internalCAReadFailure(!r?.ok ? r?.status : t?.status)), {said:true});
      const rows=validatedInternalCAs(r.body,t.body);
      if (tenantID && tenantID !== t.body.tenant_id) { draft=null;name.value="";material.value="";message(bl({en:"The organization changed. Enter the certificate again for this organization.",ja:"テナントが切り替わりました。このテナントの証明書を、もう一度入力してください。"}),true); }
      tenantID=t.body.tenant_id;loaded=true;list.innerHTML="";
      if (!rows.length) uiState(list,"empty",bl({en:"No internal authorities added.",ja:"CA はまだありません。"}));
      else list.appendChild(el("table",{class:"ui-table"},[
        el("thead",{},el("tr",{},[bl({en:"Name",ja:"名前"}),bl({en:"Issued to",ja:"発行先"}),bl({en:"Valid until",ja:"有効期限"}),...(canWrite ? [bl({en:"Actions",ja:"操作"})] : [])].map(text=>el("th",{text})))),
        el("tbody",{},rows.map(a=>el("tr",{},[
          el("td",{text:internalCALabel(a),title:a.id}),el("td",{text:a.subject || "—"}),
          el("td",{text:a.expired ? bl({en:"Expired — not trusted",ja:"期限切れ（信頼しません）"}) : (Number.isFinite(Date.parse(a.not_after)) ? (typeof window.dsseFormatTime === "function" ? window.dsseFormatTime(a.not_after) : a.not_after) : bl({en:"Unknown expiry",ja:"不明"}))}),
          ...(canWrite ? [el("td",{},el("button",{class:"ui-btn ui-btn-sm ui-btn-danger",text:bl({en:"Remove",ja:"削除"}),onClick:()=>remove(a)}))] : []),
        ]))),
      ]));
    } catch(e) {
      if (!current() || !latest()) return;
      // A sentence of ours passes through; anything else (an unreadable answer, a network failure) is a failed read.
      uiState(list,"error",e && e.said ? e.message : internalCAReadFailure(0),{label:bl({en:"Retry",ja:"再試行"}),onClick:reload});
    } finally { if(current() && latest()) lock(); }
  }
  async function save() {
    if (pending || !loaded || !current()) return;
    const values={tenant_id:tenantID,name:name.value,certificate_pem:material.value};
    if (!internalCAPEM(values.certificate_pem)) { message(bl({en:"Paste one public CA certificate only; remove private keys and other material.",ja:"CA の証明書だけを、1つ貼り付けてください。秘密鍵などは取り除いてください。"}),true);return; }
    // Keep a stable request ID when retrying the same input after an uncertain response.
    if (!draft || Object.keys(values).some(k=>draft[k]!==values[k])) draft={...values,id:"ica-"+crypto.randomUUID()};
    const submitted={...draft};pending=true;lock();message("");
    try {
      let r;try {r=await apiFetch("POST","/admin/internal-cas",submitted)}catch(_){throw new Error(internalCAUnconfirmed())}
      internalCAOutcome(r,"upsert",submitted);
      if(!current())return;
      draft=null;name.value="";material.value="";message(bl({en:"Authority saved.",ja:"CA を追加しました。"}));
    } catch(e) { if(current())message(e.message || String(e),true); }
    finally { pending=false;if(current())lock(); }
    if(current())await reload();
  }
  async function remove(a) {
    if(pending || !loaded || !current())return;
    pending=true;lock();let attempted=false;
    try {
      if(!await uiConfirm({title:bl({en:"Remove this authority?",ja:"この CA を削除しますか？"}),body:bl({en:internalCALabel(a)+": internal sites that use this authority may stop opening, on every DSSE Edge, usually within half a minute.",ja:"「"+internalCALabel(a)+"」を削除すると、この CA を使う社内サイトが開けなくなることがあります。変更は、ふつう30秒以内にすべての DSSE Edge へ届きます。"}),confirmLabel:bl({en:"Remove",ja:"削除"}),danger:true}))return;
      if(!current())return;attempted=true;message("");
      let r;try{r=await apiFetch("DELETE","/admin/internal-cas/"+encodeURIComponent(a.id)+"?tenant_id="+encodeURIComponent(a.tenant_id))}catch(_){throw new Error(internalCAUnconfirmed())}
      internalCAOutcome(r,"delete",a);
      if(current())message(bl({en:"Authority removed.",ja:"CA を削除しました。"}));
    }catch(e){if(current())message(e.message || String(e),true)}
    finally{pending=false;if(current())lock()}
    if(attempted && current())await reload();
  }
  await reload();
}
