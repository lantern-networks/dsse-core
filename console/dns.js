"use strict";

// dns.js — "DNS Filtering" view on ui.js (the settings-form variant of the product pattern). Replaces the
// raw-JSON dns-policy card with structured editors: a blocked-domains list, redirect (domain→address) rows, and
// a plain-language toggle, with a review-before-apply confirmation. Fields it does not surface (fixed addresses)
// are preserved untouched on save.
// Backend: GET /admin/dns-policy -> {deny:[],sinkhole:{},stub_ipv4:{},ech_strip}, PUT /admin/dns-policy.

// dnsIpToInt parses a dotted IPv4 address, or returns null; a redirect address must be one.
function dnsIpToInt(ip) {
  const p = String(ip || "").split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const o of p) { const v = parseInt(o, 10); if (isNaN(v) || v < 0 || v > 255 || !/^\d+$/.test(o)) return null; n = (n * 256) + v; }
  return n >>> 0;
}

// dnsRefusal: the server refuses a policy it cannot use in English, naming its own fields ("sinkhole \"x\": \"y\" is
// not a valid IPv4 address"). An English reader keeps that sentence; a Japanese reader is told what it means.
function dnsRefusal(r) {
  const said = r && r.body && typeof r.body === "object" ? String(r.body.error || r.body.message || "") : "";
  const name = (said.match(/"([^"]+)"/) || [])[1] || "";
  const words = /not a valid IPv4 address/.test(said) ? { ja: "リダイレクト先「" + ((said.match(/: "([^"]*)" is not/) || [])[1] || "") + "」は、IPv4 アドレスではありません。" }
    : /both denied and sinkholed/.test(said) ? { ja: "「" + name + "」が、ブロックとリダイレクトの両方に入っています。どちらか一方にしてください。" }
    : /must not be empty|must have a zone/.test(said) ? { ja: "空の行があります。入力するか、その行を削除してください。" }
    : /upstream .* is required/.test(said) ? { ja: "条件付きフォワーダーの DNS サーバーを入力してください。" }
    : r && r.status === 401 ? { ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : r && r.status === 403 ? { ja: "この操作をする権限がありません。DNS フィルターは、テナントに入っていないオペレーターが管理します。" }
    : r && r.status >= 400 && r.status < 500 ? { ja: "入力した内容を受け付けませんでした。内容を確かめてください。" }
    : { ja: "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。" };
  const refused = r && r.status >= 400 && r.status < 500;
  return bl({ en: said || (refused ? "The DNS filtering settings were not applied." : "It could not be confirmed whether DNS filtering was applied. Reload and check before trying again."), ja: words.ja });
}
function dnsReadFailure(status) {
  return bl(status === 401 ? { en: "Your sign-in has expired. Reload the page and sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" }
    : status === 403 ? { en: "You are not permitted to view DNS filtering.", ja: "DNS フィルターを見る権限がありません。" }
    : status === 503 ? { en: "DNS filtering is not running on this DSSE Edge.", ja: "この DSSE Edge では、DNS フィルターが動いていません。" }
    : { en: "DNS filtering could not be loaded.", ja: "DNS フィルターを読み込めませんでした。" });
}

function renderDnsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "DNS Filtering", ja: "DNS フィルター" }) }),
      // ★ ONE NODE'S RESOLVER, SO ONE PARTY DECIDES IT (2026-08-17). The DNS policy — deny, redirect, forward —
      // is a single set for the whole node: there is no tenant in it, and a customer changing it would change
      // it for every organization on this Edge. The scope moved to the operator the same day; this screen was
      // still offering the editor to everyone, which turns a boundary into a button that answers 403.
      //
      // A customer keeps the READ, because what their own devices resolve through is something they are
      // entitled to see.
      el("p", { class: "ui-view-desc", text: answeringForTheDeployment()
        ? bl({ en: "Block domains, or redirect them to an address you choose. Changes apply immediately.",
               ja: "ドメインをブロックしたり、指定したアドレスへ向けたりします。変更はすぐに反映されます。" })
        : bl({ en: "What DNS blocks and redirects. It is one set for the whole deployment, so the operator maintains it.",
               ja: "DNS でブロックしているドメインと、別のアドレスへ向けているドメインです。配備全体で1つの設定のため、オペレーターが管理します。" }) }),
    ]),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderDnsView(content) }),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  loadDns(host, content);
}

async function loadDns(host, content) {
  uiState(host, "loading");
  const current = freshRender(host);
  let pol;
  try {
    const r = await apiFetch("GET", "/admin/dns-policy");
    if (!r.ok) { if (!current()) return; uiState(host, "error", dnsReadFailure(r.status), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadDns(host, content) }); return; }
    pol = r.body || {};
  } catch (e) { if (!current()) return; uiState(host, "error", dnsReadFailure(0), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadDns(host, content) }); return; }

  const blocked = Array.isArray(pol.deny) ? pol.deny.slice() : [];
  const redirects = Object.keys(pol.sinkhole || {}).map((k) => ({ name: k, addr: pol.sinkhole[k] }));
  const stub = pol.stub_ipv4 || {}; // preserved untouched
  let ech = !!pol.ech_strip;
  const forwardZones = Array.isArray(pol.forward_zones) ? pol.forward_zones.map((z) => ({ zone: z.zone || "", upstream: z.upstream || "" })) : [];
  // ★ NO "VIA" BADGE (2026-12-20). The forwarding rows used to name the connector that reaches each
  // internal DNS server, worked out from the connectors of the organization being shown. A forwarded query goes
  // through a connector of the querying device's own tenant, so the badge described a connector that never
  // carries a customer's query. Which connector reaches the server is a per-tenant fact the Sites screen holds.

  if (!current()) return;
  host.innerHTML = "";
  // ★ READ-ONLY MEANS NOT EDITABLE (0.5.2 walk, 2026-12-11). Inside an organization the screen says the operator
  // maintains this one deployment-wide set, and only the operator gets the apply button; but the rows were still
  // inputs with add and remove buttons and an ECH checkbox, so a customer's edits were taken and then dropped
  // without a word. Inside an organization the set is shown as text.
  const editable = answeringForTheDeployment();

  // --- Blocked domains ---
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Blocked domains", ja: "ブロックするドメイン" }) }));
  host.appendChild(el("p", { class: "ui-field-hint", text: bl({ en: "Lookups for these names fail.", ja: "これらのドメインは名前解決できなくなります。" }) }));
  const blockedHost = el("div", {});
  host.appendChild(blockedHost);
  const renderBlocked = () => {
    blockedHost.innerHTML = "";
    if (!blocked.length) blockedHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "None.", ja: "ありません。" }) }));
    if (!editable) { blocked.forEach((name) => blockedHost.appendChild(el("div", { class: "ui-toolbar" }, el("code", { text: name })))); return; }
    blocked.forEach((name, i) => {
      const inp = el("input", { class: "ui-input", value: name, placeholder: "evil.example" });
      inp.style.maxWidth = "360px";
      inp.addEventListener("input", () => { blocked[i] = inp.value.trim(); });
      blockedHost.appendChild(el("div", { class: "ui-toolbar" }, [inp, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => { blocked.splice(i, 1); renderBlocked(); } })]));
    });
  };
  renderBlocked();
  if (editable) host.appendChild(el("div", { style: "margin:6px 0 18px" }, el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ Add domain", ja: "+ ドメインを追加" }), onClick: () => { blocked.push(""); renderBlocked(); } })));

  // --- Redirects ---
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Redirects", ja: "リダイレクト" }) }));
  host.appendChild(el("p", { class: "ui-field-hint", text: bl({ en: "Send a domain to an address you choose (e.g. a safe landing page).", ja: "ドメインを、指定したアドレス（安全な案内ページなど）へ向けます。" }) }));
  const redirHost = el("div", {});
  host.appendChild(redirHost);
  const renderRedir = () => {
    redirHost.innerHTML = "";
    if (!redirects.length) redirHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "None.", ja: "ありません。" }) }));
    if (!editable) { redirects.forEach((row) => redirHost.appendChild(el("div", { class: "ui-toolbar" }, [el("code", { text: row.name }), el("span", { text: "→" }), el("code", { text: row.addr })]))); return; }
    redirects.forEach((row, i) => {
      const n = el("input", { class: "ui-input", value: row.name, placeholder: "ads.example" });
      const a = el("input", { class: "ui-input", value: row.addr, placeholder: "100.64.0.250" });
      n.style.maxWidth = "260px"; a.style.maxWidth = "180px";
      n.addEventListener("input", () => { row.name = n.value.trim(); });
      a.addEventListener("input", () => { row.addr = a.value.trim(); });
      redirHost.appendChild(el("div", { class: "ui-toolbar" }, [n, el("span", { text: "→" }), a, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => { redirects.splice(i, 1); renderRedir(); } })]));
    });
  };
  renderRedir();
  if (editable) host.appendChild(el("div", { style: "margin:6px 0 18px" }, el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ Add redirect", ja: "+ リダイレクトを追加" }), onClick: () => { redirects.push({ name: "", addr: "" }); renderRedir(); } })));

  // --- Conditional forwarding (internal zones) ---
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Conditional forwarding (internal zones)", ja: "条件付きフォワーダー（社内のゾーン）" }) }));
  host.appendChild(el("p", { class: "ui-field-hint", text: bl({ en: "Resolves an internal DNS zone against your internal DNS server. Each tenant's lookups go through that tenant's own connectors whose Networks include the DNS server's address. Subdomains and _msdcs are included.", ja: "社内の DNS ゾーンを、社内の DNS サーバーで解決します。問い合わせは、各テナントのコネクターのうち、DNS サーバーのアドレスを「ネットワーク」に含むものを通ります。サブドメインと _msdcs も対象です。" }) }));
  const fwdHost = el("div", {});
  host.appendChild(fwdHost);
  const renderFwd = () => {
    fwdHost.innerHTML = "";
    if (!forwardZones.length) fwdHost.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "None.", ja: "ありません。" }) }));
    if (!editable) { forwardZones.forEach((row) => fwdHost.appendChild(el("div", { class: "ui-toolbar" }, [el("code", { text: row.zone }), el("span", { text: "→" }), el("code", { text: row.upstream })]))); return; }
    forwardZones.forEach((row, i) => {
      const z = el("input", { class: "ui-input", value: row.zone, placeholder: "corp.example.com" });
      z.style.maxWidth = "260px";
      z.addEventListener("input", () => { row.zone = z.value.trim(); });
      const up = el("input", { class: "ui-input", value: row.upstream, placeholder: bl({ en: "internal DNS 10.10.0.10:53", ja: "社内 DNS 10.10.0.10:53" }) });
      up.style.maxWidth = "220px";
      up.addEventListener("input", () => { row.upstream = up.value.trim(); });
      fwdHost.appendChild(el("div", { class: "ui-toolbar" }, [z, el("span", { text: "→" }), up, el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Remove", ja: "削除" }), onClick: () => { forwardZones.splice(i, 1); renderFwd(); } })]));
    });
  };
  renderFwd();
  if (editable) host.appendChild(el("div", { style: "margin:6px 0 18px" }, el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "+ Add zone", ja: "+ ゾーンを追加" }), onClick: () => { forwardZones.push({ zone: "", upstream: "" }); renderFwd(); } })));

  // --- ECH toggle ---
  const echField = uiField({ name: "ech", type: "checkbox", value: ech, label: bl({ en: "Unmask encrypted site names (ECH)", ja: "サイト名の暗号化（ECH）を無効にする" }), hint: bl({ en: "Some browsers hide the site name in an encrypted field. Turn this on so blocking and inspection still see it.", ja: "一部のブラウザーは、接続先のサイト名を暗号化して隠します。オンにすると、ブロックや傍受のときにもサイト名がわかるようになります。" }) });
  if (editable) host.appendChild(echField.el);
  // Read-only, as the setting's name and its state: "サイト名の暗号化（ECH）：無効にする" read as an instruction.
  else host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Unmask encrypted site names (ECH): ", ja: "サイト名の暗号化（ECH）を無効にする：" }) + (ech ? bl({ en: "on", ja: "オン" }) : bl({ en: "off", ja: "オフ" })) }));

  // --- preserved note + save ---
  if (Object.keys(stub).length) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Fixed addresses kept as-is: " + Object.keys(stub).length, ja: "そのまま残す固定アドレス：" + Object.keys(stub).length + "件" }) }));
  const save = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Review & apply", ja: "確認して適用" }) });
  // The editor above is read-only for a customer: the controls render so they can SEE what is in force, and
  // the one button that would write it is the operator's.
  if (answeringForTheDeployment()) host.appendChild(el("div", { style: "margin-top:14px" }, save));
  save.addEventListener("click", async () => {
    // An incomplete edit must not silently delete an existing rule. Deletion
    // is the explicit Remove action, including for newly added blank rows.
    if (redirects.some(r => !r.name.trim() || !r.addr.trim())) {
      uiToast(bl({ en: "Complete each redirect domain and address, or remove the row explicitly.", ja: "リダイレクトのドメインとアドレスをすべて入力するか、その行を削除してください。" }), "err");
      return;
    }
    if (forwardZones.some(z => !z.zone.trim() || !z.upstream.trim())) {
      uiToast(bl({ en: "Complete each forward zone and DNS server, or remove the row explicitly.", ja: "条件付きフォワーダーのゾーンと DNS サーバーをすべて入力するか、その行を削除してください。" }), "err");
      return;
    }
    // What the server refuses, said before sending: a redirect goes to an IPv4 address, and a name is either blocked
    // or redirected. The server's refusal came back in English with its field names.
    const badAddr = redirects.find(r => dnsIpToInt(r.addr.trim()) == null);
    if (badAddr) {
      uiToast(bl({ en: "Redirect \"" + badAddr.name + "\" needs an IPv4 address, such as 100.64.0.250.", ja: "「" + badAddr.name + "」のリダイレクト先には、100.64.0.250 のような IPv4 アドレスを入力してください。" }), "err");
      return;
    }
    const dnsName = (v) => String(v || "").trim().toLowerCase().replace(/\.$/, "");
    const blockedNames = new Set(blocked.map(dnsName).filter(Boolean));
    const both = redirects.find(r => blockedNames.has(dnsName(r.name)));
    if (both) {
      uiToast(bl({ en: "\"" + both.name + "\" is both blocked and redirected. Keep one of the two.", ja: "「" + both.name + "」が、ブロックとリダイレクトの両方に入っています。どちらか一方にしてください。" }), "err");
      return;
    }
    const deny = blocked.map((s) => s.trim()).filter(Boolean);
    const sinkhole = {};
    for (const r of redirects) { if (r.name && r.addr) sinkhole[r.name] = r.addr; }
    const forward_zones = forwardZones.filter((z) => z.zone && z.upstream).map((z) => ({ zone: z.zone.trim(), upstream: z.upstream.trim() }));
    const next = { deny, sinkhole, stub_ipv4: stub, ech_strip: echField.get(), forward_zones };
    const preview = bl({ en: "Blocked: ", ja: "ブロック：" }) + deny.length + " · " + bl({ en: "Redirects: ", ja: "リダイレクト：" }) + Object.keys(sinkhole).length + " · " + bl({ en: "Forward zones: ", ja: "条件付きフォワーダー：" }) + forward_zones.length + " · " + bl({ en: "Unmask ECH: ", ja: "ECH の無効化：" }) + (next.ech_strip ? bl({ en: "on", ja: "オン" }) : bl({ en: "off", ja: "オフ" }));
    const ok = await uiConfirm({ title: bl({ en: "Apply DNS filtering?", ja: "DNS フィルターを適用しますか？" }), body: bl({ en: "This takes effect immediately.", ja: "すぐに反映されます。" }), preview, confirmLabel: bl({ en: "Apply", ja: "適用" }) });
    if (!ok) return;
    try {
      const r = await apiFetch("PUT", "/admin/dns-policy", next);
      if (!r.ok) { uiToast(dnsRefusal(r), "err"); return; }
      uiToast(bl({ en: "DNS filtering applied.", ja: "DNS フィルターを適用しました。" }), "ok");
      renderDnsView(content);
    } catch (e) { uiToast(dnsRefusal({ status: 0 }), "err"); }
  });
}
