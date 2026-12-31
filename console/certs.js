"use strict";

// certs.js — the certificate MAP: every certificate in this deployment as one object each, saying where it
// is used, what is in it, and what can be done to it (replace / download-to-install / rotate / renew).
//
// Backend: GET /admin/pki/certificates per node (facts + relations + capabilities). Labels live HERE — the
// server asserts relations its own configuration establishes; this file translates them into operator terms.
// Operations reuse the existing endpoints: PUT /admin/certs/{name} (+versions/rollback),
// POST /admin/interception-intermediate/rotate, POST /admin/device-certificates/renew-all.
//
// Rebuilt 2026-07-31 from the operator's frame: "I expect a screen where I can see WHERE each certificate is
// used, WHAT it contains, and replace / disable / install it." The previous screen listed the one
// hot-reloadable listener cert per node and nothing else. docs/pki_console_certificate_map_redesign.ja.md.

const _PKIMAP_NODES = [
  { plane: undefined, label: { en: "Enforcement Edge", ja: "DSSE Edge" } },
  { plane: "control", label: { en: "Control plane", ja: "管理サーバー" } },
];

// Operator terms for the server's semantic ids. UI rules (operator, 2026-07-31): no explanatory prose, and
// never "anchor"/"pin" — a device "trusts" a certificate. Every role carries `use`: ONE fixed-grammar line
// stating who uses this and for what — the function is data, not an essay (operator, same day: "a name whose
// role I cannot tell is not a name").
// Every certificate has a short name tied to its role — "Edge Server cert", "Intercept Root CA" — used on
// every screen that mentions it. Before this, a certificate was referred to by its subject, which differs
// per deployment and reads as a machine value, so the same certificate looked like a different thing on the
// paths view than on this one.
const _PKIMAP_ROLES = {
  transport_server: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "hot", impact: { en: "Replaced in place. New connections get the new certificate; existing ones keep the old until they reconnect.", ja: "止めずに差し替えます。新しい接続から新しい証明書を使い、いまの接続は再接続するまで古い証明書のままです。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Edge Server cert", ja: "DSSE Edge のサーバー証明書" },
    section: "device",
    title: { en: "Edge identity certificate", ja: "DSSE Edge の身元を示す証明書" },
    use: { en: "Shown by the Edge to every device; a device connects only after matching it against the certificates it trusts.",
           ja: "DSSE Edge がすべての端末に提示します。端末は、自分が信頼する証明書でこれを検証できたときだけ接続します。" },
  },
  transport_anchor: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "overlap", impact: { en: "Not swapped — added alongside, then the old one is withdrawn once every device holds the new one. Swapping would cut off any device that had not caught up.", ja: "すぐに差し替えず、新しい証明書を並べて追加し、すべての端末が受け取ってから古い方を配布から外します。すぐに差し替えると、まだ受け取っていない端末が接続できなくなります。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Device Trust CA", ja: "端末が信頼する CA" },
    section: "device",
    title: { en: "Certificate devices trust", ja: "DSSE Edge を検証するための証明書" },
    use: { en: "Held by each device; what it matches the Edge's identity certificate against — this is how a device knows it reached the real Edge.",
           ja: "各端末が持つ証明書です。端末は DSSE Edge が提示する証明書をこれで検証し、つながった先が本物であることを確かめます。" },
    install: { en: "Add next to the current one in each agent's trusted certificates; never swap.",
               ja: "新しい証明書を、いまの証明書と並べて、各エージェントが信頼する証明書に追加してください。差し替えないでください。" },
  },
  device_client_ca: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "overlap", impact: { en: "Added alongside, then the old one is retired once no device presents a certificate from it.", ja: "新しい CA を並べて追加し、古い CA の証明書を使う端末がなくなってから、古い方を信頼から外します。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Device Auth CA", ja: "端末認証 CA" },
    section: "device",
    title: { en: "Device verification CA", ja: "端末の証明書を検証する CA" },
    use: { en: "Used by the Edge to check that a connecting device's certificate was properly issued.",
           ja: "接続してきた端末の証明書が正しく発行されたものかを、DSSE Edge がこれで検証します。" },
  },
  device_issuing_ca: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "reissue", impact: { en: "Every device certificate is re-issued from the new CA. Devices renew on their own schedule, or all at once from here.", ja: "すべての端末証明書を、新しい CA から発行し直します。端末はそれぞれの周期で更新します。ここから一斉に更新することもできます。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Device Issuing CA", ja: "端末証明書の発行用の CA" },
    section: "device",
    title: { en: "Device certificate issuer", ja: "端末証明書の発行元" },
    use: { en: "Every device's own certificate is issued and renewed from this CA.",
           ja: "各端末の証明書を、この CA で発行し、更新します。" },
  },
  interception_root_pending: {
    // A root on its way to endpoint trust stores. It exists on this screen so the distribution can be
    // WATCHED — the interception switch is the one operation where a machine that missed it loses every
    // site, so "how far has it reached" has to be a number an operator can see before they act.
    nick: { en: "Intercept Root CA (incoming)", ja: "傍受ルート CA（配布中）" },
    replace: { how: "redistribute", impact: {
      en: "Not in use yet. It becomes the signer only once every endpoint trusts it.",
      ja: "まだ使っていません。すべての端末が信頼してから、署名に使い始めます。" } },
    section: "interception",
    title: { en: "Interception root being distributed", ja: "配布中の傍受ルート証明書" },
    use: { en: "Being installed into endpoint trust stores. Nothing is signed under it until every endpoint has it.",
           ja: "端末の証明書ストアに配布しています。すべての端末に入るまで、このルート CA ではまだ署名しません。" },
    install: { en: "Distribute into endpoint trust stores (MDM profile / manual import).",
               ja: "MDM のプロファイルか手作業で、端末の証明書ストアに入れてください。" },
  },
  interception_root: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "redistribute", impact: { en: "Every endpoint must trust the new root BEFORE the change, or HTTPS breaks for all of them. Distribute first, then switch.", ja: "切り替える前に、すべての端末が新しいルート証明書を信頼している必要があります。信頼していない端末では、HTTPS のサイトが開けなくなります。先に配布してから切り替えてください。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Intercept Root CA", ja: "傍受ルート CA" },
    section: "interception",
    title: { en: "Interception root certificate", ja: "傍受ルート証明書" },
    use: { en: "Trusted by every steered endpoint — this trust is what lets the Edge decrypt (intercept) HTTPS.",
           ja: "ステアリングしているすべての端末が、この証明書を信頼しています。この信頼があるので、DSSE Edge は HTTPS を傍受できます。" },
    install: { en: "Distribute into endpoint trust stores (MDM profile / manual import).",
               ja: "MDM のプロファイルか手作業で、端末の証明書ストアに入れてください。" },
  },
  interception_intermediate: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "rotate", impact: { en: "Rotated in place. Sites already open keep working; new sites are signed by the new one. Endpoint trust does not change.", ja: "その場で入れ替えます。開いているサイトはそのまま使えます。新しく開くサイトからは、新しい CA で署名した証明書を使います。端末が信頼する証明書は変わりません。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Intercept Signing CA", ja: "傍受の発行用の CA" },
    section: "interception",
    title: { en: "Interception certificate signer", ja: "傍受するサイトの証明書の発行元" },
    use: { en: "Issues, on the fly, the certificate shown for each intercepted site.",
           ja: "傍受するサイトごとに、そのサイトの証明書をその場で発行します。" },
  },
  component_server: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "hot", impact: { en: "Replaced in place on the node you choose. The Console, connectors and the control plane pick it up on their next connection.", ja: "選んだサーバーで、止めずに差し替えます。Console、コネクター、管理サーバーは、次の接続から新しい証明書を使います。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Node Server cert", ja: "管理用のサーバー証明書" },
    section: "component",
    title: { en: "Management identity certificate", ja: "サーバーの身元を示す管理用の証明書" },
    use: { en: "Verified by the Console, connectors and the control plane to confirm they reached the real node.",
           ja: "Console、コネクター、管理サーバーが、本物のサーバーにつながったことをこれで検証します。" },
  },
  agent_policy_signing_key: {
    // How this one is replaced, and what happens when it is. Each certificate has a different
    // correct method — in place, overlap-then-retire, re-issue, redistribute-first — and offering the
    // same "replace" everywhere would be a button that lies about what it does.
    replace: { how: "none", impact: { en: "Cannot be replaced from here: agents accept only this key, so a new one has to reach every agent before anything signed by it will be accepted.", ja: "エージェントはこの鍵の署名しか受け付けません。新しい鍵に替えるには、先に新しい鍵をすべてのエージェントに届ける必要があります。" } },
    // A short handle, tied to the role, that an operator can say out loud and find on
    // another screen. The descriptive title says what it does; this is what it is CALLED.
    nick: { en: "Config Signing key", ja: "設定の署名鍵" },
    section: "signing",
    title: { en: "Configuration signing key", ja: "設定に署名する鍵" },
    use: { en: "Agents accept only configuration and trust material carrying this key's signature.",
           ja: "エージェントは、この鍵で署名された設定と証明書だけを受け付けます。" },
  },
};

const _PKIMAP_RELS = {
  device_transport_anchors: { en: "verified by the certificates devices trust", ja: "端末が信頼する証明書で検証" },
  device_certificates: { en: "verifies device certificates", ja: "端末証明書を検証" },
  edge_transport_client_auth: { en: "verified at the transport handshake", ja: "DSSE Edge への接続時に検証" },
  steered_endpoint_trust_stores: { en: "trusted by endpoint trust stores", ja: "端末の証明書ストアが信頼" },
  interception_root: { en: "signed by the interception root", ja: "傍受ルート CA が署名" },
  agent_pinned_signing_key: { en: "registered in every agent", ja: "すべてのエージェントに登録済み" },
  transport_server: { en: "verifies the transport server certificate", ja: "DSSE Edge のサーバー証明書を検証" },
};

const _PKIMAP_SECTIONS = [
  { id: "device", title: { en: "Device ⇄ Edge trust", ja: "端末と DSSE Edge の間の信頼" } },
  { id: "interception", title: { en: "Interception (decrypt-all)", ja: "TLS の傍受" } },
  { id: "component", title: { en: "Component certificates", ja: "管理用の証明書" } },
  { id: "signing", title: { en: "Signing keys", ja: "署名鍵" } },
];

// The separator between names listed in a sentence.
const _PKI_LIST_SEP = { en: ", ", ja: "、" };

// The working set is the default; residue (still configured, used by nothing today) is behind one toggle.
let _pkiMapShowInactive = false;


// pkiDeploymentAct answers whether THIS caller may perform a deployment-level PKI act.
//
// ★★ THE DEPLOYMENT'S PKI IS ON A SCREEN EVERY CUSTOMER SEES (2026-08-18). Certificates is in the customer's
// navigation — correctly, because an organization must be able to see the authorities that intercept it and
// register its own device CA. What it also offered them was the deployment's own material: replace the
// certificate this node serves, distribute or withdraw a transport trust anchor, rotate the interception
// signer, retire a device CA. Every one of those answers 403 for a customer, and three of them only started
// answering 403 on 2026-08-17 — before that they worked.
//
// A button that cannot work is worse than no button: it reads as a fault in their own account, on the screen
// where a customer is least able to tell the difference.
function pkiDeploymentAct() {
  return typeof answeringForTheDeployment === "function" ? answeringForTheDeployment() : true;
}

// pkiSessionMay answers whether this session holds any of the permissions an act asks for. The roles that only
// read (analyst, auditor) can open this screen and are refused every act on it, so the acts are not offered to
// them. With no Console session the permissions are unknown and the controls stay: the server still decides.
function pkiSessionMay(...wanted) {
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const held = session && session.permissions;
  if (!Array.isArray(held)) return true;
  return held.includes("*") || wanted.some((permission) => held.includes(permission));
}

// A tenant's own authorities are changed under admin.enrollment.write, or admin.tenant.admin for the tenant's
// top administrator and the operator.
function pkiTenantActAllowed() {
  return pkiSessionMay("admin.enrollment.write", "admin.tenant.admin");
}

// pkiAnsweredBy names the server that answered, in the reader's words. The server calls itself
// "region/node (control plane)" or "region/node (edge)"; the region and node names are the deployment's own
// plumbing, so the Japanese screen says which kind of server it was. Without the kind, where the question was
// asked is the best name there is.
function pkiAnsweredBy(said, asked) {
  const kind = /\((control plane|edge)\)\s*$/.exec(String(said || ""));
  if (!kind) return said ? { en: said, ja: asked.ja } : asked;
  return { en: said, ja: kind[1] === "edge" ? "DSSE Edge" : "管理サーバー" };
}

// A server's name followed by Japanese: a space after a name ending in Latin letters ("DSSE Edge で").
function pkiNodeInSentence(label) {
  const name = bl(label);
  return /[A-Za-z0-9]$/.test(name) ? name + " " : name;
}

// Why a certificate list could not be read, as words for the sentence that says so.
function pkiReadFailure(status) {
  if (status === 401) return { en: "HTTP " + status, ja: "サインインの有効期限が切れています" };
  if (status === 403) return { en: "HTTP " + status, ja: "見る権限がありません" };
  if (!status) return { en: "no answer", ja: "応答がありませんでした" };
  return { en: "HTTP " + status, ja: "サーバーが応答できませんでした" };
}

function renderCertsView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Certificates", ja: "証明書" }) }),
    ]),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読み込み" }), onClick: () => renderCertsView(content) }),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  loadCertMap(host);
}

function fmtT(s) { if (!s) return "—"; try { return window.dsseFormatTime(s); } catch (e) { return s; } }

function certDaysLeft(notAfter) {
  const end = Date.parse(notAfter);
  if (!end) return null;
  return Math.floor((end - Date.now()) / 86400000);
}

function certExpiryBadge(days) {
  if (days === null) return null;
  if (days < 0) return uiBadge(bl({ en: "EXPIRED", ja: "期限切れ" }), "off");
  if (days <= 30) return uiBadge(bl({ en: days + "d left", ja: "残り" + days + "日" }), "off");
  return uiBadge(bl({ en: days + "d left", ja: "残り" + days + "日" }), "ok");
}

// An Apple configuration profile carrying the inspection root, generated here from the same public PEM the
// download button offers — the "install" verb for endpoint trust stores, with no server round-trip.
function pkiDownloadMobileconfig(item) {
  const b64 = (item.pem || "").replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "");
  const cn = shortSubject(item.subject || "DSSE Inspection Root");
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  // ★ ONE PROFILE PER ROOT, NAMED BY THE ROOT. macOS replaces an installed profile with one of the same
  // identifier. With a fixed identifier, the profile for the root an organization is MOVING TO replaced the one
  // for the root still in use — each carries one certificate — and every inspected site failed on that Mac
  // before the switch. The identifier carries the root's fingerprint, so the two sit side by side, and the
  // same root downloaded twice is still the same profile.
  const mark = pkiProfileMark(item, b64);
  // ★ FOR THE WHOLE MAC (2026-12-05, the lab). Without PayloadScope a profile opened by hand installs for the
  // signed-in user only: the root lands in that user's keychain with that user's trust, and the agent — a root
  // process, reading the user, admin and system domains as root — reported the incoming root NOT_IN_TRUST_STORE,
  // so the rotation's readiness never counted that Mac. System puts it in the System keychain for every account,
  // as the package's own profiles do, and asks for an administrator to install it.
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>${esc(cn)}.cer</string>
      <key>PayloadContent</key><data>${b64}</data>
      <key>PayloadDescription</key><string>${esc(cn)}</string>
      <key>PayloadDisplayName</key><string>${esc(cn)}</string>
      <key>PayloadIdentifier</key><string>example.dsse.inspection-root.${mark}.cert</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>${crypto.randomUUID().toUpperCase()}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key><string>${esc(cn)}</string>
  <key>PayloadIdentifier</key><string>example.dsse.inspection-root.${mark}</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadScope</key><string>System</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>${crypto.randomUUID().toUpperCase()}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`;
  const blob = new Blob([xml], { type: "application/x-apple-aspen-config" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "inspection-root-" + mark + ".mobileconfig";
  a.click();
  URL.revokeObjectURL(a.href);
}

// pkiProfileMark names a root in a profile identifier: the start of its SHA-256 when the server gave one, and
// otherwise a number worked out from the certificate itself, so that the same root always gets the same mark.
function pkiProfileMark(item, b64) {
  const sha = String((item && item.sha256) || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  if (sha.length >= 16) return sha.slice(0, 16);
  let h = 2166136261;
  for (let i = 0; i < b64.length; i++) { h ^= b64.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return "c" + h.toString(16).padStart(8, "0");
}

// Install = download the public material with a filename that says what it is.
function pkiDownloadPEM(item) {
  const base = (item.role || "certificate") + (item.sha256 ? "-" + item.sha256.slice(0, 12) : "");
  const blob = new Blob([item.pem || ""], { type: "application/x-pem-file" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = base + ".pem";
  a.click();
  URL.revokeObjectURL(a.href);
}

// Per-anchor device trust (adoption, assertions, the withdrawal gate) and the signing key's custody — the
// two retired screens' unique content, joined onto the map's cards (operator decision 2026-07-31: one page).
// A refusal an operator reads at the moment they are blocked. The server sends a code and the names the
// sentence needs; the wording lives here, in the language the screen is in. An unknown code falls back to
// the server's own sentence — a refusal that cannot be phrased must still be readable, never blank.
const _PKIGATE_REASONS = {
  trust_set_fixed_at_startup: { en: "This node's trust set is fixed at startup.", ja: "このサーバーでは、信頼する証明書が起動時に固定されています。" },
  last_certificate:           { en: "This is the last one — withdrawing it leaves nothing to verify the Edge.", ja: "これが最後の1枚です。外すと、DSSE Edge を検証できる証明書がなくなります。" },
  not_measurable:             { en: "Device trust cannot be measured on this node.", ja: "このサーバーでは、端末がどの証明書を信頼しているかを確かめられません。" },
  served_certificate_unreadable: { en: "The certificate this Edge presents cannot be read, so this cannot be judged.", ja: "この DSSE Edge が提示している証明書を読み込めないため、外してよいかを判定できません。" },
  none_verifies_served:       { en: "Nothing left would verify the certificate the Edge presents. Replace the Edge's certificate first.", ja: "残る証明書では、DSSE Edge が提示している証明書を検証できません。先に DSSE Edge の証明書を差し替えてください。" },
  no_single_certificate_does_both: { en: "No remaining certificate is both trusted by every device and able to verify the Edge. Not confirmed: ", ja: "残る証明書の中に、すべての端末が信頼していて、しかも DSSE Edge を検証できるものがありません。確かめられていない端末：" },
  device_ca_set_fixed_at_startup: { en: "This node's device-trust set is fixed at startup.", ja: "このサーバーでは、端末を検証する CA が起動時に固定されています。" },
  unknown_fingerprint:        { en: "No certificate here has that fingerprint.", ja: "指定したフィンガープリントの証明書は、ここにありません。" },
  last_device_ca:             { en: "This is the last one — no device certificate could be verified at all.", ja: "これが最後の1枚です。外すと、端末証明書を1枚も検証できなくなります。" },
  no_enrolled_device:         { en: "There is no enrolled device to measure against.", ja: "確かめられる登録済みの端末がありません。" },
  still_presented_by:         { en: "Still in use by: ", ja: "この CA の証明書をまだ使っている端末：" },
  unseen_since_start:         { en: "Not seen since this node started, so what they use is unknown: ", ja: "このサーバーの起動後に接続がなく、どの証明書を使っているか分からない端末：" },
};

// The phrases that need names end with their own separator, so the names simply follow.
function pkiGateReason(code, fallbackText, params) {
  const phrase = _PKIGATE_REASONS[code];
  if (!phrase) return fallbackText || "";
  return bl(phrase) + (params || []).join(bl(_PKI_LIST_SEP));
}

let _pkiAnchorScope = null;
let _pkiMapAnchorInfo = {};
// What devices declined to trust. Carried late by construction — a refusal cannot travel over the
// connection it caused to fail — so this is history, not a live status, and the rows say which.
let _pkiRefusals = [];
// The three facts the paths screen held that live nowhere else: what checks each credential, how long past
// expiry the recovery address still renews, and the TLS connections this node makes whose certificate
// belongs to somebody else. Everything else that screen showed was these certificates, indexed by
// connection instead of by certificate — the same facts twice, which is why it is gone.
let _pkiExternal = [];
// A rotation in progress, and what it is waiting for. This was a screen of its own; it was empty whenever
// nothing was happening, and every act it offered already existed here. What it uniquely held was the
// ORDER — which step is next and why the one after it is blocked — so that moved onto the certificates the
// rotation is about.
let _pkiOperation = null;
let _pkiPathFacts = {};
let _pkiMapCustody = null;
// What the control plane says about whether this organization HAS an interception authority. Separate from
// _pkiMapCustody, which is what its traffic is inspected UNDER — only an Edge can answer that.
let _pkiTenantInterception = null;
let _pkiTransportAuthority = null;
// ★★★ THE OTHER TWO TIERS HAD NO SCREEN AT ALL (2026-08-22, measured by walking the Console). Fourteen acts
// exist for an organization's three authorities; this file called three of them. Every rotation, every way
// back, and everything about device identity and interception was API-only — which on this product means it
// did not exist, because an operator does not have a terminal.
let _pkiDeviceAuthority = null;
let _pkiInterceptionAuthority = null;
// What each movement is WAITING FOR, from the Edge that sees handshakes. The control plane holds the
// authority; only an Edge can say who has adopted, so these are read from the enforcement plane.
let _pkiTenantCAs = [];
let _pkiNameRename = null;
let _pkiInterceptionRotation = null;
// The customer tenants a device CA that belongs to no tenant can be placed with, read only for the operator
// answering for the deployment (pkiReadCustomerTenants). null until read, or when it could not be read.
// pkiOrganizationName is the organization a card belongs to, as a person reads it. The server answers the id as
// the name for an organization that was never given one; the operator's own is then "Your organization", any
// other "Unnamed tenant" (2026-12-14: the operator view printed "Tenant tenant_default").
function pkiOrganizationName(item) {
  const id = String((item && item.tenant_id) || "").trim();
  const named = String((item && item.tenant_display_name) || "").trim();
  if (named && named !== id) return named;
  const own = String((typeof idpSession !== "undefined" && idpSession && idpSession.tenant_id) || "").trim();
  if (id && own && id === own && typeof signedInAsOperator === "function" && signedInAsOperator()) {
    return bl({ en: "Your organization", ja: "自社" });
  }
  return bl({ en: "Unnamed tenant", ja: "名前のないテナント" });
}

let _pkiCustomerTenants = null;

// pkiReadCustomerTenants is the deployment's customer tenants: never the operator's own organization
// (is_operator), which holds no devices by design. A 403 is answered with an empty list, because listing tenants
// and acting inside another tenant need the same right (admin.tenant.admin): a session that cannot list them
// cannot place a CA with any of them either. null when the list could not be read for any other reason.
async function pkiReadCustomerTenants() {
  let r;
  try { r = await apiFetch("GET", "/admin/tenants"); } catch (e) { return null; }
  if (r && r.status === 403) return [];
  const rows = r && r.ok && r.body && Array.isArray(r.body.tenants) ? r.body.tenants : null;
  return rows ? rows.filter((t) => t && typeof t === "object" && t.tenant_id && !t.is_operator) : null;
}

// Just after a tenant is made, the deployment is still preparing what its devices are told to trust, and says 503 to the
// question for some seconds. The screen asks again by itself; only when that does not end is it a failure.
const _PKI_READ_AGAIN_MS = 3000, _PKI_READ_AGAIN_TIMES = 10;
async function loadCertMap(host, again = 0) {
  if (!again) uiState(host, "loading");
  const current = freshRender(host);

  _pkiMapAnchorInfo = {}; _pkiMapCustody = null; _pkiTenantInterception = null; _pkiRefusals = []; _pkiTransportAuthority = null;
  _pkiDeviceAuthority = null; _pkiInterceptionAuthority = null;
  _pkiNameRename = null; _pkiInterceptionRotation = null;
  _pkiTenantCAs = []; _pkiOperation = null; _pkiExternal = []; _pkiPathFacts = {}; _pkiAnchorScope = null;
  _pkiCustomerTenants = null;
  const failedReads = new Set();
  let notReadyYet = true;
  const readExtra = async (path, unused, plane) => {
    try {
      const r = await apiFetch("GET", path, unused, plane);
      // A CP deliberately refuses the Edge-only intermediate view; the authority is read below.
      if (path === "/admin/interception-intermediate" && r.status === 409) return r;
      if (r.status === 503) { failedReads.add(path); throw null; }
      if (!r.ok || !r.body || typeof r.body !== "object" || Array.isArray(r.body)) throw new Error();
      if (/^\/admin\/tenant-(transport|device|interception)-authority/.test(path) && typeof r.body.has_authority !== "boolean") throw new Error();
      return r;
    } catch (e) { if (e !== null) notReadyYet = false; failedReads.add(path); throw e; }
  };
  const extras = Promise.all([
    readExtra("/admin/tenant-cas").then((r) => {
      const rows = r.body.tenant_cas || r.body.cas || r.body.items;
      if (!Array.isArray(rows)) { failedReads.add("/admin/tenant-cas"); return; }
      _pkiTenantCAs = rows;
    }).catch(() => {}),
    readExtra("/admin/pki/operations").then((r) => {
      _pkiOperation = (r.ok && r.body && r.body.in_flight) ? r.body : null;
    }).catch(() => {}),
    readExtra("/admin/pki/paths").then((r) => {
      const paths = (r.ok && r.body && r.body.paths) || [];
      _pkiExternal = paths.filter((p) => p.external);
      _pkiPathFacts = {};
      paths.forEach((p) => {
        if (!p.server_cert_id) return;
        const f = _pkiPathFacts[p.server_cert_id] || {};
        if (p.client_auth_verified_by) f.verifiedBy = p.client_auth_verified_by;
        if (p.recovery_window_hours) f.recoveryHours = p.recovery_window_hours;
        _pkiPathFacts[p.server_cert_id] = f;
      });
    }).catch(() => {}),
    readExtra("/admin/pki/trust-refusals").then((r) => {
      if (r.ok && r.body && r.body.refusals) _pkiRefusals = r.body.refusals;
    }).catch(() => {}),
    readExtra("/admin/transport-trust-anchors").then((r) => {
      if (r.ok && r.body && r.body.anchors) r.body.anchors.forEach((a) => { _pkiMapAnchorInfo[a.sha256] = a; });
      // The reader has to be told when the decision counts machines this screen cannot name — otherwise an
      // empty list reads as an empty fleet, and a refusal naming machines they have never seen is unexplainable.
      if (r.ok && r.body) _pkiAnchorScope = r.body;
    }).catch(() => {}),
    readExtra("/admin/interception-intermediate").then((r) => {
      if (r.ok && r.body) _pkiMapCustody = r.body;
    }).catch(() => {}),
    // ★★★ AND THE ONE THE CONTROL PLANE ANSWERS (2026-09-03, the operator's report that this screen did not
    // match reality — and it disagreed with ITSELF, one card naming the organization's root in use and the
    // next saying its authority "could not be determined from this node", offering to load one).
    //
    // The card above reads /admin/interception-intermediate, and a control plane REFUSES that by design,
    // naming the remedy in the refusal: "that is an EDGE's answer … the authority itself is at
    // /admin/tenant-interception-authority". The screen treated the refusal as a failed fetch and fell
    // through to its unknown branch — so the instruction in the refusal was read by nobody.
    readExtra("/admin/tenant-interception-authority", undefined, "control").then((r) => {
      if (r.ok && r.body) _pkiTenantInterception = r.body;
    }).catch(() => {}),
    // ★ ON THE CONTROL PLANE, because that is where the authority is. Asked of an Edge this answers "this
    // organization has none" — truthfully about that node, and wrongly about the organization, which would
    // hide the control on exactly the screen it belongs to.
    readExtra("/admin/tenant-transport-authority", undefined, "control").then((r) => {
      if (r.ok && r.body) _pkiTransportAuthority = r.body;
    }).catch(() => {}),
    readExtra("/admin/tenant-device-authority?readiness=1", undefined, "control").then((r) => {
      if (r.ok && r.body) _pkiDeviceAuthority = r.body;
    }).catch(() => {}),
    readExtra("/admin/tenant-interception-authority", undefined, "control").then((r) => {
      if (r.ok && r.body) _pkiInterceptionAuthority = r.body;
    }).catch(() => {}),
    // ★ FROM AN EDGE, because only an Edge sees a handshake. Asked of the control plane these answer nothing,
    // and a screen that showed that would offer the destructive half of every movement with no evidence.
    readExtra("/admin/transport-name-rename").then((r) => {
      if (r.ok && r.body) _pkiNameRename = r.body;
    }).catch(() => {}),
    readExtra("/admin/interception-authority-rotation").then((r) => {
      if (r.ok && r.body) _pkiInterceptionRotation = r.body;
    }).catch(() => {}),
    // The tenants an unattributed device CA can be placed with. Not one of the reads above: a list this screen
    // cannot read takes away the one button that needs it, not every change on the map.
    pkiDeploymentAct() ? pkiReadCustomerTenants().then((tenants) => { _pkiCustomerTenants = tenants; }) : null,
  ]);

  const results = await Promise.all(_PKIMAP_NODES.map(async (node) => {
    try {
      const r = await apiFetch("GET", "/admin/pki/certificates", undefined, node.plane);
      if (!r.ok) return { node, error: bl(pkiReadFailure(r.status)), status: r.status };
      if (!r.body || !Array.isArray(r.body.items) || r.body.items.some((item) => !item || typeof item !== "object" || Array.isArray(item))) {
        return { node, error: bl({ en: "Invalid certificate list", ja: "証明書の一覧の形式が正しくありません" }) };
      }
      // ★★★ THE LABEL COMES FROM WHAT ANSWERED, NOT FROM WHERE WE ASKED (2026-09-05, measured). This screen
      // asks two addresses and calls one "Enforcement Edge"; on a deployment whose console front door
      // proxies both to the same node, it received the control plane's certificates twice and labelled half
      // of them as the Edge's. The Edge's own transport certificate, its transport anchors and the
      // organization's interception root were on no screen, and nothing said they were missing.
      // ★ AND IN THE READER'S WORDS (2026-12-12, found writing the help). The Japanese screen printed the
      // server's own name for itself, "region-a/node-a (control plane)", on badges and in sentences.
      const said = (r.body && r.body.measured_on) || "";
      return { node, items: (r.body && r.body.items) || [], measuredOn: said,
               label: pkiAnsweredBy(said, node.label) };
    } catch (e) {
      return { node, error: bl(pkiReadFailure(0)) };
    }
  }));

  await extras;
  if (results.every((x) => x.error)) {
    if (!current()) return;
    // A refusal can mean a missing read scope, expired sign-in, or missing delegation.
    // Do not diagnose delegation from the HTTP status alone.
    const refused = results.every((x) => x.status === 403 || x.status === 401);
    uiState(host, "error", refused
      ? bl({ en: "You cannot read this tenant's certificates. Check your sign-in, certificate read permissions, and the tenant's management delegation.",
             ja: "このテナントの証明書を読み込めませんでした。サインインの状態、証明書を見る権限、テナントから運用を任されているかを確かめてください。" })
      : bl({ en: results.map((x) => x.error).join(" / "),
             ja: "証明書の一覧を読み込めませんでした（" + [...new Set(results.map((x) => x.error))].join("、") + "）。" }), {
      label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadCertMap(host),
    });
    return;
  }

  if (!current()) return;
  if (failedReads.size) {
    const waiting = notReadyYet && again < _PKI_READ_AGAIN_TIMES;
    renderPartialCertList(host, results, waiting);
    if (waiting) setTimeout(() => { if (current() && host.isConnected !== false) loadCertMap(host, again + 1); }, _PKI_READ_AGAIN_MS);
    return;
  }
  host.innerHTML = "";

  results.filter((x) => x.error).forEach(({ node, error }) => {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: bl(node.label) + " could not be reached (" + error + ") — its certificates are unknown, not fine.",
      ja: pkiNodeInSentence(node.label) + "から証明書を読み込めませんでした（" + error + "）。証明書の状態は分かりません。問題がないという意味ではありません。" }) }));
  });

  // Same material on both nodes is one fact, not two rows: merge by fingerprint, keep both node labels.
  // Active if ANY node still uses it.
  const merged = [];
  const byKey = {};
  const seenNodes = new Set();
  const seenLabels = [];
  results.forEach(({ node, items, measuredOn, label }) => {
    // Two addresses that reached the same machine are one machine. Its certificates are listed once, under
    // the name it gave, rather than twice under two plane names it did not claim.
    if (measuredOn && seenNodes.has(measuredOn)) return;
    if (measuredOn) { seenNodes.add(measuredOn); seenLabels.push(label || node.label); }
    const named = Object.assign({}, node, label ? { label } : {});
    (items || []).forEach((item) => {
      const key = item.role + ":" + (item.sha256 || item.id);
      if (byKey[key]) { byKey[key].nodes.push(named); byKey[key].active = byKey[key].active || item.active; return; }
      const row = { item, nodes: [named], active: !!item.active };
      byKey[key] = row;
      merged.push(row);
    });
  });
  // ★ AND IF ONLY ONE MACHINE ANSWERED, THE SCREEN SAYS SO RATHER THAN IMPLYING IT SAW EVERY NODE.
  if (seenNodes.size === 1) {
    const only = seenLabels[0];
    host.appendChild(el("p", { class: "ui-view-desc", title: [...seenNodes][0], text: bl({
      en: "One machine answered (" + [...seenNodes][0] + "). Certificates held only by another node — an "
        + "Edge's transport certificate, its trust anchors, an organization's inspection root — are not on "
        + "this screen.",
      ja: "応答したサーバーは1台だけです（" + (only ? only.ja : "") + "）。ほかのサーバーだけが持つ証明書"
        + "（DSSE Edge のサーバー証明書、端末が DSSE Edge を検証するための証明書、テナントの傍受ルート証明書）は、"
        + "この画面に表示されていません。" }) }));
  }

  const inactiveCount = merged.filter((r) => !r.active).length;
  if (inactiveCount) {
    host.appendChild(el("div", { style: "margin-bottom:10px" }, [
      el("button", { class: "ui-btn ui-btn-sm",
        text: _pkiMapShowInactive
          ? bl({ en: "Hide unused (" + inactiveCount + ")", ja: "未使用の証明書を隠す（" + inactiveCount + "件）" })
          : bl({ en: "Show unused (" + inactiveCount + ")", ja: "未使用の証明書を表示（" + inactiveCount + "件）" }),
        onClick: () => { _pkiMapShowInactive = !_pkiMapShowInactive; loadCertMap(host); } }),
    ]));
  }

  _PKIMAP_SECTIONS.forEach((section) => {
    const rows = merged.filter((r) => (_PKIMAP_ROLES[r.item.role] || {}).section === section.id)
      // ★★ "NOBODY OWNS THIS" IS NOT "NOTHING USES THIS" (2026-08-19). An unattributed device-trust CA was
      // collapsed under "unused" like any leftover — so the one row an operator must act on, a CA that admits
      // devices which then resolve to no organization, sat behind a toggle with the badge naming the problem
      // behind it too. Verified by putting one on the lab: card, badge and act were all hidden by default.
      //
      // Filtered here rather than by calling it active: `active` is what the RETIRE act is gated on (a CA some
      // device still presents must not be retirable), and making an unowned CA look active would take the
      // withdrawal away — which the first version of this change did, and the screen showed it.
      .filter((r) => r.active || r.item.owner_unknown || _pkiMapShowInactive);
    // ★★ THE SECTION WAS HIDDEN FROM EXACTLY THE PEOPLE WHO NEEDED IT (2026-08-18). Sections render only when
    // they already hold a certificate — so a tenant with no interception authority of its own, whose traffic is
    // therefore REFUSED rather than inspected, saw no interception section at all, and with it no way to load
    // one. The same shape as the device-CA gap next door: the screen exists, works, and disappears in the one
    // state it was built for.
    // ...and only when that control will actually render. An operator answering for the whole deployment is
    // not in a tenant, so an empty section would be a heading over nothing.
    const sectionHasSetupControl = (section.id === "device" || section.id === "interception") && !pkiDeploymentAct();
    if (!rows.length && !sectionHasSetupControl) return;
    const heading = [el("h3", { class: "ui-view-title", style: "font-size:15px; margin:18px 0 8px", text: bl(section.title) })];
    // The same act used to sit on the section heading as well. One act, one place — on the certificate it
    // changes.
    host.appendChild(el("div", { style: "display:flex; align-items:center" }, heading));
    if (section.id === "device") host.appendChild(tenantDeviceCAControl(host));
    if (section.id === "device") {
      host.appendChild(tenantTransportAuthorityControl(host));
      // The other two movements of the same tier, in the order an operator meets them: what devices dial,
      // and what issues them. See pkiMovementCard — three authorities, one shape.
      host.appendChild(tenantNameControl(host));
      host.appendChild(tenantDeviceAuthorityControl(host));
    }
    if (section.id === "interception") host.appendChild(tenantInterceptionControl(host));
    if (section.id === "interception") host.appendChild(tenantInterceptionCAControl(host));
    if (section.id === "device" && _pkiOperation) {
      const stages = _pkiOperation.stages || [];
      const next = stages.find((st) => st.key === _pkiOperation.next_stage) || stages.find((st) => !st.done);
      const names = { distribute: { en: "Distribute it alongside the current one", ja: "いまの証明書と並べて配布する" },
                      adopt: { en: "Wait until every device holds it", ja: "すべての端末が受け取るまで待つ" },
                      switch: { en: "Switch the Edge onto it", ja: "DSSE Edge を新しい証明書に切り替える" },
                      retire: { en: "Withdraw the others", ja: "ほかの証明書を配布から外す" } };
      host.appendChild(el("div", { class: "ui-card", style: "margin-bottom:10px" }, [
        el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" }, [
          uiBadge(bl({ en: "rotation in progress", ja: "入れ替え中" }), "warn"),
          el("strong", { text: bl({ en: "Next: ", ja: "次の手順：" }) +
            (next && names[next.key] ? bl(names[next.key]) : "—") }),
          next && next.blocked
            ? el("span", { class: "ui-view-desc", title: next.blocked, text: pkiStageBlockedText(next.blocked) })
            : null,
          // Ending the tracking is the operator's (admin.certs.write, deployment material); a tenant was offered
          // it and refused, and the answer was not read at all, so a refusal looked like nothing happening.
          pkiDeploymentAct() ? el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Stop tracking", ja: "入れ替えの追跡をやめる" }),
            onClick: async () => {
              const r = await apiFetch("DELETE", "/admin/pki/operations");
              if (!r || !r.ok) { pkiRefused(r); return; }
              loadCertMap(host);
            } }) : null,
        ].filter(Boolean)),
      ]));
    }
    rows.forEach((row) => host.appendChild(certMapCard(row, host)));
  });

  // TLS this node depends on whose certificate belongs to someone else — sign-in, the region link, the log
  // store, the archive. Nothing here can be replaced from this product, and that is exactly why they are
  // listed: an expiry on any of them takes a function down, and until now they appeared on no screen an
  // operator would think to check.
  if (_pkiExternal.length) {
    host.appendChild(el("h3", { class: "ui-view-title", style: "font-size:15px; margin:18px 0 8px",
      text: bl({ en: "Managed outside this product", ja: "この製品の外で管理している証明書" }) }));
    host.appendChild(el("table", { class: "ui-table" }, el("tbody", {}, _pkiExternal.map((p) => {
      const names = { identity_provider: { en: "Signing users in", ja: "ユーザーのサインイン" },
                      region_mesh: { en: "Talking to other regions", ja: "ほかのリージョンとの通信" },
                      hot_store: { en: "Storing logs", ja: "ログの保存先" },
                      cold_archive: { en: "Long-term log archive", ja: "ログの長期保管先" } }[p.id];
      const addrs = (p.addresses || []).filter(Boolean);
      // Whether this link is TLS at all — the question the section is FOR. A plain-HTTP dependency listed on
      // a certificates screen without a word implies a certificate it does not have; see the server note on
      // pkiPath.Encrypted for the three states and why the third is stated rather than guessed.
      const enc = p.encrypted === "no"
        ? uiBadge(bl({ en: "not encrypted — no certificate here", ja: "暗号化なし（証明書はありません）" }), "warn")
        : p.encrypted === "yes"
          ? uiBadge(bl({ en: "TLS", ja: "TLS" }), "ok")
          : uiBadge(bl({ en: "not stated by its address", ja: "アドレスからは分かりません" }), "off");
      return el("tr", {}, [
        el("td", {}, uiBadge(bl({ en: "external", ja: "外部で管理" }), "off")),
        el("td", {}, el("strong", { text: names ? bl(names) : p.id })),
        el("td", { class: "ui-view-desc", style: "word-break:break-all",
          text: addrs.length > 2 ? bl({ en: addrs.length + " endpoints", ja: "接続先" + addrs.length + "件" }) : addrs.join(" / ") }),
        el("td", {}, enc),
      ]);
    }))));
  }
}

// Inventory is independently readable. Missing authority/adoption information must not hide it,
// or enable controls that would infer "no authority" or "safe to retire" from missing evidence.
function renderPartialCertList(host, results, waiting = false) {
  host.innerHTML = "";
  if (waiting) host.appendChild(el("p", { class: "ui-state", role: "status", text: bl({
    en: "Some certificate information is not ready yet. This page reads it again by itself. Changes are unavailable until then.",
    ja: "証明書に関する情報の一部は、まだ準備中です。この画面が自動で読み込み直します。それまで変更はできません。" }) }));
  else host.appendChild(el("p", { class: "ui-state ui-state-error", role: "status", text: bl({
    en: "Some certificate information could not be read. Available certificates are listed below. Changes are unavailable until the missing information can be read.",
    ja: "証明書に関する情報の一部を読み込めませんでした。読み込めた証明書を下に表示します。足りない情報を読み込めるまで、変更はできません。" }) }));
  host.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadCertMap(host) }));
  const seen = new Set();
  results.forEach(({ node, items, error, measuredOn, label }) => {
    if (measuredOn && seen.has(measuredOn)) return;
    if (measuredOn) seen.add(measuredOn);
    host.appendChild(el("h3", { class: "ui-view-title", text: bl(label || node.label) }));
    if (error) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "This node's certificates could not be read. Their state is unknown.",
        ja: "このサーバーの証明書を読み込めませんでした。状態は分かりません。" }) }));
      return;
    }
    if (!items.length) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "This node reported no certificates.", ja: "このサーバーから届いた証明書の一覧は空でした。" }) }));
      return;
    }
    const headers = [{ en: "Certificate", ja: "証明書" }, { en: "Name", ja: "名前" },
      { en: "Expires", ja: "有効期限" }, { en: "SHA-256 fingerprint", ja: "SHA-256 フィンガープリント" }];
    host.appendChild(el("table", { class: "ui-table" }, [
      el("thead", {}, el("tr", {}, headers.map((h) => el("th", { text: bl(h) })))),
      el("tbody", {}, items.map((item) => el("tr", {}, [
        el("td", { text: _PKIMAP_ROLES[item.role] ? bl(_PKIMAP_ROLES[item.role].title) : item.role || "—" }),
        el("td", { text: item.subject || item.id || "—" }),
        el("td", { text: item.not_after ? uiWhen(item.not_after) : "—" }),
        el("td", { style: "overflow-wrap:anywhere", text: item.sha256 || "—" }),
      ]))),
    ]));
  });
}

// One certificate, one card: identity line, where-used line, contents, actions.
function certMapCard(row, host) {
  const item = row.item;
  const meta = _PKIMAP_ROLES[item.role] || { title: { en: item.role, ja: item.role }, what: { en: "", ja: "" } };
  const days = item.not_after ? certDaysLeft(item.not_after) : null;

  const head = el("div", { style: "display:flex; align-items:center; gap:10px; margin-bottom:4px; flex-wrap:wrap" }, [
    el("strong", { text: meta.nick ? bl(meta.nick) : bl(meta.title) }),
    meta.nick ? el("span", { class: "ui-view-desc", text: bl(meta.title) }) : null,
    certExpiryBadge(days),
    item.count ? uiBadge(bl({ en: item.count + " device(s) issued", ja: item.count + "台に発行済み" }), "ok") : null,
    // Chain length answered no question an operator has: how many certificates are in a file is a fact
    // about the file.
    null,
    item.self_signed ? uiBadge(bl({ en: "self-signed", ja: "自己署名" }), "off") : null,
    // ★ A device-trust CA the registry cannot place. It still admits devices, and a device admitted through it
    // resolves to no tenant — so it is named here rather than left as a blank column. Withdrawal is not
    // automatic: a machine may hold a certificate from this CA, and removing it locks that machine out.
    item.owner_unknown ? uiBadge(bl({ en: "no tenant — place or withdraw", ja: "どのテナントにも割り当てていません。割り当てるか、信頼から外してください。" }), "warn") : null,
    !row.active ? uiBadge(bl({ en: "unused", ja: "未使用" }), "off") : null,
    // The node, only when more than one serves this certificate; with one it repeats the deployment.
  ].concat(row.nodes.length > 1 ? row.nodes.map((n) => uiBadge(bl(n.label), "off")) : []).filter(Boolean));

  // WHERE USED — composed from the server's relations, never guessed.
  const usedBits = [];
  if (item.presented_at && item.presented_at.length) {
    // Same rule as the paths view: 0.0.0.0 is where a process listens, not somewhere anything connects.
    const at = item.presented_at.map((a) => uiListen(a)).join(", ");
    usedBits.push(bl({ en: "Presented at: " + at, ja: "提示している場所：" + at }));
  }
  (item.verified_by || []).forEach((rel) => {
    const t = _PKIMAP_RELS[rel];
    if (t) usedBits.push(bl(t));
  });
  (item.verifies || []).forEach((rel) => {
    const t = _PKIMAP_RELS[rel];
    if (t) usedBits.push(bl(t));
  });
  if (item.bundle_serial) {
    usedBits.push(bl({ en: "distribution serial " + item.bundle_serial, ja: "配布番号：" + item.bundle_serial }));
  }

  const children = [
    head,
    meta.use ? el("div", { style: "margin-top:4px; font-size:13px", text: bl(meta.use) }) : null,
    usedBits.length ? el("div", { class: "ui-view-desc", style: "margin-top:4px; font-size:12.5px", text: usedBits.join(" · ") }) : null,
  ];

  const pathFact = _pkiPathFacts[item.id] || {};
  if (pathFact.verifiedBy || pathFact.recoveryHours) {
    const bits = [];
    if (pathFact.verifiedBy) {
      bits.push(bl({ en: "The far end is checked against ", ja: "接続してくる側の証明書を " }) +
        uiCertName(pathFact.verifiedBy) + bl({ en: "", ja: " で検証します" }));
    }
    if (pathFact.recoveryHours) {
      // "Renew for 720h past expiry" states a mechanism. What an operator needs to know is which machines
      // it saves: the ones that were switched off when their certificate ran out.
      const days = Math.round(pathFact.recoveryHours / 24);
      bits.push(bl({
        en: "A device switched off when its certificate expired can still come back on its own, for " + days + " days",
        ja: "証明書の期限が切れたときに電源が入っていなかった端末も、期限が切れてから" + days + "日以内なら自動で復帰できます" }));
    }
    children.push(el("div", { class: "ui-view-desc", style: "margin-top:6px; font-size:12.5px",
      text: bits.join(" · ") }));
  }

  // Whether this one may be removed yet, and if not what is holding it. Same shape as the transport
  // anchor's: one question, answered the same way wherever it is asked.
  if (item.role === "device_client_ca" && !item.can_retire &&
      (item.retire_blocked_reason || item.retire_blocked_code)) {
    children.push(el("div", { class: "ui-view-desc", style: "margin-top:6px" },
      el("span", { text: bl({ en: "Cannot be retired yet: ", ja: "まだ信頼から外せません。" }) +
        pkiGateReason(item.retire_blocked_code, item.retire_blocked_reason, item.retire_blocked_params) })));
  }

  // Who is known to trust this certificate. For the interception root this is the fact that decides whether
  // it can ever be switched: without it a switch is blind, and a blind switch breaks every site at once on
  // any machine that missed the distribution.
  if ((item.trusted_by || []).length || (item.not_reporting || []).length) {
    const trusted = item.trusted_by || [];
    const silent = item.not_reporting || [];
    children.push(el("div", { style: "margin-top:8px; font-size:13px" }, [
      uiBadge(bl({ en: trusted.length + " of " + (trusted.length + silent.length) + " confirmed",
                   ja: trusted.length + "/" + (trusted.length + silent.length) + "台を確認済み" }),
        silent.length ? "off" : "ok"),
      trusted.length
        ? el("span", { class: "ui-view-desc", style: "margin-left:8px",
            text: bl({ en: "holds it: ", ja: "信頼している端末：" }) + trusted.join(bl(_PKI_LIST_SEP)) })
        : null,
      silent.length
        ? el("span", { class: "ui-view-desc", style: "margin-left:8px",
            title: bl({ en: "Not reported is not the same as not trusted.",
                        ja: "報告がないことは、信頼していないという意味ではありません。" }),
            text: bl({ en: "not reported: ", ja: "報告のない端末：" }) + silent.join(bl(_PKI_LIST_SEP)) })
        : null,
    ].filter(Boolean)));
  }

  // How this certificate is replaced, always stated — including when the answer is "not from here". A card
  // that simply omits the control leaves an operator unable to tell a missing capability from a missing
  // button, and both look like the product cannot do it.
  if (meta.replace) {
    const how = {
      hot:           { en: "Replaced in place", ja: "止めずに差し替え" },
      overlap:       { en: "Added first, old one withdrawn after", ja: "先に追加し、あとで古い方を外す" },
      reissue:       { en: "Re-issued to every device", ja: "すべての端末に再発行" },
      redistribute:  { en: "Distributed to endpoints first", ja: "先に端末へ配布" },
      rotate:        { en: "Rotated in place", ja: "その場で入れ替え" },
      none:          { en: "Not from this screen", ja: "この画面からは入れ替えられません" },
    }[meta.replace.how];
    children.push(el("div", { style: "margin-top:8px; font-size:13px" }, [
      uiBadge(bl(how), meta.replace.how === "none" ? "off" : "ok"),
      el("span", { class: "ui-view-desc", style: "margin-left:8px", text: bl(meta.replace.impact) }),
    ]));
  }

  // What the node concluded about this certificate when it started. A certificate the fleet will refuse can
  // be put in place by redeploying, and that path was unguarded until 2026-08-01; saying it only in a log
  // would repeat the failure this screen exists to prevent.
  if (item.startup_problem) {
    // The server's own sentence already opens with "devices would refuse this certificate:" — adding the
    // label again rendered the warning twice over ("Devices would refuse this certificate: devices would
    // refuse…"). Keep the label only for a problem that does not carry it.
    const alreadyLabelled = /would refuse this certificate/i.test(item.startup_problem);
    children.push(el("div", { class: "ui-state ui-state-error", style: "margin-top:8px" }, [
      el("span", { text: (alreadyLabelled ? "" : bl({
        en: "Devices would refuse this certificate: ", ja: "端末はこの証明書を受け付けません：" })) + item.startup_problem }),
    ]));
  }

  // CONTENTS — the fields a replacement can get wrong, always visible.
  // A distinguished name, a 64-character fingerprint and a machine timestamp are all correct data and none
  // of them is readable as-is. The name is the CN; the tenant gets its own line when it says something
  // the name does not; the fingerprint shows enough to compare and copies in full.
  const fields = [];
  if (item.subject) {
    fields.push([bl({ en: "Name", ja: "名前" }), uiCertName(item.subject)]);
    // ★★ WHOSE IT IS COMES FROM THE DEPLOYMENT'S RECORD, NOT FROM THE CERTIFICATE (2026-08-19). This row read
    // the subject's O= field, which is a string whoever minted the certificate typed. On the lab that produced
    // both errors at once: an interception root the registry attributes to an organization showed NO
    // organization (its subject carries no O=), while a device CA the registry attributes to nobody showed
    // "Lantern DSSE" because that is what its subject says. A boundary read out of the material it bounds is
    // not a boundary. Attributed or absent — the server names the organization or the row is not drawn.
    if (item.tenant_display_name) {
      fields.push([bl({ en: "Tenant", ja: "テナント" }), pkiOrganizationName(item)]);
    }
  }
  if (item.issuer && item.issuer !== item.subject) {
    fields.push([bl({ en: "Issued by", ja: "発行元" }), uiCertName(item.issuer)]);
  }
  // Where this sits in the hierarchy, and whether it is limited in what it may issue for. The target is one
  // self-signed root with constrained intermediates beneath it (pki_ideal_lifecycle_design.ja.md); this
  // deployment has five self-signed CAs and no constraints, and until now that was invisible. A deviation
  // nobody can see is a deviation nobody fixes.
  if (item.self_signed) {
    fields.push([bl({ en: "Position", ja: "階層" }),
      bl({ en: "Its own root — issued by nothing above it", ja: "自己署名（上位の CA はありません）" })]);
  }
  if ((item.capabilities || []).length && /ca|root|anchor/.test(item.role || "")) {
    fields.push([bl({ en: "May issue for", ja: "発行できる名前" }), item.name_constrained
      ? bl({ en: "A limited set of names", ja: "限られた名前だけ" })
      : bl({ en: "Any name — not limited", ja: "制限なし（どの名前でも発行できます）" })]);
  }
  const names = [].concat(item.dns_names || [], item.ip_addresses || []).join(", ");
  if (names) fields.push([bl({ en: "Valid for", ja: "有効な名前" }), names]);
  if (item.not_before || item.not_after) {
    fields.push([bl({ en: "Valid", ja: "有効期間" }), uiWhen(item.not_before) + " → " + uiWhen(item.not_after)]);
  }
  if (fields.length || item.sha256) {
    const rows = fields.map(([k, v]) => el("tr", {}, [
      el("td", { style: "white-space:nowrap; opacity:.75; padding-right:12px", text: k }),
      el("td", { style: "word-break:break-all", text: v }),
    ]));
    if (item.sha256) {
      rows.push(el("tr", {}, [
        el("td", { style: "white-space:nowrap; opacity:.75; padding-right:12px",
          text: bl(item.role === "agent_policy_signing_key"
            ? { en: "Public key", ja: "公開鍵" } : { en: "Fingerprint", ja: "フィンガープリント" }) }),
        el("td", {}, uiFingerprint(item.sha256)),
      ]));
    }
    children.push(el("table", { class: "ui-table", style: "margin-top:8px" }, el("tbody", {}, rows)));
  }


  // ACTIONS — only what the server said is possible for this material on this node.
  const caps = item.capabilities || [];
  const actions = [];
  // Replace and history act on ONE node's listener even when both serve the same material, so a merged row
  // offers them per node — hot-reload happens where the button says it does, nowhere else.
  // Replacing the certificate this node SERVES became an operator act on 2026-08-17 (admin.certs.write moved
  // to super_admin, because it is the certificate every organization's devices are presented with). "Renew all
  // devices" below is NOT in that set — it is admin.endpoints.write, an organization's own fleet — so it stays.
  if (caps.indexOf("replace") >= 0 && pkiDeploymentAct()) {
    row.nodes.forEach((node) => {
      actions.push(el("button", { class: "ui-btn ui-btn-sm",
        text: row.nodes.length > 1
          ? bl({ en: "Replace — " + bl(node.label), ja: pkiNodeInSentence(node.label) + "で差し替え" })
          : bl({ en: "Replace", ja: "差し替え" }),
        onClick: () => openRotateForm(node, item, host) }));
    });
  }
  // Reading the versions is anybody's who can read this screen; rolling back is the operator's, like replacing
  // (admin.certs.write). A tenant was offered "Roll back" on every version and refused each time, so the
  // button says what it offers to whoever is reading.
  if (caps.indexOf("history") >= 0) {
    const mayRollBack = pkiDeploymentAct();
    row.nodes.forEach((node) => {
      actions.push(el("button", { class: "ui-btn ui-btn-sm",
        text: mayRollBack
          ? (row.nodes.length > 1
            ? bl({ en: "History / roll back — " + bl(node.label), ja: "履歴・切り戻し（" + bl(node.label) + "）" })
            : bl({ en: "History / roll back", ja: "履歴・切り戻し" }))
          : (row.nodes.length > 1
            ? bl({ en: "History — " + bl(node.label), ja: "履歴（" + bl(node.label) + "）" })
            : bl({ en: "History", ja: "履歴" })),
        onClick: () => showCertHistory(node, certNameOf(item), host, mayRollBack, pkiCertShownAs(item)) }));
    });
  }
  if (caps.indexOf("download") >= 0 && item.pem) {
    actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Download PEM", ja: "PEM をダウンロード" }),
      title: meta.install ? bl(meta.install) : undefined,
      onClick: () => pkiDownloadPEM(item) }));
  }
  if (caps.indexOf("rotate_signer") >= 0 && pkiDeploymentAct()) {
    actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Rotate signer", ja: "発行用の CA を入れ替える" }),
      onClick: () => rotateInterceptionSigner(row.nodes[0], host) }));
  }
  if (caps.indexOf("renew_all") >= 0) {
    if (pkiSessionMay("admin.endpoints.write")) {
      actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Renew all devices now", ja: "すべての端末の証明書を更新" }),
        onClick: () => renewAllDevices(row.nodes[0], host) }));
    }
    // Per-device certificate facts live on the Devices page — a device's certificate is a fact about the
    // device (operator decision 2026-07-31), so this points there rather than at a separate listing.
    actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Devices", ja: "「端末」を開く" }),
      onClick: () => renderGroup("enrolled") }));
  }
  // Retiring a CA from device trust: offered only on the unused ones — the server's gate refuses while any
  // observed device still chains from it, and the active flag is that same evidence.
  if (caps.indexOf("retire") >= 0 && !row.active && pkiDeploymentAct()) {
    actions.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Retire from device trust", ja: "信頼から外す" }),
      onClick: async () => {
        const ok = await uiConfirm({
          title: bl({ en: "Retire " + shortSubject(item.subject) + "?", ja: shortSubject(item.subject) + " を信頼から外しますか？" }),
          body: bl({
            en: "New device handshakes stop accepting certificates from this CA immediately. Adding it back is a single action.",
            ja: "これ以降、DSSE Edge は、この CA が発行した証明書を持つ端末の接続を受け付けなくなります。戻すときは、もう一度追加するだけです。" }),
          confirmLabel: bl({ en: "Retire", ja: "外す" }),
        });
        if (!ok) return;
        const r = await apiFetch("DELETE", "/admin/device-client-cas/" + encodeURIComponent(item.sha256), undefined, row.nodes[0].plane);
        if (!r.ok) { pkiRefused(r); return; }
        uiToast(bl({ en: "Retired.", ja: "外しました。" }), "ok");
        loadCertMap(host);
      } }));
  }
  // ★★ THE OTHER HALF OF "place or withdraw" (2026-08-19). The badge on an unattributed device-trust CA says
  // both, and only withdrawal was ever offered — while withdrawal is the half that locks machines out and
  // placing is the safe one. The act existed (POST /admin/tenant-cas records the owner) and the screen holding
  // the problem did not lead to it, so the reader was told what to do and left to find where.
  //
  // The certificate is carried over, so the operator is not asked to copy a PEM out of one card and into
  // another form to answer a question this screen already knows the subject of.
  //
  // ★★ AND THE FORM ASKS WHICH TENANT (2026-12-12, found writing the help). It opened the tenant's own form,
  // which names a tenant only when one has been entered. Here none has, so the CA was registered to the
  // operator's own organization, which holds no devices, and the operator was never asked whose it is. The
  // form now chooses among the customer tenants; with none, or none this session may act in, nothing is offered.
  const placeWith = Array.isArray(_pkiCustomerTenants) ? _pkiCustomerTenants.slice() : [];
  if (caps.indexOf("place") >= 0 && pkiDeploymentAct() && placeWith.length) {
    actions.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-primary",
      text: bl({ en: "Place with an organization", ja: "テナントに割り当てる" }),
      onClick: () => openTenantDeviceCAForm(host, item.pem, placeWith) }));
  }
  // Install material for endpoint trust stores: the PEM, and an MDM profile generated in place.
  if (item.role === "interception_root" && item.pem) {
    actions.push(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "MDM profile (.mobileconfig)", ja: "MDM プロファイル（.mobileconfig）" }),
      onClick: () => pkiDownloadMobileconfig(item) }));
  }
  // Applied is not adopted: a hot reload changes only NEW connections, so the fleet is split until every
  // device re-handshakes. Named devices, because "2 of 3" tells you to wait and only the name tells you which.
  const ad = item.adoption;
  if (ad && ad.serving_fingerprint) {
    // Three states, not two: a device still holding the previous certificate is a replacement in flight;
    // an identity that has never handshaked (a connector does not use this transport) is a different fact
    // and must not read as one, or the badge would be permanently wrong.
    const stale = ad.on_previous || [];
    const unseen = ad.not_seen || [];
    // Only the SPLIT is worth a badge. "No device is on an older one" describes an ordinary Tuesday, and a
    // card that speaks when nothing is wrong teaches an operator to stop reading it.
    if (stale.length) {
      head.appendChild(uiBadge(bl({ en: "not on every device yet", ja: "まだ届いていない端末あり" }), "off"));
    }
    if (stale.length) {
      children.push(el("div", { style: "margin-top:6px; font-size:13px",
        title: bl({ en: "They keep the certificate they handshook with until they reconnect.",
                    ja: "端末は、再接続するまで接続したときの証明書を使い続けます。" }) }, [
        el("span", { style: "font-weight:600", text: bl({ en: "Still on the previous certificate: ", ja: "まだ前の証明書を使っている端末：" }) }),
        el("span", { class: "ui-view-desc", text: stale.join(bl(_PKI_LIST_SEP)) }),
      ]));
    }
    // "Never handshaked here" listed identities that do not use this transport at all — a connector is not
    // a problem to be solved. Dropped.
    // The devices that ARRIVED are the ordinary case; naming them all on every card is a fleet listing on a
    // certificate's page.
    // A device that REFUSED is not a device that has not arrived yet, and until now the two were the same
    // row of silence. What a device declined, and why, in its own words.
    // Device, what happened, how many times — three columns, in that order. Rendered as one run-on line it
    // read as "refused (replaced)win-dev-1x509: certificate signed by unknown authority (possibly because…"
    // and told an operator nothing they could use. The verifier's own words are kept, on demand: they are
    // evidence, and evidence is worth reading exactly once, when you go looking for it.
    // Refusals are a log. A log is what an operator goes to AFTER something is wrong; it is not a property
    // of the certificate, and printing it here made every card carry a history nobody asked for. What IS a
    // property of this certificate is whether anything is refusing it RIGHT NOW.
    // ★★ "THE CERTIFICATE IS CURRENT" IS NOT "THE REFUSAL IS HAPPENING" (2026-08-19, seen on the lab within
    // the hour). served_is_current says the refused certificate is the one being served — a property of the
    // CERTIFICATE — and this rendered it as "refusing right now", a property of the DEVICE. A refusal from a
    // window that was fixed twenty-eight minutes earlier, with dozens of successful handshakes since, sat on
    // the screen telling an operator their fleet was rejecting the certificate at that moment.
    //
    // For a reader those are opposite instructions: one says stop and fix, the other says a thing that already
    // ended. Recency is the missing half — the report carries last_at — so a refusal is only spoken of in the
    // present tense while it is recent enough to still be true.
    const refusalIsRecentMinutes = 15;
    const nowMs = Date.now();
    const refusingNow = (_pkiRefusals || []).filter((r) => {
      // ★★★ ONLY A KNOWN false HIDES IT (2026-09-05). served_is_current is now three-valued — true, false, or
      // null when the answering node cannot say what it is serving — and `!r.served_is_current` swallowed the
      // third. Measured on a live deployment: the inventory and the refusal named the same certificate,
      // 265b7f2f…, the flag came back false because the node could not read its own served leaf, and a device
      // refusing the Edge every few minutes appeared on no screen. "We do not know" must show the refusal;
      // only "we know this is about a certificate we replaced" may hide it.
      if (r.served_is_current === false) return false;
      const last = Date.parse(r.last_at || "");
      if (isNaN(last)) return true; // no timestamp: say it rather than hide it
      return (nowMs - last) <= refusalIsRecentMinutes * 60 * 1000;
    });
    if (refusingNow.length) {
      const who = [...new Set(refusingNow.map((r) => r.device_identity))];
      children.push(el("div", { class: "ui-state ui-state-error", style: "margin-top:8px" },
        el("span", { text: bl({ en: "Refusing this certificate now: " + who.join(", "),
                                ja: "いまこの証明書を拒否している端末：" + who.join("、") }) })));
    }
  }

  // The per-device trust facts and the withdrawal gate, on the certificate they are about.
  if (item.role === "transport_anchor") {
    const a = _pkiMapAnchorInfo[item.sha256];
    if (a) {
      if (a.issues_current) head.appendChild(uiBadge(bl({ en: "issues the current identity", ja: "いまのサーバー証明書の発行元" }), "ok"));
      const r = a.readiness;
      if (r) {
        // ★ A PERCENTAGE OF NO MACHINES IS NOT A MEASUREMENT (2026-12-14, the help walk). An operator answering for
        // the deployment is answered about their own organization, which holds no devices, so the badge read
        // "0% trusted" beside "1/1 confirmed" on the same card. The share is shown only when machines were counted.
        const counted = (r.ready || []).length + (r.not_ready || []).length + (r.silent || []).length;
        if (counted > 0) {
          head.appendChild(uiBadge(bl({ en: r.ready_pct + "% trusted", ja: r.ready_pct + "%の端末が信頼" }), r.safe_to_cut ? "ok" : "off"));
        }
        const elsewhere = (_pkiAnchorScope && _pkiAnchorScope.devices_withheld_other_organizations) || 0;
        if (elsewhere > 0) {
          children.push(el("p", { class: "ui-view-desc", text: bl({
            en: "This decision also counts " + elsewhere + " machine(s) in other organizations. They are not listed here, and a refusal may name them.",
            ja: "この判定には、ほかのテナントの端末" + elsewhere + "台も含まれます。ここには表示しませんが、操作が断られたときに、その端末の名前が出ることがあります。" }) }));
        }
        const never = r.never_reported_anything || [];
        const quiet = (r.silent || []).filter((d) => never.indexOf(d) < 0);
        const trustRows = [];
        const row = (label, list, tip) => { if (list && list.length) trustRows.push(el("div", { title: tip || undefined }, [
          el("span", { style: "font-weight:600", text: label + bl({ en: " (" + list.length + "): ", ja: "（" + list.length + "台）：" }) }),
          el("span", { class: "ui-view-desc", text: list.join(bl(_PKI_LIST_SEP)) })])); };
        // Only what stands between here and being able to retire this certificate. The devices that already
        // trust it, and the ones a person has vouched for, are settled — listing them turned a gate into a
        // fleet roster, on a page about a certificate. Who vouched is kept in the audit record, which is
        // where that question is actually asked.
        row(bl({ en: "Not yet", ja: "まだ受け取っていない端末" }), r.not_ready,
            bl({ en: "Resolves when the device takes the current distribution.",
                 ja: "端末がいまの配布を受け取れば解消します。" }));
        row(bl({ en: "Not reporting", ja: "報告がない端末" }), quiet,
            bl({ en: "Resolves once the agent reports.", ja: "エージェントが報告すれば解消します。" }));
        row(bl({ en: "Never reported", ja: "一度も報告がない端末" }), never,
            bl({ en: "Switched off, or an identity with no agent.", ja: "電源が切れているか、エージェントのない接続元です。" }));
        // Vouching is the operator's (admin.platform.write): this certificate is deployment material.
        if (pkiDeploymentAct()) never.forEach((identity) => {
          trustRows.push(el("button", { class: "ui-btn ui-btn-sm", style: "margin-top:4px",
            text: bl({ en: "Confirm " + identity + " trusts this", ja: identity + " が信頼していることを確認済みにする" }),
            onClick: () => pkiMapVouch(a, identity, host) }));
        });
        if (trustRows.length) children.push(el("div", { style: "margin-top:8px; display:flex; flex-direction:column; gap:2px" }, trustRows));
      }
      // The replacement path, on the certificate it is about. "Add" lived on the section heading and
      // "withdraw" only appeared when the gate was already open, so a card whose method line says
      // "added first, old one withdrawn after" offered neither and read as un-replaceable.
      // The button says what the sentence above it says. "Add its replacement" invented a second vocabulary
      // for one act and left an operator to work out whether something would be removed — which is exactly
      // the thing this method does NOT do.
      if (pkiDeploymentAct()) {
        actions.push(el("button", { class: "ui-btn ui-btn-sm",
          text: bl({ en: "Distribute another one alongside", ja: "もう1枚を並べて配布" }),
          onClick: () => pkiMapAddTrustCertificate(host) }));
      }
      if (a.can_withdraw && pkiDeploymentAct()) {
        actions.push(el("button", { class: "ui-btn ui-btn-sm ui-btn-danger",
          text: bl({ en: "Withdraw this certificate", ja: "この証明書を配布から外す" }),
          onClick: () => pkiMapWithdraw(a, host) }));
      } else if (a.withdraw_blocked_reason || a.withdraw_blocked_code) {
        children.push(el("div", { class: "ui-view-desc", style: "margin-top:6px",
          text: bl({ en: "Withdrawal blocked: ", ja: "まだ配布から外せません。" }) +
            pkiGateReason(a.withdraw_blocked_code, a.withdraw_blocked_reason, a.withdraw_blocked_params) }));
      }
    }
  }
  if (item.role === "interception_intermediate" && _pkiMapCustody) {
    const cust = _pkiMapCustody.key_custody || {};
    const kind = String(cust.custody || "");
    const custodyChips = [
      uiBadge(kind.indexOf("pkcs11") >= 0 ? bl({ en: "key in a PKCS#11 token", ja: "鍵は PKCS#11 トークンの中" })
        : bl({ en: "key on the host", ja: "鍵はサーバー上" }), kind.indexOf("pkcs11") >= 0 ? "ok" : "off"),
      cust.non_exportable === true ? uiBadge(bl({ en: "non-exportable", ja: "鍵の取り出し不可" }), "ok") : null,
      cust.healthy === true ? uiBadge(bl({ en: "signing works", ja: "署名できる" }), "ok")
        : uiBadge(bl({ en: "cannot sign", ja: "署名できない" }), "off"),
    ].filter(Boolean);
    children.push(el("div", { style: "margin-top:8px; display:flex; gap:8px; flex-wrap:wrap",
      title: cust.checked_at ? bl({ en: "Last checked by signing: ", ja: "最後に署名して確かめた日時：" }) + uiWhen(cust.checked_at) : undefined }, custodyChips));
    if ((_pkiMapCustody.name_constraints || []).length) {
      children.push(el("div", { class: "ui-view-desc", style: "margin-top:4px",
        text: bl({ en: "May issue only for: ", ja: "発行できる名前：" }) + _pkiMapCustody.name_constraints.join(bl(_PKI_LIST_SEP)) }));
    }
    // ★★ WHETHER THIS SIGNER SIGNS ANYTHING (2026-08-19). The card stated the key's custody and that signing
    // WORKS, which reads as "this is the authority in use" — and on this deployment it signs for nobody: every
    // organization has an authority of its own. Measured the day two regions were found signing one
    // organization differently, where believing the deployment still signed under the provider's root is part
    // of why the difference looked like it could not matter.
    //
    // The list is the server's answer, not a count taken here: an empty list means retirable, and a screen
    // that inferred that from "no per-tenant issuers visible" would be inventing it (the mistake this file
    // already carries a note about, one function down).
    const signsFor = _pkiMapCustody.node_wide_intermediate_signs_for;
    if (Array.isArray(signsFor)) {
      children.push(el("div", { class: "ui-view-desc", style: "margin-top:4px",
        text: signsFor.length
          ? bl({ en: "Signs for: ", ja: "この CA で傍受しているテナント：" }) + signsFor.join(bl(_PKI_LIST_SEP))
          // Said as a fact, not as an offer: nothing on this screen retires this signer.
          : bl({ en: "Signs for no organization: every one of them has an authority of its own.",
                 ja: "どのテナントの傍受にも使っていません。すべてのテナントが専用の CA を持っています。" }) }));
    }
  }

  if (actions.length) {
    children.push(el("div", { class: "ui-row-actions", style: "margin-top:8px; display:flex; gap:6px; flex-wrap:wrap" }, actions));
  }

  return el("div", { class: "ui-card", style: "margin-bottom:10px" }, children.filter(Boolean));
}

function pkiMapAddTrustCertificate(host, onDone) {
  const pemA = el("textarea", { class: "ui-textarea", placeholder: "-----BEGIN CERTIFICATE-----" });
  pemA.style.minHeight = "140px";
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Add", ja: "追加" }) });
  const m = uiModal({
    title: bl({ en: "Distribute another certificate alongside", ja: "もう1枚を並べて配布" }),
    body: [
      el("p", { class: "ui-view-desc", text: bl({
        en: "The current certificate keeps working. Devices pick this one up as well, and once every device "
          + "has it you can withdraw the old one. Nothing is removed by this step.",
        ja: "いまの証明書はそのまま使えます。端末はこの証明書も受け取ります。すべての端末に届いたら、"
          + "古い方を配布から外せます。この操作では何も外れません。" }) }),
      pemA,
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    submit.disabled = true;
    const r = await apiFetch("POST", "/admin/transport-trust-anchors", { certificate_pem: pemA.value });
    if (!r.ok) { submit.disabled = false; pkiRefused(r, { en: "The certificate was not accepted.", ja: "証明書を受け付けませんでした。PEM の形式と内容を確かめてください。" }); return; }
    m.close();
    // ★ THE LIST BELOW IS WHAT ONE REGION IS SERVING, AND THIS WAS WRITTEN WHERE EVERY REGION READS IT.
    // The two are seconds apart, and without saying so the screen reads as though the write was lost.
    uiToast(bl({
      en: "Added — serial " + (r.body && r.body.serial) + ". Every region picks it up on its next pull.",
      ja: "追加しました（配布番号：" + (r.body && r.body.serial) + "）。各リージョンは、次に取得したときに受け取ります。" }), "ok");
    (onDone || (() => loadCertMap(host)))();
  });
}

async function pkiMapWithdraw(anchor, host, onDone) {
  const ok = await uiConfirm({
    title: bl({ en: "Withdraw " + (anchor.subject || "") + "?", ja: (anchor.subject || "") + " を配布から外しますか？" }),
    body: bl({
      en: "Removed from distribution; devices drop it on their next fetch. Adding it back is a single action.",
      ja: "配布から外すと、端末は次に取得したときに、この証明書を信頼しなくなります。戻すときは、もう一度追加するだけです。" }),
    confirmLabel: bl({ en: "Withdraw", ja: "外す" }),
  });
  if (!ok) return;
  const r = await apiFetch("DELETE", "/admin/transport-trust-anchors/" + encodeURIComponent(anchor.sha256));
  if (!r.ok) { pkiRefused(r); return; }
  uiToast(bl({ en: "Withdrawn — serial " + (r.body && r.body.serial), ja: "配布から外しました（配布番号：" + (r.body && r.body.serial) + "）。" }), "ok");
  (onDone || (() => loadCertMap(host)))();
}

async function pkiMapVouch(anchor, identity, host) {
  const reason = window.prompt(bl({
    en: "How do you know " + identity + " trusts this certificate?",
    ja: identity + " がこの証明書を信頼していることを、どのように確かめましたか？" }), "");
  if (reason === null) return;
  const r = await apiFetch("POST", "/admin/transport-trust-anchors/" + encodeURIComponent(anchor.sha256) + "/acknowledge",
    { identity: identity, reason: reason });
  if (!r.ok) { pkiRefused(r); return; }
  uiToast(bl({ en: "Recorded as your assertion.", ja: "操作した人の申告として記録しました。" }), "ok");
  loadCertMap(host);
}

// The one clause of a verifier's message that an operator acts on. Apple and Go phrase the same refusal
// differently and both are long; the difference that matters is which of a handful of things went wrong.
function pkiRefusalReason(raw) {
  const s = String(raw || "");
  if (/not trusted|unknown authority|signed by unknown/i.test(s)) {
    return bl({ en: "did not trust the certificate", ja: "証明書を信頼できませんでした" });
  }
  if (/expired|has expired/i.test(s)) return bl({ en: "the certificate had expired", ja: "証明書の期限が切れていました" });
  if (/hostname|name mismatch|does not match/i.test(s)) {
    return bl({ en: "the name did not match", ja: "名前が一致しませんでした" });
  }
  return s.length > 80 ? s.slice(0, 80) + "…" : s;
}

function shortSubject(subject) {
  const m = /CN=([^,]+)/.exec(subject || "");
  return m ? m[1] : subject;
}

// The name a certificate goes by on this screen: its role's short name, not the name PUT /admin/certs/{name}
// takes ("edge"), which is the server's key for it.
function pkiCertShownAs(item) {
  const meta = _PKIMAP_ROLES[(item && item.role) || ""];
  return meta ? bl(meta.nick || meta.title) : certNameOf(item || {});
}

// The name PUT /admin/certs/{name} expects — the server states it on the item.
function certNameOf(item) {
  return item.cert_name || (item.id || "").split(":")[1] || item.id;
}

function certNames(c) {
  return [].concat(c.dns_names || [], c.ip_addresses || []).join(", ");
}

async function renewAllDevices(node, host) {
  const ok = await uiConfirm({
    title: bl({ en: "Ask every device to renew now?", ja: "すべての端末に、いま証明書の更新を求めますか？" }),
    body: bl({
      en: "Declares certificates issued before now stale. Each device renews the next time it fetches its policy; one that is switched off renews when it returns. Established connections are not touched.",
      ja: "いまより前に発行した証明書を、古いものとして扱います。各端末は次にポリシーを取得したときに更新し、電源が切れている端末は、次に起動したときに更新します。いまの接続は切れません。" }),
    confirmLabel: bl({ en: "Renew all", ja: "すべて更新" }),
  });
  if (!ok) return;
  const r = await apiFetch("POST", "/admin/device-certificates/renew-all", {}, node.plane);
  if (!r.ok) { pkiRefused(r); return; }
  const affected = (r.body && r.body.known_affected) || [];
  uiToast(bl({ en: "Declared. Known affected now: " + (affected.join(", ") || "none"),
               ja: "更新を求めました。いま分かっている対象の端末：" + (affected.join("、") || "なし") }), "ok");
  loadCertMap(host);
}

async function rotateInterceptionSigner(node, host) {
  const ok = await uiConfirm({
    title: bl({ en: "Rotate the signing intermediate?", ja: "傍受の発行用の CA を入れ替えますか？" }),
    body: bl({
      en: "A new intermediate is issued by the same root and starts signing immediately. Endpoints keep trusting the root — nothing is re-provisioned, no connection is interrupted.",
      ja: "同じルート CA から新しい発行用の CA を発行し、すぐに署名を始めます。端末はルート証明書を信頼したままなので、配り直す必要はなく、接続も切れません。" }),
    confirmLabel: bl({ en: "Rotate", ja: "入れ替える" }),
  });
  if (!ok) return;
  const r = await apiFetch("POST", "/admin/interception-intermediate/rotate", {}, node.plane);
  if (!r.ok) { pkiRefused(r); return; }
  uiToast(bl({ en: "Rotated.", ja: "入れ替えました。" }), "ok");
  loadCertMap(host);
}

// The replace form. The private key is pasted and sent; it is never rendered back and never kept in the page.
function openRotateForm(node, cert, host, onDone) {
  const name = certNameOf(cert);
  const certA = el("textarea", { class: "ui-textarea", placeholder: "-----BEGIN CERTIFICATE-----" }); certA.style.minHeight = "120px";
  const keyA = el("textarea", { class: "ui-textarea", placeholder: "-----BEGIN PRIVATE KEY-----" }); keyA.style.minHeight = "120px";
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Replace certificate", ja: "証明書を差し替え" }) });

  const currentNames = certNames(cert) || "—";
  const warning = el("div", { class: "ui-preview", style: "margin-top:10px" }, [
    el("div", { text: bl({
      en: "Currently valid for: " + currentNames + ". A replacement that drops one of these breaks whatever relies on it.",
      ja: "いまの証明書で有効な名前：" + currentNames + "。このうち1つでも欠けた証明書に差し替えると、その名前で接続している相手がつながらなくなります。" }) }),
    cert.self_signed ? el("div", { text: bl({
      en: "This certificate is self-signed: peers trust the certificate itself. Add the new one to every peer that trusts it before switching.",
      ja: "この証明書は自己署名です。接続する側はこの証明書そのものを信頼しているので、切り替える前に、信頼している側すべてに新しい証明書を追加してください。" } ) }) : null,
    el("div", { text: bl({
      en: "Applied means NEW connections only. Devices keep the certificate they handshook with until they reconnect, so watch this card until every device is on it — a replacement devices cannot verify looks fine until then.",
      ja: "差し替えが効くのは新しい接続だけです。端末は再接続するまで、接続したときの証明書を使い続けます。すべての端末が新しい証明書に移るまで、このカードで確かめてください。新しい証明書を端末が検証できなくても、再接続するまでは正常に見えます。" }) }),
    el("div", { text: bl({
      en: "The current one is kept as a version and can be restored from History.",
      ja: "いまの証明書は版として残るので、「履歴・切り戻し」から戻せます。" }) }),
  ].filter(Boolean));

  const m = uiModal({
    title: bl({ en: "Replace " + pkiCertShownAs(cert) + " — " + bl(node.label), ja: "証明書の差し替え：" + pkiCertShownAs(cert) + "（" + bl(node.label) + "）" }),
    body: [
      el("p", { class: "ui-view-desc", text: bl({
        en: "Paste the new certificate and its private key (PEM). Validated before it goes live; applied with no restart.",
        ja: "新しい証明書と秘密鍵（PEM）を貼り付けてください。適用する前に検証し、再起動せずに反映します。" }) }),
      el("div", { class: "ui-field-label", text: bl({ en: "Certificate (PEM)", ja: "証明書（PEM）" }) }), certA,
      el("div", { class: "ui-field-label", style: "margin-top:10px", text: bl({ en: "Private key (PEM)", ja: "秘密鍵（PEM）" }) }), keyA,
      warning,
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });

  submit.addEventListener("click", async () => {
    if (!certA.value.trim() || !keyA.value.trim()) {
      uiToast(bl({ en: "Both the certificate and the key are required.", ja: "証明書と秘密鍵の両方が必要です。" }), "err");
      return;
    }
    submit.disabled = true;
    try {
      const r = await apiFetch("PUT", "/admin/certs/" + encodeURIComponent(name),
        { cert_pem: certA.value, key_pem: keyA.value }, node.plane);
      if (!r.ok) {
        submit.disabled = false;
        pkiRefused(r, { en: "The certificate or the key was not accepted.",
          ja: "証明書か秘密鍵を受け付けませんでした。どちらも PEM 形式で入れているか、組み合わせが合っているかを確かめてください。" });
        return;
      }
      m.close();
      uiToast(bl({
        en: "Replaced on " + bl(node.label) + ". If peers stop connecting, roll back from History.",
        ja: pkiNodeInSentence(node.label) + "で差し替えました。接続できなくなった相手があれば、「履歴・切り戻し」から戻してください。" }), "ok");
      (onDone || (() => loadCertMap(host)))();
    } catch (e) {
      submit.disabled = false;
      uiToast(bl({ en: "The replacement could not be confirmed. Reload to check which certificate is served.",
                   ja: "反映されたかどうか確かめられませんでした。再読み込みして、提示している証明書を確かめてから、もう一度試してください。" }), "err");
    }
  });
}

// mayRollBack is whether this reader may roll back (the operator, answering for the deployment); without it the
// versions are listed and nothing is offered that the server would refuse.
async function showCertHistory(node, name, host, mayRollBack = true, shownAs = "") {
  const bodyHost = el("div", {}, el("span", { class: "ui-spinner" }));
  const m = uiModal({
    title: bl({ en: "History — " + (shownAs || name) + " — " + bl(node.label), ja: "履歴：" + (shownAs || name) + "（" + bl(node.label) + "）" }),
    body: [bodyHost],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })],
  });
  const load = async () => {
  uiState(bodyHost, "loading");
  try {
    const r = await apiFetch("GET", "/admin/certs/" + encodeURIComponent(name) + "/versions", undefined, node.plane);
    const versions = r.body && (r.body.versions || r.body);
    if (!r.ok || !Array.isArray(versions)) throw new Error("Certificate history unavailable");
    // The node that listed these: a rollback names it and the version's fingerprint, and a node that is not it refuses.
    const listedBy = (r.body && r.body.node) || "";
    const servedWhenListed = (r.body && r.body.current_fingerprint_sha256) || "";
    bodyHost.innerHTML = "";
    if (!versions.length) {
      bodyHost.appendChild(el("p", { class: "ui-view-desc", text: bl({
        en: "No previous versions. This certificate has not been replaced through the Console or the API.",
        ja: "過去の版はありません。この証明書は、Console や API から差し替えたことがありません。" }) }));
      return;
    }
    versions.forEach((v) => {
      const no = v.version_no != null ? v.version_no : v.version;
      bodyHost.appendChild(el("div", { class: "ui-toolbar" }, [
        el("span", { text: "v" + no + " · " + fmtT(v.created_at || v.applied_at) }),
        el("span", { class: "ui-spacer" }),
        !mayRollBack ? null : el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Roll back", ja: "戻す" }), onClick: async () => {
          const ok = await uiConfirm({
            title: bl({ en: "Roll back to v" + no + "?", ja: "v" + no + " に戻しますか？" }),
            body: bl({
              en: "Restores that certificate and its key on " + bl(node.label) + ".",
              ja: pkiNodeInSentence(node.label) + "の証明書と秘密鍵を、この版に戻します。" }),
            confirmLabel: bl({ en: "Roll back", ja: "戻す" }),
          });
          if (!ok) return;
          const rr = await apiFetch("POST", "/admin/certs/" + encodeURIComponent(name) + "/rollback",
            { version_no: no, node: listedBy, fingerprint_sha256: v.fingerprint_sha256 || "", current_fingerprint_sha256: servedWhenListed }, node.plane);
          if (rr.status === 409) {
            uiToast(bl({ en: "This list is out of date. It has been read again.", ja: "一覧が古くなっていたので、読み込み直しました。" }), "err");
            load();
            return;
          }
          if (!rr.ok) { pkiRefused(rr); return; }
          uiToast(bl({ en: "Rolled back.", ja: "戻しました。" }), "ok");
          m.close();
          loadCertMap(host);
        } }),
      ]));
    });
  } catch (e) {
    uiState(bodyHost, "error", bl({ en: "Certificate history could not be read.", ja: "証明書の履歴を読み込めませんでした。" }),
      { label: bl({ en: "Retry", ja: "再試行" }), onClick: load });
  }
  };
  await load();
}


// ★★★ THE ONE BLOCKING ITEM A NEW ORGANIZATION COULD NOT CLEAR FROM ANY SCREEN (2026-08-17, found by creating
// an organization and following its own checklist). "Device identity" is what makes an organization's devices
// admissible as ITS devices, it is marked blocking, and its "set it" button lands here — on a screen that had
// no way to register one. The route has existed the whole time (POST /admin/tenant-cas, with the cross-tenant
// guard on it); nothing in the Console called it. Measured with grep: zero references.
//
// So a new organization could be created, delegated, given an administrator and rules, and never reach
// "working", with the product's own checklist pointing at a screen that could not finish the job.
// ★★ THE TENANT ADMINISTRATOR REPLACES THEIR OWN INTERCEPTION AUTHORITY — AND HAD NO SCREEN (2026-08-18,
// measured with grep: the Console referenced /admin/interception-intermediate exactly twice, both for the
// node-wide rotate an operator performs).
//
// This is the certificate that decrypts their people's traffic. The product's position is that it belongs to
// the tenant and not to the MSSP, that the two PKIs are independent, and that the tenant's own administrator
// performs the replacement. The route has carried the cross-tenant guard the whole time
// (admin.policy.write|admin.tenant.admin, object-scoped); nothing called it on the tenant's behalf.
//
// Without it the tenant's only path was to ask the operator — which is the arrangement being retired, and
// which puts the MSSP's hands on the material the whole design says it must not hold.
// tenantTransportAuthorityControl is where an organization's own transport authority is replaced.
//
// ★ THE ACT EXISTED ONLY AS AN API UNTIL THIS (2026-08-20). The machinery to move an organization onto a new
// authority — hand both to every Edge, announce them together, switch each Edge once its devices are measured
// holding the new one, then retire the old — was built, proven on the lab and reachable only with curl. A
// control an operator cannot reach is not a control, and the fallback they would have used instead (delete the
// authority, create another) is the order that cut a device off for half an hour.
//
// Two buttons because they are two decisions. Adding takes nothing away and can be done whenever. Retiring
// destroys what some Edge may still be presenting, so it is offered only while a rotation is actually in
// flight, and its wording says what it ends rather than what it removes.
// pkiMovementCard is the one shape every authority movement in this product has, so an operator learns it
// once: what is in force, what (if anything) is being moved to, what that is waiting for, and the two or
// three buttons that start it, finish it, or take it back.
//
// ★★★ WHY IT EXISTS (2026-08-22, measured by walking this Console). An organization has three authorities and
// fourteen acts between them. This file called THREE. Every way back, everything about device identity and
// everything about interception was API-only — which on this product means it did not exist, because the
// people who run it do not have a terminal. A screen that can only describe is not a screen.
//
// ★ AND THE DESTRUCTIVE HALF IS NEVER OFFERED WITHOUT ITS EVIDENCE. "Finish" carries the Edge's own answer
// about who has not moved; when the answer says not yet, the button is not there and the reason is, in the
// words of the person reading it rather than the field name it came from.
function pkiMovementCard(opts) {
  const card = el("div", { class: "ui-card", style: "margin-bottom:12px" });
  const busy = (b, on) => { b.disabled = on; b.textContent = on ? bl({ en: "Working…", ja: "実行中…" }) : b._label; };
  const act = (label, path, done, kind) => {
    const b = el("button", { class: "ui-btn ui-btn-sm" + (kind ? " " + kind : ""), text: label });
    b._label = label;
    b.addEventListener("click", async () => {
      busy(b, true);
      const r = await apiFetch("POST", path, {});
      busy(b, false);
      if (!r.ok) {
        pkiRefused(r);
        return;
      }
      uiToast(done, "ok");
      loadCertMap(opts.host);
    });
    return b;
  };
  // An action with a path is a request; one with onClick is something done here (a download). A request is
  // offered only to a session that may make it: the roles that only read keep the downloads and the facts.
  const mayAct = pkiTenantActAllowed();
  const buttons = (opts.actions || []).filter((a) => a && (typeof a.onClick === "function" || mayAct)).map((a) => {
    if (typeof a.onClick !== "function") return act(a.label, a.path, a.done, a.kind);
    const b = el("button", { class: "ui-btn ui-btn-sm" + (a.kind ? " " + a.kind : ""), text: a.label });
    b.addEventListener("click", a.onClick);
    return b;
  });
  card.appendChild(el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" },
    [el("strong", { text: opts.title }), opts.badge || null, el("span", { style: "flex:1 1 auto" })]
      .concat(buttons).filter(Boolean)));
  if (opts.now) {
    card.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px" }, [
      el("span", { text: opts.nowLabel }), el("strong", { text: " " + opts.now }),
    ]));
  }
  if (opts.waiting) {
    card.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px" }, [
      el("span", { text: opts.waiting }),
    ]));
  }
  return card;
}

// pkiRefusalText says why the control plane refused a certificate movement, in the reader's words.
//
// ★ THE SWITCH ANSWERED WITH ITS INTERNAL CODE (2026-12-05, lab): "pki_adoption_not_current: labmac-mini has no
// fresh report for current serial 1796452583782 after rotation", in English, on a Japanese screen. The codes are
// the control plane's (pki_transition_admission.go). The ones an operator meets while devices move over are said
// in words; any other is said as "not yet".
//
// ★★ AND NEITHER THE CODE NOR THE SERVER'S SENTENCE IS PRINTED ON THE JAPANESE SCREEN (2026-12-12, found writing
// the help). The code was kept at the end of the sentence for whoever is asked to help, and every other refusal
// on this screen was the server's English as it came. Both are now on the toast's tooltip (pkiRefusalDetail),
// where somebody asked to help will look; the sentence says what happened by its kind. The English screen keeps
// the server's sentence, which is written in English for that reader.
const PKI_WAIT_FOR_DEVICES = ["pki_adoption_not_current", "pki_interception_not_adopted", "pki_transport_not_adopted",
  "pki_fleet_not_updated", "pki_device_not_migrated"];
const PKI_WAIT_FOR_REGIONS = ["pki_distribution_missing", "pki_distribution_diverged", "pki_distribution_unknown",
  "pki_fleet_unavailable", "pki_fleet_not_ready", "pki_evidence_unavailable", "pki_transport_unavailable",
  "pki_regions_changed"];
// badInput, when given, is what a 400 means on a form the reader filled in ({en, ja}).
// A device CA the server will not keep is refused by a stable code (tenantca.CheckCA): a certificate that cannot
// issue devices' certificates, or one outside its validity, would admit nothing, and once stored it was read by
// every DSSE Edge.
const PKI_DEVICE_CA_REFUSALS = {
  device_ca_not_a_ca: { en: "This is not a CA certificate. Choose the CA certificate that issues your devices' certificates.",
                        ja: "これは CA の証明書ではありません。端末の証明書を発行している CA の証明書を選んでください。" },
  device_ca_expired: { en: "This CA certificate has expired. Choose one that is valid now.",
                       ja: "この CA の証明書は有効期限が切れています。いま有効な CA の証明書を選んでください。" },
  device_ca_not_yet_valid: { en: "This CA certificate is not valid yet. Try again once its validity begins.",
                             ja: "この CA の証明書は、まだ有効になっていません。有効期間が始まってから、もう一度試してください。" },
  device_ca_no_certificate: { en: "No certificate was found. Paste the CA certificate in PEM form.",
                              ja: "証明書が見つかりませんでした。CA の証明書を PEM 形式で貼り付けてください。" },
  device_ca_unreadable: { en: "This certificate could not be read. Paste the whole PEM certificate.",
                          ja: "この証明書を読み取れませんでした。CA の証明書を、そのまま貼り付けてください。" },
  // Another organization already identifies its devices by this CA; which one is not said to a tenant.
  device_ca_in_use_elsewhere: { en: "Another organization already uses this CA for its devices, so it cannot be registered here.",
                                ja: "この CA は、別のテナントが端末の CA としてすでに使っているため、登録できません。" },
  // It stands directly above or below a CA another organization registered, or carries the same key.
  device_ca_related_to_another_organizations: { en: "This CA is directly above or below a CA that another organization uses for its devices, or has the same key, so it cannot be registered here. Register a CA that only your own devices' certificates are issued under.",
                                                ja: "この CA は、別のテナントが端末の CA として使っている CA のすぐ上位か下位にあたるか、同じ鍵を使っているため、登録できません。自分のテナントの端末の証明書だけを発行している CA を登録してください。" },
};

function pkiRefusalText(body, status, badInput) {
  const raw = String((body && (body.error || body.message)) || "").trim();
  const known = body && typeof body === "object" && PKI_DEVICE_CA_REFUSALS[String(body.code || "")];
  if (known && status >= 400 && status < 500) return bl(known);
  const code = (/^(pki_[a-z_]+)/.exec(raw) || [])[1] || "";
  if (PKI_WAIT_FOR_DEVICES.includes(code)) {
    const who = (/^pki_[a-z_]+:\s*(\S+) has no/.exec(raw) || [])[1] || "";
    return bl({
      en: "Not every device has taken this organization's latest certificate information yet" + (who ? " (" + who + ")" : "") +
        ". It reaches a working device within minutes: try again shortly.",
      ja: "このテナントの新しい証明書の情報を、まだ受け取っていない端末があります" + (who ? "（" + who + "）" : "") +
        "。接続している端末には数分で届きます。少し待ってから、もう一度押してください。",
    });
  }
  if (PKI_WAIT_FOR_REGIONS.includes(code)) {
    return bl({ en: "Not every region could be checked yet. Try again shortly.",
                ja: "まだすべてのリージョンを確かめられていません。少し待ってから、もう一度押してください。" });
  }
  if (code) {
    return bl({ en: "This cannot be done yet. Try again shortly.",
                ja: "まだこの操作はできません。少し待ってから、もう一度押してください。" });
  }
  let ja;
  if (status === 401) ja = "サインインの有効期限が切れています。もう一度サインインしてください。";
  else if (status === 403) ja = "この操作をする権限がありません。";
  else if (status === 404) ja = "対象は見つかりませんでした。一覧を再読み込みしてください。";
  else if (status === 409) ja = "いまの状態では実行できませんでした。再読み込みして、状態を確かめてください。";
  else if ((status === 400 || status === 422) && badInput) ja = badInput.ja;
  else if (status === 502 || status === 503) ja = "サーバーが一時的に応答できませんでした。しばらくしてから、もう一度試してください。";
  // No answer, or a server error after the request was sent: whether it took effect is not known.
  else if (!status || status >= 500) ja = "反映されたかどうか確かめられませんでした。再読み込みして、いまの状態を確かめてから、もう一度試してください。";
  else ja = "サーバーが受け付けませんでした。";
  return bl({ en: raw || (badInput && (status === 400 || status === 422) ? badInput.en : "HTTP " + status), ja });
}

// pkiRefusalDetail is what the server said, kept for the tooltip of the message above.
function pkiRefusalDetail(body, status) {
  const raw = String((body && (body.error || body.message)) || "").trim();
  return raw ? raw + " (HTTP " + status + ")" : "HTTP " + status;
}

// pkiToast shows a message and, when there is one, the server's own words as the toast's tooltip.
function pkiToast(message, kind, detail) {
  uiToast(message, kind);
  if (!detail || typeof document === "undefined" || !document || typeof document.querySelector !== "function") return;
  try {
    const host = document.querySelector(".ui-toasts");
    const shown = host && host.lastElementChild;
    if (shown) shown.title = detail;
  } catch (e) { /* the message stands without its detail */ }
}

// pkiRefused says that a certificate act was refused, and why, from the response.
function pkiRefused(r, badInput) {
  const body = r && r.body, status = r ? r.status : 0;
  pkiToast(pkiRefusalText(body, status, badInput), "err", pkiRefusalDetail(body, status));
}

// pkiWaitingFor turns a readiness answer into the sentence an operator needs: who has not moved, by name.
// Never the raw field, and never a count on its own — "2 of 3" does not tell somebody which laptop to go and
// switch on.
function pkiWaitingFor(names, whenReady) {
  const who = (names || []).filter(Boolean);
  if (!who.length) return whenReady;
  return bl({ en: "Waiting for: " + who.join(", "), ja: "待っている端末：" + who.join("、") + "。" });
}

// pkiStageBlockedText is why the next step of a rotation cannot be taken yet. The server's sentences are English
// (admin_pki_operations.go); the ones it writes are said in the reader's words, device names kept as they are.
function pkiStageBlockedText(raw) {
  const text = String(raw || "").trim();
  const names = (rest) => rest.split(/,\s*/).filter(Boolean);
  let m;
  if (text === "this certificate is not being distributed yet") {
    return bl({ en: text, ja: "この証明書は、まだ配布していません。" });
  }
  if ((m = /^not yet trusted by: (.+)$/.exec(text))) {
    return bl({ en: text, ja: "まだ信頼していない端末：" + names(m[1]).join("、") });
  }
  if (text === "adoption cannot be measured on this node, so a switch cannot be confirmed") {
    return bl({ en: text, ja: "このサーバーでは、端末が新しい証明書に移ったかを確かめられないため、切り替えの完了を判定できません。" });
  }
  if ((m = /^not yet seen on it: (.+)$/.exec(text))) {
    return bl({ en: text, ja: "まだ新しい証明書で接続していない端末：" + names(m[1]).join("、") });
  }
  if (text === "no device has handshaked onto it yet") {
    return bl({ en: text, ja: "新しい証明書で接続した端末は、まだありません。" });
  }
  if (text === "switch only after every device trusts it") {
    return bl({ en: text, ja: "すべての端末が信頼してから切り替えてください。" });
  }
  if (text === "the Edge is not presenting a certificate this one verifies") {
    return bl({ en: text, ja: "DSSE Edge が提示している証明書を、この証明書では検証できません。" });
  }
  if (text === "withdraw the others only after the switch is complete") {
    return bl({ en: text, ja: "切り替えが終わってから、ほかの証明書を配布から外してください。" });
  }
  if ((m = /^(\d+) other certificate\(s\) still distributed$/.exec(text))) {
    return bl({ en: text, ja: "ほかの証明書を、まだ" + m[1] + "枚配布しています。" });
  }
  return bl({ en: text, ja: "まだ次の手順に進めません。" });
}

// tenantNameControl is the name this organization's devices dial. Changing it is a MOVEMENT, not an edit:
// both names are served while devices move over, and the old one is dropped only when every device has said
// it is sending the new one.
//
// ★ IT IS ALSO THE ONE THING A STRANGER CAN SEE. A name taken from the company's own name answers "is this
// customer here" to anybody who can reach the port, with no credential. That is why this exists as a control
// and not as a field somebody edits in a store.
function tenantNameControl(host) {
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const st = _pkiTransportAuthority || {};
  if (!st.has_authority) return el("div", { style: "display:none" });
  const ready = _pkiNameRename || {};
  const moving = !!st.renaming;
  const mayFinish = moving && ready.may_retire_previous === true;
  // ★ A CHANGE COULD NOT BE STARTED HERE (0.5.2, B6). The name a change moves to is the one made from the tenant's
  // ID (derived_server_name), the name a new authority is given: it does not spell out the customer, which is what
  // the change is for, and nobody types it. Offered only while the name in use is another one.
  const target = String(st.derived_server_name || "");
  const mayStart = !moving && pkiTenantActAllowed() && target !== "" && target !== String(st.server_name || "");
  return pkiMovementCard({
    host,
    title: bl({ en: "The name this tenant's devices dial", ja: "このテナントの端末が接続に使う名前" }),
    badge: moving ? uiBadge(bl({ en: "being changed", ja: "変更中" }), "warn") : null,
    nowLabel: bl({ en: "Now:", ja: "現在：" }),
    now: st.server_name || "",
    waiting: moving
      ? (mayFinish
          ? bl({ en: "Every device is sending the new name. Finishing drops the old one.",
                 ja: "すべての端末が新しい名前で接続しています。完了すると、古い名前は使えなくなります。" })
          : pkiWaitingFor((ready.still_sending_previous || []).concat(ready.never_reported || []),
              bl({ en: "Waiting for devices to report which name they send.",
                   ja: "どちらの名前で接続しているか、端末からの報告を待っています。" })))
      // ★ NOTHING IS SAID ABOUT CHANGING IT WHILE NOTHING IS CHANGING (2026-12-12, found writing the help). The
      // idle card explained how a change goes before any control started one. A free-text name is still not
      // offered (a name the company would choose is one an observer reads in plaintext SNI): "Change the name"
      // moves to the name made from the tenant's ID, and its confirmation says how the change goes.
      : null,
    actions: moving
      ? [
          mayFinish ? {
            label: bl({ en: "Finish the change", ja: "変更を完了" }),
            path: "/admin/tenant-transport-authority/retire-previous-name",
            done: bl({ en: "Finished — the old name is gone.", ja: "完了しました。古い名前は使えなくなりました。" }),
          } : null,
          {
            label: bl({ en: "Take it back", ja: "取りやめる" }),
            path: "/admin/tenant-transport-authority/abandon-rename",
            done: bl({ en: "Back on the name devices already know. Nothing was dropped.",
                       ja: "変更を取りやめました。端末がすでに知っている名前を、そのまま使えます。" }),
          },
        ]
      : (mayStart ? [{ label: bl({ en: "Change the name", ja: "名前を変更" }), onClick: () => startTenantNameChange(host, target) }] : []),
  });
}

// startTenantNameChange moves the tenant's devices to the name made from its ID, after the reader confirms it. Both
// names are served while devices move; the card then offers to finish the change or take it back.
async function startTenantNameChange(host, target) {
  const ok = await uiConfirm({
    title: bl({ en: "Change the name this tenant's devices dial?", ja: "このテナントの端末が接続に使う名前を変えますか？" }),
    body: bl({ en: "Devices will dial " + target + ", a name made from this tenant's ID that does not show the tenant's name. " +
                   "Both names work while devices move over. Once every device sends the new name, Finish the change drops the old one.",
               ja: "端末が接続に使う名前を「" + target + "」に変えます。この名前はテナントの ID から作られ、テナントの名前を含みません。" +
                   "端末が移るまでは、どちらの名前でも接続できます。すべての端末が新しい名前で接続したら、「変更を完了」で古い名前を使えなくします。" }),
    confirmLabel: bl({ en: "Change the name", ja: "名前を変更" }),
  });
  if (!ok) return;
  const r = await apiFetch("POST", "/admin/tenant-transport-authority/rename", {});
  if (!r.ok) { pkiRefused(r); return; }
  uiToast(bl({ en: "The change has started. Devices move to the new name when they next take their configuration.",
               ja: "変更を始めました。端末は、次に設定を受け取ったときに新しい名前へ移ります。" }), "ok");
  loadCertMap(host);
}

// tenantDeviceAuthorityControl is what issues this organization's device certificates. Replacing it runs the
// OTHER way round from the certificate above: here the device presents and the Edge checks, so the new one
// starts issuing immediately and the old one must stay accepted until the last device has been re-issued.
function tenantDeviceAuthorityControl(host) {
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const st = _pkiDeviceAuthority || {};
  if (!st.has_authority) return el("div", { style: "display:none" });
  // Only the CP evaluates the same shared population, freshness and regional
  // evidence as the retirement POST. An Edge-local observation is diagnostic.
  const ready = st.retirement_readiness || {};
  const moving = !!st.rotating;
  const tookBack = !!st.rotation_abandoned;
  const mayFinish = moving && ready.allowed === true;
  return pkiMovementCard({
    host,
    title: bl({ en: "What issues this tenant's device certificates",
                ja: "このテナントの端末証明書を発行する CA" }),
    badge: moving
      ? uiBadge(tookBack ? bl({ en: "taken back", ja: "取りやめ済み" }) : bl({ en: "being replaced", ja: "入れ替え中" }),
                tookBack ? "" : "warn")
      : null,
    nowLabel: bl({ en: "Issuing now:", ja: "いま発行している CA：" }),
    now: (tookBack || !moving ? (st.signing && st.signing.subject) : (st.incoming && st.incoming.subject)) || "",
    waiting: moving
      ? (mayFinish
          ? bl({ en: "The control plane verified the retirement conditions. Registered device CAs that remain valid are retained. Conditions are checked again when you finish.",
                 ja: "古い CA を外す条件がそろっていることを確かめました。このテナントに登録した CA のうち、有効なものはそのまま残ります。完了するときに、条件をもう一度確かめます。" })
          // The reason is the control plane's gate, in its English and usually with a pki_ code: said through the
          // same words as a refused button, and as the server wrote it on the English screen.
          : ready.reason
            ? bl({ en: "Retirement is not ready: " + ready.reason,
                   ja: "まだ入れ替えを完了できません。" + (/^pki_[a-z_]+/.test(String(ready.reason))
                     ? pkiRefusalText({ error: String(ready.reason) }, 409) : "") })
            : bl({ en: "Retirement is not ready: the control plane's verification is unavailable. Reload to check again.",
                   ja: "まだ入れ替えを完了できません。完了できるかどうかを確かめられませんでした。再読み込みして、もう一度確かめてください。" }))
      : bl({ en: "Devices may use this managed CA or another device CA registered to this organization.",
             ja: "端末は、この CA が発行した証明書か、このテナントに登録したほかの CA の証明書を使えます。" }),
    actions: moving
      ? [
          mayFinish ? {
            label: bl({ en: "Finish the replacement", ja: "入れ替えを完了" }),
            path: "/admin/tenant-device-authority/retire-previous",
            done: bl({ en: "Retirement saved. Each region applies it on its next refresh.", ja: "入れ替えの完了を保存しました。各リージョンには、次の更新で反映されます。" }),
          } : null,
          tookBack ? null : {
            label: bl({ en: "Take it back", ja: "取りやめる" }),
            path: "/admin/tenant-device-authority/abandon-rotation",
            done: bl({ en: "New certificates come from the one in force again; both stay accepted.",
                       ja: "入れ替えを取りやめました。新しい証明書は元の CA から発行します。どちらの CA の証明書も、引き続き受け付けます。" }),
          },
        ]
      : [{
          label: bl({ en: "Replace it", ja: "入れ替える" }),
          path: "/admin/tenant-device-authority/rotate",
          done: bl({ en: "Replacement started — devices move as they renew.",
                     ja: "入れ替えを始めました。端末は、証明書を更新するときに新しい CA に移ります。" }),
          kind: "ui-btn-primary",
        }],
  });
}

// tenantInterceptionControl is whose root this organization's traffic is inspected under. A root this deployment
// made since 2026-12-06 keeps its key here, and the control plane signs the next issuing CA under it a year before
// the current one ends (issuing_renewed_by_deployment, issuing_renews_on): the idle text says when, and that the
// devices keep their root. A root an organization brought, or one made before then, has only its issuing key here,
// and the idle text says the root is replaced when the issuing CA ends. Neither says the root was "handed over",
// which is false for a root made here.
function tenantInterceptionControl(host) {
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const st = _pkiInterceptionAuthority || {};
  if (!st.has_authority) return el("div", { style: "display:none" });
  const ready = _pkiInterceptionRotation || {};
  const staged = !!st.staged;
  const mayPromote = staged && ready.may_promote === true;
  return pkiMovementCard({
    host,
    title: bl({ en: "Whose root this tenant's traffic is inspected under",
                ja: "このテナントの通信を傍受するルート CA" }),
    badge: staged ? uiBadge(bl({ en: "new one waiting", ja: "次のルート CA が待機中" }), "warn") : null,
    nowLabel: bl({ en: "In use:", ja: "使用中：" }),
    now: (st.root && st.root.subject) || "",
    waiting: staged
      ? (mayPromote
          ? bl({ en: "Every device trusts the new root. Switching is safe now.",
                 ja: "すべての端末が新しいルート証明書を信頼しています。いま切り替えても問題ありません。" })
          : ((ready.does_not_hold || []).length || (ready.never_reported || []).length || !(ready.not_adopted || []).length)
            ? pkiWaitingFor((ready.does_not_hold || []).concat(ready.never_reported || [], ready.not_adopted || []),
                bl({ en: "Waiting for devices to trust the new root.",
                     ja: "端末が新しいルート証明書を信頼するのを待っています。" }))
              // Said whoever is being waited for: what to do about it, and what does not do it.
              + bl({ en: " Put the new root on them with device management or by hand; a device configuration made now still carries the root in use.",
                     ja: "新しいルート証明書は、MDM か手作業で端末に入れてください。いま端末の設定を作ると、入るのは使用中のルート証明書です。" })
            // Every device trusts the new root and some have not yet taken the organization's latest information,
            // which the switch also requires (2026-12-05): nothing to put on them, only minutes to wait.
            : pkiWaitingFor(ready.not_adopted, "")
              + bl({ en: " They trust the new root; the organization's latest certificate information reaches them within minutes.",
                     ja: "これらの端末は新しいルート証明書を信頼しています。このテナントの新しい証明書の情報は、数分で届きます。" }))
      : st.issuing_renewed_by_deployment
        ? bl({ en: "Nothing is waiting. This deployment renews the issuing CA under this root on " + uiWhen(st.issuing_renews_on) + ". Devices keep this root.",
               ja: "待機中のものはありません。" + uiWhen(st.issuing_renews_on) + "に、この配備が同じルート CA の下で発行用の CA を作り直します。端末のルート証明書はそのままです。" })
        : bl({ en: "Nothing is waiting. This deployment holds only the issuing key under this root, so it cannot renew the issuing CA. " +
                   "Before the issuing CA ends, replace the root with “Let this deployment make the next one” or “Stage a replacement CA” below.",
               ja: "待機中のものはありません。この配備が持っているのは、このルート CA の下の発行用の鍵だけなので、発行用の CA を作り直せません。" +
                   "発行用の CA の期限が来る前に、下の「この配備で次の CA を作る」か「次の CA を登録」で、ルート CA ごと入れ替えてください。" }),
    actions: staged
      ? [
          // The new root is what devices are being waited for, and a device configuration does not carry it
          // until the switch: it is put on devices with device management or by hand. So it is taken from here.
          st.incoming_root_pem ? {
            label: bl({ en: "Download the new root", ja: "新しいルート証明書をダウンロード" }),
            onClick: () => pkiDownloadPEM({ role: "next-inspection-root", pem: st.incoming_root_pem,
                                            sha256: (st.incoming_root && st.incoming_root.sha256) || "" }),
          } : null,
          st.incoming_root_pem ? {
            label: bl({ en: "As a profile for Macs", ja: "Mac 用のプロファイルでダウンロード" }),
            onClick: () => pkiDownloadMobileconfig({ pem: st.incoming_root_pem,
                                                     subject: (st.incoming_root && st.incoming_root.subject) || "",
                                                     sha256: (st.incoming_root && st.incoming_root.sha256) || "" }),
          } : null,
          mayPromote ? {
            label: bl({ en: "Switch to the new one", ja: "新しいルート CA に切り替える" }),
            path: "/admin/tenant-interception-authority/promote",
            done: bl({ en: "Switched.", ja: "切り替えました。" }),
            kind: "ui-btn-primary",
          } : null,
          {
            label: bl({ en: "Take it back", ja: "取りやめる" }),
            path: "/admin/tenant-interception-authority/withdraw-incoming",
            done: bl({ en: "Taken back. Nothing was being signed with it, so no device is affected.",
                       ja: "取りやめました。まだ何にも署名していなかったので、端末への影響はありません。" }),
          },
        ]
      : [],
  });
}

// tenantTransportAuthorityOffer is what an organization that is served the deployment's shared certificate is
// shown: what that means, and the one act that changes it.
//
// ★ THE NAME IS NOT ASKED FOR. An omitted name is derived from the organization's issued id, and that is the
// safe answer — SNI is plaintext and this deployment strips ECH, so a name taken from the company's own name
// tells every observer between a laptop and the Edge which company that laptop belongs to. A form that invited
// one would collect exactly that. An organization that wants its own domain on its own certificate is a
// deliberate decision made elsewhere, not a default a text field produces.
function tenantTransportAuthorityOffer(host) {
  const card = el("div", { class: "ui-card", style: "margin-bottom:12px" });
  const give = el("button", { class: "ui-btn ui-btn-sm ui-btn-primary",
    text: bl({ en: "Give this tenant its own", ja: "専用の名前と証明書を作る" }) });
  give._label = give.textContent;
  give.addEventListener("click", async () => {
    give.disabled = true;
    give.textContent = bl({ en: "Working…", ja: "実行中…" });
    const r = await apiFetch("POST", "/admin/tenant-transport-authority", {}, "control");
    give.disabled = false;
    give.textContent = give._label;
    if (!r.ok) {
      pkiRefused(r);
      return;
    }
    uiToast(bl({ en: "Done. Devices installed from now on dial this tenant's own name.",
                 ja: "作成しました。これからインストールする端末は、このテナント専用の名前で接続します。" }), "ok");
    loadCertMap(host);
  });
  // Same shape as the movement cards beside it — title, button on the right, sentence under — so this reads as
  // the same object in a different state rather than a different screen.
  card.appendChild(el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" }, [
    el("strong", { text: bl({ en: "The name this tenant's devices dial", ja: "このテナントの端末が接続に使う名前" }) }),
    el("span", { style: "flex:1 1 auto" }), pkiTenantActAllowed() ? give : null,
  ].filter(Boolean)));
  card.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px", text: bl({
    en: "This tenant's devices dial the deployment's shared name and are served the deployment's own " +
        "certificate. Giving it one of its own means its devices verify this deployment with nothing but " +
        "their own tenant's anchor — and it is what a device installed after that is told to send.",
    ja: "このテナントの端末は、配備共通の名前で接続し、配備共通の証明書を受け取っています。専用の名前と" +
        "証明書を作ると、端末はこのテナント専用の証明書だけで接続先を検証するようになります。これから" +
        "インストールする端末には、専用の名前が配られます。" }) }));
  return card;
}

function tenantTransportAuthorityControl(host) {
  // An operator answering for the whole deployment is not inside an organization, so there is nothing here to
  // rotate — the same reason the interception control below hides itself.
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const st = _pkiTransportAuthority || {};
  if (!st.has_authority) {
    // ★★★ AND UNTIL 2026-08-28 THIS SCREEN SIMPLY VANISHED HERE, WHICH LEFT NO WAY TO GIVE ONE. Every act a
    // transport authority has — replace it, rename it, finish, take it back — was on this screen, and the one
    // act that has to come first was on none of them: a customer could manage an authority they could never
    // create. The route has existed since 2026-08-20.
    //
    // Not an error and not a warning: most organizations are served the deployment's own certificate, and
    // saying "no authority" as a problem would make a normal state look broken. It is an offer.
    return tenantTransportAuthorityOffer(host);
  }
  const card = el("div", { class: "ui-card", style: "margin-bottom:12px" });
  const line = el("div", { class: "ui-view-desc", style: "margin-top:6px" });
  const busy = (b, on) => { b.disabled = on; b.textContent = on ? bl({ en: "Working…", ja: "実行中…" }) : b._label; };

  const replace = el("button", { class: "ui-btn ui-btn-sm ui-btn-primary",
    text: bl({ en: "Replace it", ja: "入れ替える" }) });
  replace._label = replace.textContent;
  replace.addEventListener("click", async () => {
    busy(replace, true);
    const r = await apiFetch("POST", "/admin/tenant-transport-authority/rotate", {});
    busy(replace, false);
    if (!r.ok) {
      pkiRefused(r);
      return;
    }
    uiToast(bl({ en: "Replacement started — devices are being told about it now.",
                 ja: "入れ替えを始めました。いま端末に知らせています。" }), "ok");
    loadCertMap(host);
  });

  const finish = el("button", { class: "ui-btn ui-btn-sm",
    text: bl({ en: "Finish the replacement", ja: "入れ替えを完了" }) });
  finish._label = finish.textContent;
  finish.addEventListener("click", async () => {
    busy(finish, true);
    const r = await apiFetch("POST", "/admin/tenant-transport-authority/retire-previous", {});
    busy(finish, false);
    if (!r.ok) {
      pkiRefused(r);
      return;
    }
    uiToast(bl({ en: "Retirement saved. Each region applies it on its next refresh.", ja: "入れ替えの完了を保存しました。各リージョンには、次の更新で反映されます。" }), "ok");
    loadCertMap(host);
  });

  const takeBack = el("button", { class: "ui-btn ui-btn-sm",
    text: bl({ en: "Take it back", ja: "取りやめる" }) });
  takeBack._label = takeBack.textContent;
  takeBack.addEventListener("click", async () => {
    busy(takeBack, true);
    const r = await apiFetch("POST", "/admin/tenant-transport-authority/abandon-rotation", {});
    busy(takeBack, false);
    if (!r.ok) {
      pkiRefused(r);
      return;
    }
    uiToast(bl({ en: "Taken back. Nothing was served under it, so no device is affected.",
                 ja: "取りやめました。新しい方はまだ使われていなかったので、端末への影響はありません。" }), "ok");
    loadCertMap(host);
  });

  card.appendChild(el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" }, [
    el("strong", { text: bl({ en: "The certificate this tenant's devices trust",
                              ja: "このテナントの端末が信頼する証明書" }) }),
    st.rotating ? uiBadge(bl({ en: "being replaced", ja: "入れ替え中" }), "warn") : null,
    el("span", { style: "flex:1 1 auto" }),
    !pkiTenantActAllowed() ? null : st.rotating ? finish : replace,
    // ★ THE WAY BACK, which this control did not have (2026-08-22). A replacement could only be ENDED by
    // finishing it — so an operator who started the wrong one had no way out of the screen they were on.
    // Safe by construction here: an incoming authority is only ANNOUNCED until it is finished, so taking it
    // back removes something no device is relying on.
    st.rotating && pkiTenantActAllowed() ? takeBack : null,
  ].filter(Boolean)));
  // ★★★ WHAT IT IS NOW, WHICH THIS CARD DID NOT SAY (2026-09-05, read off a live deployment). The three
  // cards beside it all lead with the fact — "Now:", "In use:", "Issuing now:" — and this one offered
  // "Replace it" over prose alone, so the operator was given the act without its object. The server did not
  // send it either; GET /admin/tenant-transport-authority now reports the certificate the way its two
  // siblings do.
  if (st.signing && st.signing.subject) {
    card.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px" }, [
      document.createTextNode(bl({ en: "In use: ", ja: "使用中：" })),
      el("strong", { text: st.signing.subject }),
    ]));
  }
  if (st.rotating && st.incoming && st.incoming.subject) {
    card.appendChild(el("div", { class: "ui-view-desc" }, [
      document.createTextNode(bl({ en: "Being handed out alongside: ", ja: "並べて配布中：" })),
      el("strong", { text: st.incoming.subject }),
    ]));
  }
  card.appendChild(line);
  line.textContent = st.rotating
    ? bl({ en: "Both are being handed out. Each Edge moves to the new one on its own, once every device of this tenant has been seen holding it. Finish when they all have — that removes the old one for good.",
           ja: "いまは新旧の両方を配っています。このテナントのすべての端末が新しい方を持っていると確かめられたら、DSSE Edge がそれぞれ新しい方に移ります。すべての DSSE Edge が移ったら、入れ替えを完了してください。完了すると古い方は削除され、元に戻せません。" })
    : bl({ en: "Replacing does not swap it. The new one is handed out alongside, and each Edge moves only after every device of this tenant holds it.",
           ja: "入れ替えても、すぐには切り替わりません。新しい方をいまの証明書と並べて配り、このテナントのすべての端末が受け取ってから、DSSE Edge がそれぞれ移ります。" });
  return card;
}

function tenantInterceptionCAControl(host) {
  // ★ AN OPERATOR ANSWERING FOR THE WHOLE DEPLOYMENT IS NOT IN A TENANT, so "this tenant's interception
  // authority" would be a sentence about nobody, with a button that resolves "self" to nothing and is refused.
  // They reach a tenant's PKI by entering that tenant — which is the arrangement this control exists to serve.
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const card = el("div", { class: "ui-card", style: "margin-bottom:12px" });
  const line = el("div", { class: "ui-view-desc", style: "margin-top:6px" });
  const add = el("button", { class: "ui-btn ui-btn-sm ui-btn-primary",
    text: bl({ en: "Load this tenant's interception CA", ja: "持っている CA を登録" }) });
  add.addEventListener("click", () => openTenantInterceptionCAForm(host, !!(_pkiTenantInterception && _pkiTenantInterception.has_authority)));

  // ★★★ THE ORDINARY CASE HAD NO BUTTON, ONLY A curl (2026-09-06, the operator: "PKI that is only completable
  // with curl should not exist — all of it belongs in the Admin Console").
  //
  // There are two shapes here, exactly as there are for a tenant's device identities one card below:
  //
  //   they bring their own root — loaded above, three PEMs, and this deployment signs under what they gave
  //   this deployment makes one — created here, and the organization gets a root of its own
  //
  // The second is the ordinary onboarding case: an organization without a CA team, which is most of them.
  // The route has accepted it since 2026-08-30 — an empty body means "make one for this organization" — and
  // this screen never offered it, so the only way to finish an organization's PKI was to post an empty body
  // by hand. Every organization on this deployment was completed that way, which is the tell: the product
  // could not do what the product's own walkthrough did.
  const mint = el("button", { class: "ui-btn ui-btn-sm",
    text: bl({ en: "Let this deployment make one", ja: "この配備で CA を作る" }) });
  mint.addEventListener("click", async () => {
    mint.disabled = true;
    const body = {};
    if (operateTenant) body.tenant_id = operateTenant;
    const r = await apiFetch("POST", "/admin/tenant-interception-authority", body);
    mint.disabled = false;
    if (!r.ok) { pkiRefused(r); return; }
    // ★ AND WHAT IT DOES NOT REACH. A device holds the root its configuration carried on the day it was
    // installed, so the ones already out there are still on the previous answer. Said here, once, rather than
    // discovered as a device that refuses every page.
    uiToast(bl({
      en: "Done. This tenant's traffic is inspected under its own root. Devices set up from now on carry that "
        + "root in their configuration; devices already installed are still on the previous one and need a "
        + "configuration made after today.",
      ja: "作成しました。このテナントの通信は、これから専用のルート CA で傍受します。これから設定する端末は、"
        + "このルート証明書を設定と一緒に受け取ります。すでに設定を入れた端末は前のルート証明書のままなので、"
        + "今日以降に作った設定を入れ直してください。" }), "ok");
    loadCertMap(host);
  });

  // The next one, for an organization that has one. An authority this deployment made cannot have its issuing
  // certificate signed again when it ends — the root's key is not kept — so the whole authority is replaced,
  // and an organization that had this deployment make its first one has nobody to make three PEMs for the
  // next. It is staged like a replacement that was brought: handed out alongside, switched by a separate act.
  const mintNext = el("button", { class: "ui-btn ui-btn-sm",
    text: bl({ en: "Let this deployment make the next one", ja: "この配備で次の CA を作る" }) });
  mintNext.addEventListener("click", async () => {
    const ok = await uiConfirm({
      title: bl({ en: "Make the next interception CA?", ja: "次の傍受用の CA を作りますか？" }),
      body: bl({
        en: "This deployment makes a new root and issuing CA for this tenant and hands them out alongside the "
          + "ones in use. Nothing is switched now: each Edge moves only after every device of this tenant holds "
          + "the new root.",
        ja: "このテナントの新しいルート CA と発行用の CA をこの配備で作り、いま使っているものと並べて配ります。"
          + "この操作では切り替わりません。このテナントのすべての端末が新しいルート証明書を持ってから、"
          + "DSSE Edge がそれぞれ移ります。" }),
      confirmLabel: bl({ en: "Make the next one", ja: "次の CA を作る" }),
    });
    if (!ok) return;
    mintNext.disabled = true;
    const body = { make_next: true };
    if (operateTenant) body.tenant_id = operateTenant;
    const r = await apiFetch("POST", "/admin/tenant-interception-authority", body);
    mintNext.disabled = false;
    if (!r.ok) { pkiRefused(r); return; }
    uiToast(bl({ en: "The next CA is made. The current one remains in use. Download the new root above and put it on this tenant's devices; switch once they all hold it.",
                 ja: "次の CA を作りました。いまの CA を引き続き使います。上の「新しいルート証明書をダウンロード」から取得して、このテナントの端末に入れてください。すべての端末に入ったら、切り替えてください。" }), "ok");
    loadCertMap(host);
  });

  // Whether this organization already has one is the server's answer, not a guess: the mint is offered only
  // when the authority read came back and said there is none. EnsureCA returns the existing authority
  // unchanged, so a button shown beside one that exists is a control that cannot fail and teaches nothing.
  const answered = !!_pkiTenantInterception && typeof _pkiTenantInterception.has_authority === "boolean";
  const hasOwn = !!(_pkiTenantInterception && _pkiTenantInterception.has_authority);
  // Importing another authority stages it; it does not replace the active signer.
  // Keep that existing operation reachable once an authority has been installed.
  if (hasOwn) add.textContent = bl({ en: "Stage a replacement CA", ja: "次の CA を登録" });
  add.disabled = !answered || !!(_pkiTenantInterception && _pkiTenantInterception.staged);
  mintNext.disabled = add.disabled;
  const mayAct = pkiTenantActAllowed();
  card.appendChild(el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" }, [
    el("strong", { text: bl({ en: "This tenant's interception authority", ja: "このテナントの傍受用の CA" }) }),
    el("span", { style: "flex:1 1 auto" }),
    (mayAct && answered && !hasOwn) ? mint : null,
    (mayAct && answered && hasOwn) ? mintNext : null,
    mayAct ? add : null,
  ].filter(Boolean)));
  card.appendChild(line);
  // ★ THE SENTENCE COMES FROM THE SERVER'S ANSWER, NOT FROM A KEY THIS FILE MADE UP (2026-08-18). The first
  // draft counted `per_tenant_issuers`, which /admin/interception-intermediate does not return — so the card
  // read "this tenant has no interception authority of its own" directly above a card showing that tenant's
  // own root. The endpoint now answers about the tenant in scope and says which of the cases this is; the
  // detail sentence is its words, in the reader's terms, rather than this file's guess.
  const st = _pkiMapCustody || {};
  const mode = String(st.mode || "");
  const known = {
    own_offline_root: { en: "Traffic is inspected under this tenant's own root. A replacement is staged while devices adopt it; the current authority remains in use until promotion.",
                        ja: "このテナント専用のルート CA で傍受しています。次の CA は、端末が信頼するまで待機させ、切り替えるまではいまの CA を使います。" },
    node_intermediate: { en: "This tenant is inspected under the deployment's own intermediate — the anchor its devices already trust — rather than a root of its own.",
                         ja: "このテナントは、専用のルート CA ではなく、端末がすでに信頼している配備共通の CA で傍受しています。" },
    // ★ A tenant with no CA of its own is inspected under the deployment's root (2026-12-11): the signing path has
    // done so since 2026-08-28, and this card said "not intercepted" until the answer behind it was corrected.
    deployment_root: { en: "This tenant has no interception CA of its own, so its traffic is inspected under this deployment's own root CA, which its devices already trust. To inspect it under a root of its own, let this deployment make one or load one it already has.",
                       ja: "このテナントには専用の傍受用の CA がないため、端末がすでに信頼している配備共通のルート CA で傍受しています。専用の CA で傍受するには、この配備で CA を作るか、持っている CA を登録してください。" },
    none: { en: "This tenant has no interception authority of its own, so its traffic is not inspected at all — it is deliberately not signed under another tenant's CA. Two ways out, and a tenant is in one of them: let this deployment make a root for it, or load a root it already has.",
            ja: "このテナントには専用の傍受用の CA がないため、通信を傍受していません。ほかのテナントの CA で代わりに署名することもありません。この配備で CA を作るか、持っている CA を登録してください。" },
    revoked: { en: "This tenant's interception authority was revoked here, so its traffic is not inspected until a replacement is loaded.",
               ja: "このテナントの傍受用の CA は、この配備で失効させています。新しい CA を登録するまで、このテナントの通信は傍受しません。" },
    shared: { en: "This deployment signs every tenant under one authority.", ja: "この配備では、すべてのテナントの傍受に共通の CA を1つ使っています。" },
  }[mode];
  // ★★★ AND WHEN THIS NODE CANNOT ANSWER, SAY WHAT THE AUTHORITY DOES (2026-09-03). A control plane refuses
  // /admin/interception-intermediate by design — it holds authorities and serves no traffic — so on the node
  // an operator actually opens this screen against, `mode` was always empty and this card always read "could
  // not be determined", directly beneath a card naming the organization's root IN USE. Worse, it went on
  // offering "Load this tenant's interception CA", which invites replacing an authority that exists.
  //
  // The authority endpoint is the one the refusal names, and the control plane answers it. Whether an
  // organization HAS its own authority and what its traffic is inspected UNDER are two questions; this card
  // asks the first when it cannot have the second, and says which it is answering.
  const auth = _pkiTenantInterception || {};
  // ★★★ AND "HAS ONE" OUTRANKS "IS NOT INSPECTED UNDER ONE" (2026-09-06, seen one second after minting an
  // authority from the button above). The custody read is an EDGE's answer about what it currently signs with,
  // and an Edge learns about a new authority on its next fetch — so for that minute it truthfully says "none",
  // and this card printed "This tenant has no interception authority of its own" directly beneath a card
  // naming that tenant's root by subject. The card above and the card below disagreed on the same screen,
  // which is the defect this file has already been fixed for once, arriving from the other direction.
  //
  // The two are different questions. When the authority answer says there IS one, the custody answer can only
  // add WHEN it takes effect — never deny it.
  // ★★★ AND "none" WAS NOT THE ONLY WAY TO SAY IT (2026-09-06, second walk, on a deployment built from the
  // tree). This branch was written for a custody read that said "none"; the read can equally say `shared` —
  // "This deployment signs every tenant under one authority" — or `node_intermediate`, and both were printed
  // directly beneath a card naming this organization's own root by subject. Same defect, different word for
  // the same lag: an Edge that has not fetched yet describes the world before the mint.
  //
  // So the rule is about MEANING, not about one value: any custody answer that says this organization is not
  // inspected under a root of its own is describing the moment before the Edges catch up, and the authority
  // answer outranks it. `revoked` is deliberately NOT in that set — it says this organization's authority was
  // taken out of service here, which is a real conflict and must stay visible.
  const custodyDeniesItsOwn = mode === "none" || mode === "shared" || mode === "node_intermediate";
  if (auth.has_authority && (!known || custodyDeniesItsOwn)) {
    const issuing = (auth.issuing && auth.issuing.subject) ? auth.issuing.subject : "";
    line.textContent = custodyDeniesItsOwn ? bl({
      en: "This tenant has its own interception authority" + (issuing ? " — issuing: " + issuing : "") +
        ". The Edges have not picked up its issuing tier yet; each does on its next fetch, and this tenant's "
        + "traffic is inspected under this root from then on.",
      ja: "このテナントは専用の傍受用の CA を持っています" + (issuing ? "（発行用の CA：" + issuing + "）" : "") +
        "。DSSE Edge はまだ、この発行用の CA を受け取っていません。それぞれ、次に取得したときに受け取り、" +
        "それからはこのルート CA で傍受します。",
    }) : bl({
      en: "This tenant has its own interception authority" + (issuing ? " — issuing: " + issuing : "") +
        ". What its traffic is inspected under is an Edge's answer, and this screen asked the control plane, " +
        "which holds authorities and serves no traffic.",
      ja: "このテナントは専用の傍受用の CA を持っています" + (issuing ? "（発行用の CA：" + issuing + "）" : "") +
        "。実際にどの CA で傍受しているかは、DSSE Edge にしか分かりません。この画面が問い合わせたのは通信を扱わない" +
        "管理サーバーなので、ここでは確かめられません。",
    });
    return card;
  }
  // An unrecognised mode says what it is rather than picking the most alarming branch by default — the whole
  // defect above was a screen confidently asserting the wrong one.
  line.textContent = known ? bl(known)
    // ★ "NO AUTHORITY" IS AN ANSWER, AND IT WAS BEING PRINTED AS "COULD NOT BE DETERMINED". The authority read
    // above says so plainly; only the custody read (an Edge's answer) is missing on a control plane, and that
    // is a different question. A screen that calls a known state unknown hides the control that fixes it.
    : answered && !hasOwn
    // The authority read says the same: with no root of its own, a tenant is inspected under the deployment's.
    ? bl({ en: "This tenant has no interception CA of its own, so its traffic is inspected under this deployment's "
             + "own root CA. To inspect it under a root of its own, let this deployment make one or load one it "
             + "already has. The configuration its devices install carries that root, so nothing is placed on "
             + "them by hand.",
           ja: "このテナントには専用の傍受用の CA がないため、配備共通のルート CA で傍受しています。専用の CA で"
             + "傍受するには、この配備で CA を作るか、持っている CA を登録してください。ルート証明書は端末に"
             + "入れる設定に含まれるので、手で入れる必要はありません。" })
    : bl({ en: "The interception authority for this tenant could not be determined from this node.",
           ja: "このサーバーからは、このテナントの傍受用の CA を確かめられませんでした。" });
  return card;
}

function openTenantInterceptionCAForm(host, replacing = false) {
  // uiField is the whole form vocabulary on this screen — get()/setError() and nothing invented. (An earlier
  // draft of this control called a uiTextarea that does not exist, which would have rendered an empty modal
  // and told nobody why. Same family as the response keys the Console once invented for itself.)
  const field = (name, label, hint) => uiField({ name, type: "textarea", label: bl(label), hint: bl(hint) });
  const root = field("root_cert_pem", { en: "Root certificate", ja: "ルート証明書" },
    { en: "The anchor this tenant's devices trust. Certificate only.", ja: "このテナントの端末が信頼する証明書です。証明書だけを入れてください。" });
  const inter = field("intermediate_cert_pem", { en: "Issuing certificate", ja: "発行用の CA の証明書" },
    { en: "The intermediate issued by that root. Certificate only.", ja: "そのルート CA が発行した中間 CA の証明書です。証明書だけを入れてください。" });
  // ★ THE ONE FIELD THAT IS A PRIVATE KEY, SAID PLAINLY. The Edge mints a leaf per host, so it has to hold
  // this key — that is inherent, not an oversight. What is NOT inherent is letting somebody paste it without
  // knowing: this is the only field on the whole Certificates screen that asks for a key, and every other one
  // says "never paste a private key".
  const key = field("intermediate_key_pem", { en: "Issuing private key — this is a key, not a certificate", ja: "発行用の CA の秘密鍵（証明書ではなく鍵です）" },
    { en: "The key belonging to the issuing certificate. The Edge signs with it and never returns it.",
      ja: "発行用の CA の証明書と対になる秘密鍵です。DSSE Edge が署名に使います。入れた鍵は、あとから取り出せません。" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl(replacing
    ? { en: "Stage replacement", ja: "次の CA を登録" } : { en: "Load", ja: "登録" }) });
  const m = uiModal({
    title: bl(replacing ? { en: "Stage a replacement interception CA", ja: "次の傍受用の CA を登録" }
      : { en: "Load this tenant's interception CA", ja: "このテナントの傍受用の CA を登録" }),
    body: [
      el("p", { class: "ui-view-desc", text: bl({
        en: "This authority decrypts this tenant's traffic. It is issued from the tenant's own offline root, never from the provider's — the two are independent, and the provider does not hold this root. Its devices must trust the root before this takes effect.",
        ja: "この CA で、このテナントの通信を傍受します。この CA はテナント自身のオフラインのルート CA から発行したもので、オペレーターはこのルート CA を持ちません。傍受を始めるには、先に端末がこのルート証明書を信頼している必要があります。" }) }),
      root.el, inter.el, key.el,
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    const read = (f) => String(f.get() || "").trim();
    // ★★★ THE AUTHORITY'S ROUTE, NOT THE INSPECTION ONE (2026-08-27, found by walking this screen on a
    // deployment with a real organization in it). This posted to /admin/interception-intermediate/{tenant} —
    // which is an EDGE's route, about what a node inspects under — so the control plane answered
    //
    //	this node holds organizations' interception AUTHORITIES but serves no traffic … Ask an Edge; the
    //	authority itself is at /admin/tenant-interception-authority
    //
    // naming its own replacement. Handing an organization's authority to the operator is a control-plane act:
    // it is an IMPORT, not a creation, and the field names differ because the two routes are about different
    // things. The device-CA form beside this one already posts to the authority's route and works.
    const body = {
      root_pem: read(root),
      issuing_cert_pem: read(inter),
      issuing_key_pem: read(key),
    };
    if (operateTenant) body.tenant_id = operateTenant;
    const missing = !body.root_pem || !body.issuing_cert_pem || !body.issuing_key_pem;
    if (missing) { root.setError(bl({ en: "All three are required.", ja: "3つとも入れてください。" })); return; }
    submit.disabled = true;
    // ★ THE TENANT IS NAMED ONLY WHEN AN OPERATOR HAS ENTERED ONE. A customer administrator never has
    // operateTenant, and the route resolves the caller's own organization — the same idiom as the device-CA
    // form. It refuses a different tenant without cross-tenant rights.
    const r = await apiFetch("POST", "/admin/tenant-interception-authority", body);
    if (!r.ok) {
      submit.disabled = false;
      const msg = pkiRefusalText(r.body, r.status, { en: "The certificates or the key were not accepted.",
        ja: "証明書か秘密鍵を受け付けませんでした。3つとも PEM 形式で入れているか、組み合わせが合っているかを確かめてください。" });
      key.setError(msg); pkiToast(msg, "err", pkiRefusalDetail(r.body, r.status)); return;
    }
    m.close();
    uiToast(bl(r.body && r.body.staged === true
      ? { en: "Replacement staged. The current authority remains in use. Wait for device adoption before switching.",
          ja: "次の CA を登録しました。いまの CA を引き続き使います。端末が新しいルート証明書を信頼してから、切り替えてください。" }
      : { en: "Authority saved. Each Edge applies it on its next refresh; devices must trust its root before inspection.",
          ja: "CA を登録しました。DSSE Edge はそれぞれ、次に取得したときに反映します。傍受を始めるには、端末がこのルート証明書を信頼している必要があります。" }), "ok");
    loadCertMap(host);
  });
}

function tenantDeviceCAControl(host) {
  // ★ AN OPERATOR ANSWERING FOR THE WHOLE DEPLOYMENT IS NOT IN A TENANT (2026-12-12, found writing the help), the
  // same reason the four cards beside this one hide themselves: "this tenant's device identity" was a card about
  // nobody, whose buttons would have acted on the operator's own organization, which holds no devices.
  if (pkiDeploymentAct()) return el("div", { style: "display:none" });
  const card = el("div", { class: "ui-card", style: "margin-bottom:12px" });
  const line = el("div", { class: "ui-view-desc", style: "margin-top:6px" });
  const add = el("button", { class: "ui-btn ui-btn-sm ui-btn-primary",
    text: bl({ en: "Register this tenant's device CA", ja: "持っている CA を登録" }) });
  add.addEventListener("click", () => openTenantDeviceCAForm(host));
  // ★★★ THE OTHER WAY IN, WHICH THIS SCREEN COULD READ AND NOT OFFER (2026-08-27, found by enrolling a device
  // into a real organization). There are two shapes and a customer is in exactly one of them:
  //
  //   they bring their own CA  — registered above, and the deployment ADMITS what it issues
  //   the deployment holds one — created here, and the deployment ISSUES the identities
  //
  // A device enrolling with a one-time token has no certificate yet, so it needs the second: something must
  // issue its identity. The Console read /admin/tenant-device-authority to display the state and had no
  // control that posted it, so an organization set up entirely through these screens could be handed an
  // enrolment token that nothing could act on.
  const issue = el("button", { class: "ui-btn ui-btn-sm",
    text: bl({ en: "Let this deployment issue them", ja: "この配備で発行する" }) });
  issue.addEventListener("click", async () => {
    issue.disabled = true;
    const body = {};
    if (operateTenant) body.tenant_id = operateTenant;
    // ★★ THE NAME ON THE CERTIFICATE IS THE ONE THE ORGANIZATION IS CALLED (2026-08-27, seen on the first one
    // this created). Without display_name the authority defaults to the organization's internal id, and it is
    // not a label on a screen — it is the Organization field of the CA, so every device certificate in that
    // organization carries "O=tenant_drcrc6x5pbshmgjpsxwmf6rnn4" forever. The subject is fixed when the
    // authority is minted and EnsureCA returns the existing one unchanged, so the only chance to get it right
    // is here, once.
    const named = await apiFetch("GET", "/admin/tenant");
    const display = (named.ok && named.body && named.body.display_name) || operatingOrganizationName || "";
    if (display) body.display_name = display;
    const r = await apiFetch("POST", "/admin/tenant-device-authority", body);
    issue.disabled = false;
    if (!r.ok) { pkiRefused(r); return; }
    uiToast(bl({ en: "Done. This tenant's devices are issued an identity by this deployment when they enrol.",
                 ja: "設定しました。これからは、このテナントの端末が登録するときに、この配備が端末の身元を発行します。" }), "ok");
    loadCertMap(host);
  });
  // ★★★ IT ASKED A QUESTION THIS ORGANIZATION HAD ALREADY ANSWERED (2026-09-05, read off a live deployment).
  // The card offered both ways with equal weight — "Two ways, and a tenant is in one of them" — directly
  // above a card that said "Issuing now: CN=… Device Identity CA". The state was on the same screen, in the
  // response this file already holds, and this card did not look at it. Pressing the offer would have changed
  // nothing (EnsureCA returns the existing authority), which is the worse kind of wrong control: it does not
  // fail, so the reader learns nothing from pressing it.
  const issuing = !!(_pkiDeviceAuthority && _pkiDeviceAuthority.has_authority);
  const mayAct = pkiTenantActAllowed();
  card.appendChild(el("div", { style: "display:flex; align-items:center; gap:10px; flex-wrap:wrap" }, [
    el("strong", { text: bl({ en: "This tenant's device identity", ja: "このテナントの端末の身元" }) }),
    issuing ? uiBadge(bl({ en: "this deployment issues them", ja: "この配備で発行中" }), "ok") : null,
    el("span", { style: "flex:1 1 auto" }),
    issuing || !mayAct ? null : issue,
    mayAct ? add : null,
  ].filter(Boolean)));
  card.appendChild(line);
  // What it ENABLES, in one line, and what is true right now underneath it.
  line.textContent = issuing
    ? bl({ en: "Settled: this deployment issues this tenant's device identities, which is what a device enrolling with a one-time token needs. Registering a CA they already have is still open — this deployment would then admit what that CA issues as well.",
           ja: "設定済みです。このテナントの端末の身元は、この配備が発行しています。登録トークンを使う端末には、これが必要です。持っている CA も登録すると、その CA が発行した証明書を持つ端末も受け入れます。" })
    : bl({ en: "Two ways, and a tenant is in one of them. Register a CA they already have and this deployment admits what it issues — or let this deployment issue their device identities, which is what a device enrolling with a one-time token needs, because it has no certificate yet. Without either, its devices are refused at the handshake.",
           ja: "方法は2つあります。持っている CA を登録すると、その CA が発行した証明書を持つ端末を受け入れます。この配備で発行すると、まだ証明書を持たない端末にも、登録トークンで登録するときに身元を発行します。どちらもないと、このテナントの端末は接続時に拒否されます。" });
  {
    const rows = _pkiTenantCAs;
    // ★ THE SERVER ALREADY SCOPED THIS, AND THIS FILTER DID NOT (2026-08-18). The predicate keys on
    // operateTenant, which an operator has and a CUSTOMER never does — so for the reader this control is FOR,
    // `!operateTenant` was true and the filter passed everything through. It happened to be harmless because
    // GET /admin/tenant-cas answers a customer with their own registrations only; a filter that does nothing
    // is still worth removing, because the next reader will believe it is what makes this list safe.
    //
    // Kept for the operator, who can receive more than one organization's
    // registrations. Tenant IDs are case-sensitive and an unattributed row is
    // not evidence that it belongs to the selected organization.
    const mine = operateTenant
      ? rows.filter((x) => x.tenant_id === operateTenant)
      : rows;
    // ★ ONE ROW PER TENANT, NOT PER CA (2026-12-12, found writing the help). GET /admin/tenant-cas answers with a
    // row per tenant whose `cas` lists the CAs; this read `subject` off the tenant's row, which has none, so a
    // registered CA showed as "Registered" over an empty line.
    const cas = [].concat(...mine.map((x) => (Array.isArray(x.cas) ? x.cas.map((ca) => ({ ca, tenant: x.tenant_id })) : [])))
      .filter((x) => x.ca && typeof x.ca === "object");
    if (!cas.length) return card;
    card.appendChild(el("div", { class: "ui-view-desc", style: "margin-top:6px" },
      uiBadge(bl({ en: "Registered", ja: "登録済み" }), "ok")));
    cas.forEach(({ ca, tenant }) => {
      // ★ A REGISTERED CA COULD NOT BE TAKEN OFF FROM HERE (0.5.2, B6). The route existed (DELETE
      // /admin/tenant-cas/{tenant}/{sha256}) and refuses a removal anything still depends on; the list offered no
      // button, so a CA registered by mistake, or one a rotation had replaced, stayed until somebody called the API.
      const remove = mayAct && ca.sha256
        ? el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", style: "margin-left:8px",
            text: bl({ en: "Remove", ja: "外す" }), onClick: () => removeTenantDeviceCA(host, ca, String(ca.tenant_id || tenant || "")) })
        : null;
      card.appendChild(el("div", { class: "ui-view-desc", title: ca.sha256 || undefined }, [
        el("code", { text: pkiTenantCAName(ca) }),
        el("span", { style: "margin-left:8px", text: pkiTenantCAExpiry(ca) }),
        remove,
      ].filter(Boolean)));
    });
  }
  return card;
}

// A registered device CA by the name on its certificate, or the start of its fingerprint when it has none.
function pkiTenantCAName(ca) {
  return ca.common_name || (ca.sha256 ? String(ca.sha256).slice(0, 16) + "…" : "—");
}

// Why the server kept a registered device CA, in the reader's words (deviceCAWithdrawalGate's codes). The devices it
// names are the ones the reader has to move first.
function pkiDeviceCAWithdrawalRefusal(body) {
  const code = String((body && body.code) || "");
  const names = (list) => (Array.isArray(list) ? list.filter((x) => typeof x === "string" && x) : []);
  if (code === "device_ca_devices_depend") {
    const still = names(body.still_admitted), unseen = names(body.not_seen);
    const en = ["Not removed: the devices below may be refused at their next connection."];
    const ja = ["外しませんでした。外すと、以下の端末が、次に接続したときに拒否されるおそれがあります。"];
    if (still.length) {
      en.push("Still connecting with a certificate from this CA: " + still.join(", ") + ".");
      ja.push("この CA の証明書で接続している端末：" + still.join("、") + "。");
    }
    if (unseen.length) {
      en.push("Not yet seen connecting by any DSSE Edge: " + unseen.join(", ") + ".");
      ja.push("まだどの DSSE Edge でも接続が確かめられていない端末：" + unseen.join("、") + "。");
    }
    en.push("Give these devices a certificate from another CA first.");
    ja.push("先に、これらの端末に別の CA の証明書を持たせてください。");
    return bl({ en: en.join(" "), ja: ja.join("") });
  }
  if (code === "device_ca_only_one") {
    return bl({ en: "Not removed: it is the only CA this tenant's devices are admitted under, and removing it would leave every device of the tenant refused.",
                ja: "外しませんでした。このテナントの端末を受け入れる CA は、これだけです。外すと、このテナントのすべての端末が拒否されます。" });
  }
  if (code === "device_ca_managed_by_deployment") {
    return bl({ en: "Not removed: this deployment still issues this tenant's device certificates under this CA. Finish its replacement under “What issues this tenant's device certificates” first.",
                ja: "外しませんでした。この配備は、まだこの CA でこのテナントの端末証明書を発行しています。先に「このテナントの端末証明書を発行する CA」で入れ替えを完了してください。" });
  }
  if (code === "device_ca_state_unreadable") {
    return bl({ en: "Not removed: whether a device still depends on this CA could not be read. Try again shortly.",
                ja: "外しませんでした。この CA を使っている端末があるかどうかを読み込めませんでした。少し待ってから、もう一度試してください。" });
  }
  return "";
}

// removeTenantDeviceCA takes one registered device CA off the tenant, after the reader confirms what it does.
async function removeTenantDeviceCA(host, ca, tenant) {
  const name = pkiTenantCAName(ca);
  const ok = await uiConfirm({
    title: bl({ en: "Remove this CA?", ja: "この CA を外しますか？" }),
    body: bl({ en: "Devices holding a certificate from " + name + " are no longer admitted as this tenant's.",
               ja: "「" + name + "」が発行した証明書を持つ端末を、このテナントの端末として受け入れなくなります。" }),
    confirmLabel: bl({ en: "Remove", ja: "外す" }),
    danger: true,
  });
  if (!ok) return;
  const r = await apiFetch("DELETE", "/admin/tenant-cas/" + encodeURIComponent(tenant) + "/" + encodeURIComponent(String(ca.sha256)));
  if (!r.ok) {
    const said = r.status === 409 ? pkiDeviceCAWithdrawalRefusal(r.body) : "";
    pkiToast(said || pkiRefusalText(r.body, r.status), "err", pkiRefusalDetail(r.body, r.status));
    if (r.status === 404) loadCertMap(host);
    return;
  }
  if (!r.body || r.body.durable !== true) {
    uiToast(bl({ en: "The removal was not durably saved. Reload and check the list before trying again.",
                 ja: "外したことを確実に保存できませんでした。再読み込みして一覧を確かめてから、もう一度試してください。" }), "err");
    loadCertMap(host);
    return;
  }
  uiToast(bl({ en: "Removed. Devices holding a certificate from this CA are no longer admitted. Each region applies it on its next refresh.",
               ja: "外しました。この CA が発行した証明書を持つ端末は、受け入れなくなります。各リージョンには、次の更新で反映されます。" }), "ok");
  loadCertMap(host);
}

// When a registered device CA stops admitting devices, in the reader's words.
function pkiTenantCAExpiry(ca) {
  if (ca.expired === true) return bl({ en: "expired", ja: "期限切れ" });
  if (!ca.not_after) return "";
  const days = typeof ca.days_left === "number" ? ca.days_left : null;
  return bl({ en: "valid until " + uiWhen(ca.not_after) + (days === null ? "" : " (" + days + " days left)"),
              ja: uiWhen(ca.not_after) + "まで有効" + (days === null ? "" : "（残り" + days + "日）") });
}

// prefillPEM is set when this is opened from an unattributed CA already on the map: the certificate is known,
// and asking the operator to copy it out of one card and into this form would be asking them to re-supply a
// fact the screen is holding.
//
// placeWith is set when it is opened from the deployment view, where no tenant has been entered: the customer
// tenants the CA can be placed with, one of which the operator chooses. Without it the form is the tenant's own,
// for the tenant entered or the customer's own organization.
function openTenantDeviceCAForm(host, prefillPEM, placeWith) {
  const placing = Array.isArray(placeWith) && placeWith.length > 0;
  const tenantName = (t) => (typeof orgName === "function" ? orgName(t) : String((t && (t.display_name || t.tenant_id)) || ""));
  // The select starts with no tenant chosen: a CA placed with the wrong tenant admits that CA's devices as the
  // wrong tenant's, so the first tenant in the list is never chosen for the operator.
  const tenant = placing ? uiField({ name: "tenant_id", type: "select", required: true, label: bl({ en: "Tenant", ja: "テナント" }),
    value: "", options: [{ value: "", label: bl({ en: "Choose a tenant", ja: "テナントを選んでください" }) }]
      .concat(placeWith.map((t) => ({ value: t.tenant_id, label: tenantName(t) }))) }) : null;
  const pem = uiField({ name: "ca_pem", type: "textarea", label: bl({ en: "The CA certificate (PEM)", ja: "CA の証明書（PEM）" }),
    value: String(prefillPEM || ""),
    hint: bl({ en: "Paste the certificate, or choose the file. Only the certificate — never a private key.",
               ja: "証明書を貼り付けるか、ファイルを選んでください。入れるのは証明書だけです。秘密鍵は入れないでください。" }) });
  const file = el("input", { type: "file", accept: ".pem,.crt,.cer" });
  file.addEventListener("change", () => {
    const f = file.files && file.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => { const area = pem.el.querySelector("textarea"); if (area) { area.value = String(reader.result || ""); area.dispatchEvent(new Event("input", { bubbles: true })); } };
    reader.readAsText(f);
  });
  const submit = el("button", { class: "ui-btn ui-btn-primary",
    text: placing ? bl({ en: "Place", ja: "割り当てる" }) : bl({ en: "Register", ja: "登録" }) });
  const m = uiModal({
    title: placing
      ? bl({ en: "Place this CA with a tenant", ja: "この CA をテナントに割り当てる" })
      : bl({ en: "Register this tenant's device CA", ja: "このテナントの端末の CA を登録" }),
    body: [
      el("p", { class: "ui-view-desc", text: placing
        ? bl({
          en: "Devices holding a certificate from this CA are admitted as the chosen tenant's. It is checked before it is saved: a CA the handshake would not accept is refused rather than written down.",
          ja: "この CA が発行した証明書を持つ端末を、選んだテナントの端末として受け入れます。接続に使えない CA は保存しません。" })
        : bl({
          en: "Devices holding a certificate from this CA are admitted as this tenant's. It is checked before it is saved: a CA the handshake would not accept is refused rather than written down.",
          ja: "この CA が発行した証明書を持つ端末を、このテナントの端末として受け入れます。接続に使えない CA は保存しません。" }) }),
      tenant ? tenant.el : null, pem.el, file,
    ].filter(Boolean),
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit],
  });
  submit.addEventListener("click", async () => {
    const area = pem.el.querySelector("textarea");
    const value = String((area && area.value) || "").trim();
    if (!value) { pem.setError(bl({ en: "Paste the certificate or choose a file.", ja: "証明書を貼り付けるか、ファイルを選んでください。" })); return; }
    if (placing && !String(tenant.get() || "").trim()) { tenant.setError(bl({ en: "Choose the tenant to place this CA with.", ja: "割り当てるテナントを選んでください。" })); return; }
    submit.disabled = true;
    // The organization is the one being operated in — the route refuses a CA for anybody else without
    // cross-tenant rights, and naming it here is what makes the refusal about the right organization.
    //
    // ★ AND AN EMPTY STRING IS NOT A NAME (2026-08-17, measured signed in as a customer administrator).
    // operateTenant is set for an operator and never for a customer, so `operateTenant || ""` posted an empty
    // tenant from the customer's own screen and the route answered 400 "tenant_id and ca_pem are both
    // required" — naming a field the person pressing the button never filled in, on the one control that
    // clears their blocking setup item. The field is omitted when there is nothing to say, and the server
    // answers for the caller's own organization.
    const body = { ca_pem: value };
    let r;
    const chosen = placing ? tenant.get() : "";
    if (placing) {
      // The chosen tenant is named twice: in the body, and as the tenant this one request acts in (apiFetch's
      // tenantOverride). The route refuses an operator whose body names a tenant other than the one the request
      // is acting in, and the tenant acted in is the one whose delegation the server checks.
      body.tenant_id = chosen;
      r = await apiFetch("POST", "/admin/tenant-cas", body, undefined, undefined, chosen);
    } else {
      if (operateTenant) body.tenant_id = operateTenant;
      r = await apiFetch("POST", "/admin/tenant-cas", body);
    }
    if (!r.ok) {
      submit.disabled = false;
      // A tenant that has not handed its management to the operator refuses this with 403. Said in words, on the
      // tenant chosen, because choosing another tenant is what can change the answer.
      const said = String((r.body && (r.body.error || r.body.message)) || "");
      if (placing && r.status === 403 && /has not delegated/.test(said)) {
        const msg = bl({ en: "This tenant has not delegated its management to the operator, so this CA cannot be placed with it.",
                         ja: "このテナントから運用を任されていないため、この CA を割り当てられません。" });
        tenant.setError(msg); pkiToast(msg, "err", pkiRefusalDetail(r.body, r.status)); return;
      }
      const msg = pkiRefusalText(r.body, r.status, { en: "This CA certificate was not accepted.",
        ja: "この CA の証明書を受け付けませんでした。CA の証明書を PEM 形式で入れているかを確かめてください。" });
      pem.setError(msg); pkiToast(msg, "err", pkiRefusalDetail(r.body, r.status)); return;
    }
    if (!r.body || r.body.durable !== true) {
      submit.disabled = false;
      const msg = bl({ en: "The registration was not durably saved. Check its state before retrying; it may be lost on restart.",
                       ja: "登録を確実に保存できませんでした。サーバーを再起動すると失われるおそれがあります。状態を確かめてから、もう一度試してください。" });
      pem.setError(msg); uiToast(msg, "err"); return;
    }
    m.close();
    if (placing) {
      const name = tenantName(placeWith.find((t) => t.tenant_id === chosen) || { tenant_id: chosen });
      uiToast(bl({ en: "Placed with " + name + ". Each region applies it on its next refresh.",
                   ja: "「" + name + "」に割り当てました。各リージョンには、次の更新で反映されます。" }), "ok");
    } else {
      uiToast(bl({ en: "Registration saved. Each region applies it on its next refresh.", ja: "登録を保存しました。各リージョンには、次の更新で反映されます。" }), "ok");
    }
    loadCertMap(host);
  });
}
