"use strict";

// agentprofile.js — "Device configuration": the one file every endpoint needs, made here.
//
// ★★★ BEFORE THIS SCREEN THERE WAS NO WAY TO PRODUCE IT WITHOUT THE REPOSITORY AND THE SIGNING KEY
// (2026-08-25, reported from a real endpoint). Making one meant: ssh to the machine holding the source, find
// cmd/dsse-genprofile, hand it the deployment's raw signing seed as a FILE PATH, and copy the JSON back. An
// operator has no checkout, no Go toolchain, and no shell on the control plane — and the deployment's signing
// key belongs in the deployment, not in a person's hands.
//
// ★★ NOTHING ON THIS SCREEN IS TYPED. Every value is one the deployment already knows: the organization is the
// caller's, the addresses are its own regions, the groups are its registry, and the bypass entries are its
// catalogue. What an operator decides is which group, what happens when no Edge can be reached, and what is
// left uninspected. Typed values here are matched by string on the device, where a typo is accepted, signed,
// installed, and silently wrong.
//
// Backend: GET /admin/agent-profile/options -> {tenant_id, transport_endpoints, transport_endpoints_note,
// device_groups, bypass_catalog, postures}; POST /admin/agent-profile -> a signed envelope.

// The control plane holds the organization's authorities and issues the complete
// profile. A configuration-consuming Edge cannot supply those bootstrap pins.
const _PROFILE_PLANE = "control";

let _profileOptions = null;
// The endpoints, in the order a device tries them. Held here because the ORDER is the decision.
let _profileEndpoints = [];
// The tenant's name as GET /admin/tenant gives it, read with the options so the two answer for one tenant.
let _profileTenantName = "";

// Whether this session holds a permission. The roles that only read (analyst, auditor) are refused the acts on
// this screen, so they are not offered them. With no Console session the permissions are unknown and the
// controls stay: the server still decides.
function profileSessionMay(permission) {
  const session = typeof idpSession === "undefined" ? null : idpSession;
  const held = session && session.permissions;
  if (!Array.isArray(held)) return true;
  return held.includes(permission) || held.includes("*");
}

// Why the server would not make the configuration, in the reader's words. Its sentences are English and name
// flags and fields; the cases an administrator meets are said here, any other by its kind.
function agentProfileRefusalText(r) {
  const status = r ? r.status : 0;
  const raw = String((r && r.body && (r.body.error || r.body.message)) || "").trim();
  const said = (en, ja) => bl({ en, ja });
  if (/carries no organization/.test(raw)) {
    return said("No tenant is selected, so no configuration can be made. Choose a tenant and try again.",
      "テナントが決まっていないため、設定ファイルを作れません。テナントを選んでから、もう一度試してください。");
  }
  if (/agent-policy signing key/.test(raw)) {
    return said("This deployment has no key to sign the configuration with, so it cannot make one a device would accept.",
      "この配備には設定ファイルに署名する鍵がないため、端末が受け付ける設定ファイルを作れません。");
  }
  if (/not told the address its agents reach it on/.test(raw)) {
    return said("This deployment has no address its devices connect to, so the configuration would point them at nothing.",
      "この配備には端末の接続先のアドレスが設定されていないため、設定ファイルを作れません。");
  }
  if (/is one a device cannot reach/.test(raw)) {
    return said("None of the chosen addresses can be reached from a device. Choose one that can.",
      "選んだ接続先には、どれも端末から接続できません。ほかの接続先を選んでください。");
  }
  if (/not published for this organization/.test(raw)) {
    return said("A chosen address is not offered to this tenant. Open this screen again.",
      "選んだ接続先は、このテナントでは使えません。この画面を開き直してください。");
  }
  if (/catalogue has no entry called/.test(raw)) {
    return said("A chosen exclusion is no longer in this deployment's list. Open this screen again.",
      "選んだ除外の項目は、もうこの配備の一覧にありません。この画面を開き直してください。");
  }
  if (/cannot complete a profile/.test(raw)) {
    return said("This tenant's certificate authorities have not reached this server yet. Try again shortly.",
      "このテナントの CA が、まだこのサーバーにそろっていません。少し待ってから、もう一度試してください。");
  }
  if (status === 401) return bl({ en: raw || "Your sign-in has expired. Sign in again.", ja: "サインインの有効期限が切れています。もう一度サインインしてください。" });
  if (status === 403) return bl({ en: raw || "You do not have permission to make a device configuration.", ja: "設定ファイルを作る権限がありません。" });
  if (status >= 500) return bl({ en: raw || ("HTTP " + status), ja: "設定ファイルを作れませんでした。少し待ってから、もう一度試してください。" });
  return bl({ en: raw || ("HTTP " + status), ja: "設定ファイルを作れませんでした。" });
}

function renderAgentProfileView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Device configuration", ja: "端末の設定" }) }),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The settings a device on this deployment needs. Making them produces one file.",
        ja: "この配備の端末に入れる設定を、1つのファイルにまとめて作ります。" }) }),
    ]),
  ]));
  const host = el("div", {});
  content.appendChild(host);
  loadAgentProfileForm(host);
}

async function loadAgentProfileForm(host) {
  uiState(host, "loading");
  const current = freshRender(host);
  const retry = { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => loadAgentProfileForm(host) };
  let body;
  let tenantName = "";
  try {
    const r = await apiFetch("GET", "/admin/agent-profile/options", undefined, _PROFILE_PLANE);
    if (!r.ok) {
      if (!current()) return;
      uiState(host, "error", r.status === 401 || r.status === 403
        ? bl({ en: "You cannot read this tenant's device configuration (HTTP " + r.status + ").",
               ja: r.status === 401 ? "サインインの有効期限が切れています。もう一度サインインしてください。"
                 : "このテナントの端末の設定を見る権限がありません。" })
        : bl({ en: "The device configuration choices could not be read (HTTP " + r.status + ").",
               ja: "端末の設定に使う項目を読み込めませんでした。" }), retry);
      return;
    }
    const tenant = await apiFetch("GET", "/admin/tenant", undefined, _PROFILE_PLANE);
    body = r.body;
    tenantName = tenant && tenant.ok && tenant.body && typeof tenant.body.display_name === "string"
      ? tenant.body.display_name.trim() : "";
    const selected = (typeof operateTenant === "string" && operateTenant) ||
      (typeof idpSession !== "undefined" && idpSession && idpSession.tenant_id) || "";
    const rows = value => Array.isArray(value);
    if (!tenant || !tenant.ok || !tenant.body || typeof tenant.body.tenant_id !== "string" ||
        !tenant.body.tenant_id || !body || body.tenant_id !== tenant.body.tenant_id ||
        (selected && selected !== body.tenant_id) ||
        !rows(body.transport_endpoints) || !body.transport_endpoints.every(e => typeof e === "string" && e) ||
        !rows(body.transport_endpoints_unreachable) || !body.transport_endpoints_unreachable.every(e => typeof e === "string") ||
        !rows(body.device_groups) || !body.device_groups.every(g => g && typeof g.name === "string") ||
        !rows(body.bypass_catalog) || !body.bypass_catalog.every(e => e && typeof e.id === "string")) {
      throw new Error("Invalid device configuration options or organization response");
    }
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", bl({ en: "The device configuration choices could not be read.",
                                ja: "端末の設定に使う項目を読み込めませんでした。" }), retry);
    return;
  }
  if (!current()) return;
  _profileOptions = body;
  _profileTenantName = tenantName;
  // ★★★ AN ADDRESS A DEVICE CANNOT REACH IS NOT OFFERED AS A CHOICE (reported from real hardware,
  // 2026-08-26). A deployment brought up on localhost produces "agents.localhost"; on a laptop that is the
  // machine itself, and with the default posture — do not carry traffic until an Edge answers — a device
  // taking that profile loses the network entirely. The screen marks them and leaves them unticked; the
  // server refuses outright when there is nothing else.
  const unreachable = {};
  (body.transport_endpoints_unreachable || []).forEach((e) => { unreachable[e] = true; });
  _profileEndpoints = (body.transport_endpoints || []).map((e) => ({
    value: e, on: !unreachable[e], unreachable: !!unreachable[e],
  }));
  host.innerHTML = "";
  renderAgentProfileForm(host);
}

// "region-a=https://agents.example.com" is what a device reads. A person reads the region and the address.
function profileEndpointParts(raw) {
  const i = String(raw).indexOf("=");
  if (i <= 0) return { region: "", url: String(raw) };
  return { region: String(raw).slice(0, i), url: String(raw).slice(i + 1) };
}

function renderAgentProfileForm(host) {
  const opts = _profileOptions || {};
  const profileContext = agentProfileContextSnapshot();

  // Which devices. A group is chosen, never typed: the registry is the deployment's, and a name that does not
  // match one silently puts a device in a group nothing governs.
  // A group called "*" (made before that name was reserved) would mean every device to a token; it is not offered.
  const groups = (opts.device_groups || []).filter((g) => g.name !== "*");
  const groupF = uiField({
    name: "group", type: "select", value: "",
    label: bl({ en: "Which devices", ja: "対象の端末" }),
    options: [{ value: "", label: bl({ en: "Every device in this organization", ja: "このテナントのすべての端末" }) }]
      .concat(groups.map((g) => ({ value: g.name, label: g.name }))),
    hint: groups.length
      ? bl({ en: "Groups this deployment knows. Posture and exceptions can differ per group.",
             ja: "このテナントで使えるグループです。設定と例外は、グループごとに変えられます。" })
      : bl({ en: "No groups exist yet, so this applies to every device in the organization.",
             ja: "グループがまだないため、このテナントのすべての端末が対象です。" }),
  });

  // Where a device starts. Checked, in order, and reorderable — the order IS what a device tries.
  const endpointHost = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "Where devices connect", ja: "接続先" }) }),
  ]);
  const endpointList = el("div", { class: "ui-checklist" });
  endpointHost.appendChild(endpointList);
  // ★ SAID IN THE READER'S LANGUAGE (2026-11-04, found while photographing this screen in Japanese). The server's
  // note is English and was shown as it came; the three cases it distinguishes are decided by how many addresses
  // there are, which this screen already has.
  endpointHost.appendChild(el("span", { class: "ui-field-hint", text: endpointNote((opts.transport_endpoints || []).length) }));
  if ((opts.transport_endpoints_unreachable || []).length) {
    endpointHost.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "One or more of this deployment's addresses resolves to the machine itself, so a device would dial "
        + "itself and — not carrying traffic until an Edge answers — lose the network. Those are left unticked.",
      ja: "この配備のアドレスの中に、端末から見ると端末自身を指すものがあります。それを選んだ端末は自分自身に接続しようとし、"
        + "DSSE Edge に届くまで通信を止めるので、ネットワークが使えなくなります。そのため、チェックを外してあります。" }) }));
  }
  renderProfileEndpoints(endpointList);

  // The organization is shown, never chosen. Choosing it would let one customer's administrator make
  // configuration that enrols machines into another's; the server reads it from the caller regardless.
  //
  // ★★ AND IT IS SHOWN BY NAME (2026-09-05). Under a label reading "Organization" this printed
  // tenant_xkcgvvava4k5d63ral2q23iwu4 — the id that goes INTO the file, which is not the answer to the
  // question the label asks. Every other surface in this Console calls that organization Kaede Foods. The id
  // stays underneath, because it is what an operator quotes into an API call and what the profile carries.
  //
  // ★ AND ONLY BY NAME (2026-12-12, found writing the help). The id stayed under the name, and stood in for it
  // when the header had not named the tenant yet, so the screen showed tenant_… either way. It is kept for a
  // tooltip, which is where somebody who needs to quote it will look.
  const tenantID = String(opts.tenant_id || "");
  const tenantName = _profileTenantName ||
    (typeof operatingOrganizationName === "string" && operatingOrganizationName.trim()) || "";
  const tenantRow = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "Organization", ja: "テナント" }) }),
    el("div", { class: "ui-preview", title: tenantID || undefined,
      text: tenantName || bl({ en: "The tenant you are in", ja: "いま操作しているテナント" }) }),
  ]);

  // ── What happens when no Edge can be reached ──
  //
  // Not "fail-closed / fail-open": those are the flag's words, not an operator's. The question being answered
  // is what a laptop does in a hotel, and it is asked in those terms.
  const postureName = "profile_posture_" + Math.floor(performance.now());
  const closedIn = el("input", { type: "radio", name: postureName, value: "fail-closed" });
  closedIn.checked = true;
  const openIn = el("input", { type: "radio", name: postureName, value: "fail-open" });
  const ackF = uiField({ name: "ack", type: "checkbox",
    label: bl({ en: "I understand, and choose this", ja: "上の内容を理解したうえで選びます" }) });
  ackF.el.style.display = "none";
  const openWarn = el("div", { class: "ui-callout ui-callout-warn" }, [
    el("p", { class: "ui-view-desc", text: bl({
      en: "While a device is carrying traffic this way, none of it is recorded and no rule is applied to it. "
        + "A device that has been blocked reaches the internet again for as long as it lasts.",
      ja: "この状態の端末の通信は記録されず、ルールも適用されません。"
        + "ブロックした端末も、この状態の間はインターネットに出られます。" }) }),
    ackF.el,
  ]);
  openWarn.style.display = "none";
  const syncPosture = () => {
    const open = openIn.checked;
    openWarn.style.display = open ? "" : "none";
    ackF.el.style.display = open ? "" : "none";
    if (!open) ackF.set(false);
  };
  closedIn.addEventListener("change", syncPosture);
  openIn.addEventListener("change", syncPosture);
  const postureHost = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "When no Edge can be reached", ja: "DSSE Edge に届かないとき" }) }),
    el("label", { class: "ui-checkrow" }, [closedIn, el("span", { text: bl({
      en: "Do not carry traffic until one can be", ja: "届くまで通信させない" }) })]),
    el("label", { class: "ui-checkrow" }, [openIn, el("span", { text: bl({
      en: "Carry traffic unfiltered in the meantime", ja: "届かない間は素通しにする" }) })]),
    openWarn,
  ]);

  // ── Virtual machines on the device ──
  //
  // ★★★ A VIRTUAL MACHINE HAS ITS OWN NETWORK AND THIS DEPLOYMENT DOES NOT SEE IT (2026-09-01, measured on a
  // real Windows box). The words on this screen are "virtual machines", not WSL, not Hyper-V, not vEthernet:
  // the person deciding knows whether their people run virtual machines, and does not need to know which
  // technology carries them.
  const vmName = "vmegress-" + Math.random().toString(36).slice(2);
  const vmBlockIn = el("input", { type: "radio", name: vmName, value: "blocked" });
  vmBlockIn.checked = true;
  const vmAllowIn = el("input", { type: "radio", name: vmName, value: "allowed" });
  const vmAckF = uiField({ name: "vmack", type: "checkbox",
    label: bl({ en: "I understand, and choose this", ja: "上の内容を理解したうえで選びます" }) });
  vmAckF.el.style.display = "none";
  const vmWarn = el("div", { class: "ui-callout ui-callout-warn" }, [
    el("p", { class: "ui-view-desc", text: bl({
      en: "Traffic from a virtual machine is not carried through this deployment: it is not recorded, no rule "
        + "is applied to it, and it does not appear anywhere. Anyone using the device can start one — no "
        + "administrator rights are needed.",
      ja: "仮想マシンの通信はこの配備を通りません。記録されず、ルールも適用されず、どこにも表示されません。"
        + "仮想マシンは、端末を使う人なら誰でも起動でき、管理者の権限は要りません。" }) }),
    vmAckF.el,
  ]);
  vmWarn.style.display = "none";
  const syncVM = () => {
    const allow = vmAllowIn.checked;
    vmWarn.style.display = allow ? "" : "none";
    vmAckF.el.style.display = allow ? "" : "none";
    if (!allow) vmAckF.set(false);
  };
  vmBlockIn.addEventListener("change", syncVM);
  vmAllowIn.addEventListener("change", syncVM);
  const vmHost = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "Virtual machines on the device", ja: "端末上の仮想マシン" }) }),
    el("label", { class: "ui-checkrow" }, [vmBlockIn, el("span", { text: bl({
      en: "Do not let them reach the internet", ja: "インターネットに出させない" }) })]),
    el("label", { class: "ui-checkrow" }, [vmAllowIn, el("span", { text: bl({
      en: "Let them out without being inspected", ja: "この配備を通さずにインターネットに出す" }) })]),
    vmWarn,
  ]);

  // ── What is kept off DSSE Edge ──
  //
  // ★ NOT "LEFT UNINSPECTED" (2026-12-12, found writing the help). The entries chosen here become the profile's
  // bypass destinations: the device does not steer that traffic to an Edge at all, so it is neither inspected
  // nor recorded nor ruled on. The English label said only the first of the three; the Japanese one was right.
  const catalog = opts.bypass_catalog || [];
  const bypassChecks = {};
  const bypassHost = el("div", { class: "ui-field" }, [
    el("label", { class: "ui-field-label", text: bl({ en: "Excluded from steering", ja: "ステアリングから除外する通信" }) }),
  ]);
  const bypassList = el("div", { class: "ui-checklist" });
  bypassHost.appendChild(bypassList);
  catalog.forEach((entry) => {
    const cb = el("input", { type: "checkbox" });
    bypassChecks[entry.id] = cb;
    // ★ THE HUMAN NAME, NOT THE ID (2026-08-25, seen on the screen). The catalogue's `name` is its identifier
    // — apple_push, windows_update — and printing it asks an operator to decide about "fido2_passkey_hybrid_
    // cable". The description is what the entry IS; the vendor puts it in a world they recognise.
    const label = profileBypassLabel(entry);
    // Direct children of the row, so its own flex gap separates them — a wrapping span would put the name and
    // the vendor hard against each other, which is what the first version did.
    // What the entry covers, on hover — the same sentence the built-in list shows beside the name, so a short
    // name such as "Other Apple services" is not read as every Apple service.
    const words = typeof CATALOG_ENTRY_WORDS !== "undefined" ? CATALOG_ENTRY_WORDS[entry.name] : null;
    bypassList.appendChild(el("label", { class: "ui-checkrow" }, [
      cb,
      el("span", words && words.what ? { text: label, title: bl(words.what) } : { text: label }),
      entry.vendor ? el("span", { class: "ui-view-desc", text: typeof catalogVendorLabel === "function" ? catalogVendorLabel(entry.vendor) : entry.vendor }) : null,
      el("span", { class: "ui-spacer" }),
      entry.risk ? el("span", { class: "ui-badge", text: profileRiskLabel(entry.risk) }) : null,
    ]));
  });
  if (!catalog.length) {
    bypassHost.appendChild(el("p", { class: "ui-view-desc", text: bl({
      en: "This deployment publishes no catalogue, so there is nothing to choose from here.",
      ja: "この配備には、ここで選べる項目がありません。" }) }));
  }

  // Making one needs admin.steering.write, which the roles that only read do not hold. The form stays readable,
  // and the button says why it cannot be pressed rather than ending in a refusal.
  const mayMake = profileSessionMay("admin.steering.write");
  const cannotMake = bl({ en: "Your role cannot make a device configuration.", ja: "設定ファイルを作る権限がありません。" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", title: mayMake ? undefined : cannotMake,
    text: bl({ en: "Make the configuration", ja: "設定ファイルを作成" }) });
  if (!mayMake) submit.disabled = true;
  const errHost = el("div", {});

  submit.addEventListener("click", async () => {
    if (submit.disabled || !mayMake) return;
    if (!agentProfileContextCurrent(profileContext) ||
        (profileContext.operateTenant && opts.tenant_id && profileContext.operateTenant !== opts.tenant_id)) {
      uiToast(bl({ en: "The selected organization or sign-in changed. Reload the configuration form.",
        ja: "サインインしている人か、テナントが変わりました。この画面を開き直してから操作してください。" }), "err");
      return;
    }
    errHost.innerHTML = "";
    const chosen = _profileEndpoints.filter((e) => e.on).map((e) => e.value);
    if (!chosen.length) {
      uiToast(bl({ en: "Choose at least one address, or a device has nowhere to start.",
                   ja: "接続先を1つ以上選んでください。選ばないと、端末はどこにも接続できません。" }), "err");
      return;
    }
    const failOpen = openIn.checked;
    if (failOpen && !ackF.get()) {
      ackF.setError(bl({ en: "This has to be chosen deliberately.", ja: "確認のチェックを入れてください。" }));
      return;
    }
    if (vmAllowIn.checked && !vmAckF.get()) {
      vmAckF.setError(bl({ en: "This has to be chosen deliberately.", ja: "確認のチェックを入れてください。" }));
      return;
    }
    // Keep the profile and its later tokens bound to the same submitted group: its name, and the id it had when it
    // was chosen, so a token is not issued into another group that took the name after a rename (review R4-3).
    const group = groupF.get();
    const chosenGroup = groups.find((g) => g.name === group);
    const groupID = chosenGroup && typeof chosenGroup.id === "string" ? chosenGroup.id : "";
    submit.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/agent-profile", {
        group,
        transport_endpoints: chosen,
        posture: failOpen ? "fail-open" : "fail-closed",
        ack_fail_open: failOpen,
        virtual_machine_egress: vmAllowIn.checked ? "allowed" : "blocked",
        ack_virtual_machine_egress: vmAllowIn.checked && vmAckF.get(),
        bypass_catalog_ids: Object.keys(bypassChecks).filter((id) => bypassChecks[id].checked),
      }, _PROFILE_PLANE);
      submit.disabled = false;
      if (!r.ok) {
        const msg = agentProfileRefusalText(r);
        errHost.appendChild(el("div", { class: "ui-callout ui-callout-warn" }, [el("p", { text: msg })]));
        uiToast(msg, "err");
        return;
      }
      if (!agentProfileContextCurrent(profileContext)) {
        uiToast(bl({ en: "The selected organization or sign-in changed. Reload the configuration form.",
          ja: "サインインしている人か、テナントが変わりました。この画面を開き直してから操作してください。" }), "err");
        return;
      }
      showAgentProfileMade(r.body, group, profileContext, groupID);
    } catch (e) {
      submit.disabled = false;
      uiToast(bl({ en: "The configuration could not be made. Try again shortly.",
                   ja: "設定ファイルを作れませんでした。少し待ってから、もう一度試してください。" }), "err");
    }
  });

  host.appendChild(el("div", { class: "ui-card" }, [
    groupF.el, endpointHost, tenantRow, postureHost, vmHost, bypassHost, errHost,
    el("div", { class: "ui-row-actions" }, [submit,
      mayMake ? null : el("span", { class: "ui-field-hint", text: cannotMake })]),
  ]));
}

// The catalogue's description is written for whoever maintains the catalogue, and some entries carry a second
// sentence aimed at an engineer ("Required by `stapler` and by first-launch ticket lookup"). What belongs on a
// screen where somebody decides whether to inspect something is WHAT IT IS — one clause, no jargon, no code
// spans. The rest stays in the catalogue, where the audience for it is.
//
// ★ ABBREVIATIONS ARE NOT SENTENCE ENDS. Cutting at the first ". " turned "iCloud (incl. Private Relay)" into
// "iCloud (incl" — a label that is worse than the untrimmed text, and wrong in a way nobody would report.
const PROFILE_NOT_SENTENCE_END = ["incl", "excl", "e.g", "i.e", "etc", "vs", "approx", "ca", "inc", "ltd"];

// What each entry of the built-in catalogue IS, in both languages (2026-11-07, three-region acceptance rerun: the
// list read "Apple Push (APNs)" and the rest in English on a Japanese screen). Keyed by the catalogue's name; an
// entry the table does not know — one a catalogue feed added — is named from its description as before.
//
// ★ ONE ENTRY, ONE NAME (2026-12-14, the help walk). This screen kept its own table and named the same entry
// differently from the Sites to Bypass (built-in) list ("Apple software update / iTunes media" beside "Apple
// software updates"). Both now read the built-in list's table (predefined_catalog.js, loaded with the Console).
function profileBypassLabel(entry) {
  const words = typeof CATALOG_ENTRY_WORDS !== "undefined" ? CATALOG_ENTRY_WORDS[entry.name] : null;
  if (words && words.name) return bl(words.name);
  const raw = String(entry.description || entry.name || "").replace(/`/g, "").trim();
  if (!raw) return entry.id;
  const re = /\.\s+(?=[A-Z(])/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    const before = raw.slice(0, m.index);
    const lastWord = (before.match(/([A-Za-z.]+)$/) || ["", ""])[1].toLowerCase();
    if (PROFILE_NOT_SENTENCE_END.indexOf(lastWord) >= 0) continue;
    return before.trim();
  }
  return raw;
}

function profileRiskLabel(risk) {
  if (risk === "high") return bl({ en: "high risk to exclude", ja: "除外すると危険が大きい" });
  if (risk === "medium") return bl({ en: "some risk to exclude", ja: "除外すると危険がある" });
  return bl({ en: "little risk to exclude", ja: "除外しても危険は小さい" });
}

// The list a device works through, top first. Order is a decision, so it is made by moving rows rather than
// by editing a string.
function renderProfileEndpoints(host) {
  host.innerHTML = "";
  _profileEndpoints.forEach((entry, i) => {
    const parts = profileEndpointParts(entry.value);
    const cb = el("input", { type: "checkbox" });
    cb.checked = entry.on;
    cb.addEventListener("change", () => { entry.on = cb.checked; });
    const up = el("button", { class: "ui-btn ui-btn-sm", text: "↑", onClick: () => moveProfileEndpoint(host, i, -1) });
    const down = el("button", { class: "ui-btn ui-btn-sm", text: "↓", onClick: () => moveProfileEndpoint(host, i, 1) });
    up.disabled = i === 0;
    down.disabled = i === _profileEndpoints.length - 1;
    host.appendChild(el("label", { class: "ui-checkrow" }, [
      cb,
      parts.region ? el("strong", { text: parts.region }) : null,
      el("span", { class: "ui-view-desc", text: parts.url }),
      entry.unreachable ? el("span", { class: "ui-badge ui-badge-danger", text: bl({
        en: "devices cannot reach this", ja: "端末からは届きません" }) }) : null,
      el("span", { class: "ui-spacer" }),
      up, down,
    ]));
  });
}

function moveProfileEndpoint(host, i, delta) {
  const j = i + delta;
  if (j < 0 || j >= _profileEndpoints.length) return;
  const tmp = _profileEndpoints[i];
  _profileEndpoints[i] = _profileEndpoints[j];
  _profileEndpoints[j] = tmp;
  renderProfileEndpoints(host);
}


// profileSigningKeyOf reads the deployment's profile-signing public key out of the envelope the server just
// signed, so the operator can place it on the device as its own file.
//
// ★★★ THE DEVICE MUST NOT TAKE THIS KEY OUT OF THE PROFILE (2026-08-29, the operator's decision). The macOS
// installer used to: it decoded the profile without checking the signature, read this field, and wrote it as
// the pin the profile would then be verified against. A substituted profile signed by whoever substituted it
// passed. Reading it HERE is a different act — it arrives over an authenticated Console session, and the
// operator places it on the device separately, the way the one-time token is placed. The device then refuses
// any profile this key did not sign.
function profileSigningKeyOf(envelope) {
  try {
    const body = JSON.parse(atob(envelope.payload_b64));
    const key = ((body || {}).deployment || {}).agent_policy_signing_public_key || "";
    return String(key).trim();
  } catch (e) { return ""; }
}

// preferredRegionsOf reads the rank this deployment put in the profile, best first.
//
// ★ SAID ON THE SCREEN, BECAUSE IT CHANGES WHERE DEVICES GO (2026-08-30). Until today the rank was never
// filled and every device ranked its regions by measured latency alone; now the order this deployment offers
// becomes the preference. A behaviour change nobody can see on the screen that causes it is one an operator
// discovers from a device.
function preferredRegionsOf(envelope) {
  try {
    const body = JSON.parse(atob(envelope.payload_b64));
    const pri = body.region_priority || {};
    return Object.keys(pri).sort((a, b) => pri[a] - pri[b]);
  } catch (e) { return []; }
}

function downloadProfileSigningKey(envelope) {
  const key = profileSigningKeyOf(envelope);
  if (!key) { uiToast(bl({ en: "This deployment published no profile-signing key.", ja: "この配備は、設定ファイルを検証するための鍵を公開していません。" }), "err"); return; }
  const url = URL.createObjectURL(new Blob([key + "\n"], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "profile_signing_key.txt";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function downloadAgentProfile(envelope) {
  const text = JSON.stringify(envelope, null, 2) + "\n";
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  // ★★★ THE NAME IS PART OF THE LANE (2026-08-30). The installer looks beside itself for a file called
  // install_profile.json, and this handed the person "dsse-agent-profile.json" — so downloading all three
  // things the Console offers, putting them next to the installer and opening it did NOT work, and the
  // installer's refusal named a file the Console had never produced. The bytes were always right; the label
  // on them was the whole failure.
  a.download = "install_profile.json";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// ★★ THE SCREEN MUST NOT HAND OVER ONLY HALF. This file says where and how to connect; it deliberately carries
// no certificate, because it is reused across a group and a device's identity is one machine's. An operator
// who leaves with only this cannot enrol anything — so the same act offers the group's tokens.
function agentProfileContextSnapshot() {
  return {
    operateTenant: typeof operateTenant === "string" ? operateTenant : "",
    session: typeof idpSession === "undefined" ? null : idpSession,
    token: typeof localStorage === "undefined" ? "" : (localStorage.getItem("adminToken") || ""),
  };
}

function agentProfileContextCurrent(snapshot) {
  const current = agentProfileContextSnapshot();
  return current.operateTenant === snapshot.operateTenant && current.session === snapshot.session &&
    current.token === snapshot.token;
}

function showAgentProfileMade(envelope, group, profileContext = agentProfileContextSnapshot(), groupID = "") {
  const dl = el("button", { class: "ui-btn ui-btn-primary",
    text: bl({ en: "Download", ja: "ダウンロード" }) });
  const dlKey = el("button", { class: "ui-btn",
    text: bl({ en: "Download the key", ja: "鍵をダウンロード" }) });
  const countF = uiField({ name: "count", value: "1",
    label: bl({ en: "How many devices?", ja: "台数" }),
    hint: group
      ? bl({ en: "One token per device, for the group “" + group + "”.",
             ja: "1台に1つずつ、グループ「" + group + "」のトークンを発行します。" })
      : bl({ en: "One token per device.", ja: "1台に1つずつ発行します。" }) });
  const tokenError = el("div", { class: "ui-callout ui-callout-warn", role: "alert" });
  tokenError.style.display = "none";
  // Where the server's word that no device can use this tenant's tokens yet is put, before any are made.
  const tokenNotice = el("div", {});
  const makeTokens = el("button", { class: "ui-btn",
    text: bl({ en: "Make the tokens", ja: "トークンを発行" }) });
  // Tokens need admin.enrollment.write. A role without it can still take the configuration and the key; the
  // two acts that mint an approval are not offered to it.
  const mayIssue = typeof enrolCanApprove === "function" ? enrolCanApprove() : true;

  // ★★★ OR TAKE THE WHOLE SET IN ONE FILE (2026-08-30, the operator asked for both shapes). Four things reach
  // a device — the installer, this configuration, the key that verifies it, and one approval — and until now
  // an operator collected them one at a time and then had to know that the installer reads the other three
  // from the folder it sits in. This is that folder, as one download. The separate buttons stay, because a
  // deployment that distributes its installer once per version does not want it in every bundle.
  // ★ type:"select" is not decoration — uiField renders a free-text box without it, and the options simply
  // do not appear. A control that silently becomes something else is how a screen offers a choice nobody can
  // make.
  // ★★★ THE DEFAULT WAS MAC WHOEVER WAS LOOKING (2026-09-07, measured: a Windows operator, in that machine's
  // own browser, was handed dsse-device-setup-darwin-arm64.zip). The archive is the same three files either
  // way until this deployment publishes an installer, so nothing was corrupt — what was wrong was the
  // README's last paragraph, which then gave macOS instructions on a Windows box, and the approval minted
  // against the wrong platform. The button is pressable again afterwards, but the approval just spent is not,
  // so the default is where this has to be fixed rather than the recovery.
  //
  // Read from the browser, which is the one thing here that knows. A machine this does not recognise falls
  // through to the previous default rather than to nothing: an unfamiliar agent string is not a reason to
  // make somebody choose before they can see what the choices mean.
  //
  // ★ EXCEPT A MAC'S PROCESSOR, WHICH NO BROWSER SAYS (2026-12-04, on an Apple silicon Mac in Chrome). Every
  // Mac browser reports the same frozen "Intel Mac OS X 10_15_7" and a platform of "MacIntel", so reading
  // them made every Mac an Intel Mac — the wrong default this exists to avoid, on the machines the Mac package
  // is built for (Apple silicon only). A Mac is taken as Apple silicon; Intel stays one choice away.
  //
  // ★ UNLESS THE BROWSER IS ASKED (2026-12-12, found writing the help: an Intel Mac was offered the Apple silicon
  // set). Chromium browsers answer the processor through user-agent client hints, which have to be asked for
  // and answer later; that answer replaces the guess if nobody has chosen in the meantime. Safari and Firefox do
  // not answer, and a Mac stays Apple silicon there.
  const guessedPlatform = (function () {
    try {
      const d = navigator.userAgentData;
      const ua = String((d && d.platform) || navigator.platform || navigator.userAgent || "");
      const arm = /arm|aarch64/i.test(String(navigator.userAgent || "")) ||
                  /arm/i.test(String((d && d.architecture) || ""));
      if (/win/i.test(ua)) return arm ? "windows/arm64" : "windows/amd64";
      if (/mac|darwin/i.test(ua)) return "darwin/arm64";
    } catch (e) { /* fall through */ }
    return "darwin/arm64";
  })();
  let platformChosen = false;
  const platformF = uiField({ name: "platform", type: "select", value: guessedPlatform,
    label: bl({ en: "Which kind of machine?", ja: "端末の種類" }),
    hint: bl({ en: "Only the installer differs; the rest of the set is the same.",
               ja: "種類ごとに違うのはインストーラーだけで、ほかは同じです。" }),
    options: [
      { value: "darwin/arm64", label: bl({ en: "Mac (Apple silicon)", ja: "Mac（Apple シリコン）" }) },
      { value: "darwin/amd64", label: bl({ en: "Mac (Intel)", ja: "Mac（Intel）" }) },
      { value: "windows/amd64", label: bl({ en: "Windows (64-bit)", ja: "Windows（64ビット）" }) },
      { value: "windows/arm64", label: bl({ en: "Windows (Arm)", ja: "Windows（Arm）" }) },
    ] });
  const bundle = el("button", { class: "ui-btn ui-btn-primary",
    text: bl({ en: "Download everything for one device", ja: "端末1台分を一式でダウンロード" }) });

  const m = uiModal({
    title: bl({ en: "The configuration is ready", ja: "設定ファイルを作成しました" }),
    body: [
      // ★★★ SAY WHERE THE FILE GOES (2026-08-30). "Install this on the devices it is for" and "put it beside
      // the configuration" told a person nothing they could act on, and the place it actually had to go was a
      // folder Finder cannot write to — so every install began with a terminal. The installer now takes these
      // from the folder it is opened from, and the screen says so, because a download whose destination is
      // unstated is a download somebody has to be told about separately.
      el("p", { class: "ui-view-desc", text: bl({
        en: "Save it into the same folder as the installer on the device. The installer takes it from there.",
        ja: "端末で、インストーラーと同じフォルダーに保存してください。インストーラーがそこから読み込みます。" }) }),
      (function () {
        const pref = preferredRegionsOf(envelope);
        if (pref.length < 2) return el("span", {});
        return el("p", { class: "ui-view-desc", text: bl({
          en: "Devices taking this configuration prefer " + pref[0] + ", and use " + pref.slice(1).join(", ")
            + " when it cannot be reached. Latency decides only between regions of equal preference.",
          ja: "この設定の端末は " + pref[0] + " を優先し、そこに届かないときは "
            + pref.slice(1).join("、") + " を使います。応答の速さで選ぶのは、優先度が同じリージョンの間だけです。" }) });
      })(),
      dl,
      el("hr", {}),
      el("p", { class: "ui-view-desc", text: bl({
        en: "Devices also need the key that proves this file came from here — into the same folder, beside it. "
          + "A device that has the configuration and not the key installs and stays inert, which is deliberate: "
          + "without it the file could name whatever key signed it.",
        ja: "この設定ファイルがこの配備で作られたことを確かめる鍵も必要です。同じフォルダーに並べて置いてください。"
          + "鍵がない端末は、インストールしても動きません。鍵がなければ誰が署名した設定ファイルでも"
          + "受け入れてしまうので、あえて動かないようにしています。" }) }),
      dlKey,
      el("hr", {}),
      el("p", { class: "ui-view-desc", text: bl({
        en: "The devices still have no certificate. This file says where and how to connect; it carries no "
          + "identity, because it is the same for every device in the group. Each machine needs one token, "
          + "used once, to get its own.",
        ja: "端末はまだ証明書を持っていません。この設定ファイルには接続先と接続の方法だけが入っていて、端末の身元は入っていません"
          + "（グループのすべての端末で同じファイルを使うためです）。証明書を受け取るには、1台ごとに、一度だけ使えるトークンが1つ必要です。" }) }),
      tokenNotice,
      ...(mayIssue ? [
        countF.el,
        tokenError,
        makeTokens,
        el("hr", {}),
        el("p", { class: "ui-view-desc", text: bl({
          en: "Or take all four in one file. It carries ONE approval, for ONE machine: the person unarchives it "
            + "and opens the installer, which takes the rest from the folder beside it. Delete the folder once "
            + "the machine is up.",
          ja: "4つをまとめて、1つのファイルで受け取ることもできます。中のトークンは1台分で、一度だけ使えます。展開して"
            + "インストーラーを開けば、残りは同じフォルダーから読み込まれます。端末が動き始めたら、"
            + "フォルダーごと削除してください。" }) }),
        platformF.el,
        bundle,
      ] : [el("p", { class: "ui-field-hint", text: bl({
        en: "Your role cannot issue enrolment tokens.", ja: "トークンを発行する権限がありません。" }) })]),
    ],
    footer: [el("button", { class: "ui-btn", text: bl({ en: "Done", ja: "閉じる" }), onClick: () => m.close() })],
  });

  dl.addEventListener("click", () => {
    downloadAgentProfile(envelope);
    dl.textContent = bl({ en: "Downloaded — download again", ja: "もう一度ダウンロード" });
  });

  dlKey.addEventListener("click", () => {
    downloadProfileSigningKey(envelope);
    dlKey.textContent = bl({ en: "Downloaded — download again", ja: "もう一度ダウンロード" });
  });

  // ★ AND THE LABEL MUST STOP TALKING ABOUT THE PREVIOUS CHOICE (2026-09-07). After a download the button
  // reads "Downloaded — one approval is now waiting for a device". It is pressable again — the handler
  // re-enables it — but the sentence is about the archive that was just taken, so an operator who then picks
  // a different machine reads a button that says the work is done and does not press it. It was read exactly
  // that way. Changing the machine changes what the button would produce, so it goes back to offering it.
  const bundleLabel = bundle.textContent;
  platformF.el.addEventListener("change", () => {
    platformChosen = true;
    if (bundle.__bundlePending) return;
    bundle.textContent = bundleLabel;
    bundle.disabled = false;
  });
  try {
    const hints = typeof navigator !== "undefined" && navigator.userAgentData;
    if (hints && typeof hints.getHighEntropyValues === "function") {
      Promise.resolve(hints.getHighEntropyValues(["architecture"])).then((values) => {
        const refined = profileRefinedPlatform(guessedPlatform, values && values.architecture);
        if (!platformChosen && !bundle.__bundlePending && refined !== guessedPlatform) platformF.set(refined);
      }).catch(() => {});
    }
  } catch (e) { /* the guess stands */ }

  // Said before a token is made, when the server already says no device of this tenant can use one yet.
  if (mayIssue) {
    Promise.resolve(apiFetch("GET", "/admin/enrolment-tokens", undefined, _PROFILE_PLANE, undefined,
      profileContext.operateTenant || undefined)).then((r) => {
      if (!agentProfileContextCurrent(profileContext)) return;
      if (r && r.ok && r.body && typeof r.body.tenant_warning === "string" && r.body.tenant_warning.trim()) {
        agentProfileShowTokenNotice(tokenNotice);
      }
    }).catch(() => {});
  }

  bundle.addEventListener("click", async () => {
    if (bundle.__bundlePending) return;
    if (!agentProfileContextCurrent(profileContext)) {
      uiToast(bl({ en: "The selected organization or sign-in changed. Make a new device configuration.",
        ja: "サインインしている人か、テナントが変わりました。設定ファイルを作り直してください。" }), "err");
      return;
    }
    const [platform, arch] = String(platformF.get() || guessedPlatform).split("/");
    const select = platformF.el.querySelector("select");
    if (select) select.disabled = true;
    try { await downloadDeviceBundle(envelope, group, platform, arch, bundle,
      profileContext.operateTenant, () => agentProfileContextCurrent(profileContext), groupID); }
    finally { if (select) select.disabled = false; }
  });

  makeTokens.addEventListener("click", async () => {
    if (makeTokens.disabled) return;
    if (!agentProfileContextCurrent(profileContext)) {
      uiToast(bl({ en: "The selected organization or sign-in changed. Make a new device configuration.",
        ja: "サインインしている人か、テナントが変わりました。設定ファイルを作り直してください。" }), "err");
      return;
    }
    const count = enrolTokenCount(countF);
    if (count === null) return;
    tokenError.style.display = "none";
    const showError = (message) => {
      tokenError.textContent = message;
      tokenError.style.display = "";
      uiToast(message, "err");
    };
    makeTokens.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/enrolment-tokens", {
        label: group ? group : bl({ en: "Device configuration", ja: "端末の設定" }),
        group, ...(group && groupID ? { group_id: groupID } : {}), expires_in_hours: 168, count,
      }, _PROFILE_PLANE, undefined, profileContext.operateTenant || undefined);
      if (!r.ok && r.status === 409 && r.body && r.body.partial === true &&
          Array.isArray(r.body.tokens) && r.body.tokens.length > 0 && enrolTokenRowsValid(r.body.tokens)) {
        showError(enrolTokenResponseWarning());
        showEnrolTokenOnce({ ...r.body, requested_count: count });
        return;
      }
      if (!r.ok) {
        const uncertain = r.status >= 500 || (r.status === 409 && r.body && r.body.partial === true);
        showError(uncertain ? enrolTokenResponseWarning() : enrolTokenRefusalText(r));
        return;
      }
      if (!enrolTokenCompleteBody(r.body, count)) {
        showError(enrolTokenResponseWarning()); return;
      }
      if (typeof r.body.warning === "string" && r.body.warning.trim()) agentProfileShowTokenNotice(tokenNotice);
      showEnrolTokenOnce(r.body);
    } catch (e) {
      showError(enrolTokenResponseWarning());
    } finally {
      makeTokens.disabled = false;
    }
  });
}

// The kind of machine once the browser has said its processor: "x86" or "arm" from user-agent client hints.
// Anything else leaves the guess as it was.
function profileRefinedPlatform(guess, architecture) {
  const arch = String(architecture || "").toLowerCase();
  const os = String(guess || "").split("/")[0];
  if (os !== "darwin" && os !== "windows") return guess;
  if (arch === "arm") return os + "/arm64";
  if (arch === "x86") return os + "/amd64";
  return guess;
}

// Puts the notice that this tenant's tokens cannot be used yet where the token controls are, once.
function agentProfileShowTokenNotice(host) {
  if (!host || host.__unusableShown) return;
  host.__unusableShown = true;
  host.appendChild(enrolTokensUnusableNotice());
}

function endpointNote(n) {
  if (n === 0) return bl({
    en: "This deployment has not been told the address its agents reach it on.",
    ja: "この配備には、エージェントの接続先のアドレスがまだ設定されていません。" });
  if (n === 1) return bl({
    en: "This deployment publishes one region, so a device that cannot reach it has nowhere else to start — it keeps whatever it last applied and cannot enrol for the first time.",
    ja: "この配備のリージョンは1つだけです。そこに届かない端末には、ほかの接続先がありません。その端末は最後に適用した設定のまま動き、初めての登録はできません。" });
  return bl({
    en: "A device tries these in order until one answers; once an Edge does, its signed region list governs.",
    ja: "端末は、応答があるまで上から順に試します。DSSE Edge が応答した後は、そこから届く署名付きのリージョンの一覧に従います。" });
}
