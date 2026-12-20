"use strict";

// organizationwizard.js — creating an organization, as the sequence it actually is.
//
// ★ A ONE-PAGE FORM WOULD BE THE OLD DEFECT WEARING A NEW SHIRT. Filling in a name and pressing Add produces
// a registry row, and a registry row enforces nothing: the organization appears in every list, is selectable
// in every menu, and does nothing at all. The form was honest about what it wrote and silent about what that
// left undone, which is how "created it, and nothing happens" survived this long.
//
// ★ SO THIS DOES WHAT IT CAN, AND HANDS OVER THE REST VISIBLY. Three steps that genuinely complete —
// the organization, who runs it, its first administrator — and then the checklist, which shows what is left
// with a control for each. It does NOT pretend to do the parts that need material this screen cannot produce
// (a certificate authority is not something a wizard invents), and the difference between "done" and "still
// to do" is on screen rather than in somebody's head.
//
// ★ THE INVITATION IS HANDED OVER, NOT SENT. Same component as the Administrators screen — there is no SMTP
// in this product by decision, and a screen that says "sent" when nothing was sent is worse than one that
// says nothing.

// ★ CHOOSE, DO NOT TYPE. Every value that comes from a known set is offered as a choice: the regions this
// deployment actually has (read from the fleet, not guessed), the time zones, and who runs the organization.
// A text box for a value with a known set asks the operator to remember an exact string and then fails them
// on a typo — and for regions a typo is not a validation error, it is an organization pinned to a region that
// does not exist.
//
// The two fields that stay text are the ones with no set: the display name, and the first administrator's
// address. The identifier is derived from the name so it does not have to be invented either, and stays
// editable because it is permanent.
// wizardZones is the one list of zones offered wherever an organization's zone is chosen: the list Tenant
// Settings keeps (tenantsettings.js, loaded after this file, so it is read when the dialog opens). The wizard
// kept its own copy and it lacked Auckland, which Edit and Tenant Settings offered (2026-12-14, the help walk).
function wizardZones() {
  return (typeof _TZ_COMMON !== "undefined" && Array.isArray(_TZ_COMMON)) ? _TZ_COMMON.slice() : ["Asia/Tokyo", "UTC"];
}

// inviteFirstAdministrator invites an organization's first administrator, as an Administrator (tenant_admin): the
// wizard used the older name "admin", and the new customer's first account read "Administrator (legacy name)".
// Answers {ok, invitation} or {ok:false, reason} with the reason in the reader's words.
async function inviteFirstAdministrator(tenantId, email) {
  const r = await apiFetch("POST", "/admin/admins/invite", { email: email, roles: ["tenant_admin"] }, "control", undefined, tenantId);
  if (r.ok && r.body && r.body.invitation) return { ok: true, invitation: r.body.invitation };
  const said = String((r.body && (r.body.error || r.body.message)) || "");
  if (r.status === 409 && /another organization|cannot be invited here/i.test(said)) {
    return { ok: false, reason: bl({ en: "This address is already an administrator of another tenant. Enter a different address.",
                                     ja: "このメールアドレスは、別のテナントの管理者が使っています。別のアドレスを入力してください。" }) };
  }
  if (r.status === 400) {
    return { ok: false, reason: bl({ en: "This address could not be used. Check it and try again.", ja: "このメールアドレスは使えません。確かめて、もう一度入力してください。" }) };
  }
  // An answer that is not a refusal may have created the invitation: only that is said, and where to check.
  if (typeof adminOutcomeUnknown === "function" && adminOutcomeUnknown(r)) {
    return { ok: false, reason: bl({ en: "Whether the invitation was created could not be confirmed. Open Administrators and check before inviting again.",
                                     ja: "反映されたかどうか確かめられませんでした。「管理者」を開いて、いまの状態を確かめてから、もう一度試してください。" }) };
  }
  // Any other refusal says why in the reader's words (administrators.js words the account routes), then what to do.
  // In Japanese the refusal comes first and the reason follows, as on every other screen; a refusal with no reason
  // to give is the refusal alone (the English screen keeps the server's sentence).
  const why = (typeof adminAccountReason === "function" && adminAccountReason(r)) || "";
  return { ok: false, reason: bl({ en: (why || said ? (why || said) + " " : "") + "The invitation was not created. Try again, or invite later from Administrators.",
                                   ja: "招待を作成できませんでした。" + why + "あとで「管理者」から招待することもできます。" }) };
}

// deploymentRegions asks the fleet which regions exist. Falls back to nothing rather than to invented names:
// an empty list is honest and the field says so, while a made-up "region-a" would be a suggestion the
// deployment cannot honour.
async function deploymentRegions() {
  try {
    const r = await apiFetch("GET", "/admin/fleet/config-status", undefined, "control");
    const edges = (r.ok && r.body && Array.isArray(r.body.edges)) ? r.body.edges : [];
    return [...new Set(edges.map((e) => String(e.region_id || "").trim()).filter(Boolean))].sort();
  } catch (e) { return []; }
}

async function openOrganizationWizard(content) {
  const state = { tenantId: "", displayName: "", created: false, delegated: false };
  const regions = await deploymentRegions();

  // ★★★ THE IDENTIFIER IS NO LONGER ASKED FOR (2026-08-21). This form used to fill it in from the display
  // name — "Northwind Traders" became tenant_northwind — and that identifier becomes the name the
  // organization's agents send, which the transport port confirms or denies to anyone who asks by SNI. A
  // dictionary of company names then enumerates the customers on a deployment. The identifier is issued by
  // the server now, and the person creating an organization has one fewer thing to get right.
  const nameF = uiField({ name: "name", label: bl({ en: "Display name", ja: "表示名" }), required: true, placeholder: "Acme Corp",
    hint: bl({ en: "What everyone will see. The identifier behind it is issued automatically and never shown to anyone outside.",
               ja: "画面に表示される名前です。内部で使う識別子は自動で発行され、外部には公開されません。" }) });

  const zoneF = uiField({ name: "zone", label: bl({ en: "Time zone", ja: "タイムゾーン" }), type: "select", value: "Asia/Tokyo",
    // By the city and offset the reader knows (tenantsettings.js), not by the database name.
    options: wizardZones().map((z) => ({ value: z, label: typeof tenantZoneLabel === "function" ? tenantZoneLabel(z) : z })),
    hint: bl({ en: "Reports and log timestamps are read in this zone.", ja: "レポートとログの時刻を、このタイムゾーンで表示します。" }) });

  const noRegions = !regions.length;
  const homeF = uiField({ name: "home", label: bl({ en: "Home region", ja: "既定のリージョン" }), type: "select",
    value: regions[0] || "",
    options: [{ value: "", label: bl({ en: "— not pinned —", ja: "指定しない" }) }].concat(regions.map((r) => ({ value: r, label: r }))),
    hint: noRegions ? bl({ en: "No region is reporting, so there is nothing to choose from yet.", ja: "報告しているリージョンがないため、まだ選べません。" })
                    : bl({ en: "Where they are served from by default.", ja: "ふだんは、このリージョンからサービスを提供します。" }) });

  // A choice per region rather than a comma-separated string: for regions a typo is not a validation error,
  // it is an organization pinned to a region that does not exist.
  const regionBoxes = regions.map((r) => {
    const cb = el("input", { type: "checkbox", value: r });
    cb.checked = true;
    return { region: r, box: cb, el: el("label", { class: "ui-check", style: "margin-right:12px" }, [cb, document.createTextNode(" " + r)]) };
  });
  const regionsF = {
    el: el("div", { class: "ui-field" }, [
      el("div", { class: "ui-field-label", text: bl({ en: "Allowed regions", ja: "利用できるリージョン" }) }),
      regionBoxes.length ? el("div", {}, regionBoxes.map((b) => b.el))
                         : el("div", { class: "ui-view-desc", text: bl({ en: "No region is reporting.", ja: "報告しているリージョンがありません。" }) }),
      // What the regions restrict is where the tenant's traffic passes: the DSSE Edge addresses its devices are
      // given, the Edges that accept its traffic, its application routes and site regions. Nothing keeps its logs
      // or other data inside them, so the hint does not promise that.
      el("div", { class: "ui-field-hint", text: bl({ en: "This tenant's traffic passes only through the ticked regions. None ticked: any region.",
        ja: "このテナントの通信は、選んだリージョンだけを通ります。1つも選ばないと、どのリージョンでも使えます。" }) }),
    ]),
    get: () => regionBoxes.filter((b) => b.box.checked).map((b) => b.region),
  };

  // Who runs it. A real decision at onboarding, and the one the operator most often means to make and forgets:
  // without it the operator can enter this organization and change nothing. It is made here or not at all: after
  // creation only the tenant's administrators can let the operator run it (0.5.2, decision C4).
  const runF = uiField({ name: "run", label: bl({ en: "Who runs it", ja: "運用の担当" }), type: "select", value: "operator", options: [
    { value: "operator", label: bl({ en: "We run it for them", ja: "オペレーターが代わりに運用する" }) },
    { value: "themselves", label: bl({ en: "They run it themselves", ja: "テナント自身で運用する" }) },
  ], hint: bl({ en: "You can choose this only now. After this, only the tenant's administrators can let you run it.",
                ja: "「オペレーターが代わりに運用する」を選べるのは、ここだけです。あとから任せられるのは、テナントの管理者だけです。" }) });

  const adminF = uiField({ name: "admin", label: bl({ en: "Their first administrator (email)", ja: "最初の管理者のメールアドレス" }),
    placeholder: "admin@acme.example",
    validate: (v) => (!String(v || "").trim() || /.+@.+\..+/.test(String(v).trim()) ? "" : bl({ en: "Enter a valid email address.", ja: "正しいメールアドレスを入力してください。" })),
    hint: bl({ en: "Optional here — you will be given a link to hand over, nothing is emailed.", ja: "入力は任意です。本人に渡すリンクが表示されます。メールは送られません。" }) });

  // Every tenant uses the deployment's published Edge name. Tenant separation remains in the
  // signed profile, device identity, interception authority, Connector and policy. Do not ask
  // the wizard to mint an extra DNS/SNI name for each new tenant.

  const status = el("p", { class: "ui-view-desc" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create tenant", ja: "テナントを作成" }) });
  // Shown only once the tenant exists and its first invitation could not be made: finishing without one is a
  // real choice, and the checklist offers the invitation again.
  const finishWithout = el("button", { class: "ui-btn", text: bl({ en: "Finish without inviting", ja: "招待せずに終える" }), style: "display:none" });
  let finished = false;
  const cancel = el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() });

  const m = uiModal({
    title: bl({ en: "Add a tenant", ja: "テナントを追加" }),
    body: [nameF.el, zoneF.el, homeF.el, regionsF.el, runF.el, adminF.el, status],
    footer: [cancel, finishWithout, submit],
    // Closed after the tenant exists: the tenant is real, so the list and its checklist are shown anyway.
    onClose: () => { if (state.created && !finished) { finished = true; finishWizard(null); } },
  });

  const say = (text) => { status.textContent = text; };

  // The checklist, after the invitation if there is one: opening both put the checklist on top of the one-time
  // link, the single thing in this flow that cannot be recovered by looking again.
  const finishWizard = (invitation, email) => {
    uiToast(bl({ en: "Tenant created.", ja: "テナントを作成しました。" }), "ok");
    renderOrganizationsView(content);
    const showChecklist = () => openOrgSetup({ tenant_id: state.tenantId, display_name: state.displayName, operator_managed: state.delegated }, null);
    if (invitation) {
      // A lost link is replaced the way the Administrators screen replaces one: the same address, again. Only in a
      // tenant the operator runs: in one that runs itself, the invitation gave it an administrator, and the server
      // refuses the operator a second one (as on the checklist).
      const reissue = async () => { const again = await inviteFirstAdministrator(state.tenantId, email); if (!again.ok) uiToast(again.reason, "err"); return again.ok ? again.invitation : null; };
      openInvitationHandover(invitation, state.delegated ? { onClosed: showChecklist, onReissue: reissue } : { onClosed: showChecklist });
    } else showChecklist();
  };
  finishWithout.addEventListener("click", () => { finished = true; m.close(); finishWizard(null); });

  submit.addEventListener("click", async () => {
    if (!state.created && !nameF.validate()) return;
    if (adminF.validate && !adminF.validate()) return;
    submit.disabled = true;
    try {
      if (!state.created) {
        // 1. The organization itself.
        say(bl({ en: "Creating the tenant…", ja: "テナントを作成しています…" }));
        const chosenRegions = regionsF.get();
        const delegated = runF.get() === "operator";
        const created = await saveTenantWithFleetConfirmation("/admin/tenants", {
          display_name: nameF.get(), status: "active",
          timezone: zoneF.get(), home_region: homeF.get(), allowed_regions: chosenRegions,
          transport_authority: false, operator_managed: delegated,
        });
        if (created.cancelled) {submit.disabled = false; say(""); return;}
        if (!created.ok) {
          submit.disabled = false;
          // A refusal: the act and its reason. A server error or no answer may have created the tenant: only that.
          const failed = { en: "The tenant was not created. ", ja: "テナントを作成できませんでした。" };
          const msg = typeof orgFailedChange === "function" ? orgFailedChange(failed, created)
            : bl(failed) + bl({ en: String((created.body && (created.body.error || created.body.message)) || ""), ja: "" });
          nameF.setError(msg); say(""); uiToast(msg, "err"); return;
        }
        // The identifier the server issued — everything after this point acts inside it by name.
        const tenantId = (created.body && created.body.tenant_id) || "";
        state.created = true;
        state.displayName = nameF.get();
        state.delegated = !!(created.body && created.body.operator_managed === true);
        if (created.body && created.body.transport_server_name) {
          submit.disabled = false;
          uiToast(bl({ en: "This tenant unexpectedly received a separate Edge address; stop setup and review the deployment.",
                       ja: "このテナント専用の入口が作られましたが、この配備では想定していない状態です。セットアップを中断して、配備の設定を確認してください。" }), "err");
          return;
        }
        // ★ AND WHETHER IT CAN CARRY TRAFFIC AT ALL. An organization created with no starting posture denies
        // every flow of every one of its devices — so if that could not be written, it is the loudest thing here.
        // The server's note is English; the Japanese screen says what it means and what to do.
        if (created.body && created.body.starting_posture_note) {
          uiToast(bl({ en: "Created, and it carries no traffic: " + created.body.starting_posture_note,
                       ja: "テナントは作成しましたが、最初のルールを書き込めなかったため、このテナントの通信はすべて拒否されます。テナントに入り、「インターネットアクセス」でルールを作成してください。" }), "err");
        }
        if (!tenantId) {
          // ★ NOT ASSUMED. The steps below all act inside this organization by naming it; with no id they would
          // silently act inside the operator's own.
          state.created = false;
          submit.disabled = false;
          const msg = bl({ en: "The organization was created but its identifier did not come back, so the rest of the setup was not run.",
                           ja: "テナントは作成しましたが、識別子が返らなかったため、残りの設定は行っていません。" });
          say(""); uiToast(msg, "err"); return;
        }
        state.tenantId = tenantId;
        // What was applied is no longer editable here; only the invitation can still be changed and sent again.
        [nameF, zoneF, homeF, runF].forEach((f) => { const input = f.el && f.el.querySelector && f.el.querySelector("input, select"); if (input) input.disabled = true; });

        // 2. Who runs it, chosen in the creation itself. Reported rather than assumed: an answer that does not say
        // the operator runs it would leave an operator believing they can administer an organization they cannot.
        if (delegated && !(created.body && created.body.operator_managed === true)) {
          uiToast(bl({ en: "The tenant was created, but you were not set to run it. Only its administrators can now let you run it.",
                       ja: "テナントは作成しましたが、オペレーターが運用する設定になっていません。これからは、テナントの管理者だけが運用を任せられます。" }), "err");
        }
      }

      // 3. Their first administrator, if one was named.
      // ★ STOPPED HERE, WITH THE REASON: an address that already administers another organization stops this step,
      // and the step says why. A walk of the 0.5.1 release saw the tenant created and a toast "the invitation failed — invite from
      // Administrators", with no reason and the dialog gone. Now the dialog stays on this step, says why under the
      // address, and offers another address or finishing without an invitation.
      const email = adminF.get().trim();
      let invitation = null;
      if (email) {
        say(bl({ en: "Creating the invitation…", ja: "招待を作成しています…" }));
        const invited = await inviteFirstAdministrator(state.tenantId, email);
        if (!invited.ok) {
          submit.disabled = false;
          submit.textContent = bl({ en: "Invite", ja: "招待" });
          finishWithout.style.display = "";
          // The tenant exists: there is nothing left to cancel, and closing is what "finish without inviting" does.
          cancel.style.display = "none";
          adminF.setError(invited.reason);
          say(bl({ en: "The tenant was created. Its first administrator could not be invited yet.", ja: "テナントは作成しました。最初の管理者はまだ招待できていません。" }));
          return;
        }
        invitation = invited.invitation;
      }
      finished = true;
      m.close();
      finishWizard(invitation, email);
    } catch (e) {
      submit.disabled = false; say(""); uiToast(String(e), "err");
    }
  });

  nameF.focus();
}
