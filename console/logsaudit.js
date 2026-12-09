"use strict";

// logsaudit.js — "Logs & Audit": a decision-centric, typed log console (control plane).
// Tabs: Logs (per-stream typed viewer with faceted filters + a structured detail drawer) / Exports.
// Backend (control): GET /admin/logs/{stream}?decision=&user_id=&application_id=&device_id=&policy_id=
//   &service_family=&actor_type=&q=&from=&to=&limit=&cursor= ; /admin/export-jobs {jobs} + POST create.
// See docs/logs_audit_ui_and_volume_design.md — no raw JSON in the row; raw is behind a "View raw" toggle.

const _LA_PLANE = "control";
// Only SOME streams are shipped to the control plane for cross-edge aggregation. The rest are EDGE-LOCAL —
// written by the enforcing edge and never shipped — so reading them from the control plane returns an empty
// list and the tab is silently blank (no error, just nothing).
//
// This set MIRRORS the backend's `defaultAuditShipStreams` (cmd/edge/audit_ship.go). Keep them in
// sync: a stream added there must be added here, or its tab reads the wrong plane. Anything not listed is
// read from the edge — the safe default, since an edge always has its own records.
// connector joined the shipped streams on 2026-11-09 (acceptance D): an Edge on its own machine writes a connector's
// connections to its own disk, and until the shipper carried them this tab read an Edge that held none.
const _LA_SHIPPED_STREAMS = new Set(["audit", "access", "device_state", "inspection_events", "config_generations", "connector"]);
function laPlaneFor(stream) { return _LA_SHIPPED_STREAMS.has(stream) ? _LA_PLANE : "edge"; }
let _laTab = "logs";
let _laStream = "access";
let _laAuditScope = "tenant";
let _laFilters = {}; // active facet filters (field -> value) + q/from/to

// Stream ids MUST match the backend aliases (adminLogStreamFilenameMap): the old ids
// tool_call / human_approval / delegated_grants 404'd. Access is the flagship, listed first.
const _LA_STREAMS = [
  { id: "access", label: { en: "Access decisions", ja: "アクセス判断" } },
  { id: "audit", label: { en: "Admin audit", ja: "管理監査" } },
  // (The "decision_trace" stream was retired — the access decision record now carries the trace's fields,
  //  incl. cache_status, so it is no longer a separate stream. See logging_what_to_log_design.md.)
  { id: "inspection_events", label: { en: "Inspection / DLP", ja: "検査・DLP" } },
  { id: "tool_call_events", label: { en: "AI tool calls", ja: "AIツール実行" } },
  { id: "human_approval_events", label: { en: "Human approvals", ja: "人手承認" } },
  { id: "delegated_access_grants", label: { en: "Delegated grants", ja: "委譲グラント" } },
  { id: "connector", label: { en: "Connector", ja: "コネクタ" } },
  { id: "device_state", label: { en: "Device state", ja: "デバイス状態" } },
];

// ---- small field helpers -------------------------------------------------
function laVal(row) { for (let i = 1; i < arguments.length; i++) { const v = row[arguments[i]]; if (v !== undefined && v !== null && String(v) !== "") return String(v); } return ""; }
// Rendered in the TENANT's zone, not the browser's. An engineer reviewing another region's tenant would
// otherwise read every timestamp shifted by their own location, and the zone is shown so nobody has to guess
// which clock a plausible-looking time belongs to.
function laWhen(row) {
  const w = laVal(row, "ts", "time", "timestamp", "created_at");
  if (!w) return "—";
  if (String(w).length <= 4) return w;
  return window.dsseFormatTime ? window.dsseFormatTime(w) : new Date(w).toLocaleString();
}
function laDash(s) { return (s === "" || s == null) ? "—" : s; }
function laDisplayTimestamp(value) {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "—";
  return typeof window !== "undefined" && window.dsseFormatTime ? window.dsseFormatTime(value) : date.toLocaleString();
}

// Decision → colour. allow=green, deny=red, any challenge/step-up=amber, bypass=grey.
function laDecisionBadge(dec) {
  const d = String(dec || "").toLowerCase();
  let kind = "off", label = dec || "—";
  if (d === "allow") { kind = "ok"; label = bl({ en: "Allow", ja: "許可" }); }
  else if (d === "deny") { kind = "danger"; label = bl({ en: "Deny", ja: "拒否" }); }
  else if (/reauth|authenticate|challenge|require|step_up|workload_attestation/.test(d)) { kind = "warn"; label = bl({ en: "Challenge", ja: "要認証" }); }
  else if (d === "bypass") { kind = "off"; label = bl({ en: "Bypass", ja: "バイパス" }); }
  return uiBadge(label, kind);
}
function laResultBadge(res) {
  const r = String(res || "").trim().toLowerCase();
  // Match whole outcomes: "revoked" contains "ok", and "incomplete" contains "complete".
  // Unknown outcomes retain their text and remain neutral rather than implying success.
  const kind = /^(ok|success|allow|allowed|approved|done|complete|completed)$/.test(r) ? "ok"
    : /^(fail|failed|failure|deny|denied|error|reject|rejected|revoked|expired|cancelled|canceled|withdrawn|timeout|timed_out)$/.test(r) ? "danger" : r === "partial" ? "warn" : "off";
  return uiBadge(laDash(res), kind);
}

// reason_codes → human phrases (mirrors oss/aiops/explainer.go; fallback prettifies the code).
const _LA_REASON = {
  policy_matched: { en: "Policy matched", ja: "ポリシー合致" },
  application_allowed: { en: "Allowed by policy", ja: "ポリシーで許可" },
  application_denied: { en: "Denied by policy", ja: "ポリシーで拒否" },
  reauthentication_required: { en: "Re-authentication required", ja: "再認証が必要" },
  workload_attestation_required: { en: "Workload attestation required", ja: "ワークロードの証明が必要" },
  authenticate_required: { en: "Sign-in required", ja: "本人確認が必要" },
  authentication_satisfied: { en: "Sign-in completed", ja: "本人確認済み" },
  delegated_grant_valid: { en: "Delegated grant valid", ja: "委任が有効" },
  scope_allowed: { en: "Scope allowed", ja: "範囲内" },
  approval_valid: { en: "Approval valid", ja: "承認が有効" },
  tool_allowed: { en: "Tool allowed", ja: "ツールを許可" },
  connector_route_denied: { en: "Connector route denied", ja: "コネクタ経路で拒否" },
  no_policy_match: { en: "No policy matched (default deny)", ja: "合致ポリシーなし(既定拒否)" },
  risk_signal_manual_high_risk: { en: "Marked high-risk", ja: "高リスク指定" },
  risk_signal_idp_high_risk: { en: "IdP high risk", ja: "IdP高リスク" },
  risk_signal_agent_tamper: { en: "Agent tampering", ja: "エージェント改ざん" },
  risk_signal_authentication_anomaly: { en: "Authentication anomaly", ja: "認証異常" },
  risk_state_recommended_emergency_block: { en: "Risk state: emergency block", ja: "リスク状態:緊急遮断" },
  ransomware_protection_mode_active: { en: "Risk overlay active", ja: "リスクオーバーレイ作動" },
  high_sensitivity_application: { en: "High-sensitivity app", ja: "機密アプリ" },
  authentication_max_age_exceeded: { en: "Stale authentication", ja: "認証鮮度切れ" },
  // ★ EVERY CODE THE CONNECTOR-ACCESS AND SERVER-INITIATED DECISIONS WRITE (2026-11-07, three-region acceptance
  // rerun). The table held "east_west_authenticate_required", which nothing writes, and not the
  // "east_west_authentication_required" the decision does write — so a sign-in row read in English, tag and all.
  // A test now derives the codes from the decision package instead of from one function in it.
  east_west_authentication_required: { en: "This rule requires sign-in", ja: "このルールは本人確認を求める" },
  east_west_policy_allow: { en: "Allowed by a connector-access rule", ja: "コネクタ経由アクセスのルールで許可" },
  east_west_policy_deny: { en: "Denied by a connector-access rule", ja: "コネクタ経由アクセスのルールで拒否" },
  east_west_grant_satisfied: { en: "Allowed by an access approval", ja: "アクセス承認で許可" },
  east_west_device_attested: { en: "Allowed for a verified device", ja: "確認済みの端末として許可" },
  east_west_observe: { en: "Observed and allowed (connector access is not enforcing yet)", ja: "観察中のため許可(コネクタ経由アクセスは未強制)" },
  east_west_connection_authenticated: { en: "Sign-in was completed when the connection opened", ja: "接続を開いたときに本人確認済み" },
  east_west_unmatched_allow: { en: "No rule matched (partial enforcement allows it)", ja: "合致ルールなし(部分強制のため許可)" },
  server_initiated_default_deny: { en: "Server-initiated: denied, no exception applies", ja: "受信接続(サーバ発): 例外なしで拒否" },
  server_initiated_invalid_exception: { en: "Server-initiated: denied, the exception is invalid", ja: "受信接続(サーバ発): 例外が無効のため拒否" },
  server_initiated_legacy_exception_allow: { en: "Server-initiated: allowed by an exception", ja: "受信接続(サーバ発): 例外で許可" },
  server_initiated_legacy_exception_deny: { en: "Server-initiated: denied by an exception", ja: "受信接続(サーバ発): 例外で拒否" },
  server_initiated_legacy_exception_observe: { en: "Server-initiated: allowed by an exception (observe)", ja: "受信接続(サーバ発): 例外で許可(観測)" },
  server_initiated_legacy_exception_warn: { en: "Server-initiated: allowed by an exception (warn)", ja: "受信接続(サーバ発): 例外で許可(警告)" },
  east_west_default_deny: { en: "East-West default deny", ja: "コネクタ経由アクセス 既定拒否" },
  east_west_warn: { en: "East-West warn (dry-run)", ja: "コネクタ経由アクセス 警告(ドライラン)" },
  device_attested_auto: { en: "Device-attested (silent)", ja: "デバイス認証(無言許可)" },
  // Built-in default inspection posture (NOT operator policies — hardcoded decrypt-all + SaaS tenant enforcement).
  // These appear on every intercepted flow; the "(built-in)" marker tells the operator they are not a hidden rule.
  tls_inspection_readiness_policy_layer: { en: "TLS interception", ja: "TLS傍受" },
  swg_saas_tenant_enforcement_preflight: { en: "SaaS tenant-restriction check", ja: "SaaSテナント制限チェック" },
  swg_default_tls_decryption_required: { en: "Default decrypt-all", ja: "既定の全復号" },
  swg_tenant_restriction_header_injection_planned: { en: "Tenant-restriction header inject", ja: "テナント制限ヘッダ注入" },
  swg_tls_bypass_applied: { en: "TLS bypass applied", ja: "TLSバイパス適用" },
};
// event_type / finding_type / action codes → human phrases. Unknown codes are prettified (snake_case →
// "Title case", trailing _recorded/_by_admin/_updated noise trimmed) so no raw token ever shows in a cell.
const _LA_EVENT = {
  // The operator envelope — what the company running this service did inside a customer's organization, and
  // when. These are the rows the customer's own "Operator access" screen links into, so they are written for
  // that reader rather than as event names.
  admin_tenant_model_operator_delegation_changed: { en: "Management delegation changed", ja: "運営への委任を変更" },
  admin_tenant_model_operator_elevation_granted: { en: "Time-boxed permission started", ja: "時間制限つきの許可を開始" },
  admin_tenant_model_operator_elevation_approved: { en: "Time-boxed permission approved", ja: "時間制限つきの許可を承認" },
  admin_tenant_model_operator_elevation_ended: { en: "Time-boxed permission ended", ja: "時間制限つきの許可が終了" },
  // admin actions
  admin_policy_upserted: { en: "Policy saved", ja: "ポリシー保存" },
  admin_application_upserted: { en: "Application saved", ja: "アプリ保存" },
  admin_application_deleted: { en: "Application deleted", ja: "アプリ削除" },
  admin_application_published: { en: "Application published", ja: "アプリを公開" },
  admin_application_unpublished: { en: "Application unpublished", ja: "アプリの公開を停止" },
  admin_route_collision_override_approved: { en: "Overlapping route approved", ja: "重なる経路を承認" },
  break_glass_session_used: { en: "Emergency session used", ja: "緊急用のセッションが使われました" },
  nhi_delegated_access_decision_evaluated: { en: "NHI delegated access decided", ja: "NHI の委任アクセスを判定" },
  admin_endpoint_inventory_upserted: { en: "Endpoint saved", ja: "エンドポイント保存" },
  enrolled_inventory_updated: { en: "Enrolled inventory updated", ja: "登録インベントリ更新" },
  admin_tenant_model_updated: { en: "Tenant settings changed", ja: "テナント設定変更" },
  admin_rbac_denied: { en: "Admin action denied (RBAC)", ja: "管理操作を拒否(RBAC)" },
  // ★ Read from the organization being operated IN, which is where this row actually matters: "cross-tenant
  // operate" is the deployment's word for it, and the customer's question is "somebody outside my organization
  // was working in it".
  admin_operate_within_tenant: { en: "The operator worked in this tenant", ja: "運営がこのテナントで作業しました" },
  // These were reaching the screen unmapped, so laPretty spelled the code out in English on a Japanese page.
  admin_account_deleted: { en: "Administrator removed", ja: "管理者を削除" },
  admin_account_created: { en: "Administrator added", ja: "管理者を追加" },
  admin_account_suspended: { en: "Administrator suspended", ja: "管理者を停止" },
  admin_account_reactivated: { en: "Administrator reactivated", ja: "管理者を再開" },
  admin_config_change: { en: "Setting changed", ja: "設定を変更" },
  admin_login: { en: "Signed in", ja: "サインイン" },
  admin_logout: { en: "Signed out", ja: "サインアウト" },
  operator_elevation_granted: { en: "The operator took a time-limited permission", ja: "運営が時間制限つきの許可を取得" },
  operator_elevation_approved: { en: "You approved that permission", ja: "その許可をあなたが承認" },
  operator_elevation_ended: { en: "That permission ended", ja: "その許可が終了" },
  operator_delegation_changed: { en: "Who runs this tenant changed", ja: "このテナントの運用担当が変更" },
  // The one act that does not need this organization's delegation, because before it there was nobody here who
  // could have granted one. Named plainly: an unlabelled event type renders as its raw identifier, which is an
  // English internal string on a Japanese screen, on the row that most needs to be understood.
  // ★ THE REST OF WHAT THE ADMIN PLANE EMITS (2026-08-17). Twenty-two event types had no entry here, so each
  // rendered as its own identifier — an English internal string in the What column of the log an organization
  // reads to find out what happened to it. Named in the words the reader uses: what happened, not which
  // function wrote it. The gate's budget goes to zero with this.
  admin_break_glass_used: { en: "Emergency master key used", ja: "緊急用マスターキーが使われました" },
  pki_material_changed: { en: "Certificate authority material changed", ja: "証明書の発行元が変更されました" },
  authentication_event_failed: { en: "A sign-in was refused", ja: "サインインが拒否されました" },
  authentication_event_recorded: { en: "Sign-in recorded", ja: "サインインを記録" },
  admin_agent_tool_upserted: { en: "AI tool definition changed", ja: "AIツールの定義を変更" },
  admin_tool_call_event_upserted: { en: "AI tool run recorded", ja: "AIツールの実行を記録" },
  tool_call_event_recorded: { en: "AI tool run recorded", ja: "AIツールの実行を記録" },
  inspection_event_recorded: { en: "Inspection result recorded", ja: "検査結果を記録" },
  human_approval_event_recorded: { en: "Approval decision recorded", ja: "承認の判断を記録" },
  human_identity_source_policy_upserted: { en: "Directory import rules changed", ja: "ディレクトリ取り込み規則を変更" },
  admin_audit_outbox_replayed: { en: "Undelivered audit records resent", ja: "未送達の監査記録を再送" },
  admin_domain_event_outbox_replayed: { en: "Undelivered events resent", ja: "未送達のイベントを再送" },
  admin_export_task_enqueued: { en: "Export started", ja: "エクスポートを開始" },
  admin_export_dead_letter_bridge_failed: { en: "Export delivery failed", ja: "エクスポートの配信に失敗" },
  agent_status_reported: { en: "A device reported its state", ja: "端末が状態を報告" },
  agent_rollout_plan_attempted: { en: "Agent rollout attempted", ja: "エージェント配信を試行" },
  agent_update_retry_attempted: { en: "Update retry asked (attempt)", ja: "更新のやり直しを依頼（試行）" },
  agent_update_retry_requested: { en: "Update retry asked", ja: "更新のやり直しを依頼" },
  agent_rollout_plan_applied: { en: "Agent rollout applied", ja: "エージェント配信を適用" },
  agent_update_publish_attempted: { en: "Agent release publish attempted", ja: "エージェント版の公開を試行" },
  agent_update_published: { en: "Agent release published", ja: "エージェント版を公開" },
  agent_update_activate_attempted: { en: "Agent release activation attempted", ja: "エージェント版の有効化を試行" },
  agent_update_activated: { en: "Agent release activated", ja: "エージェント版を有効化" },
  agent_update_event_recorded: { en: "A device reported an update outcome", ja: "端末が更新結果を報告" },
  operator_seated_first_administrator: {
    en: "The operator set up this tenant's first administrator",
    ja: "運営がこのテナントの最初の管理者を設定",
  },
  break_glass_exported: { en: "Break-glass export", ja: "緊急エクスポート" },
  human_identity_upserted: { en: "Identity saved", ja: "ID保存" },
  human_identities_imported: { en: "Directory imported", ja: "ディレクトリ取込" },
  non_human_identity_upserted: { en: "NHI saved", ja: "NHI保存" },
  agent_rollout_plan_updated: { en: "Agent rollout updated", ja: "エージェント配信更新" },
  swg_http_egress_rewrite_recorded: { en: "Tenant-restriction rewrite", ja: "テナント制限リライト" },
  // device / connector
  device_registered: { en: "Device registered", ja: "デバイス登録" },
  device_heartbeat: { en: "Heartbeat", ja: "ハートビート" },
  device_state_changed: { en: "Posture changed", ja: "ポスチャ変化" },
  connector_registered: { en: "Connector registered", ja: "コネクタ登録" },
  // ★ THE ONE ROW EVERY CONNECTOR WRITES FIRST WAS MISSING (2026-11-04, acceptance A, third run). A connector
  // installed by the book showed "Connector connected" on a Japanese page: laPretty spelled the code out.
  connector_connected: { en: "Connected", ja: "接続" },
  connector_reconnect: { en: "Reconnected", ja: "再接続" },
  reachability_test_executed: { en: "Reachability checked", ja: "到達の確認" },
  connector_heartbeat: { en: "Heartbeat", ja: "ハートビート" },
  connector_disconnected: { en: "Disconnected", ja: "切断" },
  connector_status_changed: { en: "Status changed", ja: "状態変化" },
  connector_runtime_secret_rotated: { en: "Secret rotated", ja: "シークレット更新" },
  connector_route_allowed: { en: "Route allowed", ja: "経路許可" },
  connector_route_denied: { en: "Route denied", ja: "経路拒否" },
  connector_route_held_pending_authentication: { en: "Held for step-up", ja: "認証待ちで保留" },
  private_app_tcp_session_started: { en: "Private session started", ja: "プライベートセッション開始" },
  private_app_web_session_started: { en: "Web session started", ja: "Webセッション開始" },
  // inspection findings
  saas_tenant_restriction_rewrite: { en: "Tenant-restriction rewrite", ja: "テナント制限リライト" },
  dlp_device_risk: { en: "Automatic DLP risk outcome", ja: "DLP自動リスクの適用結果" },
  dlp_match: { en: "DLP match", ja: "DLP一致" },
  // Admin events found unlabelled by ops/checks/console_audit_events_are_named.sh (2026-11-06).
  admin_access_grant_revoked: { en: "Access approval revoked", ja: "アクセス承認を取り消し" },
  admin_asset_catalog_changed: { en: "Asset catalogue changed", ja: "資産の一覧を変更" },
  admin_authored_rule_changed: { en: "Rule changed", ja: "ルールを変更" },
  admin_authorization_unavailable: { en: "Permission could not be checked", ja: "権限を確認できず" },
  admin_connector_program_published: { en: "Connector program published", ja: "コネクタのプログラムを公開" },
  admin_incoming_changed: { en: "Incoming risk signal settings changed", ja: "リスク信号の受信設定を変更" },
  admin_inspection_posture_changed: { en: "Inspection settings changed", ja: "検査の設定を変更" },
  admin_internal_ca_changed: { en: "Internal site certificate changed", ja: "社内サイトの証明書を変更" },
  admin_policy_deleted: { en: "Policy deleted", ja: "ポリシーを削除" },
  admin_policy_status_changed: { en: "Policy status changed", ja: "ポリシーの状態を変更" },
  admin_seat_allocation_changed: { en: "Device seats reassigned", ja: "端末枠の割り当てを変更" },
  admin_swg_tenant_restriction_unconfirmed: { en: "SaaS tenant restriction not confirmed", ja: "SaaSテナント制限が未確認" },
  admin_upstream_tls_updated: { en: "Upstream TLS settings changed", ja: "接続先TLSの設定を変更" },
  agent_profile_issued: { en: "Device configuration issued", ja: "端末の設定一式を発行" },
  agent_update_activate_failed: { en: "Agent release could not be activated", ja: "エージェントのリリースの有効化に失敗" },
  agent_update_publish_failed: { en: "Agent release could not be published", ja: "エージェントのリリースの公開に失敗" },
  device_risk_change_failed: { en: "Device risk could not be changed", ja: "端末のリスクの変更に失敗" },
  device_risk_changed: { en: "Device risk changed", ja: "端末のリスクを変更" },
  east_west_observations_adopted: { en: "Observed connections adopted as rules", ja: "観測した接続をルールに採用" },
  legacy_unattributed_risk_discarded: { en: "Unattributed older risk signals discarded", ja: "帰属先の無い古いリスク信号を破棄" },
  steer_exclusion_updated: { en: "Bypass list changed", ja: "振り向けの除外を変更" },
  transport_admission_changed: { en: "Device admission changed", ja: "端末の受け入れ設定を変更" },
  user_risk_changed: { en: "User risk changed", ja: "ユーザーのリスクを変更" },
  idp_connection_upserted: { en: "IdP connection saved", ja: "IdP 連携を保存" },
  idp_connection_deleted: { en: "IdP connection deleted", ja: "IdP 連携を削除" },
  idp_connection_default_set: { en: "Default IdP set", ja: "既定の IdP を設定" },
};
function laPretty(code) {
  const c = String(code || "").trim();
  if (!c) return "";
  if (_LA_EVENT[c]) return bl(_LA_EVENT[c]);
  return c.replace(/_recorded$|_by_admin$/g, "").replace(/_/g, " ").replace(/^\w/, (m) => m.toUpperCase());
}
// laEvent renders a prettified event/finding label; the raw code stays available on hover for power users.
function laEventLabel(row, ...fields) { const code = laVal(row, ...fields); return code ? el("span", { title: code, text: laPretty(code) }) : el("span", { text: "—" }); }

// _laAdminDir resolves an admin principal id (adm_…) → { email, name }, fetched once per audit-stream load so
// the Admin column shows WHO acted, not an opaque id. Populated in laLoadStream for the audit stream.
let _laAdminDir = {};
// auth-method → readable badge: how the caller authenticated (Console session vs a service API token vs the
// shared legacy owner bearer). The legacy token is flagged because it is an unattributed shared credential.
function laAuthMethodBadge(m) {
  const v = String(m || "").toLowerCase();
  if (v === "admin_session") return el("span", { class: "ui-badge ui-badge-off", style: "font-size:10px", title: bl({ en: "Admin Console session", ja: "管理コンソールのセッション" }), text: bl({ en: "Console", ja: "コンソール" }) });
  if (v === "api_token") return el("span", { class: "ui-badge ui-badge-off", style: "font-size:10px", title: bl({ en: "Named API token (service identity)", ja: "名前付きAPIトークン(サービスID)" }), text: bl({ en: "API token", ja: "APIトークン" }) });
  if (v === "legacy_admin_token" || v === "lab_bypass") return el("span", { class: "ui-badge ui-badge-warn", style: "font-size:10px", title: bl({ en: "Shared legacy owner bearer — unattributed credential", ja: "共有レガシーオーナートークン(無帰属)" }), text: bl({ en: "Legacy token", ja: "レガシートークン" }) });
  return v ? el("span", { class: "ui-badge ui-badge-off", style: "font-size:10px", text: v }) : null;
}
// audit actor: resolve to a real person (email/name) — from the row's own metadata (the new admin_config_change
// and admin_login rows carry it), else the admins directory, else the raw id. SYSTEM events (rewrite/ingest with
// no actor) read "System", not a blank. An auth-method badge shows HOW they authenticated.
function laAuditActor(row) {
  const meta = row.metadata || {};
  const id = laVal(row, "actor_user_id", "actor_nhi_id");
  const dir = id && _laAdminDir[id];
  const name = (meta.display_name || (dir && dir.name) || "").trim();
  const email = (meta.email || (dir && dir.email) || "").trim();
  const primary = name || email;
  const authBadge = laAuthMethodBadge(meta.auth_method);
  if (!primary && !id) return el("span", { class: "ui-view-desc", text: bl({ en: "System", ja: "システム" }) });
  // ★ AN ORGANIZATION CANNOT LOOK UP THE OPERATOR'S PEOPLE (2026-08-17, read in Northwind's own audit trail).
  // The directory this resolves against is the caller's OWN administrators, so an act performed by the
  // operator inside a customer rendered as a bare adm_1e9a9d5698… — on the very screen that exists to answer
  // "who did this". The record already says it was the operator (it carries the operator's organization), so
  // the screen says so, and keeps the identifier where somebody with the standing to resolve it can find it.
  // ★ AND KNOWING THE NAME MUST NOT HIDE THAT THEY ARE AN OUTSIDER (2026-08-17). This was gated on the name
  // being ABSENT, so the better a row identified the operator the less it said about them: the row that
  // carried a named operator account rendered exactly like a row about the organization's own administrator,
  // on the screen whose whole job is to show that somebody outside the organization was working inside it.
  // The badge is about WHOSE act it was, which is a different question from what to call them, so the name is
  // shown when it is known and the badge either way.
  const operatorActed = !!String(meta.operator_principal_id || "").trim();
  if (operatorActed) {
    return el("span", { title: id || "", style: "display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap" }, [
      el("span", { text: primary || bl({ en: "The operator", ja: "運営" }) }),
      uiBadge(bl({ en: "on your behalf", ja: "あなたのテナントで" }), "warn"),
    ]);
  }
  const kids = [el("span", { text: primary || id })];
  if (email && email !== primary) kids.push(el("div", { class: "ui-view-desc", text: email }));
  if (authBadge) kids.push(authBadge);
  return el("span", { style: "display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap" }, kids);
}
// audit action: admin_config_change rows carry the real mutation as method + path — render that (readable),
// with a small tooltip mapping common paths to friendly names. Other event types use the prettified label.
const _LA_PATH_NAME = {
  "/admin/rules": { en: "Access rule", ja: "アクセスルール" },
  "/admin/policies": { en: "Access policy", ja: "アクセスポリシー" },
  "/admin/dlp-rules": { en: "DLP rule", ja: "DLPルール" },
  "/admin/dlp-policies": { en: "DLP policy", ja: "DLPポリシー" },
  "/admin/connectors": { en: "Connector", ja: "コネクタ" },
  "/admin/east-west": { en: "East-West posture", ja: "East-Westポスチャ" },
  "/admin/vlan-objects": { en: "Network object", ja: "ネットワークオブジェクト" },
  "/admin/idp-connections": { en: "Identity provider", ja: "IDプロバイダ" },
  "/admin/grants": { en: "Access approval", ja: "アクセス承認" },
  "/admin/admins": { en: "Administrator", ja: "管理者" },
  "/admin/api-tokens": { en: "API token", ja: "APIトークン" },
};
function laAuditActionCell(row) {
  if (row.event_type !== "admin_config_change") return laEventLabel(row, "event_type", "action");
  const meta = row.metadata || {};
  const method = laVal(meta, "method") || laVal(row, "action");
  const path = laVal(meta, "path") || laVal(row, "target_id");
  // Friendly noun for a known base path; /admin/rules serves multiple rule planes.
  const base = "/" + String(path).split("/").slice(1, 3).join("/");
  const noun = _LA_PATH_NAME[base] ? bl(_LA_PATH_NAME[base]) : "";
  const verb = { POST: bl({ en: "Changed", ja: "変更" }), PUT: bl({ en: "Changed", ja: "変更" }), PATCH: bl({ en: "Changed", ja: "変更" }), DELETE: bl({ en: "Deleted", ja: "削除" }) }[method] || method;
  const label = noun ? (verb + " " + noun) : (method + " " + path);
  return el("span", { title: method + " " + path }, [el("span", { text: label })]);
}
// device posture: compose the real signals (encryption / firewall / OS / logged-in user) the record carries
// into readable badges instead of reading a non-existent "state" field.
function laDevicePostureCell(row) {
  const kids = [];
  const enc = row.disk_encryption_enabled, fw = row.firewall_enabled;
  if (enc === true) kids.push(el("span", { class: "ui-badge ui-badge-ok", style: "font-size:10px", title: bl({ en: "Disk encrypted", ja: "ディスク暗号化" }), text: "🔒 enc" }));
  else if (enc === false) kids.push(el("span", { class: "ui-badge ui-badge-danger", style: "font-size:10px", title: bl({ en: "Disk NOT encrypted", ja: "ディスク未暗号化" }), text: "🔓 enc" }));
  if (fw === true) kids.push(el("span", { class: "ui-badge ui-badge-ok", style: "font-size:10px", title: bl({ en: "Firewall on", ja: "FW有効" }), text: "🛡 fw" }));
  else if (fw === false) kids.push(el("span", { class: "ui-badge ui-badge-danger", style: "font-size:10px", title: bl({ en: "Firewall off", ja: "FW無効" }), text: "⚠ fw" }));
  return kids.length ? el("span", { style: "display:inline-flex;gap:4px;flex-wrap:wrap" }, kids) : el("span", { class: "ui-view-desc", text: "—" });
}
function laDeviceUserCell(row) {
  const u = row.logged_in_users;
  const val = Array.isArray(u) ? u.join(", ") : laVal(row, "logged_in_users", "os_user", "user_id");
  return laDash(val);
}
// connector heartbeat freshness: green if seen in the last ~2 min, else amber/grey.
function laConnectorStatusCell(row) {
  const status = laVal(row, "status", "result");
  const hb = laVal(row, "last_heartbeat_at", "timestamp");
  const kids = [uiBadge(status ? uiConnectorStatusLabel(status) : "—", /healthy|ok|connected|active/i.test(status) ? "ok" : "off")];
  if (hb) { const ageMs = Date.now() - Date.parse(hb); if (!isNaN(ageMs) && ageMs > 150000) kids.push(el("span", { class: "ui-view-desc", style: "font-size:10px", text: bl({ en: "stale", ja: "古い" }) })); }
  return el("span", { style: "display:inline-flex;gap:5px;align-items:center" }, kids);
}
// Human names for DLP identifier types (WHAT sensitive data matched) — the most important fact on a DLP finding.
const _LA_DLP_ID = {
  my_number: { en: "My Number", ja: "マイナンバー" },
  corporate_number: { en: "Corporate Number", ja: "法人番号" },
  credit_card: { en: "Credit card", ja: "クレジットカード" },
  api_key: { en: "API key / secret", ja: "APIキー/秘密" },
  email: { en: "Email address", ja: "メールアドレス" },
  phone: { en: "Phone number", ja: "電話番号" },
};
function laDlpIdName(t) { return _LA_DLP_ID[t] ? bl(_LA_DLP_ID[t]) : String(t).replace(/_/g, " "); }
// inspection finding + severity chip + (for a DLP match) WHAT was detected. The mode is a separate column.
function laInspectionFindingCell(row) {
  const kids = [laEventLabel(row, "finding_type", "event_type")];
  const sev = laVal(row, "severity");
  if (sev && sev !== "info" && sev !== "none") kids.push(uiBadge(sev, /high|critical/i.test(sev) ? "danger" : "warn"));
  // DLP: show the detected identifier types (My Number, credit card, …) — the finding's whole point.
  const ids = (row.metadata && row.metadata.dlp_identifier_types) || [];
  if (Array.isArray(ids) && ids.length) kids.push(el("span", { class: "ui-view-desc", text: ids.map(laDlpIdName).join(", ") }));
  // DLP action (observe / block / authenticate) tells the operator whether it was enforced or just recorded.
  const act = row.metadata && row.metadata.dlp_action;
  if (act && act !== "observe") kids.push(uiBadge(act, /block/i.test(act) ? "danger" : "warn"));
  return el("span", { style: "display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap" }, kids);
}

// Reason codes from the built-in inspection posture (decrypt-all / SaaS tenant enforcement / inspection layers),
// as opposed to operator-authored policy. Marked visually so the log never looks like it matched a phantom rule.
function laReasonIsBuiltin(code) { return /^swg_|^tls_inspection_/.test(String(code)); }
function laReasonPhrase(code) { const m = _LA_REASON[code]; return m ? bl(m) : String(code).replace(/_/g, " "); }
function laReasonChip(c) {
  const builtin = laReasonIsBuiltin(c);
  return el("span", {
    class: "ui-badge ui-badge-off", style: "font-size:11px" + (builtin ? ";opacity:.7;border:1px dashed var(--ui-border,#ccc)" : ""),
    title: builtin ? bl({ en: "Built-in inspection posture — not an operator policy", ja: "組込の検査ポスチャ(運営のポリシーではない)" }) : "",
    text: (builtin ? "⚙ " : "") + laReasonPhrase(c),
  });
}
// Generic filler that just restates "a policy allowed this" — already conveyed by the green Allow badge + the
// deciding policy_id (drawer). Suppress it so the Why column carries only a MEANINGFUL reason (deny/exception).
const _LA_GENERIC_CODE = { policy_matched: 1, application_allowed: 1 };
// Codes hidden from the row Why (kept in the drawer): the MISLEADING "SaaS tenant-restriction check" (fires even
// with no restriction configured) and the REDUNDANT "default decrypt-all" (already conveyed by the TLS傍受 chip).
// Meaningful interception status (tls_inspection_readiness → "TLS interception", swg_tls_bypass_applied) is KEPT.
const _LA_ROW_HIDE_CODE = { swg_saas_tenant_enforcement_preflight: 1, swg_default_tls_decryption_required: 1 };
function laReasonIsGenericSentence(reason) { return /^request matched\b.*\bpolic/i.test(String(reason || "")); }
function laReasonCell(row) {
  const reason = laVal(row, "reason", "message");
  const codes = (Array.isArray(row.reason_codes) ? row.reason_codes : []).filter((c) => !_LA_GENERIC_CODE[c] && !_LA_ROW_HIDE_CODE[c]);
  // Top line: a meaningful reason (deny/exception) if any, plus WHICH policy decided (the "why allowed").
  const line = [];
  // ★ THE LIST PRINTED THE DECISION'S ENGLISH SENTENCE (2026-11-08, acceptance C). The drawer translated the reason
  // from its codes and the row beside it did not, so a Japanese screen read "Allowed: the interactive
  // authentication this rule requires was completed." The row says it the way the drawer does.
  const saidWhy = Boolean(reason && !laReasonIsGenericSentence(reason));
  if (saidWhy) line.push(el("span", { text: laReasonSentence(row, reason), title: reason }));
  const pid = laVal(row, "policy_id");
  if (pid) line.push(el("span", { class: "ui-view-desc", title: bl({ en: "Matched rule", ja: "合致ルール" }) + ": " + pid, text: "▸ " + laRuleLabel(pid) }));
  // ★ AN ALLOWED ROW SAID NOTHING AND A DENIED ROW BESIDE IT SAID WHY (acceptance C, fourth walk, 2026-11-08). The
  // generic "allowed by policy" was hidden as filler, while "denied by policy" — just as generic — was shown, and
  // the drawer of the same allowed row said "allowed by policy". When nothing more specific remains, the row says
  // the generic reason, as the drawer does.
  // ★ AND IT STILL SAID NOTHING ON THE LAB (acceptance D, 2026-11-09). The fix above asked "is the line empty",
  // and the line already held the rule's id — so every real row, which names its rule, skipped it, and only the
  // test's rows without a rule id took it. The question is whether a REASON was said, not whether anything was.
  if (!saidWhy && !codes.length) {
    const all = Array.isArray(row.reason_codes) ? row.reason_codes : [];
    const generic = ["application_allowed", "policy_matched"].find((c) => all.includes(c));
    if (generic) codes.push(generic);
  }
  const kids = [];
  if (line.length) kids.push(el("span", { style: "display:inline-flex;gap:8px;align-items:center;flex-wrap:wrap" }, line));
  if (codes.length) kids.push(el("span", { class: "ui-chip-row", style: "margin-top:3px;display:flex;gap:4px;flex-wrap:wrap" }, codes.slice(0, 4).map(laReasonChip)));
  return kids.length ? el("div", {}, kids) : el("span", { class: "ui-view-desc", text: "—" });
}

// source_ip is the mTLS tunnel's OBSERVED peer address (a trust-boundary fact the edge records) — the real
// network origin, not the agent's self-reported value. Only the residual synthetic fallback placeholder
// (when the tunnel peer was unavailable) is hidden as "—".
function laSrcIp(row) { const v = laVal(row, "source_ip"); return (!v || v.indexOf("network-extension-runtime-copy") >= 0) ? "—" : v; }

function laIdentityCell(row) {
  const who = laVal(row, "user_id", "subject_user_id", "actor_user_id", "actor_nhi_id");
  const at = laVal(row, "actor_type");
  const kids = [el("span", { text: laDash(who) })];
  if (at && at !== "human") kids.push(uiBadge(_LA_ACTOR_TYPE[at] ? bl(_LA_ACTOR_TYPE[at]) : at, "off"));
  // Authorization signal at a glance: this access was gated by a delegated grant / human approval (not just allow).
  if (laVal(row, "delegated_access_grant_id")) kids.push(el("span", { class: "ui-badge ui-badge-off", style: "font-size:10px", title: bl({ en: "Authorized by a delegated grant", ja: "委譲grantで認可" }), text: "🔑 grant" }));
  if (laVal(row, "human_approval_event_id")) kids.push(el("span", { class: "ui-badge ui-badge-off", style: "font-size:10px", title: bl({ en: "Gated by a human approval", ja: "人手承認あり" }), text: "✋ approval" }));
  return el("span", { style: "display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap" }, kids);
}
// app_swg_egress (and other app_swg_* placeholders) are synthetic internal ids, not a resource an operator
// recognizes — the real resource is the destination. Prefer destination; show a real named app only as context.
function laIsSyntheticApp(app) { return !app || /^app_swg/.test(app); }
function laResourceCell(row) {
  const app = laVal(row, "application_id");
  // Inspection events carry the destination in metadata (the model has no top-level field); read it too —
  // a DLP finding puts it in dlp_destination, a tenant-restriction rewrite in destination/saas_application_id.
  const dst = laVal(row, "destination", "fqdn", "sni", "destination_ip") || laVal(row.metadata || {}, "dlp_destination", "destination", "saas_application_id");
  const port = laVal(row, "destination_port");
  const fam = laVal(row, "service_family");
  const method = laVal(row, "request_method");
  const path = laVal(row, "request_path");
  const stdPort = port === "443" || port === "80"; // don't clutter the host with the default port
  const host = dst ? (dst + (port && !stdPort ? ":" + port : "")) : (laIsSyntheticApp(app) ? "" : app);
  // Keep the list column on the DESTINATION (host) — it's the information the operator scans by. The request path
  // is recorded (rows stay distinct) but shown in the detail drawer, not the row: a full path per row narrows the
  // column and crowds out the fields that matter at a glance.
  const main = host || "—";
  void path; // request_path lives in the detail drawer (see _LA_GROUPS Destination), intentionally not in the row
  const chips = [];
  if (method && method !== "GET") chips.push(uiBadge(method, "warn")); // a mutating request (POST/PUT/DELETE) stands out from routine GETs
  if (fam) chips.push(uiBadge(fam, "off"));
  if (dst && !laIsSyntheticApp(app)) chips.push(uiBadge(app, "off")); // a real named SaaS app, as extra context
  return el("span", { style: "display:inline-flex;gap:6px;align-items:center" }, [el("span", { text: main })].concat(chips));
}

// ---- per-stream typed columns -------------------------------------------
// Each column: { h: header, c: (row) -> node|string }. Access is the flagship.
const _LA_COLS = {
  access: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Identity", ja: "ユーザー" }, c: laIdentityCell },
    { h: { en: "Decision", ja: "判断" }, c: (r) => laDecisionBadge(r.decision) },
    { h: { en: "Resource", ja: "宛先" }, c: laResourceCell },
    { h: { en: "Why", ja: "理由" }, c: laReasonCell },
    { h: { en: "Device", ja: "デバイス" }, c: (r) => laDash(laVal(r, "device_id")) },
    // Src IP is the mTLS tunnel's OBSERVED peer address (a trust-boundary audit fact, set by the edge) — not the
    // agent's self-reported value. laSrcIp still hides any residual synthetic placeholder.
    { h: { en: "Src IP", ja: "送信元IP" }, c: (r) => laSrcIp(r) },
  ],
  audit: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Admin", ja: "実行者" }, c: laAuditActor },
    { h: { en: "Action", ja: "操作" }, c: laAuditActionCell },
    { h: { en: "Object", ja: "対象" }, c: (r) => { const t = laVal(r, "target_type"), id = laVal(r, "target_id"); return laDash([t, id].filter(Boolean).join(": ")); } },
    { h: { en: "Result", ja: "結果" }, c: (r) => laResultBadge(laVal(r, "result")) },
    { h: { en: "Src IP", ja: "送信元IP" }, c: (r) => laSrcIp(r) },
  ],
  inspection_events: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Identity", ja: "ユーザー" }, c: laIdentityCell },
    { h: { en: "Resource", ja: "宛先" }, c: laResourceCell },
    { h: { en: "Finding", ja: "検出" }, c: laInspectionFindingCell },
    { h: { en: "Mode", ja: "モード" }, c: (r) => laEventLabel(r, "inspection_mode") },
    { h: { en: "Device", ja: "デバイス" }, c: (r) => laDash(laVal(r, "device_id")) },
  ],
  tool_call_events: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Agent", ja: "エージェント" }, c: (r) => laDash(laVal(r, "actor_nhi_id", "user_id")) },
    { h: { en: "Tool", ja: "ツール" }, c: (r) => laDash(laVal(r, "tool_id")) },
    { h: { en: "Action", ja: "アクション" }, c: (r) => laEventLabel(r, "tool_action_type", "action", "event_type") },
    { h: { en: "Boundary", ja: "境界" }, c: (r) => laDash(laVal(r, "context_boundary_id", "agent_task_session_id")) },
    { h: { en: "Decision", ja: "判断" }, c: (r) => laDecisionBadge(r.decision) },
  ],
  human_approval_events: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Requester", ja: "申請者" }, c: (r) => laDash(laVal(r, "requester_user_id", "subject_user_id", "user_id")) },
    { h: { en: "Approver", ja: "承認者" }, c: (r) => laDash(laVal(r, "approver_user_id", "approver_id")) },
    { h: { en: "Object", ja: "対象" }, c: (r) => laDash(laVal(r, "target_id", "application_id")) },
    { h: { en: "Event", ja: "イベント" }, c: (r) => laEventLabel(r, "event_type", "action") },
    { h: { en: "Outcome", ja: "結果" }, c: (r) => laResultBadge(laVal(r, "outcome", "result")) },
    { h: { en: "Trust state", ja: "信頼状態" }, c: (r) => laDash(laVal(r, "trust_state")) },
  ],
  delegated_access_grants: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Grantee", ja: "付与先" }, c: (r) => laDash(laVal(r, "grantee_id", "actor_nhi_id", "user_id")) },
    { h: { en: "Scope", ja: "スコープ" }, c: (r) => laDash(laVal(r, "scope", "application_id", "tool_id")) },
    { h: { en: "Event", ja: "イベント" }, c: (r) => laEventLabel(r, "event_type", "action", "status") },
  ],
  connector: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Connector", ja: "コネクタ" }, c: (r) => laDash(laVal(r, "connector_id")) },
    { h: { en: "Site", ja: "サイト" }, c: (r) => laDash(laVal(r, "connector_group_id", "site_id", "network_id")) },
    { h: { en: "Event", ja: "イベント" }, c: (r) => laEventLabel(r, "event_type", "action") },
    { h: { en: "Status", ja: "状態" }, c: laConnectorStatusCell },
  ],
  device_state: [
    { h: { en: "Time", ja: "時刻" }, c: laWhen },
    { h: { en: "Device", ja: "デバイス" }, c: (r) => laDash(laVal(r, "device_id")) },
    { h: { en: "User", ja: "ユーザー" }, c: laDeviceUserCell },
    { h: { en: "OS", ja: "OS" }, c: (r) => laDash(laVal(r, "os")) },
    { h: { en: "Posture", ja: "ポスチャ" }, c: laDevicePostureCell },
    { h: { en: "Event", ja: "イベント" }, c: (r) => laEventLabel(r, "event", "event_type", "action") },
  ],
};
function laColsFor(stream) { return _LA_COLS[stream] || [{ h: { en: "Time", ja: "時刻" }, c: laWhen }, { h: { en: "Event", ja: "イベント" }, c: (r) => laDash(laVal(r, "event_type", "type", "action", "decision")) }]; }

// ---- render --------------------------------------------------------------
function renderLogsAuditView(content) {
  content.innerHTML = "";
  content.appendChild(el("div", { class: "ui-view-head" }, [
    el("div", {}, [
      el("h2", { class: "ui-view-title", text: bl({ en: "Logs & Audit", ja: "ログ・監査" }) }),
      el("p", { class: "ui-view-desc", text: bl({ en: "Access decisions and activity, and scheduled exports.", ja: "アクセス判断・アクティビティと、エクスポート。" }) }),
    ]),
  ]));
  const writerHealthHost = el("div", {});
  content.appendChild(writerHealthHost);
  laAuditWriterHealth(writerHealthHost);
  content.appendChild(uiTabs([
    { id: "logs", label: bl({ en: "Logs", ja: "ログ" }) },
    { id: "volume", label: bl({ en: "Volume", ja: "ログ量" }) },
    { id: "exports", label: bl({ en: "Exports", ja: "エクスポート" }) },
  ], _laTab, (id) => { _laTab = id; renderLogsAuditView(content); }));
  const section = el("div", {});
  content.appendChild(section);
  if (_laTab === "exports") laExports(section);
  else if (_laTab === "volume") laVolume(section);
  else laLogs(section);
}

// Volume: MEASURE the log rate from real data (access decisions in the last 24h via the search total_matches)
// and project storage — grounding the sizing model in this environment's numbers, not a guess. See
// docs/logs_audit_ui_and_volume_design.md.
function laHumanBytes(b) {
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)) + " " + u[i];
}
async function laVolume(section) {
  section.innerHTML = "";
  const estimateHost = el("div");
  section.appendChild(estimateHost);
  const lhHost = el("div", { style: "margin-top:18px" });
  section.appendChild(lhHost);
  laLegalHold(lhHost);
  const acHost = el("div", { style: "margin-top:18px" });
  section.appendChild(acHost);
  laAuditChain(acHost);
  const rcHost = el("div", { style: "margin-top:18px" });
  section.appendChild(rcHost);
  laRetentionConfig(rcHost);
  const deleteHost = el("div", { style: "margin-top:18px" });
  section.appendChild(deleteHost);
  laManualHotLogDelete(deleteHost);
  if (typeof answeringForTheDeployment === "function" && answeringForTheDeployment()) {
    const healthHost = el("div", { style: "margin-top:18px" });
    section.appendChild(healthHost);
    laArchiveHealth(healthHost);
  }
  await laVolumeEstimate(estimateHost);
}

async function laArchiveHealth(host) {
  const current = freshRender(host);
  uiState(host, "loading");
  let body;
  try {
    const response = await apiFetch("GET", "/admin/archive-health", undefined, "control");
    if (!response.ok || !response.body) throw new Error((response.body && response.body.error) || "Archive status is unavailable");
    body = response.body;
  } catch (e) {
    if (current()) uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laArchiveHealth(host) });
    return;
  }
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "External archive health", ja: "外部アーカイブの状態" }) }));
  if (!body.archive_enabled) {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No external archive is configured.", ja: "外部アーカイブは設定されていません。" }) }));
    return;
  }
  const state = body.state || {};
  const status = state.status === "ok" ? bl({ en: "Healthy", ja: "正常" }) : state.status === "degraded" ? bl({ en: "Attention required", ja: "要対応" }) : bl({ en: "Not checked yet", ja: "未確認" });
  const reason = { put_failed: bl({en:"Write failed",ja:"書込み失敗"}), get_failed: bl({en:"Read failed",ja:"読取り失敗"}), list_failed: bl({en:"Connection, credentials or bucket check failed",ja:"接続・認証情報・バケット確認に失敗"}), backlog_query_failed: bl({en:"Backlog check failed",ja:"滞留の確認に失敗"}), backlog_stale: bl({en:"Archival backlog is overdue",ja:"退避待ちが長時間滞留"}) }[state.reason] || "";
  host.appendChild(el("p", { class: "ui-view-desc", text: status + (reason ? " — " + reason : "") }));
  if (Number.isSafeInteger(state.backlog) && state.backlog > 0) {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Rows due for archival: ", ja: "退避期限を過ぎた行: " }) + state.backlog.toLocaleString() + (state.oldest_at ? bl({ en: "; oldest row ", ja: "、最古の行 " }) + laDisplayTimestamp(state.oldest_at) : "") }));
  }
  if (Array.isArray(state.pending) && state.pending.length) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Alert events awaiting delivery: ", ja: "通知待ちイベント: " }) + state.pending.length }));
  const delivery = body.delivery || {};
  if (Number.isSafeInteger(delivery.pending_count)) host.appendChild(el("p", { class:"ui-view-desc", text:bl({en:"Webhook deliveries waiting: ",ja:"Webhook送信待ち: "}) + delivery.pending_count }));
  if (Number.isSafeInteger(delivery.dead_count) && delivery.dead_count > 0) host.appendChild(el("p", { class:"ui-view-desc", text:bl({en:"Webhook deliveries needing intervention: ",ja:"要対応のWebhook送信: "}) + delivery.dead_count }));
  if (delivery.last_success_at) host.appendChild(el("p", { class:"ui-view-desc", text:bl({en:"Last webhook delivery: ",ja:"最後のWebhook送信成功: "}) + laDisplayTimestamp(delivery.last_success_at) }));
  if (!body.webhook_configured) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Signed webhook delivery has not been verified or needs attention.", ja: "署名付きWebhookの送信は未確認か、対応が必要です。" }) }));
  if (state.checked_at) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Last checked: ", ja: "最終確認: " }) + laDisplayTimestamp(state.checked_at) }));
}

// Manual removal is a two-step operation scoped to the organization in use.
function laManualHotLogDelete(host) {
  host.innerHTML = "";
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Manual hot-log deletion", ja: "ローカルログの手動削除" }) }));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Permanently remove only a selected tenant and stream before a UTC time. Archived S3 objects are untouched. Rows not yet archived will be lost. Legal holds block deletion.", ja: "指定テナント・ストリームのUTC日時より古いローカルログだけを完全削除します。S3の退避済みオブジェクトは削除しません。未退避の行は失われます。リーガルホールド中は削除できません。" }) }));
  const stream = uiField({ name: "stream", label: bl({ en: "Stream", ja: "ストリーム" }), type: "select", value: "access", options: _LA_STREAMS.map(s => ({ value:s.id, label:bl(s.label) })) });
  const before = uiField({ name: "before", label: bl({ en: "Delete before this date (UTC)", ja: "この日より前を削除（UTC）" }), type: "date", value: "" });
  const preview = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Preview rows", ja: "対象行を確認" }) });
  const confirm = el("button", { class:"ui-btn ui-btn-danger ui-btn-sm", text:bl({en:"Confirm permanent deletion",ja:"完全削除を確認して実行"}) });
  confirm.disabled = true;
  const status = el("p", { class: "ui-view-desc" });
  const history = el("div", { class: "ui-view-desc" });
  host.appendChild(el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end" }, [stream.el, before.el, preview, confirm]));
  host.appendChild(status);
  host.appendChild(history);
  let activeJob = null;
  const displayStatus = s => ({ previewing:bl({en:"Preparing",ja:"準備中"}), preview_ready:bl({en:"Ready to confirm",ja:"確認待ち"}), queued:bl({en:"Queued",ja:"削除待ち"}), running:bl({en:"Deleting",ja:"削除中"}), completed:bl({en:"Completed",ja:"完了"}), failed:bl({en:"Failed",ja:"失敗"}), stale:bl({en:"Preview expired",ja:"対象が変わりました"}) })[s] || bl({en:"Unknown",ja:"不明"});
  const displayJobStatus = j => j?.status === "running" && j?.failure_code === "mutation_retrying"
    ? bl({en:"Deletion requires operator attention (ClickHouse is retrying)",ja:"運営者の対応が必要です（ClickHouseが削除を再試行中）"})
    : displayStatus(j?.status);
  const refreshHistory = async () => {
    const response = await apiFetch("GET", "/admin/manual-hot-log-delete", undefined, _LA_PLANE);
    if (!response.ok) { history.textContent = bl({en:"Deletion history is unavailable.",ja:"削除履歴を取得できません。"}); return; }
    const jobs = Array.isArray(response.body?.jobs) ? response.body.jobs : [];
    history.textContent = jobs.length ? bl({en:"Recent deletions: ",ja:"最近の削除: "}) + jobs.slice(0, 10).map(j => {
      const label = (_LA_STREAMS.find(s => s.id === j.stream) || {label:{en:j.stream,ja:j.stream}}).label;
      return `${bl(label)} ${displayJobStatus(j)} — ${bl({en:"Confirmed absent",ja:"削除済みを確認"})} ${j.confirmed_absent_count} / ${bl({en:"Selected",ja:"対象"})} ${j.preview_count}`;
    }).join(" · ") : bl({en:"No deletion history.",ja:"削除履歴はありません。"});
  };
  refreshHistory();
  preview.addEventListener("click", async () => {
    const streamID = String(stream.get() || "").trim(), day = String(before.get() || "").trim();
    if (!/^\d{4}-\d\d-\d\d$/.test(day) || !Number.isFinite(Date.parse(day + "T00:00:00Z"))) { uiToast(bl({ en:"Select a valid UTC date.", ja:"有効なUTC日付を選択してください。" }), "err"); return; }
    const cutoff = day + "T00:00:00Z";
    preview.disabled = true; confirm.disabled = true; activeJob = null;
    try {
      const selected = typeof operateTenant === "string" && operateTenant ? operateTenant : (await apiFetch("GET", "/admin/tenant", undefined, _LA_PLANE)).body?.tenant_id;
      const tenantID = String(selected || "").trim();
      if (!tenantID) throw new Error(bl({en:"Select an organization first.",ja:"先に組織を選択してください。"}));
      const response = await apiFetch("POST", "/admin/manual-hot-log-delete/preview", {tenant_id:tenantID,stream:streamID,before:cutoff}, _LA_PLANE);
      if (!response.ok || !response.body?.job) throw new Error(response.body?.error || "Preview failed");
      const job = response.body.job;
      activeJob = job;
      status.textContent = bl({ en:`Frozen preview: ${job.preview_count} row(s). No rows deleted.`, ja:`確定した対象: ${job.preview_count}行。まだ削除していません。` });
      confirm.disabled = false;
    } catch (e) { uiToast(String(e), "err"); }
    finally { preview.disabled = false; }
  });
  confirm.addEventListener("click", async () => {
        const job = activeJob;
        if (!job) return;
        const message = bl({en:`Permanently remove ${job.preview_count} previewed hot row(s) for the current organization before the selected date? Unarchived rows will be lost. S3 archives are untouched.`,ja:`現在の組織について、選択した日より古い対象${job.preview_count}行を完全削除しますか。未退避の行は失われます。S3退避済みデータは残ります。`});
        if (!await uiConfirm({title:bl({en:"Delete frozen hot logs?",ja:"対象のローカルログを削除しますか？"}),body:message,confirmLabel:bl({en:"Permanently delete",ja:"完全削除"}),danger:true})) return;
        confirm.disabled = true;
        try {
          const result = await apiFetch("POST", `/admin/manual-hot-log-delete/${encodeURIComponent(job.job_id)}/confirm`, {preview_digest:job.preview_digest,confirm:true}, _LA_PLANE);
          if (!result.ok) throw new Error(result.body?.error || "Confirmation failed");
          status.textContent = bl({en:"Deletion queued; checking progress…",ja:"削除を受け付けました。進捗を確認中…"});
          const refresh = async () => {
            const check = await apiFetch("GET", `/admin/manual-hot-log-delete/${encodeURIComponent(job.job_id)}`, undefined, _LA_PLANE);
            if (!check.ok) { status.textContent = bl({en:"Progress unavailable; refresh this page to check recent deletions.",ja:"進捗を取得できません。ページを再読込みして最近の削除を確認してください。"}); return; }
            const j = check.body;
            status.textContent = bl({en:`${displayJobStatus(j)}: ${j.confirmed_absent_count}/${j.preview_count} previewed rows confirmed absent.`,ja:`${displayJobStatus(j)}: 対象${j.preview_count}行中${j.confirmed_absent_count}行の不在を確認。`});
            if (j.status === "queued" || j.status === "running") setTimeout(refresh, 5000);
            else refreshHistory();
          };
          await refresh();
        } catch (e) { confirm.disabled = false; uiToast(String(e), "err"); }
  });
}

// A failed volume estimate must not hide independent retention and audit controls.
async function laVolumeEstimate(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  const from = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  let flows24 = null, users = null, errMsg = null;
  try {
    const r = await apiFetch("GET", "/admin/logs/access?from=" + encodeURIComponent(from) + "&limit=1", undefined, _LA_PLANE);
    if (r.ok && r.body && Number.isSafeInteger(r.body.total_matches) && r.body.total_matches >= 0) flows24 = r.body.total_matches;
    else errMsg = r.ok ? "Invalid access record count" : "HTTP " + r.status;
  } catch (e) { errMsg = String(e); }
  try {
    const dr = await apiFetch("GET", "/admin/human-identities", null, "control");
    const items = (dr && dr.ok && dr.body) ? (dr.body.identities || dr.body.items || []) : [];
    if (items.length) users = items.length;
  } catch (e) { /* optional */ }
  if (flows24 == null) { if (!current()) return; uiState(section, "error", errMsg || bl({ en: "no data", ja: "データなし" }), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laVolumeEstimate(section) }); return; }

  const RAW = 1024, COMP = 4; // planning constants: ~1 KB/access record raw, ~4x compression (design doc)
  const storedDay = (flows24 * RAW) / COMP;
  if (!current()) return;
  section.innerHTML = "";
  section.appendChild(el("p", { class: "ui-view-desc", style: "margin:4px 0", text: bl({ en: "Measured from access decisions in the last 24h in THIS environment, projected at ~1 KB/record and ~4x compression. Calibrate against your fleet.", ja: "この環境の直近24hのアクセス判断からの実測値を、1レコード約1KB・圧縮約4倍で投影。実フリートで較正してください。" }) }));
  const card = (label, value, sub) => el("div", { class: "subject-add-panel", style: "min-width:150px;flex:1" }, [
    el("div", { class: "ui-view-desc", text: label }),
    el("div", { style: "font-size:22px;font-weight:700;margin-top:2px", text: value }),
    sub ? el("div", { class: "ui-view-desc", style: "margin-top:2px", text: sub }) : null,
  ].filter(Boolean));
  section.appendChild(el("div", { style: "display:flex;gap:12px;flex-wrap:wrap;margin:8px 0" }, [
    card(bl({ en: "Access decisions / 24h", ja: "アクセス判断 / 24h" }), flows24.toLocaleString(), bl({ en: "measured", ja: "実測" })),
    users ? card(bl({ en: "Flows / user / day", ja: "通信 / 利用者 / 日" }), Math.round(flows24 / users).toLocaleString(), users + bl({ en: " users", ja: " ユーザー" })) : null,
    card(bl({ en: "Stored / day (est.)", ja: "保存 / 日 (推定)" }), laHumanBytes(storedDay)),
    card(bl({ en: "Stored / 30 days", ja: "保存 / 30日" }), laHumanBytes(storedDay * 30)),
    card(bl({ en: "Stored / year", ja: "保存 / 年" }), laHumanBytes(storedDay * 365)),
  ].filter(Boolean)));
  if (users) {
    const perUser = Math.round(flows24 / users);
    section.appendChild(el("p", { class: "ui-view-desc", style: "margin-top:6px", text: bl({ en: "Design-model assumption was 3,000 flows/user/day — your measured " + perUser.toLocaleString() + " calibrates it (per user ≈ " + laHumanBytes((perUser * RAW) / COMP) + "/day stored).", ja: "設計モデルの仮定は 3,000 flows/user/日 ── 実測 " + perUser.toLocaleString() + " で較正できます（1ユーザー ≈ 保存 " + laHumanBytes((perUser * RAW) / COMP) + "/日）。" }) }));
  }
}

// Retention days apply only when an external archive can receive the aged rows.
async function laRetentionConfig(host) {
  const current = freshRender(host);
  let ov, pending = [], archiveEnabled;
  try {
    const r = await apiFetch("GET", "/admin/retention-config", undefined, _LA_PLANE);
    ov = r.body && r.body.overrides_days;
    pending = (r.body && r.body.pending_local_forever) || [];
    archiveEnabled = r.body && r.body.archive_enabled;
    if (!r.ok || typeof archiveEnabled !== "boolean" || !ov || typeof ov !== "object" || Array.isArray(ov) ||
        Object.values(ov).some(v => !Number.isSafeInteger(v) || v < 0 || v > 106751)) {
      throw new Error((r.body && r.body.error) || "Retention settings are unavailable");
    }
  } catch (e) {
    if (current()) uiState(host, "error", String(e), {label:bl({en:"Retry",ja:"再試行"}),onClick:()=>laRetentionConfig(host)});
    return;
  }
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Retention (per stream)", ja: "保持（ストリーム別）" }) }));
  if (!archiveEnabled) {
    host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No external archive is configured. Local hot events are not deleted when a retention period passes. Retention days cannot be set in this mode; monitor and back up the local store.", ja: "外部アーカイブは設定されていません。この構成では保持期間が過ぎてもローカルのログを削除しません。保持日数は設定できません。ローカルストアの容量を監視し、バックアップしてください。" }) }));
    if (Object.keys(ov).length) {
      host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Previously saved retention overrides are inactive now. Clear them before configuring an external archive if they should not take effect later.", ja: "以前保存した保持日数の設定は現在無効です。後で外部アーカイブを設定する際に適用させない場合は、ここで取り消してください。" }) }));
      const saved = Object.keys(ov).sort();
      const streamF = uiField({ name: "s", label: bl({ en: "Saved stream", ja: "保存済みストリーム" }), type: "select", value: saved[0], options: saved.map(s => ({ value: s, label: s })) });
      const clear = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Clear saved override", ja: "保存済み設定を取り消す" }) });
      host.appendChild(el("div", { style: "display:flex;gap:10px;align-items:flex-end" }, [streamF.el, clear]));
      clear.addEventListener("click", async () => {
        if (!current() || clear.disabled) return;
        clear.disabled = true;
        try {
          const r = await apiFetch("POST", "/admin/retention-config", {stream:streamF.get(),clear:true}, _LA_PLANE);
          if (!r.ok) throw new Error((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status));
          if (current()) uiToast(bl({ en: "Saved override cleared.", ja: "保存済み設定を取り消しました。" }), "ok");
        } catch (e) {
          if (current()) uiToast(String(e), "err");
        } finally {
          if (current()) await laRetentionConfig(host);
        }
      });
    }
    return;
  }
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Override how long each stream is kept in hot storage (days) — no redeploy. 0 = keep forever; unset = the built-in default (audit/approvals/grants 365d, others 30d).", ja: "各ストリームの短期保持日数を上書き（再デプロイ不要）。0=無期限、未設定=組込既定（audit/承認/grant は365日、他は30日）。" }) }));
  if (pending.length) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Keep-forever save unconfirmed for: " + pending.join(", ") + ". Protection is local to this process; retry saving. Saved settings are shown below.", ja: "無期限保持の保存未確認: " + pending.join(", ") + "。保護はこのプロセス内のみです。保存を再試行してください。下記は保存済み設定です。" }) }));
  const keys = Object.keys(ov).sort();
  if (keys.length) host.appendChild(el("div", { style: "display:flex;gap:4px;flex-wrap:wrap;margin:4px 0" }, keys.map((s) => el("span", { class: "ui-badge ui-badge-off", style: "font-size:11px", text: s + " = " + (ov[s] === 0 ? bl({ en: "forever", ja: "無期限" }) : ov[s] + "d") }))));
  const streamF = uiField({ name: "s", label: bl({ en: "Stream", ja: "ストリーム" }), type: "select", value: "access", options: _LA_STREAMS.map((s) => ({ value: s.id, label: bl(s.label) })) });
  const daysF = uiField({ name: "d", label: bl({ en: "Days (0 = forever)", ja: "日数 (0=無期限)" }), type: "number", value: "" });
  streamF.el.style.marginBottom = "0"; daysF.el.style.marginBottom = "0";
  const save = el("button", { class: "ui-btn ui-btn-primary ui-btn-sm", text: bl({ en: "Save", ja: "保存" }) });
  const clr = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reset to default", ja: "既定に戻す" }) });
  host.appendChild(el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin-top:4px" }, [streamF.el, daysF.el, save, clr]));
  const mutate = async (payload, message) => {
    if (!current() || save.disabled || clr.disabled) return;
    save.disabled = clr.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/retention-config", payload, _LA_PLANE);
      if (!r.ok) throw new Error((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status));
      if (current()) uiToast(message, "ok");
    } catch (e) {
      if (current()) uiToast(String(e), "err");
    } finally {
      if (current()) await laRetentionConfig(host);
    }
  };
  save.addEventListener("click", async () => {
    const raw = String(daysF.get()).trim();
    const days = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(days) || days > 106751) {
      uiToast(bl({ en: "Enter whole days from 0 to 106751 (0 = forever).", ja: "0〜106751の整数で日数を入力（0=無期限）。" }), "err"); return;
    }
    await mutate({stream:streamF.get(),days}, bl({en:"Retention saved.",ja:"保持を保存しました。"}));
  });
  clr.addEventListener("click", async () => {
    await mutate({stream:streamF.get(),clear:true}, bl({en:"Reset to default.",ja:"既定に戻しました。"}));
  });
}

// Audit integrity: verify the tamper-evident hash chain of archived audit segments.
function laAuditChain(host) {
  host.innerHTML = "";
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Audit integrity", ja: "監査の完全性" }) }));
  host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "Verify links, sequence and gzip integrity for listed audit segments. This does not prove completeness or detect removal of the final segments.", ja: "取得できた監査セグメントの連結・連番・gzip整合性を検証します。全記録の存在や末尾の削除までは証明しません。" }) }));
  const out = el("span", { class: "ui-view-desc" });
  const btn = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Verify chain", ja: "チェーン検証" }) });
  host.appendChild(el("div", { class: "ui-toolbar", style: "align-items:center" }, [btn, el("span", { class: "ui-spacer" }), out]));
  btn.addEventListener("click", async () => {
    btn.disabled = true; out.textContent = bl({ en: "Verifying…", ja: "検証中…" });
    let r; try { r = await apiFetch("GET", "/admin/audit-chain/verify", undefined, _LA_PLANE); } catch (e) { btn.disabled = false; out.textContent = ""; uiToast(String(e), "err"); return; }
    btn.disabled = false;
    if (!r.ok) { out.textContent = ""; uiToast((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status), "err"); return; }
    const b = r.body;
    if (!b || !Number.isSafeInteger(b.segments) || b.segments < 0 || typeof b.ok !== "boolean" ||
        b.scope !== "listed_segments_only" || !["empty", "broken", "links_verified"].includes(b.status) ||
        (b.ok !== (b.status === "links_verified")) || (b.status === "empty" ? b.segments !== 0 : b.segments === 0)) {
      out.textContent = ""; uiToast(bl({en:"Verification result is unavailable.",ja:"検証結果を確認できません。"}), "err"); return;
    }
    out.innerHTML = "";
    const label = b.status === "empty" ? bl({en:"No segments to verify",ja:"検証対象なし"}) :
      b.ok ? bl({en:"Listed links verified",ja:"取得した連結を確認"}) : bl({en:"Verification failed",ja:"検証失敗"});
    out.appendChild(uiBadge(label, b.status === "empty" ? "off" : b.ok ? "ok" : "danger"));
    out.appendChild(el("span", {style:"margin-left:8px",text:b.segments + bl({en:" segment(s)",ja:" セグメント"}) +
      (b.status === "broken" ? " — " + (b.detail || b.broken_at || "") : "")}));
  });
}

// Legal hold: freeze retention for THIS tenant (litigation / e-discovery). While held, no log is deleted/tiered.
async function laLegalHold(host) {
  const current = freshRender(host);
  let held, pending, archiveEnabled;
  try {
    const r = await apiFetch("GET", "/admin/legal-hold", undefined, _LA_PLANE);
    if (!r.ok || !r.body || typeof r.body.tenant_held !== "boolean" || typeof r.body.archive_enabled !== "boolean") throw new Error((r.body && r.body.error) || "Legal hold status is unavailable");
    pending = r.body.pending_local_hold === true;
    held = r.body.tenant_held && !pending;
    archiveEnabled = r.body.archive_enabled;
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laLegalHold(host) });
    return;
  }
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("h3", { class: "ui-field-label", text: bl({ en: "Legal hold", ja: "リーガルホールド" }) }));
  host.appendChild(el("p", { class: "ui-view-desc", text: pending ? bl({ en: "Hold save unconfirmed. Logs are protected only in this process; restart or another node may lose this protection. Retry saving.", ja: "ホールドの保存は未確認です。このプロセス内のみログを保護します。再起動や別ノードでは保護されない場合があります。保存を再試行してください。" }) : bl({ en: "While ON, ALL logs for this tenant are preserved (retention frozen) for litigation / e-discovery, until released. Survives a restart.", ja: "オンの間、このテナントの全ログを保持（保持凍結）── 訴訟・e-discovery 用、解除まで削除されません。再起動しても維持。" }) }));
  if (!archiveEnabled) host.appendChild(el("p", { class: "ui-view-desc", text: bl({ en: "No external archive is configured. Local logs remain stored regardless of legal-hold state.", ja: "外部アーカイブは未設定です。リーガルホールドの状態にかかわらず、ローカルのログは保持されます。" }) }));
  const btn = el("button", { class: "ui-btn ui-btn-sm " + (held ? "ui-btn-danger" : "") });
  btn.textContent = pending ? bl({ en: "Retry hold save", ja: "ホールド保存を再試行" }) : held ? bl({ en: "Release hold", ja: "ホールド解除" }) : bl({ en: "Place legal hold", ja: "リーガルホールドを設定" });
  host.appendChild(el("div", { class: "ui-toolbar", style: "align-items:center" }, [el("span", { style: "font-weight:600" }, [bl({ en: "Status: ", ja: "状態: " }), uiBadge(pending ? bl({ en: "Save unconfirmed", ja: "保存未確認" }) : held ? bl({ en: "Held", ja: "保持中" }) : bl({ en: "Off", ja: "オフ" }), pending ? "warn" : held ? "danger" : "off")]), el("span", { class: "ui-spacer" }), btn]));
  btn.addEventListener("click", async () => {
    const ok = await uiConfirm({ title: held ? bl({ en: "Release the legal hold?", ja: "リーガルホールドを解除?" }) : bl({ en: "Place a legal hold?", ja: "リーガルホールドを設定?" }), body: held ? (archiveEnabled ? bl({ en: "Retention resumes — aged logs expire / tier to cold again per policy.", ja: "保持が再開し、古いログはポリシーに従い失効/cold 階層化されます。" }) : bl({ en: "The hold will be released. Local logs remain stored because no external archive is configured.", ja: "ホールドを解除します。外部アーカイブが未設定のため、ローカルのログは引き続き保持されます。" })) : bl({ en: "ALL logs for this tenant will be preserved (no deletion, no tiering) until released.", ja: "このテナントの全ログが解除まで保持（削除も階層化もしない）されます。" }), confirmLabel: held ? bl({ en: "Release", ja: "解除" }) : bl({ en: "Place hold", ja: "設定" }), danger: !held });
    if (!ok || !current() || btn.disabled) return;
    btn.disabled = true;
    try {
      const r = await apiFetch("POST", "/admin/legal-hold", { active: !held }, _LA_PLANE);
      if (!r.ok) throw new Error((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status));
      if (current()) uiToast(held ? bl({ en: "Legal hold released.", ja: "リーガルホールドを解除しました。" }) : bl({ en: "Legal hold placed.", ja: "リーガルホールドを設定しました。" }), "ok");
    } catch (e) {
      if (current()) uiToast(String(e), "err");
    } finally {
      if (current()) await laLegalHold(host);
    }
  });
}

function laCanReadDeploymentAudit() {
  return _laStream === "audit" && typeof answeringForTheDeployment === "function" && answeringForTheDeployment();
}

function laLogs(section) {
  section.innerHTML = "";
  if (!laCanReadDeploymentAudit()) _laAuditScope = "tenant";
  const sel = uiField({ name: "stream", label: bl({ en: "Stream", ja: "ストリーム" }), type: "select", value: _laStream, options: _LA_STREAMS.map((s) => ({ value: s.id, label: bl(s.label) })) });
  sel.el.style.marginBottom = "0";
  sel.el.querySelector("select").addEventListener("change", () => { _laStream = sel.get(); _laFilters = {}; _laAuditScope = "tenant"; laLogs(section); });
  const scopes = [];
  if (laCanReadDeploymentAudit()) {
    const scope = uiField({ name: "audit_scope", label: bl({ en: "Audit scope", ja: "監査の範囲" }), type: "select", value: _laAuditScope,
      options: [{ value: "tenant", label: bl({ en: "Current organization", ja: "現在の組織" }) },
                { value: "deployment", label: bl({ en: "Agent distribution catalog records", ja: "エージェント配布カタログの記録" }) }] });
    scope.el.style.marginBottom = "0";
    scope.el.querySelector("select").addEventListener("change", () => {
      _laAuditScope = scope.get(); _laFilters = {};
      laFilterBar(filterHost, host, summaryHost); laLoadStream(host, filterHost, summaryHost);
    });
    scopes.push(scope.el);
  }
  section.appendChild(el("div", { class: "ui-toolbar" }, [
    sel.el, ...scopes,
    el("span", { class: "ui-spacer" }),
    el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Reload", ja: "再読込" }), onClick: () => laLoadStream(host, filterHost, summaryHost) }),
  ]));
  const filterHost = el("div", {});
  const summaryHost = el("div", {});
  const host = el("div", {});
  section.appendChild(filterHost);
  section.appendChild(summaryHost);
  section.appendChild(host);
  laFilterBar(filterHost, host, summaryHost);
  laLoadStream(host, filterHost, summaryHost);
}

// Faceted filter bar. All fields map to existing backend query params (adminLogFilters + q/from/to).
function laFilterBar(filterHost, host, summaryHost) {
  filterHost.innerHTML = "";
  const isDecisionStream = _laStream === "access" || _laStream === "tool_call_events";
  const fields = [];
  const q = uiField({ name: "q", label: bl({ en: "Search", ja: "検索" }), type: "text", value: _laFilters.q || "" }); fields.push(["q", q]);
  if (isDecisionStream) {
    const dec = uiField({ name: "decision", label: bl({ en: "Decision", ja: "判断" }), type: "select", value: _laFilters.decision || "", options: [{ value: "", label: bl({ en: "Any", ja: "すべて" }) }, { value: "allow", label: bl({ en: "Allow", ja: "許可" }) }, { value: "deny", label: bl({ en: "Deny", ja: "拒否" }) }] });
    fields.push(["decision", dec]);
  }
  const user = uiField({ name: "user_id", label: bl({ en: "User", ja: "ユーザー" }), type: "text", value: _laFilters.user_id || "" }); fields.push(["user_id", user]);
  // Filter by DESTINATION (host), not application_id: for egress flows application_id is the synthetic
  // "app_swg_egress" placeholder, so an app-name filter never matched. The host is what operators filter by.
  if (isDecisionStream) { const dst = uiField({ name: "destination", label: bl({ en: "Destination", ja: "宛先" }), type: "text", value: _laFilters.destination || "" }); fields.push(["destination", dst]); }
  const dev = uiField({ name: "device_id", label: bl({ en: "Device", ja: "デバイス" }), type: "text", value: _laFilters.device_id || "" }); fields.push(["device_id", dev]);
  const region = uiField({ name: "edge_region_id", label: bl({ en: "Region", ja: "リージョン" }), type: "text", value: _laFilters.edge_region_id || "" }); fields.push(["edge_region_id", region]);
  const from = uiField({ name: "from", label: bl({ en: "From", ja: "開始" }), type: "date", value: _laFilters._from || "" }); fields.push(["from", from]);
  const to = uiField({ name: "to", label: bl({ en: "To", ja: "終了" }), type: "date", value: _laFilters._to || "" }); fields.push(["to", to]);

  const apply = () => {
    const f = {};
    // Date fields are day-granular. Interpret the picked day in the operator's LOCAL time and span the WHOLE day:
    // from = local start-of-day, to = local END-of-day. Previously "to" became that day's 00:00Z, so selecting a
    // "to" date excluded the entire day (occurred_at <= midnight) and date filtering returned nothing.
    fields.forEach(([k, fld]) => { const v = String(fld.get() || "").trim(); if (!v) return; if (k === "from") { f._from = v; f.from = new Date(v + "T00:00:00").toISOString(); } else if (k === "to") { f._to = v; f.to = new Date(v + "T23:59:59.999").toISOString(); } else f[k] = v; });
    _laFilters = f;
    laLoadStream(host, filterHost, summaryHost);
  };
  fields.forEach(([, fld]) => { const inp = fld.el.querySelector("input,select"); if (inp) inp.addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); }); });
  const applyBtn = el("button", { class: "ui-btn ui-btn-primary ui-btn-sm", text: bl({ en: "Apply", ja: "適用" }), onClick: apply });
  const clearBtn = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Clear", ja: "クリア" }), onClick: () => { _laFilters = {}; laFilterBar(filterHost, host, summaryHost); laLoadStream(host, filterHost, summaryHost); } });
  const bar = el("div", { style: "display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin:8px 0 4px" }, fields.map(([, f]) => { f.el.style.marginBottom = "0"; return f.el; }).concat([applyBtn, clearBtn]));
  filterHost.appendChild(bar);
}

const _LA_PAGE = 100; // page size (backend max 200). Older data is reached by paging via next_cursor, not by one big pull.
let _laRows = [];     // rows accumulated across pages for the active query
let _laCursor = "";   // next_cursor from the last page ("" = no more / not loaded)
let _laTotal = 0;     // total_matches for the active query (across the whole hot store, not just this page)
// A search the server could not run because the log store is down reads as
// that, not as a status code. Other failures keep the code for support.
function laHttpError(r) {
  if (r.status === 502 || r.status === 503) {
    return new Error(bl({ en: "Cannot reach the log store. Retry in a moment.", ja: "ログの保存先に接続できません。しばらくしてから再試行してください。" }));
  }
  return new Error("HTTP " + r.status);
}

function laQueryString(cursor) {
  const p = new URLSearchParams();
  Object.keys(_laFilters).forEach((k) => { if (k.charAt(0) === "_") return; const v = _laFilters[k]; if (v) p.set(k, v); });
  // Never reuse a deployment scope after leaving the operator's audit view.
  p.delete("audit_scope");
  if (laCanReadDeploymentAudit() && _laAuditScope === "deployment") p.set("audit_scope", "deployment");
  p.set("limit", String(_LA_PAGE));
  if (cursor) p.set("cursor", cursor); // page forward to OLDER rows (server orders newest-first)
  return p.toString();
}

// Client-side summary over the loaded window (no extra endpoint): decision mix + allow rate.
function laSummary(summaryHost, rows, stream) {
  summaryHost.innerHTML = "";
  if (stream !== "access" || !rows.length) return;
  const counts = {}; let allow = 0, total = 0;
  rows.forEach((r) => { const d = String(r.decision || "").toLowerCase(); if (!d) return; counts[d] = (counts[d] || 0) + 1; total++; if (d === "allow") allow++; });
  if (!total) return;
  const rate = Math.round((allow / total) * 100);
  const chips = Object.keys(counts).sort().map((d) => el("span", { style: "display:inline-flex;align-items:center;gap:5px" }, [laDecisionBadge(d), el("span", { class: "ui-view-desc", text: String(counts[d]) })]));
  summaryHost.appendChild(el("div", { class: "subject-add-panel", style: "display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin:6px 0" }, [
    el("strong", { text: bl({ en: "Over the latest ", ja: "直近 " }) + total + bl({ en: " decisions", ja: " 件" }) }),
    el("span", { style: "display:inline-flex;gap:12px" }, chips),
    el("span", { class: "ui-spacer" }),
    el("span", { text: bl({ en: "Allow rate ", ja: "許可率 " }) }), el("strong", { text: rate + "%" }),
  ]));
}

// Load the active query. append=false starts a fresh query (page 1, resets accumulation); append=true pulls the
// NEXT page (older rows) via next_cursor and appends. The filters (q/from/to/user/decision) are applied server-side
// across the whole hot store — paging is how older matches are reached, not a client-side slice of one page.
async function laLoadStream(host, filterHost, summaryHost, append) {
  // The guard is taken for EVERY call, not only the fresh ones: "Load older" appends to the same host, and an
  // append that lands after a newer query started would concatenate two different result sets.
  const fresh = freshRender(host), stream = _laStream, scope = _laAuditScope;
  const selection = () => typeof operateTenant === "string" ? operateTenant : "";
  const selected = selection(), operatorAudit = laCanReadDeploymentAudit();
  const current = () => fresh() && host.isConnected !== false && stream === _laStream && scope === _laAuditScope &&
    selected === selection() && operatorAudit === laCanReadDeploymentAudit();
  const deploymentAudit = operatorAudit && scope === "deployment";
  if (!append) { _laRows = []; _laCursor = ""; _laTotal = 0; if (summaryHost) summaryHost.innerHTML = ""; uiState(host, "loading"); }
  let coverage;
  try {
    const qs = laQueryString(append ? _laCursor : "");
    const r = await apiFetch("GET", "/admin/logs/" + encodeURIComponent(_laStream) + (qs ? "?" + qs : ""), undefined, laPlaneFor(_laStream));
    if (!r.ok) throw laHttpError(r);
    if (!current()) return;
    const body = r.body;
    if (!body || !Array.isArray(body.rows) || body.rows.some(row => !row || typeof row !== "object" || Array.isArray(row)) ||
        !Number.isSafeInteger(body.total_matches) || body.total_matches < 0 ||
        (body.next_cursor != null && typeof body.next_cursor !== "string")) {
      throw new Error("Invalid log search response");
    }
    if (deploymentAudit && (r.status !== 200 || body.filters?.tenant_id !== "deployment" ||
        body.rows.some(row => row.tenant_id !== "deployment"))) {
      throw new Error(bl({ en: "Could not verify deployment audit records. Retry the search.", ja: "配備全体の監査情報を確認できません。検索を再試行してください。" }));
    }
    coverage = body.region_coverage;
    const rows = body.rows;
    _laRows = append ? _laRows.concat(rows) : rows;
    _laCursor = body.next_cursor || "";
    _laTotal = body.total_matches;
  } catch (e) { if (!current()) return; uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laLoadStream(host, filterHost, summaryHost, append) }); return; }
  // For the audit stream, resolve admin principal ids → email/name once so the Admin column shows WHO acted.
  if (_laStream === "audit" && !append) {
    const directory = {};
    try {
      const ar = await apiFetch("GET", "/admin/admins", undefined, _LA_PLANE);
      const admins = (ar && ar.ok && ar.body && (ar.body.admins || ar.body.principals || ar.body.items)) || [];
      admins.forEach((a) => { const id = a && (a.id || a.principal_id); if (id) directory[id] = { email: (a.email || "").trim(), name: ((a.display_name || a.name) || "").trim() }; });
    } catch (e) { /* directory optional — metadata email still shows */ }
    if (!current()) return;
    _laAdminDir = directory;
  }
  if (!current()) return;
  // The names belong to one search of one organization: a new search forgets them, and they are read when a
  // rule id first appears, which may be on a later page.
  if (!append) { _laRuleNames = Object.create(null); _laRuleNamesRead = false; }
  if (!_laRuleNamesRead && !deploymentAudit && _laRows.some((row) => laVal(row, "policy_id"))) {
    const names = await laLoadRuleNames();
    if (!current()) return;
    _laRuleNames = names; _laRuleNamesRead = true;
  }
  if (summaryHost) {
    laSummary(summaryHost, _laRows, _laStream);
    if (_laFilters.edge_region_id) summaryHost.appendChild(el("p", { class: "ui-view-desc", text: laRegionCoverageText(coverage) }));
  }
  if (!_laRows.length) { if (!current()) return; uiState(host, "empty", bl({ en: "No matching entries.", ja: "該当エントリはありません。" })); return; }
  const cols = laColsFor(_laStream);
  const trs = _laRows.map((row) => {
    const tds = cols.map((col) => { const v = col.c(row); return el("td", typeof v === "string" ? { text: v } : {}, typeof v === "string" ? null : v); });
    tds.push(el("td", { class: "ui-row-actions" }, el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Details", ja: "詳細" }), onClick: () => laDetail(row) })));
    return el("tr", { style: "cursor:pointer" }, tds);
  });
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("table", { class: "ui-table" }, [
    el("thead", {}, el("tr", {}, cols.map((col) => el("th", { text: bl(col.h) })).concat([el("th", { text: "" })]))),
    el("tbody", {}, trs),
  ]));
  // Footer: how many of the total matched are loaded, + a way to reach OLDER rows. Without this the view showed
  // only the most-recent page and search looked like it "only saw the current screen".
  const countTxt = _laTotal
    ? bl({ en: "Showing ", ja: "表示 " }) + _laRows.length + bl({ en: " of ", ja: " / " }) + _laTotal + bl({ en: " matches", ja: " 件（一致）" })
    : bl({ en: "Showing ", ja: "表示 " }) + _laRows.length;
  const footer = el("div", { style: "display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:8px 0 2px" }, [el("span", { class: "ui-view-desc", text: countTxt })]);
  if (_laCursor) footer.appendChild(el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Load older", ja: "さらに古いものを読み込む" }), onClick: () => laLoadStream(host, filterHost, summaryHost, true) }));
  else footer.appendChild(el("span", { class: "ui-view-desc", text: deploymentAudit
    ? bl({ en: "— end of matches in this server's hot audit log", ja: "— このサーバーで検索できる監査記録の末尾" })
    : bl({ en: "— end of matches", ja: "— 一致の末尾" }) }));
  host.appendChild(footer);
}

// Structured detail drawer: grouped, labelled fields; raw JSON only behind "View raw".
const _LA_GROUPS = [
  { title: { en: "Identity", ja: "ユーザー" }, keys: ["user_id", "subject_user_id", "actor_user_id", "actor_type", "actor_nhi_id"] },
  { title: { en: "Authentication & authorization", ja: "認証・認可" }, keys: ["session_id", "auth_time", "authentication_event_id", "delegated_access_grant_id", "human_approval_event_id", "agent_task_session_id", "reauthentication_reason", "authentication_max_age_seconds"] },
  { title: { en: "Device", ja: "デバイス" }, keys: ["device_id", "source_ip", "source_port", "posture", "trust_state"] },
  { title: { en: "Destination", ja: "宛先" }, keys: ["application_id", "destination", "request_method", "request_path", "destination_ip", "destination_port", "fqdn", "sni", "protocol", "service_family"] },
  { title: { en: "Decision & policy", ja: "判断・ポリシー" }, keys: ["decision", "reason", "reason_codes", "policy_id", "matched_conditions", "cache_status", "bypass", "action", "result", "event_type", "target_type", "target_id"] },
  { title: { en: "Risk", ja: "リスク" }, keys: ["risk_state_id", "risk_state_severity", "risk_recommended_action"] },
  { title: { en: "Inspection", ja: "検査" }, keys: ["inspection_profile_id", "inspection_mode", "inspection_route_category", "data_classification"] },
  { title: { en: "Agent / tool", ja: "エージェント・ツール" }, keys: ["tool_id", "tool_action_type", "context_boundary_id", "mcp_server_id", "runtime_environment_id"] },
];
// What each field of a decision is called on the screen. The keys are the record's own; a key with no label
// here falls back to the key itself, so a field added later is still shown (2026-11-07, three-region acceptance
// rerun: every field name in the drawer read as the record's key, "user id", "actor type", "policy id").
const _LA_FIELD = {
  // The record's own bookkeeping, which the drawer lists under "Other" (acceptance C, 2026-11-07: these were the
  // keys themselves).
  id: { en: "Record", ja: "記録" },
  tenant_id: { en: "Organization", ja: "組織" },
  config_generation_id: { en: "Configuration version", ja: "設定の版" },
  access_decision_id: { en: "Access decision", ja: "アクセスの判断" },
  edge_region_id: { en: "Region", ja: "リージョン" },
  edge_cluster_id: { en: "Edge", ja: "Edge" },
  connector_id: { en: "Connector", ja: "コネクタ" },
  timestamp: { en: "Time", ja: "時刻" },
  user_id: { en: "User", ja: "ユーザー" },
  subject_user_id: { en: "Subject user", ja: "対象のユーザー" },
  actor_user_id: { en: "Acted by", ja: "操作した人" },
  actor_type: { en: "Actor type", ja: "操作した者の種類" },
  actor_nhi_id: { en: "Acting non-human identity", ja: "操作した非人間ID" },
  session_id: { en: "Session", ja: "セッション" },
  auth_time: { en: "Signed in at", ja: "本人確認の時刻" },
  authentication_event_id: { en: "Sign-in record", ja: "本人確認の記録" },
  delegated_access_grant_id: { en: "Delegated access", ja: "委任アクセス" },
  human_approval_event_id: { en: "Approval record", ja: "承認の記録" },
  agent_task_session_id: { en: "Agent task", ja: "エージェントのタスク" },
  reauthentication_reason: { en: "Why sign-in was asked again", ja: "本人確認をやり直した理由" },
  authentication_max_age_seconds: { en: "Sign-in valid for (seconds)", ja: "本人確認の有効時間(秒)" },
  device_id: { en: "Device", ja: "端末" },
  source_ip: { en: "Source IP", ja: "送信元IP" },
  source_port: { en: "Source port", ja: "送信元ポート" },
  posture: { en: "Posture", ja: "端末の状態" },
  trust_state: { en: "Trust", ja: "信頼の状態" },
  application_id: { en: "Application", ja: "アプリ" },
  destination: { en: "Destination", ja: "宛先" },
  request_method: { en: "Method", ja: "メソッド" },
  request_path: { en: "Path", ja: "パス" },
  destination_ip: { en: "Destination IP", ja: "宛先IP" },
  destination_port: { en: "Destination port", ja: "宛先ポート" },
  fqdn: { en: "Host name", ja: "宛先の名前" },
  sni: { en: "Name in the TLS handshake (SNI)", ja: "TLSで名乗った名前(SNI)" },
  protocol: { en: "Protocol", ja: "プロトコル" },
  service_family: { en: "Kind of service", ja: "サービスの種類" },
  decision: { en: "Decision", ja: "判断" },
  reason: { en: "Reason", ja: "理由" },
  reason_codes: { en: "Reasons", ja: "理由の内訳" },
  policy_id: { en: "Policy", ja: "ポリシー" },
  policy_bundle_id: { en: "Policy set", ja: "ポリシーセット" },
  policy_bundle_version: { en: "Policy set version", ja: "ポリシーセットの版" },
  matched_conditions: { en: "Conditions matched", ja: "一致した条件" },
  cache_status: { en: "Cache", ja: "キャッシュ" },
  bypass: { en: "Bypass", ja: "バイパス" },
  action: { en: "Action", ja: "操作" },
  result: { en: "Result", ja: "結果" },
  event_type: { en: "Event", ja: "出来事" },
  target_type: { en: "Target type", ja: "対象の種類" },
  target_id: { en: "Target", ja: "対象" },
  risk_state_id: { en: "Risk state", ja: "リスクの状態" },
  risk_state_severity: { en: "Risk severity", ja: "リスクの深刻度" },
  risk_recommended_action: { en: "Recommended action", ja: "推奨される対処" },
  inspection_profile_id: { en: "Inspection profile", ja: "検査の設定" },
  inspection_mode: { en: "Inspection mode", ja: "検査のモード" },
  inspection_route_category: { en: "Inspection route", ja: "検査の経路" },
  data_classification: { en: "Data classification", ja: "データの分類" },
  tool_id: { en: "Tool", ja: "ツール" },
  tool_action_type: { en: "Tool action", ja: "ツールの操作" },
  context_boundary_id: { en: "Context boundary", ja: "コンテキストの境界" },
  mcp_server_id: { en: "MCP server", ja: "MCPサーバー" },
  runtime_environment_id: { en: "Runtime environment", ja: "実行環境" },
};
// Policy ids the product writes itself rather than an operator authoring them. Shown by name, with the id kept as
// the tooltip; an operator's own rule ids are shown as they are. A connector-access row carries this one only
// when no single rule decided — the flow was observed, or nothing matched; a row a rule decided carries the
// rule's own id and is shown by the rule's name.
const _LA_BUILTIN_POLICY = {
  east_west_policy: { en: "Connector-access rules", ja: "コネクタ経由アクセスのルール" },
};
// A log row names the rule that decided by the id the Edge enforces it under, which is not what the administrator
// called it: an east-west rule keeps its own id, an egress rule becomes "rule-egress-<rule id><suffix>". The rules
// of the organization on screen are read for each search and the row shows the rule's name, keeping the id as
// the tooltip. A rule without a name, a rule since deleted, or a list that could not be read leaves the id as it
// is — and so does an id that two rules could both have produced: a rule id may itself end in what looks like a
// suffix, and a log must not name the wrong rule.
let _laRuleNames = Object.create(null);
let _laRuleNamesRead = false;
// What the compiler appends to an egress rule's id: which destination, then which source, then which transport.
const _LA_EGRESS_SUFFIX = /^-(?:any|nomatch|\d+-(?:fqdn|sni))(?:-s\d+)?(?:-[a-z0-9]+)?$/;
function laRuleLabel(pid) {
  const id = String(pid == null ? "" : pid);
  if (_LA_BUILTIN_POLICY[id]) return bl(_LA_BUILTIN_POLICY[id]);
  if (_laRuleNames[id]) return laRuleNameForReader(_laRuleNames[id]);
  const prefix = "rule-egress-";
  if (!id.startsWith(prefix)) return id;
  const rest = id.slice(prefix.length);
  const from = Object.keys(_laRuleNames).filter((ruleID) => rest.startsWith(ruleID) && _LA_EGRESS_SUFFIX.test(rest.slice(ruleID.length)));
  return from.length === 1 ? laRuleNameForReader(_laRuleNames[from[0]]) : id;
}
// The rule a new organization starts with has a name the server wrote in English. The rule list shows it in
// the reader's language (ruleDisplayName, rules.js); the log showed the same rule under its English name.
function laRuleNameForReader(name) {
  return typeof ruleDisplayName === "function" ? ruleDisplayName(name) : name;
}
async function laLoadRuleNames() {
  const names = Object.create(null);
  try {
    const r = await apiFetch("GET", "/admin/rules");
    if (r.ok && Array.isArray(r.body)) {
      for (const rule of r.body) {
        // A rule without a name is kept too, under its own id: it can be the one a compiled id came from.
        if (rule && typeof rule.id === "string" && rule.id) names[rule.id] = (typeof rule.name === "string" && rule.name.trim()) || rule.id;
      }
    }
  } catch (_) { /* the recorded id stays on the row */ }
  return names;
}
function laFieldLabel(k) { return _LA_FIELD[k] ? bl(_LA_FIELD[k]) : String(k).replace(/_/g, " "); }
// The server writes a decision's reason as an English sentence, for logs and exports. On the screen the
// row's reason codes say the same thing in the reader's language; the server's sentence stays as the tooltip.
// Any code without a phrase in this language keeps the server's sentence, rather than mixing the two.
function laReasonSentence(row, raw) {
  const codes = (Array.isArray(row && row.reason_codes) ? row.reason_codes : []).filter((c) => c !== "policy_matched");
  const list = codes.length ? codes : ((row && Array.isArray(row.reason_codes) && row.reason_codes.includes("policy_matched")) ? ["policy_matched"] : []);
  if (!list.length || list.some((c) => !_LA_REASON[c])) return raw;
  return bl({ en: raw, ja: list.map((c) => _LA_REASON[c].ja).join("・") });
}
// What kind of actor made the request, in the reader's words (acceptance C: "human" was shown as the value).
const _LA_ACTOR_TYPE = {
  human: { en: "Person", ja: "人" },
  nhi: { en: "Non-human identity", ja: "非人間ID" },
  agent: { en: "AI agent", ja: "AIエージェント" },
  service: { en: "Service", ja: "サービス" },
};
const _LA_TIME_FIELDS = new Set(["timestamp", "auth_time", "created_at", "updated_at", "expires_at"]);
function laFieldRow(k, v, row) {
  let node;
  if (k === "actor_type" && typeof v === "string" && _LA_ACTOR_TYPE[v]) node = el("span", { text: bl(_LA_ACTOR_TYPE[v]), title: v });
  else if (_LA_TIME_FIELDS.has(k) && typeof v === "string" && Number.isFinite(Date.parse(v)) && typeof window.dsseFormatTime === "function") node = el("span", { text: window.dsseFormatTime(v), title: v });
  else if (k === "decision") node = laDecisionBadge(v);
  else if (k === "reason" && typeof v === "string") node = el("span", { text: laReasonSentence(row, v), title: v });
  else if (k === "reason_codes" && Array.isArray(v)) node = el("span", { style: "display:flex;gap:4px;flex-wrap:wrap" }, v.map(laReasonChip));
  else if (k === "source_ip") node = el("span", { text: laSrcIp({ source_ip: v }) });
  else if (k === "policy_id" && laRuleLabel(v) !== String(v)) node = el("span", { text: laRuleLabel(v), title: String(v) });
  else node = el("span", { text: Array.isArray(v) ? v.join(", ") : String(v) });
  return el("div", { style: "display:flex;gap:10px;padding:3px 0;border-bottom:1px solid var(--ui-border,#eee)" }, [
    el("span", { class: "ui-view-desc", style: "min-width:180px;flex:none", text: laFieldLabel(k), title: k }), node,
  ]);
}
// One-line summary of a related record (grant / approval / inspection / decision-trace) linked to a decision.
function laRelatedSummary(s, r) {
  if (s === "delegated_access_grants") return [laVal(r, "grantee_id", "actor_nhi_id", "user_id"), laVal(r, "scope", "application_id", "tool_id"), laVal(r, "event_type", "action", "status")].filter(Boolean).join(" · ") || "—";
  if (s === "human_approval_events") return [laVal(r, "requester_user_id", "user_id", "subject_user_id"), "→", laVal(r, "approver_user_id", "approver_id"), laVal(r, "outcome", "result")].filter(Boolean).join(" ") || "—";
  if (s === "inspection_events") return [laPretty(laVal(r, "finding_type", "event_type")), laVal(r, "inspection_mode"), laVal(r, "severity")].filter(Boolean).join(" · ") || "—";
  // ★ A RELATED RECORD READ "actor_type=human" (2026-11-08, acceptance C): the field's wire name and its stored
  // value, beside a drawer that names the same field and value in the reader's words. The summary uses them too.
  // A field with no value is not shown: "Acting non-human identity: " with nothing after it says nothing.
  return Object.keys(r).filter((k) => laRelatedValue(k, r[k]) !== "").slice(0, 3).map((k) => laFieldLabel(k) + ": " + laRelatedValue(k, r[k])).join(" · ") || "—";
}
function laRelatedValue(k, v) {
  if (k === "actor_type" && typeof v === "string" && _LA_ACTOR_TYPE[v]) return bl(_LA_ACTOR_TYPE[v]);
  if (_LA_TIME_FIELDS.has(k) && typeof v === "string" && Number.isFinite(Date.parse(v)) && typeof window !== "undefined" && typeof window.dsseFormatTime === "function") return window.dsseFormatTime(v);
  return Array.isArray(v) ? v.join(", ") : String(v == null ? "" : v);
}
// Fetch the records LINKED to an access decision (its grant, approval, inspection, decision trace) and show
// them — so a grant/approval is visible right from the access-log entry it authorized.
async function laRelatedRecords(host, decisionId) {
  const current = freshRender(host);
  uiState(host, "loading");
  let rel;
  try {
    const r = await apiFetch("GET", "/admin/access-decisions/" + encodeURIComponent(decisionId), undefined, _LA_PLANE);
    if (!r.ok) throw laHttpError(r);
    const body = r.body;
    rel = body && body.related_logs;
    if (!body || body.access_decision_id !== decisionId || !rel || typeof rel !== "object" || Array.isArray(rel) ||
        Object.values(rel).some(rows => !Array.isArray(rows) || rows.some(row => !row || typeof row !== "object" || Array.isArray(row)))) {
      throw new Error("Invalid related records response");
    }
  } catch (e) {
    if (current()) uiState(host, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laRelatedRecords(host, decisionId) });
    return;
  }
  if (!current()) return;
  host.innerHTML = "";
  host.appendChild(el("div", { class: "ui-field-label", text: bl({ en: "Related records", ja: "関連レコード" }) }));
  const streams = Object.keys(rel).filter(s => rel[s].length);
  if (!streams.length) { host.appendChild(el("div", { class: "ui-view-desc", text: bl({ en: "No linked grant / approval / inspection for this decision.", ja: "この判断に紐づく grant/承認/検査はありません。" }) })); return; }
  streams.forEach((s) => {
    const label = (_LA_STREAMS.find((x) => x.id === s) || { label: { en: s, ja: s } }).label;
    host.appendChild(el("div", { style: "margin:6px 0" }, [
      el("div", { style: "font-weight:600;font-size:12px;display:inline-flex;gap:6px;align-items:center" }, [el("span", { text: bl(label) }), uiBadge(String(rel[s].length), "off")]),
      el("div", {}, rel[s].slice(0, 5).map((rr) => el("div", { class: "ui-view-desc", style: "padding:2px 0", text: "▸ " + laRelatedSummary(s, rr) }))),
    ]));
  });
}
function laDetail(row) {
  const present = new Set();
  const body = [];
  _LA_GROUPS.forEach((g) => {
    const rows = g.keys.filter((k) => { const v = row[k]; return v !== undefined && v !== null && String(v) !== "" && !(Array.isArray(v) && !v.length); });
    rows.forEach((k) => present.add(k));
    if (rows.length) body.push(el("div", { style: "margin:6px 0" }, [el("div", { class: "ui-field-label", text: bl(g.title) })].concat(rows.map((k) => laFieldRow(k, row[k], row)))));
  });
  const other = Object.keys(row).filter((k) => !present.has(k) && k !== "metadata" && row[k] !== undefined && row[k] !== null && String(row[k]) !== "");
  if (other.length) body.push(el("div", { style: "margin:6px 0" }, [el("div", { class: "ui-field-label", text: bl({ en: "Other", ja: "その他" }) })].concat(other.map((k) => laFieldRow(k, row[k], row)))));
  // Link the grant / approval / inspection / decision-trace records to THIS access decision.
  const decId = laVal(row, "access_decision_id");
  if (decId) { const relHost = el("div", { style: "margin:10px 0" }); body.push(relHost); laRelatedRecords(relHost, decId); }
  const raw = el("div", { class: "ui-preview", style: "display:none;white-space:pre-wrap;margin-top:8px", text: JSON.stringify(row, null, 2) });
  const rawBtn = el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "View raw", ja: "Raw表示" }), onClick: () => { const on = raw.style.display === "none"; raw.style.display = on ? "block" : "none"; rawBtn.textContent = on ? bl({ en: "Hide raw", ja: "Raw非表示" }) : bl({ en: "View raw", ja: "Raw表示" }); } });
  body.push(el("div", { style: "margin-top:10px" }, [rawBtn, raw]));
  const m = uiModal({ title: bl({ en: "Log entry", ja: "ログエントリ" }), body: body, footer: [el("button", { class: "ui-btn", text: bl({ en: "Close", ja: "閉じる" }), onClick: () => m.close() })] });
}

// ---- Exports ----------------------------------------------------------
async function laExports(section) {
  uiState(section, "loading");
  const current = freshRender(section);
  let jobs;
  try { const r = await apiFetch("GET", "/admin/export-jobs", undefined, _LA_PLANE); if (!r.ok) throw new Error("HTTP " + r.status); jobs = r.body && r.body.jobs;
    if (!Array.isArray(jobs) || jobs.some(job => !job || typeof job !== "object" || Array.isArray(job))) throw new Error("Invalid export jobs response"); }
  catch (e) { if (!current()) return; uiState(section, "error", String(e), { label: bl({ en: "Retry", ja: "再試行" }), onClick: () => laExports(section) }); return; }
  if (!current()) return;
  section.innerHTML = "";
  section.appendChild(el("div", { class: "ui-toolbar" }, [el("button", { class: "ui-btn", text: bl({ en: "Refresh", ja: "更新" }), onClick: () => laExports(section) }), el("span", { class: "ui-spacer" }), el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ New export", ja: "+ エクスポート作成" }), onClick: () => openExportForm(section) })]));
  if (!jobs.length) { section.appendChild(emptyBox(bl({ en: "No exports yet.", ja: "エクスポートがありません。" }))); return; }
  section.appendChild(simpleTable([bl({ en: "Stream", ja: "ストリーム" }), bl({ en: "Format", ja: "形式" }), bl({ en: "Status", ja: "状態" }), bl({ en: "Created", ja: "作成" }), bl({ en: "Actions", ja: "操作" })], jobs.map((j) => [
    el("div", {}, [el("span", { text: j.stream || "—" }), ...(j.filters && j.filters.edge_region_id ? [el("p", { class: "ui-view-desc", text: laRegionCoverageText(j.metadata && j.metadata.region_coverage) })] : [])]), el("span", { text: j.format || "—" }), laResultBadge(j.status), el("span", { class: "ui-view-desc", text: j.created_at ? window.dsseFormatTime(j.created_at) : "—" }),
    typeof j.id === "string" && j.id ? el("div", {class:"ui-toolbar"}, [
      el("button", {class:"ui-btn",text:bl({en:"Details",ja:"詳細"}),onClick:event=>laExportDetails(j,event.currentTarget)}),
      ...(j.status === "completed" ? [el("button", { class: "ui-btn", text: bl({en:"Download",ja:"ダウンロード"}), onClick: event => laDownloadExport(j, event.currentTarget) })] : []),
      ...(["queued","running"].includes(j.status) ? [el("button", {class:"ui-btn",text:bl({en:"Cancel",ja:"取消"}),onClick:event=>laCancelExport(j,event.currentTarget,section)})] : []),
    ]) : el("span", {text:"—"}),
  ])));
}

async function laCancelExport(job, button, section) {
  if (button.disabled) return;
  button.disabled = true;
  let attempted = false;
  try {
    if (!await uiConfirm({title:bl({en:"Cancel this export?",ja:"このエクスポートを取り消しますか？"}),body:bl({en:"The queued or running export will be stopped. A job that has already finished cannot be cancelled.",ja:"待機中または実行中の処理を停止します。すでに完了した処理は取り消せません。"}),confirmLabel:bl({en:"Cancel export",ja:"エクスポートを取消"}),danger:true})) return;
    attempted = true;
    const r = await apiFetch("POST", "/admin/export-jobs/" + encodeURIComponent(job.id) + "/cancel", {}, _LA_PLANE);
    if (!r.ok) throw new Error("HTTP " + r.status);
    if (!r.body || r.body.id !== job.id || r.body.status !== "cancelled") throw new Error("Invalid cancellation response");
    uiToast(bl({en:"Export cancelled.",ja:"エクスポートを取り消しました。"}),"ok");
  } catch (e) { uiToast(bl({en:"Cancellation could not be confirmed. Check the refreshed status before trying again.",ja:"取消を確認できませんでした。更新後の状態を確認してから再操作してください。"}),"err"); }
  finally { button.disabled = false; if (attempted) await laExports(section); }
}

async function laExportDetails(job, button) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    const r = await apiFetch("GET", "/admin/export-jobs/" + encodeURIComponent(job.id), undefined, _LA_PLANE);
    const j = r.body;
    if (!r.ok || !j || j.id !== job.id || typeof j.status !== "string") throw new Error("Invalid export detail response");
    const fields = [
      [bl({en:"Job",ja:"ジョブ"}),j.id], [bl({en:"Status",ja:"状態"}),j.status],
      [bl({en:"From",ja:"開始"}),j.from], [bl({en:"To",ja:"終了"}),j.to],
      [bl({en:"Progress",ja:"進行状況"}),j.metadata && j.metadata.progress_phase],
      [bl({en:"Rows exported",ja:"出力済み行数"}),j.metadata && j.metadata.rows_exported],
      [bl({en:"Last progress",ja:"最終進行時刻"}),j.metadata && j.metadata.last_progress_at],
      [bl({en:"Error code",ja:"エラーコード"}),j.error_code],
    ];
    const m = uiModal({title:bl({en:"Export details",ja:"エクスポート詳細"}),body:fields.map(([label,value])=>el("p",{text:label+": "+(value == null ? "—" : String(value))})),footer:[el("button",{class:"ui-btn",text:bl({en:"Close",ja:"閉じる"}),onClick:()=>m.close()})]});
  } catch (e) { uiToast(bl({en:"Could not load export details. Try again.",ja:"エクスポート詳細を取得できませんでした。再試行してください。"}),"err"); }
  finally { button.disabled = false; }
}

// Resolve only the token path against the Console control-plane proxy. The server's
// absolute URL can name an internal service behind the front door.
async function laDownloadExport(job, button) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    const r = await apiFetch("POST", "/admin/export-jobs/" + encodeURIComponent(job.id) + "/download-url", {}, _LA_PLANE);
    if (!r.ok) throw new Error("HTTP " + r.status);
    const raw = r.body && r.body.download_url;
    if (typeof raw !== "string") throw new Error("Invalid download response");
    const url = new URL(raw, window.location.origin);
    if (!/^https?:$/.test(url.protocol) || !/^\/admin\/export-downloads\/[A-Za-z0-9_-]+$/.test(url.pathname) || url.search || url.hash) throw new Error("Invalid download response");
    const response = await fetch(baseForPlane(_LA_PLANE) + url.pathname, {credentials:"same-origin", cache:"no-store", redirect:"error", referrerPolicy:"no-referrer"});
    if (!response.ok) throw new Error("HTTP " + response.status);
    const blob = await response.blob();
    const objectURL = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectURL; a.download = "dsse-export-" + job.id.replace(/[^A-Za-z0-9_-]/g, "_") + ".ndjson.gz";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(objectURL), 10000);
  } catch (e) {
    uiToast(bl({en:"Could not download the export. Retry to request a new download link.",ja:"エクスポートを取得できませんでした。再度ダウンロードを押すと、新しい取得リンクを発行します。"}), "err");
  } finally { button.disabled = false; }
}

// Date selections use the operator's local calendar, matching log search.
function laExportDateRange(from, to) {
  const parseDay = value => {
    const text = String(value || "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) throw new Error(bl({en:"Select valid start and end dates.",ja:"開始日と終了日を正しく選択してください。"}));
    const date = new Date(text + "T00:00:00");
    if (!Number.isFinite(date.getTime()) || date.getFullYear() !== Number(text.slice(0,4)) ||
        date.getMonth()+1 !== Number(text.slice(5,7)) || date.getDate() !== Number(text.slice(8,10))) {
      throw new Error(bl({en:"Select valid start and end dates.",ja:"開始日と終了日を正しく選択してください。"}));
    }
    return date;
  };
  const start = parseDay(from), end = parseDay(to);
  if (start > end) throw new Error(bl({en:"End date must not precede start date.",ja:"終了日は開始日以降を選択してください。"}));
  end.setHours(23,59,59,999);
  return {from:start.toISOString(),to:end.toISOString().replace(".999Z", ".999999999Z")};
}

function openExportForm(section) {
  const streamF = uiField({ name: "stream", label: bl({ en: "Log", ja: "ログ" }), type: "select", value: "access", options: _LA_STREAMS.map((s) => ({ value: s.id, label: bl(s.label) })) });
  const fmtF = uiField({ name: "fmt", label: bl({ en: "Format", ja: "形式" }), type: "select", value: "ndjson", options: [{ value: "ndjson", label: "NDJSON" }] });
  const fromF = uiField({ name: "from", label: bl({ en: "From", ja: "開始" }), type: "date" });
  const toF = uiField({ name: "to", label: bl({ en: "To", ja: "終了" }), type: "date" });
  const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Create export", ja: "エクスポート作成" }) });
  const m = uiModal({ title: bl({ en: "New export", ja: "エクスポート作成" }), body: [streamF.el, fmtF.el, fromF.el, toF.el], footer: [el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => m.close() }), submit] });
  submit.addEventListener("click", async () => {
    if (submit.disabled) return;
    submit.disabled = true;
    try {
      const payload = {stream:streamF.get(),format:fmtF.get(),...laExportDateRange(fromF.get(),toF.get())};
      const r = await apiFetch("POST", "/admin/export-jobs", payload, _LA_PLANE);
      if (!r.ok) throw new Error((r.body && (r.body.error || r.body.message)) || ("HTTP " + r.status));
      m.close(); uiToast(bl({ en: "Export started.", ja: "エクスポートを開始しました。" }), "ok"); laExports(section);
    } catch (e) { uiToast(String(e), "err"); }
    finally { submit.disabled = false; }
  });
}

function laRegionCoverageText(coverage) {
  const count = coverage && coverage.unknown_region_count;
  if (coverage && coverage.status === "available" && Number.isSafeInteger(count) && count >= 0) {
    return bl({ en: "Records with an unknown region excluded from these filters: ", ja: "同じ検索条件で地域不明のため除外された記録: " }) + count;
  }
  return bl({ en: "Records without a region are excluded. Their count could not be determined; this result does not establish that no such records exist.", ja: "地域不明の記録は除外されています。件数を確認できないため、この結果だけで記録が存在しないとは判断できません。" });
}


function laAuditWriterHealthText(h) {
  if (!h || !["healthy", "degraded", "unknown", "unavailable"].includes(h.status) ||
      !Number.isSafeInteger(h.primary_failures) || h.primary_failures < 0 ||
      !Number.isSafeInteger(h.hook_failures) || h.hook_failures < 0) {
    throw new Error("Invalid audit writer health response");
  }
  const title = bl({en:"Audit file writes",ja:"監査原本の保存"});
  if (h.status === "unavailable") return title + ": " + bl({en:"Unavailable",ja:"取得不能"});
  if (h.status === "unknown") return title + ": " + bl({en:"No completed writes observed yet",ja:"保存完了の観測はまだありません"});
  return title + ": " + bl({en:"Write failures",ja:"保存失敗"}) + " " + h.primary_failures +
    " / " + bl({en:"Post-write hook failures",ja:"保存後の転送処理失敗"}) + " " + h.hook_failures +
    ". " + bl({en:"This process only; restart resets observations. Outbox delivery is separate. Failure counts are not missing-record counts.",ja:"このプロセスの観測です。再起動でリセットされます。配送待ちの状態とは別です。失敗件数は欠落レコード数ではありません。"});
}

async function laAuditWriterHealth(host) {
  const current = freshRender(host);
  try {
    const r = await apiFetch("GET", "/admin/audit-writer/health", undefined, _LA_PLANE);
    if (!current()) return;
    if (r.status === 403) {
      host.innerHTML = "";
      host.appendChild(el("p", {class:"ui-view-desc",text:bl({en:"Audit writer health is available to deployment administrators.",ja:"監査原本の保存状態は配備管理者が確認できます。"})}));
      return;
    }
    if (!r.ok) throw new Error("HTTP " + r.status);
    const text = laAuditWriterHealthText(r.body);
    host.innerHTML = "";
    if (r.body.primary_failures > 0 || r.body.hook_failures > 0) host.appendChild(uiBadge(bl({en:"Attention needed",ja:"要確認"}), "danger"));
    host.appendChild(el("p", {class:"ui-view-desc",text}));
    host.appendChild(el("p", {class:"ui-view-desc",text:bl({en:"Retrieved at",ja:"取得時刻"}) + " " + new Date().toISOString() +
      ". " + bl({en:"Snapshot; does not refresh automatically.",ja:"自動更新されない取得時点の表示です。"})}));
  } catch (e) {
    if (!current()) return;
    uiState(host, "error", String(e), {label:bl({en:"Retry",ja:"再試行"}),onClick:()=>laAuditWriterHealth(host)});
  }
}
