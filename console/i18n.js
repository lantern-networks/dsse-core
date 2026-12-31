// UI chrome strings (EN/JA). Feature group titles + endpoint labels live in app.js (bilingual inline).
window.I18N = {
  en: {
    appTitle: "Lantern DSSE — Admin Console",
    edgeUrl: "Edge admin API URL",
    controlPlaneUrl: "Control plane API URL (audit / reporting)",
    adminToken: "Admin token",
    save: "Save",
    testConnection: "Test connection",
    tlsHint: "The Console is a separate-host client; it calls the Edge admin API over TLS. Trust the Edge certificate in your browser if it is self-signed.",
    run: "Run",
    submit: "Submit",
    body: "Request body (JSON)",
    connected: "connected",
    notConfigured: "Set the Edge URL and admin token, then Save.",
    enterEmail: "Enter your work email.",
    configSaved: "Saved.",
    requestFailed: "Request failed",
    noToken: "No admin token set — set it above and Save.",
    signInEmail: "Work email",
    signInTitle: "Sign in",
    setup: "Setup (Edge URL)",
    checkingSession: "Checking your session…",
    signIn: "Sign in",
    signOut: "Sign out",
    password: "Password",
    totpCode: "2FA code",
    operatingAs: "Operating as",
    breakGlass: "Break-glass admin token (optional)",
    signedOut: "Signed out.",
    invalidCredentials: "Invalid credentials.",
    signInUnreachable: "Sign-in could not be completed (HTTP {status}): something failed on the server. Try again shortly, and tell the operator if it continues.",
    signInRefused: "Sign-in was refused (HTTP {status}).",
    signInTenantSuspended: "This organization is suspended, so its administrators cannot sign in. Its devices are still protected. Contact your operator.",
    signInTenantGone: "This organization is no longer active, so its administrators cannot sign in. Contact your operator.",
    signInTooManyAttempts: "Too many sign-in attempts. Wait a moment, then try again.",
    enterTotp: "Enter your 2FA code.",
    activateTitle: "Activate your admin account",
    newPassword: "New password",
    setPassword: "Set password",
    enroll2fa: "Scan this in your authenticator app, then enter the 6-digit code:",
    cantScan: "Can't scan? Enter this secret key manually:",
    showOtpauth: "Show otpauth URI",
    completeActivation: "Enroll 2FA & finish",
    recoveryCodes: "Save these one-time recovery codes:",
    activationDone: "Account activated. You can now sign in with your email, password, and 2FA.",
    activationInvalid: "This activation link is invalid or expired.",
  },
  ja: {
    appTitle: "Lantern DSSE — 管理コンソール",
    edgeUrl: "Edge 管理 API の URL",
    controlPlaneUrl: "制御プレーン API の URL（監査・レポート）",
    adminToken: "管理トークン",
    save: "保存",
    testConnection: "接続テスト",
    tlsHint: "このコンソールは、別のホストから Edge の管理 API に TLS で接続します。Edge が自己署名の証明書を使っている場合は、ブラウザーで Edge の証明書を信頼してください。",
    run: "実行",
    submit: "送信",
    body: "リクエストの本文（JSON）",
    connected: "接続できました",
    notConfigured: "Edge URL と管理トークンを入力して保存してください。",
    enterEmail: "会社のメールアドレスを入力してください。",
    configSaved: "保存しました。",
    requestFailed: "要求が失敗しました",
    noToken: "管理トークンが設定されていません。上で設定して保存してください。",
    signInEmail: "メールアドレス",
    signInTitle: "サインイン",
    setup: "セットアップ（Edge URL）",
    checkingSession: "セッションを確認しています…",
    signIn: "サインイン",
    signOut: "サインアウト",
    password: "パスワード",
    totpCode: "認証アプリのコード",
    operatingAs: "サインイン中：",
    breakGlass: "緊急用の管理トークン（任意）",
    signedOut: "サインアウトしました。",
    invalidCredentials: "認証情報が正しくありません。",
    signInUnreachable: "サインインを完了できませんでした（HTTP {status}）。サーバー側で問題が起きています。しばらくしてからもう一度試し、続く場合はオペレーターに連絡してください。",
    signInRefused: "サインインが拒否されました（HTTP {status}）。",
    signInTenantSuspended: "このテナントは停止されているため、サインインできません。端末の保護は続いています。オペレーターに連絡してください。",
    signInTenantGone: "このテナントの利用は終了しているため、サインインできません。オペレーターに連絡してください。",
    signInTooManyAttempts: "サインインの試行が多すぎます。少し待ってから、もう一度試してください。",
    enterTotp: "認証アプリのコードを入力してください。",
    activateTitle: "管理者アカウントを有効にする",
    newPassword: "新しいパスワード",
    setPassword: "パスワードを設定",
    enroll2fa: "認証アプリでこれを読み取り、表示された6桁のコードを入力してください：",
    cantScan: "読み取れない場合は、このシークレットキーを手で入力してください：",
    showOtpauth: "otpauth URI を表示",
    completeActivation: "認証アプリを登録して完了",
    recoveryCodes: "次の回復用コードを保管してください。それぞれ1回だけ使えます：",
    activationDone: "アカウントを有効にしました。メールアドレス、パスワード、認証アプリのコードでサインインできます。",
    activationInvalid: "この有効化リンクは無効または期限切れです。",
  },
};

// The language a reader sees before choosing one. A choice is remembered per browser AND per host name — each
// region's Console is its own site to the browser — so a reader who chose Japanese on one region's Console met
// English on the next (0.4.1 acceptance B rerun). Without a choice here, the browser's own language preference
// decides, in the order the reader set it.
window.dsseInitialLang = function () {
  try {
    const saved = localStorage.getItem("lang");
    if (saved === "en" || saved === "ja") return saved;
  } catch (e) { /* storage unavailable: fall through to the browser's preference */ }
  const nav = typeof navigator !== "undefined" ? navigator : {};
  const prefs = (nav.languages && nav.languages.length) ? nav.languages : [nav.language || ""];
  for (const p of prefs) {
    const l = String(p).toLowerCase();
    if (l.startsWith("ja")) return "ja";
    if (l.startsWith("en")) return "en";
  }
  return "en";
};
