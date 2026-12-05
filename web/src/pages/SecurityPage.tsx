import { useEffect, useId, useState, type FormEvent } from "react";
import {
  Check,
  Copy,
  Fingerprint,
  KeyRound,
  Lock,
  Plus,
  QrCode,
  ShieldAlert,
  Trash2
} from "lucide-react";
import {
  api,
  type AppDefinition,
  type AuthMeResponse,
  type PATSummary,
  type PasskeySummary,
  type SessionSummary
} from "../lib/api";
import {
  detectWebAuthnCapabilities,
  parseCreationOptions,
  serializeCredential,
  type WebAuthnCapabilities
} from "../lib/webauthn";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import { ModalDialog } from "../components/ModalDialog";

interface SecurityPageProps {
  me: AuthMeResponse;
  onRefreshMe: () => Promise<void>;
}

export function SecurityPage({ me, onRefreshMe }: SecurityPageProps) {
  const branding = useBranding();
  const { t, localizeError, formatDateTime, formatDate } = useI18n();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Password form
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwSaving, setPwSaving] = useState(false);

  // TOTP state
  const [totpSetup, setTotpSetup] = useState<{
    secret: string;
    otpauth_url: string;
    qr_data_url: string;
    recovery_codes: string[];
  } | null>(null);
  const [totpSetupPassword, setTotpSetupPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [totpLoading, setTotpLoading] = useState(false);
  const [regenPassword, setRegenPassword] = useState("");
  const [regenCode, setRegenCode] = useState("");
  const [freshRecoveryCodes, setFreshRecoveryCodes] = useState<string[] | null>(null);
  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  // Passkeys
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [passkeyRegPassword, setPasskeyRegPassword] = useState("");
  const [deletePasskeyTarget, setDeletePasskeyTarget] = useState<PasskeySummary | null>(null);
  const [deletePasskeyPassword, setDeletePasskeyPassword] = useState("");
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [caps, setCaps] = useState<WebAuthnCapabilities>({
    supported: false,
    conditionalGet: false,
    platformAuthenticator: false
  });

  // Sessions
  const [sessions, setSessions] = useState<SessionSummary[]>([]);

  // PATs
  const [pats, setPats] = useState<PATSummary[]>([]);
  const [availableApps, setAvailableApps] = useState<AppDefinition[]>([]);
  const [patName, setPatName] = useState("");
  const [patPassword, setPatPassword] = useState("");
  const [patApps, setPatApps] = useState<string[]>(["*"]);
  const [patScopes, setPatScopes] = useState<string[]>(["read"]);
  const [patExpireDays, setPatExpireDays] = useState("90");
  const [patCreating, setPatCreating] = useState(false);
  const [createdPlainPat, setCreatedPlainPat] = useState<string | null>(null);
  const [copiedPat, setCopiedPat] = useState(false);

  const sessionsTableId = useId();
  const patsTableId = useId();

  const loadAll = async () => {
    try {
      const [pkRes, sessRes, patRes, launcherRes, webauthnCaps] = await Promise.all([
        api.securityListPasskeys(),
        api.securityListSessions(),
        api.securityListPATs(),
        api.launcher(),
        detectWebAuthnCapabilities()
      ]);
      setPasskeys(pkRes.passkeys ?? []);
      setSessions(sessRes.sessions ?? []);
      setPats(patRes.pats ?? []);
      setAvailableApps(launcherRes.apps ?? []);
      setCaps(webauthnCaps);
    } catch (err) {
      setError(localizeError(err, "sec.err.load"));
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setPwSaving(true);
    try {
      await api.securityChangePassword(curPw, newPw);
      setCurPw("");
      setNewPw("");
      setNotice(t("sec.pw.updated"));
    } catch (err) {
      setError(localizeError(err, "sec.pw.err"));
    } finally {
      setPwSaving(false);
    }
  };

  const handleSetupTOTP = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setTotpLoading(true);
    try {
      const res = await api.securitySetupTOTP(totpSetupPassword);
      setTotpSetupPassword("");
      setTotpSetup(res);
      setTotpCode("");
    } catch (err) {
      setError(localizeError(err, "sec.totp.errSetup"));
    } finally {
      setTotpLoading(false);
    }
  };

  const handleEnableTOTP = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setTotpLoading(true);
    try {
      await api.securityEnableTOTP(totpCode.trim());
      setTotpSetup(null);
      setTotpCode("");
      setNotice(t("sec.totp.enabledNotice"));
      await onRefreshMe();
    } catch (err) {
      setError(localizeError(err, "sec.totp.errEnable"));
    } finally {
      setTotpLoading(false);
    }
  };

  const handleRegenerateRecovery = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setTotpLoading(true);
    try {
      const res = await api.securityRegenerateRecoveryCodes({
        password: regenPassword,
        code: regenCode.trim()
      });
      setFreshRecoveryCodes(res.recovery_codes ?? []);
      setRegenPassword("");
      setRegenCode("");
      setNotice(t("sec.totp.regenNotice"));
    } catch (err) {
      setError(localizeError(err, "sec.totp.errRegen"));
    } finally {
      setTotpLoading(false);
    }
  };

  const handleDisableTOTP = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setTotpLoading(true);
    try {
      await api.securityDisableTOTP({
        password: disablePassword,
        code: disableCode.trim()
      });
      setDisablePassword("");
      setDisableCode("");
      setFreshRecoveryCodes(null);
      setNotice(t("sec.totp.disabledNotice"));
      await onRefreshMe();
    } catch (err) {
      setError(localizeError(err, "sec.totp.errDisable"));
    } finally {
      setTotpLoading(false);
    }
  };

  const handleRegisterPasskey = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setPasskeyBusy(true);
    try {
      const begin = await api.securityRegisterPasskeyBegin(
        passkeyLabel.trim() || t("sec.pk.defaultLabel"),
        passkeyRegPassword
      );
      const publicKey = parseCreationOptions(begin.options);
      const cred = (await navigator.credentials.create({
        publicKey
      })) as PublicKeyCredential | null;
      if (!cred) {
        setError(t("sec.pk.errIncomplete"));
        return;
      }
      const serialized = serializeCredential(cred);
      await api.securityRegisterPasskeyFinish(begin.ceremony_id, serialized);
      setPasskeyLabel("");
      setPasskeyRegPassword("");
      setNotice(t("sec.pk.createdNotice"));
      await Promise.all([loadAll(), onRefreshMe()]);
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        setError(t("sec.pk.errCancelled"));
      } else {
        setError(localizeError(err, "sec.pk.errFailed"));
      }
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleConfirmDeletePasskey = async (e: FormEvent) => {
    e.preventDefault();
    if (!deletePasskeyTarget) return;
    setError(null);
    setNotice(null);
    setPasskeyBusy(true);
    try {
      await api.securityDeletePasskey(deletePasskeyTarget.id, deletePasskeyPassword);
      setDeletePasskeyTarget(null);
      setDeletePasskeyPassword("");
      setNotice(t("sec.pk.deletedNotice"));
      await Promise.all([loadAll(), onRefreshMe()]);
    } catch (err) {
      setError(localizeError(err, "sec.pk.errDelete"));
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleRevokeSession = async (id: string) => {
    setError(null);
    setNotice(null);
    try {
      await api.securityRevokeSession(id);
      setNotice(t("sec.sess.revokedNotice"));
      await loadAll();
    } catch (err) {
      setError(localizeError(err, "sec.sess.errRevoke"));
    }
  };

  const handleRevokeOtherSessions = async () => {
    setError(null);
    setNotice(null);
    try {
      await api.securityRevokeOtherSessions();
      setNotice(t("sec.sess.revokedOthersNotice"));
      await loadAll();
    } catch (err) {
      setError(localizeError(err, "sec.sess.errRevokeOthers"));
    }
  };

  const togglePatScope = (scope: string) => {
    setPatScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const togglePatApp = (appId: string) => {
    if (appId === "*") {
      setPatApps(["*"]);
      return;
    }
    setPatApps((prev) => {
      const withoutWildcard = prev.filter((a) => a !== "*");
      const next = withoutWildcard.includes(appId)
        ? withoutWildcard.filter((a) => a !== appId)
        : [...withoutWildcard, appId];
      return next.length === 0 ? ["*"] : next;
    });
  };

  const handleCreatePAT = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (patScopes.length === 0) {
      setError(t("sec.pat.errNoScope"));
      return;
    }
    setPatCreating(true);
    try {
      const days = Number.parseInt(patExpireDays, 10);
      const res = await api.securityCreatePAT({
        name: patName.trim(),
        allowed_apps: patApps,
        scopes: patScopes,
        expires_in_days: Number.isFinite(days) && days > 0 ? days : undefined,
        password: patPassword
      });
      setCreatedPlainPat(res.plain_token);
      setCopiedPat(false);
      setPatName("");
      setPatPassword("");
      setNotice(t("sec.pat.createdNotice"));
      await loadAll();
    } catch (err) {
      setError(localizeError(err, "sec.pat.errCreate"));
    } finally {
      setPatCreating(false);
    }
  };

  const handleRevokePAT = async (id: string) => {
    setError(null);
    setNotice(null);
    try {
      await api.securityRevokePAT(id);
      setCreatedPlainPat(null);
      setNotice(t("sec.pat.revokedNotice"));
      await loadAll();
    } catch (err) {
      setError(localizeError(err, "sec.pat.errRevoke"));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("sec.title")}</h1>
        <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
          {t("sec.subtitle")}
        </p>
      </div>

      {error && (
        <div
          className="surface-card p-4 text-sm"
          style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
        >
          {error}
        </div>
      )}

      {notice && (
        <div
          className="surface-card flex items-center gap-2 p-3.5 text-sm"
          style={{ backgroundColor: "var(--success-soft)", color: "var(--success)" }}
        >
          <Check className="h-4 w-4" />
          <span>{notice}</span>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Change Password */}
        <section className="surface-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
            <h2 className="text-base font-semibold">{t("sec.pw.title")}</h2>
          </div>
          <form onSubmit={handlePasswordSubmit} className="space-y-3">
            <div>
              <label htmlFor="sec-cur-pw" className="mb-1 block text-xs font-medium">
                {t("sec.pw.current")}
              </label>
              <input
                id="sec-cur-pw"
                type="password"
                autoComplete="current-password"
                required
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                className="citadel-input"
              />
            </div>
            <div>
              <label htmlFor="sec-new-pw" className="mb-1 block text-xs font-medium">
                {t("sec.pw.new")}
              </label>
              <input
                id="sec-new-pw"
                type="password"
                autoComplete="new-password"
                minLength={8}
                maxLength={128}
                required
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                className="citadel-input"
              />
            </div>
            <button type="submit" disabled={pwSaving} className="citadel-btn-primary text-xs">
              {pwSaving ? t("sec.pw.saving") : t("sec.pw.submit")}
            </button>
          </form>
        </section>

        {/* TOTP 2FA */}
        <section className="surface-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <QrCode className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
              <h2 className="text-base font-semibold">{t("sec.totp.title")}</h2>
            </div>
            <span
              className="rounded-full px-2.5 py-0.5 text-xs font-medium"
              style={{
                backgroundColor: me.totp_enabled ? "var(--success-soft)" : "var(--warning-soft)",
                color: me.totp_enabled ? "var(--success)" : "var(--warning)"
              }}
            >
              {me.totp_enabled ? t("sec.totp.enabled") : t("sec.totp.disabled")}
            </span>
          </div>

          {!me.totp_enabled ? (
            !totpSetup ? (
              <form onSubmit={handleSetupTOTP} className="space-y-3">
                <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  {t("sec.totp.setupDesc")}
                </p>
                <div>
                  <label htmlFor="totp-setup-pw" className="mb-1 block text-xs font-medium">
                    {t("sec.totp.setupPasswordLabel")}
                  </label>
                  <input
                    id="totp-setup-pw"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={totpSetupPassword}
                    onChange={(e) => setTotpSetupPassword(e.target.value)}
                    placeholder={t("sec.totp.passwordPlaceholder")}
                    className="citadel-input"
                  />
                </div>
                <button
                  type="submit"
                  disabled={totpLoading}
                  className="citadel-btn-primary text-xs"
                >
                  {totpLoading ? t("sec.totp.generating") : t("sec.totp.generate")}
                </button>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-4">
                  <img
                    src={totpSetup.qr_data_url}
                    alt={t("sec.totp.qrAlt", { brand: branding.name })}
                    className="h-32 w-32 rounded-lg bg-white p-1.5"
                  />
                  <div className="min-w-0 flex-1 space-y-1.5 text-xs">
                    <div style={{ color: "var(--text-secondary)" }}>
                      {t("sec.totp.manualSecret")}
                    </div>
                    <code className="block break-all font-mono">{totpSetup.secret}</code>
                  </div>
                </div>

                <div className="surface-muted p-3 text-xs space-y-1.5">
                  <div className="font-medium">{t("sec.totp.saveRecovery")}</div>
                  <div className="grid grid-cols-2 gap-1.5 font-mono">
                    {totpSetup.recovery_codes.map((c) => (
                      <span key={c}>{c}</span>
                    ))}
                  </div>
                </div>

                <form onSubmit={handleEnableTOTP} className="flex items-end gap-2">
                  <div className="flex-1">
                    <label htmlFor="totp-enable-code" className="mb-1 block text-xs font-medium">
                      {t("sec.totp.activateLabel")}
                    </label>
                    <input
                      id="totp-enable-code"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      required
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="123456"
                      className="citadel-input font-mono"
                    />
                  </div>
                  <button type="submit" disabled={totpLoading} className="citadel-btn-primary text-xs">
                    {t("sec.totp.activateBtn")}
                  </button>
                </form>
              </div>
            )
          ) : (
            <div className="space-y-4 text-xs">
              {freshRecoveryCodes && (
                <div className="surface-muted p-3 space-y-1.5">
                  <div className="font-medium">{t("sec.totp.freshRecovery")}</div>
                  <div className="grid grid-cols-2 gap-1.5 font-mono">
                    {freshRecoveryCodes.map((c) => (
                      <span key={c}>{c}</span>
                    ))}
                  </div>
                </div>
              )}

              <form onSubmit={handleRegenerateRecovery} className="space-y-2">
                <div className="font-medium">{t("sec.totp.regenLabel")}</div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    id="regen-password"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={regenPassword}
                    onChange={(e) => setRegenPassword(e.target.value)}
                    placeholder={t("sec.totp.passwordPlaceholder")}
                    className="citadel-input"
                  />
                  <input
                    id="regen-code"
                    type="text"
                    autoComplete="one-time-code"
                    required
                    value={regenCode}
                    onChange={(e) => setRegenCode(e.target.value)}
                    placeholder={t("sec.totp.codePlaceholder")}
                    className="citadel-input font-mono"
                  />
                </div>
                <button
                  type="submit"
                  disabled={totpLoading}
                  className="citadel-btn-secondary text-xs"
                >
                  {t("sec.totp.regenBtn")}
                </button>
              </form>

              <form onSubmit={handleDisableTOTP} className="space-y-2">
                <div className="font-medium">{t("sec.totp.disableLabel")}</div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    id="disable-password"
                    type="password"
                    autoComplete="current-password"
                    required
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    placeholder={t("sec.totp.passwordPlaceholder")}
                    className="citadel-input"
                  />
                  <input
                    id="disable-code"
                    type="text"
                    autoComplete="one-time-code"
                    required
                    value={disableCode}
                    onChange={(e) => setDisableCode(e.target.value)}
                    placeholder={t("sec.totp.codePlaceholder")}
                    className="citadel-input font-mono"
                  />
                </div>
                <button
                  type="submit"
                  disabled={totpLoading}
                  className="citadel-btn-danger text-xs"
                >
                  {t("sec.totp.disableBtn")}
                </button>
              </form>
            </div>
          )}
        </section>
      </div>

      {/* Passkeys */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Fingerprint className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
            <h2 className="text-base font-semibold">{t("sec.pk.title")}</h2>
          </div>
          <span className="font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
            RP ID: {branding.webauthn_rp_id || window.location.hostname}
          </span>
        </div>

        <div
          className="flex items-start gap-2.5 rounded-lg p-3 text-xs"
          style={{
            backgroundColor: "var(--accent-soft)",
            color: "var(--accent-text)"
          }}
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            {t("sec.pk.migrationNote", {
              host: branding.public_host || window.location.host,
              brand: branding.name
            })}
          </span>
        </div>

        {caps.supported ? (
          <form onSubmit={handleRegisterPasskey} className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] items-end">
            <div>
              <label htmlFor="passkey-label" className="mb-1 block text-xs font-medium">
                {t("sec.pk.label")}
              </label>
              <input
                id="passkey-label"
                type="text"
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
                placeholder={t("sec.pk.placeholder")}
                className="citadel-input"
              />
            </div>
            <div>
              <label htmlFor="passkey-reg-pw" className="mb-1 block text-xs font-medium">
                {t("sec.pk.passwordLabel")}
              </label>
              <input
                id="passkey-reg-pw"
                type="password"
                autoComplete="current-password"
                required
                value={passkeyRegPassword}
                onChange={(e) => setPasskeyRegPassword(e.target.value)}
                placeholder={t("sec.totp.passwordPlaceholder")}
                className="citadel-input"
              />
            </div>
            <button type="submit" disabled={passkeyBusy} className="citadel-btn-primary text-xs">
              <Plus className="h-3.5 w-3.5" />
              <span>{passkeyBusy ? t("sec.pk.registering") : t("sec.pk.registerBtn")}</span>
            </button>
          </form>
        ) : (
          <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
            {t("sec.pk.unsupported")}
          </p>
        )}

        <div className="space-y-2">
          {passkeys.length === 0 ? (
            <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
              {t("sec.pk.empty")}
            </p>
          ) : (
            passkeys.map((pk) => (
              <div
                key={pk.id}
                className="surface-muted flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <div className="font-medium">{pk.label || t("sec.pk.unnamed")}</div>
                  <div className="mt-0.5 font-mono" style={{ color: "var(--text-secondary)" }}>
                    sign_count={pk.sign_count} ·{" "}
                    {t("sec.pk.createdAt", { time: formatDateTime(pk.created_at) })}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setDeletePasskeyPassword("");
                    setDeletePasskeyTarget(pk);
                  }}
                  className="citadel-btn-danger px-2.5 py-1 text-xs"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>{t("sec.pk.remove")}</span>
                </button>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Active Sessions */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id={sessionsTableId} className="text-base font-semibold">
            {t("sec.sess.title")}
          </h2>
          <button
            type="button"
            onClick={() => void handleRevokeOtherSessions()}
            className="citadel-btn-danger text-xs"
          >
            {t("sec.sess.revokeOthers")}
          </button>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby={sessionsTableId}
          className="table-wrapper"
          style={{
            ["--label-2" as string]: `"${t("sec.sess.labelIP")}"`,
            ["--label-3" as string]: '"MFA"',
            ["--label-4" as string]: `"${t("sec.sess.labelLastSeen")}"`,
            ["--label-5" as string]: `"${t("sec.sess.colAction")}"`
          }}
        >
          <table className="citadel-table">
            <thead>
              <tr>
                <th scope="col">{t("sec.sess.colUA")}</th>
                <th scope="col">{t("sec.sess.colIP")}</th>
                <th scope="col">{t("sec.sess.colMFA")}</th>
                <th scope="col">{t("sec.sess.colActivity")}</th>
                <th scope="col">{t("sec.sess.colAction")}</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <th scope="row">
                    <div className="max-w-xs truncate font-normal text-xs" title={s.user_agent}>
                      {s.user_agent || "Unknown UA"}
                    </div>
                    {s.current && (
                      <span
                        className="mt-1 inline-block rounded px-1.5 py-0.5 text-[10px] font-medium"
                        style={{ backgroundColor: "var(--success-soft)", color: "var(--success)" }}
                      >
                        {t("sec.sess.current")}
                      </span>
                    )}
                  </th>
                  <td className="font-mono text-xs">{s.ip_hash.slice(0, 12)}</td>
                  <td className="text-xs">
                    {s.mfa_verified ? t("sec.sess.mfaYes") : t("sec.sess.mfaNo")}
                  </td>
                  <td className="text-xs">
                    <div>{formatDateTime(s.last_seen_at)}</div>
                    <div style={{ color: "var(--text-secondary)" }}>
                      {t("sec.sess.expiresAt", { date: formatDate(s.expires_at) })}
                    </div>
                  </td>
                  <td>
                    <button
                      type="button"
                      disabled={s.current}
                      onClick={() => void handleRevokeSession(s.id)}
                      className="citadel-btn-secondary px-2.5 py-1 text-xs"
                    >
                      {s.current ? t("sec.sess.inUse") : t("sec.sess.revoke")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Personal Access Tokens */}
      <section className="surface-card p-5 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
          <h2 id={patsTableId} className="text-base font-semibold">
            {t("sec.pat.title")}
          </h2>
        </div>

        {createdPlainPat && (
          <div
            className="rounded-lg p-3.5 space-y-2 text-xs"
            style={{
              backgroundColor: "var(--success-soft)",
              border: "1px solid color-mix(in srgb, var(--success) 35%, transparent)"
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold" style={{ color: "var(--success)" }}>
                {t("sec.pat.createdBanner")}
              </div>
              <button
                type="button"
                onClick={() => setCreatedPlainPat(null)}
                className="citadel-btn-secondary px-2 py-0.5 text-[11px]"
              >
                {t("sec.pat.dismissBanner")}
              </button>
            </div>
            <div className="flex items-center justify-between gap-2">
              <code className="font-mono text-sm break-all">{createdPlainPat}</code>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(createdPlainPat);
                  setCopiedPat(true);
                }}
                className="citadel-btn-secondary shrink-0 px-2.5 py-1 text-xs"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copiedPat ? t("common.copied") : t("common.copy")}</span>
              </button>
            </div>
          </div>
        )}

        <form onSubmit={handleCreatePAT} className="surface-muted p-4 space-y-3 text-xs">
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="pat-name" className="mb-1 block font-medium">
                {t("sec.pat.nameLabel")}
              </label>
              <input
                id="pat-name"
                type="text"
                required
                value={patName}
                onChange={(e) => setPatName(e.target.value)}
                placeholder={t("sec.pat.namePlaceholder")}
                className="citadel-input"
              />
            </div>
            <div>
              <label htmlFor="pat-days" className="mb-1 block font-medium">
                {t("sec.pat.daysLabel")}
              </label>
              <input
                id="pat-days"
                type="number"
                min={1}
                max={3650}
                value={patExpireDays}
                onChange={(e) => setPatExpireDays(e.target.value)}
                className="citadel-input"
              />
            </div>
            <div>
              <label htmlFor="pat-password" className="mb-1 block font-medium">
                {t("sec.pat.passwordLabel")}
              </label>
              <input
                id="pat-password"
                type="password"
                autoComplete="current-password"
                required
                value={patPassword}
                onChange={(e) => setPatPassword(e.target.value)}
                placeholder={t("sec.totp.passwordPlaceholder")}
                className="citadel-input"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-6">
            <div>
              <div className="mb-1.5 font-medium">{t("sec.pat.appsLabel")}</div>
              <div className="flex flex-wrap gap-3">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={patApps.includes("*")}
                    onChange={() => togglePatApp("*")}
                  />
                  <span className="font-mono">{t("sec.pat.allApps")}</span>
                </label>
                {availableApps.map((app) => (
                  <label key={app.app_id} className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={!patApps.includes("*") && patApps.includes(app.app_id)}
                      onChange={() => togglePatApp(app.app_id)}
                    />
                    <span className="font-mono">{app.app_id}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-1.5 font-medium">{t("sec.pat.scopesLabel")}</div>
              <div className="flex flex-wrap gap-3">
                {["read", "write", "admin"].map((scope) => (
                  <label key={scope} className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={patScopes.includes(scope)}
                      onChange={() => togglePatScope(scope)}
                    />
                    <span className="font-mono">{scope}</span>
                  </label>
                ))}
              </div>
            </div>
          </div>

          <button type="submit" disabled={patCreating} className="citadel-btn-primary text-xs">
            <Plus className="h-3.5 w-3.5" />
            <span>{patCreating ? t("sec.pat.creating") : t("sec.pat.createBtn")}</span>
          </button>
        </form>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby={patsTableId}
          className="table-wrapper"
          style={{
            ["--label-2" as string]: `"${t("sec.pat.colPrefix")}"`,
            ["--label-3" as string]: `"${t("sec.pat.labelApps")}"`,
            ["--label-4" as string]: '"Scopes"',
            ["--label-5" as string]: `"${t("sec.pat.labelStatus")}"`,
            ["--label-6" as string]: `"${t("sec.pat.colAction")}"`
          }}
        >
          <table className="citadel-table">
            <thead>
              <tr>
                <th scope="col">{t("sec.pat.colName")}</th>
                <th scope="col">{t("sec.pat.colPrefix")}</th>
                <th scope="col">{t("sec.pat.colApps")}</th>
                <th scope="col">{t("sec.pat.colScopes")}</th>
                <th scope="col">{t("sec.pat.colStatus")}</th>
                <th scope="col">{t("sec.pat.colAction")}</th>
              </tr>
            </thead>
            <tbody>
              {pats.length === 0 ? (
                <tr>
                  <td colSpan={6} className="text-center py-6" style={{ color: "var(--text-secondary)" }}>
                    {t("sec.pat.empty")}
                  </td>
                </tr>
              ) : (
                pats.map((p) => (
                  <tr key={p.id}>
                    <th scope="row">{p.name}</th>
                    <td className="font-mono text-xs">{p.token_prefix}...</td>
                    <td className="font-mono text-xs">{(p.allowed_apps ?? []).join(", ")}</td>
                    <td className="font-mono text-xs">{(p.scopes ?? []).join(", ")}</td>
                    <td className="text-xs">
                      {p.revoked_at ? (
                        <span style={{ color: "var(--danger)" }}>{t("sec.pat.revoked")}</span>
                      ) : p.expires_at ? (
                        t("sec.sess.expiresAt", { date: formatDate(p.expires_at) })
                      ) : (
                        t("sec.pat.neverExpires")
                      )}
                    </td>
                    <td>
                      {!p.revoked_at && (
                        <button
                          type="button"
                          onClick={() => void handleRevokePAT(p.id)}
                          className="citadel-btn-danger px-2.5 py-1 text-xs"
                        >
                          {t("sec.pat.revokeBtn")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <ModalDialog
        open={Boolean(deletePasskeyTarget)}
        onClose={() => {
          setDeletePasskeyTarget(null);
          setDeletePasskeyPassword("");
        }}
        title={t("sec.pk.deleteDialogTitle")}
        subtitle={t("sec.pk.deleteDialogSubtitle")}
      >
        <form onSubmit={handleConfirmDeletePasskey} className="space-y-4">
          {deletePasskeyTarget && (
            <div className="surface-muted p-3 text-xs font-medium">
              {deletePasskeyTarget.label || t("sec.pk.unnamed")}
            </div>
          )}
          <div>
            <label htmlFor="del-pk-pw" className="mb-1 block text-xs font-medium">
              {t("sec.pk.passwordLabel")}
            </label>
            <input
              id="del-pk-pw"
              type="password"
              autoComplete="current-password"
              required
              value={deletePasskeyPassword}
              onChange={(e) => setDeletePasskeyPassword(e.target.value)}
              placeholder={t("sec.totp.passwordPlaceholder")}
              className="citadel-input"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setDeletePasskeyTarget(null);
                setDeletePasskeyPassword("");
              }}
              className="citadel-btn-secondary"
            >
              {t("common.cancel")}
            </button>
            <button type="submit" disabled={passkeyBusy} className="citadel-btn-danger">
              {t("sec.pk.remove")}
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
}
