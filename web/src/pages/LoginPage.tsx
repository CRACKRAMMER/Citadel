import { useEffect, useRef, useState, type FormEvent } from "react";
import { AlertCircle, ArrowUpRight, Eye, EyeOff, Fingerprint, KeyRound } from "lucide-react";
import { ApiError, api } from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import {
  formatRedirectSummary,
  resolvePostAuthTarget,
  shouldHardRedirect
} from "../lib/redirect";
import {
  detectWebAuthnCapabilities,
  parseRequestOptions,
  serializeCredential,
  signalUnknownCredentialIfSupported,
  type WebAuthnCapabilities
} from "../lib/webauthn";
import { AuthShell } from "../components/AuthShell";

interface LoginPageProps {
  onAuthenticated: (redirectTo?: string) => Promise<void>;
  onNavigate: (path: string) => void;
}

export function LoginPage({ onAuthenticated, onNavigate }: LoginPageProps) {
  const branding = useBranding();
  const { t, localizeError } = useI18n();
  const rd = new URLSearchParams(window.location.search).get("rd") ?? "";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaToken, setMfaToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");

  const [loading, setLoading] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [caps, setCaps] = useState<WebAuthnCapabilities>({
    supported: false,
    conditionalGet: false,
    platformAuthenticator: false
  });

  const conditionalAbortRef = useRef<AbortController | null>(null);
  const mountedRef = useRef(true);

  const finishLoginNavigation = async (redirectTo?: string) => {
    const target = resolvePostAuthTarget(redirectTo, rd);
    if (shouldHardRedirect(target)) {
      window.location.assign(target);
      return;
    }
    await onAuthenticated(target);
  };

  useEffect(() => {
    mountedRef.current = true;
    let activeController: AbortController | null = null;

    const startConditionalPasskey = async () => {
      const detected = await detectWebAuthnCapabilities();
      if (!mountedRef.current) return;
      setCaps(detected);

      if (!detected.supported || !detected.conditionalGet || mfaRequired) {
        return;
      }

      try {
        const begin = await api.passkeyLoginBegin();
        if (!mountedRef.current) return;

        const controller = new AbortController();
        activeController = controller;
        conditionalAbortRef.current = controller;

        const rpId =
          typeof begin.options.publicKey?.rpId === "string"
            ? begin.options.publicKey.rpId
            : undefined;
        const publicKey = parseRequestOptions(begin.options);
        const cred = (await navigator.credentials.get({
          publicKey,
          mediation: "conditional",
          signal: controller.signal
        })) as PublicKeyCredential | null;

        if (!cred || !mountedRef.current) return;

        setPasskeyLoading(true);
        try {
          const serialized = serializeCredential(cred);
          const res = await api.passkeyLoginFinish(begin.ceremony_id, serialized, rd);
          if (res.mfa_required && res.mfa_token) {
            setPassword("");
            setShowPassword(false);
            setMfaRequired(true);
            setMfaToken(res.mfa_token);
            setMfaCode("");
            return;
          }
          if (res.authenticated) {
            await finishLoginNavigation(res.redirect_to);
          }
        } catch (err) {
          if (err instanceof ApiError && err.code === "passkey_unknown_credential") {
            await signalUnknownCredentialIfSupported(rpId, cred.id);
          }
          if (mountedRef.current) {
            setError(localizeError(err, "login.err.passkeyFailed"));
          }
        } finally {
          if (mountedRef.current) {
            setPasskeyLoading(false);
          }
        }
      } catch {
        // Ignore expected AbortError or unsupported conditional prompt dismissal.
      }
    };

    void startConditionalPasskey();

    return () => {
      mountedRef.current = false;
      activeController?.abort();
      conditionalAbortRef.current?.abort();
    };
  }, [mfaRequired]);

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.login(email.trim(), password, rd);
      if (res.mfa_required && res.mfa_token) {
        conditionalAbortRef.current?.abort();
        setPassword("");
        setShowPassword(false);
        setMfaRequired(true);
        setMfaToken(res.mfa_token);
        setMfaCode("");
        return;
      }
      if (res.authenticated) {
        await finishLoginNavigation(res.redirect_to);
      }
    } catch (err) {
      setError(localizeError(err, "login.err.failed"));
    } finally {
      setLoading(false);
    }
  };

  const handleMFASubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyMFA(mfaToken, mfaCode.trim(), rd);
      if (res.authenticated) {
        await finishLoginNavigation(res.redirect_to);
      }
    } catch (err) {
      setError(localizeError(err, "login.err.mfaFailed"));
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeyLogin = async () => {
    setError(null);
    conditionalAbortRef.current?.abort();
    conditionalAbortRef.current = null;
    setPasskeyLoading(true);

    let rpId: string | undefined;
    let credentialId: string | undefined;

    try {
      const begin = await api.passkeyLoginBegin();
      rpId =
        typeof begin.options.publicKey?.rpId === "string"
          ? begin.options.publicKey.rpId
          : undefined;
      const publicKey = parseRequestOptions(begin.options);
      const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!cred) {
        setError(t("login.err.passkeyEmpty"));
        return;
      }
      credentialId = cred.id;
      const serialized = serializeCredential(cred);
      const res = await api.passkeyLoginFinish(begin.ceremony_id, serialized, rd);
      if (res.mfa_required && res.mfa_token) {
        setPassword("");
        setShowPassword(false);
        setMfaRequired(true);
        setMfaToken(res.mfa_token);
        setMfaCode("");
        return;
      }
      if (res.authenticated) {
        await finishLoginNavigation(res.redirect_to);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        setError(t("login.err.passkeyCancelled"));
        return;
      }
      if (err instanceof ApiError && err.code === "passkey_unknown_credential") {
        await signalUnknownCredentialIfSupported(rpId, credentialId);
      }
      setError(localizeError(err, "login.err.passkeyFailed"));
    } finally {
      setPasskeyLoading(false);
    }
  };

  const forgotHref = rd ? `/forgot-password?rd=${encodeURIComponent(rd)}` : "/forgot-password";
  const registerHref = rd ? `/register?rd=${encodeURIComponent(rd)}` : "/register";
  const displayHost = branding.public_host || window.location.host;
  const redirectSummary = formatRedirectSummary(rd);

  return (
    <AuthShell
      title={t("login.title", { brand: branding.name })}
      subtitle={branding.subtitle}
    >
      {redirectSummary && (
        <div className="flex justify-center">
          <div
            title={redirectSummary.full}
            className="inline-flex max-w-full items-center gap-1.5 rounded-full px-3 py-1 text-xs"
            style={{
              backgroundColor: "var(--accent-soft)",
              color: "var(--accent-text)",
              border: "1px solid color-mix(in oklab, var(--accent) 26%, transparent)"
            }}
          >
            <ArrowUpRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="shrink-0">{t("login.redirectNotice")}</span>
            <span className="truncate font-mono font-medium">{redirectSummary.label}</span>
          </div>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg px-3.5 py-3 text-sm"
          style={{
            backgroundColor: "var(--danger-soft)",
            color: "var(--danger)",
            border: "1px solid color-mix(in srgb, var(--danger) 30%, transparent)"
          }}
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="surface-card p-6 sm:p-7">
        {!mfaRequired ? (
          <form onSubmit={handlePasswordSubmit} className="space-y-4">
            <div>
              <label htmlFor="citadel-email" className="mb-1.5 block text-sm font-medium">
                {t("login.emailLabel")}
              </label>
              <input
                id="citadel-email"
                name="email"
                type="email"
                autoComplete="username webauthn"
                spellCheck={false}
                enterKeyHint="next"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                className="citadel-input"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label htmlFor="citadel-password" className="text-sm font-medium">
                  {t("login.passwordLabel")}
                </label>
                <a
                  href={forgotHref}
                  onClick={(e) => {
                    e.preventDefault();
                    onNavigate(forgotHref);
                  }}
                  className="text-xs font-medium underline underline-offset-2"
                  style={{ color: "var(--accent-text)" }}
                >
                  {t("login.forgotPassword")}
                </a>
              </div>
              <div className="relative">
                <input
                  id="citadel-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  enterKeyHint="go"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t("login.passwordPlaceholder")}
                  className="citadel-input pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? t("common.hidePassword") : t("common.showPassword")}
                  aria-pressed={showPassword}
                  className="absolute inset-y-0 right-0 flex items-center px-3"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading || passkeyLoading}
              className="citadel-btn-primary w-full py-2.5"
            >
              {loading ? t("login.submitting") : t("login.submit", { brand: branding.name })}
            </button>

            {caps.supported && (
              <>
                <div className="relative my-2 flex items-center justify-center">
                  <div
                    className="w-full"
                    style={{ borderTop: "1px solid var(--border-subtle)" }}
                  />
                  <span
                    className="px-3 text-xs whitespace-nowrap"
                    style={{
                      backgroundColor: "var(--bg-surface)",
                      color: "var(--text-secondary)"
                    }}
                  >
                    {t("login.orPasskey")}
                  </span>
                  <div
                    className="w-full"
                    style={{ borderTop: "1px solid var(--border-subtle)" }}
                  />
                </div>

                <button
                  type="button"
                  onClick={handlePasskeyLogin}
                  disabled={loading || passkeyLoading}
                  className="citadel-btn-secondary w-full py-2.5"
                >
                  <Fingerprint className="h-4 w-4" />
                  <span>{passkeyLoading ? t("login.passkeyBusy") : t("login.passkeyBtn")}</span>
                </button>
              </>
            )}
          </form>
        ) : (
          <form onSubmit={handleMFASubmit} className="space-y-4">
            <div className="flex items-center gap-2 text-sm font-medium">
              <KeyRound className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
              <span>{t("login.mfaTitle")}</span>
            </div>
            <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
              {t("login.mfaDesc")}
            </p>

            <div>
              <label htmlFor="citadel-mfa-code" className="mb-1.5 block text-sm font-medium">
                {t("login.mfaLabel")}
              </label>
              <input
                id="citadel-mfa-code"
                name="code"
                type="text"
                autoComplete="one-time-code"
                enterKeyHint="done"
                autoFocus
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder={t("login.mfaPlaceholder")}
                className="citadel-input font-mono"
              />
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setMfaRequired(false);
                  setMfaToken("");
                  setMfaCode("");
                  setError(null);
                }}
                className="citadel-btn-secondary flex-1"
              >
                {t("login.mfaBack")}
              </button>
              <button type="submit" disabled={loading} className="citadel-btn-primary flex-1">
                {loading ? t("login.submitting") : t("login.mfaConfirm")}
              </button>
            </div>
          </form>
        )}
      </div>

      {branding.allow_registration && (
        <div
          className="flex flex-wrap items-center justify-center gap-2 text-xs"
          style={{ color: "var(--text-secondary)" }}
        >
          <span>{t("login.noAccount", { brand: branding.name })}</span>
          <a
            href={registerHref}
            onClick={(e) => {
              e.preventDefault();
              onNavigate(registerHref);
            }}
            className="font-medium underline underline-offset-2"
            style={{ color: "var(--accent-text)" }}
          >
            {t("login.registerLink", { brand: branding.name })}
          </a>
        </div>
      )}

      <p
        className="mx-auto max-w-sm text-center text-xs leading-relaxed text-balance"
        style={{ color: "var(--text-secondary)" }}
      >
        {t("login.cookieNotice", { host: displayHost })}
      </p>
    </AuthShell>
  );
}
