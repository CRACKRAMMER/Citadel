import { useEffect, useMemo, useState, type FormEvent } from "react";
import { AlertCircle, ArrowLeft, Eye, EyeOff, MailCheck, UserPlus } from "lucide-react";
import { api, type RegisterContextResponse } from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import { resolvePostAuthTarget, shouldHardRedirect } from "../lib/redirect";
import { AuthShell } from "../components/AuthShell";
import { TurnstileWidget } from "../components/TurnstileWidget";

interface RegisterPageProps {
  onAuthenticated: (redirectTo?: string) => Promise<void>;
  onNavigate: (path: string) => void;
}

export function RegisterPage({ onAuthenticated, onNavigate }: RegisterPageProps) {
  const branding = useBranding();
  const { lang, t, localizeError } = useI18n();
  const search = useMemo(() => new URLSearchParams(window.location.search), []);
  const rd = search.get("rd") ?? "";
  const clientId = search.get("client_id") ?? "";

  const [ctx, setCtx] = useState<RegisterContextResponse | null>(null);
  const [ctxLoading, setCtxLoading] = useState(true);

  const [step, setStep] = useState<"email" | "verify">("email");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const [cooldown, setCooldown] = useState(0);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const res = await api.registerContext({ clientId, rd });
        if (active) setCtx(res);
      } catch (err) {
        if (active) {
          setError(localizeError(err, "register.err.sendFailed", { brand: branding.name }));
        }
      } finally {
        if (active) setCtxLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [clientId, rd]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const id = window.setInterval(() => {
      setCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [cooldown]);

  const finishNavigation = async (redirectTo?: string) => {
    const target = resolvePostAuthTarget(redirectTo || ctx?.rd, rd);
    if (shouldHardRedirect(target)) {
      window.location.assign(target);
      return;
    }
    await onAuthenticated(target);
  };

  const handleSendCode = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes("@")) {
      setError(t("register.err.emailRequired"));
      return;
    }
    if (ctx?.turnstile.enabled && !turnstileToken) {
      setError(t("register.err.turnstileRequired"));
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.registerSendCode({
        email: normalizedEmail,
        client_id: clientId || undefined,
        rd: rd || undefined,
        turnstile_token: turnstileToken || undefined
      });
      setEmail(normalizedEmail);
      setCooldown(res.cooldown_seconds || 60);
      const minutes = Math.max(1, Math.round((res.expires_in_seconds || 600) / 60));
      setNotice(t("register.codeSentNotice", { email: normalizedEmail, minutes }));
      setStep("verify");
    } catch (err) {
      setError(localizeError(err, "register.err.sendFailed", { brand: branding.name }));
    } finally {
      setSubmitting(false);
      setTurnstileResetKey((k) => k + 1);
    }
  };

  const handleVerifySubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    const cleanCode = code.trim();
    const cleanName = name.trim();
    if (!/^\d{6}$/.test(cleanCode)) {
      setError(t("register.err.invalidCode"));
      return;
    }
    if (!cleanName) {
      setError(t("register.err.invalidName"));
      return;
    }
    if (password.length < 8 || password.length > 128) {
      setError(t("register.err.weakPassword"));
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.registerVerify({
        email: email.trim().toLowerCase(),
        code: cleanCode,
        name: cleanName,
        password,
        client_id: clientId || undefined,
        rd: rd || undefined
      });
      await finishNavigation(res.redirect_to);
    } catch (err) {
      setError(localizeError(err, "register.err.verifyFailed", { brand: branding.name }));
    } finally {
      setSubmitting(false);
    }
  };

  const loginHref = rd ? `/login?rd=${encodeURIComponent(rd)}` : "/login";
  const disabledReason =
    lang === "zh" && ctx?.reason ? ctx.reason : t("register.disabledFallback");

  return (
    <AuthShell
      title={t("register.title", { brand: branding.name })}
      subtitle={
        ctx?.app
          ? t("register.subtitleApp", { app: ctx.app.name })
          : t("register.subtitleDefault", { brand: branding.name })
      }
    >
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

      {notice && (
        <div
          className="flex items-start gap-2.5 rounded-lg px-3.5 py-3 text-sm"
          style={{
            backgroundColor: "var(--accent-soft)",
            color: "var(--accent-text)",
            border: "1px solid color-mix(in srgb, var(--accent) 25%, transparent)"
          }}
        >
          <MailCheck className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      <div className="surface-card p-6 sm:p-7">
        {ctxLoading ? (
          <div className="py-8 text-center text-sm" style={{ color: "var(--text-secondary)" }}>
            {t("register.loading")}
          </div>
        ) : ctx && !ctx.allowed ? (
          <div className="space-y-4 text-center">
            <p className="text-sm font-medium">{t("register.disabledTitle")}</p>
            <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {disabledReason}
            </p>
            <a
              href={loginHref}
              onClick={(e) => {
                e.preventDefault();
                onNavigate(loginHref);
              }}
              className="citadel-btn-secondary w-full py-2.5"
            >
              <ArrowLeft className="h-4 w-4" />
              <span>{t("register.backToLogin", { brand: branding.name })}</span>
            </a>
          </div>
        ) : step === "email" ? (
          <form onSubmit={handleSendCode} className="space-y-4">
            {ctx && !ctx.mailer_configured && (
              <div
                className="rounded-lg px-3 py-2 text-xs"
                style={{ backgroundColor: "var(--warning-soft)", color: "var(--warning)" }}
              >
                {t("register.mailerNotice")}
              </div>
            )}

            <div>
              <label htmlFor="reg-email" className="mb-1 block text-sm font-medium">
                {t("register.emailLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("register.emailHint")}
              </p>
              <input
                id="reg-email"
                name="email"
                type="email"
                autoComplete="username"
                spellCheck={false}
                enterKeyHint="next"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                className="citadel-input"
              />
            </div>

            {ctx?.turnstile.enabled && (
              <div>
                <div className="mb-1.5 text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
                  {t("register.turnstileLabel")}
                </div>
                <TurnstileWidget
                  siteKey={ctx.turnstile.site_key}
                  action="register_send_code"
                  resetKey={turnstileResetKey}
                  onTokenChange={setTurnstileToken}
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || cooldown > 0}
              className="citadel-btn-primary w-full py-2.5"
            >
              <UserPlus className="h-4 w-4" />
              <span>
                {submitting
                  ? t("register.sendingCode")
                  : cooldown > 0
                    ? t("register.cooldownWait", { sec: cooldown })
                    : t("register.sendCode")}
              </span>
            </button>
          </form>
        ) : (
          <form onSubmit={handleVerifySubmit} className="space-y-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="truncate font-mono" style={{ color: "var(--text-secondary)" }}>
                {email}
              </span>
              <button
                type="button"
                onClick={() => {
                  setStep("email");
                  setError(null);
                  setNotice(null);
                }}
                className="shrink-0 font-medium underline underline-offset-2"
                style={{ color: "var(--accent-text)" }}
              >
                {t("register.changeEmail")}
              </button>
            </div>

            <div>
              <label htmlFor="reg-otp" className="mb-1 block text-sm font-medium">
                {t("register.otpLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("register.otpHint")}
              </p>
              <input
                id="reg-otp"
                name="otp"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="\d{6}"
                maxLength={6}
                enterKeyHint="next"
                required
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D+/g, "").slice(0, 6))}
                placeholder="000000"
                className="citadel-input citadel-otp-input font-mono"
              />
            </div>

            <div>
              <label htmlFor="reg-name" className="mb-1 block text-sm font-medium">
                {t("register.nameLabel")}
              </label>
              <input
                id="reg-name"
                name="name"
                type="text"
                autoComplete="name"
                enterKeyHint="next"
                required
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("register.namePlaceholder")}
                className="citadel-input"
              />
            </div>

            <div>
              <label htmlFor="reg-password" className="mb-1 block text-sm font-medium">
                {t("register.passwordLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("register.passwordHint")}
              </p>
              <div className="relative">
                <input
                  id="reg-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  minLength={8}
                  maxLength={128}
                  enterKeyHint="done"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t("register.passwordPlaceholder")}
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
              disabled={submitting}
              className="citadel-btn-primary w-full py-2.5"
            >
              {submitting
                ? t("register.submitting")
                : t("register.submit", { brand: branding.name })}
            </button>

            {cooldown > 0 ? (
              <p className="text-center text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("register.resendWait", { sec: cooldown })}
              </p>
            ) : (
              <div className="text-center">
                <button
                  type="button"
                  onClick={() => {
                    setStep("email");
                    setError(null);
                  }}
                  className="text-xs font-medium underline underline-offset-2"
                  style={{ color: "var(--accent-text)" }}
                >
                  {t("register.resendLink")}
                </button>
              </div>
            )}
          </form>
        )}
      </div>

      <div
        className="flex items-center justify-center gap-2 text-xs"
        style={{ color: "var(--text-secondary)" }}
      >
        <span>{t("register.hasAccount", { brand: branding.name })}</span>
        <a
          href={loginHref}
          onClick={(e) => {
            e.preventDefault();
            onNavigate(loginHref);
          }}
          className="font-medium underline underline-offset-2"
          style={{ color: "var(--accent-text)" }}
        >
          {t("register.loginLink", { brand: branding.name })}
        </a>
      </div>
    </AuthShell>
  );
}
