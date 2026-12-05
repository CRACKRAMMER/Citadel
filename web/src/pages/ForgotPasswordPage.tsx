import { useEffect, useMemo, useState, type FormEvent } from "react";
import { AlertCircle, CheckCircle2, Eye, EyeOff, KeyRound, MailCheck } from "lucide-react";
import { api, type PasswordResetContextResponse } from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import { AuthShell } from "../components/AuthShell";
import { TurnstileWidget } from "../components/TurnstileWidget";

interface ForgotPasswordPageProps {
  onNavigate: (path: string) => void;
}

export function ForgotPasswordPage({ onNavigate }: ForgotPasswordPageProps) {
  const branding = useBranding();
  const { t, localizeError } = useI18n();
  const rd = useMemo(() => new URLSearchParams(window.location.search).get("rd") ?? "", []);

  const [ctx, setCtx] = useState<PasswordResetContextResponse | null>(null);
  const [step, setStep] = useState<"email" | "confirm" | "done">("email");

  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [turnstileToken, setTurnstileToken] = useState("");
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const [cooldown, setCooldown] = useState(0);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void api
      .passwordResetContext()
      .then((res) => {
        if (active) setCtx(res);
      })
      .catch(() => {
        // non-fatal fallback
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (cooldown <= 0) return;
    const id = window.setInterval(() => {
      setCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [cooldown]);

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
      const res = await api.passwordResetSendCode({
        email: normalizedEmail,
        turnstile_token: turnstileToken || undefined
      });
      setEmail(normalizedEmail);
      setCooldown(res.cooldown_seconds || 60);
      setNotice(t("forgot.sentNotice"));
      setStep("confirm");
    } catch (err) {
      setError(localizeError(err, "forgot.err.sendFailed", { brand: branding.name }));
    } finally {
      setSubmitting(false);
      setTurnstileResetKey((k) => k + 1);
    }
  };

  const handleConfirm = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanCode = code.trim();
    if (!/^\d{6}$/.test(cleanCode)) {
      setError(t("register.err.invalidCode"));
      return;
    }
    if (newPassword.length < 8 || newPassword.length > 128) {
      setError(t("register.err.weakPassword"));
      return;
    }

    setSubmitting(true);
    try {
      await api.passwordResetConfirm({
        email: email.trim().toLowerCase(),
        code: cleanCode,
        new_password: newPassword
      });
      setCode("");
      setNewPassword("");
      setShowPassword(false);
      setStep("done");
    } catch (err) {
      setError(localizeError(err, "forgot.err.confirmFailed", { brand: branding.name }));
    } finally {
      setSubmitting(false);
    }
  };

  const loginHref = rd ? `/login?rd=${encodeURIComponent(rd)}` : "/login";

  return (
    <AuthShell
      title={t("forgot.title", { brand: branding.name })}
      subtitle={t("forgot.subtitle")}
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

      {notice && step !== "done" && (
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
        {step === "email" ? (
          <form onSubmit={handleSendCode} className="space-y-4">
            <div>
              <label htmlFor="reset-email" className="mb-1 block text-sm font-medium">
                {t("forgot.emailLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("forgot.emailHint")}
              </p>
              <input
                id="reset-email"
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
                  action="password_reset_send_code"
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
              <KeyRound className="h-4 w-4" />
              <span>
                {submitting
                  ? t("forgot.sending")
                  : cooldown > 0
                    ? t("register.cooldownWait", { sec: cooldown })
                    : t("forgot.sendCode")}
              </span>
            </button>
          </form>
        ) : step === "confirm" ? (
          <form onSubmit={handleConfirm} className="space-y-4">
            <div>
              <label htmlFor="reset-otp" className="mb-1 block text-sm font-medium">
                {t("forgot.otpLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("forgot.otpHint", { email })}
              </p>
              <input
                id="reset-otp"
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
              <label htmlFor="reset-new-password" className="mb-1 block text-sm font-medium">
                {t("forgot.newPasswordLabel")}
              </label>
              <p className="mb-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("forgot.newPasswordHint")}
              </p>
              <div className="relative">
                <input
                  id="reset-new-password"
                  name="new-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  minLength={8}
                  maxLength={128}
                  enterKeyHint="done"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder={t("forgot.newPasswordPlaceholder")}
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

            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setStep("email");
                  setError(null);
                }}
                className="citadel-btn-secondary flex-1"
              >
                {t("forgot.resendBack")}
              </button>
              <button type="submit" disabled={submitting} className="citadel-btn-primary flex-1">
                {submitting ? t("forgot.submitting") : t("forgot.confirmBtn")}
              </button>
            </div>
          </form>
        ) : (
          <div className="space-y-4 text-center">
            <CheckCircle2 className="mx-auto h-10 w-10" style={{ color: "var(--accent-text)" }} />
            <div className="space-y-1">
              <h2 className="text-base font-semibold">{t("forgot.doneTitle")}</h2>
              <p className="text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("forgot.doneDesc")}
              </p>
            </div>
            <a
              href={loginHref}
              onClick={(e) => {
                e.preventDefault();
                onNavigate(loginHref);
              }}
              className="citadel-btn-primary w-full py-2.5"
            >
              {t("forgot.goLogin", { brand: branding.name })}
            </a>
          </div>
        )}
      </div>

      <div className="text-center text-xs" style={{ color: "var(--text-secondary)" }}>
        <a
          href={loginHref}
          onClick={(e) => {
            e.preventDefault();
            onNavigate(loginHref);
          }}
          className="font-medium underline underline-offset-2"
          style={{ color: "var(--accent-text)" }}
        >
          {t("forgot.backLogin", { brand: branding.name })}
        </a>
      </div>
    </AuthShell>
  );
}
