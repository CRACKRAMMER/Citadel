import { useEffect, useState } from "react";
import {
  Activity,
  ArrowUpRight,
  CheckCircle2,
  ExternalLink,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X
} from "lucide-react";
import { api, type AuthMeResponse, type LauncherApp } from "../lib/api";
import { sanitizeSafeUrl, useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import { isSafeRelativePath } from "../lib/redirect";

interface LauncherPageProps {
  me: AuthMeResponse;
  onNavigate: (path: string) => void;
}

export function LauncherPage({ me, onNavigate }: LauncherPageProps) {
  const branding = useBranding();
  const { t, localizeError } = useI18n();
  const [apps, setApps] = useState<LauncherApp[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadApps = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.launcher();
      setApps(res.apps ?? []);
    } catch (err) {
      setError(localizeError(err, "launcher.loadError"));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadApps();
  }, []);

  const healthMeta = (status: LauncherApp["health_status"]) => {
    if (status === "healthy") {
      return {
        label: t("launcher.health.healthy"),
        dotColor: "var(--success)",
        bg: "var(--success-soft)",
        text: "var(--success)"
      };
    }
    if (status === "unhealthy") {
      return {
        label: t("launcher.health.unhealthy"),
        dotColor: "var(--danger)",
        bg: "var(--danger-soft)",
        text: "var(--danger)"
      };
    }
    return {
      label: t("launcher.health.unknown"),
      dotColor: "var(--warning)",
      bg: "var(--warning-soft)",
      text: "var(--warning)"
    };
  };

  const mfaDismissKey = me.user?.id
    ? `citadel-mfa-reminder-dismissed:${me.user.id}`
    : "citadel-mfa-reminder-dismissed";
  const [mfaDismissed, setMfaDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(mfaDismissKey) === "1";
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      setMfaDismissed(localStorage.getItem(mfaDismissKey) === "1");
    } catch {
      setMfaDismissed(false);
    }
  }, [mfaDismissKey]);

  const handleDismissMfaReminder = () => {
    setMfaDismissed(true);
    try {
      localStorage.setItem(mfaDismissKey, "1");
    } catch {
      // Ignore storage write errors.
    }
  };

  const showMfaReminder = !me.totp_enabled && (me.passkey_count ?? 0) === 0 && !mfaDismissed;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("launcher.title")}</h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            {t("launcher.subtitle", { brand: branding.name })}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadApps()}
          disabled={loading}
          className="citadel-btn-secondary"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{t("launcher.refresh")}</span>
        </button>
      </div>

      {/* Security posture reminder (only when neither TOTP nor Passkey is configured, dismissible) */}
      {showMfaReminder && (
        <div
          className="surface-card flex flex-wrap items-center justify-between gap-4 p-4"
          style={{
            backgroundColor: "var(--warning-soft)",
            borderColor: "color-mix(in srgb, var(--warning) 35%, transparent)"
          }}
        >
          <div className="flex min-w-0 flex-1 items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" style={{ color: "var(--warning)" }} />
            <div className="min-w-0 text-sm">
              <div className="font-medium">{t("launcher.mfaReminderTitle")}</div>
              <p className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {t("launcher.mfaNoMfaDesc", { brand: branding.name })}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate("/security")}
              className="citadel-btn-secondary text-xs"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>{t("launcher.goSecurity")}</span>
            </button>
            <button
              type="button"
              onClick={handleDismissMfaReminder}
              aria-label={t("launcher.mfaDismiss")}
              title={t("launcher.mfaDismiss")}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-surface-hover)]"
              style={{ color: "var(--text-secondary)" }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {error && (
        <div
          className="surface-card p-4 text-sm"
          style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
        >
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          {[1, 2].map((i) => (
            <div key={i} className="surface-card h-52 animate-pulse p-5" />
          ))}
        </div>
      ) : (
        <div className="grid gap-5 md:grid-cols-2">
          {apps.map((app) => {
            const hm = healthMeta(app.health_status);
            return (
              <section key={app.app_id} className="surface-card flex flex-col justify-between p-5">
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="text-lg font-semibold">{app.name}</h2>
                        <span
                          className="rounded px-1.5 py-0.5 font-mono text-xs"
                          style={{
                            backgroundColor: "var(--bg-surface-muted)",
                            color: "var(--text-secondary)"
                          }}
                        >
                          {app.app_id}
                        </span>
                      </div>
                      <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                        {app.description}
                      </p>
                    </div>
                    <span
                      className="inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium"
                      style={{ backgroundColor: hm.bg, color: hm.text }}
                    >
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: hm.dotColor }}
                      />
                      <span>{hm.label}</span>
                    </span>
                  </div>

                  <div className="surface-muted space-y-2 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span style={{ color: "var(--text-secondary)" }}>
                        {t("launcher.currentRole")}
                      </span>
                      <span className="font-mono font-medium">
                        {app.allow_login ? app.app_role || "user" : t("launcher.unauthorized")}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span style={{ color: "var(--text-secondary)" }}>
                        {t("launcher.loginPolicy")}
                      </span>
                      <span className="font-mono">{app.login_policy}</span>
                    </div>
                    {app.permissions && app.permissions.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {app.permissions.map((perm) => (
                          <span
                            key={perm}
                            className="rounded px-1.5 py-0.5 font-mono text-[11px]"
                            style={{
                              backgroundColor: "var(--accent-soft)",
                              color: "var(--accent-text)"
                            }}
                          >
                            {perm}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                <div
                  className="mt-5 flex flex-wrap items-center gap-2.5 pt-4"
                  style={{ borderTop: "1px solid var(--border-subtle)" }}
                >
                  {(() => {
                    const safeAdminPath = isSafeRelativePath(app.admin_path) ? app.admin_path : "";
                    const safePublicUrl = sanitizeSafeUrl(app.public_url);
                    return (
                      <>
                        {app.allow_admin && safeAdminPath ? (
                          <a href={safeAdminPath} className="citadel-btn-primary text-xs">
                            <ShieldCheck className="h-3.5 w-3.5" />
                            <span>{t("launcher.enterAdmin")}</span>
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </a>
                        ) : app.allow_login && !safeAdminPath && safePublicUrl ? (
                          <a
                            href={safePublicUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="citadel-btn-primary text-xs"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>{t("launcher.openApp")}</span>
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        ) : (
                          <span
                            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium"
                            style={{
                              backgroundColor: "var(--bg-surface-muted)",
                              color: "var(--text-secondary)"
                            }}
                          >
                            <Lock className="h-3.5 w-3.5" />
                            <span>{t("launcher.noAdminAccess")}</span>
                          </span>
                        )}

                        {safePublicUrl && (
                          <a
                            href={safePublicUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="citadel-btn-secondary text-xs"
                          >
                            <span>{t("launcher.visitPublic")}</span>
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        )}
                      </>
                    );
                  })()}
                </div>
              </section>
            );
          })}
        </div>
      )}

      {/* Quick summary footer */}
      <div className="surface-card flex flex-wrap items-center justify-between gap-4 p-4 text-xs">
        <div className="flex items-center gap-2" style={{ color: "var(--text-secondary)" }}>
          <Activity className="h-4 w-4 shrink-0" />
          <span>{t("launcher.footerInfo", { brand: branding.name })}</span>
        </div>
        <button
          type="button"
          onClick={() => onNavigate("/security")}
          className="font-medium underline-offset-4 hover:underline"
          style={{ color: "var(--accent-text)" }}
        >
          {t("launcher.manageSecurity")}
        </button>
      </div>
    </div>
  );
}
