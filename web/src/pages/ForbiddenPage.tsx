import { ShieldBan } from "lucide-react";
import { type AuthMeResponse } from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";

interface ForbiddenPageProps {
  me: AuthMeResponse;
  onNavigate: (path: string) => void;
  onLogout: () => Promise<void>;
}

export function ForbiddenPage({ me, onNavigate, onLogout }: ForbiddenPageProps) {
  const branding = useBranding();
  const { t } = useI18n();
  return (
    <div className="flex min-h-[70dvh] items-center justify-center">
      <div className="surface-card w-full max-w-lg p-7 text-center">
        <div
          className="mx-auto flex h-12 w-12 items-center justify-center rounded-full"
          style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
        >
          <ShieldBan className="h-6 w-6" />
        </div>

        <h1 className="mt-4 text-xl font-semibold">{t("forbidden.title")}</h1>
        <p className="mt-2 text-sm text-balance" style={{ color: "var(--text-secondary)" }}>
          {t("forbidden.desc", { brand: branding.name })}
        </p>

        {me.user && (
          <div className="surface-muted mt-5 p-3.5 text-left text-xs">
            <div className="flex justify-between gap-2">
              <span style={{ color: "var(--text-secondary)" }}>{t("forbidden.currentAccount")}</span>
              <span className="font-mono font-medium">{me.user.email}</span>
            </div>
            <div className="mt-1.5 flex justify-between gap-2">
              <span style={{ color: "var(--text-secondary)" }}>{t("forbidden.globalRole")}</span>
              <span className="font-mono">{me.user.global_role}</span>
            </div>
          </div>
        )}

        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate("/")}
            className="citadel-btn-primary"
          >
            {t("forbidden.backHome")}
          </button>
          <button
            type="button"
            onClick={() => void onLogout()}
            className="citadel-btn-secondary"
          >
            {t("forbidden.switchAccount")}
          </button>
        </div>
      </div>
    </div>
  );
}
