import { useState, type ReactNode } from "react";
import {
  Grid2x2,
  KeyRound,
  LayoutGrid,
  LogOut,
  Menu,
  ScrollText,
  Users,
  X
} from "lucide-react";
import { type AuthMeResponse } from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";
import { BackdropLayer } from "./BackdropLayer";
import { BrandMark } from "./BrandMark";
import { PreferencesBar } from "./PreferencesBar";

interface LayoutProps {
  me: AuthMeResponse;
  currentPath: string;
  onNavigate: (path: string) => void;
  onLogout: () => Promise<void>;
  children: ReactNode;
}

export function Layout({ me, currentPath, onNavigate, onLogout, children }: LayoutProps) {
  const branding = useBranding();
  const { t } = useI18n();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);

  const user = me.user;
  const isAdmin = user?.global_role === "super_admin" || user?.global_role === "admin";

  const navItems = [
    { path: "/", label: t("nav.launcher"), icon: LayoutGrid, show: true },
    { path: "/security", label: t("nav.security"), icon: KeyRound, show: true },
    { path: "/users", label: t("nav.users"), icon: Users, show: isAdmin },
    { path: "/apps", label: t("nav.apps"), icon: Grid2x2, show: isAdmin },
    { path: "/audit", label: t("nav.audit"), icon: ScrollText, show: isAdmin }
  ].filter((item) => item.show);

  const handleNav = (path: string) => {
    setMobileMenuOpen(false);
    onNavigate(path);
  };

  const handleLogoutClick = async () => {
    setLoggingOut(true);
    try {
      await onLogout();
    } finally {
      setLoggingOut(false);
    }
  };

  const renderSidebarContent = () => (
    <div className="flex h-full flex-col justify-between p-4">
      <div className="space-y-6">
        <div className="flex items-center gap-2.5 px-1">
          <BrandMark size="md" variant="soft" />
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold tracking-tight">{branding.name}</div>
            <div className="truncate text-xs" style={{ color: "var(--text-secondary)" }}>
              {branding.public_host || window.location.host}
            </div>
          </div>
        </div>

        <nav aria-label={t("nav.mainAria")} className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active =
              item.path === "/"
                ? currentPath === "/" || currentPath === ""
                : currentPath.startsWith(item.path);
            return (
              <a
                key={item.path}
                href={item.path}
                onClick={(e) => {
                  e.preventDefault();
                  handleNav(item.path);
                }}
                className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors"
                style={{
                  backgroundColor: active ? "var(--accent-soft)" : "transparent",
                  color: active ? "var(--accent-text)" : "var(--text-secondary)"
                }}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </a>
            );
          })}
        </nav>
      </div>

      <div className="space-y-3 pt-4" style={{ borderTop: "1px solid var(--border-subtle)" }}>
        {user && (
          <div className="surface-muted p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate text-sm font-medium">{user.name || user.email}</div>
                <div className="truncate text-xs" style={{ color: "var(--text-secondary)" }}>
                  {user.email}
                </div>
              </div>
              <span
                className="shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] font-medium"
                style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent-text)" }}
              >
                {user.global_role}
              </span>
            </div>
            <div className="mt-2 flex items-center gap-2 text-[11px]">
              <span
                className="rounded px-1.5 py-0.5 font-medium"
                style={{
                  backgroundColor: me.totp_enabled
                    ? "var(--success-soft)"
                    : "var(--warning-soft)",
                  color: me.totp_enabled ? "var(--success)" : "var(--warning)"
                }}
              >
                {me.totp_enabled ? t("nav.totpOn") : t("nav.totpOff")}
              </span>
              <span
                className="rounded px-1.5 py-0.5 font-medium"
                style={{
                  backgroundColor:
                    (me.passkey_count ?? 0) > 0
                      ? "var(--success-soft)"
                      : "var(--bg-surface-hover)",
                  color: (me.passkey_count ?? 0) > 0 ? "var(--success)" : "var(--text-secondary)"
                }}
              >
                Passkeys: {me.passkey_count ?? 0}
              </span>
            </div>
          </div>
        )}

        <PreferencesBar placement="sidebar" />

        <button
          type="button"
          onClick={handleLogoutClick}
          disabled={loggingOut}
          className="citadel-btn-secondary w-full justify-center text-xs"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span>{loggingOut ? t("nav.loggingOut") : t("nav.logout")}</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="relative flex min-h-dvh flex-col md:flex-row">
      {/* Mobile Header */}
      <header
        className="relative z-20 flex items-center justify-between px-4 py-3 md:hidden"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderBottom: "1px solid var(--border-subtle)"
        }}
      >
        <div className="flex items-center gap-2">
          <BrandMark size="sm" variant="soft" />
          <span className="text-sm font-semibold">{branding.name}</span>
        </div>
        <button
          type="button"
          className="citadel-btn-secondary px-2.5 py-1.5"
          onClick={() => setMobileMenuOpen((v) => !v)}
          aria-label={t("nav.toggleMenu")}
        >
          {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </button>
      </header>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div
          className="relative z-20 md:hidden"
          style={{
            backgroundColor: "var(--bg-surface)",
            borderBottom: "1px solid var(--border-subtle)"
          }}
        >
          {renderSidebarContent()}
        </div>
      )}

      {/* Desktop Sidebar */}
      <aside
        className="relative z-20 hidden w-64 shrink-0 md:block"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderRight: "1px solid var(--border-subtle)"
        }}
      >
        <div className="sticky top-0 h-dvh overflow-y-auto">{renderSidebarContent()}</div>
      </aside>

      {/* Main Content */}
      <main className="relative min-w-0 flex-1 overflow-x-clip px-4 py-6 md:px-8 md:py-8">
        <BackdropLayer intensity="subtle" />
        <div className="relative z-10 mx-auto max-w-6xl">{children}</div>
      </main>
    </div>
  );
}
