import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  Grid2x2,
  KeyRound,
  LayoutGrid,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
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

const SIDEBAR_WIDTH_KEY = "citadel-sidebar-width";
const SIDEBAR_COLLAPSED_KEY = "citadel-sidebar-collapsed";
const SIDEBAR_DEFAULT_WIDTH = 256;
const SIDEBAR_MIN_WIDTH = 200;
const SIDEBAR_MAX_WIDTH = 380;
const SIDEBAR_COLLAPSED_WIDTH = 72;

function clampSidebarWidth(raw: number): number {
  if (!Number.isFinite(raw)) return SIDEBAR_DEFAULT_WIDTH;
  return Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, Math.round(raw)));
}

function readStoredSidebarWidth(): number {
  try {
    const raw = localStorage.getItem(SIDEBAR_WIDTH_KEY);
    if (raw) {
      const parsed = Number.parseInt(raw, 10);
      if (Number.isFinite(parsed)) {
        return clampSidebarWidth(parsed);
      }
    }
  } catch {
    // Ignore storage read errors.
  }
  return SIDEBAR_DEFAULT_WIDTH;
}

function readStoredSidebarCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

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
  const [sidebarWidth, setSidebarWidth] = useState<number>(readStoredSidebarWidth);
  const [collapsed, setCollapsed] = useState<boolean>(readStoredSidebarCollapsed);
  const [dragging, setDragging] = useState(false);
  const dragStateRef = useRef<{ startX: number; startWidth: number } | null>(null);

  const user = me.user;
  const isAdmin = user?.global_role === "super_admin" || user?.global_role === "admin";

  const navItems = [
    { path: "/", label: t("nav.launcher"), icon: LayoutGrid, show: true },
    { path: "/security", label: t("nav.security"), icon: KeyRound, show: true },
    { path: "/users", label: t("nav.users"), icon: Users, show: isAdmin },
    { path: "/apps", label: t("nav.apps"), icon: Grid2x2, show: isAdmin },
    { path: "/audit", label: t("nav.audit"), icon: ScrollText, show: isAdmin }
  ].filter((item) => item.show);

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_WIDTH_KEY, String(sidebarWidth));
    } catch {
      // Ignore storage write errors.
    }
  }, [sidebarWidth]);

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? "1" : "0");
    } catch {
      // Ignore storage write errors.
    }
  }, [collapsed]);

  useEffect(() => {
    if (!dragging) return;
    const prevSelect = document.body.style.userSelect;
    const prevCursor = document.body.style.cursor;
    document.body.style.userSelect = "none";
    document.body.style.cursor = "col-resize";
    return () => {
      document.body.style.userSelect = prevSelect;
      document.body.style.cursor = prevCursor;
    };
  }, [dragging]);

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

  const handleResizePointerDown = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      if (collapsed || e.button !== 0) return;
      e.preventDefault();
      e.currentTarget.setPointerCapture(e.pointerId);
      dragStateRef.current = { startX: e.clientX, startWidth: sidebarWidth };
      setDragging(true);
    },
    [collapsed, sidebarWidth]
  );

  const handleResizePointerMove = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    const state = dragStateRef.current;
    if (!state) return;
    const delta = e.clientX - state.startX;
    setSidebarWidth(clampSidebarWidth(state.startWidth + delta));
  }, []);

  const handleResizePointerEnd = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    if (!dragStateRef.current) return;
    dragStateRef.current = null;
    setDragging(false);
    try {
      if (e.currentTarget.hasPointerCapture(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore release errors.
    }
  }, []);

  const handleResizeKeyDown = useCallback((e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      setSidebarWidth((w) => clampSidebarWidth(w - 12));
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      setSidebarWidth((w) => clampSidebarWidth(w + 12));
    } else if (e.key === "Home") {
      e.preventDefault();
      setSidebarWidth(SIDEBAR_MIN_WIDTH);
    } else if (e.key === "End") {
      e.preventDefault();
      setSidebarWidth(SIDEBAR_MAX_WIDTH);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      setSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
    }
  }, []);

  const userInitial = (user?.name || user?.email || "U").trim().slice(0, 1).toUpperCase();
  const hasAnyMFA = Boolean(me.totp_enabled || (me.passkey_count ?? 0) > 0);

  const renderSidebarContent = (isCollapsedRail: boolean, allowCollapseToggle: boolean) => (
    <div
      className={`flex h-full flex-col justify-between ${isCollapsedRail ? "items-center px-2 py-4" : "p-4"}`}
    >
      <div className={`space-y-6 ${isCollapsedRail ? "flex w-full flex-col items-center" : ""}`}>
        {isCollapsedRail ? (
          <div className="flex flex-col items-center gap-2.5">
            <BrandMark size="md" variant="soft" />
            {allowCollapseToggle && (
              <button
                type="button"
                onClick={() => setCollapsed(false)}
                aria-label={t("nav.expandSidebar")}
                title={t("nav.expandSidebar")}
                className="citadel-btn-secondary inline-flex h-8 w-8 items-center justify-center p-0"
              >
                <PanelLeftOpen className="h-4 w-4" />
              </button>
            )}
          </div>
        ) : (
          <div className="flex items-center justify-between gap-2 px-1">
            <div className="flex min-w-0 items-center gap-2.5">
              <BrandMark size="md" variant="soft" />
              <div className="min-w-0">
                <div className="truncate text-sm font-semibold tracking-tight">{branding.name}</div>
                <div className="truncate text-xs" style={{ color: "var(--text-secondary)" }}>
                  {branding.public_host || window.location.host}
                </div>
              </div>
            </div>
            {allowCollapseToggle && (
              <button
                type="button"
                onClick={() => setCollapsed(true)}
                aria-label={t("nav.collapseSidebar")}
                title={t("nav.collapseSidebar")}
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-surface-hover)]"
                style={{ color: "var(--text-secondary)" }}
              >
                <PanelLeftClose className="h-4 w-4" />
              </button>
            )}
          </div>
        )}

        <nav
          aria-label={t("nav.mainAria")}
          className={isCollapsedRail ? "flex w-full flex-col items-center space-y-1.5" : "space-y-1"}
        >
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
                title={isCollapsedRail ? item.label : undefined}
                aria-label={isCollapsedRail ? item.label : undefined}
                aria-current={active ? "page" : undefined}
                onClick={(e) => {
                  e.preventDefault();
                  handleNav(item.path);
                }}
                className={
                  isCollapsedRail
                    ? "flex h-10 w-10 items-center justify-center rounded-lg transition-colors"
                    : "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors"
                }
                style={{
                  backgroundColor: active ? "var(--accent-soft)" : "transparent",
                  color: active ? "var(--accent-text)" : "var(--text-secondary)"
                }}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!isCollapsedRail && <span className="truncate">{item.label}</span>}
              </a>
            );
          })}
        </nav>
      </div>

      <div
        className={`pt-4 ${isCollapsedRail ? "flex w-full flex-col items-center gap-2.5" : "space-y-3"}`}
        style={{ borderTop: "1px solid var(--border-subtle)" }}
      >
        {user &&
          (isCollapsedRail ? (
            <button
              type="button"
              onClick={() => handleNav("/security")}
              title={`${user.name || user.email} (${user.global_role}) · ${
                me.totp_enabled ? t("nav.totpOn") : t("nav.totpOff")
              } · Passkeys: ${me.passkey_count ?? 0}`}
              aria-label={`${user.name || user.email} (${user.global_role})`}
              className="relative flex h-9 w-9 items-center justify-center rounded-full text-xs font-semibold transition-colors"
              style={{
                backgroundColor: "var(--accent-soft)",
                color: "var(--accent-text)",
                border: "1px solid var(--border-subtle)"
              }}
            >
              {userInitial}
              <span
                aria-hidden="true"
                className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2"
                style={{
                  backgroundColor: hasAnyMFA ? "var(--success)" : "var(--warning)",
                  borderColor: "var(--bg-surface)"
                }}
              />
            </button>
          ) : (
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
              <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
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
          ))}

        <PreferencesBar placement={isCollapsedRail ? "sidebar-collapsed" : "sidebar"} />

        <button
          type="button"
          onClick={handleLogoutClick}
          disabled={loggingOut}
          title={isCollapsedRail ? (loggingOut ? t("nav.loggingOut") : t("nav.logout")) : undefined}
          aria-label={isCollapsedRail ? t("nav.logout") : undefined}
          className={
            isCollapsedRail
              ? "citadel-btn-secondary inline-flex h-9 w-9 items-center justify-center p-0"
              : "citadel-btn-secondary w-full justify-center text-xs"
          }
        >
          <LogOut className="h-3.5 w-3.5 shrink-0" />
          {!isCollapsedRail && <span>{loggingOut ? t("nav.loggingOut") : t("nav.logout")}</span>}
        </button>
      </div>
    </div>
  );

  const effectiveDesktopWidth = collapsed ? SIDEBAR_COLLAPSED_WIDTH : sidebarWidth;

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
          {renderSidebarContent(false, false)}
        </div>
      )}

      {/* Desktop Sidebar */}
      <aside
        className="relative z-20 hidden shrink-0 md:block"
        style={{
          inlineSize: `${effectiveDesktopWidth}px`,
          backgroundColor: "var(--bg-surface)",
          borderInlineEnd: "1px solid var(--border-subtle)",
          transition: dragging ? "none" : "inline-size 160ms ease"
        }}
      >
        <div className="citadel-sidebar-scroll sticky top-0 h-dvh overflow-y-auto">
          {renderSidebarContent(collapsed, true)}
        </div>
        {!collapsed && (
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label={t("nav.resizeSidebar")}
            aria-valuemin={SIDEBAR_MIN_WIDTH}
            aria-valuemax={SIDEBAR_MAX_WIDTH}
            aria-valuenow={sidebarWidth}
            tabIndex={0}
            title={t("nav.resizeSidebarHint")}
            data-dragging={dragging ? "true" : "false"}
            onPointerDown={handleResizePointerDown}
            onPointerMove={handleResizePointerMove}
            onPointerUp={handleResizePointerEnd}
            onPointerCancel={handleResizePointerEnd}
            onDoubleClick={() => setSidebarWidth(SIDEBAR_DEFAULT_WIDTH)}
            onKeyDown={handleResizeKeyDown}
            className="citadel-sidebar-resizer"
          />
        )}
      </aside>

      {/* Main Content */}
      <main className="relative min-w-0 flex-1 overflow-x-clip px-4 py-6 md:px-8 md:py-8">
        <BackdropLayer intensity="subtle" />
        <div className="relative z-10 mx-auto max-w-6xl">{children}</div>
      </main>
    </div>
  );
}
