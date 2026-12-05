import { useCallback, useEffect, useState } from "react";
import {
  LOGOUT_BROADCAST_KEY,
  api,
  clearCsrfToken,
  type AuthMeResponse
} from "./lib/api";
import { BackgroundProvider } from "./lib/background";
import { BrandProvider, useBranding } from "./lib/branding";
import { I18nProvider, useI18n } from "./lib/i18n";
import { resolvePostAuthTarget, shouldHardRedirect } from "./lib/redirect";
import { ThemeProvider } from "./lib/theme";
import { Layout } from "./components/Layout";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { ForgotPasswordPage } from "./pages/ForgotPasswordPage";
import { LauncherPage } from "./pages/LauncherPage";
import { UsersPage } from "./pages/UsersPage";
import { AppsPage } from "./pages/AppsPage";
import { SecurityPage } from "./pages/SecurityPage";
import { AuditPage } from "./pages/AuditPage";
import { ForbiddenPage } from "./pages/ForbiddenPage";

export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <BrandProvider>
          <BackgroundProvider>
            <AppShell />
          </BackgroundProvider>
        </BrandProvider>
      </I18nProvider>
    </ThemeProvider>
  );
}

function AppShell() {
  const branding = useBranding();
  const { t } = useI18n();
  const [path, setPath] = useState<string>(() => window.location.pathname || "/");
  const [me, setMe] = useState<AuthMeResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const navigate = useCallback((nextPath: string, replace = false) => {
    const clean = nextPath || "/";
    if (replace) {
      window.history.replaceState(null, "", clean);
    } else {
      window.history.pushState(null, "", clean);
    }
    setPath(clean.split("?")[0] || "/");
  }, []);

  const refreshMe = useCallback(async () => {
    try {
      const currentPath = window.location.pathname || "/";
      const rdParam =
        currentPath === "/login" || currentPath === "/register"
          ? new URLSearchParams(window.location.search).get("rd") || undefined
          : undefined;
      const data = await api.me(rdParam);
      setMe(data);
    } catch {
      setMe({ authenticated: false });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshMe();
    const onPopState = () => {
      setPath(window.location.pathname || "/");
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === LOGOUT_BROADCAST_KEY) {
        clearCsrfToken();
        setMe({ authenticated: false });
        navigate("/login", true);
      }
    };
    window.addEventListener("popstate", onPopState);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("popstate", onPopState);
      window.removeEventListener("storage", onStorage);
    };
  }, [navigate, refreshMe]);

  useEffect(() => {
    if (
      !loading &&
      !me?.authenticated &&
      path !== "/login" &&
      path !== "/register" &&
      path !== "/forgot-password" &&
      path !== "/forbidden"
    ) {
      const full = window.location.pathname + window.location.search;
      const loginUrl =
        window.location.pathname !== "/" && full
          ? `/login?rd=${encodeURIComponent(full)}`
          : "/login";
      window.history.replaceState(null, "", loginUrl);
      setPath("/login");
    }
  }, [loading, me?.authenticated, path]);

  useEffect(() => {
    const vars = { brand: branding.name };
    if (path === "/login" || (!loading && !me?.authenticated && path !== "/register" && path !== "/forgot-password")) {
      document.title = t("app.title.login", vars);
    } else if (path === "/register") {
      document.title = t("app.title.register", vars);
    } else if (path === "/forgot-password") {
      document.title = t("app.title.forgot", vars);
    } else {
      document.title = t("app.title.console", vars);
    }
  }, [branding.name, loading, me?.authenticated, path, t]);

  const alreadyAuthBounce = Boolean(
    !loading && me?.authenticated && (path === "/login" || path === "/register")
  );

  useEffect(() => {
    if (!alreadyAuthBounce) return;
    const rawRd = new URLSearchParams(window.location.search).get("rd");
    const target = resolvePostAuthTarget(me?.redirect_to, rawRd);
    if (shouldHardRedirect(target)) {
      window.location.assign(target);
      return;
    }
    navigate(target, true);
  }, [alreadyAuthBounce, me?.redirect_to, navigate]);

  const handleLogout = async () => {
    try {
      await api.logout();
      setMe({ authenticated: false });
      navigate("/login", true);
    } catch {
      // Keep authenticated state visible if server-side revocation failed (e.g. network offline).
      await refreshMe();
    }
  };

  const handleAuthenticated = useCallback(
    async (redirectTo?: string) => {
      navigate(redirectTo || "/", true);
      await refreshMe();
    },
    [navigate, refreshMe]
  );

  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center text-sm" style={{ color: "var(--text-secondary)" }}>
        {t("app.connecting", { brand: branding.name })}
      </div>
    );
  }

  // Dedicated 403 route (also served with HTTP 403 by backend /forbidden)
  if (path === "/forbidden") {
    if (!me?.authenticated) {
      return <LoginPage onAuthenticated={handleAuthenticated} onNavigate={(p) => navigate(p)} />;
    }
    return (
      <Layout
        me={me}
        currentPath={path}
        onNavigate={(p) => navigate(p)}
        onLogout={handleLogout}
      >
        <ForbiddenPage me={me} onNavigate={(p) => navigate(p)} onLogout={handleLogout} />
      </Layout>
    );
  }

  // Unauthenticated gate -> Login / Register / Password Reset views
  if (!me?.authenticated) {
    if (path === "/register") {
      return <RegisterPage onAuthenticated={handleAuthenticated} onNavigate={(p) => navigate(p)} />;
    }
    if (path === "/forgot-password") {
      return <ForgotPasswordPage onNavigate={(p) => navigate(p)} />;
    }
    return <LoginPage onAuthenticated={handleAuthenticated} onNavigate={(p) => navigate(p)} />;
  }

  // Already logged in visiting /login or /register -> handled by redirect effect above
  if (alreadyAuthBounce) {
    return null;
  }

  const isAdmin =
    me.user?.global_role === "super_admin" || me.user?.global_role === "admin";

  let pageNode: React.ReactNode;
  if (path.startsWith("/users")) {
    pageNode = isAdmin ? (
      <UsersPage me={me} />
    ) : (
      <ForbiddenPage me={me} onNavigate={(p) => navigate(p)} onLogout={handleLogout} />
    );
  } else if (path.startsWith("/apps")) {
    pageNode = isAdmin ? (
      <AppsPage />
    ) : (
      <ForbiddenPage me={me} onNavigate={(p) => navigate(p)} onLogout={handleLogout} />
    );
  } else if (path.startsWith("/audit")) {
    pageNode = isAdmin ? (
      <AuditPage />
    ) : (
      <ForbiddenPage me={me} onNavigate={(p) => navigate(p)} onLogout={handleLogout} />
    );
  } else if (path.startsWith("/security")) {
    pageNode = <SecurityPage me={me} onRefreshMe={refreshMe} />;
  } else {
    pageNode = <LauncherPage me={me} onNavigate={(p) => navigate(p)} />;
  }

  return (
    <Layout
      me={me}
      currentPath={path}
      onNavigate={(p) => navigate(p)}
      onLogout={handleLogout}
    >
      {pageNode}
    </Layout>
  );
}
