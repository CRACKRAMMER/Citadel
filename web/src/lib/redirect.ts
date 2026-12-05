const CITADEL_SPA_ROUTES = [
  "/",
  "/login",
  "/register",
  "/forgot-password",
  "/forbidden",
  "/users",
  "/apps",
  "/audit",
  "/security"
] as const;

const CITADEL_AUTH_ENTRY_ROUTES = new Set(["/login", "/register", "/forgot-password"]);

function hasUnsafeChars(raw: string): boolean {
  if (raw.includes("\\")) return true;
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function normalizePathname(target: string): string {
  const clean = target.split(/[?#]/, 1)[0] || "/";
  if (clean.length > 1 && clean.endsWith("/")) {
    return clean.slice(0, -1);
  }
  return clean;
}

function isForbiddenRelativePath(target: string): boolean {
  try {
    const parsed = new URL(target, "https://citadel.local");
    const p = parsed.pathname;
    return (
      p === "/oauth/logout" ||
      p.startsWith("/oauth/logout/") ||
      p === "/api" ||
      p.startsWith("/api/") ||
      p === "/internal" ||
      p.startsWith("/internal/")
    );
  } catch {
    return true;
  }
}

/**
 * Checks whether a target is a safe same-origin relative path
 * (single leading "/", never "//", no backslashes, control chars, or forbidden paths).
 */
export function isSafeRelativePath(target: string | null | undefined): boolean {
  if (!target) return false;
  const trimmed = target.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) return false;
  if (hasUnsafeChars(trimmed)) return false;
  return !isForbiddenRelativePath(trimmed);
}

/**
 * Checks whether a same-origin path belongs to Citadel's own SPA router.
 */
export function isCitadelSPARoute(target: string): boolean {
  const normalized = normalizePathname(target);
  if (normalized === "/") return true;
  for (const route of CITADEL_SPA_ROUTES) {
    if (route === "/") continue;
    if (normalized === route || normalized.startsWith(`${route}/`)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if the target should trigger a full-page browser navigation
 * (`window.location.assign`) rather than Citadel SPA `history` navigation.
 *
 * - Valid http(s):// URLs -> true (callers must obtain external URLs from
 *   server-sanitized responses such as `redirect_to` via `resolvePostAuthTarget`)
 * - Safe same-origin relative paths outside Citadel's own SPA routes
 *   (e.g., `/oauth/...`, `/vault/`, `/play/`, `/blog/`, or any future child app `admin_path`) -> true
 * - Protocol-relative `//evil.com`, control characters, or Citadel SPA routes -> false
 */
export function shouldHardRedirect(target: string | null | undefined): boolean {
  if (!target) return false;
  const trimmed = target.trim();
  if (!trimmed || hasUnsafeChars(trimmed)) return false;

  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    try {
      const parsed = new URL(trimmed);
      return (
        (parsed.protocol === "http:" || parsed.protocol === "https:") &&
        !parsed.username &&
        !parsed.password
      );
    } catch {
      return false;
    }
  }

  if (!isSafeRelativePath(trimmed)) {
    return false;
  }

  return !isCitadelSPARoute(trimmed);
}

/**
 * Resolves a safe post-authentication redirect target.
 *
 * - Cross-origin `http(s)://` URLs are only permitted when supplied via
 *   `trustedTarget` (already validated by backend `SanitizeReturnURL`).
 * - Untrusted query-string `fallbackRd` values are restricted to safe
 *   same-origin relative paths, preventing client-side open redirects.
 * - Auth entry routes (`/login`, `/register`, `/forgot-password`) collapse to `/`
 *   to avoid redirect loops.
 */
export function resolvePostAuthTarget(
  trustedTarget?: string | null,
  fallbackRd?: string | null
): string {
  const collapseLoop = (candidate: string): string => {
    if (candidate.startsWith("/") && CITADEL_AUTH_ENTRY_ROUTES.has(normalizePathname(candidate))) {
      return "/";
    }
    return candidate;
  };

  const trusted = trustedTarget?.trim();
  if (trusted && !hasUnsafeChars(trusted)) {
    if (isSafeRelativePath(trusted)) {
      return collapseLoop(trusted);
    }
    if (trusted.startsWith("http://") || trusted.startsWith("https://")) {
      try {
        const parsed = new URL(trusted);
        if (
          (parsed.protocol === "http:" || parsed.protocol === "https:") &&
          !parsed.username &&
          !parsed.password
        ) {
          return trusted;
        }
      } catch {
        // fall through
      }
    }
  }

  const fallback = fallbackRd?.trim();
  if (fallback && isSafeRelativePath(fallback)) {
    return collapseLoop(fallback);
  }

  return "/";
}

/**
 * Formats a safe target string for display in the login redirect banner,
 * hiding untrusted cross-origin or malformed `rd` values.
 */
export function formatDisplayRedirect(rawRd: string | null | undefined): string {
  if (!rawRd) return "";
  const trimmed = rawRd.trim();
  if (!trimmed || hasUnsafeChars(trimmed)) return "";
  if (isSafeRelativePath(trimmed)) {
    return trimmed;
  }
  if (typeof window !== "undefined" && (trimmed.startsWith("http://") || trimmed.startsWith("https://"))) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.origin === window.location.origin) {
        const rel = `${parsed.pathname}${parsed.search}${parsed.hash}`;
        return isSafeRelativePath(rel) ? rel : "";
      }
    } catch {
      return "";
    }
  }
  return "";
}

export interface RedirectSummary {
  label: string;
  full: string;
}

/**
 * Produces a concise single-line display target for the login page redirect badge.
 *
 * - For `/oauth/authorize?...` requests, extracts the destination hostname (e.g.
 *   `app.example.com`), custom URI scheme (`myapp://`), or `client_id` app slug
 *   instead of rendering 200+ characters of raw PKCE query parameters.
 * - For child-app admin paths such as `/vault/`, `/play/`, `/blog/`, returns the clean path.
 * - Returns `null` for empty, root `/`, or untrusted cross-origin `rd` values.
 */
export function formatRedirectSummary(
  rawRd: string | null | undefined
): RedirectSummary | null {
  const full = formatDisplayRedirect(rawRd);
  if (!full || full === "/") return null;

  try {
    const parsed = new URL(full, "https://citadel.local");
    if (parsed.pathname === "/oauth/authorize") {
      const redirectUri = parsed.searchParams.get("redirect_uri")?.trim() ?? "";
      const clientId = parsed.searchParams.get("client_id")?.trim() ?? "";

      if (redirectUri) {
        try {
          const cb = new URL(redirectUri);
          if ((cb.protocol === "https:" || cb.protocol === "http:") && cb.host) {
            return { label: cb.host, full };
          }
          if (cb.protocol && cb.protocol !== "javascript:" && cb.protocol !== "data:") {
            const scheme = cb.protocol.replace(/:$/, "");
            return { label: `${scheme}://`, full };
          }
        } catch {
          // fall through to client_id
        }
      }

      if (clientId) {
        const slug = clientId.replace(/^cit_app_/i, "");
        return { label: slug || clientId, full };
      }
      return { label: "/oauth/authorize", full };
    }
  } catch {
    // fall through
  }

  const cleanPath = full.split(/[?#]/, 1)[0] || full;
  if (full.length > 44 && cleanPath !== full) {
    return { label: `${cleanPath}?…`, full };
  }
  return { label: full, full };
}
