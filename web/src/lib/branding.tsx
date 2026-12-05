import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type BackgroundPreset = "minimal" | "orbital" | "aurora" | "dotgrid" | "mesh" | "custom";

export interface BrandConfig {
  name: string;
  mark: string;
  logo_url: string;
  icon_url: string;
  favicon_url: string;
  subtitle: string;
  public_host: string;
  webauthn_rp_id: string;
  default_background: BackgroundPreset;
  background_image_url: string;
  allow_registration: boolean;
}

function defaultHost(): string {
  return typeof window !== "undefined" ? window.location.host : "";
}

function defaultHostname(): string {
  return typeof window !== "undefined" ? window.location.hostname : "";
}

export const DEFAULT_BRANDING: BrandConfig = {
  name: "Citadel",
  mark: "",
  logo_url: "",
  icon_url: "/brand/icon.svg",
  favicon_url: "/favicon.svg",
  subtitle: "Single Sign-On Gate",
  public_host: defaultHost(),
  webauthn_rp_id: defaultHostname(),
  default_background: "minimal",
  background_image_url: "",
  allow_registration: true
};

function sanitizeBackgroundPreset(raw: unknown, hasCustomImage: boolean): BackgroundPreset {
  if (typeof raw === "string") {
    const val = raw.trim().toLowerCase();
    if (
      val === "minimal" ||
      val === "orbital" ||
      val === "aurora" ||
      val === "dotgrid" ||
      val === "mesh"
    ) {
      return val;
    }
    if (val === "custom" && hasCustomImage) {
      return "custom";
    }
  }
  return hasCustomImage ? "custom" : "minimal";
}

export function sanitizeSafeUrl(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return "";
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return "";
  }
  if (/['"()\\<>;\s]/.test(trimmed)) return "";
  if (trimmed.startsWith("/")) {
    return trimmed.startsWith("//") ? "" : trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.host &&
      !parsed.username &&
      !parsed.password
    ) {
      return parsed.toString();
    }
  } catch {
    return "";
  }
  return "";
}

export function toSafeCssUrl(raw: unknown): string | undefined {
  const safe = sanitizeSafeUrl(raw);
  if (!safe) return undefined;
  const escaped = safe
    .replace(/\\/g, "%5C")
    .replace(/"/g, "%22")
    .replace(/'/g, "%27")
    .replace(/\(/g, "%28")
    .replace(/\)/g, "%29");
  return `url("${escaped}")`;
}

function sanitizeLogoUrl(raw: unknown): string {
  return sanitizeSafeUrl(raw);
}

function normalizeBranding(input: Partial<BrandConfig> | null | undefined): BrandConfig {
  const name = typeof input?.name === "string" && input.name.trim() ? input.name.trim() : "Citadel";
  const mark = typeof input?.mark === "string" ? input.mark.trim() : "";
  const logo_url = sanitizeLogoUrl(input?.logo_url);
  const icon_url = sanitizeLogoUrl(input?.icon_url) || "/brand/icon.svg";
  const favicon_url = sanitizeLogoUrl(input?.favicon_url) || "/favicon.svg";
  const subtitle =
    typeof input?.subtitle === "string" && input.subtitle.trim()
      ? input.subtitle.trim()
      : "Single Sign-On Gate";
  const public_host =
    typeof input?.public_host === "string" && input.public_host.trim()
      ? input.public_host.trim()
      : defaultHost();
  const webauthn_rp_id =
    typeof input?.webauthn_rp_id === "string" && input.webauthn_rp_id.trim()
      ? input.webauthn_rp_id.trim()
      : defaultHostname();
  const background_image_url = sanitizeLogoUrl(input?.background_image_url);
  const default_background = sanitizeBackgroundPreset(
    input?.default_background,
    background_image_url !== ""
  );
  const allow_registration =
    typeof input?.allow_registration === "boolean" ? input.allow_registration : true;

  return {
    name,
    mark,
    logo_url,
    icon_url,
    favicon_url,
    subtitle,
    public_host,
    webauthn_rp_id,
    default_background,
    background_image_url,
    allow_registration
  };
}

export function readInitialBranding(): { config: BrandConfig; hydrated: boolean } {
  if (typeof document === "undefined") {
    return { config: DEFAULT_BRANDING, hydrated: false };
  }
  const el = document.getElementById("citadel-branding");
  if (!el?.textContent) {
    return { config: DEFAULT_BRANDING, hydrated: false };
  }
  try {
    const parsed = JSON.parse(el.textContent) as Partial<BrandConfig>;
    return { config: normalizeBranding(parsed), hydrated: true };
  } catch {
    return { config: DEFAULT_BRANDING, hydrated: false };
  }
}

const BrandContext = createContext<BrandConfig>(DEFAULT_BRANDING);

export function BrandProvider({ children }: { children: ReactNode }) {
  const [initial] = useState(() => readInitialBranding());
  const [branding, setBranding] = useState<BrandConfig>(initial.config);

  useEffect(() => {
    if (initial.hydrated) {
      return;
    }
    let cancelled = false;
    fetch("/api/v1/public/branding", { credentials: "same-origin" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: Partial<BrandConfig> | null) => {
        if (!cancelled && data) {
          setBranding(normalizeBranding(data));
        }
      })
      .catch(() => {
        // Keep default Citadel branding when backend endpoint is unreachable.
      });
    return () => {
      cancelled = true;
    };
  }, [initial.hydrated]);

  return <BrandContext.Provider value={branding}>{children}</BrandContext.Provider>;
}

export function useBranding(): BrandConfig {
  return useContext(BrandContext);
}
