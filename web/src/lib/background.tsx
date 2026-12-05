import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useBranding, type BackgroundPreset } from "./branding";

const STORAGE_KEY = "citadel-bg";

export const BUILT_IN_BACKGROUNDS: readonly BackgroundPreset[] = [
  "minimal",
  "orbital",
  "aurora",
  "dotgrid",
  "mesh"
] as const;

function parseStoredPreset(raw: string | null): BackgroundPreset | null {
  if (!raw) return null;
  const val = raw.trim().toLowerCase();
  if (
    val === "minimal" ||
    val === "orbital" ||
    val === "aurora" ||
    val === "dotgrid" ||
    val === "mesh" ||
    val === "custom"
  ) {
    return val;
  }
  return null;
}

function readStoredPreset(): BackgroundPreset | null {
  try {
    return parseStoredPreset(localStorage.getItem(STORAGE_KEY));
  } catch {
    return null;
  }
}

interface BackgroundContextValue {
  preset: BackgroundPreset;
  siteDefault: BackgroundPreset;
  customImageUrl: string;
  availablePresets: BackgroundPreset[];
  setPreset: (next: BackgroundPreset) => void;
}

const BackgroundContext = createContext<BackgroundContextValue>({
  preset: "minimal",
  siteDefault: "minimal",
  customImageUrl: "",
  availablePresets: [...BUILT_IN_BACKGROUNDS],
  setPreset: () => {}
});

export function BackgroundProvider({ children }: { children: ReactNode }) {
  const branding = useBranding();
  const [storedOverride, setStoredOverride] = useState<BackgroundPreset | null>(() =>
    readStoredPreset()
  );

  const customImageUrl = branding.background_image_url;
  const siteDefault: BackgroundPreset =
    branding.default_background === "custom" && !customImageUrl
      ? "minimal"
      : branding.default_background;

  const availablePresets = useMemo<BackgroundPreset[]>(() => {
    const base: BackgroundPreset[] = [...BUILT_IN_BACKGROUNDS];
    if (customImageUrl) {
      base.push("custom");
    }
    return base;
  }, [customImageUrl]);

  const preset: BackgroundPreset = useMemo(() => {
    if (storedOverride) {
      if (storedOverride === "custom" && !customImageUrl) {
        return siteDefault;
      }
      return storedOverride;
    }
    return siteDefault;
  }, [storedOverride, customImageUrl, siteDefault]);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.dataset.citadelBg = preset;
    }
  }, [preset]);

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === STORAGE_KEY || event.key === null) {
        setStoredOverride(readStoredPreset());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setPreset = useCallback(
    (next: BackgroundPreset) => {
      const safeNext = next === "custom" && !customImageUrl ? siteDefault : next;
      try {
        if (safeNext === siteDefault) {
          localStorage.removeItem(STORAGE_KEY);
          setStoredOverride(null);
        } else {
          localStorage.setItem(STORAGE_KEY, safeNext);
          setStoredOverride(safeNext);
        }
      } catch {
        setStoredOverride(safeNext === siteDefault ? null : safeNext);
      }
    },
    [customImageUrl, siteDefault]
  );

  return (
    <BackgroundContext.Provider
      value={{ preset, siteDefault, customImageUrl, availablePresets, setPreset }}
    >
      {children}
    </BackgroundContext.Provider>
  );
}

export function useBackground(): BackgroundContextValue {
  return useContext(BackgroundContext);
}
